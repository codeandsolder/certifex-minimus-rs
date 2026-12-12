//! Durable ordinary node mutations. The journal is authoritative until its
//! deletion is durable; the committed node snapshot may already have advanced.
use std::{collections::BTreeSet, future::Future, io, net::IpAddr, path::PathBuf};

use certifex_core::{CertificateBundle, Generation, NodeRegistration, RegistrationResponse};
use serde::{Deserialize, Serialize};
use tokio::fs;
use tracing::{info, warn};

use super::{
    Controller, ControllerError, RENEWAL_FAILURE_BACKOFF_SECONDS, RenewalSchedule, StoredNode,
    durable_replace, encoded_node_id, unix_now,
};

const ATTEMPT_BACKOFF_SECONDS: i64 = 60;
pub const RECOVERY_CADENCE: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum MutationKind {
    Registration { remove_names: Vec<String> },
    Renewal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum Phase {
    NeedCertificate {
        generation: Generation,
        replacement_chain: Option<String>,
        order_url: Option<String>,
    },
    Issued {
        certificate: CertificateBundle,
    },
    Prepared {
        certificate: CertificateBundle,
        renewal: Option<RenewalSchedule>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingMutation {
    registration: NodeRegistration,
    kind: MutationKind,
    phase: Phase,
    retry_after: i64,
}

pub enum RegistrationAdmission {
    Proceed,
    Serve(RegistrationResponse),
    Supersede(NodeRegistration),
}

impl PendingMutation {
    pub(super) fn registration(
        registration: NodeRegistration,
        previous: Option<&StoredNode>,
        phase: Phase,
    ) -> Self {
        let remove_names =
            previous.map_or_else(Vec::new, |node| node.dropped_owned_names(&registration));
        Self {
            registration,
            kind: MutationKind::Registration { remove_names },
            phase,
            retry_after: 0,
        }
    }

    pub(super) fn renewal(previous: &StoredNode, generation: Generation) -> Self {
        Self {
            registration: previous.registration.clone(),
            kind: MutationKind::Renewal,
            phase: new_certificate_phase(
                generation,
                Some(&previous.certificate.certificate_chain_pem),
            ),
            retry_after: 0,
        }
    }

    const fn node_id(&self) -> &str {
        self.registration.node_id()
    }

    fn affected_names(&self) -> impl Iterator<Item = &String> {
        let removed = match &self.kind {
            MutationKind::Registration { remove_names } => remove_names.as_slice(),
            MutationKind::Renewal => &[],
        };
        self.registration.hostnames().iter().chain(removed)
    }

    fn admit_registration(
        &self,
        desired: &NodeRegistration,
        current: Option<&StoredNode>,
    ) -> Result<RegistrationAdmission, ControllerError> {
        if self.node_id() != desired.node_id() {
            return Err(ControllerError::PendingMutation(self.node_id().to_owned()));
        }
        if !self.registration.same_key(desired) {
            return Err(ControllerError::NodeKeyMismatch(self.node_id().to_owned()));
        }
        if matches!(self.kind, MutationKind::Renewal)
            && let Some(node) = current
            && node.registration.hostnames() == desired.hostnames()
            && node.registration.tailscale_ip() == desired.tailscale_ip()
            && desired
                .installed_generation()
                .is_none_or(|generation| generation <= node.certificate.generation)
        {
            return Ok(RegistrationAdmission::Serve(
                RegistrationResponse::reconcile(&node.certificate, desired.installed_generation()),
            ));
        }
        // A changed request from the same key can replace an intent only
        // before any publication. A prepared journal may already have changed
        // DNS or the committed node snapshot, so it must finish instead.
        if !matches!(self.phase, Phase::Prepared { .. })
            && (self.registration.hostnames() != desired.hostnames()
                || self.registration.tailscale_ip() != desired.tailscale_ip())
        {
            return Ok(RegistrationAdmission::Supersede(self.registration.clone()));
        }
        Err(ControllerError::PendingMutation(self.node_id().to_owned()))
    }

    fn valid(&self) -> bool {
        let certificate = match &self.phase {
            Phase::NeedCertificate { .. } => {
                return !self.registration.hostnames().is_empty();
            }
            Phase::Issued { certificate } | Phase::Prepared { certificate, .. } => certificate,
        };
        certificate.hostnames == self.registration.hostnames()
            || self.registration.hostnames().is_empty()
                && matches!(&self.phase, Phase::Prepared { renewal: None, .. })
    }

    fn conflicts(&self, registration: &NodeRegistration) -> bool {
        self.node_id() == registration.node_id()
            || self
                .affected_names()
                .any(|name| registration.hostnames().contains(name))
    }
}

pub fn new_certificate_phase(generation: Generation, replacement: Option<&str>) -> Phase {
    Phase::NeedCertificate {
        generation,
        replacement_chain: replacement.map(str::to_owned),
        order_url: None,
    }
}

// External effects are deliberately small and replayable. This boundary also
// lets tests inject crashes after any successfully executed effect.
pub trait CertificateIo: Sync {
    fn begin_order(
        &self,
        registration: &NodeRegistration,
        replacement: Option<&str>,
    ) -> impl Future<Output = Result<String, ControllerError>> + Send;
    fn finish_order(
        &self,
        registration: &NodeRegistration,
        url: &str,
    ) -> impl Future<Output = Result<String, ControllerError>> + Send;
    fn renewal_schedule(
        &self,
        certificate: &CertificateBundle,
    ) -> impl Future<Output = Result<RenewalSchedule, ControllerError>> + Send;
}

trait MutationIo: CertificateIo {
    fn save(
        &self,
        mutation: &PendingMutation,
    ) -> impl Future<Output = Result<(), ControllerError>> + Send;
    fn ensure_a(
        &self,
        name: &str,
        ip: IpAddr,
    ) -> impl Future<Output = Result<(), ControllerError>> + Send;
    fn delete_a(&self, name: &str) -> impl Future<Output = Result<(), ControllerError>> + Send;
    fn publish(&self, node: StoredNode)
    -> impl Future<Output = Result<(), ControllerError>> + Send;
    fn remove(&self, node_id: &str) -> impl Future<Output = Result<(), ControllerError>> + Send;
}

// Certificate issuance is shared by ordinary mutations and handoffs. The
// caller owns its durable journal and the publication policy.
pub trait CertificateJournal<I: CertificateIo>: Sync {
    fn registration(&self) -> &NodeRegistration;
    fn phase(&self) -> Result<&Phase, ControllerError>;
    fn phase_mut(&mut self) -> Result<&mut Phase, ControllerError>;
    fn save(&self, io: &I) -> impl Future<Output = Result<(), ControllerError>> + Send;
}

impl<I: MutationIo> CertificateJournal<I> for PendingMutation {
    fn registration(&self) -> &NodeRegistration {
        &self.registration
    }

    fn phase(&self) -> Result<&Phase, ControllerError> {
        Ok(&self.phase)
    }

    fn phase_mut(&mut self) -> Result<&mut Phase, ControllerError> {
        Ok(&mut self.phase)
    }

    async fn save(&self, io: &I) -> Result<(), ControllerError> {
        io.save(self).await
    }
}

pub async fn advance_certificate<I: CertificateIo>(
    io: &I,
    journal: &mut (impl CertificateJournal<I> + Send),
) -> Result<(), ControllerError> {
    // Persist the order URL before finalization, and the issued chain before
    // requesting renewal metadata. Both effects can then be replayed.
    if let Phase::NeedCertificate {
        replacement_chain,
        order_url: None,
        ..
    } = journal.phase()?
    {
        let url = io
            .begin_order(journal.registration(), replacement_chain.as_deref())
            .await?;
        if let Phase::NeedCertificate { order_url, .. } = journal.phase_mut()? {
            *order_url = Some(url);
        }
        journal.save(io).await?;
    }
    if let Phase::NeedCertificate {
        generation,
        order_url,
        ..
    } = journal.phase()?
    {
        let url = order_url.as_deref().ok_or_else(|| {
            ControllerError::InvalidMutation(journal.registration().node_id().to_owned())
        })?;
        let chain = match io.finish_order(journal.registration(), url).await {
            Ok(chain) => chain,
            Err(error) => {
                if matches!(&error, ControllerError::Acme(error) if error.order_unusable()) {
                    if let Phase::NeedCertificate { order_url, .. } = journal.phase_mut()? {
                        *order_url = None;
                    }
                    journal.save(io).await?;
                }
                return Err(error);
            }
        };
        let certificate = CertificateBundle {
            generation: *generation,
            hostnames: journal.registration().hostnames().to_vec(),
            certificate_chain_pem: chain,
        };
        *journal.phase_mut()? = Phase::Issued { certificate };
        journal.save(io).await?;
    }
    if let Phase::Issued { certificate } = journal.phase()? {
        let renewal = io.renewal_schedule(certificate).await?;
        let prepared = Phase::Prepared {
            certificate: certificate.clone(),
            renewal: Some(renewal),
        };
        *journal.phase_mut()? = prepared;
        journal.save(io).await?;
    }
    Ok(())
}

async fn advance(
    io: &impl MutationIo,
    mutation: &mut PendingMutation,
) -> Result<(), ControllerError> {
    advance_certificate(io, mutation).await?;
    let Phase::Prepared {
        certificate,
        renewal,
    } = &mutation.phase
    else {
        return Err(ControllerError::InvalidMutation(
            mutation.node_id().to_owned(),
        ));
    };
    if let MutationKind::Registration { remove_names } = &mutation.kind {
        for name in mutation.registration.hostnames() {
            io.ensure_a(name, mutation.registration.tailscale_ip())
                .await?;
        }
        for name in remove_names {
            io.delete_a(name).await?;
        }
    }
    io.publish(StoredNode {
        registration: mutation.registration.clone(),
        certificate: certificate.clone(),
        renewal: renewal.clone(),
        released_hostnames: BTreeSet::new(),
    })
    .await?;
    io.remove(mutation.node_id()).await
}

impl<D: super::DnsProvider, A: super::CertificateAuthority> Controller<D, A> {
    /// Common issuance/reuse plan for ordinary registration and handoff.
    /// Even a chain being reused must receive a fresh generation if a
    /// previously exposed, now-abandoned handoff reserved a later one.
    pub(super) async fn certificate_phase(
        &self,
        desired: &NodeRegistration,
        previous: Option<&StoredNode>,
    ) -> Result<Phase, ControllerError> {
        use super::GenerationRequest;

        if let Some(previous) = previous
            && previous.certificate.hostnames == desired.hostnames()
            && previous.registration.same_key(desired)
        {
            let mut certificate = previous.certificate.clone();
            certificate.generation = self
                .generations
                .reserve(
                    desired.node_id(),
                    GenerationRequest::Reuse {
                        committed: certificate.generation,
                    },
                )
                .await?;
            return Ok(Phase::Prepared {
                certificate,
                renewal: previous.renewal.clone(),
            });
        }
        let generation = self
            .generations
            .reserve(
                desired.node_id(),
                GenerationRequest::New {
                    committed: previous.map(|node| node.certificate.generation),
                },
            )
            .await?;
        Ok(new_certificate_phase(
            generation,
            previous.and_then(|node| super::replacement_chain(node, desired)),
        ))
    }

    fn mutation_path(&self, node_id: &str) -> PathBuf {
        self.mutations_dir
            .join(format!("{}.json", encoded_node_id(node_id)))
    }

    async fn pending_mutations(&self) -> Result<Vec<PendingMutation>, ControllerError> {
        // If a previous rename/unlink succeeded but its directory sync failed,
        // settle that ambiguity before admitting a competing operation.
        fs::File::open(&self.mutations_dir)
            .await?
            .sync_all()
            .await?;
        let mut entries = fs::read_dir(&self.mutations_dir).await?;
        let mut pending = Vec::new();
        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some("json") {
                continue;
            }
            let mutation: PendingMutation = serde_json::from_slice(&fs::read(&path).await?)?;
            if self.mutation_path(mutation.node_id()) != path || !mutation.valid() {
                return Err(ControllerError::InvalidMutation(
                    mutation.node_id().to_owned(),
                ));
            }
            pending.push(mutation);
        }
        pending.sort_unstable_by(|left, right| left.node_id().cmp(right.node_id()));
        Ok(pending)
    }

    pub(super) async fn reject_pending_mutations(
        &self,
        registration: &NodeRegistration,
    ) -> Result<(), ControllerError> {
        for mutation in self.pending_mutations().await? {
            if mutation.conflicts(registration) {
                return Err(ControllerError::PendingMutation(
                    mutation.node_id().to_owned(),
                ));
            }
        }
        Ok(())
    }

    pub(super) async fn admit_pending_registration(
        &self,
        registration: &NodeRegistration,
        current: Option<&StoredNode>,
    ) -> Result<RegistrationAdmission, ControllerError> {
        let mut admission = RegistrationAdmission::Proceed;
        for mutation in self.pending_mutations().await? {
            if mutation.conflicts(registration) {
                admission = mutation.admit_registration(registration, current)?;
            }
        }
        Ok(admission)
    }

    pub(super) async fn abandon_unpublished(
        &self,
        registration: &NodeRegistration,
    ) -> Result<(), ControllerError> {
        self.remove(registration.node_id()).await?;
        self.issuer.cleanup_challenges(registration).await;
        Ok(())
    }

    pub(super) async fn run_mutation(
        &self,
        mut mutation: PendingMutation,
    ) -> Result<(), ControllerError> {
        // Record a retry deadline before effects, including before newOrder.
        // A crash cannot turn repeated requests into a CA retry storm.
        mutation.retry_after = unix_now().saturating_add(ATTEMPT_BACKOFF_SECONDS);
        self.save(&mutation).await?;
        match advance(self, &mut mutation).await {
            Ok(()) => Ok(()),
            Err(error) => {
                // Reload the durable phase instead of overwriting it with an
                // in-memory transition whose fsync may have failed.
                let path = self.mutation_path(mutation.node_id());
                match fs::read(path).await {
                    Ok(bytes) => {
                        let mut durable: PendingMutation = serde_json::from_slice(&bytes)?;
                        let delay = if matches!(error, ControllerError::Acme(_)) {
                            RENEWAL_FAILURE_BACKOFF_SECONDS
                        } else {
                            ATTEMPT_BACKOFF_SECONDS
                        };
                        durable.retry_after = unix_now().saturating_add(delay);
                        self.save(&durable).await?;
                    }
                    // Removal may have succeeded before its final directory
                    // fsync failed. The published node is already durable.
                    Err(read_error) if read_error.kind() == io::ErrorKind::NotFound => {}
                    Err(read_error) => return Err(read_error.into()),
                }
                Err(error)
            }
        }
    }

    pub(super) async fn recover_pending_mutations(&self, now: i64) -> Result<(), ControllerError> {
        for mutation in self.pending_mutations().await? {
            if mutation.retry_after > now {
                continue;
            }
            let node_id = mutation.node_id().to_owned();
            if let Err(error) = self.run_mutation(mutation).await {
                warn!(%node_id, %error, "pending node mutation remains reserved for recovery");
            }
        }
        Ok(())
    }

    pub(super) async fn recover_before_mutation(&self) -> Result<(), ControllerError> {
        self.recover_committing_handoffs(None).await?;
        self.recover_pending_mutations(unix_now()).await
    }
}

impl<D: super::DnsProvider, A: super::CertificateAuthority> CertificateIo for Controller<D, A> {
    async fn begin_order(
        &self,
        registration: &NodeRegistration,
        replacement: Option<&str>,
    ) -> Result<String, ControllerError> {
        self.issuer.begin_order(registration, replacement).await
    }

    async fn finish_order(
        &self,
        registration: &NodeRegistration,
        url: &str,
    ) -> Result<String, ControllerError> {
        self.issuer.finish_order(registration, url).await
    }

    async fn renewal_schedule(
        &self,
        certificate: &CertificateBundle,
    ) -> Result<RenewalSchedule, ControllerError> {
        self.issuer.renewal_schedule(certificate).await
    }
}

impl<D: super::DnsProvider, A: super::CertificateAuthority> MutationIo for Controller<D, A> {
    async fn save(&self, mutation: &PendingMutation) -> Result<(), ControllerError> {
        durable_replace(
            &self.mutation_path(mutation.node_id()),
            &serde_json::to_vec_pretty(mutation)?,
        )
        .await?;
        Ok(())
    }

    async fn ensure_a(&self, name: &str, ip: IpAddr) -> Result<(), ControllerError> {
        self.dns.ensure_a(name, ip).await
    }

    async fn delete_a(&self, name: &str) -> Result<(), ControllerError> {
        self.dns.delete_a(name).await
    }

    async fn publish(&self, node: StoredNode) -> Result<(), ControllerError> {
        let node_id = node.registration.node_id().to_owned();
        let generation = node.certificate.generation;
        let chain = node.certificate.chain_sha256();
        self.persist_node(&node).await?;
        self.telemetry.node_state(
            &node_id,
            generation,
            node.renewal.as_ref().map(|schedule| schedule.renew_after),
            node.renewal
                .as_ref()
                .and_then(|schedule| schedule.ari_check_after),
        );
        let previous = self.nodes.write().await.insert(node_id.clone(), node);
        if previous
            .as_ref()
            .is_none_or(|old| old.certificate.chain_sha256() != chain)
        {
            self.telemetry.certificate_issued();
        }
        info!(%node_id, %generation, "committed durable node mutation");
        Ok(())
    }

    async fn remove(&self, node_id: &str) -> Result<(), ControllerError> {
        match fs::remove_file(self.mutation_path(node_id)).await {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        fs::File::open(&self.mutations_dir)
            .await?
            .sync_all()
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use certifex_core::NodeIdentity;

    use super::*;

    #[derive(Default)]
    struct ExternalState {
        dns: BTreeMap<String, IpAddr>,
        orders: BTreeMap<String, bool>,
    }

    struct FaultIo {
        directory: PathBuf,
        state: Mutex<ExternalState>,
        steps: AtomicUsize,
        fail_after: AtomicUsize,
    }

    impl FaultIo {
        fn checkpoint(&self) -> Result<(), ControllerError> {
            let step = self.steps.fetch_add(1, Ordering::Relaxed) + 1;
            if step == self.fail_after.load(Ordering::Relaxed) {
                return Err(io::Error::other("simulated lost response or crash").into());
            }
            Ok(())
        }

        fn journal(&self) -> PathBuf {
            self.directory.join("pending.json")
        }

        fn node(&self) -> PathBuf {
            self.directory.join("node.json")
        }

        async fn read_pending(&self) -> Result<Option<PendingMutation>, ControllerError> {
            match fs::read(self.journal()).await {
                Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error.into()),
            }
        }

        async fn assert_prepared(&self) -> Result<(), ControllerError> {
            let pending = self.read_pending().await?;
            assert!(
                pending.is_some_and(|mutation| matches!(mutation.phase, Phase::Prepared { .. }))
            );
            Ok(())
        }

        fn external(&self) -> Result<std::sync::MutexGuard<'_, ExternalState>, ControllerError> {
            self.state
                .lock()
                .map_err(|error| io::Error::other(error.to_string()).into())
        }
    }

    impl CertificateIo for FaultIo {
        fn begin_order(
            &self,
            _registration: &NodeRegistration,
            _replacement: Option<&str>,
        ) -> impl Future<Output = Result<String, ControllerError>> + Send {
            std::future::ready((|| {
                let mut state = self.external()?;
                let url = format!("order-{}", state.orders.len() + 1);
                state.orders.insert(url.clone(), false);
                drop(state);
                self.checkpoint()?;
                Ok(url)
            })())
        }

        async fn finish_order(
            &self,
            _registration: &NodeRegistration,
            url: &str,
        ) -> Result<String, ControllerError> {
            let pending = self.read_pending().await?;
            assert!(pending.is_some_and(|mutation| matches!(mutation.phase,
                Phase::NeedCertificate { order_url: Some(saved), .. } if saved == url)));
            let mut state = self.external()?;
            let finalized = state
                .orders
                .get_mut(url)
                .ok_or_else(|| io::Error::other("unknown fake order"))?;
            *finalized = true;
            drop(state);
            self.checkpoint()?;
            Ok(format!("certificate for {url}"))
        }

        async fn renewal_schedule(
            &self,
            _certificate: &CertificateBundle,
        ) -> Result<RenewalSchedule, ControllerError> {
            let pending = self.read_pending().await?;
            assert!(pending.is_some_and(|mutation| matches!(mutation.phase, Phase::Issued { .. })));
            self.checkpoint()?;
            Ok(RenewalSchedule {
                renew_after: 123,
                ari_check_after: None,
                ari_window_start: None,
                ari_window_end: None,
            })
        }
    }

    impl MutationIo for FaultIo {
        async fn save(&self, mutation: &PendingMutation) -> Result<(), ControllerError> {
            durable_replace(&self.journal(), &serde_json::to_vec(mutation)?).await?;
            self.checkpoint()
        }

        async fn ensure_a(&self, name: &str, ip: IpAddr) -> Result<(), ControllerError> {
            self.assert_prepared().await?;
            self.external()?.dns.insert(name.to_owned(), ip);
            self.checkpoint()
        }

        async fn delete_a(&self, name: &str) -> Result<(), ControllerError> {
            self.assert_prepared().await?;
            self.external()?.dns.remove(name);
            self.checkpoint()
        }

        async fn publish(&self, node: StoredNode) -> Result<(), ControllerError> {
            self.assert_prepared().await?;
            durable_replace(&self.node(), &serde_json::to_vec(&node)?).await?;
            self.checkpoint()
        }

        async fn remove(&self, _node_id: &str) -> Result<(), ControllerError> {
            fs::remove_file(self.journal()).await?;
            fs::File::open(&self.directory).await?.sync_all().await?;
            self.checkpoint()
        }
    }

    fn registration(
        node_id: &str,
        names: &[&str],
        identity: &NodeIdentity,
    ) -> Result<NodeRegistration, Box<dyn std::error::Error + Send + Sync>> {
        let hostnames = names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>();
        let csr_pem = identity.csr_pem(&hostnames)?;
        Ok(NodeRegistration::new(
            node_id.to_owned(),
            IpAddr::from([100, 64, 0, 1]),
            hostnames,
            csr_pem,
            Some(Generation::MIN.saturating_add(6)),
        )?)
    }

    fn previous(registration: NodeRegistration) -> StoredNode {
        StoredNode {
            certificate: CertificateBundle {
                generation: Generation::MIN.saturating_add(6),
                hostnames: registration.hostnames().to_vec(),
                certificate_chain_pem: "old certificate".to_owned(),
            },
            registration,
            renewal: None,
            released_hostnames: BTreeSet::new(),
        }
    }

    async fn exercise_prefixes(
        old: &StoredNode,
        mutation: &PendingMutation,
        expected_dns: &BTreeMap<String, IpAddr>,
        expected_generation: u64,
        expected_steps: usize,
        issues_certificate: bool,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // Prefix zero is the uninterrupted reference. Every other prefix
        // loses the result *after* the external/durable effect has occurred.
        for fail_after in 0..=expected_steps {
            let temporary = tempfile::Builder::new()
                .prefix("certifex-mutation-prefix-")
                .tempdir()?;
            let cleanup = temporary.path();
            let io = FaultIo {
                directory: cleanup.to_path_buf(),
                state: Mutex::new(ExternalState {
                    dns: old
                        .registration
                        .hostnames()
                        .iter()
                        .filter(|name| old.owns_hostname(name))
                        .map(|name| (name.clone(), old.registration.tailscale_ip()))
                        .collect(),
                    orders: BTreeMap::new(),
                }),
                steps: AtomicUsize::new(0),
                fail_after: AtomicUsize::new(fail_after),
            };
            durable_replace(&io.journal(), &serde_json::to_vec(mutation)?).await?;
            durable_replace(&io.node(), &serde_json::to_vec(old)?).await?;
            let mut working = mutation.clone();
            let result = advance(&io, &mut working).await;
            if fail_after == 0 {
                result?;
                assert_eq!(io.steps.load(Ordering::Relaxed), expected_steps);
            } else {
                assert!(
                    result.is_err(),
                    "fault prefix {fail_after} was not exercised"
                );
                io.fail_after.store(0, Ordering::Relaxed);
                if let Some(mut pending) = io.read_pending().await? {
                    assert!(pending.valid());
                    advance(&io, &mut pending).await?;
                }
            }
            assert!(io.read_pending().await?.is_none());
            let committed: StoredNode = serde_json::from_slice(&fs::read(io.node()).await?)?;
            assert_eq!(committed.certificate.generation.get(), expected_generation);
            assert_eq!(
                committed.registration.hostnames(),
                mutation.registration.hostnames()
            );
            assert!(committed.released_hostnames.is_empty());
            if committed.registration.hostnames().is_empty() {
                assert!(committed.renewal.is_none());
            }
            let state = io.external()?;
            assert_eq!(&state.dns, expected_dns);
            assert_eq!(
                state.orders.values().filter(|issued| **issued).count(),
                usize::from(issues_certificate)
            );
            // The one unavoidable ambiguity is losing newOrder's URL before
            // it reaches durable storage. The orphan order is never finalized.
            let expected_orders = if issues_certificate {
                1 + usize::from(fail_after == 1)
            } else {
                0
            };
            assert_eq!(state.orders.len(), expected_orders, "prefix {fail_after}");
            drop(state);
        }
        Ok(())
    }

    #[tokio::test]
    async fn registration_replays_every_effect_prefix()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let identity = NodeIdentity::generate()?;
        let old = previous(registration("node", &["old.example.com"], &identity)?);
        let desired = registration("node", &["a.example.com", "b.example.com"], &identity)?;
        let expected = desired
            .hostnames()
            .iter()
            .map(|name| (name.clone(), desired.tailscale_ip()))
            .collect();
        let mutation = PendingMutation::registration(
            desired,
            Some(&old),
            new_certificate_phase(Generation::MIN.saturating_add(7), None),
        );
        exercise_prefixes(&old, &mutation, &expected, 8, 11, true).await
    }

    #[tokio::test]
    async fn deregistration_replays_without_reissuing_or_deleting_released_names()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let identity = NodeIdentity::generate()?;
        let mut old = previous(registration(
            "node",
            &["old.example.com", "released.example.com"],
            &identity,
        )?);
        old.released_hostnames
            .insert("released.example.com".to_owned());
        let desired = registration("node", &[], &identity)?;
        let mutation = PendingMutation::registration(
            desired,
            Some(&old),
            Phase::Prepared {
                certificate: old.certificate.clone(),
                renewal: None,
            },
        );
        assert_eq!(
            mutation
                .affected_names()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["old.example.com"]
        );
        exercise_prefixes(&old, &mutation, &BTreeMap::new(), 7, 3, false).await
    }

    #[tokio::test]
    async fn renewal_replays_without_touching_dns()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let identity = NodeIdentity::generate()?;
        let old = previous(registration("node", &["old.example.com"], &identity)?);
        let expected = BTreeMap::from([(
            "old.example.com".to_owned(),
            old.registration.tailscale_ip(),
        )]);
        let mutation = PendingMutation::renewal(&old, Generation::MIN.saturating_add(7));
        exercise_prefixes(&old, &mutation, &expected, 8, 8, true).await
    }

    #[test]
    fn pending_reserves_new_and_removed_names_but_not_unrelated_nodes()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let identity = NodeIdentity::generate()?;
        let old = previous(registration("node", &["old.example.com"], &identity)?);
        let desired = registration("node", &["new.example.com"], &identity)?;
        let pending = PendingMutation::registration(
            desired,
            Some(&old),
            new_certificate_phase(Generation::MIN.saturating_add(7), None),
        );
        for name in ["old.example.com", "new.example.com"] {
            assert!(pending.conflicts(&registration("other", &[name], &identity)?));
        }
        assert!(pending.conflicts(&registration(
            "node",
            &["unrelated.example.com"],
            &identity
        )?));
        assert!(!pending.conflicts(&registration(
            "other",
            &["unrelated.example.com"],
            &identity
        )?));
        Ok(())
    }

    #[test]
    fn only_same_key_can_supersede_unpublished_intent()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let identity = NodeIdentity::generate()?;
        let initial = registration("node", &["first.example.com"], &identity)?;
        let changed = registration("node", &["second.example.com"], &identity)?;
        let other_key = NodeIdentity::generate()?;
        let impersonation = registration("node", &["second.example.com"], &other_key)?;
        let pending = PendingMutation::registration(
            initial.clone(),
            None,
            new_certificate_phase(Generation::MIN, None),
        );
        assert!(matches!(
            pending.admit_registration(&initial, None),
            Err(ControllerError::PendingMutation(_))
        ));
        assert!(matches!(
            pending.admit_registration(&changed, None),
            Ok(RegistrationAdmission::Supersede(_))
        ));
        assert!(matches!(
            pending.admit_registration(&impersonation, None),
            Err(ControllerError::NodeKeyMismatch(_))
        ));
        let old = previous(initial.clone());
        let prepared = PendingMutation::registration(
            initial,
            Some(&old),
            Phase::Prepared {
                certificate: old.certificate.clone(),
                renewal: None,
            },
        );
        assert!(matches!(
            prepared.admit_registration(&changed, Some(&old)),
            Err(ControllerError::PendingMutation(_))
        ));
        Ok(())
    }

    #[test]
    fn pending_renewal_serves_committed_generation_without_mutation()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let identity = NodeIdentity::generate()?;
        let current = previous(registration("node", &["name.example.com"], &identity)?);
        let pending = PendingMutation::renewal(&current, Generation::MIN.saturating_add(7));
        let mut desired = current.registration.clone();
        desired.set_installed_generation(None);
        let admission = pending.admit_registration(&desired, Some(&current))?;
        assert!(matches!(
            admission,
            RegistrationAdmission::Serve(RegistrationResponse::Install {
                certificate: CertificateBundle { generation, .. },
            }) if generation.get() == 7
        ));
        desired.set_installed_generation(Some(Generation::MIN.saturating_add(6)));
        let admission = pending.admit_registration(&desired, Some(&current))?;
        assert!(matches!(
            admission,
            RegistrationAdmission::Serve(RegistrationResponse::Unchanged)
        ));
        Ok(())
    }
}
