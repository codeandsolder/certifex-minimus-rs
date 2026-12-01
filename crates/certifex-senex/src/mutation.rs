//! Durable ordinary node mutations. The journal is authoritative until its
//! deletion is durable; the committed node snapshot may already have advanced.
use std::{collections::BTreeSet, future::Future, io, net::IpAddr, path::PathBuf};

use certifex_core::{CertificateBundle, NodeRegistration};
use serde::{Deserialize, Serialize};
use tokio::fs;
use tracing::{info, warn};

use super::{
    Controller, ControllerError, RENEWAL_FAILURE_BACKOFF_SECONDS, RenewalSchedule, StoredNode,
    durable_replace, encoded_node_id, unix_now,
};

const ATTEMPT_BACKOFF_SECONDS: i64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum MutationKind {
    Registration { remove_names: Vec<String> },
    Renewal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
enum Phase {
    NeedCertificate {
        generation: u64,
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
pub(super) struct PendingMutation {
    registration: NodeRegistration,
    kind: MutationKind,
    phase: Phase,
    retry_after: i64,
}

impl PendingMutation {
    pub(super) fn registration(
        registration: NodeRegistration,
        previous: Option<&StoredNode>,
        reused: Option<(CertificateBundle, Option<RenewalSchedule>)>,
    ) -> Result<Self, ControllerError> {
        let remove_names = previous
            .into_iter()
            .flat_map(|node| {
                node.registration
                    .hostnames
                    .iter()
                    .filter(|name| node.owns_hostname(name))
            })
            .filter(|name| !registration.hostnames.contains(name))
            .cloned()
            .collect();
        let phase = if let Some((certificate, renewal)) = reused {
            Phase::Prepared {
                certificate,
                renewal,
            }
        } else {
            new_certificate_phase(
                previous,
                previous.and_then(|node| super::replacement_chain(node, &registration)),
            )?
        };
        Ok(Self {
            registration,
            kind: MutationKind::Registration { remove_names },
            phase,
            retry_after: 0,
        })
    }

    pub(super) fn renewal(previous: &StoredNode) -> Result<Self, ControllerError> {
        Ok(Self {
            registration: previous.registration.clone(),
            kind: MutationKind::Renewal,
            phase: new_certificate_phase(
                Some(previous),
                Some(&previous.certificate.certificate_chain_pem),
            )?,
            retry_after: 0,
        })
    }

    fn node_id(&self) -> &str {
        &self.registration.node_id
    }

    fn affected_names(&self) -> impl Iterator<Item = &String> {
        let removed = match &self.kind {
            MutationKind::Registration { remove_names } => remove_names.as_slice(),
            MutationKind::Renewal => &[],
        };
        self.registration.hostnames.iter().chain(removed)
    }

    fn valid(&self) -> bool {
        if self.registration.validate().is_err() {
            return false;
        }
        let certificate = match &self.phase {
            Phase::NeedCertificate { generation, .. } => {
                return *generation > 0 && !self.registration.hostnames.is_empty();
            }
            Phase::Issued { certificate } | Phase::Prepared { certificate, .. } => certificate,
        };
        certificate.generation > 0
            && (certificate.hostnames == self.registration.hostnames
                || self.registration.hostnames.is_empty()
                    && matches!(&self.phase, Phase::Prepared { renewal: None, .. }))
    }

    fn conflicts(&self, registration: &NodeRegistration) -> bool {
        self.node_id() == registration.node_id
            || self
                .affected_names()
                .any(|name| registration.hostnames.contains(name))
    }
}

fn new_certificate_phase(
    previous: Option<&StoredNode>,
    replacement: Option<&str>,
) -> Result<Phase, ControllerError> {
    let generation = previous
        .map_or(Some(1), |node| node.certificate.generation.checked_add(1))
        .ok_or(ControllerError::GenerationExhausted)?;
    Ok(Phase::NeedCertificate {
        generation,
        replacement_chain: replacement.map(str::to_owned),
        order_url: None,
    })
}

// External effects are deliberately small and replayable. This boundary also
// lets tests inject crashes after any successfully executed effect.
trait MutationIo: Sync {
    fn save(
        &self,
        mutation: &PendingMutation,
    ) -> impl Future<Output = Result<(), ControllerError>> + Send;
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

async fn advance(
    io: &impl MutationIo,
    mutation: &mut PendingMutation,
) -> Result<(), ControllerError> {
    // Each phase transition is persisted before any effect belonging to the
    // next phase. An error is never interpreted as an absent journal.
    if let Phase::NeedCertificate {
        replacement_chain,
        order_url,
        ..
    } = &mut mutation.phase
    {
        if order_url.is_none() {
            let url = io
                .begin_order(&mutation.registration, replacement_chain.as_deref())
                .await?;
            *order_url = Some(url);
            io.save(mutation).await?;
        }
        let Phase::NeedCertificate {
            generation,
            order_url: Some(url),
            ..
        } = &mutation.phase
        else {
            return Err(ControllerError::InvalidMutation(
                mutation.node_id().to_owned(),
            ));
        };
        let chain = match io.finish_order(&mutation.registration, url).await {
            Ok(chain) => chain,
            Err(error) => {
                if matches!(&error, ControllerError::Acme(error) if error.order_unusable()) {
                    if let Phase::NeedCertificate { order_url, .. } = &mut mutation.phase {
                        *order_url = None;
                    }
                    io.save(mutation).await?;
                }
                return Err(error);
            }
        };
        mutation.phase = Phase::Issued {
            certificate: CertificateBundle {
                generation: *generation,
                hostnames: mutation.registration.hostnames.clone(),
                certificate_chain_pem: chain,
            },
        };
        io.save(mutation).await?;
    }
    if let Phase::Issued { certificate } = &mutation.phase {
        let renewal = io.renewal_schedule(certificate).await?;
        mutation.phase = Phase::Prepared {
            certificate: certificate.clone(),
            renewal: Some(renewal),
        };
        io.save(mutation).await?;
    }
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
        for name in &mutation.registration.hostnames {
            io.ensure_a(name, mutation.registration.tailscale_ip)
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

impl Controller {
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

    pub(super) async fn pending_registration_response(
        &self,
        registration: &NodeRegistration,
    ) -> Result<Option<certifex_core::RegistrationResponse>, ControllerError> {
        for mutation in self.pending_mutations().await? {
            if !mutation.conflicts(registration) {
                continue;
            }
            if matches!(mutation.kind, MutationKind::Renewal)
                && mutation.node_id() == registration.node_id
            {
                let nodes = self.nodes.read().await;
                if let Some(node) = nodes.get(&registration.node_id)
                    && node.registration.hostnames == registration.hostnames
                    && node.registration.tailscale_ip == registration.tailscale_ip
                    && super::same_csr_public_key(
                        &node.registration.csr_pem,
                        &registration.csr_pem,
                    )?
                {
                    return Ok(Some(certifex_core::RegistrationResponse {
                        certificate: (registration.installed_generation
                            != Some(node.certificate.generation))
                        .then(|| node.certificate.clone()),
                        handoff_activation: None,
                    }));
                }
            }
            return Err(ControllerError::PendingMutation(
                mutation.node_id().to_owned(),
            ));
        }
        Ok(None)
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
                if matches!(error, ControllerError::Acme(_)) {
                    let path = self.mutation_path(mutation.node_id());
                    let mut durable: PendingMutation =
                        serde_json::from_slice(&fs::read(path).await?)?;
                    durable.retry_after =
                        unix_now().saturating_add(RENEWAL_FAILURE_BACKOFF_SECONDS);
                    self.save(&durable).await?;
                }
                Err(error)
            }
        }
    }

    pub(super) async fn recover_pending_mutations(&self) -> Result<(), ControllerError> {
        for mutation in self.pending_mutations().await? {
            if mutation.retry_after > unix_now() {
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
        self.recover_pending_mutations().await
    }
}

impl MutationIo for Controller {
    async fn save(&self, mutation: &PendingMutation) -> Result<(), ControllerError> {
        durable_replace(
            &self.mutation_path(mutation.node_id()),
            &serde_json::to_vec_pretty(mutation)?,
        )
        .await?;
        Ok(())
    }

    async fn begin_order(
        &self,
        registration: &NodeRegistration,
        replacement: Option<&str>,
    ) -> Result<String, ControllerError> {
        let order = self.issuer.begin_order(registration, replacement).await?;
        Ok(order.url().to_owned())
    }

    async fn finish_order(
        &self,
        registration: &NodeRegistration,
        url: &str,
    ) -> Result<String, ControllerError> {
        let mut order = self.issuer.resume_order(url).await?;
        Ok(self.issuer.finish_order(registration, &mut order).await?)
    }

    async fn renewal_schedule(
        &self,
        certificate: &CertificateBundle,
    ) -> Result<RenewalSchedule, ControllerError> {
        Ok(self
            .issuer
            .renewal_schedule(&certificate.certificate_chain_pem, None)
            .await?)
    }

    async fn ensure_a(&self, name: &str, ip: IpAddr) -> Result<(), ControllerError> {
        Ok(self.cloudflare.ensure_a(name, ip).await?)
    }

    async fn delete_a(&self, name: &str) -> Result<(), ControllerError> {
        Ok(self.cloudflare.delete_owned_a(name).await?)
    }

    async fn publish(&self, node: StoredNode) -> Result<(), ControllerError> {
        let node_id = node.registration.node_id.clone();
        let generation = node.certificate.generation;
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
            .is_none_or(|old| old.certificate.generation != generation)
        {
            self.telemetry.certificate_issued();
        }
        info!(%node_id, generation, "committed durable node mutation");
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
        mem::DropGuard,
        path::Path,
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

    impl MutationIo for FaultIo {
        async fn save(&self, mutation: &PendingMutation) -> Result<(), ControllerError> {
            durable_replace(&self.journal(), &serde_json::to_vec(mutation)?).await?;
            self.checkpoint()
        }

        async fn begin_order(
            &self,
            _registration: &NodeRegistration,
            _replacement: Option<&str>,
        ) -> Result<String, ControllerError> {
            let mut state = self.external()?;
            let url = format!("order-{}", state.orders.len() + 1);
            state.orders.insert(url.clone(), false);
            drop(state);
            self.checkpoint()?;
            Ok(url)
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
    ) -> Result<NodeRegistration, certifex_core::IdentityError> {
        let hostnames = names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>();
        let csr_pem = identity.csr_pem(&hostnames)?;
        Ok(NodeRegistration {
            node_id: node_id.to_owned(),
            tailscale_ip: IpAddr::from([100, 64, 0, 1]),
            hostnames,
            csr_pem,
            installed_generation: Some(7),
        })
    }

    fn previous(registration: NodeRegistration) -> StoredNode {
        StoredNode {
            certificate: CertificateBundle {
                generation: 7,
                hostnames: registration.hostnames.clone(),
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
            let directory = std::env::temp_dir().join(format!(
                "certifex-mutation-prefix-{:016x}",
                fastrand::u64(..)
            ));
            fs::create_dir(&directory).await?;
            let cleanup = DropGuard::new(directory, |path: PathBuf| {
                let _ = std::fs::remove_dir_all(path);
            });
            let io = FaultIo {
                directory: Path::new(&*cleanup).to_owned(),
                state: Mutex::new(ExternalState {
                    dns: old
                        .registration
                        .hostnames
                        .iter()
                        .filter(|name| old.owns_hostname(name))
                        .map(|name| (name.clone(), old.registration.tailscale_ip))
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
            assert_eq!(committed.certificate.generation, expected_generation);
            assert_eq!(
                committed.registration.hostnames,
                mutation.registration.hostnames
            );
            assert!(committed.released_hostnames.is_empty());
            if committed.registration.hostnames.is_empty() {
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
            .hostnames
            .iter()
            .map(|name| (name.clone(), desired.tailscale_ip))
            .collect();
        let mutation = PendingMutation::registration(desired, Some(&old), None)?;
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
            Some((old.certificate.clone(), None)),
        )?;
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
        let expected =
            BTreeMap::from([("old.example.com".to_owned(), old.registration.tailscale_ip)]);
        let mutation = PendingMutation::renewal(&old)?;
        exercise_prefixes(&old, &mutation, &expected, 8, 8, true).await
    }

    #[test]
    fn pending_reserves_new_and_removed_names_but_not_unrelated_nodes()
    -> Result<(), Box<dyn std::error::Error>> {
        let identity = NodeIdentity::generate()?;
        let old = previous(registration("node", &["old.example.com"], &identity)?);
        let desired = registration("node", &["new.example.com"], &identity)?;
        let pending = PendingMutation::registration(desired, Some(&old), None)?;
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
}
