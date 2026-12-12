use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, State},
    http::StatusCode,
    routing::post,
};
use certifex_core::{
    HandoffActivationRequest, HandoffActivationResponse, HandoffApproval, HandoffApprovalResponse,
    HandoffOfferResponse, NodeRegistration, RegistrationResponse,
};
use serde::{Deserialize, Serialize};
use tokio::fs;
use tracing::{info, warn};

use crate::{
    acme::RenewalSchedule,
    mutation::{
        CertificateIo, CertificateJournal, Phase, advance_certificate, new_certificate_phase,
    },
};

use super::{
    AppState, Controller, ControllerError, StoredNode, complete_mutation, durable_replace, unix_now,
};

const HANDOFF_OFFER_TTL_SECONDS: i64 = 7 * 24 * 60 * 60;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredHandoff {
    id: String,
    target: NodeRegistration,
    sources: BTreeMap<String, Vec<String>>,
    phase: HandoffPhase,
    updated_at: i64,
}

/// Approval progress, a reserved target, a prepared certificate and an
/// irrevocable commit are distinct persisted states. Issuance records the
/// resumable ACME order before a certificate can be offered for activation.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum HandoffPhase {
    AwaitingApprovals {
        approvals: BTreeSet<String>,
    },
    Approved,
    Issuing {
        issuance: Phase,
    },
    Prepared {
        bundle: PreparedHandoff,
    },
    Committing {
        bundle: PreparedHandoff,
        remove_names: Vec<String>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PreparedHandoff {
    certificate: certifex_core::CertificateBundle,
    renewal: Option<RenewalSchedule>,
}

impl StoredHandoff {
    const fn ready(&self) -> bool {
        !matches!(self.phase, HandoffPhase::AwaitingApprovals { .. })
    }

    fn approved_by(&self, source: &str) -> bool {
        match &self.phase {
            HandoffPhase::AwaitingApprovals { approvals } => approvals.contains(source),
            _ => self.sources.contains_key(source),
        }
    }

    fn approve(&mut self, source: &str) {
        if let HandoffPhase::AwaitingApprovals { approvals } = &mut self.phase {
            approvals.insert(source.to_owned());
            if self.sources.keys().all(|source| approvals.contains(source)) {
                self.phase = HandoffPhase::Approved;
            }
        }
    }

    const fn prepared(&self) -> Option<&PreparedHandoff> {
        match &self.phase {
            HandoffPhase::Prepared { bundle } | HandoffPhase::Committing { bundle, .. } => {
                Some(bundle)
            }
            HandoffPhase::AwaitingApprovals { .. }
            | HandoffPhase::Approved
            | HandoffPhase::Issuing { .. } => None,
        }
    }

    const fn committing(&self) -> bool {
        matches!(self.phase, HandoffPhase::Committing { .. })
    }

    const fn expired(&self, now: i64) -> bool {
        !self.committing() && self.updated_at.saturating_add(HANDOFF_OFFER_TTL_SECONDS) < now
    }

    fn validate(&self) -> bool {
        if self.sources.is_empty() || self.sources.contains_key(self.target.node_id()) {
            return false;
        }
        let mut moved = BTreeSet::new();
        if self.sources.values().any(|names| {
            names.is_empty()
                || names
                    .iter()
                    .any(|name| !self.target.hostnames().contains(name) || !moved.insert(name))
        }) {
            return false;
        }
        if let HandoffPhase::Committing { remove_names, .. } = &self.phase
            && (remove_names
                .iter()
                .any(|name| self.target.hostnames().contains(name))
                || certifex_core::HostnameSet::try_from(remove_names.clone()).is_err())
        {
            return false;
        }
        match &self.phase {
            HandoffPhase::AwaitingApprovals { approvals } => {
                approvals.len() < self.sources.len()
                    && approvals
                        .iter()
                        .all(|source| self.sources.contains_key(source))
            }
            HandoffPhase::Approved => true,
            HandoffPhase::Issuing { issuance } => match issuance {
                Phase::NeedCertificate { .. } => !self.target.hostnames().is_empty(),
                Phase::Issued { certificate } | Phase::Prepared { certificate, .. } => {
                    certificate.hostnames == self.target.hostnames()
                }
            },
            HandoffPhase::Prepared { bundle } | HandoffPhase::Committing { bundle, .. } => {
                bundle.certificate.hostnames == self.target.hostnames()
            }
        }
    }

    fn validate_activation(
        &self,
        activation: &HandoffActivationRequest,
    ) -> Result<(), ControllerError> {
        let certificate = &self
            .prepared()
            .ok_or_else(|| ControllerError::HandoffNotPrepared(self.id.clone()))?
            .certificate;
        if certificate.generation != activation.generation {
            return Err(ControllerError::HandoffActivationGenerationMismatch {
                offer_id: self.id.clone(),
                expected: certificate.generation,
                actual: activation.generation,
            });
        }
        if certificate.chain_sha256() != activation.certificate_sha256 {
            return Err(ControllerError::HandoffActivationCertificateMismatch(
                self.id.clone(),
            ));
        }
        Ok(())
    }

    fn moved_hostnames(&self) -> Vec<String> {
        self.sources
            .values()
            .flatten()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    fn response(&self) -> HandoffOfferResponse {
        HandoffOfferResponse {
            offer_id: self.id.clone(),
            target_node_id: self.target.node_id().to_owned(),
            source_node_ids: self.sources.keys().cloned().collect(),
            hostnames: self.moved_hostnames(),
        }
    }
}

trait HandoffIssuanceIo: CertificateIo {
    fn save_handoff(
        &self,
        handoff: &StoredHandoff,
    ) -> impl std::future::Future<Output = Result<(), ControllerError>> + Send;
}

impl<I: HandoffIssuanceIo> CertificateJournal<I> for StoredHandoff {
    fn registration(&self) -> &NodeRegistration {
        &self.target
    }

    fn phase(&self) -> Result<&Phase, ControllerError> {
        match &self.phase {
            HandoffPhase::Issuing { issuance } => Ok(issuance),
            _ => Err(ControllerError::InvalidHandoff(self.id.clone())),
        }
    }

    fn phase_mut(&mut self) -> Result<&mut Phase, ControllerError> {
        match &mut self.phase {
            HandoffPhase::Issuing { issuance } => Ok(issuance),
            _ => Err(ControllerError::InvalidHandoff(self.id.clone())),
        }
    }

    async fn save(&self, io: &I) -> Result<(), ControllerError> {
        io.save_handoff(self).await
    }
}

impl<D: super::DnsProvider, A: super::CertificateAuthority> HandoffIssuanceIo for Controller<D, A> {
    async fn save_handoff(&self, handoff: &StoredHandoff) -> Result<(), ControllerError> {
        self.persist_handoff(handoff).await?;
        self.handoffs
            .write()
            .await
            .insert(handoff.id.clone(), handoff.clone());
        Ok(())
    }
}

async fn prepare_certificate<I: HandoffIssuanceIo>(
    io: &I,
    handoff: &mut StoredHandoff,
) -> Result<(), ControllerError> {
    advance_certificate(io, handoff).await?;
    // Only the durable prepared phase may be returned to the destination.
    let HandoffPhase::Issuing {
        issuance: Phase::Prepared {
            certificate,
            renewal,
        },
    } = &handoff.phase
    else {
        return Err(ControllerError::InvalidHandoff(handoff.id.clone()));
    };
    handoff.phase = HandoffPhase::Prepared {
        bundle: PreparedHandoff {
            certificate: certificate.clone(),
            renewal: renewal.clone(),
        },
    };
    handoff.updated_at = unix_now();
    handoff.save(io).await
}

pub async fn load_handoffs(
    directory: &Path,
) -> Result<BTreeMap<String, StoredHandoff>, ControllerError> {
    fs::create_dir_all(directory).await?;
    // Settle an ambiguous previous rename/unlink before reading the journal.
    fs::File::open(directory).await?.sync_all().await?;
    let now = unix_now();
    let mut removed = false;
    let mut result = BTreeMap::new();
    let mut entries = fs::read_dir(directory).await?;
    while let Some(entry) = entries.next_entry().await? {
        if entry.path().extension().and_then(|value| value.to_str()) != Some("json") {
            continue;
        }
        let handoff = serde_json::from_slice::<StoredHandoff>(&fs::read(entry.path()).await?)?;
        if !handoff.validate()
            || entry.file_name() != std::ffi::OsStr::new(&format!("{}.json", handoff.id))
        {
            return Err(ControllerError::InvalidHandoff(handoff.id));
        }
        if handoff.expired(now) {
            fs::remove_file(entry.path()).await?;
            removed = true;
            continue;
        }
        result.insert(handoff.id.clone(), handoff);
    }
    if removed {
        fs::File::open(directory).await?.sync_all().await?;
    }
    Ok(result)
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/handoff/offer", post(handle::<NodeRegistration>))
        .route("/v1/handoff/approve", post(handle::<HandoffApproval>))
        .route(
            "/v1/handoff/activate",
            post(handle::<HandoffActivationRequest>),
        )
        .layer(DefaultBodyLimit::max(super::MAX_REGISTRATION_BODY_BYTES))
}

// A single admission boundary covers all handoff commands. Commands only
// provide their identity, optional offer ID and the typed controller operation.
trait HandoffCommand: serde::de::DeserializeOwned + Send + 'static {
    type Response: Serialize + Send + 'static;

    fn claimed_ip(&self) -> std::net::IpAddr;
    fn offer_id(&self) -> Option<&str>;
    fn execute(
        self,
        controller: &Controller,
    ) -> impl std::future::Future<Output = Result<Self::Response, ControllerError>> + Send;
}

impl HandoffCommand for NodeRegistration {
    type Response = HandoffOfferResponse;
    fn claimed_ip(&self) -> std::net::IpAddr {
        self.tailscale_ip()
    }
    fn offer_id(&self) -> Option<&str> {
        None
    }
    async fn execute(self, controller: &Controller) -> Result<Self::Response, ControllerError> {
        controller.offer_handoff(self).await
    }
}

impl HandoffCommand for HandoffApproval {
    type Response = HandoffApprovalResponse;
    fn claimed_ip(&self) -> std::net::IpAddr {
        self.source.tailscale_ip()
    }
    fn offer_id(&self) -> Option<&str> {
        Some(&self.offer_id)
    }
    async fn execute(self, controller: &Controller) -> Result<Self::Response, ControllerError> {
        controller.approve_handoff(&self).await
    }
}

impl HandoffCommand for HandoffActivationRequest {
    type Response = HandoffActivationResponse;
    fn claimed_ip(&self) -> std::net::IpAddr {
        self.tailscale_ip.ip_addr()
    }
    fn offer_id(&self) -> Option<&str> {
        Some(&self.offer_id)
    }
    async fn execute(self, controller: &Controller) -> Result<Self::Response, ControllerError> {
        controller.activate_handoff(&self).await
    }
}

async fn handle<C: HandoffCommand>(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(command): Json<C>,
) -> Result<Json<C::Response>, (StatusCode, String)> {
    if command.offer_id().is_some_and(|id| id.trim().is_empty()) {
        return Err((StatusCode::BAD_REQUEST, "offer_id is required".to_owned()));
    }
    check_peer(peer.ip(), command.claimed_ip())?;
    let controller = Arc::clone(&state.controller);
    complete_mutation(&state.controller.reconcile, async move {
        command.execute(&controller).await
    })
    .await
    .map(Json)
    .map_err(|error| controller_status(&error))
}

fn check_peer(
    peer: std::net::IpAddr,
    claimed: std::net::IpAddr,
) -> Result<(), (StatusCode, String)> {
    if !peer.is_loopback() && peer != claimed {
        return Err((
            StatusCode::FORBIDDEN,
            format!("handoff source {peer} does not match claimed Tailscale address {claimed}"),
        ));
    }
    Ok(())
}

fn controller_status(error: &ControllerError) -> (StatusCode, String) {
    let status = error.status();
    if status.is_server_error() {
        warn!(%error, "hostname handoff operation failed");
    }
    (status, error.to_string())
}

impl<D: super::DnsProvider, A: super::CertificateAuthority> Controller<D, A> {
    pub(super) async fn offer_handoff(
        &self,
        mut registration: NodeRegistration,
    ) -> Result<HandoffOfferResponse, ControllerError> {
        self.recover_before_mutation().await?;
        self.reject_pending_mutations(&registration).await?;
        self.validate_registration_scope(&registration).await?;
        self.prune_expired_handoffs().await?;
        self.reject_reserved_names(&registration).await?;
        let sources = self.active_conflicts(&registration).await;
        if sources.is_empty() {
            return Err(ControllerError::HandoffNotNeeded);
        }
        registration.set_installed_generation(None);

        let mut superseded = Vec::new();
        {
            let handoffs = self.handoffs.read().await;
            for handoff in handoffs.values() {
                if !handoff_target_matches(handoff, &registration) {
                    continue;
                }
                if handoff.sources == sources || handoff.ready() {
                    return Ok(handoff.response());
                }
                superseded.push(handoff.id.clone());
            }
        }
        for id in &superseded {
            self.delete_handoff(id).await?;
        }
        if !superseded.is_empty() {
            let mut handoffs = self.handoffs.write().await;
            for id in superseded {
                handoffs.remove(&id);
            }
        }

        let now = unix_now();
        let id = loop {
            let candidate = format!("{:016x}{:016x}", fastrand::u64(..), fastrand::u64(..));
            if !self.handoffs.read().await.contains_key(&candidate) {
                break candidate;
            }
        };
        let handoff = StoredHandoff {
            id: id.clone(),
            target: registration,
            sources,
            phase: HandoffPhase::AwaitingApprovals {
                approvals: BTreeSet::new(),
            },
            updated_at: now,
        };
        self.persist_handoff(&handoff).await?;
        self.handoffs
            .write()
            .await
            .insert(id.clone(), handoff.clone());
        info!(
            offer_id = %id,
            target_node_id = %handoff.target.node_id(),
            sources = handoff.sources.len(),
            names = handoff.moved_hostnames().len(),
            "created hostname handoff offer"
        );
        Ok(handoff.response())
    }

    pub(super) async fn approve_handoff(
        &self,
        approval: &HandoffApproval,
    ) -> Result<HandoffApprovalResponse, ControllerError> {
        self.recover_before_mutation().await?;
        self.reject_pending_mutations(&approval.source).await?;
        self.prune_expired_handoffs().await?;
        let mut handoff = self
            .handoffs
            .read()
            .await
            .get(&approval.offer_id)
            .cloned()
            .ok_or_else(|| ControllerError::HandoffNotFound(approval.offer_id.clone()))?;
        if handoff.expired(unix_now()) {
            self.delete_handoff(&handoff.id).await?;
            self.handoffs.write().await.remove(&handoff.id);
            return Err(ControllerError::HandoffNotFound(approval.offer_id.clone()));
        }
        self.reject_pending_mutations(&handoff.target).await?;
        self.validate_registration_scope(&approval.source).await?;
        let source_id = approval.source.node_id();
        self.validate_approval_source(&handoff, &approval.source)
            .await?;
        handoff.approve(source_id);
        if handoff.ready() {
            let previous = self
                .nodes
                .read()
                .await
                .get(handoff.target.node_id())
                .cloned();
            self.guard_source_relinquish(&handoff.target, previous.as_ref())
                .await?;
            let current_sources = self.active_conflicts(&handoff.target).await;
            if current_sources != handoff.sources {
                return Err(ControllerError::HandoffSourcesChanged(handoff.id));
            }
            self.ensure_handoff_reservation_available(&handoff).await?;
        }
        handoff.updated_at = unix_now();
        self.persist_handoff(&handoff).await?;
        self.handoffs
            .write()
            .await
            .insert(handoff.id.clone(), handoff.clone());
        let remaining_node_ids = handoff
            .sources
            .keys()
            .filter(|source| !handoff.approved_by(source))
            .cloned()
            .collect::<Vec<_>>();
        let ready = remaining_node_ids.is_empty();
        info!(
            offer_id = %handoff.id,
            source_node_id = %source_id,
            ready,
            "approved hostname handoff"
        );
        Ok(HandoffApprovalResponse {
            offer_id: handoff.id,
            ready,
            remaining_node_ids,
        })
    }

    async fn validate_approval_source(
        &self,
        handoff: &StoredHandoff,
        registration: &NodeRegistration,
    ) -> Result<(), ControllerError> {
        let source_id = registration.node_id();
        let names = handoff
            .sources
            .get(source_id)
            .ok_or_else(|| ControllerError::HandoffApprovalNotSource(source_id.to_owned()))?;
        let source = self
            .nodes
            .read()
            .await
            .get(source_id)
            .cloned()
            .ok_or_else(|| ControllerError::HandoffApprovalNotSource(source_id.to_owned()))?;
        if source.registration.tailscale_ip() != registration.tailscale_ip() {
            return Err(ControllerError::HandoffApprovalAddressMismatch {
                node_id: source_id.to_owned(),
                expected: source.registration.tailscale_ip(),
                actual: registration.tailscale_ip(),
            });
        }
        for name in names {
            if !source.owns_hostname(name) || !registration.hostnames().contains(name) {
                return Err(ControllerError::HandoffOwnershipChanged(name.clone()));
            }
        }
        if let Some(name) = registration
            .hostnames()
            .iter()
            .filter(|name| handoff.target.hostnames().contains(name))
            .find(|name| !names.contains(name))
        {
            return Err(ControllerError::HandoffReserved {
                name: name.clone(),
                node_id: handoff.target.node_id().to_owned(),
            });
        }

        // An already reserved destination may still approve another handoff,
        // but cannot promise to serve names it is about to relinquish.
        {
            let handoffs = self.handoffs.read().await;
            if handoffs.values().any(|pending| {
                pending.ready()
                    && !pending.expired(unix_now())
                    && pending.target.node_id() == source_id
                    && names
                        .iter()
                        .any(|name| !pending.target.hostnames().contains(name))
            }) {
                return Err(ControllerError::HandoffTargetBusy(source_id.to_owned()));
            }
        }
        Ok(())
    }

    pub(super) async fn reconcile_handoff(
        &self,
        registration: &NodeRegistration,
    ) -> Result<Option<RegistrationResponse>, ControllerError> {
        let mut matching = None;
        {
            let handoffs = self.handoffs.read().await;
            for handoff in handoffs.values() {
                if handoff_target_matches(handoff, registration) {
                    matching = Some(handoff.clone());
                    break;
                }
            }
        }
        let Some(mut handoff) = matching else {
            return Ok(None);
        };
        if handoff.expired(unix_now()) {
            self.delete_handoff(&handoff.id).await?;
            self.handoffs.write().await.remove(&handoff.id);
            return Ok(None);
        }
        let missing = handoff
            .sources
            .keys()
            .filter(|source| !handoff.approved_by(source))
            .cloned()
            .collect::<Vec<_>>();
        if !missing.is_empty() {
            return Err(ControllerError::HandoffAwaitingApproval {
                offer_id: handoff.id,
                node_ids: missing,
            });
        }

        if matches!(handoff.phase, HandoffPhase::Approved) {
            self.validate_handoff_sources(&handoff).await?;
            let previous = self.nodes.read().await.get(registration.node_id()).cloned();
            let issuance = if let Some(previous) = &previous
                && previous.certificate.hostnames == registration.hostnames()
                && previous.registration.same_key(registration)
            {
                Phase::Prepared {
                    certificate: previous.certificate.clone(),
                    renewal: previous.renewal.clone(),
                }
            } else {
                new_certificate_phase(
                    previous.as_ref(),
                    previous
                        .as_ref()
                        .and_then(|node| super::replacement_chain(node, registration)),
                )?
            };
            handoff.phase = HandoffPhase::Issuing { issuance };
            handoff.save(self).await?;
        }
        if matches!(handoff.phase, HandoffPhase::Issuing { .. }) {
            self.validate_handoff_sources(&handoff).await?;
            prepare_certificate(self, &mut handoff).await?;
            let certificate = &handoff
                .prepared()
                .ok_or_else(|| ControllerError::InvalidHandoff(handoff.id.clone()))?
                .certificate;
            if self
                .nodes
                .read()
                .await
                .get(registration.node_id())
                .is_none_or(|previous| previous.certificate.generation != certificate.generation)
            {
                self.telemetry.certificate_issued();
            }
        }

        let prepared = handoff
            .prepared()
            .ok_or_else(|| ControllerError::HandoffNotFound(handoff.id.clone()))?;
        Ok(Some(RegistrationResponse::ActivateHandoff {
            certificate: prepared.certificate.clone(),
            offer_id: handoff.id,
        }))
    }

    pub(super) async fn activate_handoff(
        &self,
        activation: &HandoffActivationRequest,
    ) -> Result<HandoffActivationResponse, ControllerError> {
        self.recover_committing_handoffs(Some(&activation.offer_id))
            .await?;
        self.recover_pending_mutations(unix_now()).await?;
        let handoff = self
            .handoffs
            .read()
            .await
            .get(&activation.offer_id)
            .cloned()
            .ok_or_else(|| ControllerError::HandoffNotFound(activation.offer_id.clone()))?;
        self.reject_pending_mutations(&handoff.target).await?;
        if handoff.expired(unix_now()) {
            self.delete_handoff(&handoff.id).await?;
            self.handoffs.write().await.remove(&handoff.id);
            return Err(ControllerError::HandoffNotFound(
                activation.offer_id.clone(),
            ));
        }
        if handoff.target.node_id() != activation.node_id.as_str()
            || handoff.target.tailscale_ip() != activation.tailscale_ip.ip_addr()
        {
            return Err(ControllerError::HandoffActivationTargetMismatch {
                offer_id: handoff.id,
                node_id: activation.node_id.as_str().to_owned(),
            });
        }
        handoff.validate_activation(activation)?;

        let mut handoff = handoff;
        if let HandoffPhase::Prepared { bundle } = &handoff.phase {
            let previous = self
                .nodes
                .read()
                .await
                .get(handoff.target.node_id())
                .cloned();
            self.guard_source_relinquish(&handoff.target, previous.as_ref())
                .await?;
            // Once the target node snapshot is replaced, the old owned names
            // cannot be reconstructed. Record the complete removal set before
            // any node or DNS effect, and replay it unchanged.
            let remove_names = previous
                .as_ref()
                .map_or_else(Vec::new, |node| node.dropped_owned_names(&handoff.target));
            handoff.phase = HandoffPhase::Committing {
                bundle: bundle.clone(),
                remove_names,
            };
            handoff.updated_at = unix_now();
            self.persist_handoff(&handoff).await?;
            self.handoffs
                .write()
                .await
                .insert(handoff.id.clone(), handoff.clone());
        }
        self.commit_handoff(&handoff).await?;
        Ok(HandoffActivationResponse {
            offer_id: activation.offer_id.clone(),
        })
    }

    pub(super) async fn reject_hostname_conflicts(
        &self,
        registration: &NodeRegistration,
    ) -> Result<(), ControllerError> {
        self.reject_reserved_names(registration).await?;
        let conflicts = self.active_conflicts(registration).await;
        if let Some((node_id, names)) = conflicts.into_iter().next()
            && let Some(name) = names.into_iter().next()
        {
            return Err(ControllerError::NameCollision { name, node_id });
        }
        Ok(())
    }

    pub(super) async fn has_ready_handoff_target(&self, node_id: &str) -> bool {
        let now = unix_now();
        self.handoffs.read().await.values().any(|handoff| {
            handoff.target.node_id() == node_id && handoff.ready() && !handoff.expired(now)
        })
    }

    pub(super) async fn guard_source_relinquish(
        &self,
        registration: &NodeRegistration,
        previous: Option<&StoredNode>,
    ) -> Result<(), ControllerError> {
        let Some(previous) = previous else {
            return Ok(());
        };
        let handoffs = self.handoffs.read().await;
        let now = unix_now();
        for handoff in handoffs.values() {
            if handoff.expired(now) || !handoff.approved_by(registration.node_id()) {
                continue;
            }
            let Some(names) = handoff.sources.get(registration.node_id()) else {
                continue;
            };
            for name in names {
                if previous.owns_hostname(name) && !registration.hostnames().contains(name) {
                    return Err(ControllerError::HandoffSourceMustKeepServing {
                        offer_id: handoff.id.clone(),
                        name: name.clone(),
                    });
                }
            }
        }
        drop(handoffs);
        Ok(())
    }

    async fn active_conflicts(
        &self,
        registration: &NodeRegistration,
    ) -> BTreeMap<String, Vec<String>> {
        let nodes = self.nodes.read().await;
        let mut conflicts = BTreeMap::<String, Vec<String>>::new();
        for (node_id, node) in nodes.iter() {
            if node_id.as_str() == registration.node_id() {
                continue;
            }
            for name in registration.hostnames() {
                if node.owns_hostname(name) {
                    conflicts
                        .entry(node_id.clone())
                        .or_default()
                        .push(name.clone());
                }
            }
        }
        drop(nodes);
        conflicts
    }

    async fn reject_reserved_names(
        &self,
        registration: &NodeRegistration,
    ) -> Result<(), ControllerError> {
        let handoffs = self.handoffs.read().await;
        let now = unix_now();
        for handoff in handoffs.values() {
            if handoff.expired(now)
                || !handoff.ready()
                || handoff.target.node_id() == registration.node_id()
            {
                continue;
            }
            if handoff
                .sources
                .get(registration.node_id())
                .is_some_and(|names| {
                    names
                        .iter()
                        .all(|name| registration.hostnames().contains(name))
                        && registration
                            .hostnames()
                            .iter()
                            .filter(|name| handoff.target.hostnames().contains(name))
                            .all(|name| names.contains(name))
                })
            {
                continue;
            }
            if let Some(name) = registration
                .hostnames()
                .iter()
                .find(|name| handoff.target.hostnames().contains(name))
            {
                return Err(ControllerError::HandoffReserved {
                    name: name.clone(),
                    node_id: handoff.target.node_id().to_owned(),
                });
            }
        }
        drop(handoffs);
        Ok(())
    }

    async fn validate_handoff_sources(
        &self,
        handoff: &StoredHandoff,
    ) -> Result<(), ControllerError> {
        let nodes = self.nodes.read().await;
        let result = validate_sources(handoff, &nodes);
        drop(nodes);
        result
    }

    async fn ensure_handoff_reservation_available(
        &self,
        candidate: &StoredHandoff,
    ) -> Result<(), ControllerError> {
        let handoffs = self.handoffs.read().await;
        let now = unix_now();
        if handoffs.values().any(|existing| {
            existing.id != candidate.id
                && existing.target.node_id() == candidate.target.node_id()
                && existing.ready()
                && !existing.expired(now)
        }) {
            return Err(ControllerError::HandoffTargetBusy(
                candidate.target.node_id().to_owned(),
            ));
        }
        if let Some((name, node_id)) = conflicting_ready_handoff(&handoffs, candidate, now) {
            return Err(ControllerError::HandoffReserved { name, node_id });
        }
        drop(handoffs);
        Ok(())
    }

    // The durable committing marker is written only after explicit activation.
    // Finish such operations even if the destination never sends another request.
    // The caller holds the global mutation lock throughout recovery.
    pub(super) async fn recover_committing_handoffs(
        &self,
        except: Option<&str>,
    ) -> Result<(), ControllerError> {
        // The disk journal is authoritative even when a request was cancelled
        // after rename but before the in-memory state was published.
        let reloaded = load_handoffs(&self.handoffs_dir).await?;
        *self.handoffs.write().await = reloaded;
        let pending = self
            .handoffs
            .read()
            .await
            .values()
            .filter(|handoff| handoff.committing() && except != Some(handoff.id.as_str()))
            .cloned()
            .collect::<Vec<_>>();
        for handoff in pending {
            self.commit_handoff(&handoff).await?;
        }
        Ok(())
    }

    async fn commit_handoff(&self, handoff: &StoredHandoff) -> Result<(), ControllerError> {
        let plan = {
            let nodes = self.nodes.read().await;
            let plan = CommitPlan::build(handoff, &nodes)?;
            drop(nodes);
            plan
        };
        execute_commit(self, handoff, plan).await?;
        info!(offer_id = %handoff.id, target_node_id = %handoff.target.node_id(),
            names = handoff.moved_hostnames().len(), "committed hostname handoff");
        Ok(())
    }

    async fn persist_handoff(&self, handoff: &StoredHandoff) -> Result<(), ControllerError> {
        let path = self.handoff_path(&handoff.id);
        durable_replace(&path, &serde_json::to_vec_pretty(handoff)?).await?;
        Ok(())
    }

    async fn delete_handoff(&self, id: &str) -> Result<(), ControllerError> {
        let path = self.handoff_path(id);
        match fs::remove_file(path).await {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        // A reboot must not resurrect an already-completed commit record.
        fs::File::open(&self.handoffs_dir).await?.sync_all().await?;
        Ok(())
    }

    fn handoff_path(&self, id: &str) -> PathBuf {
        self.handoffs_dir.join(format!("{id}.json"))
    }

    async fn prune_expired_handoffs(&self) -> Result<(), ControllerError> {
        let now = unix_now();
        let expired = self
            .handoffs
            .read()
            .await
            .iter()
            .filter_map(|(id, handoff)| handoff.expired(now).then_some(id.clone()))
            .collect::<Vec<_>>();
        for id in &expired {
            self.delete_handoff(id).await?;
        }
        if !expired.is_empty() {
            let mut handoffs = self.handoffs.write().await;
            for id in expired {
                handoffs.remove(&id);
            }
        }
        Ok(())
    }
}

fn validate_sources(
    handoff: &StoredHandoff,
    nodes: &BTreeMap<String, StoredNode>,
) -> Result<(), ControllerError> {
    let target = nodes.get(handoff.target.node_id());
    for name in handoff.target.hostnames() {
        for (node_id, node) in nodes {
            if node_id.as_str() == handoff.target.node_id() || !node.owns_hostname(name) {
                continue;
            }
            if !handoff
                .sources
                .get(node_id)
                .is_some_and(|names| names.contains(name))
            {
                return Err(ControllerError::HandoffOwnershipChanged(name.clone()));
            }
        }
    }
    for (source_id, names) in &handoff.sources {
        let source = nodes
            .get(source_id)
            .ok_or_else(|| ControllerError::HandoffOwnershipChanged(source_id.to_owned()))?;
        for name in names {
            let target_already_owns = target.is_some_and(|target| target.owns_hostname(name));
            if !(source.owns_hostname(name)
                || source.released_hostnames.contains(name) && target_already_owns)
            {
                return Err(ControllerError::HandoffOwnershipChanged(name.clone()));
            }
        }
    }
    Ok(())
}

struct CommitPlan {
    target: StoredNode,
    sources: Vec<StoredNode>,
}

impl CommitPlan {
    fn build(
        handoff: &StoredHandoff,
        nodes: &BTreeMap<String, StoredNode>,
    ) -> Result<Self, ControllerError> {
        let HandoffPhase::Committing { bundle, .. } = &handoff.phase else {
            return Err(ControllerError::HandoffNotPrepared(handoff.id.clone()));
        };
        validate_sources(handoff, nodes)?;
        let mut sources = Vec::with_capacity(handoff.sources.len());
        for (source_id, names) in &handoff.sources {
            let mut source = nodes
                .get(source_id)
                .cloned()
                .ok_or_else(|| ControllerError::HandoffOwnershipChanged(source_id.to_owned()))?;
            for name in names {
                if source.registration.hostnames().contains(name) {
                    source.released_hostnames.insert(name.clone());
                } else if !source.released_hostnames.contains(name) {
                    return Err(ControllerError::HandoffOwnershipChanged(name.clone()));
                }
            }
            sources.push(source);
        }
        let mut registration = handoff.target.clone();
        registration.set_installed_generation(Some(bundle.certificate.generation));
        Ok(Self {
            target: StoredNode {
                registration,
                certificate: bundle.certificate.clone(),
                renewal: bundle.renewal.clone(),
                released_hostnames: BTreeSet::new(),
            },
            sources,
        })
    }
}

// This effect boundary is shared by production and deterministic crash tests.
// The committing journal is durable before execution; every operation below
// must be safe to repeat after either a lost reply or process restart.
trait CommitIo: Sync {
    fn write_node(
        &self,
        node: &StoredNode,
    ) -> impl std::future::Future<Output = Result<(), ControllerError>> + Send;
    fn publish_nodes(
        &self,
        plan: CommitPlan,
    ) -> impl std::future::Future<Output = Result<(), ControllerError>> + Send;
    fn ensure_a(
        &self,
        name: &str,
        ip: std::net::IpAddr,
    ) -> impl std::future::Future<Output = Result<(), ControllerError>> + Send;
    fn delete_a(
        &self,
        name: &str,
    ) -> impl std::future::Future<Output = Result<(), ControllerError>> + Send;
    fn remove_journal(
        &self,
        id: &str,
    ) -> impl std::future::Future<Output = Result<(), ControllerError>> + Send;
}

async fn execute_commit(
    io: &impl CommitIo,
    handoff: &StoredHandoff,
    plan: CommitPlan,
) -> Result<(), ControllerError> {
    let HandoffPhase::Committing { remove_names, .. } = &handoff.phase else {
        return Err(ControllerError::HandoffNotPrepared(handoff.id.clone()));
    };
    io.write_node(&plan.target).await?;
    for source in &plan.sources {
        io.write_node(source).await?;
    }
    io.publish_nodes(plan).await?;
    for name in handoff.target.hostnames() {
        io.ensure_a(name, handoff.target.tailscale_ip()).await?;
    }
    for name in remove_names {
        io.delete_a(name).await?;
    }
    io.remove_journal(&handoff.id).await
}

impl<D: super::DnsProvider, A: super::CertificateAuthority> CommitIo for Controller<D, A> {
    async fn write_node(&self, node: &StoredNode) -> Result<(), ControllerError> {
        self.persist_node(node).await
    }

    async fn publish_nodes(&self, plan: CommitPlan) -> Result<(), ControllerError> {
        let target = plan.target;
        let node_id = target.registration.node_id().to_owned();
        self.telemetry.node_state(
            &node_id,
            target.certificate.generation,
            target.renewal.as_ref().map(|schedule| schedule.renew_after),
            target
                .renewal
                .as_ref()
                .and_then(|schedule| schedule.ari_check_after),
        );
        let mut nodes = self.nodes.write().await;
        nodes.insert(node_id, target);
        for source in plan.sources {
            nodes.insert(source.registration.node_id().to_owned(), source);
        }
        drop(nodes);
        Ok(())
    }

    async fn ensure_a(&self, name: &str, ip: std::net::IpAddr) -> Result<(), ControllerError> {
        self.dns.ensure_a(name, ip).await
    }

    async fn delete_a(&self, name: &str) -> Result<(), ControllerError> {
        self.dns.delete_a(name).await
    }

    async fn remove_journal(&self, id: &str) -> Result<(), ControllerError> {
        self.delete_handoff(id).await?;
        self.handoffs.write().await.remove(id);
        Ok(())
    }
}

fn conflicting_ready_handoff(
    handoffs: &BTreeMap<String, StoredHandoff>,
    candidate: &StoredHandoff,
    now: i64,
) -> Option<(String, String)> {
    let candidate_names = candidate
        .target
        .hostnames()
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    handoffs.values().find_map(|existing| {
        if existing.id == candidate.id || existing.expired(now) || !existing.ready() {
            return None;
        }
        existing
            .target
            .hostnames()
            .iter()
            .find(|name| candidate_names.contains(*name))
            .cloned()
            .map(|name| (name, existing.target.node_id().to_owned()))
    })
}

fn handoff_target_matches(handoff: &StoredHandoff, registration: &NodeRegistration) -> bool {
    handoff.target.node_id() == registration.node_id()
        && handoff.target.tailscale_ip() == registration.tailscale_ip()
        && handoff.target.hostnames() == registration.hostnames()
        && handoff.target.same_key(registration)
}

#[cfg(test)]
mod replay_tests;

#[cfg(test)]
mod issuance_tests;

#[cfg(test)]
mod tests {
    use certifex_core::Generation;
    use std::{collections::BTreeMap, net::IpAddr};

    use certifex_core::NodeIdentity;

    use super::*;

    fn registration(
        identity: &NodeIdentity,
        node_id: &str,
        names: &[&str],
    ) -> Result<NodeRegistration, Box<dyn std::error::Error>> {
        let hostnames = names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>();
        let csr_pem = identity.csr_pem(&hostnames)?;
        Ok(NodeRegistration::new(
            node_id.to_owned(),
            IpAddr::from([100, 64, 0, 9]),
            hostnames,
            csr_pem,
            None,
        )?)
    }

    #[test]
    fn target_match_is_bound_to_key_and_names() -> Result<(), Box<dyn std::error::Error>> {
        let identity = NodeIdentity::generate()?;
        let other = NodeIdentity::generate()?;
        let target = registration(&identity, "new", &["svc.example.com"])?;
        let handoff = StoredHandoff {
            id: "offer".to_owned(),
            target: target.clone(),
            sources: BTreeMap::from([("old".to_owned(), vec!["svc.example.com".to_owned()])]),
            phase: HandoffPhase::AwaitingApprovals {
                approvals: BTreeSet::new(),
            },
            updated_at: 1,
        };

        assert!(handoff_target_matches(&handoff, &target));
        assert!(!handoff_target_matches(
            &handoff,
            &registration(&other, "new", &["svc.example.com"])?
        ));
        assert!(!handoff_target_matches(
            &handoff,
            &registration(&identity, "new", &["other.example.com"])?
        ));
        Ok(())
    }

    #[test]
    fn all_source_owners_must_approve() -> Result<(), Box<dyn std::error::Error>> {
        let identity = NodeIdentity::generate()?;
        let mut handoff = StoredHandoff {
            id: "offer".to_owned(),
            target: registration(&identity, "new", &["one.example.com", "two.example.com"])?,
            sources: BTreeMap::from([
                ("old-a".to_owned(), vec!["one.example.com".to_owned()]),
                ("old-b".to_owned(), vec!["two.example.com".to_owned()]),
            ]),
            phase: HandoffPhase::AwaitingApprovals {
                approvals: BTreeSet::new(),
            },
            updated_at: 1,
        };
        assert!(!handoff.ready());
        handoff.approve("old-a");
        assert!(!handoff.ready());
        handoff.approve("old-b");
        assert!(handoff.ready());
        Ok(())
    }

    #[test]
    fn ready_handoff_reserves_entire_target_hostname_set() -> Result<(), Box<dyn std::error::Error>>
    {
        let identity_a = NodeIdentity::generate()?;
        let identity_b = NodeIdentity::generate()?;
        let mut first = StoredHandoff {
            id: "first".to_owned(),
            target: registration(
                &identity_a,
                "new-a",
                &["free.example.com", "moved-a.example.com"],
            )?,
            sources: BTreeMap::from([("old-a".to_owned(), vec!["moved-a.example.com".to_owned()])]),
            phase: HandoffPhase::Approved,
            updated_at: 1,
        };
        let mut second = StoredHandoff {
            id: "second".to_owned(),
            target: registration(
                &identity_b,
                "new-b",
                &["free.example.com", "moved-b.example.com"],
            )?,
            sources: BTreeMap::from([("old-b".to_owned(), vec!["moved-b.example.com".to_owned()])]),
            phase: HandoffPhase::Approved,
            updated_at: 1,
        };
        assert!(first.ready());
        assert!(second.ready());
        let handoffs = BTreeMap::from([(first.id.clone(), first.clone())]);
        assert_eq!(
            conflicting_ready_handoff(&handoffs, &second, 1),
            Some(("free.example.com".to_owned(), "new-a".to_owned()))
        );
        assert_eq!(
            conflicting_ready_handoff(&handoffs, &second, HANDOFF_OFFER_TTL_SECONDS + 2),
            None
        );
        first.phase = HandoffPhase::AwaitingApprovals {
            approvals: BTreeSet::new(),
        };
        second.phase = HandoffPhase::AwaitingApprovals {
            approvals: BTreeSet::new(),
        };
        let handoffs = BTreeMap::from([(first.id.clone(), first)]);
        assert_eq!(conflicting_ready_handoff(&handoffs, &second, 1), None);
        Ok(())
    }

    #[test]
    fn offers_expire_after_inactivity_even_when_approved() -> Result<(), Box<dyn std::error::Error>>
    {
        let identity = NodeIdentity::generate()?;
        let mut handoff = StoredHandoff {
            id: "offer".to_owned(),
            target: registration(&identity, "new", &["svc.example.com"])?,
            sources: BTreeMap::from([("old".to_owned(), vec!["svc.example.com".to_owned()])]),
            phase: HandoffPhase::AwaitingApprovals {
                approvals: BTreeSet::new(),
            },
            updated_at: 1,
        };
        handoff.approve("old");
        assert!(!handoff.expired(HANDOFF_OFFER_TTL_SECONDS));
        assert!(handoff.expired(HANDOFF_OFFER_TTL_SECONDS + 2));
        handoff.updated_at = HANDOFF_OFFER_TTL_SECONDS;
        assert!(!handoff.expired(HANDOFF_OFFER_TTL_SECONDS * 2));
        handoff.phase = HandoffPhase::Committing {
            bundle: PreparedHandoff {
                certificate: certifex_core::CertificateBundle {
                    generation: Generation::MIN,
                    hostnames: handoff.target.hostnames().to_vec(),
                    certificate_chain_pem: "certificate".to_owned(),
                },
                renewal: None,
            },
            remove_names: Vec::new(),
        };
        assert!(!handoff.expired(i64::MAX));
        Ok(())
    }

    #[test]
    fn handoff_phase_rejects_incomplete_commit_and_inconsistent_approval()
    -> Result<(), Box<dyn std::error::Error>> {
        assert!(serde_json::from_str::<HandoffPhase>(r#"{"state":"committing"}"#).is_err());
        assert!(
            serde_json::from_str::<HandoffPhase>(r#"{"state":"prepared","approvals":[]}"#).is_err()
        );
        let identity = NodeIdentity::generate()?;
        let mut handoff = StoredHandoff {
            id: "offer".to_owned(),
            target: registration(&identity, "target", &["svc.example.com"])?,
            sources: BTreeMap::from([("source".to_owned(), vec!["svc.example.com".to_owned()])]),
            phase: HandoffPhase::AwaitingApprovals {
                approvals: BTreeSet::new(),
            },
            updated_at: 1,
        };
        assert!(handoff.validate());
        handoff.approve("source");
        assert!(handoff.ready());
        assert!(handoff.validate());
        let bytes = serde_json::to_vec(&handoff)?;
        let decoded: StoredHandoff = serde_json::from_slice(&bytes)?;
        assert!(decoded.ready());
        assert!(decoded.validate());
        handoff.phase = HandoffPhase::AwaitingApprovals {
            approvals: BTreeSet::from(["source".to_owned()]),
        };
        assert!(!handoff.validate());
        Ok(())
    }
    #[test]
    fn committing_handoff_retains_removal_plan_after_target_snapshot_replacement()
    -> Result<(), Box<dyn std::error::Error>> {
        let identity = NodeIdentity::generate()?;
        let previous = registration(
            &identity,
            "target",
            &[
                "drop.example.com",
                "keep.example.com",
                "released.example.com",
            ],
        )?;
        let target = registration(
            &identity,
            "target",
            &["keep.example.com", "move.example.com"],
        )?;
        let old_node = StoredNode {
            certificate: certifex_core::CertificateBundle {
                generation: Generation::MIN,
                hostnames: previous.hostnames().to_vec(),
                certificate_chain_pem: "old certificate".to_owned(),
            },
            registration: previous,
            renewal: None,
            released_hostnames: BTreeSet::from(["released.example.com".to_owned()]),
        };
        let remove_names = old_node.dropped_owned_names(&target);
        assert_eq!(remove_names, ["drop.example.com"]);
        let prepared = PreparedHandoff {
            certificate: certifex_core::CertificateBundle {
                generation: Generation::MIN.saturating_add(1),
                hostnames: target.hostnames().to_vec(),
                certificate_chain_pem: "new certificate".to_owned(),
            },
            renewal: None,
        };
        let handoff = StoredHandoff {
            id: "offer".to_owned(),
            target: target.clone(),
            sources: BTreeMap::from([("source".to_owned(), vec!["move.example.com".to_owned()])]),
            phase: HandoffPhase::Committing {
                bundle: prepared.clone(),
                remove_names,
            },
            updated_at: 1,
        };
        let persisted = serde_json::to_vec(&handoff)?;
        let replaced = StoredNode {
            registration: target,
            certificate: prepared.certificate,
            renewal: None,
            released_hostnames: BTreeSet::new(),
        };
        // Restart after the new target snapshot was published: recomputation
        // has lost the old ownership, while the journal still has the plan.
        assert_eq!(
            replaced.dropped_owned_names(&handoff.target),
            Vec::<String>::new()
        );
        let restored: StoredHandoff = serde_json::from_slice(&persisted)?;
        assert!(restored.validate());
        assert!(
            matches!(restored.phase, HandoffPhase::Committing { remove_names, .. } if remove_names == ["drop.example.com"])
        );
        Ok(())
    }
}
