use certifex_core::Generation;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

use axum::{
    Json,
    extract::{ConnectInfo, State},
    http::StatusCode,
};
use certifex_core::{
    HandoffActivationRequest, HandoffActivationResponse, HandoffApproval, HandoffApprovalResponse,
    HandoffOfferResponse, IdentityError, NodeRegistration, RegistrationResponse,
};
use serde::{Deserialize, Serialize};
use tokio::fs;
use tracing::{info, warn};

use crate::acme::RenewalSchedule;

use super::{
    AppState, Controller, ControllerError, StoredNode, complete_mutation, durable_replace,
    same_csr_public_key, unix_now,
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
/// irrevocable commit are distinct persisted states. Only the last two
/// carry certificate material, and only the first carries partial approvals.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum HandoffPhase {
    AwaitingApprovals { approvals: BTreeSet<String> },
    Approved,
    Prepared { bundle: PreparedHandoff },
    Committing { bundle: PreparedHandoff },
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
            HandoffPhase::Prepared { bundle } | HandoffPhase::Committing { bundle } => Some(bundle),
            HandoffPhase::AwaitingApprovals { .. } | HandoffPhase::Approved => None,
        }
    }

    const fn committing(&self) -> bool {
        matches!(self.phase, HandoffPhase::Committing { .. })
    }

    const fn expired(&self, now: i64) -> bool {
        !self.committing() && self.updated_at.saturating_add(HANDOFF_OFFER_TTL_SECONDS) < now
    }

    fn validate(&self) -> bool {
        if self.sources.is_empty()
            || self.target.validate().is_err()
            || self.sources.contains_key(&self.target.node_id)
        {
            return false;
        }
        let mut moved = BTreeSet::new();
        if self.sources.values().any(|names| {
            names.is_empty()
                || names
                    .iter()
                    .any(|name| !self.target.hostnames.contains(name) || !moved.insert(name))
        }) {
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
            HandoffPhase::Prepared { bundle } | HandoffPhase::Committing { bundle } => {
                bundle.certificate.hostnames == self.target.hostnames
            }
        }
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
            target_node_id: self.target.node_id.clone(),
            source_node_ids: self.sources.keys().cloned().collect(),
            hostnames: self.moved_hostnames(),
        }
    }
}

pub async fn load_handoffs(
    directory: &Path,
) -> Result<BTreeMap<String, StoredHandoff>, ControllerError> {
    fs::create_dir_all(directory).await?;
    let now = unix_now();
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
            continue;
        }
        result.insert(handoff.id.clone(), handoff);
    }
    Ok(result)
}

pub async fn offer(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(registration): Json<NodeRegistration>,
) -> Result<Json<HandoffOfferResponse>, (StatusCode, String)> {
    if let Err(error) = registration.validate() {
        return Err((StatusCode::BAD_REQUEST, error.to_string()));
    }
    if !peer.ip().is_loopback() && peer.ip() != registration.tailscale_ip {
        return Err((
            StatusCode::FORBIDDEN,
            format!(
                "handoff offer source {} does not match claimed Tailscale address {}",
                peer.ip(),
                registration.tailscale_ip
            ),
        ));
    }
    let controller = Arc::clone(&state.controller);
    complete_mutation(&state.controller.reconcile, async move {
        controller.offer_handoff(registration).await
    })
    .await
    .map(Json)
    .map_err(|error| controller_status(&error))
}

pub async fn approve(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(approval): Json<HandoffApproval>,
) -> Result<Json<HandoffApprovalResponse>, (StatusCode, String)> {
    if approval.offer_id.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, "offer_id is required".to_owned()));
    }
    if let Err(error) = approval.source.validate() {
        return Err((StatusCode::BAD_REQUEST, error.to_string()));
    }
    if !peer.ip().is_loopback() && peer.ip() != approval.source.tailscale_ip {
        return Err((
            StatusCode::FORBIDDEN,
            format!(
                "handoff approval source {} does not match claimed Tailscale address {}",
                peer.ip(),
                approval.source.tailscale_ip
            ),
        ));
    }
    let controller = Arc::clone(&state.controller);
    complete_mutation(&state.controller.reconcile, async move {
        controller.approve_handoff(&approval).await
    })
    .await
    .map(Json)
    .map_err(|error| controller_status(&error))
}

pub async fn activate(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(activation): Json<HandoffActivationRequest>,
) -> Result<Json<HandoffActivationResponse>, (StatusCode, String)> {
    if activation.node_id.trim().is_empty() || activation.offer_id.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "node_id and offer_id are required".to_owned(),
        ));
    }
    if !peer.ip().is_loopback() && peer.ip() != activation.tailscale_ip {
        return Err((
            StatusCode::FORBIDDEN,
            format!(
                "handoff activation source {} does not match claimed Tailscale address {}",
                peer.ip(),
                activation.tailscale_ip
            ),
        ));
    }
    let controller = Arc::clone(&state.controller);
    complete_mutation(&state.controller.reconcile, async move {
        controller.activate_handoff(&activation).await
    })
    .await
    .map(Json)
    .map_err(|error| controller_status(&error))
}

fn controller_status(error: &ControllerError) -> (StatusCode, String) {
    let status = error.status();
    if status.is_server_error() {
        warn!(%error, "hostname handoff operation failed");
    }
    (status, error.to_string())
}

impl Controller {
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
        registration.installed_generation = None;

        let mut superseded = Vec::new();
        {
            let handoffs = self.handoffs.read().await;
            for handoff in handoffs.values() {
                if !handoff_target_matches(handoff, &registration)? {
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
            target_node_id = %handoff.target.node_id,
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
        let source_id = &approval.source.node_id;
        let names = handoff
            .sources
            .get(source_id)
            .ok_or_else(|| ControllerError::HandoffApprovalNotSource(source_id.clone()))?;
        let source = self
            .nodes
            .read()
            .await
            .get(source_id)
            .cloned()
            .ok_or_else(|| ControllerError::HandoffApprovalNotSource(source_id.clone()))?;
        if source.registration.tailscale_ip != approval.source.tailscale_ip {
            return Err(ControllerError::HandoffApprovalAddressMismatch {
                node_id: source_id.clone(),
                expected: source.registration.tailscale_ip,
                actual: approval.source.tailscale_ip,
            });
        }
        for name in names {
            if !source.owns_hostname(name) || !approval.source.hostnames.contains(name) {
                return Err(ControllerError::HandoffOwnershipChanged(name.clone()));
            }
        }
        if let Some(name) = approval
            .source
            .hostnames
            .iter()
            .filter(|name| handoff.target.hostnames.contains(name))
            .find(|name| !names.contains(name))
        {
            return Err(ControllerError::HandoffReserved {
                name: name.clone(),
                node_id: handoff.target.node_id.clone(),
            });
        }

        handoff.approve(source_id);
        if handoff.ready() {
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

    pub(super) async fn reconcile_handoff(
        &self,
        registration: &NodeRegistration,
    ) -> Result<Option<RegistrationResponse>, ControllerError> {
        let mut matching = None;
        {
            let handoffs = self.handoffs.read().await;
            for handoff in handoffs.values() {
                if handoff_target_matches(handoff, registration)? {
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
            let previous = self.nodes.read().await.get(&registration.node_id).cloned();
            let (certificate, renewal) = self
                .certificate_for_registration(registration, previous.as_ref())
                .await?;
            handoff.phase = HandoffPhase::Prepared {
                bundle: PreparedHandoff {
                    certificate,
                    renewal,
                },
            };
            handoff.updated_at = unix_now();
            self.persist_handoff(&handoff).await?;
            self.handoffs
                .write()
                .await
                .insert(handoff.id.clone(), handoff.clone());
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
        self.recover_pending_mutations().await?;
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
        if handoff.target.node_id != activation.node_id
            || handoff.target.tailscale_ip != activation.tailscale_ip
        {
            return Err(ControllerError::HandoffActivationTargetMismatch {
                offer_id: handoff.id,
                node_id: activation.node_id.clone(),
            });
        }
        let prepared = handoff
            .prepared()
            .ok_or_else(|| ControllerError::HandoffNotPrepared(handoff.id.clone()))?;
        if prepared.certificate.generation != activation.generation {
            return Err(ControllerError::HandoffActivationGenerationMismatch {
                offer_id: handoff.id,
                expected: prepared.certificate.generation,
                actual: activation.generation,
            });
        }

        let mut handoff = handoff;
        if let HandoffPhase::Prepared { bundle } = &handoff.phase {
            handoff.phase = HandoffPhase::Committing {
                bundle: bundle.clone(),
            };
            handoff.updated_at = unix_now();
            self.persist_handoff(&handoff).await?;
            self.handoffs
                .write()
                .await
                .insert(handoff.id.clone(), handoff.clone());
        }
        let mut registration = handoff.target.clone();
        registration.installed_generation = Some(activation.generation);
        self.commit_handoff(&handoff, &registration).await?;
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
            handoff.target.node_id == node_id && handoff.ready() && !handoff.expired(now)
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
            if handoff.expired(now) || !handoff.approved_by(&registration.node_id) {
                continue;
            }
            let Some(names) = handoff.sources.get(&registration.node_id) else {
                continue;
            };
            for name in names {
                if previous.owns_hostname(name) && !registration.hostnames.contains(name) {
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
            if node_id == &registration.node_id {
                continue;
            }
            for name in &registration.hostnames {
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
                || handoff.target.node_id == registration.node_id
            {
                continue;
            }
            if handoff
                .sources
                .get(&registration.node_id)
                .is_some_and(|names| {
                    names
                        .iter()
                        .all(|name| registration.hostnames.contains(name))
                        && registration
                            .hostnames
                            .iter()
                            .filter(|name| handoff.target.hostnames.contains(name))
                            .all(|name| names.contains(name))
                })
            {
                continue;
            }
            if let Some(name) = registration
                .hostnames
                .iter()
                .find(|name| handoff.target.hostnames.contains(name))
            {
                return Err(ControllerError::HandoffReserved {
                    name: name.clone(),
                    node_id: handoff.target.node_id.clone(),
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
        let target = nodes.get(&handoff.target.node_id);
        for name in &handoff.target.hostnames {
            for (node_id, node) in nodes.iter() {
                if node_id == &handoff.target.node_id || !node.owns_hostname(name) {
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
                .ok_or_else(|| ControllerError::HandoffOwnershipChanged(source_id.clone()))?;
            for name in names {
                let target_already_owns = target.is_some_and(|target| target.owns_hostname(name));
                if !(source.owns_hostname(name)
                    || source.released_hostnames.contains(name) && target_already_owns)
                {
                    return Err(ControllerError::HandoffOwnershipChanged(name.clone()));
                }
            }
        }
        drop(nodes);
        Ok(())
    }

    async fn ensure_handoff_reservation_available(
        &self,
        candidate: &StoredHandoff,
    ) -> Result<(), ControllerError> {
        let handoffs = self.handoffs.read().await;
        let now = unix_now();
        if handoffs.values().any(|existing| {
            existing.id != candidate.id
                && existing.target.node_id == candidate.target.node_id
                && existing.ready()
                && !existing.expired(now)
        }) {
            return Err(ControllerError::HandoffTargetBusy(
                candidate.target.node_id.clone(),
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
        let pending = self
            .handoffs
            .read()
            .await
            .values()
            .filter(|handoff| handoff.committing() && except != Some(handoff.id.as_str()))
            .cloned()
            .collect::<Vec<_>>();
        for handoff in pending {
            let prepared = handoff
                .prepared()
                .ok_or_else(|| ControllerError::HandoffNotPrepared(handoff.id.clone()))?;
            let mut registration = handoff.target.clone();
            registration.installed_generation = Some(prepared.certificate.generation);
            self.commit_handoff(&handoff, &registration).await?;
        }
        Ok(())
    }

    async fn commit_handoff(
        &self,
        handoff: &StoredHandoff,
        registration: &NodeRegistration,
    ) -> Result<(), ControllerError> {
        let prepared = handoff
            .prepared()
            .ok_or_else(|| ControllerError::HandoffNotFound(handoff.id.clone()))?;
        self.validate_handoff_sources(handoff).await?;

        let source_updates = {
            let current = self.nodes.read().await;
            let mut source_updates = Vec::with_capacity(handoff.sources.len());
            for (source_id, names) in &handoff.sources {
                let mut source = current
                    .get(source_id)
                    .cloned()
                    .ok_or_else(|| ControllerError::HandoffOwnershipChanged(source_id.clone()))?;
                for name in names {
                    if source.registration.hostnames.contains(name) {
                        source.released_hostnames.insert(name.clone());
                    } else if !source.released_hostnames.contains(name) {
                        return Err(ControllerError::HandoffOwnershipChanged(name.clone()));
                    }
                }
                source_updates.push((source_id.clone(), source));
            }
            drop(current);
            source_updates
        };
        let target = StoredNode {
            registration: registration.clone(),
            certificate: prepared.certificate.clone(),
            renewal: prepared.renewal.clone(),
            released_hostnames: BTreeSet::new(),
        };

        self.persist_node(&target).await?;
        for (_, source) in &source_updates {
            self.persist_node(source).await?;
        }
        {
            let mut nodes = self.nodes.write().await;
            nodes.insert(registration.node_id.clone(), target.clone());
            for (source_id, source) in source_updates {
                nodes.insert(source_id, source);
            }
        }
        self.telemetry.node_state(
            &registration.node_id,
            target.certificate.generation,
            target.renewal.as_ref().map(|schedule| schedule.renew_after),
            target
                .renewal
                .as_ref()
                .and_then(|schedule| schedule.ari_check_after),
        );

        for name in &registration.hostnames {
            self.cloudflare
                .ensure_a(name, registration.tailscale_ip)
                .await?;
        }
        self.delete_handoff(&handoff.id).await?;
        self.handoffs.write().await.remove(&handoff.id);
        info!(
            offer_id = %handoff.id,
            target_node_id = %registration.node_id,
            names = handoff.moved_hostnames().len(),
            "committed hostname handoff"
        );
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

fn conflicting_ready_handoff(
    handoffs: &BTreeMap<String, StoredHandoff>,
    candidate: &StoredHandoff,
    now: i64,
) -> Option<(String, String)> {
    let candidate_names = candidate
        .target
        .hostnames
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    handoffs.values().find_map(|existing| {
        if existing.id == candidate.id || existing.expired(now) || !existing.ready() {
            return None;
        }
        existing
            .target
            .hostnames
            .iter()
            .find(|name| candidate_names.contains(*name))
            .cloned()
            .map(|name| (name, existing.target.node_id.clone()))
    })
}

fn handoff_target_matches(
    handoff: &StoredHandoff,
    registration: &NodeRegistration,
) -> Result<bool, IdentityError> {
    Ok(handoff.target.node_id == registration.node_id
        && handoff.target.tailscale_ip == registration.tailscale_ip
        && handoff.target.hostnames == registration.hostnames
        && same_csr_public_key(&handoff.target.csr_pem, &registration.csr_pem)?)
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, net::IpAddr};

    use certifex_core::NodeIdentity;

    use super::*;

    fn registration(
        identity: &NodeIdentity,
        node_id: &str,
        names: &[&str],
    ) -> Result<NodeRegistration, IdentityError> {
        let hostnames = names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>();
        Ok(NodeRegistration {
            node_id: node_id.to_owned(),
            tailscale_ip: IpAddr::from([100, 64, 0, 9]),
            csr_pem: identity.csr_pem(&hostnames)?,
            hostnames,
            installed_generation: None,
        })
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

        assert!(handoff_target_matches(&handoff, &target)?);
        assert!(!handoff_target_matches(
            &handoff,
            &registration(&other, "new", &["svc.example.com"])?
        )?);
        assert!(!handoff_target_matches(
            &handoff,
            &registration(&identity, "new", &["other.example.com"])?
        )?);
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
                &["moved-a.example.com", "free.example.com"],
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
                &["moved-b.example.com", "free.example.com"],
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
                    hostnames: handoff.target.hostnames.clone(),
                    certificate_chain_pem: "certificate".to_owned(),
                },
                renewal: None,
            },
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
}
