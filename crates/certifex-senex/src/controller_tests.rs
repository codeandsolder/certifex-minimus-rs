//! Exercise actual registrar state and filesystem recovery, replacing only
//! the network providers.
use super::*;
use certifex_core::{HandoffActivationRequest, HandoffApproval, NodeIdentity};
use mutation::CertificateIo;
use std::sync::atomic::{AtomicBool, Ordering};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Default)]
struct FakeDns {
    records: Arc<Mutex<BTreeMap<String, IpAddr>>>,
    lose_delete_response: Arc<AtomicBool>,
}

impl DnsProvider for FakeDns {
    async fn ensure_a(&self, name: &str, ip: IpAddr) -> Result<(), ControllerError> {
        self.records.lock().await.insert(name.to_owned(), ip);
        Ok(())
    }

    async fn delete_a(&self, name: &str) -> Result<(), ControllerError> {
        self.records.lock().await.remove(name);
        if self.lose_delete_response.swap(false, Ordering::SeqCst) {
            return Err(io::Error::other("lost DNS deletion response").into());
        }
        Ok(())
    }
}

#[derive(Clone, Default)]
struct FakeCa {
    orders: Arc<Mutex<BTreeMap<String, Option<String>>>>,
    lose_finalize_response: Arc<AtomicBool>,
    renew_due: Arc<AtomicBool>,
}

impl CertificateIo for FakeCa {
    async fn begin_order(
        &self,
        _registration: &NodeRegistration,
        _replacement: Option<&str>,
    ) -> Result<String, ControllerError> {
        let mut orders = self.orders.lock().await;
        let url = format!("order-{}", orders.len() + 1);
        orders.insert(url.clone(), None);
        drop(orders);
        Ok(url)
    }

    async fn finish_order(
        &self,
        _registration: &NodeRegistration,
        url: &str,
    ) -> Result<String, ControllerError> {
        let mut orders = self.orders.lock().await;
        let order = orders
            .get_mut(url)
            .ok_or_else(|| io::Error::other("unknown fake order"))?;
        let chain = order
            .get_or_insert_with(|| format!("certificate for {url}"))
            .clone();
        drop(orders);
        if self.lose_finalize_response.swap(false, Ordering::SeqCst) {
            return Err(io::Error::other("lost ACME finalization response").into());
        }
        Ok(chain)
    }

    async fn renewal_schedule(
        &self,
        certificate: &CertificateBundle,
    ) -> Result<RenewalSchedule, ControllerError> {
        self.refresh_schedule(&certificate.certificate_chain_pem, None)
            .await
    }
}

impl CertificateAuthority for FakeCa {
    fn cleanup_challenges(
        &self,
        _registration: &NodeRegistration,
    ) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }

    fn refresh_schedule(
        &self,
        _chain: &str,
        _previous: Option<&RenewalSchedule>,
    ) -> impl Future<Output = Result<RenewalSchedule, ControllerError>> + Send {
        std::future::ready(Ok(RenewalSchedule {
            renew_after: if self.renew_due.swap(false, Ordering::SeqCst) {
                0
            } else {
                i64::MAX
            },
            ari_check_after: None,
            ari_window_start: None,
            ari_window_end: None,
        }))
    }
}

struct Fixture {
    directory: tempfile::TempDir,
    dns: FakeDns,
    ca: FakeCa,
}

impl Fixture {
    fn new() -> io::Result<Self> {
        let directory = tempfile::Builder::new()
            .prefix("certifex-controller-")
            .tempdir()?;
        Ok(Self {
            directory,
            dns: FakeDns::default(),
            ca: FakeCa::default(),
        })
    }

    async fn load(&self) -> Result<Controller<FakeDns, FakeCa>, ControllerError> {
        Controller::load(
            "example.com".to_owned(),
            "registrar.example.com".to_owned(),
            self.directory.path().to_path_buf(),
            self.dns.clone(),
            self.ca.clone(),
            Telemetry::default(),
        )
        .await
    }
}

fn registration(
    key: &NodeIdentity,
    node: &str,
    ip: u8,
    names: &[&str],
) -> TestResult<NodeRegistration> {
    let names = names
        .iter()
        .map(|name| (*name).to_owned())
        .collect::<Vec<_>>();
    let csr = key.csr_pem(&names)?;
    Ok(NodeRegistration::new(
        node.to_owned(),
        IpAddr::from([100, 64, 0, ip]),
        names,
        csr,
        None,
    )?)
}

async fn prepare_handoff(
    controller: &Controller<FakeDns, FakeCa>,
) -> TestResult<(NodeRegistration, String)> {
    let source = registration(
        &NodeIdentity::generate()?,
        "source",
        1,
        &["move.example.com"],
    )?;
    let target_key = NodeIdentity::generate()?;
    let previous = registration(&target_key, "target", 2, &["drop.example.com"])?;
    controller.reconcile(source.clone()).await?;
    controller.reconcile(previous).await?;
    let target = registration(&target_key, "target", 2, &["move.example.com"])?;
    let offer = controller.offer_handoff(target.clone()).await?;
    let approval = controller
        .approve_handoff(&HandoffApproval {
            offer_id: offer.offer_id.clone(),
            source,
        })
        .await?;
    assert!(approval.ready);
    Ok((target, offer.offer_id))
}

#[tokio::test]
async fn handoff_restarts_after_ca_finalizes_and_after_dns_deletes() -> TestResult {
    let fixture = Fixture::new()?;
    let controller = fixture.load().await?;
    let (target, offer_id) = prepare_handoff(&controller).await?;
    fixture
        .ca
        .lose_finalize_response
        .store(true, Ordering::SeqCst);
    assert!(controller.reconcile(target.clone()).await.is_err());
    drop(controller);

    let controller = fixture.load().await?;
    let RegistrationResponse::ActivateHandoff {
        certificate,
        offer_id: prepared_offer,
    } = controller.reconcile(target.clone()).await?
    else {
        return Err(io::Error::other("expected prepared handoff").into());
    };
    assert_eq!(offer_id, prepared_offer);
    assert_eq!(fixture.ca.orders.lock().await.len(), 3);
    let activation = HandoffActivationRequest {
        offer_id,
        node_id: "target".to_owned().try_into()?,
        tailscale_ip: target.tailscale_ip().try_into()?,
        generation: certificate.generation,
        certificate_sha256: certificate.chain_sha256(),
    };
    fixture
        .dns
        .lose_delete_response
        .store(true, Ordering::SeqCst);
    assert!(controller.activate_handoff(&activation).await.is_err());
    drop(controller);

    let recovered = fixture.load().await?;
    recovered.recover_before_mutation().await?;
    assert!(recovered.handoffs.read().await.is_empty());
    assert_eq!(
        *fixture.dns.records.lock().await,
        BTreeMap::from([("move.example.com".to_owned(), target.tailscale_ip())])
    );
    let nodes = recovered.nodes.read().await;
    assert!(nodes["target"].owns_hostname("move.example.com"));
    assert!(!nodes["source"].owns_hostname("move.example.com"));
    assert!(!nodes["target"].owns_hostname("drop.example.com"));
    drop(nodes);
    drop(recovered);
    assert_eq!(fixture.ca.orders.lock().await.len(), 3);
    Ok(())
}

#[tokio::test]
async fn renewal_without_ari_survives_restart_and_keeps_dns() -> TestResult {
    let fixture = Fixture::new()?;
    let registration = registration(&NodeIdentity::generate()?, "node", 1, &["svc.example.com"])?;
    fixture.ca.renew_due.store(true, Ordering::SeqCst);
    let controller = fixture.load().await?;
    let RegistrationResponse::Install { certificate: first } =
        controller.reconcile(registration.clone()).await?
    else {
        return Err(io::Error::other("expected initial issuance").into());
    };
    drop(controller);
    let controller = fixture.load().await?;
    controller.maintain_renewals().await;
    let RegistrationResponse::Install {
        certificate: renewed,
    } = controller.reconcile(registration.clone()).await?
    else {
        return Err(io::Error::other("expected renewed certificate").into());
    };
    drop(controller);
    assert_eq!(renewed.generation, first.generation.saturating_add(1));
    assert_ne!(renewed.certificate_chain_pem, first.certificate_chain_pem);
    assert_eq!(fixture.ca.orders.lock().await.len(), 2);
    assert_eq!(
        *fixture.dns.records.lock().await,
        BTreeMap::from([("svc.example.com".to_owned(), registration.tailscale_ip())])
    );
    Ok(())
}

#[tokio::test]
async fn ordinary_registration_recovery_respects_backoff_and_reservation() -> TestResult {
    let fixture = Fixture::new()?;
    let registration = registration(&NodeIdentity::generate()?, "node", 1, &["svc.example.com"])?;
    let competing = self::registration(
        &NodeIdentity::generate()?,
        "competitor",
        2,
        &["svc.example.com"],
    )?;
    let controller = fixture.load().await?;
    fixture
        .ca
        .lose_finalize_response
        .store(true, Ordering::SeqCst);
    assert!(controller.reconcile(registration.clone()).await.is_err());
    drop(controller);

    let controller = fixture.load().await?;
    assert!(matches!(
        controller.reconcile(competing).await,
        Err(ControllerError::PendingMutation(_))
    ));
    assert!(fixture.dns.records.lock().await.is_empty());
    assert_eq!(fixture.ca.orders.lock().await.len(), 1);
    // The production recovery entry point accepts the observed wall clock.
    // Advance it past the persisted deadline without sleeping or editing state.
    controller.recover_pending_mutations(i64::MAX).await?;
    let RegistrationResponse::Install { certificate } =
        controller.reconcile(registration.clone()).await?
    else {
        return Err(io::Error::other("expected recovered certificate").into());
    };
    assert_eq!(certificate.generation, Generation::MIN);
    assert_eq!(fixture.ca.orders.lock().await.len(), 1);
    assert_eq!(
        *fixture.dns.records.lock().await,
        BTreeMap::from([("svc.example.com".to_owned(), registration.tailscale_ip())])
    );
    assert!(
        fs::read_dir(&controller.mutations_dir)
            .await?
            .next_entry()
            .await?
            .is_none()
    );
    drop(controller);
    Ok(())
}

async fn expired_preparation_reconciles_without_generation_rollback(
    existing_target: bool,
) -> TestResult {
    let fixture = Fixture::new()?;
    let controller = fixture.load().await?;
    let source = registration(
        &NodeIdentity::generate()?,
        "source",
        1,
        &["move.example.com"],
    )?;
    let target_key = NodeIdentity::generate()?;
    let mut previous = registration(&target_key, "target", 2, &["keep.example.com"])?;
    controller.reconcile(source.clone()).await?;
    let old = if existing_target {
        let RegistrationResponse::Install { certificate } =
            controller.reconcile(previous.clone()).await?
        else {
            return Err(io::Error::other("expected old certificate").into());
        };
        Some(certificate)
    } else {
        None
    };
    let target = registration(&target_key, "target", 2, &["move.example.com"])?;
    let offer = controller.offer_handoff(target.clone()).await?;
    assert!(
        controller
            .approve_handoff(&HandoffApproval {
                offer_id: offer.offer_id,
                source,
            })
            .await?
            .ready
    );
    let RegistrationResponse::ActivateHandoff {
        certificate: prepared,
        ..
    } = controller.reconcile(target).await?
    else {
        return Err(io::Error::other("expected prepared certificate").into());
    };
    // The destination installs the chain, but disappears before acknowledging.
    // Expiration uses the same durable loader as normal restart/recovery.
    previous.set_installed_generation(Some(prepared.generation));
    assert!(
        handoff::load_handoffs(&controller.handoffs_dir, i64::MAX)
            .await?
            .is_empty()
    );
    drop(controller);

    let controller = fixture.load().await?;
    let RegistrationResponse::Install {
        certificate: recovered,
    } = controller.reconcile(previous.clone()).await?
    else {
        return Err(io::Error::other("expected a fresh publication").into());
    };
    assert!(recovered.generation > prepared.generation);
    assert_eq!(recovered.hostnames, previous.hostnames());
    if let Some(old) = old {
        assert_eq!(recovered.certificate_chain_pem, old.certificate_chain_pem);
    }
    // A previously issued chain can be reused without creating a CA order.
    assert_eq!(fixture.ca.orders.lock().await.len(), 3);
    previous.set_installed_generation(Some(recovered.generation));
    assert_eq!(
        controller.reconcile(previous).await?,
        RegistrationResponse::Unchanged
    );
    drop(controller);
    assert_eq!(
        *fixture.dns.records.lock().await,
        BTreeMap::from([
            ("keep.example.com".to_owned(), IpAddr::from([100, 64, 0, 2])),
            ("move.example.com".to_owned(), IpAddr::from([100, 64, 0, 1])),
        ])
    );
    Ok(())
}

#[tokio::test]
async fn expired_handoff_does_not_roll_back_existing_target() -> TestResult {
    expired_preparation_reconciles_without_generation_rollback(true).await
}

#[tokio::test]
async fn expired_handoff_does_not_reuse_first_time_target_generation() -> TestResult {
    expired_preparation_reconciles_without_generation_rollback(false).await
}
