//! Restart from the serialized handoff after every external issuance effect.
use super::*;
use certifex_core::{CertificateBundle, Generation, NodeIdentity};
use std::{
    future::{Ready, ready},
    io,
    net::IpAddr,
    sync::Mutex,
};

type TestError = Box<dyn std::error::Error + Send + Sync>;

struct Snapshot {
    journal: Vec<u8>,
    orders: BTreeMap<String, bool>,
    steps: usize,
    fail_after: usize,
}

impl Snapshot {
    fn reload(&self) -> Result<StoredHandoff, ControllerError> {
        Ok(serde_json::from_slice(&self.journal)?)
    }
}

struct FaultIssuer(Mutex<Snapshot>);

impl FaultIssuer {
    fn effect<T: Send>(
        &self,
        effect: impl FnOnce(&mut Snapshot) -> Result<T, ControllerError>,
    ) -> Ready<Result<T, ControllerError>> {
        ready((|| {
            let mut state = self
                .0
                .lock()
                .map_err(|error| io::Error::other(error.to_string()))?;
            let result = effect(&mut state)?;
            state.steps += 1;
            let lost = state.steps == state.fail_after;
            drop(state);
            if lost {
                return Err(io::Error::other("lost issuance effect response").into());
            }
            Ok(result)
        })())
    }
}

impl CertificateIo for FaultIssuer {
    fn begin_order(
        &self,
        _registration: &NodeRegistration,
        _replacement: Option<&str>,
    ) -> impl std::future::Future<Output = Result<String, ControllerError>> + Send {
        self.effect(|state| {
            let url = format!("order-{}", state.orders.len() + 1);
            state.orders.insert(url.clone(), false);
            Ok(url)
        })
    }

    fn finish_order(
        &self,
        _registration: &NodeRegistration,
        url: &str,
    ) -> impl std::future::Future<Output = Result<String, ControllerError>> + Send {
        self.effect(|state| {
            let handoff = state.reload()?;
            assert!(matches!(
                handoff.phase,
                HandoffPhase::Issuing {
                    issuance: Phase::NeedCertificate { order_url: Some(saved), .. }
                } if saved == url
            ));
            // A valid ACME order returns the same chain after a lost response.
            *state
                .orders
                .get_mut(url)
                .ok_or_else(|| io::Error::other("unknown order"))? = true;
            Ok(format!("certificate for {url}"))
        })
    }

    fn renewal_schedule(
        &self,
        certificate: &CertificateBundle,
    ) -> impl std::future::Future<Output = Result<RenewalSchedule, ControllerError>> + Send {
        self.effect(|state| {
            let handoff = state.reload()?;
            assert!(matches!(
                handoff.phase,
                HandoffPhase::Issuing {
                    issuance: Phase::Issued { certificate: saved }
                } if saved == *certificate
            ));
            Ok(RenewalSchedule {
                renew_after: 123,
                ari_check_after: None,
                ari_window_start: None,
                ari_window_end: None,
            })
        })
    }
}

impl HandoffIssuanceIo for FaultIssuer {
    fn save_handoff(
        &self,
        handoff: &StoredHandoff,
    ) -> impl std::future::Future<Output = Result<(), ControllerError>> + Send {
        self.effect(|state| {
            assert!(handoff.validate());
            state.journal = serde_json::to_vec(handoff)?;
            Ok(())
        })
    }
}

fn approved_issuance() -> Result<StoredHandoff, TestError> {
    let names = vec!["service.example.com".to_owned()];
    let key = NodeIdentity::generate()?;
    let target = NodeRegistration::new(
        "destination".to_owned(),
        IpAddr::from([100, 64, 0, 7]),
        names.clone(),
        key.csr_pem(&names)?,
        None,
    )?;
    Ok(StoredHandoff {
        id: "offer".to_owned(),
        target,
        sources: BTreeMap::from([("source".to_owned(), names)]),
        phase: HandoffPhase::Issuing {
            issuance: crate::mutation::new_certificate_phase(Generation::MIN, None),
        },
        updated_at: unix_now(),
    })
}

#[tokio::test]
async fn every_issuance_prefix_resumes_the_same_finalized_order() -> Result<(), TestError> {
    let original = approved_issuance()?;
    // Begin, save URL, finalize, save chain, schedule, save issuance,
    // publish prepared handoff. No new order may be finalized on replay.
    for fail_after in 0..=7 {
        let io = FaultIssuer(Mutex::new(Snapshot {
            journal: serde_json::to_vec(&original)?,
            orders: BTreeMap::new(),
            steps: 0,
            fail_after,
        }));
        let mut handoff = original.clone();
        let result = prepare_certificate(&io, &mut handoff).await;
        assert_eq!(result.is_err(), fail_after != 0, "effect {fail_after}");
        let mut disk =
            io.0.into_inner()
                .map_err(|error| io::Error::other(error.to_string()))?;
        let mut recovered = disk.reload()?;
        if recovered.prepared().is_none() {
            disk.fail_after = 0;
            let restarted = FaultIssuer(Mutex::new(disk));
            prepare_certificate(&restarted, &mut recovered).await?;
            disk = restarted
                .0
                .into_inner()
                .map_err(|error| io::Error::other(error.to_string()))?;
        }
        let persisted = disk.reload()?;
        let prepared = persisted
            .prepared()
            .ok_or_else(|| io::Error::other("not prepared"))?;
        let finalized = disk
            .orders
            .iter()
            .filter(|(_, valid)| **valid)
            .map(|(url, _)| url)
            .collect::<Vec<_>>();
        assert_eq!(finalized.len(), 1, "effect {fail_after}");
        assert_eq!(
            prepared.certificate.certificate_chain_pem,
            format!("certificate for {}", finalized[0])
        );
        assert_eq!(prepared.certificate.generation, Generation::MIN);
        assert_eq!(
            prepared
                .renewal
                .as_ref()
                .map(|schedule| schedule.renew_after),
            Some(123)
        );
    }
    Ok(())
}
