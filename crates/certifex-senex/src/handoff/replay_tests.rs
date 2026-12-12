//! Exercise the production commit effect ordering with serialized durable
//! snapshots and idempotent DNS effects. A failure is injected after each
//! effect, before its success reaches the caller.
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
    nodes: BTreeMap<String, Vec<u8>>,
    dns: BTreeMap<String, IpAddr>,
    journal: Option<Vec<u8>>,
    steps: usize,
    fail_after: usize,
}

impl Snapshot {
    fn reload_nodes(&self) -> Result<BTreeMap<String, StoredNode>, ControllerError> {
        self.nodes
            .iter()
            .map(|(id, bytes)| Ok((id.clone(), serde_json::from_slice(bytes)?)))
            .collect()
    }

    fn reload_journal(&self) -> Result<Option<StoredHandoff>, ControllerError> {
        self.journal
            .as_deref()
            .map(serde_json::from_slice)
            .transpose()
            .map_err(Into::into)
    }
}

struct FaultIo(Mutex<Snapshot>);

impl FaultIo {
    fn effect(
        &self,
        effect: impl FnOnce(&mut Snapshot) -> Result<(), ControllerError>,
    ) -> Ready<Result<(), ControllerError>> {
        ready((|| {
            let mut state = self
                .0
                .lock()
                .map_err(|error| io::Error::other(error.to_string()))?;
            assert!(
                state.journal.is_some(),
                "effect before durable commit intent"
            );
            effect(&mut state)?;
            state.steps += 1;
            let fail = state.steps == state.fail_after;
            drop(state);
            if fail {
                return Err(io::Error::other("simulated lost effect response").into());
            }
            Ok(())
        })())
    }
}

impl CommitIo for FaultIo {
    fn write_node(
        &self,
        node: &StoredNode,
    ) -> impl std::future::Future<Output = Result<(), ControllerError>> + Send {
        self.effect(|state| {
            state.nodes.insert(
                node.registration.node_id().to_owned(),
                serde_json::to_vec(node)?,
            );
            Ok(())
        })
    }

    fn publish_nodes(
        &self,
        plan: CommitPlan,
    ) -> impl std::future::Future<Output = Result<(), ControllerError>> + Send {
        self.effect(|state| {
            for node in std::iter::once(&plan.target).chain(&plan.sources) {
                assert_eq!(
                    state.nodes.get(node.registration.node_id()),
                    Some(&serde_json::to_vec(node)?)
                );
            }
            Ok(())
        })
    }

    fn ensure_a(
        &self,
        name: &str,
        ip: IpAddr,
    ) -> impl std::future::Future<Output = Result<(), ControllerError>> + Send {
        self.effect(|state| {
            state.dns.insert(name.to_owned(), ip);
            Ok(())
        })
    }

    fn delete_a(
        &self,
        name: &str,
    ) -> impl std::future::Future<Output = Result<(), ControllerError>> + Send {
        self.effect(|state| {
            state.dns.remove(name);
            Ok(())
        })
    }

    fn remove_journal(
        &self,
        _id: &str,
    ) -> impl std::future::Future<Output = Result<(), ControllerError>> + Send {
        self.effect(|state| {
            state.journal = None;
            Ok(())
        })
    }
}

fn registration(
    id: &str,
    ip: IpAddr,
    names: &[&str],
    key: &NodeIdentity,
) -> Result<NodeRegistration, TestError> {
    let names = names
        .iter()
        .map(|name| (*name).to_owned())
        .collect::<Vec<_>>();
    let csr = key.csr_pem(&names)?;
    Ok(NodeRegistration::new(id.to_owned(), ip, names, csr, None)?)
}

fn stored(registration: NodeRegistration) -> StoredNode {
    StoredNode {
        certificate: CertificateBundle {
            generation: Generation::MIN,
            hostnames: registration.hostnames().to_vec(),
            certificate_chain_pem: "old certificate".to_owned(),
        },
        registration,
        renewal: None,
        released_hostnames: BTreeSet::new(),
    }
}

struct ReplayFixture {
    handoff: StoredHandoff,
    nodes: BTreeMap<String, StoredNode>,
    dns: BTreeMap<String, IpAddr>,
    expected_dns: BTreeMap<String, IpAddr>,
}

fn replay_fixture() -> Result<ReplayFixture, TestError> {
    let target_key = NodeIdentity::generate()?;
    let target_ip = IpAddr::from([100, 64, 0, 1]);
    let first_ip = IpAddr::from([100, 64, 0, 2]);
    let second_ip = IpAddr::from([100, 64, 0, 3]);
    let mut previous = stored(registration(
        "target",
        target_ip,
        &[
            "drop.example.com",
            "keep.example.com",
            "released.example.com",
        ],
        &target_key,
    )?);
    previous
        .released_hostnames
        .insert("released.example.com".to_owned());
    let first = stored(registration(
        "first",
        first_ip,
        &["a.example.com", "first.example.com"],
        &NodeIdentity::generate()?,
    )?);
    let second = stored(registration(
        "second",
        second_ip,
        &["b.example.com", "released.example.com"],
        &NodeIdentity::generate()?,
    )?);
    let target = registration(
        "target",
        target_ip,
        &["a.example.com", "b.example.com", "keep.example.com"],
        &target_key,
    )?;
    let handoff = StoredHandoff {
        id: "offer".to_owned(),
        sources: BTreeMap::from([
            ("first".to_owned(), vec!["a.example.com".to_owned()]),
            ("second".to_owned(), vec!["b.example.com".to_owned()]),
        ]),
        phase: HandoffPhase::Committing {
            bundle: PreparedHandoff {
                certificate: CertificateBundle {
                    generation: Generation::MIN.saturating_add(1),
                    hostnames: target.hostnames().to_vec(),
                    certificate_chain_pem: "new certificate".to_owned(),
                },
                renewal: None,
            },
            remove_names: previous.dropped_owned_names(&target),
        },
        target,
        updated_at: 1,
    };
    assert!(handoff.validate());
    let nodes = BTreeMap::from([
        ("target".to_owned(), previous),
        ("first".to_owned(), first),
        ("second".to_owned(), second),
    ]);
    let dns: BTreeMap<_, _> = nodes
        .values()
        .flat_map(|node| {
            node.registration
                .hostnames()
                .iter()
                .filter(|name| node.owns_hostname(name))
                .map(|name| (name.clone(), node.registration.tailscale_ip()))
        })
        .collect();
    let expected_dns = BTreeMap::from([
        ("a.example.com".to_owned(), target_ip),
        ("b.example.com".to_owned(), target_ip),
        ("keep.example.com".to_owned(), target_ip),
        ("first.example.com".to_owned(), first_ip),
        ("released.example.com".to_owned(), second_ip),
    ]);
    Ok(ReplayFixture {
        handoff,
        nodes,
        dns,
        expected_dns,
    })
}

#[tokio::test]
async fn every_committing_handoff_prefix_replays_without_losing_names() -> Result<(), TestError> {
    let ReplayFixture {
        handoff,
        nodes,
        dns,
        expected_dns,
    } = replay_fixture()?;
    let durable_nodes = nodes
        .iter()
        .map(|(id, node)| Ok((id.clone(), serde_json::to_vec(node)?)))
        .collect::<Result<BTreeMap<_, _>, serde_json::Error>>()?;
    let journal = serde_json::to_vec(&handoff)?;
    // Three durable node writes, one in-memory publish, three DNS updates,
    // one DNS deletion, and journal removal.
    for fail_after in 0..=9 {
        let io = FaultIo(Mutex::new(Snapshot {
            nodes: durable_nodes.clone(),
            dns: dns.clone(),
            journal: Some(journal.clone()),
            steps: 0,
            fail_after,
        }));
        let result = execute_commit(&io, &handoff, CommitPlan::build(&handoff, &nodes)?).await;
        assert_eq!(result.is_err(), fail_after != 0, "prefix {fail_after}");
        let mut disk =
            io.0.into_inner()
                .map_err(|error| io::Error::other(error.to_string()))?;
        // Simulate process restart: load only serialized node and journal
        // records, not the previous plan or in-memory ownership map.
        if let Some(recovered) = disk.reload_journal()? {
            let reloaded = disk.reload_nodes()?;
            disk.fail_after = 0;
            let restarted = FaultIo(Mutex::new(disk));
            execute_commit(
                &restarted,
                &recovered,
                CommitPlan::build(&recovered, &reloaded)?,
            )
            .await?;
            disk = restarted
                .0
                .into_inner()
                .map_err(|error| io::Error::other(error.to_string()))?;
        }
        assert!(disk.journal.is_none(), "prefix {fail_after}");
        assert_eq!(disk.dns, expected_dns, "prefix {fail_after}");
        let recovered = disk.reload_nodes()?;
        let target = &recovered["target"];
        assert_eq!(
            target.registration.installed_generation(),
            Some(Generation::MIN.saturating_add(1))
        );
        assert!(target.owns_hostname("a.example.com") && target.owns_hostname("b.example.com"));
        assert!(!recovered["first"].owns_hostname("a.example.com"));
        assert!(!recovered["second"].owns_hostname("b.example.com"));
        assert!(recovered["second"].owns_hostname("released.example.com"));
    }
    Ok(())
}

#[test]
fn activation_rejects_another_chain_at_the_same_generation() -> Result<(), TestError> {
    let ReplayFixture { mut handoff, .. } = replay_fixture()?;
    let certificate = &handoff
        .prepared()
        .ok_or_else(|| io::Error::other("missing fixture certificate"))?
        .certificate;
    let activation = HandoffActivationRequest {
        offer_id: handoff.id.clone(),
        node_id: handoff.target.node_id().to_owned().try_into()?,
        tailscale_ip: handoff.target.tailscale_ip().try_into()?,
        generation: certificate.generation,
        certificate_sha256: certificate.chain_sha256(),
    };
    handoff.validate_activation(&activation)?;
    if let HandoffPhase::Committing { bundle, .. } = &mut handoff.phase {
        bundle.certificate.certificate_chain_pem = "different certificate".to_owned();
    }
    assert!(matches!(
        handoff.validate_activation(&activation),
        Err(ControllerError::HandoffActivationCertificateMismatch(_))
    ));
    Ok(())
}
