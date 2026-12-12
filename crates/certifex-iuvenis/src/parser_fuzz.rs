//! Reproducible, bounded mutational fuzzing of both wire/config boundaries.
//! Accepted values must be safe to serialize and re-parse without drift.
use certifex_core::{NodeConfig, NodeIdentity, NodeRegistration};
use std::net::IpAddr;

fn mutate(seed: &[u8], rng: &mut fastrand::Rng) -> Vec<u8> {
    let mut bytes = seed.to_vec();
    for _ in 0..rng.usize(1..=8) {
        let index = rng.usize(..=bytes.len());
        match rng.u8(0..3) {
            0 if index < bytes.len() => {
                bytes.remove(index);
            }
            1 if index < bytes.len() => {
                bytes[index] = rng.u8(..);
            }
            _ => bytes.insert(index, rng.u8(..)),
        }
    }
    bytes
}

#[test]
fn config_parser_mutation_corpus() -> Result<(), Box<dyn std::error::Error>> {
    let seeds: &[&[u8]] = &[
        b"node_id = \"node\"\ndomain = \"example.com\"\n[services]\nsvc = 8080\n",
        b"node_id = \"node\"\ndomain = \"example.com\"\n[services]\nsvc = 65535\n",
        b"node_id = \"node\"\ndomain = \"example.com\"\n[services]\n",
    ];
    let mut rng = fastrand::Rng::with_seed(0xc3_47_1f_e8);
    for seed in seeds {
        for _ in 0..2048 {
            let bytes = mutate(seed, &mut rng);
            let Ok(input) = std::str::from_utf8(&bytes) else {
                continue;
            };
            if let Ok(config) = toml::from_str::<NodeConfig>(input) {
                let serialized = toml::to_string(&config)?;
                let roundtrip: NodeConfig = toml::from_str(&serialized)?;
                assert_eq!(roundtrip, config);
                // The exact config output must also be accepted by the
                // independent, signed registration boundary.
                let key = NodeIdentity::generate()?;
                let names = config.hostnames().to_vec();
                let csr = key.csr_pem(&names)?;
                let registration = NodeRegistration::new(
                    config.node_id().to_owned(),
                    IpAddr::from([100, 64, 0, 1]),
                    names,
                    csr,
                    None,
                )?;
                assert_eq!(registration.hostnames(), config.hostnames());
            }
        }
    }
    Ok(())
}

#[test]
fn registration_parser_mutation_corpus() -> Result<(), Box<dyn std::error::Error>> {
    let key = NodeIdentity::generate()?;
    let names = vec!["a.example.com".to_owned(), "z.example.com".to_owned()];
    let registration = NodeRegistration::new(
        "node".to_owned(),
        IpAddr::from([100, 64, 0, 1]),
        names.clone(),
        key.csr_pem(&names)?,
        None,
    )?;
    let seed = serde_json::to_vec(&registration)?;
    let mut rng = fastrand::Rng::with_seed(0xa6_53_4c_92);
    for _ in 0..4096 {
        let bytes = mutate(&seed, &mut rng);
        if let Ok(parsed) = serde_json::from_slice::<NodeRegistration>(&bytes) {
            let roundtrip: NodeRegistration =
                serde_json::from_slice(&serde_json::to_vec(&parsed)?)?;
            assert_eq!(roundtrip, parsed);
            assert!(parsed.same_key(&registration));
            assert_eq!(parsed.hostnames(), names);
        }
    }
    Ok(())
}
