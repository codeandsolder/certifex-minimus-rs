mod certificate;
mod proxy;
mod registrar;
mod telemetry;

use std::{
    fs, io,
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use certifex_core::{
    CertificateBundle, HandoffActivationRequest, HandoffApproval, NodeConfig, NodeIdentity,
    NodeRegistration, RegistrationResponse,
};
use clap::Parser;
use proxy::ProxyState;
use registrar::RegistrarClient;
use telemetry::Telemetry;
use tokio::time::{Instant, sleep};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(version, about = "Certifex node agent and HTTPS ingress")]
struct Args {
    #[arg(long, default_value = "/etc/certifex-minimus/node.toml")]
    config: PathBuf,

    #[arg(long, default_value = "/var/lib/certifex-minimus")]
    state_dir: PathBuf,

    #[arg(long, default_value_t = 443)]
    https_port: u16,

    #[arg(long, default_value_t = 21_600)]
    poll_seconds: u64,

    #[arg(long, default_value_t = 30)]
    retry_seconds: u64,

    #[arg(long, default_value_t = 2)]
    config_check_seconds: u64,

    #[arg(long)]
    once: bool,

    #[arg(long, conflicts_with_all = ["approve_handoff", "once"])]
    offer_handoff: bool,

    #[arg(long, value_name = "OFFER_ID", conflicts_with_all = ["offer_handoff", "once"])]
    approve_handoff: Option<String>,

    #[arg(long)]
    metrics_endpoint: Option<String>,

    #[arg(long)]
    metrics_instance: Option<String>,

    #[arg(long, default_value = "/var/lib/certifex-minimus/metrics-iuvenis")]
    metrics_spool_dir: PathBuf,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    let client = RegistrarClient::new();
    let tailscale_ip = detect_tailscale_ip()?;
    if args.offer_handoff || args.approve_handoff.is_some() {
        run_handoff_command(&client, &args, tailscale_ip).await?;
        return Ok(());
    }

    let metrics_instance = args
        .metrics_instance
        .clone()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "unknown".to_string());
    let proxy = ProxyState::new(Telemetry::new(
        args.metrics_endpoint.as_deref(),
        &metrics_instance,
        &args.metrics_spool_dir,
    )?);
    prepare_proxy(&args, &proxy)?;

    let result = if args.once {
        let result = match tokio::fs::read(&args.config).await {
            Ok(bytes) => reconcile(&client, &args, &proxy, tailscale_ip, &bytes).await,
            Err(error) => Err(error.into()),
        };
        if result.is_ok() {
            proxy.telemetry().reconcile_ok();
        } else {
            proxy.telemetry().reconcile_failed();
        }
        result
    } else {
        tokio::select! {
            result = proxy.serve(tailscale_ip, args.https_port) => result.map_err(Into::into),
            result = reconciliation_loop(&client, &args, &proxy, tailscale_ip) => result,
        }
    };
    drop(proxy);
    result
}

async fn run_handoff_command(
    client: &RegistrarClient,
    args: &Args,
    tailscale_ip: IpAddr,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let config: NodeConfig = toml::from_str(&fs::read_to_string(&args.config)?)?;
    let registrar = config.registrar_url();

    if args.offer_handoff {
        let hostnames = config.hostnames().to_vec();
        fs::create_dir_all(&args.state_dir)?;
        let identity = load_or_create_identity(&args.state_dir.join("node-key.pem"))?;
        let csr_pem = identity.csr_pem(&hostnames)?;
        let registration = NodeRegistration::new(
            config.node_id().to_owned(),
            tailscale_ip,
            hostnames,
            csr_pem,
            None,
        )?;
        let response = client
            .offer_handoff(&format!("{registrar}/v1/handoff/offer"), &registration)
            .await?;
        println!("offer_id={}", response.offer_id);
        println!("target_node_id={}", response.target_node_id);
        println!("source_node_ids={}", response.source_node_ids.join(","));
        println!("hostnames={}", response.hostnames.join(","));
        return Ok(());
    }

    if let Some(offer_id) = &args.approve_handoff {
        let hostnames = config.hostnames().to_vec();
        fs::create_dir_all(&args.state_dir)?;
        let identity = load_or_create_identity(&args.state_dir.join("node-key.pem"))?;
        let csr_pem = identity.csr_pem(&hostnames)?;
        let approval = HandoffApproval {
            offer_id: offer_id.clone(),
            source: NodeRegistration::new(
                config.node_id().to_owned(),
                tailscale_ip,
                hostnames,
                csr_pem,
                None,
            )?,
        };
        let response = client
            .approve_handoff(&format!("{registrar}/v1/handoff/approve"), &approval)
            .await?;
        println!("offer_id={}", response.offer_id);
        println!("ready={}", response.ready);
        println!(
            "remaining_node_ids={}",
            response.remaining_node_ids.join(",")
        );
    }
    Ok(())
}

async fn reconciliation_loop(
    client: &RegistrarClient,
    args: &Args,
    proxy: &ProxyState,
    bound_tailscale_ip: IpAddr,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    loop {
        if let Ok(current_ip) = detect_tailscale_ip()
            && current_ip != bound_tailscale_ip
        {
            return Err(tailscale_ip_changed(bound_tailscale_ip, current_ip).into());
        }
        // Track the last attempted configuration even on failure. Otherwise a
        // single edit that causes reconciliation to fail defeats retry backoff
        // on every subsequent config poll.
        let (baseline, result) = match tokio::fs::read(&args.config).await {
            Ok(bytes) => {
                let result = reconcile(client, args, proxy, bound_tailscale_ip, &bytes).await;
                (Some(bytes), result)
            }
            Err(error) => (None, Err(error.into())),
        };
        let delay = match result {
            Ok(()) => {
                proxy.telemetry().reconcile_ok();
                Duration::from_secs(args.poll_seconds.saturating_add(fastrand::u64(0..=900)))
            }
            Err(error) => {
                proxy.telemetry().reconcile_failed();
                warn!(%error, "registration failed; retrying");
                Duration::from_secs(args.retry_seconds.saturating_add(fastrand::u64(0..=15)))
            }
        };
        wait_for_reconcile_trigger(
            &args.config,
            baseline.as_deref(),
            delay,
            args.config_check_seconds,
            bound_tailscale_ip,
        )
        .await;
    }
}

fn prepare_proxy(
    args: &Args,
    proxy: &ProxyState,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let config: NodeConfig = toml::from_str(&fs::read_to_string(&args.config)?)?;
    proxy.set_routes(&config)?;
    fs::create_dir_all(&args.state_dir)?;
    let key_path = args.state_dir.join("node-key.pem");
    let identity = load_or_create_identity(&key_path)?;
    if !config.hostnames().is_empty() {
        let restored = (|| -> Result<_, Box<dyn std::error::Error + Send + Sync>> {
            let Some(bundle) = read_certificate(&args.state_dir)? else {
                return Ok(None);
            };
            // Validate the persisted bundle itself. A config edit may be
            // pending; still serve the previously issued names during repair.
            certificate::validate_bundle(&bundle, &bundle.hostnames, &identity)?;
            Ok(Some(ProxyState::prepare_tls(
                &bundle,
                &identity.private_key_pem(),
            )?))
        })();
        match restored {
            Ok(Some(active)) => {
                proxy.activate_tls(active)?;
                info!("loaded previously installed TLS certificate");
            }
            Ok(None) => {}
            Err(error) => {
                warn!(%error, "installed TLS state is unusable; registration will repair it");
            }
        }
    }
    Ok(())
}

async fn reconcile(
    client: &RegistrarClient,
    args: &Args,
    proxy: &ProxyState,
    tailscale_ip: IpAddr,
    config_bytes: &[u8],
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let config: NodeConfig = toml::from_str(std::str::from_utf8(config_bytes)?)?;
    let hostnames = config.hostnames().to_vec();
    proxy.set_routes(&config)?;
    let state_dir = args.state_dir.clone();
    let (identity, hostnames, csr_pem) = tokio::task::spawn_blocking(move || {
        fs::create_dir_all(&state_dir)?;
        let identity = load_or_create_identity(&state_dir.join("node-key.pem"))?;
        let csr_pem = identity.csr_pem(&hostnames)?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>((identity, hostnames, csr_pem))
    })
    .await??;
    let installed_generation = proxy.installed_generation()?;
    let registration = NodeRegistration::new(
        config.node_id().to_owned(),
        tailscale_ip,
        hostnames,
        csr_pem,
        installed_generation,
    )?;

    let endpoint = format!("{}/v2/register", config.registrar_url());
    let response = client.register(&endpoint, &registration).await?;

    let (certificate, offer_id) = match response {
        RegistrationResponse::Deregistered if registration.hostnames().is_empty() => {
            let state_dir = args.state_dir.clone();
            tokio::task::spawn_blocking(move || clear_certificate_state(&state_dir)).await??;
            proxy.clear_tls()?;
            info!(node_id = %config.node_id(), "registration relinquished all hostnames and disabled TLS ingress");
            return Ok(());
        }
        RegistrationResponse::Unchanged
            if !registration.hostnames().is_empty() && installed_generation.is_some() =>
        {
            info!(node_id = %config.node_id(), ?installed_generation, "registration reconciled");
            return Ok(());
        }
        RegistrationResponse::Install { certificate } if !registration.hostnames().is_empty() => {
            (certificate, None)
        }
        RegistrationResponse::ActivateHandoff {
            certificate,
            offer_id,
        } if !registration.hostnames().is_empty() => (certificate, Some(offer_id)),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "registrar action is incompatible with local registration state",
            )
            .into());
        }
    };
    if installed_generation.is_some_and(|generation| certificate.generation < generation) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "registrar attempted certificate generation rollback",
        )
        .into());
    }
    let generation = certificate.generation;
    let certificate_sha256 = certificate.chain_sha256();
    let state_dir = args.state_dir.clone();
    let tls_proxy = proxy.clone();
    tokio::task::spawn_blocking(move || {
        certificate::validate_bundle(&certificate, registration.hostnames(), &identity)?;
        let active = ProxyState::prepare_tls(&certificate, &identity.private_key_pem())?;
        install_certificate(&state_dir, &certificate)?;
        tls_proxy.activate_tls(active)?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await??;
    proxy.telemetry().certificate_installed(generation);
    info!(node_id = %config.node_id(), %generation, "validated, installed, and activated certificate generation");
    if let Some(offer_id) = offer_id {
        client
            .activate_handoff(
                &format!("{}/v1/handoff/activate", config.registrar_url()),
                &HandoffActivationRequest {
                    offer_id,
                    node_id: config.node_id().to_owned().try_into()?,
                    tailscale_ip: tailscale_ip.try_into()?,
                    generation,
                    certificate_sha256,
                },
            )
            .await?;
        info!(node_id = %config.node_id(), %generation, "hostname handoff committed after destination certificate activation");
    }
    Ok(())
}

async fn wait_for_reconcile_trigger(
    path: &Path,
    baseline: Option<&[u8]>,
    timeout: Duration,
    check_seconds: u64,
    bound_tailscale_ip: IpAddr,
) {
    let started = Instant::now();
    let check = Duration::from_secs(check_seconds.max(1));
    loop {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return;
        }
        sleep(check.min(remaining)).await;
        let current = tokio::fs::read(path).await;
        if config_changed(baseline, &current) {
            return;
        }
        if detect_tailscale_ip().is_ok_and(|current_ip| current_ip != bound_tailscale_ip) {
            return;
        }
    }
}

fn config_changed(baseline: Option<&[u8]>, current: &io::Result<Vec<u8>>) -> bool {
    baseline != current.as_deref().ok()
}

fn tailscale_ip_changed(bound: IpAddr, current: IpAddr) -> io::Error {
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        format!(
            "Tailscale IPv4 changed from {bound} to {current}; restart required to rebind HTTPS"
        ),
    )
}

fn load_or_create_identity(
    path: &Path,
) -> Result<NodeIdentity, Box<dyn std::error::Error + Send + Sync>> {
    match fs::read_to_string(path) {
        Ok(pem) => return Ok(NodeIdentity::from_private_key_pem(&pem)?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let identity = NodeIdentity::generate()?;
    match write_private_key(path, &identity.private_key_pem()) {
        Ok(()) => Ok(identity),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(
            NodeIdentity::from_private_key_pem(&fs::read_to_string(path)?)?,
        ),
        Err(error) => Err(error.into()),
    }
}

const CERTIFICATE_STATE_FILE: &str = "certificate.json";

fn read_certificate(state_dir: &Path) -> io::Result<Option<CertificateBundle>> {
    match fs::read(state_dir.join(CERTIFICATE_STATE_FILE)) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(io::Error::other),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn install_certificate(state_dir: &Path, certificate: &CertificateBundle) -> io::Result<()> {
    atomic_write(
        &state_dir.join(CERTIFICATE_STATE_FILE),
        &serde_json::to_vec(certificate).map_err(io::Error::other)?,
    )
}

fn clear_certificate_state(state_dir: &Path) -> io::Result<()> {
    match fs::remove_file(state_dir.join(CERTIFICATE_STATE_FILE)) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    sync_directory(state_dir)
}

fn atomic_write(path: &Path, contents: &[u8]) -> io::Result<()> {
    use std::io::Write;

    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "state path has no parent directory",
        )
    })?;
    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "state path has no UTF-8 filename",
            )
        })?;
    let temporary = parent.join(format!(".{filename}.{:016x}.tmp", fastrand::u64(..)));

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    let result = (|| {
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)?;
        sync_directory(parent)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn sync_directory(path: &Path) -> io::Result<()> {
    fs::File::open(path)?.sync_all()
}

fn detect_tailscale_ip() -> io::Result<IpAddr> {
    let mut fallback = Vec::new();

    for interface in if_addrs::get_if_addrs()? {
        if !interface.is_oper_up() {
            continue;
        }
        let IpAddr::V4(ip) = interface.ip() else {
            continue;
        };
        if !certifex_core::is_tailscale_ipv4(IpAddr::V4(ip)) {
            continue;
        }
        if interface.name.to_ascii_lowercase().contains("tailscale") {
            return Ok(IpAddr::V4(ip));
        }
        fallback.push(ip);
    }

    fallback.sort_unstable();
    fallback.dedup();
    match fallback.as_slice() {
        [ip] => Ok(IpAddr::V4(*ip)),
        [] => Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no Tailscale IPv4 address found",
        )),
        _ => Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "multiple CGNAT IPv4 addresses found without an identifiable Tailscale interface",
        )),
    }
}

#[cfg(unix)]
fn write_private_key(path: &Path, pem: &str) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "private key path has no parent directory",
        )
    })?;
    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "private key path has no UTF-8 filename",
            )
        })?;
    let temporary = parent.join(format!(".{filename}.{:016x}.tmp", fastrand::u64(..)));

    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let mut file = options.open(&temporary)?;
    let result = (|| {
        file.write_all(pem.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::hard_link(&temporary, path)?;
        fs::remove_file(&temporary)?;
        sync_directory(parent)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(not(unix))]
fn write_private_key(path: &Path, pem: &str) -> io::Result<()> {
    fs::write(path, pem)
}

#[cfg(test)]
mod tests {
    use super::*;
    use certifex_core::Generation;
    use std::net::Ipv4Addr;

    #[test]
    fn atomic_write_replaces_state_without_leaving_temp_files() -> io::Result<()> {
        let directory =
            std::env::temp_dir().join(format!("certifex-node-state-{:016x}", fastrand::u64(..)));
        fs::create_dir_all(&directory)?;
        let path = directory.join("state");

        atomic_write(&path, b"1")?;
        atomic_write(&path, b"2")?;
        assert_eq!(fs::read(&path)?, b"2");
        assert_eq!(fs::read_dir(&directory)?.count(), 1);

        fs::remove_dir_all(directory)
    }

    #[test]
    fn certificate_generation_and_material_are_one_durable_record() -> io::Result<()> {
        let directory =
            std::env::temp_dir().join(format!("certifex-bundle-{:016x}", fastrand::u64(..)));
        fs::create_dir(&directory)?;
        let cleanup = std::mem::DropGuard::new(directory, |path| {
            let _ = fs::remove_dir_all(path);
        });
        // Legacy split state is deliberately not trusted.
        fs::write(cleanup.join("certificate.pem"), b"old certificate")?;
        fs::write(cleanup.join("certificate-generation"), b"3")?;
        assert!(read_certificate(&cleanup)?.is_none());
        let mut bundle = CertificateBundle {
            generation: Generation::MIN.saturating_add(6),
            hostnames: vec!["example.com".to_owned()],
            certificate_chain_pem: "certificate seven".to_owned(),
        };
        install_certificate(&cleanup, &bundle)?;
        assert_eq!(read_certificate(&cleanup)?, Some(bundle.clone()));
        bundle.generation = Generation::MIN.saturating_add(7);
        bundle.certificate_chain_pem = "certificate eight".to_owned();
        // An interrupted write cannot change the active record.
        fs::write(
            cleanup.join(".certificate.json.interrupted.tmp"),
            b"partial",
        )?;
        assert_eq!(
            read_certificate(&cleanup)?.map(|record| record.generation.get()),
            Some(7)
        );
        install_certificate(&cleanup, &bundle)?;
        assert_eq!(read_certificate(&cleanup)?, Some(bundle));
        clear_certificate_state(&cleanup)?;
        assert!(read_certificate(&cleanup)?.is_none());
        Ok(())
    }

    #[test]
    fn clearing_certificate_state_preserves_node_identity() -> io::Result<()> {
        let directory =
            std::env::temp_dir().join(format!("certifex-node-clear-{:016x}", fastrand::u64(..)));
        fs::create_dir_all(&directory)?;
        fs::write(directory.join(CERTIFICATE_STATE_FILE), b"certificate")?;
        fs::write(directory.join("node-key.pem"), b"private-key")?;

        clear_certificate_state(&directory)?;

        assert!(read_certificate(&directory)?.is_none());
        assert_eq!(fs::read(directory.join("node-key.pem"))?, b"private-key");
        fs::remove_dir_all(directory)
    }

    #[cfg(unix)]
    #[test]
    fn private_key_publish_is_atomic_and_does_not_overwrite() -> io::Result<()> {
        let directory =
            std::env::temp_dir().join(format!("certifex-key-publish-{:016x}", fastrand::u64(..)));
        fs::create_dir_all(&directory)?;
        let path = directory.join("node-key.pem");

        write_private_key(&path, "first")?;
        assert!(write_private_key(&path, "second").is_err());
        assert_eq!(fs::read_to_string(&path)?, "first");
        assert_eq!(fs::read_dir(&directory)?.count(), 1);

        fs::remove_dir_all(directory)
    }

    #[test]
    fn unchanged_invalid_or_unreadable_config_does_not_defeat_retry_backoff() {
        let invalid = b"invalid toml";
        assert!(!config_changed(Some(invalid), &Ok(invalid.to_vec())));
        assert!(config_changed(Some(invalid), &Ok(b"fixed".to_vec())));
        assert!(config_changed(
            Some(invalid),
            &Err(io::Error::from(io::ErrorKind::NotFound))
        ));
        assert!(!config_changed(
            None,
            &Err(io::Error::from(io::ErrorKind::NotFound))
        ));
        assert!(config_changed(None, &Ok(invalid.to_vec())));
    }

    #[test]
    fn tailscale_ip_change_requests_rebind_restart() {
        let error =
            tailscale_ip_changed(IpAddr::from([100, 64, 0, 1]), IpAddr::from([100, 64, 0, 2]));
        assert_eq!(error.kind(), io::ErrorKind::AddrNotAvailable);
        assert!(error.to_string().contains("restart required"));
    }

    #[test]
    fn recognizes_tailscale_ipv4_range() {
        assert!(certifex_core::is_tailscale_ipv4(IpAddr::V4(Ipv4Addr::new(
            100, 64, 0, 1
        ))));
        assert!(certifex_core::is_tailscale_ipv4(IpAddr::V4(Ipv4Addr::new(
            100, 127, 255, 254
        ))));
        assert!(!certifex_core::is_tailscale_ipv4(IpAddr::V4(
            Ipv4Addr::new(100, 63, 255, 255)
        )));
        assert!(!certifex_core::is_tailscale_ipv4(IpAddr::V4(
            Ipv4Addr::new(100, 128, 0, 1)
        )));
    }
}
