//! An isolated, release-mode loopback resource measurement. This is not a
//! production admission limit. Client and server endpoints share the process,
//! so RSS and descriptor counts deliberately include the test clients.
use super::*;
use std::time::Instant;

#[derive(Debug)]
struct Sample {
    fds: usize,
    rss_kib: u64,
    high_water_kib: u64,
}

impl Sample {
    fn read() -> io::Result<Self> {
        let status = std::fs::read_to_string("/proc/self/status")?;
        let kib = |key: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .and_then(|value| value.split_ascii_whitespace().next())
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or_else(|| io::Error::other(format!("missing {key} in /proc/self/status")))
        };
        Ok(Self {
            fds: std::fs::read_dir("/proc/self/fd")?.count(),
            rss_kib: kib("VmRSS:")?,
            high_water_kib: kib("VmHWM:")?,
        })
    }

    fn report(&self, workload: &str, connections: usize, elapsed: Duration) {
        println!(
            "resource_probe workload={workload} connections={connections} fds={} rss_kib={} high_water_kib={} elapsed_us={}",
            self.fds,
            self.rss_kib,
            self.high_water_kib,
            elapsed.as_micros()
        );
    }
}

async fn wait_for_fds(expected: usize) -> Result<Sample, BoxError> {
    Ok(timeout(TEST_DEADLINE, async {
        loop {
            let sample = Sample::read()?;
            if sample.fds == expected {
                return Ok::<_, io::Error>(sample);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??)
}

async fn measure_handshakes(
    fixture: &ProxyFixture,
    baseline: usize,
    count: usize,
) -> Result<(), BoxError> {
    let start = Instant::now();
    let mut connections = Vec::with_capacity(count);
    for _ in 0..count {
        connections.push(TcpStream::connect(fixture.address).await?);
    }
    let sample = wait_for_fds(baseline + 2 * count).await?;
    sample.report("stalled-handshake", count, start.elapsed());
    drop(connections);
    wait_for_fds(baseline)
        .await?
        .report("released", 0, Duration::ZERO);
    Ok(())
}

async fn measure_tls(
    fixture: &ProxyFixture,
    baseline: usize,
    count: usize,
) -> Result<(), BoxError> {
    let start = Instant::now();
    let mut connections = Vec::with_capacity(count);
    for _ in 0..count {
        connections.push(fixture.connect("tunnel.example.com").await?);
    }
    let sample = wait_for_fds(baseline + 2 * count).await?;
    sample.report("idle-tls", count, start.elapsed());
    drop(connections);
    wait_for_fds(baseline)
        .await?
        .report("released", 0, Duration::ZERO);
    Ok(())
}

async fn measure_tunnels(
    fixture: &ProxyFixture,
    backend_listener: &TcpListener,
    baseline: usize,
    count: usize,
) -> Result<(), BoxError> {
    let start = Instant::now();
    let mut connections = Vec::with_capacity(count);
    for _ in 0..count {
        let mut frontend = fixture.connect("tunnel.example.com").await?;
        frontend
            .write_all(b"CONNECT /1 HTTP/1.1\r\nHost: tunnel.example.com\r\n\r\n")
            .await?;
        let (backend, _) = backend_listener.accept().await?;
        let response = read_head(&mut frontend).await?;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        connections.push((frontend, backend));
    }
    let sample = wait_for_fds(baseline + 4 * count).await?;
    sample.report("tcp-tunnel", count, start.elapsed());
    drop(connections);
    wait_for_fds(baseline)
        .await?
        .report("released", 0, Duration::ZERO);
    Ok(())
}

#[tokio::test]
#[ignore = "isolated process resource measurement; run explicitly in release mode"]
async fn proxy_resource_probe() -> Result<(), BoxError> {
    let backend = listener().await?;
    let port = backend.local_addr()?.port();
    let config = serde_json::from_value::<NodeConfig>(serde_json::json!({
        "node_id": "resource-probe", "domain": "example.com", "services": {},
        "fanouts": {"tunnel": {"tcp_ranges": [{"path_prefix": "/", "first": 1, "last": 1, "port_start": port}]}}
    }))?;
    let mut fixture = ProxyFixture::start(&config, listener().await?, Duration::from_secs(60))?;
    let baseline = Sample::read()?;
    baseline.report("baseline", 0, Duration::ZERO);
    timeout(Duration::from_secs(120), async {
        for count in [1, 32, 128] {
            measure_handshakes(&fixture, baseline.fds, count).await?;
            measure_tls(&fixture, baseline.fds, count).await?;
            measure_tunnels(&fixture, &backend, baseline.fds, count).await?;
        }
        Ok::<_, BoxError>(())
    })
    .await??;
    drop(backend);
    fixture.stop().await?;
    drop(fixture);
    Ok(())
}
