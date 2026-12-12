//! Loopback wire tests: exercise the real TLS acceptor, Hyper connection
//! driver and backend transport, not just the request-handling helpers.
use super::*;
use btls::ssl::SslConnector;
use http_body_util::Empty;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

const TEST_DEADLINE: Duration = Duration::from_secs(15);

struct ProxyFixture {
    server: JoinSet<Result<(), ProxyError>>,
    address: SocketAddr,
    connector: SslConnector,
}

impl ProxyFixture {
    fn start(
        config: &NodeConfig,
        listener: TcpListener,
        handshake_timeout: Duration,
    ) -> Result<Self, BoxError> {
        let key = rcgen::KeyPair::generate()?;
        let certificate =
            rcgen::CertificateParams::new(config.hostnames().to_vec())?.self_signed(&key)?;
        let bundle = CertificateBundle {
            generation: Generation::MIN,
            hostnames: config.hostnames().to_vec(),
            certificate_chain_pem: certificate.pem(),
        };
        let mut connector = SslConnector::builder(SslMethod::tls())?;
        connector
            .cert_store_mut()?
            .add_cert(X509::from_der(certificate.der())?)?;
        connector.set_alpn_protos(b"\x08http/1.1")?;
        let mut server = JoinSet::new();
        let address = listener.local_addr()?;
        let task = {
            let proxy = ProxyState::new(Telemetry::default());
            proxy.set_routes(config)?;
            proxy.activate_tls(ProxyState::prepare_tls(&bundle, &key.serialize_pem())?)?;
            let owned = proxy.clone();
            drop(proxy);
            async move { owned.serve_listener(listener, handshake_timeout).await }
        };
        server.spawn(task);
        Ok(Self {
            server,
            address,
            connector: connector.build(),
        })
    }

    async fn connect(&self, host: &str) -> Result<tokio_btls::SslStream<TcpStream>, BoxError> {
        let ssl = self.connector.configure()?.into_ssl(host)?;
        let socket = TcpStream::connect(self.address).await?;
        let mut stream = tokio_btls::SslStream::new(ssl, socket)?;
        Pin::new(&mut stream).connect().await?;
        Ok(stream)
    }

    async fn stop(&mut self) -> Result<(), BoxError> {
        self.server.abort_all();
        if let Some(result) = self.server.join_next().await {
            match result {
                Err(error) if error.is_cancelled() => {}
                Err(error) => return Err(error.into()),
                Ok(Err(error)) => return Err(error.into()),
                Ok(Ok(())) => return Err(io::Error::other("proxy unexpectedly exited").into()),
            }
        }
        Ok(())
    }
}

async fn listener() -> io::Result<TcpListener> {
    TcpListener::bind(("127.0.0.1", 0)).await
}

async fn read_head(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<String> {
    let mut bytes = Vec::new();
    while bytes.len() < 16 * 1024 {
        bytes.push(stream.read_u8().await?);
        if bytes.ends_with(b"\r\n\r\n") {
            return String::from_utf8(bytes).map_err(io::Error::other);
        }
    }
    Err(io::Error::other("oversized HTTP head"))
}

async fn read_closed(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    let mut byte = [0];
    match stream.read(&mut byte).await {
        Ok(0) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionAborted
            ) =>
        {
            Ok(())
        }
        Ok(_) => Err(io::Error::other("connection returned data after shutdown")),
        Err(error) => Err(error),
    }
}

#[tokio::test]
async fn wire_get_and_head_stream_a_regular_file() -> Result<(), BoxError> {
    let directory = std::env::temp_dir().join(format!("certifex-wire-{:016x}", fastrand::u64(..)));
    fs::create_dir(&directory).await?;
    let cleanup = std::mem::DropGuard::new(directory, |path| {
        let _ = std::fs::remove_dir_all(path);
    });
    let path = cleanup.join("inventory.json");
    let contents = b"example inventory".repeat(8192);
    fs::write(&path, &contents).await?;
    let config = serde_json::from_value::<NodeConfig>(serde_json::json!({
        "node_id": "test", "domain": "example.com", "services": {},
        "fanouts": {"files": {"files": [{"path": "/inventory.json", "source": path}]}}
    }))?;
    let fixture = ProxyFixture::start(&config, listener().await?, TLS_HANDSHAKE_TIMEOUT)?;

    timeout(TEST_DEADLINE, async {
        for method in [Method::GET, Method::HEAD] {
            let tls = fixture.connect("files.example.com").await?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
            let is_head = method == Method::HEAD;
            let request = Request::builder()
                .method(method)
                .uri("/inventory.json")
                .header(HOST, "files.example.com")
                .header(CONNECTION, "close")
                .body(Empty::<Bytes>::new())?;
            let expected = contents.as_slice();
            let exchange = async move {
                let response = sender.send_request(request).await?;
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(
                    response.headers().get(CONTENT_TYPE),
                    Some(&HeaderValue::from_static("application/json"))
                );
                let body = response.into_body().collect().await?.to_bytes();
                if is_head {
                    assert!(body.is_empty());
                } else {
                    assert_eq!(body.as_ref(), expected);
                }
                Ok::<_, BoxError>(())
            };
            // The connection must be driven concurrently until the body ends.
            let (exchange, connection) = tokio::join!(exchange, connection);
            connection?;
            exchange?;
        }
        Ok::<_, BoxError>(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn stalled_tls_handshake_is_closed_without_stopping_listener() -> Result<(), BoxError> {
    let config = serde_json::from_value::<NodeConfig>(serde_json::json!({
        "node_id": "test", "domain": "example.com", "services": {"service": 80}
    }))?;
    let fixture = ProxyFixture::start(&config, listener().await?, Duration::from_millis(100))?;
    timeout(TEST_DEADLINE, async {
        for _ in 0..2 {
            let mut stalled = TcpStream::connect(fixture.address).await?;
            read_closed(&mut stalled).await?;
        }
        Ok::<_, BoxError>(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn upgraded_transports_are_bidirectional_and_close_with_proxy() -> Result<(), BoxError> {
    for http_upgrade in [false, true] {
        let backend_listener = listener().await?;
        let port = backend_listener.local_addr()?.port();
        let config = serde_json::from_value::<NodeConfig>(serde_json::json!({
            "node_id": "test", "domain": "example.com",
            "services": {"service": port},
            "fanouts": {"files": {"tcp_ranges": [{"path_prefix": "/", "first": 1, "last": 1, "port_start": port}]}}
        }))?;
        let mut fixture = ProxyFixture::start(&config, listener().await?, TLS_HANDSHAKE_TIMEOUT)?;
        timeout(TEST_DEADLINE, async {
            let mut frontend = fixture.connect(if http_upgrade { "service.example.com" } else { "files.example.com" }).await?;
            let request = if http_upgrade {
                b"GET /stream HTTP/1.1\r\nHost: service.example.com\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n".as_slice()
            } else {
                b"CONNECT /1 HTTP/1.1\r\nHost: files.example.com\r\n\r\n".as_slice()
            };
            frontend.write_all(request).await?;
            let (mut backend, _) = backend_listener.accept().await?;
            if http_upgrade {
                let request = read_head(&mut backend).await?;
                assert!(request.starts_with("GET /stream HTTP/1.1\r\n"), "{request}");
                backend.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n").await?;
            }
            let response = read_head(&mut frontend).await?;
            assert!(response.starts_with(if http_upgrade { "HTTP/1.1 101" } else { "HTTP/1.1 200" }), "{response}");
            frontend.write_all(b"ping").await?;
            let mut bytes = [0; 4];
            backend.read_exact(&mut bytes).await?;
            assert_eq!(&bytes, b"ping");
            backend.write_all(b"pong").await?;
            frontend.read_exact(&mut bytes).await?;
            assert_eq!(&bytes, b"pong");
            fixture.stop().await?;
            read_closed(&mut backend).await?;
            Ok::<_, BoxError>(())
        }).await??;
    }
    Ok(())
}
