use std::{
    collections::BTreeMap,
    convert::Infallible,
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::{Arc, RwLock},
    time::Duration,
};

use crate::telemetry::Telemetry;
use btls::{
    pkey::PKey,
    ssl::{AlpnError, Ssl, SslAcceptor, SslMethod, SslVersion, select_next_proto},
    stack::Stack,
    x509::X509,
};
use bytes::Bytes;
use certifex_core::{CertificateBundle, FanoutConfig, Generation, NodeConfig, TcpRangeRoute};
use futures_util::TryStreamExt;
use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
use hyper::{
    Method, Request, Response, StatusCode, Uri, Version,
    body::{Frame, Incoming},
    header::{
        ALLOW, CACHE_CONTROL, CONNECTION, CONTENT_TYPE, HOST, HeaderName, HeaderValue,
        PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TE, TRAILER, TRANSFER_ENCODING, UPGRADE,
    },
    service::service_fn,
};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder,
};
use thiserror::Error;
use tokio::{
    fs,
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};
use tokio_util::io::ReaderStream;
use tracing::{debug, info, warn};

const FORWARDED: HeaderName = HeaderName::from_static("forwarded");
const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");
const PROXY_CONNECTION: HeaderName = HeaderName::from_static("proxy-connection");
const KEEP_ALIVE: HeaderName = HeaderName::from_static("keep-alive");
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TUNNEL_BUFFER_BYTES: usize = 64 * 1024;

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type ProxyBody = BoxBody<Bytes, BoxError>;
type BackendClient = Client<HttpConnector, Incoming>;

#[derive(Clone)]
enum Route {
    Http(u16),
    Fanout(Arc<FanoutConfig>),
}

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("proxy state I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid proxy certificate PEM: {0}")]
    Pem(#[from] pem::PemError),
    #[error("proxy certificate file contains no certificates")]
    EmptyCertificateChain,
    #[error("proxy key PEM has unexpected tag `{0}`")]
    UnexpectedKeyTag(String),
    #[error("invalid TLS certificate/key pair: {0}")]
    Tls(#[from] btls::error::ErrorStack),
    #[error("proxy TLS configuration lock is poisoned")]
    PoisonedTlsLock,
    #[error("HTTPS connection task failed: {0}")]
    ConnectionTask(#[from] tokio::task::JoinError),
    #[error("proxy route table lock is poisoned")]
    PoisonedRoutesLock,
}

pub struct ActiveTls {
    acceptor: Arc<SslAcceptor>,
    generation: Generation,
}

#[derive(Clone)]
pub struct ProxyState {
    tls: Arc<RwLock<Option<ActiveTls>>>,
    routes: Arc<RwLock<BTreeMap<String, Route>>>,
    telemetry: Telemetry,
}

// HTTP/1 can hand its transport off exactly once. The request service
// publishes that handoff to its owning connection task rather than spawning
// a tunnel with an independent lifetime.
enum Tunnel {
    Http {
        frontend: hyper::upgrade::OnUpgrade,
        backend: hyper::upgrade::OnUpgrade,
        host: String,
    },
    Tcp {
        frontend: hyper::upgrade::OnUpgrade,
        backend: TcpStream,
        host: String,
        port: u16,
    },
}

impl Tunnel {
    async fn relay(self) {
        match self {
            Self::Http {
                frontend,
                backend,
                host,
            } => tunnel_upgrade(frontend, backend, host).await,
            Self::Tcp {
                frontend,
                backend,
                host,
                port,
            } => tunnel_connect(frontend, backend, host, port).await,
        }
    }
}

struct ConnectionContext {
    peer: SocketAddr,
    client: BackendClient,
    telemetry: Telemetry,
    tunnels: mpsc::Sender<Tunnel>,
}

impl ConnectionContext {
    fn handoff(&self, tunnel: Tunnel) -> bool {
        if let Err(error) = self.tunnels.try_send(tunnel) {
            warn!(peer = %self.peer, %error, "connection cannot accept another upgrade");
            return false;
        }
        true
    }
}

impl ProxyState {
    #[must_use = "the returned state owns the proxy routes and TLS configuration"]
    pub fn new(telemetry: Telemetry) -> Self {
        Self {
            tls: Arc::new(RwLock::new(None)),
            routes: Arc::new(RwLock::new(BTreeMap::new())),
            telemetry,
        }
    }

    #[must_use = "the returned reference provides access to the proxy telemetry"]
    pub const fn telemetry(&self) -> &Telemetry {
        &self.telemetry
    }

    /// Replaces the hostname routing table from the current node configuration.
    ///
    /// # Errors
    /// Returns an error if the route table lock is poisoned.
    pub fn set_routes(&self, config: &NodeConfig) -> Result<(), ProxyError> {
        let domain = config.canonical_domain();
        let mut routes = BTreeMap::new();
        for (label, port) in config.services() {
            routes.insert(format!("{label}.{domain}"), Route::Http(port.get()));
        }
        for (label, fanout) in config.fanouts() {
            routes.insert(
                format!("{label}.{domain}"),
                Route::Fanout(Arc::new(fanout.clone())),
            );
        }
        *self
            .routes
            .write()
            .map_err(|_| ProxyError::PoisonedRoutesLock)? = routes;
        Ok(())
    }

    /// Builds a fresh TLS configuration from a single certificate bundle and
    /// the node key. Does not publish it or change the current acceptor.
    /// # Errors
    /// Returns an error when the certificate or key is malformed or mismatched.
    pub fn prepare_tls(bundle: &CertificateBundle, key_pem: &str) -> Result<ActiveTls, ProxyError> {
        let certificate_pem = &bundle.certificate_chain_pem;
        let certificates = pem::parse_many(certificate_pem.as_bytes())?
            .into_iter()
            .filter(|block| block.tag() == "CERTIFICATE")
            .map(|block| X509::from_der(block.contents()))
            .collect::<Result<Vec<_>, _>>()?;
        if certificates.is_empty() {
            return Err(ProxyError::EmptyCertificateChain);
        }
        let key = pem::parse(key_pem.as_bytes())?;
        if key.tag() != "PRIVATE KEY" {
            return Err(ProxyError::UnexpectedKeyTag(key.tag().to_owned()));
        }
        let key = PKey::private_key_from_pem(key_pem.as_bytes())?;
        let mut config = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
        config.set_min_proto_version(Some(SslVersion::TLS1_2))?;
        let mut chain = Stack::new()?;
        for certificate in certificates {
            chain.push(certificate)?;
        }
        config.set_certificate_chain(&chain)?;
        config.set_private_key(&key)?;
        config.check_private_key()?;
        config.set_alpn_select_callback(|_, offered| {
            select_next_proto(b"\x08http/1.1\x02h2", offered).ok_or(AlpnError::NOACK)
        })?;
        Ok(ActiveTls {
            acceptor: Arc::new(config.build()),
            generation: bundle.generation,
        })
    }

    /// Publishes a fully constructed acceptor. Existing connections retain
    /// their old acceptor; only subsequent handshakes use the new generation.
    /// # Errors
    /// Returns an error if the TLS state lock is poisoned.
    pub fn activate_tls(&self, active: ActiveTls) -> Result<(), ProxyError> {
        *self.tls.write().map_err(|_| ProxyError::PoisonedTlsLock)? = Some(active);
        Ok(())
    }

    /// Serves HTTPS forever on the supplied Tailscale address and port.
    ///
    /// Dropping the server aborts its connection tasks and their tunnels.
    ///
    /// # Errors
    /// Returns an error if binding fails or a connection task panics.
    /// Individual protocol failures remain isolated to the connection.
    pub async fn serve(&self, ip: IpAddr, port: u16) -> Result<(), ProxyError> {
        let listener = TcpListener::bind(SocketAddr::new(ip, port)).await?;
        self.serve_listener(listener, TLS_HANDSHAKE_TIMEOUT).await
    }

    async fn serve_listener(
        &self,
        listener: TcpListener,
        handshake_timeout: Duration,
    ) -> Result<(), ProxyError> {
        let mut connector = HttpConnector::new();
        connector.enforce_http(true);
        connector.set_connect_timeout(Some(TCP_CONNECT_TIMEOUT));
        let mut client_builder = Client::builder(TokioExecutor::new());
        client_builder.set_host(false);
        let client = client_builder.build(connector);
        info!(address = %listener.local_addr()?, "HTTPS proxy listening");

        let mut connections = JoinSet::new();
        loop {
            let accepted = tokio::select! {
                result = connections.join_next(), if !connections.is_empty() => {
                    if let Some(result) = result { result?; }
                    continue;
                }
                accepted = listener.accept() => accepted,
            };
            let (stream, peer) = match accepted {
                Ok(connection) => connection,
                Err(error) => {
                    warn!(%error, "failed to accept HTTPS connection");
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                    continue;
                }
            };
            let Some(tls_config) = self.current_tls_config()? else {
                debug!(%peer, "dropping connection because no certificate is installed yet");
                continue;
            };
            let proxy = self.clone();
            let client = client.clone();
            connections.spawn(async move {
                proxy
                    .serve_connection(stream, peer, tls_config, client, handshake_timeout)
                    .await;
            });
        }
    }

    async fn serve_connection(
        self,
        stream: TcpStream,
        peer: SocketAddr,
        tls_config: Arc<SslAcceptor>,
        client: BackendClient,
        handshake_timeout: Duration,
    ) {
        let handshake = async {
            let ssl = Ssl::new(tls_config.context())?;
            let mut tls = tokio_btls::SslStream::new(ssl, stream)?;
            timeout(handshake_timeout, Pin::new(&mut tls).accept())
                .await
                .map_err(io::Error::other)?
                .map_err(io::Error::other)?;
            Ok::<_, ProxyError>(tls)
        };
        let tls = match handshake.await {
            Ok(tls) => tls,
            Err(error) => {
                self.telemetry.tls_handshake_failed();
                debug!(%peer, %error, "TLS handshake failed");
                return;
            }
        };
        let (sender, mut tunnels) = mpsc::channel(1);
        let context = Arc::new(ConnectionContext {
            peer,
            client,
            telemetry: self.telemetry,
            tunnels: sender,
        });
        let routes = self.routes;
        let service = service_fn(move |request| {
            proxy_request(request, Arc::clone(&routes), Arc::clone(&context))
        });
        if let Err(error) = Builder::new(TokioExecutor::new())
            .serve_connection_with_upgrades(TokioIo::new(tls), service)
            .await
        {
            debug!(%peer, %error, "HTTPS connection ended with error");
            return;
        }
        // Hyper relinquishes the HTTP/1 transport before resolving the
        // connection future. The handoff has already been published by then.
        // Ordinary connections leave this mailbox empty.
        if let Ok(tunnel) = tunnels.try_recv() {
            tunnel.relay().await;
        }
    }

    /// Returns the generation of the active TLS configuration, if known.
    ///
    /// # Errors
    /// Returns an error if the TLS state lock is poisoned.
    pub fn installed_generation(&self) -> Result<Option<Generation>, ProxyError> {
        Ok(self
            .tls
            .read()
            .map_err(|_| ProxyError::PoisonedTlsLock)?
            .as_ref()
            .map(|active| active.generation))
    }

    /// Stops serving the currently installed certificate for future handshakes.
    ///
    /// Existing TLS connections retain the configuration they already cloned.
    ///
    /// # Errors
    /// Returns an error if the TLS state lock is poisoned.
    pub fn clear_tls(&self) -> Result<(), ProxyError> {
        *self.tls.write().map_err(|_| ProxyError::PoisonedTlsLock)? = None;
        Ok(())
    }

    fn current_tls_config(&self) -> Result<Option<Arc<SslAcceptor>>, ProxyError> {
        Ok(self
            .tls
            .read()
            .map_err(|_| ProxyError::PoisonedTlsLock)?
            .as_ref()
            .map(|active| Arc::clone(&active.acceptor)))
    }
}

async fn proxy_request(
    request: Request<Incoming>,
    routes: Arc<RwLock<BTreeMap<String, Route>>>,
    context: Arc<ConnectionContext>,
) -> Result<Response<ProxyBody>, Infallible> {
    let Some(authority) = request_authority(&request) else {
        return Ok(text_response(
            StatusCode::BAD_REQUEST,
            "missing Host header\n",
        ));
    };
    let host = normalize_host(&authority);
    let route = {
        let Ok(routes_guard) = routes.read() else {
            warn!(%host, "proxy route table lock is poisoned");
            context
                .telemetry
                .request(&host, StatusCode::INTERNAL_SERVER_ERROR.as_u16());
            return Ok(text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "proxy route state unavailable\n",
            ));
        };
        routes_guard.get(&host).cloned()
    };
    let Some(route) = route else {
        return Ok(text_response(
            StatusCode::NOT_FOUND,
            "unknown Certifex service\n",
        ));
    };

    let response = match route {
        Route::Http(port) => proxy_http_request(request, authority, &host, port, &context).await,
        Route::Fanout(fanout) => fanout_request(request, &host, fanout.as_ref(), &context).await,
    };
    context.telemetry.request(&host, response.status().as_u16());
    Ok(response)
}

async fn proxy_http_request(
    mut request: Request<Incoming>,
    authority: String,
    host: &str,
    port: u16,
    context: &ConnectionContext,
) -> Response<ProxyBody> {
    let frontend_upgrade = (request.version() == Version::HTTP_11
        && has_upgrade_headers(request.headers()))
    .then(|| hyper::upgrade::on(&mut request));
    let path = request
        .uri()
        .path_and_query()
        .map_or("/", hyper::http::uri::PathAndQuery::as_str);
    let uri = match format!("http://127.0.0.1:{port}{path}").parse::<Uri>() {
        Ok(uri) => uri,
        Err(error) => {
            warn!(%host, port, %error, "failed to construct backend URI");
            return text_response(StatusCode::BAD_GATEWAY, "invalid backend URI\n");
        }
    };
    *request.uri_mut() = uri;
    *request.version_mut() = Version::HTTP_11;
    sanitize_hop_by_hop(request.headers_mut(), frontend_upgrade.is_some());
    if let Ok(value) = HeaderValue::from_str(&authority) {
        request.headers_mut().insert(HOST, value);
    }
    set_forwarded_headers(request.headers_mut(), &authority, context.peer.ip());

    match context.client.request(request).await {
        Ok(mut response) => {
            if let Some(frontend_upgrade) = frontend_upgrade
                && response.status() == StatusCode::SWITCHING_PROTOCOLS
            {
                let backend_upgrade = hyper::upgrade::on(&mut response);
                if !context.handoff(Tunnel::Http {
                    frontend: frontend_upgrade,
                    backend: backend_upgrade,
                    host: host.to_owned(),
                }) {
                    return text_response(StatusCode::BAD_GATEWAY, "upgrade unavailable\n");
                }
            }
            let status = response.status();
            sanitize_response_hop_by_hop(response.headers_mut(), status);
            let (parts, body) = response.into_parts();
            Response::from_parts(
                parts,
                body.map_err(|error| -> BoxError { Box::new(error) })
                    .boxed(),
            )
        }
        Err(error) => {
            context.telemetry.backend_failed(host);
            warn!(%host, port, %error, "backend request failed");
            text_response(StatusCode::BAD_GATEWAY, "backend unavailable\n")
        }
    }
}

async fn fanout_request(
    mut request: Request<Incoming>,
    host: &str,
    fanout: &FanoutConfig,
    context: &ConnectionContext,
) -> Response<ProxyBody> {
    let path = request.uri().path();
    if let Some(route) = fanout.files.iter().find(|route| route.path == path) {
        return file_response(request.method(), route.source.as_path(), host, path).await;
    }

    if request.method() != Method::CONNECT {
        return text_response(StatusCode::NOT_FOUND, "unknown fanout route\n");
    }
    if request.version() != Version::HTTP_11 {
        return text_response(
            StatusCode::HTTP_VERSION_NOT_SUPPORTED,
            "TCP fanout requires HTTP/1.1 CONNECT\n",
        );
    }
    let Some(port) = tcp_port_for_path(fanout, path) else {
        return text_response(StatusCode::NOT_FOUND, "unknown fanout route\n");
    };
    let backend = match timeout(TCP_CONNECT_TIMEOUT, TcpStream::connect(("127.0.0.1", port))).await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            warn!(%host, port, %error, "fanout TCP backend unavailable");
            return text_response(StatusCode::BAD_GATEWAY, "backend unavailable\n");
        }
        Err(_) => {
            warn!(%host, port, "fanout TCP backend connect timed out");
            return text_response(StatusCode::GATEWAY_TIMEOUT, "backend connect timed out\n");
        }
    };

    let frontend = hyper::upgrade::on(&mut request);
    if !context.handoff(Tunnel::Tcp {
        frontend,
        backend,
        host: host.to_owned(),
        port,
    }) {
        return text_response(StatusCode::BAD_GATEWAY, "upgrade unavailable\n");
    }
    empty_response(StatusCode::OK)
}

async fn file_response(
    method: &Method,
    source: &Path,
    host: &str,
    route_path: &str,
) -> Response<ProxyBody> {
    if method != Method::GET && method != Method::HEAD {
        let mut response = text_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n");
        response
            .headers_mut()
            .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
        return response;
    }

    let file = match open_fanout_file(source).await {
        Ok(file) => file,
        Err(error) => {
            warn!(%host, path = %route_path, source = %source.display(), %error, "fanout file unavailable");
            return text_response(StatusCode::BAD_GATEWAY, "file unavailable\n");
        }
    };
    // A configured file may change while it is being served or report a
    // synthetic size (e.g. procfs). Stream until EOF instead of guessing
    // Content-Length or buffering the entire representation.
    let body = if method == Method::HEAD {
        file_body(futures_util::stream::empty())
    } else {
        file_body(ReaderStream::new(file).map_ok(Frame::data))
    };
    let mut response = Response::new(body);
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if source
        .extension()
        .is_some_and(|extension| extension == "json")
    {
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    }
    response
}

async fn open_fanout_file(source: &Path) -> io::Result<fs::File> {
    if !fs::metadata(source).await?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "fanout source is not a regular file",
        ));
    }
    fs::File::open(source).await
}

fn file_body(
    frames: impl futures_util::Stream<Item = io::Result<Frame<Bytes>>> + Send + Sync + 'static,
) -> ProxyBody {
    BodyExt::map_err(StreamBody::new(frames), |error| -> BoxError {
        Box::new(error)
    })
    .boxed()
}

fn tcp_port_for_path(fanout: &FanoutConfig, path: &str) -> Option<u16> {
    fanout
        .tcp_ranges
        .iter()
        .filter_map(|range| {
            tcp_range_match(range, path).map(|port| (range.path_prefix.len(), port))
        })
        .max_by_key(|(prefix_len, _)| *prefix_len)
        .map(|(_, port)| port)
}

fn tcp_range_match(range: &TcpRangeRoute, path: &str) -> Option<u16> {
    let suffix = path.strip_prefix(&range.path_prefix)?;
    if suffix.is_empty() || suffix.contains('/') {
        return None;
    }
    let index = suffix.parse::<u16>().ok()?;
    if !(range.first..=range.last).contains(&index) {
        return None;
    }
    range
        .port_start
        .checked_add(index.checked_sub(range.first)?)
}

async fn tunnel_connect(
    frontend: hyper::upgrade::OnUpgrade,
    mut backend: TcpStream,
    host: String,
    port: u16,
) {
    let frontend = match frontend.await {
        Ok(frontend) => frontend,
        Err(error) => {
            debug!(%host, port, %error, "CONNECT upgrade failed");
            return;
        }
    };
    let mut frontend = TokioIo::new(frontend);
    if let Err(error) = tokio::io::copy_bidirectional_with_sizes(
        &mut frontend,
        &mut backend,
        TUNNEL_BUFFER_BYTES,
        TUNNEL_BUFFER_BYTES,
    )
    .await
    {
        debug!(%host, port, %error, "fanout TCP tunnel ended with error");
    }
}

async fn tunnel_upgrade(
    frontend: hyper::upgrade::OnUpgrade,
    backend: hyper::upgrade::OnUpgrade,
    host: String,
) {
    let (frontend, backend) = match tokio::try_join!(frontend, backend) {
        Ok(upgrades) => upgrades,
        Err(error) => {
            debug!(%host, %error, "HTTP upgrade failed");
            return;
        }
    };
    let mut frontend = TokioIo::new(frontend);
    let mut backend = TokioIo::new(backend);
    if let Err(error) = tokio::io::copy_bidirectional_with_sizes(
        &mut frontend,
        &mut backend,
        TUNNEL_BUFFER_BYTES,
        TUNNEL_BUFFER_BYTES,
    )
    .await
    {
        debug!(%host, %error, "upgraded connection tunnel ended with error");
    }
}

fn request_authority(request: &Request<Incoming>) -> Option<String> {
    request
        .headers()
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .or_else(|| request.uri().authority().map(ToString::to_string))
}

fn normalize_host(value: &str) -> String {
    let host = value
        .rsplit_once(':')
        .filter(|(_, port)| port.bytes().all(|byte| byte.is_ascii_digit()))
        .map_or(value, |(host, _)| host);
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn has_upgrade_headers(headers: &hyper::HeaderMap) -> bool {
    headers.contains_key(UPGRADE)
        && connection_tokens(headers).any(|token| token.eq_ignore_ascii_case(b"upgrade"))
}

fn connection_tokens(headers: &hyper::HeaderMap) -> impl Iterator<Item = &[u8]> {
    headers
        .get_all(CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .map(<[u8]>::trim_ascii)
        .filter(|token| !token.is_empty())
}

fn sanitize_hop_by_hop(headers: &mut hyper::HeaderMap, preserve_upgrade: bool) {
    let connection_named = connection_tokens(headers)
        .filter_map(|token| HeaderName::from_bytes(token).ok())
        .collect::<Vec<_>>();
    for name in connection_named {
        if preserve_upgrade && name == UPGRADE {
            continue;
        }
        headers.remove(name);
    }

    if preserve_upgrade {
        headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
    } else {
        headers.remove(CONNECTION);
        headers.remove(UPGRADE);
    }
    for name in [
        TRANSFER_ENCODING,
        TE,
        TRAILER,
        PROXY_AUTHENTICATE,
        PROXY_AUTHORIZATION,
        PROXY_CONNECTION,
        KEEP_ALIVE,
    ] {
        headers.remove(name);
    }
}

fn sanitize_response_hop_by_hop(headers: &mut hyper::HeaderMap, status: StatusCode) {
    sanitize_hop_by_hop(headers, status == StatusCode::SWITCHING_PROTOCOLS);
}

fn set_forwarded_headers(headers: &mut hyper::HeaderMap, host: &str, peer_ip: IpAddr) {
    headers.remove(FORWARDED);
    if let Ok(value) = HeaderValue::from_str(host) {
        headers.insert(X_FORWARDED_HOST, value);
    }
    headers.insert(X_FORWARDED_PROTO, HeaderValue::from_static("https"));
    if let Ok(value) = HeaderValue::from_str(&peer_ip.to_string()) {
        headers.insert(X_FORWARDED_FOR, value.clone());
        headers.insert(X_REAL_IP, value);
    }
}

fn bytes_response(status: StatusCode, body: Bytes) -> Response<ProxyBody> {
    let body = Full::new(body)
        .map_err(|never| -> BoxError { match never {} })
        .boxed();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response
}

fn empty_response(status: StatusCode) -> Response<ProxyBody> {
    bytes_response(status, Bytes::new())
}

fn text_response(status: StatusCode, body: &'static str) -> Response<ProxyBody> {
    bytes_response(status, Bytes::from_static(body.as_bytes()))
}

#[cfg(test)]
mod integration_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_tls_reload_preserves_active_generation() -> Result<(), Box<dyn std::error::Error>> {
        let directory = std::env::temp_dir().join(format!(
            "certifex-active-generation-{:016x}",
            fastrand::u64(..)
        ));
        std::fs::create_dir(&directory)?;
        let cleanup = std::mem::DropGuard::new(directory, |path| {
            let _ = std::fs::remove_dir_all(path);
        });
        let key = rcgen::KeyPair::generate()?;
        let certificate =
            rcgen::CertificateParams::new(vec!["example.com".to_owned()])?.self_signed(&key)?;
        let key_pem = key.serialize_pem();
        let mut bundle = CertificateBundle {
            generation: Generation::MIN.saturating_add(6),
            hostnames: vec!["example.com".to_owned()],
            certificate_chain_pem: certificate.pem(),
        };
        let proxy = ProxyState::new(Telemetry::new(None, "test", &cleanup)?);
        proxy.activate_tls(ProxyState::prepare_tls(&bundle, &key_pem)?)?;
        assert_eq!(
            proxy.installed_generation()?,
            Some(Generation::MIN.saturating_add(6))
        );

        bundle.generation = Generation::MIN.saturating_add(7);
        bundle.certificate_chain_pem = "invalid".to_owned();
        assert!(ProxyState::prepare_tls(&bundle, &key_pem).is_err());
        assert_eq!(
            proxy.installed_generation()?,
            Some(Generation::MIN.saturating_add(6))
        );
        proxy.clear_tls()?;
        assert_eq!(proxy.installed_generation()?, None);
        Ok(())
    }

    #[test]
    fn normalizes_hostnames_and_numeric_ports() {
        assert_eq!(normalize_host("Victoria.Onhir.EU:443"), "victoria.onhir.eu");
        assert_eq!(normalize_host("Grafana.Onhir.EU."), "grafana.onhir.eu");
    }

    #[test]
    fn strips_connection_named_hop_headers() {
        let mut headers = hyper::HeaderMap::new();
        headers.insert(
            CONNECTION,
            HeaderValue::from_static("keep-alive, x-certifex-hop"),
        );
        headers.insert(
            HeaderName::from_static("x-certifex-hop"),
            HeaderValue::from_static("secret"),
        );
        headers.insert(KEEP_ALIVE, HeaderValue::from_static("timeout=5"));

        sanitize_hop_by_hop(&mut headers, false);

        assert!(!headers.contains_key(CONNECTION));
        assert!(!headers.contains_key(HeaderName::from_static("x-certifex-hop")));
        assert!(!headers.contains_key(KEEP_ALIVE));
    }

    #[test]
    fn connection_tokens_cover_multiple_fields_and_opaque_bytes()
    -> Result<(), hyper::http::header::InvalidHeaderValue> {
        let mut headers = hyper::HeaderMap::new();
        let hop = HeaderName::from_static("x-certifex-hop");
        headers.append(
            CONNECTION,
            HeaderValue::from_bytes(b"\xff, x-certifex-hop")?,
        );
        headers.append(CONNECTION, HeaderValue::from_static("UpGrAdE"));
        headers.insert(hop.clone(), HeaderValue::from_static("secret"));
        headers.insert(UPGRADE, HeaderValue::from_static("websocket"));

        assert!(has_upgrade_headers(&headers));
        sanitize_hop_by_hop(&mut headers, true);
        assert!(!headers.contains_key(hop));
        assert_eq!(
            headers.get(CONNECTION),
            Some(&HeaderValue::from_static("upgrade"))
        );
        Ok(())
    }

    #[test]
    fn preserves_only_upgrade_connection_state_for_tunnels() {
        let mut headers = hyper::HeaderMap::new();
        headers.insert(CONNECTION, HeaderValue::from_static("keep-alive, Upgrade"));
        headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
        headers.insert(KEEP_ALIVE, HeaderValue::from_static("timeout=5"));

        sanitize_hop_by_hop(&mut headers, true);

        assert_eq!(
            headers.get(CONNECTION),
            Some(&HeaderValue::from_static("upgrade"))
        );
        assert_eq!(
            headers.get(UPGRADE),
            Some(&HeaderValue::from_static("websocket"))
        );
        assert!(!headers.contains_key(KEEP_ALIVE));
    }
    #[test]
    fn overwrites_client_supplied_forwarding_identity() {
        let mut headers = hyper::HeaderMap::new();
        headers.insert(FORWARDED, HeaderValue::from_static("for=203.0.113.10"));
        headers.insert(X_FORWARDED_FOR, HeaderValue::from_static("203.0.113.10"));
        headers.insert(X_REAL_IP, HeaderValue::from_static("203.0.113.10"));

        set_forwarded_headers(
            &mut headers,
            "grafana.example.com",
            IpAddr::from([100, 64, 0, 7]),
        );

        assert!(!headers.contains_key(FORWARDED));
        assert_eq!(
            headers.get(X_FORWARDED_FOR),
            Some(&HeaderValue::from_static("100.64.0.7"))
        );
        assert_eq!(
            headers.get(X_REAL_IP),
            Some(&HeaderValue::from_static("100.64.0.7"))
        );
    }

    #[tokio::test]
    async fn fanout_file_get_streams_and_head_has_no_body() -> Result<(), Box<dyn std::error::Error>>
    {
        let directory =
            std::env::temp_dir().join(format!("certifex-fanout-file-{:016x}", fastrand::u64(..)));
        fs::create_dir(&directory).await?;
        let cleanup = std::mem::DropGuard::new(directory, |path| {
            let _ = std::fs::remove_dir_all(path);
        });
        let path = cleanup.join("inventory.json");
        let contents = b"example inventory".repeat(8192);
        fs::write(&path, &contents).await?;
        let get = file_response(&Method::GET, &path, "example.com", "/inventory.json").await;
        assert_eq!(get.status(), StatusCode::OK);
        assert_eq!(
            get.headers().get(CONTENT_TYPE),
            Some(&HeaderValue::from_static("application/json"))
        );
        assert_eq!(
            get.into_body()
                .collect()
                .await
                .map_err(io::Error::other)?
                .to_bytes()
                .as_ref(),
            contents
        );

        let head = file_response(&Method::HEAD, &path, "example.com", "/inventory.json").await;
        assert_eq!(head.status(), StatusCode::OK);
        assert!(!head.headers().contains_key(hyper::header::CONTENT_LENGTH));
        assert!(
            head.into_body()
                .collect()
                .await
                .map_err(io::Error::other)?
                .to_bytes()
                .is_empty()
        );

        let invalid = file_response(&Method::GET, &cleanup, "example.com", "/inventory.json").await;
        assert_eq!(invalid.status(), StatusCode::BAD_GATEWAY);
        Ok(())
    }

    #[test]
    fn maps_numeric_fanout_paths_to_ports() {
        let fanout = FanoutConfig {
            files: Vec::new(),
            tcp_ranges: vec![TcpRangeRoute {
                path_prefix: "/".to_owned(),
                first: 1,
                last: 30,
                port_start: 17_400,
            }],
        };
        assert_eq!(tcp_port_for_path(&fanout, "/1"), Some(17_400));
        assert_eq!(tcp_port_for_path(&fanout, "/30"), Some(17_429));
        assert_eq!(tcp_port_for_path(&fanout, "/0"), None);
        assert_eq!(tcp_port_for_path(&fanout, "/31"), None);
        assert_eq!(tcp_port_for_path(&fanout, "/1/extra"), None);
    }
}
