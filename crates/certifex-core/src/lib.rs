use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
    num::NonZeroU16,
    path::PathBuf,
};

use rcgen::{
    CertificateParams, CertificateSigningRequestParams, DistinguishedName, KeyPair, PublicKeyData,
    SanType,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Positive, monotonically increasing certificate generation. Zero is not a
/// valid on-wire or persisted certificate generation.
pub type Generation = std::num::NonZeroU64;

pub const MAX_NODE_ID_BYTES: usize = 128;
pub const MAX_HOSTNAMES: usize = 100;
pub const MAX_CSR_PEM_BYTES: usize = 64 * 1024;
pub const REGISTRAR_LABEL: &str = "certifex";
pub const REGISTRAR_PORT: u16 = 7443;

/// An opaque node identifier, nonempty and bounded in UTF-8 bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct NodeId(String);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum NodeIdError {
    #[error("node_id must not be empty")]
    Empty,
    #[error("node_id exceeds {MAX_NODE_ID_BYTES} bytes")]
    TooLong,
}

impl TryFrom<String> for NodeId {
    type Error = NodeIdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.trim().is_empty() {
            return Err(NodeIdError::Empty);
        }
        if value.len() > MAX_NODE_ID_BYTES {
            return Err(NodeIdError::TooLong);
        }
        Ok(Self(value))
    }
}

impl NodeId {
    #[must_use = "the identifier is used for node lookup"]
    pub const fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// A normalized DNS base domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct BaseDomain(String);

impl TryFrom<String> for BaseDomain {
    type Error = ConfigError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        canonical_domain(&value).map(Self)
    }
}

/// An IPv4 address inside the tailnet CGNAT range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "IpAddr")]
pub struct TailscaleAddress(Ipv4Addr);

impl TryFrom<IpAddr> for TailscaleAddress {
    type Error = RegistrationError;

    fn try_from(value: IpAddr) -> Result<Self, Self::Error> {
        match value {
            IpAddr::V4(ip) if is_tailscale_ipv4(value) => Ok(Self(ip)),
            _ => Err(RegistrationError::InvalidTailscaleIp(value)),
        }
    }
}

impl TailscaleAddress {
    #[must_use = "the address is used for peer and DNS checks"]
    pub const fn ip_addr(self) -> IpAddr {
        IpAddr::V4(self.0)
    }
}

/// Tests membership in the IPv4 Tailscale address range.
#[must_use = "determines whether the address is in the tailnet range"]
pub const fn is_tailscale_ipv4(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            octets[0] == 100 && octets[1] >= 64 && octets[1] <= 127
        }
        IpAddr::V6(_) => false,
    }
}

/// Strictly sorted, unique canonical DNS names, bounded by the protocol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct HostnameSet(Vec<String>);

impl TryFrom<Vec<String>> for HostnameSet {
    type Error = RegistrationError;

    fn try_from(names: Vec<String>) -> Result<Self, Self::Error> {
        if names.len() > MAX_HOSTNAMES {
            return Err(RegistrationError::TooManyHostnames);
        }
        for hostname in &names {
            if validate_domain(hostname).is_err() {
                return Err(RegistrationError::InvalidHostname(hostname.clone()));
            }
        }
        if !names.is_sorted_by(|left, right| left < right) {
            return Err(RegistrationError::NonCanonicalHostnames);
        }
        Ok(Self(names))
    }
}

/// Validated configuration. Deserialization checks all cross-field invariants
/// before routing or registration can consume it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ConfigInput")]
pub struct NodeConfig {
    node_id: NodeId,
    domain: BaseDomain,
    services: BTreeMap<String, NonZeroU16>,
    fanouts: BTreeMap<String, FanoutConfig>,
    #[serde(skip)]
    hostnames: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigInput {
    node_id: String,
    domain: String,
    services: BTreeMap<String, u16>,
    #[serde(default)]
    fanouts: BTreeMap<String, FanoutConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FanoutConfig {
    #[serde(default)]
    pub files: Vec<FileRoute>,
    #[serde(default)]
    pub tcp_ranges: Vec<TcpRangeRoute>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRoute {
    pub path: String,
    pub source: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcpRangeRoute {
    pub path_prefix: String,
    pub first: u16,
    pub last: u16,
    pub port_start: u16,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error(transparent)]
    NodeId(#[from] NodeIdError),
    #[error("node config contains more than {MAX_HOSTNAMES} hostnames")]
    TooManyServices,
    #[error("service and fanout both claim label `{0}`")]
    DuplicateLabel(String),
    #[error("fanout `{0}` has no routes")]
    EmptyFanout(String),
    #[error("invalid fanout path `{0}`")]
    InvalidPath(String),
    #[error("fanout file source must be absolute: `{0}`")]
    RelativeFile(String),
    #[error("invalid TCP range in fanout `{0}`")]
    InvalidTcpRange(String),
    #[error("domain must not be empty")]
    EmptyDomain,
    #[error("invalid DNS label `{0}`")]
    InvalidLabel(String),
    #[error("service or fanout name `{0}` is reserved")]
    ReservedName(String),
    #[error("service `{0}` uses port 0")]
    ZeroPort(String),
    #[error("hostname for service or fanout `{0}` exceeds 253 bytes")]
    HostnameTooLong(String),
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum IdentityError {
    #[error("certificate operation failed: {0}")]
    Certificate(#[from] rcgen::Error),
    #[error("CSR contains a non-DNS subject alternative name")]
    NonDnsSan,
}

/// A signed registration whose canonical names exactly match its verified CSR.
/// Only the acknowledgement of an installed generation may change afterwards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RegistrationInput")]
pub struct NodeRegistration {
    node_id: NodeId,
    tailscale_ip: TailscaleAddress,
    hostnames: HostnameSet,
    csr_pem: String,
    installed_generation: Option<Generation>,
    #[serde(skip)]
    public_key_spki: Vec<u8>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistrationInput {
    node_id: String,
    tailscale_ip: IpAddr,
    hostnames: Vec<String>,
    csr_pem: String,
    installed_generation: Option<Generation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateBundle {
    pub generation: Generation,
    pub hostnames: Vec<String>,
    pub certificate_chain_pem: String,
}

impl CertificateBundle {
    /// Hash of the exact issued PEM chain. An activation acknowledges the
    /// chain that was actually installed, even when generations coincide.
    #[must_use = "the digest binds activation to the installed certificate chain"]
    pub fn chain_sha256(&self) -> [u8; 32] {
        let digest =
            ring::digest::digest(&ring::digest::SHA256, self.certificate_chain_pem.as_bytes());
        let mut bytes = [0; 32];
        bytes.copy_from_slice(digest.as_ref());
        bytes
    }
}

/// The registrar's complete instruction for the current reconciliation.
/// A handoff always carries its certificate; its generation is the activation
/// generation, so those two values cannot disagree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum RegistrationResponse {
    Unchanged,
    Deregistered,
    Install {
        certificate: CertificateBundle,
    },
    ActivateHandoff {
        certificate: CertificateBundle,
        offer_id: String,
    },
}

impl RegistrationResponse {
    /// Returns an installation instruction when the node lacks the current
    /// generation, otherwise an explicit unchanged response.
    #[must_use = "the returned action must be sent to the node"]
    pub fn reconcile(certificate: &CertificateBundle, installed: Option<Generation>) -> Self {
        if installed == Some(certificate.generation) {
            Self::Unchanged
        } else {
            Self::Install {
                certificate: certificate.clone(),
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffActivationRequest {
    pub offer_id: String,
    pub node_id: NodeId,
    pub tailscale_ip: TailscaleAddress,
    pub generation: Generation,
    pub certificate_sha256: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffActivationResponse {
    pub offer_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffOfferResponse {
    pub offer_id: String,
    pub target_node_id: String,
    pub source_node_ids: Vec<String>,
    pub hostnames: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffApproval {
    pub offer_id: String,
    pub source: NodeRegistration,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffApprovalResponse {
    pub offer_id: String,
    pub ready: bool,
    pub remaining_node_ids: Vec<String>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RegistrationError {
    #[error(transparent)]
    NodeId(#[from] NodeIdError),
    #[error("claimed address is not a Tailscale IPv4 address: {0}")]
    InvalidTailscaleIp(IpAddr),
    #[error("registration contains more than {MAX_HOSTNAMES} hostnames")]
    TooManyHostnames,
    #[error("invalid or non-canonical hostname `{0}`")]
    InvalidHostname(String),
    #[error("CSR PEM exceeds {MAX_CSR_PEM_BYTES} bytes")]
    CsrTooLarge,
    #[error("registration hostnames are not canonical")]
    NonCanonicalHostnames,
    #[error("CSR SANs do not match registered hostnames")]
    CsrNameMismatch,
    #[error("invalid CSR: {0}")]
    InvalidCsr(#[source] IdentityError),
}

impl TryFrom<RegistrationInput> for NodeRegistration {
    type Error = RegistrationError;

    fn try_from(input: RegistrationInput) -> Result<Self, Self::Error> {
        Self::new(
            input.node_id,
            input.tailscale_ip,
            input.hostnames,
            input.csr_pem,
            input.installed_generation,
        )
    }
}

impl NodeRegistration {
    /// Constructs a registration and verifies its signed CSR exactly once.
    /// # Errors
    /// Returns an error for invalid identifiers, names, oversized or malformed
    /// CSRs, signature failures or a CSR/name mismatch.
    pub fn new(
        node_id: String,
        tailscale_ip: IpAddr,
        hostnames: Vec<String>,
        csr_pem: String,
        installed_generation: Option<Generation>,
    ) -> Result<Self, RegistrationError> {
        let node_id = NodeId::try_from(node_id)?;
        let tailscale_ip = TailscaleAddress::try_from(tailscale_ip)?;
        let hostnames = HostnameSet::try_from(hostnames)?;
        if csr_pem.len() > MAX_CSR_PEM_BYTES {
            return Err(RegistrationError::CsrTooLarge);
        }
        let csr = CertificateSigningRequestParams::from_pem(&csr_pem)
            .map_err(IdentityError::from)
            .map_err(RegistrationError::InvalidCsr)?;
        let csr_names = parsed_csr_names(&csr).map_err(RegistrationError::InvalidCsr)?;
        if csr_names != hostnames.0 {
            return Err(RegistrationError::CsrNameMismatch);
        }
        Ok(Self {
            node_id,
            tailscale_ip,
            hostnames,
            csr_pem,
            installed_generation,
            public_key_spki: csr.public_key.subject_public_key_info(),
        })
    }

    #[must_use = "identifies the node"]
    pub const fn node_id(&self) -> &str {
        self.node_id.as_str()
    }

    #[must_use = "identifies the node network address"]
    pub const fn tailscale_ip(&self) -> IpAddr {
        self.tailscale_ip.ip_addr()
    }

    #[must_use = "names are bound to the verified CSR"]
    pub const fn hostnames(&self) -> &[String] {
        self.hostnames.0.as_slice()
    }

    #[must_use = "the signed request is needed for certificate issuance"]
    pub const fn csr_pem(&self) -> &str {
        self.csr_pem.as_str()
    }

    #[must_use = "the installed generation determines reconciliation"]
    pub const fn installed_generation(&self) -> Option<Generation> {
        self.installed_generation
    }

    pub const fn set_installed_generation(&mut self, generation: Option<Generation>) {
        self.installed_generation = generation;
    }

    /// Compares the verified public keys, independently of CSR signature bytes.
    #[must_use = "the result determines key continuity"]
    pub fn same_key(&self, other: &Self) -> bool {
        self.public_key_spki == other.public_key_spki
    }
}

fn validate_routes(
    domain: &str,
    services: &BTreeMap<String, u16>,
    fanouts: &BTreeMap<String, FanoutConfig>,
) -> Result<(), ConfigError> {
    if services.len().saturating_add(fanouts.len()) > MAX_HOSTNAMES {
        return Err(ConfigError::TooManyServices);
    }

    validate_hostname_length(REGISTRAR_LABEL, domain)?;

    for (label, port) in services {
        validate_relative_name(label)?;
        validate_hostname_length(label, domain)?;
        if *port == 0 {
            return Err(ConfigError::ZeroPort(label.clone()));
        }
        if fanouts.contains_key(label) {
            return Err(ConfigError::DuplicateLabel(label.clone()));
        }
    }
    for (label, fanout) in fanouts {
        validate_relative_name(label)?;
        validate_hostname_length(label, domain)?;
        if fanout.files.is_empty() && fanout.tcp_ranges.is_empty() {
            return Err(ConfigError::EmptyFanout(label.clone()));
        }
        for (index, route) in fanout.files.iter().enumerate() {
            validate_path(&route.path)?;
            if !route.source.is_absolute() {
                return Err(ConfigError::RelativeFile(
                    route.source.display().to_string(),
                ));
            }
            if fanout.files[index + 1..]
                .iter()
                .any(|other| other.path == route.path)
            {
                return Err(ConfigError::InvalidPath(route.path.clone()));
            }
        }
        for range in &fanout.tcp_ranges {
            validate_path_prefix(&range.path_prefix)?;
            let span = range.last.checked_sub(range.first);
            let last_port = span.and_then(|span| range.port_start.checked_add(span));
            if range.first > range.last
                || range.port_start == 0
                || last_port.is_none_or(|port| port == 0)
            {
                return Err(ConfigError::InvalidTcpRange(label.clone()));
            }
        }
        for (index, left) in fanout.tcp_ranges.iter().enumerate() {
            for right in &fanout.tcp_ranges[index + 1..] {
                let overlaps = !(left.last < right.first || right.last < left.first);
                if left.path_prefix == right.path_prefix && overlaps {
                    return Err(ConfigError::InvalidTcpRange(label.clone()));
                }
            }
        }
    }

    Ok(())
}

impl TryFrom<ConfigInput> for NodeConfig {
    type Error = ConfigError;

    fn try_from(input: ConfigInput) -> Result<Self, Self::Error> {
        let node_id = NodeId::try_from(input.node_id)?;
        let domain = BaseDomain::try_from(input.domain)?;
        validate_routes(&domain.0, &input.services, &input.fanouts)?;
        let services = input
            .services
            .into_iter()
            .map(|(label, port)| {
                let port =
                    NonZeroU16::new(port).ok_or_else(|| ConfigError::ZeroPort(label.clone()))?;
                Ok((label, port))
            })
            .collect::<Result<BTreeMap<_, _>, ConfigError>>()?;
        let mut hostnames = services
            .keys()
            .chain(input.fanouts.keys())
            .map(|label| format!("{label}.{}", domain.0))
            .collect::<Vec<_>>();
        hostnames.sort_unstable();
        Ok(Self {
            node_id,
            domain,
            services,
            fanouts: input.fanouts,
            hostnames,
        })
    }
}

impl NodeConfig {
    #[must_use = "identifies the configured node"]
    pub const fn node_id(&self) -> &str {
        self.node_id.as_str()
    }

    /// Canonical fully qualified names, expanded at the validation boundary.
    #[must_use = "these names are used for registration"]
    pub const fn hostnames(&self) -> &[String] {
        self.hostnames.as_slice()
    }

    /// Normalized base domain.
    #[must_use = "the domain determines DNS routing"]
    pub const fn canonical_domain(&self) -> &str {
        self.domain.0.as_str()
    }

    #[must_use = "configured service routes"]
    pub const fn services(&self) -> &BTreeMap<String, NonZeroU16> {
        &self.services
    }

    #[must_use = "configured fanout routes"]
    pub const fn fanouts(&self) -> &BTreeMap<String, FanoutConfig> {
        &self.fanouts
    }

    /// Registrar URL derived from the validated base domain.
    #[must_use = "the URL determines the registrar endpoint"]
    pub fn registrar_url(&self) -> String {
        format!(
            "http://{REGISTRAR_LABEL}.{}:{REGISTRAR_PORT}",
            self.domain.0
        )
    }
}

/// Normalizes and validates a base DNS domain.
///
/// # Errors
/// Returns an error when the domain is empty or contains an invalid DNS label.
pub fn canonical_domain(domain: &str) -> Result<String, ConfigError> {
    let domain = normalize_domain(domain)?;
    validate_domain(&domain)?;
    Ok(domain)
}

/// Returns the reserved registrar hostname for a base domain.
///
/// # Errors
/// Returns an error when the domain is invalid or the resulting hostname is too long.
pub fn registrar_hostname(domain: &str) -> Result<String, ConfigError> {
    let domain = canonical_domain(domain)?;
    validate_hostname_length(REGISTRAR_LABEL, &domain)?;
    Ok(format!("{REGISTRAR_LABEL}.{domain}"))
}

fn validate_hostname_length(label: &str, domain: &str) -> Result<(), ConfigError> {
    if label.len() + 1 + domain.len() <= 253 {
        Ok(())
    } else {
        Err(ConfigError::HostnameTooLong(label.to_owned()))
    }
}

fn validate_path(path: &str) -> Result<(), ConfigError> {
    if path.starts_with('/') && !path.contains(['?', '#']) {
        Ok(())
    } else {
        Err(ConfigError::InvalidPath(path.to_owned()))
    }
}

fn validate_path_prefix(prefix: &str) -> Result<(), ConfigError> {
    validate_path(prefix)?;
    if prefix.ends_with('/') {
        Ok(())
    } else {
        Err(ConfigError::InvalidPath(prefix.to_owned()))
    }
}

pub struct NodeIdentity {
    key_pair: KeyPair,
}

impl NodeIdentity {
    /// Generates a fresh P-256 node identity.
    ///
    /// # Errors
    ///
    /// Returns an error if the cryptographic backend cannot generate a key pair.
    pub fn generate() -> Result<Self, IdentityError> {
        Ok(Self {
            key_pair: KeyPair::generate()?,
        })
    }

    /// Restores a node identity from a PKCS#8 PEM private key.
    ///
    /// # Errors
    ///
    /// Returns an error when the PEM or private key is invalid or unsupported.
    pub fn from_private_key_pem(pem: &str) -> Result<Self, IdentityError> {
        Ok(Self {
            key_pair: KeyPair::from_pem(pem)?,
        })
    }

    #[must_use = "the returned PEM is needed to persist the node identity"]
    pub fn private_key_pem(&self) -> String {
        self.key_pair.serialize_pem()
    }

    /// Returns the node public key as DER-encoded `SubjectPublicKeyInfo`.
    #[must_use = "the returned DER bytes identify the node public key"]
    pub fn public_key_spki_der(&self) -> Vec<u8> {
        self.key_pair.subject_public_key_info()
    }

    /// Creates a signed CSR for the supplied DNS names without exposing the private key.
    ///
    /// # Errors
    ///
    /// Returns an error when a DNS name is invalid or CSR generation fails.
    pub fn csr_pem(&self, hostnames: &[String]) -> Result<String, IdentityError> {
        let mut params = CertificateParams::new(hostnames.to_vec())?;
        params.distinguished_name = DistinguishedName::new();
        Ok(params.serialize_request(&self.key_pair)?.pem()?)
    }
}

/// Parses and verifies a CSR and returns its DNS SANs in sorted order.
///
/// # Errors
///
/// Returns an error when the CSR is malformed, has an invalid signature, or contains an
/// unsupported certificate request extension.
pub fn csr_dns_names(csr_pem: &str) -> Result<Vec<String>, IdentityError> {
    let csr = CertificateSigningRequestParams::from_pem(csr_pem)?;
    parsed_csr_names(&csr)
}

fn parsed_csr_names(csr: &CertificateSigningRequestParams) -> Result<Vec<String>, IdentityError> {
    let mut names = csr
        .params
        .subject_alt_names
        .iter()
        .map(|san| match san {
            SanType::DnsName(name) => Ok(name.as_str().to_owned()),
            _ => Err(IdentityError::NonDnsSan),
        })
        .collect::<Result<Vec<_>, _>>()?;
    names.sort_unstable();
    Ok(names)
}

/// Parses and verifies a CSR and returns its DER-encoded `SubjectPublicKeyInfo`.
///
/// # Errors
/// Returns an error when the CSR is malformed or has an invalid signature.
pub fn csr_public_key_spki_der(csr_pem: &str) -> Result<Vec<u8>, IdentityError> {
    let csr = CertificateSigningRequestParams::from_pem(csr_pem)?;
    Ok(csr.public_key.subject_public_key_info())
}

fn normalize_domain(domain: &str) -> Result<String, ConfigError> {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return Err(ConfigError::EmptyDomain);
    }
    Ok(domain)
}

fn validate_domain(domain: &str) -> Result<(), ConfigError> {
    if domain.len() > 253 {
        return Err(ConfigError::InvalidLabel(domain.to_owned()));
    }
    for label in domain.split('.') {
        validate_label(label)?;
    }
    Ok(())
}

fn validate_relative_name(name: &str) -> Result<(), ConfigError> {
    validate_domain(name).map_err(|_| ConfigError::InvalidLabel(name.to_owned()))?;
    if name == REGISTRAR_LABEL {
        return Err(ConfigError::ReservedName(name.to_owned()));
    }
    Ok(())
}

fn validate_label(label: &str) -> Result<(), ConfigError> {
    let valid = !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    if valid {
        Ok(())
    } else {
        Err(ConfigError::InvalidLabel(label.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ConfigInput {
        ConfigInput {
            node_id: "sf314-42".to_owned(),
            domain: "Onhir.EU.".to_owned(),
            services: BTreeMap::from([("grafana".to_owned(), 3000), ("victoria".to_owned(), 8428)]),
            fanouts: BTreeMap::new(),
        }
    }

    #[test]
    fn registrar_is_derived_from_the_base_domain() -> Result<(), ConfigError> {
        assert_eq!(registrar_hostname("Onhir.EU.")?, "certifex.onhir.eu");
        assert_eq!(
            NodeConfig::try_from(config())?.registrar_url(),
            "http://certifex.onhir.eu:7443"
        );
        Ok(())
    }

    #[test]
    fn hostnames_are_normalized_and_sorted() -> Result<(), ConfigError> {
        assert_eq!(
            NodeConfig::try_from(config())?.hostnames(),
            ["grafana.onhir.eu", "victoria.onhir.eu"]
        );
        Ok(())
    }

    #[test]
    fn nested_service_names_expand_below_the_base_domain() -> Result<(), ConfigError> {
        let mut config = config();
        config.services.clear();
        config.services.insert("exits.waw".to_owned(), 443);
        assert_eq!(
            NodeConfig::try_from(config)?.hostnames(),
            ["exits.waw.onhir.eu"]
        );
        Ok(())
    }

    #[test]
    fn rejects_reserved_registrar_service_name() {
        let mut config = config();
        config.services.insert(REGISTRAR_LABEL.to_owned(), 7443);
        assert_eq!(
            NodeConfig::try_from(config),
            Err(ConfigError::ReservedName(REGISTRAR_LABEL.to_owned()))
        );
    }

    #[test]
    fn rejects_bad_service_names() {
        let mut config = config();
        config.services.insert("bad..name".to_owned(), 443);
        assert_eq!(
            NodeConfig::try_from(config),
            Err(ConfigError::InvalidLabel("bad..name".to_owned()))
        );
    }

    #[test]
    fn csr_contains_exact_requested_sans_and_reuses_key() -> Result<(), IdentityError> {
        let names = vec![
            "grafana.onhir.eu".to_owned(),
            "victoria.onhir.eu".to_owned(),
        ];
        let identity = NodeIdentity::generate()?;
        let key = identity.private_key_pem();
        let first = identity.csr_pem(&names)?;
        let reloaded = NodeIdentity::from_private_key_pem(&key)?;
        let second = reloaded.csr_pem(&names)?;

        assert_eq!(csr_dns_names(&first)?, names);
        assert_eq!(csr_dns_names(&second)?, names);
        assert_eq!(
            csr_public_key_spki_der(&first)?,
            csr_public_key_spki_der(&second)?
        );
        let parsed = CertificateSigningRequestParams::from_pem(&first)?;
        assert_eq!(parsed.params.distinguished_name.iter().count(), 0);
        Ok(())
    }

    #[test]
    fn rejects_protocol_size_limits_before_csr_parse() {
        let too_many = RegistrationInput {
            node_id: "node".to_owned(),
            tailscale_ip: IpAddr::from([100, 64, 0, 1]),
            hostnames: (0..=MAX_HOSTNAMES)
                .map(|index| format!("s{index}.example.com"))
                .collect(),
            csr_pem: String::new(),
            installed_generation: None,
        };
        assert_eq!(
            NodeRegistration::try_from(too_many),
            Err(RegistrationError::TooManyHostnames)
        );

        let huge_csr = RegistrationInput {
            node_id: "node".to_owned(),
            tailscale_ip: IpAddr::from([100, 64, 0, 1]),
            hostnames: vec!["one.example.com".to_owned()],
            csr_pem: "x".repeat(MAX_CSR_PEM_BYTES + 1),
            installed_generation: None,
        };
        assert_eq!(
            NodeRegistration::try_from(huge_csr),
            Err(RegistrationError::CsrTooLarge)
        );

        let long_id = RegistrationInput {
            node_id: "n".repeat(MAX_NODE_ID_BYTES + 1),
            tailscale_ip: IpAddr::from([100, 64, 0, 1]),
            hostnames: vec!["one.example.com".to_owned()],
            csr_pem: String::new(),
            installed_generation: None,
        };
        assert_eq!(
            NodeRegistration::try_from(long_id),
            Err(RegistrationError::NodeId(NodeIdError::TooLong))
        );
    }

    #[test]
    fn rejects_unsorted_and_duplicate_hostnames_before_csr_parse() {
        for hostnames in [
            ["b.example.com", "a.example.com"],
            ["a.example.com", "a.example.com"],
        ] {
            let registration = RegistrationInput {
                node_id: "node".to_owned(),
                tailscale_ip: IpAddr::from([100, 64, 0, 1]),
                hostnames: hostnames.map(str::to_owned).into(),
                csr_pem: String::new(),
                installed_generation: None,
            };
            assert_eq!(
                NodeRegistration::try_from(registration),
                Err(RegistrationError::NonCanonicalHostnames)
            );
        }
    }

    #[test]
    fn rejects_invalid_hostname_before_csr_parse() {
        let registration = RegistrationInput {
            node_id: "node".to_owned(),
            tailscale_ip: IpAddr::from([100, 64, 0, 1]),
            hostnames: vec!["_bad.example.com".to_owned()],
            csr_pem: String::new(),
            installed_generation: None,
        };
        assert!(matches!(
            NodeRegistration::try_from(registration),
            Err(RegistrationError::InvalidHostname(_))
        ));
    }

    #[test]
    fn csr_parser_rejects_non_dns_sans() -> Result<(), Box<dyn std::error::Error>> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec!["one.example.com".to_owned()])?;
        params
            .subject_alt_names
            .push(SanType::URI("spiffe://example/workload".try_into()?));
        let csr = params.serialize_request(&key)?.pem()?;

        assert!(matches!(csr_dns_names(&csr), Err(IdentityError::NonDnsSan)));
        Ok(())
    }

    #[test]
    fn node_config_enforces_service_and_identifier_limits() {
        let mut too_many = config();
        too_many.services = (0..=MAX_HOSTNAMES)
            .map(|index| (format!("s{index}"), 443))
            .collect();
        assert_eq!(
            NodeConfig::try_from(too_many),
            Err(ConfigError::TooManyServices)
        );

        let mut long_id = config();
        long_id.node_id = "n".repeat(MAX_NODE_ID_BYTES + 1);
        assert_eq!(
            NodeConfig::try_from(long_id),
            Err(ConfigError::NodeId(NodeIdError::TooLong))
        );

        let mut uppercase = config();
        uppercase.services.insert("Grafana".to_owned(), 443);
        assert_eq!(
            NodeConfig::try_from(uppercase),
            Err(ConfigError::InvalidLabel("Grafana".to_owned()))
        );

        let mut hostname_too_long = config();
        hostname_too_long.domain = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        assert_eq!(
            NodeConfig::try_from(hostname_too_long),
            Err(ConfigError::HostnameTooLong("certifex".to_owned()))
        );
    }

    #[test]
    fn generation_is_positive_and_cannot_wrap() -> Result<(), serde_json::Error> {
        assert!(serde_json::from_str::<Generation>("0").is_err());
        let first = serde_json::from_str::<Generation>("1")?;
        assert_eq!(first, Generation::MIN);
        assert_eq!(Generation::MAX.checked_add(1), None);
        assert_eq!(
            serde_json::to_string(&Generation::MAX)?,
            u64::MAX.to_string()
        );
        Ok(())
    }

    #[test]
    fn registration_response_disallows_impossible_actions() -> Result<(), serde_json::Error> {
        for invalid in [
            r#"{"certificate":null}"#,
            r#"{"action":"activate_handoff","offer_id":"offer"}"#,
            r#"{"action":"install","offer_id":"offer"}"#,
        ] {
            assert!(serde_json::from_str::<RegistrationResponse>(invalid).is_err());
        }
        let certificate = CertificateBundle {
            generation: Generation::MIN.saturating_add(6),
            hostnames: vec!["service.example.com".to_owned()],
            certificate_chain_pem: "certificate".to_owned(),
        };
        for response in [
            RegistrationResponse::Unchanged,
            RegistrationResponse::Deregistered,
            RegistrationResponse::Install {
                certificate: certificate.clone(),
            },
            RegistrationResponse::ActivateHandoff {
                certificate,
                offer_id: "offer".to_owned(),
            },
        ] {
            assert_eq!(
                serde_json::from_slice::<RegistrationResponse>(&serde_json::to_vec(&response)?)?,
                response
            );
        }
        Ok(())
    }

    #[test]
    fn registration_rejects_declared_names_that_differ_from_csr() -> Result<(), IdentityError> {
        let csr_names = vec!["victoria.onhir.eu".to_owned()];
        let identity = NodeIdentity::generate()?;
        let registration = RegistrationInput {
            node_id: "sf314-42".to_owned(),
            tailscale_ip: std::net::IpAddr::from([100, 118, 45, 4]),
            hostnames: vec!["grafana.onhir.eu".to_owned()],
            csr_pem: identity.csr_pem(&csr_names)?,
            installed_generation: None,
        };

        assert_eq!(
            NodeRegistration::try_from(registration),
            Err(RegistrationError::CsrNameMismatch)
        );
        Ok(())
    }

    #[test]
    fn empty_registration_is_a_valid_deregistration() -> Result<(), Box<dyn std::error::Error>> {
        let identity = NodeIdentity::generate()?;
        let registration = RegistrationInput {
            node_id: "sf314-42".to_owned(),
            tailscale_ip: std::net::IpAddr::from([100, 118, 45, 4]),
            hostnames: Vec::new(),
            csr_pem: identity.csr_pem(&[])?,
            installed_generation: Some(Generation::MIN.saturating_add(16)),
        };

        NodeRegistration::try_from(registration)?;
        Ok(())
    }

    #[test]
    fn fanout_hostname_and_routes_validate() -> Result<(), ConfigError> {
        let mut config = config();
        config.fanouts.insert(
            "workers".to_owned(),
            FanoutConfig {
                files: vec![FileRoute {
                    path: "/inventory.json".to_owned(),
                    source: PathBuf::from("/run/example/inventory.json"),
                }],
                tcp_ranges: vec![TcpRangeRoute {
                    path_prefix: "/".to_owned(),
                    first: 1,
                    last: 30,
                    port_start: 17_400,
                }],
            },
        );
        assert!(
            NodeConfig::try_from(config)?
                .hostnames()
                .contains(&"workers.onhir.eu".to_owned())
        );
        Ok(())
    }

    #[test]
    fn fanout_rejects_overflow_and_label_collision() {
        let mut config = config();
        config.fanouts.insert(
            "grafana".to_owned(),
            FanoutConfig {
                files: Vec::new(),
                tcp_ranges: vec![TcpRangeRoute {
                    path_prefix: "/".to_owned(),
                    first: 1,
                    last: 30,
                    port_start: u16::MAX - 10,
                }],
            },
        );
        assert_eq!(
            NodeConfig::try_from(config.clone()),
            Err(ConfigError::DuplicateLabel("grafana".to_owned()))
        );

        config.services.remove("grafana");
        assert_eq!(
            NodeConfig::try_from(config),
            Err(ConfigError::InvalidTcpRange("grafana".to_owned()))
        );
    }
    #[test]
    fn registration_serde_verifies_csr_and_retains_key_identity()
    -> Result<(), Box<dyn std::error::Error>> {
        let identity = NodeIdentity::generate()?;
        let names = vec!["a.example.com".to_owned()];
        let csr = identity.csr_pem(&names)?;
        let registration = NodeRegistration::new(
            "node".to_owned(),
            IpAddr::from([100, 64, 0, 1]),
            names,
            csr,
            None,
        )?;
        let encoded = serde_json::to_value(&registration)?;
        let restored: NodeRegistration = serde_json::from_value(encoded.clone())?;
        assert_eq!(restored, registration);
        assert!(restored.same_key(&registration));
        for (field, invalid) in [
            ("node_id", serde_json::json!(" ")),
            ("tailscale_ip", serde_json::json!("192.168.1.1")),
            ("hostnames", serde_json::json!(["different.example.com"])),
            ("csr_pem", serde_json::json!("invalid")),
            ("installed_generation", serde_json::json!(0)),
        ] {
            let mut mutated = encoded.clone();
            mutated[field] = invalid;
            assert!(
                serde_json::from_value::<NodeRegistration>(mutated).is_err(),
                "{field}"
            );
        }
        Ok(())
    }

    #[test]
    fn config_serde_builds_canonical_routes_once() -> Result<(), Box<dyn std::error::Error>> {
        let raw =
            serde_json::json!({"node_id":"node","domain":"EXAMPLE.COM.","services":{"one":80}});
        let config: NodeConfig = serde_json::from_value(raw.clone())?;
        assert_eq!(config.canonical_domain(), "example.com");
        assert_eq!(config.hostnames(), ["one.example.com"]);
        assert_eq!(
            serde_json::from_value::<NodeConfig>(serde_json::to_value(&config)?)?,
            config
        );
        let mut bad = raw;
        bad["services"]["one"] = serde_json::json!(0);
        assert!(serde_json::from_value::<NodeConfig>(bad).is_err());
        Ok(())
    }
}
