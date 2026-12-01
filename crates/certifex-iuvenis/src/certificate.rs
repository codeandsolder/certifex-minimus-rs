use certifex_core::{CertificateBundle, NodeIdentity};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use thiserror::Error;
use webpki::{ALL_VERIFICATION_ALGS, EndEntityCert, KeyUsage};
use x509_parser::{extensions::GeneralName, prelude::FromDer};

#[derive(Debug, Error)]
pub enum CertificateError {
    #[error("certificate bundle names differ from the requested names")]
    BundleNamesMismatch,
    #[error("certificate bundle contains no leaf certificate")]
    EmptyChain,
    #[error("certificate bundle contains non-certificate PEM data")]
    UnexpectedPem,
    #[error("invalid certificate PEM: {0}")]
    Pem(#[from] pem::PemError),
    #[error("invalid leaf certificate: {0}")]
    X509(String),
    #[error("leaf certificate SANs differ from the requested names")]
    CertificateNamesMismatch,
    #[error("leaf certificate contains a non-DNS SAN entry")]
    NonDnsSan,
    #[error("leaf certificate public key does not match the node private key")]
    PublicKeyMismatch,
    #[error("invalid DNS name `{0}`")]
    InvalidDnsName(String),
    #[error("certificate failed public trust validation: {source}")]
    Trust { source: webpki::Error },
    #[error("certificate failed subject name validation for `{name}`: {source}")]
    SubjectName { name: String, source: webpki::Error },
}

/// Validates a certificate bundle before it is installed on a node.
///
/// # Errors
/// Returns an error unless the bundle has the exact requested SAN set, chains to a public trust
/// anchor, is currently valid for every requested hostname, and contains the node's public key.
pub fn validate_bundle(
    bundle: &CertificateBundle,
    expected_names: &[String],
    identity: &NodeIdentity,
) -> Result<(), CertificateError> {
    if bundle.hostnames != expected_names {
        return Err(CertificateError::BundleNamesMismatch);
    }

    let blocks = pem::parse_many(bundle.certificate_chain_pem.as_bytes())?;
    if blocks.is_empty() {
        return Err(CertificateError::EmptyChain);
    }
    if blocks.iter().any(|block| block.tag() != "CERTIFICATE") {
        return Err(CertificateError::UnexpectedPem);
    }
    let certificates = blocks
        .into_iter()
        .map(|block| CertificateDer::from(block.into_contents()))
        .collect::<Vec<_>>();
    let Some(leaf_der) = certificates.first() else {
        return Err(CertificateError::EmptyChain);
    };

    let (_, leaf) = x509_parser::certificate::X509Certificate::from_der(leaf_der.as_ref())
        .map_err(|error| CertificateError::X509(error.to_string()))?;
    let san = leaf
        .subject_alternative_name()
        .map_err(|error| CertificateError::X509(error.to_string()))?
        .ok_or(CertificateError::CertificateNamesMismatch)?;
    let mut certificate_names = exact_dns_names(&san.value.general_names)?;
    certificate_names.sort_unstable();
    if !certificate_names
        .iter()
        .copied()
        .eq(expected_names.iter().map(String::as_str))
    {
        return Err(CertificateError::CertificateNamesMismatch);
    }

    if leaf.public_key().raw != identity.public_key_spki_der() {
        return Err(CertificateError::PublicKeyMismatch);
    }

    // Reuse the same WebPKI path and server-name verification directly,
    // without importing a second TLS implementation for certificate checks.
    let end_entity = EndEntityCert::try_from(leaf_der)
        .map_err(|error| CertificateError::X509(error.to_string()))?;
    let intermediates = &certificates[1..];
    // Path and signature validation do not depend on the DNS name.
    let _verified = end_entity
        .verify_for_usage(
            ALL_VERIFICATION_ALGS,
            webpki_roots::TLS_SERVER_ROOTS,
            intermediates,
            UnixTime::now(),
            KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|source| CertificateError::Trust { source })?;
    for name in expected_names {
        let server_name = ServerName::try_from(name.as_str())
            .map_err(|_| CertificateError::InvalidDnsName(name.clone()))?;
        end_entity
            .verify_is_valid_for_subject_name(&server_name)
            .map_err(|source| CertificateError::SubjectName {
                name: name.clone(),
                source,
            })?;
    }

    Ok(())
}

fn exact_dns_names<'a>(names: &[GeneralName<'a>]) -> Result<Vec<&'a str>, CertificateError> {
    names
        .iter()
        .map(|name| match name {
            GeneralName::DNSName(name) => Ok(*name),
            _ => Err(CertificateError::NonDnsSan),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use certifex_core::Generation;
    use rcgen::{CertificateParams, KeyPair};

    use super::*;

    fn self_signed_bundle(
        names: &[String],
    ) -> Result<(CertificateBundle, NodeIdentity), Box<dyn std::error::Error>> {
        let key = KeyPair::generate()?;
        let identity = NodeIdentity::from_private_key_pem(&key.serialize_pem())?;
        let certificate = CertificateParams::new(names.to_vec())?.self_signed(&key)?;
        Ok((
            CertificateBundle {
                generation: Generation::MIN,
                hostnames: names.to_vec(),
                certificate_chain_pem: certificate.pem(),
            },
            identity,
        ))
    }

    #[test]
    fn exact_dns_names_accepts_only_dns_entries() -> Result<(), CertificateError> {
        let names = [
            GeneralName::DNSName("one.example"),
            GeneralName::DNSName("two.example"),
        ];
        assert_eq!(exact_dns_names(&names)?, vec!["one.example", "two.example"]);
        Ok(())
    }

    #[test]
    fn exact_dns_names_rejects_additional_non_dns_entries() {
        let names = [
            GeneralName::DNSName("one.example"),
            GeneralName::URI("spiffe://example/workload"),
        ];
        assert!(matches!(
            exact_dns_names(&names),
            Err(CertificateError::NonDnsSan)
        ));
    }

    #[test]
    fn bundle_validation_rejects_wrong_key_before_trust() -> Result<(), Box<dyn std::error::Error>>
    {
        let names = vec!["one.example".to_owned()];
        let (bundle, _identity) = self_signed_bundle(&names)?;
        let wrong_identity = NodeIdentity::generate()?;

        assert!(matches!(
            validate_bundle(&bundle, &names, &wrong_identity),
            Err(CertificateError::PublicKeyMismatch)
        ));
        Ok(())
    }

    #[test]
    fn bundle_validation_rejects_wrong_certificate_names_before_trust()
    -> Result<(), Box<dyn std::error::Error>> {
        let certificate_names = vec!["other.example".to_owned()];
        let expected_names = vec!["one.example".to_owned()];
        let (mut bundle, identity) = self_signed_bundle(&certificate_names)?;
        bundle.hostnames.clone_from(&expected_names);

        assert!(matches!(
            validate_bundle(&bundle, &expected_names, &identity),
            Err(CertificateError::CertificateNamesMismatch)
        ));
        Ok(())
    }

    #[test]
    fn matching_self_signed_bundle_reaches_public_trust_validation()
    -> Result<(), Box<dyn std::error::Error>> {
        let names = vec!["one.example".to_owned()];
        let (bundle, identity) = self_signed_bundle(&names)?;

        assert!(matches!(
            validate_bundle(&bundle, &names, &identity),
            Err(CertificateError::Trust { .. })
        ));
        Ok(())
    }
}
