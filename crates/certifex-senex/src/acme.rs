use std::{
    future::Future,
    io,
    path::Path,
    pin::Pin,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use certifex_core::NodeRegistration;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse,
    CertificateIdentifier, ChallengeStatus, ChallengeType, Error as InstantAcmeError, HttpClient,
    Identifier, NewAccount, NewOrder, Order, OrderStatus, RetryPolicy,
};
use rustls_pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::{fs, time::sleep};
use tracing::warn;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::cloudflare::{Cloudflare, CloudflareError};

struct AcmeTransport(wreq::Client);

impl HttpClient for AcmeTransport {
    fn request(
        &self,
        request: http::Request<BodyWrapper<bytes::Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, InstantAcmeError>> + Send>> {
        let client = self.0.clone();
        Box::pin(async move {
            let request = wreq::Request::from(request.map(wreq::Body::wrap));
            let response = client
                .execute(request)
                .await
                .map_err(|error| InstantAcmeError::Other(Box::new(error)))?;
            let response: http::Response<wreq::Body> = response.into();
            Ok(BytesResponse::from(response))
        })
    }
}

const ARI_RETRY_AFTER_ERROR: Duration = Duration::from_secs(3600);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RenewalSchedule {
    pub renew_after: i64,
    pub ari_check_after: Option<i64>,
    pub ari_window_start: Option<i64>,
    pub ari_window_end: Option<i64>,
}

impl RenewalSchedule {
    #[must_use = "the result determines whether certificate renewal should start"]
    pub const fn renewal_due(&self, now_unix: i64) -> bool {
        now_unix >= self.renew_after
    }

    #[must_use = "the result determines whether renewal information needs refreshing"]
    pub fn ari_refresh_due(&self, now_unix: i64) -> bool {
        self.ari_check_after
            .is_some_and(|deadline| now_unix >= deadline)
    }
}

#[derive(Debug, Error)]
pub enum AcmeError {
    #[error("ACME protocol error: {0}")]
    Protocol(#[from] InstantAcmeError),
    #[error("Cloudflare DNS error: {0}")]
    Dns(#[from] CloudflareError),
    #[error("ACME state I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("ACME account state error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid certificate or CSR PEM: {0}")]
    Pem(#[from] pem::PemError),
    #[error("invalid issued certificate: {0}")]
    Certificate(String),
    #[error("authorization entered unexpected state: {0:?}")]
    AuthorizationState(AuthorizationStatus),
    #[error("ACME server did not offer a DNS-01 challenge")]
    MissingDnsChallenge,
    #[error("ACME order contained a non-DNS identifier")]
    UnsupportedIdentifier,
    #[error("persisted ACME order no longer exists: {0}")]
    OrderGone(#[source] InstantAcmeError),
    #[error("ACME order did not become ready: {0:?}")]
    OrderNotReady(OrderStatus),
    #[error("CSR PEM has unexpected tag `{0}`")]
    UnexpectedCsrTag(String),
}

impl AcmeError {
    pub(super) const fn order_unusable(&self) -> bool {
        matches!(
            self,
            Self::OrderNotReady(OrderStatus::Invalid) | Self::OrderGone(_)
        )
    }
}

#[derive(Clone)]
pub struct AcmeIssuer {
    account: Account,
    cloudflare: Cloudflare,
    propagation_delay: Duration,
}

impl AcmeIssuer {
    /// Loads or creates the persistent ACME account used by the registrar.
    ///
    /// # Errors
    /// Returns an error when account state cannot be read/written or the ACME server rejects
    /// account creation/restoration.
    pub async fn load_or_create(
        cloudflare: Cloudflare,
        state_dir: &Path,
        directory_url: &str,
        email: Option<&str>,
        propagation_delay: Duration,
    ) -> Result<Self, AcmeError> {
        fs::create_dir_all(state_dir).await?;
        let credentials_path = state_dir.join("acme-account.json");
        let client = wreq::Client::builder()
            .redirect(wreq::redirect::Policy::none())
            .connect_timeout(super::UPSTREAM_CONNECT_TIMEOUT)
            .timeout(super::UPSTREAM_REQUEST_TIMEOUT)
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .build()
            .map_err(|error| InstantAcmeError::Other(Box::new(error)))?;
        let builder = Account::builder_with_http(Box::new(AcmeTransport(client)));
        let account = match fs::read(&credentials_path).await {
            Ok(bytes) => {
                let credentials = serde_json::from_slice::<AccountCredentials>(&bytes)?;
                builder.from_credentials(credentials).await?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let contact = email.map(|value| format!("mailto:{value}"));
                let contacts = contact.as_deref().into_iter().collect::<Vec<_>>();
                let (account, credentials) = builder
                    .create(
                        &NewAccount {
                            contact: &contacts,
                            terms_of_service_agreed: true,
                            only_return_existing: false,
                        },
                        directory_url.to_owned(),
                        None,
                    )
                    .await?;
                write_secret_json(&credentials_path, &credentials).await?;
                account
            }
            Err(error) => return Err(error.into()),
        };

        Ok(Self {
            account,
            cloudflare,
            propagation_delay,
        })
    }

    /// Issues a certificate for exactly the DNS names already signed into the node CSR.
    ///
    /// When `replaces_certificate_chain_pem` is supplied, Certifex marks the new ACME order as
    /// replacing that certificate when the CA supports ARI.
    ///
    /// # Errors
    /// Returns an error when ACME authorization, DNS provisioning, CSR finalization, or
    /// certificate retrieval fails.
    pub async fn issue(
        &self,
        registration: &NodeRegistration,
        replaces_certificate_chain_pem: Option<&str>,
    ) -> Result<String, AcmeError> {
        let mut order = self
            .begin_order(registration, replaces_certificate_chain_pem)
            .await?;
        self.finish_order(registration, &mut order).await
    }

    pub(super) async fn begin_order(
        &self,
        registration: &NodeRegistration,
        replaces_certificate_chain_pem: Option<&str>,
    ) -> Result<Order, AcmeError> {
        let identifiers = registration
            .hostnames()
            .iter()
            .cloned()
            .map(Identifier::Dns)
            .collect::<Vec<_>>();
        let replacement_leaf = replaces_certificate_chain_pem
            .map(leaf_certificate_der)
            .transpose()?;
        let replacement_id = replacement_leaf.as_ref().and_then(ari_certificate_id);

        let order = if let Some(replacement_id) = replacement_id {
            let replacement_order = NewOrder::new(&identifiers).replaces(replacement_id);
            match self.account.new_order(&replacement_order).await {
                Ok(order) => order,
                Err(InstantAcmeError::Unsupported(_)) => {
                    self.account.new_order(&NewOrder::new(&identifiers)).await?
                }
                Err(error) if is_already_replaced(&error) => {
                    warn!(%error, "ACME replacement was already consumed; retrying as a normal order");
                    self.account.new_order(&NewOrder::new(&identifiers)).await?
                }
                Err(error) => return Err(error.into()),
            }
        } else {
            self.account.new_order(&NewOrder::new(&identifiers)).await?
        };

        Ok(order)
    }

    pub(super) async fn resume_order(&self, url: &str) -> Result<Order, AcmeError> {
        match self.account.order(url.to_owned()).await {
            Ok(order) => Ok(order),
            Err(error)
                if matches!(&error, InstantAcmeError::Api(problem)
                if matches!(problem.status, Some(404 | 410))) =>
            {
                Err(AcmeError::OrderGone(error))
            }
            Err(error) => Err(error.into()),
        }
    }

    pub(super) async fn finish_order(
        &self,
        registration: &NodeRegistration,
        order: &mut Order,
    ) -> Result<String, AcmeError> {
        match order.state().status {
            OrderStatus::Pending => self.authorize_order(order).await?,
            OrderStatus::Ready | OrderStatus::Processing | OrderStatus::Valid => {}
            OrderStatus::Invalid => return Err(AcmeError::OrderNotReady(OrderStatus::Invalid)),
        }
        match order.state().status {
            OrderStatus::Ready => {
                let csr = pem::parse(registration.csr_pem().as_bytes())?;
                if csr.tag() != "CERTIFICATE REQUEST" && csr.tag() != "NEW CERTIFICATE REQUEST" {
                    return Err(AcmeError::UnexpectedCsrTag(csr.tag().to_owned()));
                }
                order.finalize_csr(csr.contents()).await?;
            }
            OrderStatus::Processing | OrderStatus::Valid => {}
            status @ (OrderStatus::Pending | OrderStatus::Invalid) => {
                return Err(AcmeError::OrderNotReady(status));
            }
        }
        let certificate = order.poll_certificate(&RetryPolicy::default()).await?;
        self.cleanup_challenges(registration).await;
        Ok(certificate)
    }

    async fn authorize_order(&self, order: &mut Order) -> Result<(), AcmeError> {
        let mut challenges = Vec::new();
        {
            let mut authorizations = order.authorizations();
            while let Some(result) = authorizations.next().await {
                let mut authorization = result?;
                match authorization.status {
                    AuthorizationStatus::Pending => {}
                    AuthorizationStatus::Valid => continue,
                    status => return Err(AcmeError::AuthorizationState(status)),
                }
                let challenge = authorization
                    .challenge(ChallengeType::Dns01)
                    .ok_or(AcmeError::MissingDnsChallenge)?;
                let Identifier::Dns(domain) = challenge.identifier().identifier else {
                    return Err(AcmeError::UnsupportedIdentifier);
                };
                challenges.push((
                    format!("_acme-challenge.{domain}"),
                    challenge.key_authorization().dns_value(),
                ));
            }
        }

        for (name, value) in &challenges {
            self.cloudflare.ensure_txt(name, value).await?;
        }
        if !challenges.is_empty() {
            sleep(self.propagation_delay).await;
        }

        let mut authorizations = order.authorizations();
        while let Some(result) = authorizations.next().await {
            let mut authorization = result?;
            match authorization.status {
                AuthorizationStatus::Pending => {
                    let mut challenge = authorization
                        .challenge(ChallengeType::Dns01)
                        .ok_or(AcmeError::MissingDnsChallenge)?;
                    if challenge.status == ChallengeStatus::Pending {
                        challenge.set_ready().await?;
                    }
                }
                AuthorizationStatus::Valid => {}
                status => return Err(AcmeError::AuthorizationState(status)),
            }
        }
        let status = order.poll_ready(&RetryPolicy::default()).await?;
        if status != OrderStatus::Ready {
            return Err(AcmeError::OrderNotReady(status));
        }
        Ok(())
    }

    /// Computes or refreshes the persisted renewal schedule for an issued certificate.
    ///
    /// ARI is preferred. If the CA does not support ARI, renewal falls back to two-thirds of the
    /// certificate lifetime. Transient ARI failures preserve an existing target and retry ARI in
    /// one hour rather than risking certificate expiry.
    ///
    /// # Errors
    /// Returns an error when the leaf certificate cannot be parsed or its validity interval is
    /// malformed.
    pub async fn renewal_schedule(
        &self,
        certificate_chain_pem: &str,
        previous: Option<&RenewalSchedule>,
    ) -> Result<RenewalSchedule, AcmeError> {
        let leaf_der = leaf_certificate_der(certificate_chain_pem)?;
        let fallback = fallback_schedule(&leaf_der)?;
        let Some(certificate_id) = ari_certificate_id(&leaf_der) else {
            return Ok(fallback);
        };
        let now = unix_now();

        match self.account.renewal_info(&certificate_id).await {
            Ok((info, retry_after)) => {
                let start = info.suggested_window.start.unix_timestamp();
                let end = info.suggested_window.end.unix_timestamp();
                if end <= start {
                    warn!(
                        start,
                        end, "ACME returned an invalid ARI window; retaining safe renewal schedule"
                    );
                    return Ok(deferred_ari_schedule(previous, fallback, now));
                }
                let renew_after = if start <= now {
                    now
                } else if previous.is_some_and(|schedule| {
                    schedule.ari_window_start == Some(start)
                        && schedule.ari_window_end == Some(end)
                        && (start..end).contains(&schedule.renew_after)
                }) {
                    previous.map_or(start, |schedule| schedule.renew_after)
                } else {
                    random_unix_in_window(start, end)?
                };
                Ok(RenewalSchedule {
                    renew_after,
                    ari_check_after: Some(add_duration(now, retry_after)),
                    ari_window_start: Some(start),
                    ari_window_end: Some(end),
                })
            }
            Err(InstantAcmeError::Unsupported(_)) => Ok(fallback),
            Err(error) => {
                warn!(%error, "failed to refresh ACME ARI; retaining safe renewal schedule");
                Ok(deferred_ari_schedule(previous, fallback, now))
            }
        }
    }

    pub(super) async fn cleanup_challenges(&self, registration: &NodeRegistration) {
        for name in registration.hostnames() {
            if let Err(error) = self
                .cloudflare
                .delete_owned_txt(&format!("_acme-challenge.{name}"))
                .await
            {
                warn!(%name, %error, "failed to clean up ACME TXT records");
            }
        }
    }
}

fn deferred_ari_schedule(
    previous: Option<&RenewalSchedule>,
    fallback: RenewalSchedule,
    now: i64,
) -> RenewalSchedule {
    let mut schedule = previous.cloned().unwrap_or(fallback);
    schedule.ari_check_after = Some(add_duration(now, ARI_RETRY_AFTER_ERROR));
    schedule
}

fn is_already_replaced(error: &InstantAcmeError) -> bool {
    matches!(
        error,
        InstantAcmeError::Api(problem)
            if problem
                .r#type
                .as_deref()
                .is_some_and(|kind| kind.ends_with(":alreadyReplaced"))
    )
}

fn leaf_certificate_der(certificate_chain_pem: &str) -> Result<CertificateDer<'static>, AcmeError> {
    let blocks = pem::parse_many(certificate_chain_pem.as_bytes())?;
    let leaf = blocks
        .into_iter()
        .find(|block| block.tag() == "CERTIFICATE")
        .ok_or_else(|| AcmeError::Certificate("certificate chain contains no leaf".to_owned()))?;
    Ok(CertificateDer::from(leaf.into_contents()))
}

fn ari_certificate_id(leaf_der: &CertificateDer<'_>) -> Option<CertificateIdentifier<'static>> {
    match CertificateIdentifier::try_from(leaf_der) {
        Ok(identifier) => Some(identifier.into_owned()),
        Err(error) => {
            warn!(%error, "certificate cannot be identified for ACME ARI; using lifetime fallback");
            None
        }
    }
}

fn fallback_schedule(leaf_der: &CertificateDer<'_>) -> Result<RenewalSchedule, AcmeError> {
    let (_, certificate) = X509Certificate::from_der(leaf_der.as_ref())
        .map_err(|error| AcmeError::Certificate(error.to_string()))?;
    let not_before = certificate.validity().not_before.timestamp();
    let not_after = certificate.validity().not_after.timestamp();
    if not_after <= not_before {
        return Err(AcmeError::Certificate(
            "certificate validity interval is empty".to_owned(),
        ));
    }
    let lifetime = not_after.saturating_sub(not_before);
    let target = not_before.saturating_add(lifetime.saturating_mul(2) / 3);
    Ok(RenewalSchedule {
        renew_after: target.max(unix_now()),
        ari_check_after: None,
        ari_window_start: None,
        ari_window_end: None,
    })
}

fn random_unix_in_window(start: i64, end: i64) -> Result<i64, AcmeError> {
    let span = end.saturating_sub(start);
    let span = u64::try_from(span)
        .map_err(|error| AcmeError::Certificate(format!("invalid ARI window: {error}")))?;
    if span == 0 {
        return Err(AcmeError::Certificate(
            "ARI suggested renewal window is empty".to_owned(),
        ));
    }
    let offset = fastrand::u64(0..span);
    Ok(start.saturating_add(i64::try_from(offset).unwrap_or(i64::MAX)))
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}

fn add_duration(unix: i64, duration: Duration) -> i64 {
    unix.saturating_add(i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
}

#[cfg(unix)]
async fn write_secret_json<T: serde::Serialize + Sync>(
    path: &Path,
    value: &T,
) -> Result<(), AcmeError> {
    use std::{mem::DropGuard, os::unix::fs::OpenOptionsExt};
    use tokio::io::AsyncWriteExt;

    let bytes = serde_json::to_vec_pretty(value)?;
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "secret path has no parent directory",
        )
    })?;
    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "secret path has no UTF-8 filename",
            )
        })?;
    let temporary = parent.join(format!(".{filename}.{:016x}.tmp", fastrand::u64(..)));

    // Install cleanup without an await between the exclusive create and guard.
    // Only a successfully created file is ours to remove on cancellation.
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let file = options.open(&temporary)?;
    let cleanup = DropGuard::new(temporary, |path| {
        let _ = std::fs::remove_file(path);
    });
    let mut file = tokio::fs::File::from_std(file);
    file.write_all(&bytes).await?;
    file.sync_all().await?;
    drop(file);

    fs::hard_link(cleanup.as_path(), path).await?;
    fs::remove_file(cleanup.as_path()).await?;
    DropGuard::dismiss(cleanup);
    tokio::fs::File::open(parent).await?.sync_all().await?;
    Ok(())
}

#[cfg(not(unix))]
async fn write_secret_json<T: serde::Serialize + Sync>(
    path: &Path,
    value: &T,
) -> Result<(), AcmeError> {
    fs::write(path, serde_json::to_vec_pretty(value)?).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, KeyPair};

    use super::*;

    #[test]
    fn detects_already_replaced_acme_problem() {
        let error = InstantAcmeError::Api(instant_acme::Problem {
            r#type: Some("urn:ietf:params:acme:error:alreadyReplaced".to_owned()),
            detail: None,
            status: Some(400),
            subproblems: Vec::new(),
        });
        assert!(is_already_replaced(&error));

        let unrelated = InstantAcmeError::Api(instant_acme::Problem {
            r#type: Some("urn:ietf:params:acme:error:rateLimited".to_owned()),
            detail: None,
            status: Some(429),
            subproblems: Vec::new(),
        });
        assert!(!is_already_replaced(&unrelated));
    }

    #[test]
    fn missing_aki_disables_ari_without_disabling_fallback()
    -> Result<(), Box<dyn std::error::Error>> {
        let key = KeyPair::generate()?;
        let certificate =
            CertificateParams::new(vec!["example.invalid".to_owned()])?.self_signed(&key)?;
        let der = CertificateDer::from(certificate.der().to_vec());

        assert!(ari_certificate_id(&der).is_none());
        let fallback = fallback_schedule(&der)?;
        assert!(fallback.renew_after >= unix_now());
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelled_secret_publish_removes_temporary_file()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory =
            std::env::temp_dir().join(format!("certifex-secret-cancel-{:016x}", fastrand::u64(..)));
        fs::create_dir_all(&directory).await?;
        let path = directory.join("account.json");
        let value = serde_json::json!({"generation": 1});

        let mut future = Box::pin(write_secret_json(&path, &value));
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(std::future::Future::poll(future.as_mut(), &mut context).is_pending());
        drop(future);

        assert!(!path.exists());
        assert!(
            fs::read_dir(&directory)
                .await?
                .next_entry()
                .await?
                .is_none()
        );
        fs::remove_dir_all(directory).await?;
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn secret_publish_is_atomic_and_does_not_overwrite()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory =
            std::env::temp_dir().join(format!("certifex-secret-test-{:016x}", fastrand::u64(..)));
        fs::create_dir_all(&directory).await?;
        let path = directory.join("account.json");

        write_secret_json(&path, &serde_json::json!({"generation": 1})).await?;
        let second = write_secret_json(&path, &serde_json::json!({"generation": 2})).await;
        assert!(second.is_err());
        let stored: serde_json::Value = serde_json::from_slice(&fs::read(&path).await?)?;
        assert_eq!(stored["generation"], 1);

        fs::remove_dir_all(directory).await?;
        Ok(())
    }
}
