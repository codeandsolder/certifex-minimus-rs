//! External side effects of the registrar. Production and test controllers
//! execute the same reconciliation and durable journal code.
use std::{future::Future, net::IpAddr};

use certifex_core::{CertificateBundle, NodeRegistration};

use super::{
    ControllerError,
    acme::{AcmeIssuer, RenewalSchedule},
    cloudflare::Cloudflare,
    mutation::CertificateIo,
};

pub(super) trait DnsProvider: Send + Sync {
    fn ensure_a(
        &self,
        name: &str,
        ip: IpAddr,
    ) -> impl Future<Output = Result<(), ControllerError>> + Send;
    fn delete_a(&self, name: &str) -> impl Future<Output = Result<(), ControllerError>> + Send;
}

impl DnsProvider for Cloudflare {
    async fn ensure_a(&self, name: &str, ip: IpAddr) -> Result<(), ControllerError> {
        Ok(Self::ensure_a(self, name, ip).await?)
    }

    async fn delete_a(&self, name: &str) -> Result<(), ControllerError> {
        Ok(self.delete_owned_a(name).await?)
    }
}

pub(super) trait CertificateAuthority: CertificateIo + Send {
    fn cleanup_challenges(
        &self,
        registration: &NodeRegistration,
    ) -> impl Future<Output = ()> + Send;
    fn refresh_schedule(
        &self,
        chain: &str,
        previous: Option<&RenewalSchedule>,
    ) -> impl Future<Output = Result<RenewalSchedule, ControllerError>> + Send;
}

impl CertificateIo for AcmeIssuer {
    async fn begin_order(
        &self,
        registration: &NodeRegistration,
        replacement: Option<&str>,
    ) -> Result<String, ControllerError> {
        let order = Self::begin_order(self, registration, replacement).await?;
        Ok(order.url().to_owned())
    }

    async fn finish_order(
        &self,
        registration: &NodeRegistration,
        url: &str,
    ) -> Result<String, ControllerError> {
        let mut order = self.resume_order(url).await?;
        Ok(Self::finish_order(self, registration, &mut order).await?)
    }

    async fn renewal_schedule(
        &self,
        certificate: &CertificateBundle,
    ) -> Result<RenewalSchedule, ControllerError> {
        self.refresh_schedule(&certificate.certificate_chain_pem, None)
            .await
    }
}

impl CertificateAuthority for AcmeIssuer {
    async fn cleanup_challenges(&self, registration: &NodeRegistration) {
        Self::cleanup_challenges(self, registration).await;
    }

    async fn refresh_schedule(
        &self,
        chain: &str,
        previous: Option<&RenewalSchedule>,
    ) -> Result<RenewalSchedule, ControllerError> {
        Ok(Self::renewal_schedule(self, chain, previous).await?)
    }
}
