use std::net::IpAddr;

use http::StatusCode;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use thiserror::Error;
use wreq::Client;

const API_BASE: &str = "https://api.cloudflare.com/client/v4";
const MANAGED_COMMENT: &str = "managed by certifex-minimus-rs";

#[derive(Debug, Error)]
pub enum CloudflareError {
    #[error("Cloudflare HTTP error: {0}")]
    Http(#[from] wreq::Error),
    #[error("Cloudflare API rejected the request (HTTP {status}): {message}")]
    Api { status: StatusCode, message: String },
    #[error("Cloudflare API returned success without a result")]
    MissingResult,
    #[error("Cloudflare token cannot access zone `{0}`")]
    ZoneNotFound(String),
    #[error("multiple A records exist for `{0}`")]
    MultipleAddressRecords(String),
    #[error("existing A record for `{name}` is not owned by Certifex (content `{content}`)")]
    UnmanagedAddressRecord { name: String, content: String },
    #[error("only IPv4 Tailscale addresses are supported in v1: {0}")]
    UnsupportedIp(IpAddr),
}

#[derive(Clone)]
pub struct Cloudflare {
    client: Client,
    token: String,
    zone_id: String,
    api_base: String,
}

impl Cloudflare {
    /// Resolves a zone by name using the supplied scoped Cloudflare token.
    ///
    /// # Errors
    /// Returns an error when the request fails or the token cannot see exactly one matching zone.
    pub async fn for_zone(
        client: Client,
        token: String,
        zone: &str,
    ) -> Result<Self, CloudflareError> {
        let temporary = Self {
            client,
            token,
            zone_id: String::new(),
            api_base: API_BASE.to_owned(),
        };
        let zones: Vec<Zone> = temporary
            .get("/zones", &[("name", zone), ("status", "active")])
            .await?;
        let [zone] = zones.as_slice() else {
            return Err(CloudflareError::ZoneNotFound(zone.to_owned()));
        };
        Ok(Self {
            zone_id: zone.id.clone(),
            ..temporary
        })
    }

    /// Ensures a DNS-only A record maps `name` directly to the supplied Tailscale address.
    ///
    /// # Errors
    /// Returns an error for non-IPv4 addresses, ambiguous existing records, or API failures.
    pub async fn ensure_a(&self, name: &str, ip: IpAddr) -> Result<(), CloudflareError> {
        let IpAddr::V4(ip) = ip else {
            return Err(CloudflareError::UnsupportedIp(ip));
        };
        let content = ip.to_string();
        let records = self.records("A", name).await?;
        match address_action(name, &records, &content)? {
            AddressAction::Create => {
                let request = RecordWrite {
                    kind: "A",
                    name,
                    content: &content,
                    ttl: 1,
                    proxied: Some(false),
                    comment: Some(MANAGED_COMMENT),
                };
                let _: DnsRecord = self.post(&self.records_path(), &request).await?;
            }
            AddressAction::Keep => {}
            AddressAction::Patch(record_id) => {
                let request = RecordPatch {
                    content: &content,
                    ttl: 1,
                    proxied: false,
                    comment: MANAGED_COMMENT,
                };
                let _: DnsRecord = self
                    .patch(&format!("{}/{record_id}", self.records_path()), &request)
                    .await?;
            }
        }
        Ok(())
    }

    /// Deletes an A record only when it is owned by Certifex.
    ///
    /// # Errors
    /// Returns an error when Cloudflare cannot list or delete the record.
    pub async fn delete_owned_a(&self, name: &str) -> Result<(), CloudflareError> {
        for record in self.records("A", name).await? {
            if is_owned(&record) {
                self.delete_record(&record.id).await?;
            }
        }
        Ok(())
    }

    /// Ensures a temporary managed TXT record exists without disturbing a
    /// matching challenge that the CA may already be validating.
    pub async fn ensure_txt(&self, name: &str, value: &str) -> Result<(), CloudflareError> {
        let mut found = false;
        for record in self.records("TXT", name).await? {
            if !is_owned(&record) {
                continue;
            }
            if record.content == value && !found {
                found = true;
            } else {
                self.delete_record(&record.id).await?;
            }
        }
        if !found {
            let request = RecordWrite {
                kind: "TXT",
                name,
                content: value,
                ttl: 60,
                proxied: None,
                comment: Some(MANAGED_COMMENT),
            };
            let _: DnsRecord = self.post(&self.records_path(), &request).await?;
        }
        Ok(())
    }

    pub async fn delete_owned_txt(&self, name: &str) -> Result<(), CloudflareError> {
        for record in self.records("TXT", name).await? {
            if is_owned(&record) {
                self.delete_record(&record.id).await?;
            }
        }
        Ok(())
    }

    /// Deletes a DNS record by Cloudflare record ID.
    ///
    /// # Errors
    /// Returns an error when Cloudflare rejects the deletion.
    pub async fn delete_record(&self, record_id: &str) -> Result<(), CloudflareError> {
        let path = format!("{}/{record_id}", self.records_path());
        let _: DeleteResult = self.delete(&path).await?;
        Ok(())
    }

    async fn records(&self, kind: &str, name: &str) -> Result<Vec<DnsRecord>, CloudflareError> {
        self.get(&self.records_path(), &[("type", kind), ("name", name)])
            .await
    }

    fn records_path(&self) -> String {
        format!("/zones/{}/dns_records", self.zone_id)
    }

    async fn get<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, &str)],
    ) -> Result<T, CloudflareError> {
        let response = self
            .client
            .get(format!("{}{path}", self.api_base))
            .bearer_auth(&self.token)
            .query(query)
            .send()
            .await?;
        self.decode(response).await
    }

    async fn post<T: DeserializeOwned, B: Serialize + Sync + ?Sized>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, CloudflareError> {
        let response = self
            .client
            .post(format!("{}{path}", self.api_base))
            .bearer_auth(&self.token)
            .json(body)
            .send()
            .await?;
        self.decode(response).await
    }

    async fn patch<T: DeserializeOwned, B: Serialize + Sync + ?Sized>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, CloudflareError> {
        let response = self
            .client
            .patch(format!("{}{path}", self.api_base))
            .bearer_auth(&self.token)
            .json(body)
            .send()
            .await?;
        self.decode(response).await
    }

    async fn delete<T: DeserializeOwned>(&self, path: &str) -> Result<T, CloudflareError> {
        let response = self
            .client
            .delete(format!("{}{path}", self.api_base))
            .bearer_auth(&self.token)
            .send()
            .await?;
        self.decode(response).await
    }

    async fn decode<T: DeserializeOwned>(
        &self,
        response: wreq::Response,
    ) -> Result<T, CloudflareError> {
        let status = response.status();
        let http_error = response.error_for_status_ref().err();
        match response.json::<Envelope<T>>().await {
            Ok(envelope) => envelope.into_result(status),
            Err(error) => Err(http_error.unwrap_or(error).into()),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum AddressAction {
    Create,
    Keep,
    Patch(String),
}

fn is_owned(record: &DnsRecord) -> bool {
    record.comment.as_deref() == Some(MANAGED_COMMENT)
}

fn address_action(
    name: &str,
    records: &[DnsRecord],
    desired_content: &str,
) -> Result<AddressAction, CloudflareError> {
    match records {
        [] => Ok(AddressAction::Create),
        [record] if !is_owned(record) => Err(CloudflareError::UnmanagedAddressRecord {
            name: name.to_owned(),
            content: record.content.clone(),
        }),
        [record]
            if record.content == desired_content
                && !record.proxied.unwrap_or(false)
                && record.ttl == 1 =>
        {
            Ok(AddressAction::Keep)
        }
        [record] => Ok(AddressAction::Patch(record.id.clone())),
        _ => Err(CloudflareError::MultipleAddressRecords(name.to_owned())),
    }
}

#[derive(Debug, Deserialize)]
struct Zone {
    id: String,
}

#[derive(Debug, Deserialize)]
struct DnsRecord {
    id: String,
    content: String,
    proxied: Option<bool>,
    ttl: u32,
    comment: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DeleteResult {
    #[expect(
        dead_code,
        reason = "successful decoding validates the Cloudflare delete response"
    )]
    id: String,
}

#[derive(Debug, Serialize)]
struct RecordWrite<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    name: &'a str,
    content: &'a str,
    ttl: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    proxied: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    comment: Option<&'a str>,
}

#[derive(Debug, Serialize)]
struct RecordPatch<'a> {
    content: &'a str,
    ttl: u32,
    proxied: bool,
    comment: &'a str,
}

#[derive(Debug, Deserialize)]
struct Envelope<T> {
    success: bool,
    result: Option<T>,
    #[serde(default)]
    errors: Vec<ApiError>,
}

impl<T> Envelope<T> {
    fn into_result(self, status: StatusCode) -> Result<T, CloudflareError> {
        if self.success && status.is_success() {
            return self.result.ok_or(CloudflareError::MissingResult);
        }
        let message = self
            .errors
            .into_iter()
            .map(|error| format!("{}: {}", error.code, error.message))
            .collect::<Vec<_>>()
            .join("; ");
        Err(CloudflareError::Api { status, message })
    }
}

#[derive(Debug, Deserialize)]
struct ApiError {
    code: i64,
    message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(
        id: &str,
        content: &str,
        comment: Option<&str>,
        proxied: bool,
        ttl: u32,
    ) -> DnsRecord {
        DnsRecord {
            id: id.to_owned(),
            content: content.to_owned(),
            proxied: Some(proxied),
            ttl,
            comment: comment.map(str::to_owned),
        }
    }

    #[test]
    fn cloudflare_error_envelope_preserves_api_diagnostics_with_null_result()
    -> Result<(), serde_json::Error> {
        let envelope = serde_json::from_str::<Envelope<Vec<DnsRecord>>>(
            r#"{"success":false,"result":null,"errors":[{"code":1000,"message":"invalid record"}]}"#,
        )?;
        assert!(matches!(
            envelope.into_result(StatusCode::BAD_REQUEST),
            Err(CloudflareError::Api { status: StatusCode::BAD_REQUEST, message })
            if message == "1000: invalid record"
        ));
        let envelope =
            serde_json::from_str::<Envelope<Vec<DnsRecord>>>(r#"{"success":true,"result":null}"#)?;
        assert!(matches!(
            envelope.into_result(StatusCode::OK),
            Err(CloudflareError::MissingResult)
        ));
        Ok(())
    }

    #[test]
    fn ownership_requires_exact_certifex_comment() {
        assert!(is_owned(&record(
            "id",
            "challenge",
            Some(MANAGED_COMMENT),
            false,
            60,
        )));
        assert!(!is_owned(&record(
            "id",
            "challenge",
            Some("managed by someone else"),
            false,
            60,
        )));
    }

    #[test]
    fn refuses_to_claim_unmanaged_a_record() {
        let records = [record("id", "100.64.0.5", None, false, 1)];
        assert!(matches!(
            address_action("grafana.example.com", &records, "100.64.0.6"),
            Err(CloudflareError::UnmanagedAddressRecord { .. })
        ));
    }

    #[test]
    fn keeps_exact_owned_a_record() {
        let records = [record("id", "100.64.0.5", Some(MANAGED_COMMENT), false, 1)];
        assert_eq!(
            address_action("grafana.example.com", &records, "100.64.0.5").ok(),
            Some(AddressAction::Keep)
        );
    }

    #[test]
    fn patches_only_owned_a_record() {
        let records = [record("id", "100.64.0.5", Some(MANAGED_COMMENT), true, 300)];
        assert_eq!(
            address_action("grafana.example.com", &records, "100.64.0.6").ok(),
            Some(AddressAction::Patch("id".to_owned()))
        );
    }

    #[test]
    fn refuses_ambiguous_a_record_sets() {
        let records = [
            record("one", "100.64.0.5", Some(MANAGED_COMMENT), false, 1),
            record("two", "100.64.0.6", Some(MANAGED_COMMENT), false, 1),
        ];
        assert!(matches!(
            address_action("grafana.example.com", &records, "100.64.0.7"),
            Err(CloudflareError::MultipleAddressRecords(_))
        ));
    }
}
