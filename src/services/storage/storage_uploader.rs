//! StorageUploader for uploading, querying, listing, and renewing files via UHRP.
//!
//! Translates the TS SDK `StorageUploader.ts`. Uploads files using an
//! AuthFetch-based presigned URL flow: POST to negotiate upload, PUT to
//! upload the file (with case-insensitive `Content-Type` deduplication matching
//! TS `#1526`, public-HTTPS SSRF guard, timeout, and redirect blocking), then
//! compute the UHRP URL from the SHA-256 hash.

use std::collections::HashMap;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE};

use crate::auth::clients::auth_fetch::AuthFetch;
use crate::auth::error::AuthError;
use crate::primitives::hash::sha256;
use crate::services::ServicesError;
use crate::wallet::interfaces::WalletInterface;

use super::storage_downloader::validate_public_https_url;
use super::storage_utils::get_url_for_hash;

/// Default timeout for storage provider HTTP calls (30 seconds).
const DEFAULT_UPLOAD_TIMEOUT_SECS: u64 = 30;
/// Maximum JSON response body read from a storage provider (1 MiB).
const MAX_PROVIDER_RESPONSE_BYTES: usize = 1024 * 1024;
/// Maximum valid BSV satoshi amount.
const MAX_SATOSHIS: u64 = 2_100_000_000_000_000;

/// Hop-by-hop / unsafe header names rejected in server-supplied `requiredHeaders`.
const UNSAFE_HEADER_NAMES: &[&str] = &[
    "connection",
    "host",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Configuration for the StorageUploader.
#[derive(Debug, Clone)]
pub struct StorageUploaderConfig {
    /// Base URL for the storage server.
    pub base_url: String,
    /// Default retention period in minutes.
    pub default_retention_period: Option<u64>,
}

impl Default for StorageUploaderConfig {
    fn default() -> Self {
        StorageUploaderConfig {
            base_url: "https://storage.bsvb.tech".into(),
            default_retention_period: None,
        }
    }
}

/// Result from a successful file upload.
#[derive(Debug, Clone)]
pub struct UploadFileResult {
    /// Whether the file was published.
    pub published: bool,
    /// The UHRP URL for the uploaded file.
    pub uhrp_url: String,
}

/// Provider cost quote returned by [`StorageUploader::estimate_cost`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderCostQuote {
    pub host: String,
    pub amount: u64,
}

/// Aggregate cost estimate returned by [`StorageUploader::estimate_cost`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EstimateCostResult {
    pub quotes: Vec<ProviderCostQuote>,
    pub resilience_level: usize,
    pub total_for_resilience: u64,
    pub meets_resilience_threshold: bool,
}

/// Metadata returned by [`StorageUploader::find_file`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindFileData {
    pub name: String,
    pub size: String,
    pub mime_type: String,
    pub expiry_time: u64,
}

/// One upload record returned by [`StorageUploader::list_uploads`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadListing {
    pub uhrp_url: String,
    pub expiry_time: u64,
}

/// Result returned by [`StorageUploader::renew_file`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RenewFileResult {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_expiry_time: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_expiry_time: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<u64>,
}

/// Response from the upload info endpoint.
#[derive(serde::Deserialize)]
struct UploadInfoResponse {
    status: Option<String>,
    #[serde(rename = "uploadURL")]
    upload_url: Option<String>,
    #[serde(rename = "requiredHeaders")]
    required_headers: Option<HashMap<String, String>>,
    #[allow(dead_code)]
    amount: Option<u64>,
}

/// Build the PUT request header map, ensuring `Content-Type` is never duplicated
/// (TS `#1526`: server-supplied `requiredHeaders` takes case-insensitive precedence
/// over `content_type`), and rejecting unsafe hop-by-hop headers or CR/LF injection.
pub fn build_upload_headers(
    content_type: &str,
    required_headers: &HashMap<String, String>,
) -> Result<HeaderMap, ServicesError> {
    if content_type.is_empty()
        || content_type.len() > 255
        || content_type.contains('\r')
        || content_type.contains('\n')
    {
        return Err(ServicesError::Storage(
            "invalid Content-Type header value".into(),
        ));
    }

    let mut header_map = HeaderMap::new();
    let mut has_content_type = false;

    for (raw_name, raw_val) in required_headers {
        let lower = raw_name.to_ascii_lowercase();
        if UNSAFE_HEADER_NAMES.contains(&lower.as_str()) {
            return Err(ServicesError::Storage(format!(
                "upload route returned unsafe required header: {raw_name}"
            )));
        }
        if raw_val.contains('\r') || raw_val.contains('\n') {
            return Err(ServicesError::Storage(format!(
                "upload route returned unsafe header value for: {raw_name}"
            )));
        }
        let header_name = HeaderName::from_bytes(lower.as_bytes()).map_err(|e| {
            ServicesError::Storage(format!("invalid required header name '{raw_name}': {e}"))
        })?;
        let header_value = HeaderValue::from_str(raw_val).map_err(|e| {
            ServicesError::Storage(format!("invalid required header value for '{raw_name}': {e}"))
        })?;
        if header_name == CONTENT_TYPE {
            has_content_type = true;
        }
        header_map.insert(header_name, header_value);
    }

    if !has_content_type {
        let ct_val = HeaderValue::from_str(content_type)
            .map_err(|e| ServicesError::Storage(format!("invalid Content-Type: {e}")))?;
        header_map.insert(CONTENT_TYPE, ct_val);
    }

    Ok(header_map)
}

fn build_uploader_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(DEFAULT_UPLOAD_TIMEOUT_SECS))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

/// Minimal RFC-3986 percent-encoding for a query parameter value.
fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            b => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

/// StorageUploader provides authenticated file uploads, discovery, listing,
/// cost estimation, and renewal via the UHRP protocol.
pub struct StorageUploader<W: WalletInterface + Clone + 'static> {
    auth_fetch: AuthFetch<W>,
    config: StorageUploaderConfig,
    client: reqwest::Client,
    allow_insecure_urls: bool,
}

impl<W: WalletInterface + Clone + 'static> StorageUploader<W> {
    /// Create a new StorageUploader with the given wallet and config.
    pub fn new(wallet: W, config: StorageUploaderConfig) -> Self {
        StorageUploader {
            auth_fetch: AuthFetch::new(wallet),
            config,
            client: build_uploader_client(),
            allow_insecure_urls: false,
        }
    }

    /// Allow HTTP / localhost URLs (intended for local integration testing only).
    pub fn with_allow_insecure_urls(mut self, allow: bool) -> Self {
        self.allow_insecure_urls = allow;
        self
    }

    /// Normalized base URL without trailing slash.
    fn normalized_base_url(&self) -> &str {
        self.config.base_url.trim_end_matches('/')
    }

    /// Validate a provider or presigned upload URL against the public-HTTPS policy
    /// unless `allow_insecure_urls` is enabled for tests.
    fn validate_url(&self, url: &str) -> Result<(), ServicesError> {
        if self.allow_insecure_urls {
            reqwest::Url::parse(url)
                .map_err(|e| ServicesError::Storage(format!("invalid URL: {e}")))?;
            return Ok(());
        }
        validate_public_https_url(url).map(|_| ())
    }

    /// Upload file data and return the UHRP URL.
    ///
    /// Flow:
    /// 1. POST to `{base_url}/upload` via AuthFetch to get presigned URL and headers.
    /// 2. Validate `uploadURL` (public HTTPS, no redirects, 30s timeout) and deduplicate
    ///    `Content-Type` header (`requiredHeaders` takes precedence, TS `#1526`).
    /// 3. PUT data to the presigned URL (plain HTTP, not AuthFetch).
    /// 4. Compute SHA-256 of data, convert to UHRP URL.
    pub async fn upload(
        &mut self,
        data: &[u8],
        content_type: &str,
        retention_period: Option<u64>,
    ) -> Result<UploadFileResult, ServicesError> {
        let retention = retention_period
            .or(self.config.default_retention_period)
            .unwrap_or(525_600); // default 1 year in minutes

        let base = self.normalized_base_url().to_string();
        self.validate_url(&base)?;

        // Step 1: negotiate upload via AuthFetch
        let body = serde_json::json!({
            "fileSize": data.len(),
            "retentionPeriod": retention,
        });
        let body_bytes =
            serde_json::to_vec(&body).map_err(|e| ServicesError::Serialization(e.to_string()))?;

        let mut headers = HashMap::new();
        headers.insert("Content-Type".to_string(), "application/json".to_string());

        let url = format!("{base}/upload");
        let response = self
            .auth_fetch
            .fetch(&url, "POST", Some(body_bytes), Some(headers))
            .await
            .map_err(|e: AuthError| ServicesError::Auth(e))?;

        if response.status >= 400 {
            return Err(ServicesError::Storage(format!(
                "upload info request failed: HTTP {}",
                response.status
            )));
        }

        if response.body.len() > MAX_PROVIDER_RESPONSE_BYTES {
            return Err(ServicesError::Storage(
                "upload info response exceeds maximum size".into(),
            ));
        }

        let info: UploadInfoResponse = serde_json::from_slice(&response.body)
            .map_err(|e| ServicesError::Serialization(e.to_string()))?;

        if info.status.as_deref() == Some("error") {
            return Err(ServicesError::Storage(
                "upload route returned an error".into(),
            ));
        }

        let upload_url = info
            .upload_url
            .ok_or_else(|| ServicesError::Storage("upload response missing uploadURL".into()))?;
        self.validate_url(&upload_url)?;

        let required_headers = info.required_headers.unwrap_or_default();
        let put_headers = build_upload_headers(content_type, &required_headers)?;

        // Step 2: PUT data to presigned URL (plain HTTP with timeout & no redirects)
        let put_response = self
            .client
            .put(&upload_url)
            .headers(put_headers)
            .body(data.to_vec())
            .send()
            .await
            .map_err(|e| ServicesError::Http(e.to_string()))?;

        if !put_response.status().is_success() {
            return Err(ServicesError::Storage(format!(
                "file upload failed: HTTP {}",
                put_response.status()
            )));
        }

        // Step 3: compute UHRP URL from SHA-256 of the data
        let hash = sha256(data);
        let uhrp_url = get_url_for_hash(&hash);

        Ok(UploadFileResult {
            published: true,
            uhrp_url,
        })
    }

    /// Publish a file to the configured storage provider (mirrors TS `StorageUploader.publishFile`).
    pub async fn publish_file(
        &mut self,
        data: &[u8],
        content_type: &str,
        retention_period: Option<u64>,
    ) -> Result<UploadFileResult, ServicesError> {
        self.upload(data, content_type, retention_period).await
    }

    /// Query the unauthenticated `/quote` endpoint on the configured storage provider
    /// without billing the wallet (mirrors TS `StorageUploader.estimateCost`).
    pub async fn estimate_cost(
        &self,
        file_size: u64,
        retention_period: u64,
    ) -> Result<EstimateCostResult, ServicesError> {
        if retention_period == 0 {
            return Err(ServicesError::Storage(
                "retention_period must be a positive integer".into(),
            ));
        }
        let base = self.normalized_base_url().to_string();
        self.validate_url(&base)?;

        let quote_url = format!("{base}/quote");
        let resp = self
            .client
            .post(&quote_url)
            .header(CONTENT_TYPE, "application/json")
            .json(&serde_json::json!({
                "fileSize": file_size,
                "retentionPeriod": retention_period,
            }))
            .send()
            .await;

        let mut quotes = Vec::new();
        if let Ok(mut response) = resp {
            if response.status().is_success() {
                let mut body = Vec::new();
                let mut exceeded = false;
                while let Ok(Some(chunk)) = response.chunk().await {
                    if body.len().saturating_add(chunk.len()) > MAX_PROVIDER_RESPONSE_BYTES {
                        exceeded = true;
                        break;
                    }
                    body.extend_from_slice(&chunk);
                }
                if !exceeded {
                    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body) {
                        let is_err = val.get("status").and_then(|v| v.as_str()) == Some("error");
                        if !is_err {
                            if let Some(amount) = val.get("quote").and_then(|v| v.as_u64()) {
                                if amount <= MAX_SATOSHIS {
                                    quotes.push(ProviderCostQuote {
                                        host: base,
                                        amount,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        let meets_resilience_threshold = !quotes.is_empty();
        let total_for_resilience = quotes.first().map(|q| q.amount).unwrap_or(0);

        Ok(EstimateCostResult {
            quotes,
            resilience_level: 1,
            total_for_resilience,
            meets_resilience_threshold,
        })
    }

    /// Look up file metadata hosted at the configured storage provider
    /// (mirrors TS `StorageUploader.findFile`).
    pub async fn find_file(&mut self, uhrp_url: &str) -> Result<FindFileData, ServicesError> {
        let base = self.normalized_base_url().to_string();
        self.validate_url(&base)?;

        let url = format!("{base}/find?uhrpUrl={}", percent_encode_query(uhrp_url));
        let response = self
            .auth_fetch
            .fetch(&url, "GET", None, None)
            .await
            .map_err(ServicesError::Auth)?;

        if response.status >= 400 {
            return Err(ServicesError::Storage(format!(
                "findFile request failed: HTTP {}",
                response.status
            )));
        }
        if response.body.len() > MAX_PROVIDER_RESPONSE_BYTES {
            return Err(ServicesError::Storage(
                "findFile response exceeds maximum size".into(),
            ));
        }

        let val: serde_json::Value = serde_json::from_slice(&response.body)
            .map_err(|e| ServicesError::Serialization(e.to_string()))?;

        match val.get("status").and_then(|v| v.as_str()) {
            Some("error") => {
                let code = val
                    .get("code")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown-code");
                let desc = val
                    .get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("no-description");
                return Err(ServicesError::Storage(format!(
                    "findFile returned an error: {code} - {desc}"
                )));
            }
            Some("success") => {}
            _ => {
                return Err(ServicesError::Storage(
                    "findFile returned an invalid status".into(),
                ));
            }
        }

        let data_val = val
            .get("data")
            .ok_or_else(|| ServicesError::Storage("findFile missing data field".into()))?;
        serde_json::from_value::<FindFileData>(data_val.clone())
            .map_err(|e| ServicesError::Serialization(format!("malformed findFile data: {e}")))
    }

    /// List all files uploaded by the current wallet identity at the configured
    /// storage provider (mirrors TS `StorageUploader.listUploads`).
    pub async fn list_uploads(&mut self) -> Result<Vec<UploadListing>, ServicesError> {
        let base = self.normalized_base_url().to_string();
        self.validate_url(&base)?;

        let url = format!("{base}/list");
        let response = self
            .auth_fetch
            .fetch(&url, "GET", None, None)
            .await
            .map_err(ServicesError::Auth)?;

        if response.status >= 400 {
            return Err(ServicesError::Storage(format!(
                "listUploads request failed: HTTP {}",
                response.status
            )));
        }
        if response.body.len() > MAX_PROVIDER_RESPONSE_BYTES {
            return Err(ServicesError::Storage(
                "listUploads response exceeds maximum size".into(),
            ));
        }

        let val: serde_json::Value = serde_json::from_slice(&response.body)
            .map_err(|e| ServicesError::Serialization(e.to_string()))?;

        match val.get("status").and_then(|v| v.as_str()) {
            Some("error") => {
                let code = val
                    .get("code")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown-code");
                let desc = val
                    .get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("no-description");
                return Err(ServicesError::Storage(format!(
                    "listUploads returned an error: {code} - {desc}"
                )));
            }
            Some("success") => {}
            _ => {
                return Err(ServicesError::Storage(
                    "listUploads returned an invalid status".into(),
                ));
            }
        }

        let uploads_val = val
            .get("uploads")
            .ok_or_else(|| ServicesError::Storage("listUploads missing uploads array".into()))?;
        serde_json::from_value::<Vec<UploadListing>>(uploads_val.clone())
            .map_err(|e| ServicesError::Serialization(format!("malformed uploads list: {e}")))
    }

    /// Extend the retention period for an uploaded file by `additional_minutes`
    /// (mirrors TS `StorageUploader.renewFile`).
    pub async fn renew_file(
        &mut self,
        uhrp_url: &str,
        additional_minutes: u64,
    ) -> Result<RenewFileResult, ServicesError> {
        if additional_minutes == 0 {
            return Err(ServicesError::Storage(
                "additional_minutes must be a positive integer".into(),
            ));
        }
        let base = self.normalized_base_url().to_string();
        self.validate_url(&base)?;

        let body_bytes = serde_json::to_vec(&serde_json::json!({
            "uhrpUrl": uhrp_url,
            "additionalMinutes": additional_minutes,
        }))
        .map_err(|e| ServicesError::Serialization(e.to_string()))?;

        let mut headers = HashMap::new();
        headers.insert("Content-Type".to_string(), "application/json".to_string());

        let url = format!("{base}/renew");
        let response = self
            .auth_fetch
            .fetch(&url, "POST", Some(body_bytes), Some(headers))
            .await
            .map_err(ServicesError::Auth)?;

        if response.status >= 400 {
            return Err(ServicesError::Storage(format!(
                "renewFile request failed: HTTP {}",
                response.status
            )));
        }
        if response.body.len() > MAX_PROVIDER_RESPONSE_BYTES {
            return Err(ServicesError::Storage(
                "renewFile response exceeds maximum size".into(),
            ));
        }

        let val: serde_json::Value = serde_json::from_slice(&response.body)
            .map_err(|e| ServicesError::Serialization(e.to_string()))?;

        match val.get("status").and_then(|v| v.as_str()) {
            Some("error") => {
                let code = val
                    .get("code")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown-code");
                let desc = val
                    .get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("no-description");
                return Err(ServicesError::Storage(format!(
                    "renewFile returned an error: {code} - {desc}"
                )));
            }
            Some("success") => {}
            _ => {
                return Err(ServicesError::Storage(
                    "renewFile returned an invalid status".into(),
                ));
            }
        }

        serde_json::from_value::<RenewFileResult>(val)
            .map_err(|e| ServicesError::Serialization(format!("malformed renewFile response: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_uhrp_url_from_upload_data() {
        let data = b"test file content";
        let hash = sha256(data);
        let url = get_url_for_hash(&hash);
        assert!(super::super::storage_utils::is_valid_url(&url));
        let recovered = super::super::storage_utils::get_hash_from_url(&url).unwrap();
        assert_eq!(hash, recovered);
    }

    #[test]
    fn test_default_config() {
        let config = StorageUploaderConfig::default();
        assert!(config.base_url.contains("storage"));
        assert!(config.default_retention_period.is_none());
    }

    #[test]
    fn test_build_upload_headers_deduplicates_content_type_case_insensitively() {
        let mut req_headers = HashMap::new();
        req_headers.insert(
            "content-type".to_string(),
            "application/octet-stream".to_string(),
        );
        req_headers.insert("x-amz-acl".to_string(), "public-read".to_string());

        let map = build_upload_headers("image/png", &req_headers).unwrap();
        let ct_values: Vec<_> = map.get_all(CONTENT_TYPE).iter().collect();
        assert_eq!(ct_values.len(), 1, "Content-Type must not be duplicated");
        assert_eq!(ct_values[0].to_str().unwrap(), "application/octet-stream");
        assert_eq!(map.get("x-amz-acl").unwrap(), "public-read");
    }

    #[test]
    fn test_build_upload_headers_uses_default_content_type_when_absent() {
        let req_headers = HashMap::new();
        let map = build_upload_headers("text/plain", &req_headers).unwrap();
        assert_eq!(map.get(CONTENT_TYPE).unwrap(), "text/plain");
    }

    #[test]
    fn test_build_upload_headers_rejects_unsafe_headers() {
        let mut req_headers = HashMap::new();
        req_headers.insert("Host".to_string(), "evil.example".to_string());
        assert!(build_upload_headers("text/plain", &req_headers).is_err());

        let mut crlf = HashMap::new();
        crlf.insert("x-test".to_string(), "a\r\nX-Injected: b".to_string());
        assert!(build_upload_headers("text/plain", &crlf).is_err());
    }
}
