//! StorageDownloader for downloading files via UHRP protocol.
//!
//! Translates the TS SDK StorageDownloader.ts and UHRPAdvertisementValidation.ts.
//! Resolves UHRP URLs via LookupResolver to find hosts, cryptographically verifies
//! UHRP PushDrop advertisements, downloads content over public HTTPS with strict
//! timeout/size/redirect protections, and verifies the SHA-256 hash matches the
//! expected hash from the UHRP URL.

use std::collections::HashSet;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use crate::primitives::hash::sha256;
use crate::primitives::public_key::PublicKey;
use crate::primitives::signature::Signature;
use crate::primitives::utils::to_hex;
use crate::script::locking_script::LockingScript;
use crate::script::templates::push_drop::{self, LockPosition};
use crate::services::overlay_tools::lookup_resolver::LookupResolver;
use crate::services::overlay_tools::types::{
    LookupAnswer, LookupQuestion, LookupResolverConfig, Network,
};
use crate::services::ServicesError;
use crate::transaction::beef::Beef;
use crate::wallet::interfaces::{GetPublicKeyArgs, VerifySignatureArgs, WalletInterface};
use crate::wallet::proto_wallet::ProtoWallet;
use crate::wallet::types::{Counterparty, CounterpartyType, Protocol};

use super::storage_utils::{get_hash_from_url, is_valid_url};

/// Default maximum download size materialized in memory (256 MiB, matching TS).
pub const DEFAULT_STORAGE_DOWNLOAD_MAX_BYTES: usize = 256 * 1024 * 1024;
/// Default per-host download timeout in milliseconds (30 seconds).
pub const DEFAULT_STORAGE_DOWNLOAD_TIMEOUT_MS: u64 = 30_000;
/// Maximum UHRP lookup results processed per resolve call.
const MAX_UHRP_LOOKUP_RESULTS: usize = 100;
/// Maximum BEEF byte length accepted from an overlay lookup result (16 MiB).
const MAX_UHRP_LOOKUP_BEEF_BYTES: usize = 16 * 1024 * 1024;
/// Maximum hosted file URL length in a UHRP advertisement (2048 bytes).
pub const MAX_UHRP_ADVERTISEMENT_URL_BYTES: usize = 2048;

/// Protocol ID for UHRP PushDrop advertisements (`[2, "uhrp advertisement"]`).
pub fn uhrp_advertisement_protocol() -> Protocol {
    Protocol {
        security_level: 2,
        protocol: "uhrp advertisement".to_string(),
    }
}

/// Key ID for UHRP PushDrop advertisements (`"1"`).
pub const UHRP_ADVERTISEMENT_KEY_ID: &str = "1";

/// Configuration for the StorageDownloader.
#[derive(Debug, Clone)]
pub struct StorageDownloaderConfig {
    /// Network preset for overlay services.
    pub network: Network,
}

impl Default for StorageDownloaderConfig {
    fn default() -> Self {
        StorageDownloaderConfig {
            network: Network::Mainnet,
        }
    }
}

/// Result of a successful download.
#[derive(Debug)]
pub struct DownloadResult {
    /// Downloaded file data.
    pub data: Vec<u8>,
    /// MIME type from the response, if available.
    pub mime_type: Option<String>,
}

/// Why one advertised host did not yield the file (mirrors TS `StorageDownloadFailureReason`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageDownloadFailureReason {
    /// Non-success HTTP status code.
    Http(u16),
    /// Host missed the configured deadline.
    Timeout,
    /// Declared or actual response size was malformed or exceeded `max_download_bytes`.
    Size,
    /// Downloaded bytes did not hash to the UHRP URL.
    Integrity,
    /// URL violated public-HTTPS policy.
    UnsafeUrl,
    /// Network / TLS / redirect / transport error.
    Network,
}

/// Outcome of attempting to download from one advertised host (mirrors TS `StorageDownloadAttempt`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageDownloadAttempt {
    pub url: String,
    pub reason: StorageDownloadFailureReason,
}

/// A decoded and cryptographically verified UHRP advertisement PushDrop token.
#[derive(Debug, Clone)]
pub struct VerifiedUhrpAdvertisement {
    pub host_identity_key: String,
    pub hash: Vec<u8>,
    pub hosted_file_location: String,
    pub expiry_time: u64,
    pub file_size: u64,
    pub locking_public_key: PublicKey,
    pub signature: Vec<u8>,
}

/// Decode a Bitcoin CompactSize VarInt strictly (minimal encoding, positive value, no trailing bytes).
pub fn read_compact_size_strict(data: &[u8]) -> Result<u64, ServicesError> {
    if data.is_empty() {
        return Err(ServicesError::Storage("empty CompactSize field".into()));
    }
    let (value, consumed) = match data[0] {
        v @ 0..=0xfc => (v as u64, 1usize),
        0xfd => {
            if data.len() < 3 {
                return Err(ServicesError::Storage("truncated CompactSize u16".into()));
            }
            let v = u16::from_le_bytes([data[1], data[2]]) as u64;
            if v < 0xfd {
                return Err(ServicesError::Storage(
                    "non-minimal CompactSize u16 encoding".into(),
                ));
            }
            (v, 3)
        }
        0xfe => {
            if data.len() < 5 {
                return Err(ServicesError::Storage("truncated CompactSize u32".into()));
            }
            let v = u32::from_le_bytes([data[1], data[2], data[3], data[4]]) as u64;
            if v < 0x1_0000 {
                return Err(ServicesError::Storage(
                    "non-minimal CompactSize u32 encoding".into(),
                ));
            }
            (v, 5)
        }
        0xff => {
            if data.len() < 9 {
                return Err(ServicesError::Storage("truncated CompactSize u64".into()));
            }
            let v = u64::from_le_bytes([
                data[1], data[2], data[3], data[4], data[5], data[6], data[7], data[8],
            ]);
            if v < 0x1_0000_0000 {
                return Err(ServicesError::Storage(
                    "non-minimal CompactSize u64 encoding".into(),
                ));
            }
            (v, 9)
        }
    };
    if consumed != data.len() {
        return Err(ServicesError::Storage(
            "trailing bytes in CompactSize field".into(),
        ));
    }
    if value == 0 {
        return Err(ServicesError::Storage(
            "CompactSize value must be positive".into(),
        ));
    }
    Ok(value)
}

/// Returns `true` if `ip` is a publicly routable IP address (rejects loopback,
/// private RFC-1918, link-local, CGNAT, documentation, broadcast, unspecified, multicast).
pub(crate) fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn is_public_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    if v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
    {
        return false;
    }
    // 0.0.0.0/8 ("this network")
    if o[0] == 0 {
        return false;
    }
    // 100.64.0.0/10 (Carrier-Grade NAT RFC 6598)
    if o[0] == 100 && (o[1] & 0xc0) == 64 {
        return false;
    }
    // 198.18.0.0/15 (Benchmarking)
    if o[0] == 198 && (o[1] & 0xfe) == 18 {
        return false;
    }
    // 240.0.0.0/4 (Reserved)
    if o[0] >= 240 {
        return false;
    }
    true
}

fn is_public_ipv6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return false;
    }
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    let segs = v6.segments();
    // Unique local fc00::/7
    if (segs[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // Link-local fe80::/10
    if (segs[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // Documentation 2001:db8::/32
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return false;
    }
    true
}

/// Validate that a URL is a credential-free, fragment-free public HTTPS URL
/// (rejecting `http://`, embedded credentials, control chars, `localhost`, `.local`,
/// and private/loopback/link-local IP literals).
pub fn validate_public_https_url(url_str: &str) -> Result<reqwest::Url, ServicesError> {
    if url_str.is_empty() || url_str.len() > MAX_UHRP_ADVERTISEMENT_URL_BYTES {
        return Err(ServicesError::Storage("URL length out of bounds".into()));
    }
    if url_str.chars().any(|c| c.is_control()) {
        return Err(ServicesError::Storage(
            "URL contains control characters".into(),
        ));
    }
    let parsed = reqwest::Url::parse(url_str)
        .map_err(|e| ServicesError::Storage(format!("invalid URL: {e}")))?;
    if parsed.scheme() != "https" {
        return Err(ServicesError::Storage(format!(
            "URL must use https scheme: {url_str}"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ServicesError::Storage(
            "URL must not contain credentials".into(),
        ));
    }
    if parsed.fragment().is_some() {
        return Err(ServicesError::Storage(
            "URL must not contain a fragment".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| ServicesError::Storage("URL missing host".into()))?;
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty()
        || host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
    {
        return Err(ServicesError::Storage(format!(
            "URL targets forbidden local host: {host}"
        )));
    }
    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        if !is_public_ip(ip) {
            return Err(ServicesError::Storage(format!(
                "URL targets private or non-public IP address: {host}"
            )));
        }
    }
    Ok(parsed)
}

/// Decode and cryptographically authenticate one canonical UHRP PushDrop advertisement.
///
/// Mirrors TS `decodeAndVerifyUHRPAdvertisement` in `UHRPAdvertisementValidation.ts`:
/// - Decodes PushDrop (`LockPosition::Before`, falling back to `LockPosition::After`)
/// - Validates 6 fields: `[hostIdentityKey(33), hash(32), hostedFileLocation(HTTPS), expiryTime(CompactSize), fileSize(CompactSize), signature(DER)]`
/// - Derives expected locking public key via `ProtoWallet::new_anyone()` (`[2, "uhrp advertisement"]`, key `"1"`, counterparty `hostIdentityKey`) and verifies it equals `locking_public_key`
/// - Verifies `fields[5]` signature over `fields[0..5].concat()`
pub async fn decode_and_verify_uhrp_advertisement(
    locking_script: &LockingScript,
) -> Result<VerifiedUhrpAdvertisement, ServicesError> {
    let decoded = push_drop::decode(locking_script)
        .or_else(|_| push_drop::decode_with_position(locking_script, LockPosition::After))
        .map_err(|e| ServicesError::Storage(format!("invalid UHRP PushDrop script: {e}")))?;

    if decoded.fields.len() != 6 {
        return Err(ServicesError::Storage(format!(
            "UHRP advertisement must have 6 PushDrop fields, got {}",
            decoded.fields.len()
        )));
    }

    let host_bytes = &decoded.fields[0];
    if host_bytes.len() != 33 || (host_bytes[0] != 0x02 && host_bytes[0] != 0x03) {
        return Err(ServicesError::Storage(
            "UHRP advertisement host identity key is invalid".into(),
        ));
    }
    let host_key = PublicKey::from_der_bytes(host_bytes)
        .map_err(|e| ServicesError::Storage(format!("invalid host identity key: {e}")))?;
    if host_key.to_der() != host_bytes.as_slice() {
        return Err(ServicesError::Storage(
            "UHRP advertisement host identity key is not canonical".into(),
        ));
    }
    let host_identity_key = to_hex(host_bytes);

    let hash = &decoded.fields[1];
    if hash.len() != 32 {
        return Err(ServicesError::Storage(
            "UHRP advertisement hash must be 32 bytes".into(),
        ));
    }

    let url_bytes = &decoded.fields[2];
    if url_bytes.is_empty() || url_bytes.len() > MAX_UHRP_ADVERTISEMENT_URL_BYTES {
        return Err(ServicesError::Storage(
            "UHRP advertisement URL length is invalid".into(),
        ));
    }
    let hosted_file_location = String::from_utf8(url_bytes.clone())
        .map_err(|e| ServicesError::Storage(format!("invalid UTF-8 in UHRP URL: {e}")))?;
    validate_public_https_url(&hosted_file_location)?;

    let expiry_time = read_compact_size_strict(&decoded.fields[3])?;
    let file_size = read_compact_size_strict(&decoded.fields[4])?;

    let sig_bytes = &decoded.fields[5];
    if sig_bytes.len() < 8 || sig_bytes.len() > 80 {
        return Err(ServicesError::Storage(
            "UHRP advertisement signature length is invalid".into(),
        ));
    }
    let parsed_sig = Signature::from_der(sig_bytes)
        .map_err(|e| ServicesError::Storage(format!("invalid DER signature: {e}")))?;
    if parsed_sig.to_der() != sig_bytes.as_slice() {
        return Err(ServicesError::Storage(
            "UHRP advertisement signature is not canonical DER".into(),
        ));
    }

    // Verify locking key derivation & signature using ProtoWallet::anyone().
    let anyone_wallet = ProtoWallet::anyone();
    let protocol = uhrp_advertisement_protocol();
    let counterparty = Counterparty {
        counterparty_type: CounterpartyType::Other,
        public_key: Some(host_key),
    };

    let expected_key = anyone_wallet
        .get_public_key(
            GetPublicKeyArgs {
                identity_key: false,
                protocol_id: Some(protocol.clone()),
                key_id: Some(UHRP_ADVERTISEMENT_KEY_ID.to_string()),
                counterparty: Some(counterparty.clone()),
                privileged: false,
                privileged_reason: None,
                for_self: Some(false),
                seek_permission: None,
            },
            None,
        )
        .await
        .map_err(|e| ServicesError::Storage(format!("failed to derive UHRP locking key: {e}")))?;

    if expected_key.public_key.to_der() != decoded.locking_public_key.to_der() {
        return Err(ServicesError::Storage(
            "UHRP advertisement locking key is not linked to its host".into(),
        ));
    }

    let mut payload = Vec::new();
    for field in &decoded.fields[0..5] {
        payload.extend_from_slice(field);
    }

    let verify_res = anyone_wallet
        .verify_signature(
            VerifySignatureArgs {
                data: Some(payload),
                hash_to_directly_verify: None,
                signature: sig_bytes.clone(),
                protocol_id: protocol,
                key_id: UHRP_ADVERTISEMENT_KEY_ID.to_string(),
                counterparty,
                for_self: Some(false),
                privileged: false,
                privileged_reason: None,
                seek_permission: None,
            },
            None,
        )
        .await
        .map_err(|e| ServicesError::Storage(format!("UHRP signature verification failed: {e}")))?;

    if !verify_res.valid {
        return Err(ServicesError::Storage(
            "UHRP advertisement signature is invalid".into(),
        ));
    }

    Ok(VerifiedUhrpAdvertisement {
        host_identity_key,
        hash: hash.clone(),
        hosted_file_location,
        expiry_time,
        file_size,
        locking_public_key: decoded.locking_public_key,
        signature: sig_bytes.clone(),
    })
}

/// Build the hardened default HTTP client for storage downloads (no redirects, timeout).
fn build_download_client(timeout_ms: u64) -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(timeout_ms))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

/// StorageDownloader resolves UHRP URLs and downloads files with hash verification.
///
/// Uses a LookupResolver to query the UHRP overlay service for hosts that serve
/// a given content hash, cryptographically verifies UHRP advertisements, downloads
/// over public HTTPS with strict size/timeout/redirect guards, and verifies SHA-256.
pub struct StorageDownloader {
    /// LookupResolver for UHRP host discovery.
    resolver: LookupResolver,
    /// HTTP client for downloads.
    client: reqwest::Client,
    /// Maximum response bytes materialized in memory.
    max_download_bytes: usize,
    /// Per-host deadline in milliseconds.
    timeout_ms: u64,
    /// Whether non-HTTPS / local URLs are allowed (for local testing only; default false).
    allow_insecure_urls: bool,
}

impl StorageDownloader {
    /// Create a new StorageDownloader with the given configuration.
    pub fn new(config: StorageDownloaderConfig) -> Self {
        let resolver_config = LookupResolverConfig {
            network: config.network,
            ..Default::default()
        };
        let timeout_ms = DEFAULT_STORAGE_DOWNLOAD_TIMEOUT_MS;
        StorageDownloader {
            resolver: LookupResolver::new(resolver_config),
            client: build_download_client(timeout_ms),
            max_download_bytes: DEFAULT_STORAGE_DOWNLOAD_MAX_BYTES,
            timeout_ms,
            allow_insecure_urls: false,
        }
    }

    /// Override the maximum allowed download size in bytes (default: 256 MiB).
    pub fn with_max_download_bytes(mut self, max_bytes: usize) -> Self {
        self.max_download_bytes = max_bytes.max(1);
        self
    }

    /// Override the per-host download timeout in milliseconds (default: 30,000 ms).
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms.max(1);
        self.client = build_download_client(self.timeout_ms);
        self
    }

    /// Inject a custom `reqwest::Client` (e.g., for testing).
    pub fn with_client(mut self, client: reqwest::Client) -> Self {
        self.client = client;
        self
    }

    /// Allow HTTP / localhost URLs (intended for local integration testing only).
    pub fn with_allow_insecure_urls(mut self, allow: bool) -> Self {
        self.allow_insecure_urls = allow;
        self
    }

    /// Resolve a UHRP URL to a list of verified public HTTPS URLs where the content
    /// can be downloaded.
    ///
    /// Queries the `ls_uhrp` lookup service via the overlay network, decodes and
    /// cryptographically verifies each PushDrop UHRP advertisement, confirms the
    /// advertised hash matches `uhrp_url`, filters out expired entries, and
    /// deduplicates host URLs.
    pub async fn resolve(&self, uhrp_url: &str) -> Result<Vec<String>, ServicesError> {
        if !is_valid_url(uhrp_url) {
            return Err(ServicesError::Storage("invalid UHRP URL".into()));
        }
        let expected_hash = get_hash_from_url(uhrp_url)?;

        let question = LookupQuestion {
            service: "ls_uhrp".to_string(),
            query: serde_json::json!({
                "uhrpUrl": uhrp_url,
                "limit": MAX_UHRP_LOOKUP_RESULTS,
                "offset": 0,
            }),
        };

        let answer = self.resolver.query(&question, None).await?;

        match answer {
            LookupAnswer::OutputList { outputs } => {
                if outputs.len() > MAX_UHRP_LOOKUP_RESULTS {
                    return Err(ServicesError::Storage(
                        "UHRP lookup returned too many outputs".into(),
                    ));
                }
                let mut urls = Vec::new();
                let mut seen = HashSet::new();
                let current_time = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();

                for entry in &outputs {
                    if let Ok(ad) = Self::extract_and_verify_advertisement(
                        &entry.beef,
                        entry.output_index as usize,
                        &expected_hash,
                        current_time,
                    )
                    .await
                    {
                        if seen.insert(ad.hosted_file_location.clone()) {
                            urls.push(ad.hosted_file_location);
                        }
                    }
                }
                Ok(urls)
            }
            _ => Err(ServicesError::Storage(
                "lookup answer must be an output list".into(),
            )),
        }
    }

    /// Parse a BEEF/AtomicBEEF lookup output, decode and cryptographically verify its
    /// UHRP PushDrop advertisement, and check hash match + expiry.
    pub async fn extract_and_verify_advertisement(
        beef_bytes: &[u8],
        output_index: usize,
        expected_hash: &[u8],
        current_time: u64,
    ) -> Result<VerifiedUhrpAdvertisement, ServicesError> {
        if beef_bytes.is_empty() || beef_bytes.len() > MAX_UHRP_LOOKUP_BEEF_BYTES {
            return Err(ServicesError::Storage(
                "UHRP lookup BEEF exceeds allowed size".into(),
            ));
        }
        let beef = Beef::from_binary(&mut Cursor::new(beef_bytes))
            .map_err(|e| ServicesError::Storage(format!("failed to parse BEEF: {e}")))?;
        let tx = beef
            .into_transaction()
            .map_err(|e| ServicesError::Storage(format!("failed to extract tx from BEEF: {e}")))?;

        let output = tx
            .outputs
            .get(output_index)
            .ok_or_else(|| ServicesError::Storage("output index out of bounds".into()))?;

        let ad = decode_and_verify_uhrp_advertisement(&output.locking_script).await?;
        if ad.hash.as_slice() != expected_hash {
            return Err(ServicesError::Storage(
                "UHRP advertisement hash does not match requested URL".into(),
            ));
        }
        if ad.expiry_time < current_time {
            return Err(ServicesError::Storage("UHRP advertisement expired".into()));
        }
        Ok(ad)
    }

    /// Download content from a list of candidate URLs, verifying hash integrity,
    /// enforcing public HTTPS, no-redirect, timeout, and size limits, and reporting
    /// per-host failure reasons when all hosts fail.
    pub async fn download_from_urls(
        &self,
        uhrp_url: &str,
        download_urls: &[String],
    ) -> Result<DownloadResult, ServicesError> {
        if !is_valid_url(uhrp_url) {
            return Err(ServicesError::Storage("invalid UHRP URL".into()));
        }
        let expected_hash = get_hash_from_url(uhrp_url)?;
        let expected_hex = to_hex(&expected_hash);

        if download_urls.is_empty() {
            return Err(ServicesError::Storage(
                "no one currently hosts this file".into(),
            ));
        }

        let mut attempts: Vec<StorageDownloadAttempt> = Vec::with_capacity(download_urls.len());
        for url in download_urls {
            match self.try_download_one(url, &expected_hex).await {
                Ok(res) => return Ok(res),
                Err(reason) => attempts.push(StorageDownloadAttempt {
                    url: url.clone(),
                    reason,
                }),
            }
        }

        let detail = attempts
            .iter()
            .map(|a| format!("{} ({:?})", a.url, a.reason))
            .collect::<Vec<_>>()
            .join("; ");
        Err(ServicesError::Storage(format!(
            "unable to download content from {uhrp_url}; attempts: [{detail}]"
        )))
    }

    async fn try_download_one(
        &self,
        url: &str,
        expected_hex: &str,
    ) -> Result<DownloadResult, StorageDownloadFailureReason> {
        if !self.allow_insecure_urls && validate_public_https_url(url).is_err() {
            return Err(StorageDownloadFailureReason::UnsafeUrl);
        }

        let mut response = match self.client.get(url).send().await {
            Ok(r) => r,
            Err(e) if e.is_timeout() => return Err(StorageDownloadFailureReason::Timeout),
            Err(_) => return Err(StorageDownloadFailureReason::Network),
        };

        let status = response.status();
        if !status.is_success() {
            return Err(StorageDownloadFailureReason::Http(status.as_u16()));
        }

        // Screen declared Content-Length before reading body.
        if let Some(cl_val) = response.headers().get(reqwest::header::CONTENT_LENGTH) {
            let cl_str = cl_val
                .to_str()
                .map_err(|_| StorageDownloadFailureReason::Size)?;
            let declared = cl_str
                .trim()
                .parse::<usize>()
                .map_err(|_| StorageDownloadFailureReason::Size)?;
            if declared > self.max_download_bytes {
                return Err(StorageDownloadFailureReason::Size);
            }
        }

        let mime_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        // Stream response chunks enforcing max_download_bytes cap.
        let mut data = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if data
                        .len()
                        .checked_add(chunk.len())
                        .is_none_or(|total| total > self.max_download_bytes)
                    {
                        return Err(StorageDownloadFailureReason::Size);
                    }
                    data.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(e) if e.is_timeout() => return Err(StorageDownloadFailureReason::Timeout),
                Err(_) => return Err(StorageDownloadFailureReason::Network),
            }
        }

        let actual_hex = to_hex(&sha256(&data));
        if actual_hex != expected_hex {
            return Err(StorageDownloadFailureReason::Integrity);
        }

        Ok(DownloadResult { data, mime_type })
    }

    /// Download content from a UHRP URL, verifying hash integrity.
    ///
    /// Resolves the UHRP URL to verified download hosts, attempts to download from
    /// each, and verifies the SHA-256 hash of the downloaded data matches the
    /// expected hash encoded in the UHRP URL.
    pub async fn download(&self, uhrp_url: &str) -> Result<DownloadResult, ServicesError> {
        if !is_valid_url(uhrp_url) {
            return Err(ServicesError::Storage("invalid UHRP URL".into()));
        }
        let download_urls = self.resolve(uhrp_url).await?;
        self.download_from_urls(uhrp_url, &download_urls).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hash_verification_logic() {
        let data = b"test content for download verification";
        let hash = sha256(data);
        let expected_hex = to_hex(&hash);
        assert_eq!(expected_hex, to_hex(&sha256(data)));
        assert_ne!(expected_hex, to_hex(&sha256(b"different content")));
    }

    #[test]
    fn test_read_compact_size_strict_valid() {
        // 1-byte CompactSize (1..=252)
        assert_eq!(read_compact_size_strict(&[200]).unwrap(), 200);
        // 3-byte CompactSize (0xfd || u16_le)
        assert_eq!(read_compact_size_strict(&[0xfd, 0xfd, 0x00]).unwrap(), 253);
        // 5-byte CompactSize (0xfe || u32_le): Unix timestamp 1700000000 = 0x6553F100
        let ts: u32 = 1_700_000_000;
        let mut buf = vec![0xfe];
        buf.extend_from_slice(&ts.to_le_bytes());
        assert_eq!(read_compact_size_strict(&buf).unwrap(), 1_700_000_000);
    }

    #[test]
    fn test_read_compact_size_strict_rejects_invalid() {
        assert!(read_compact_size_strict(&[]).is_err());
        assert!(read_compact_size_strict(&[0]).is_err()); // zero disallowed
        assert!(read_compact_size_strict(&[0xfd, 0x10, 0x00]).is_err()); // non-minimal
        assert!(read_compact_size_strict(&[0xfe, 0x01, 0x02]).is_err()); // truncated
        assert!(read_compact_size_strict(&[0x05, 0x00]).is_err()); // trailing byte
    }

    #[test]
    fn test_validate_public_https_url() {
        assert!(validate_public_https_url("https://storage.example.com/file/abc").is_ok());
        assert!(validate_public_https_url("http://storage.example.com/file/abc").is_err());
        assert!(validate_public_https_url("https://user:pass@storage.example.com/a").is_err());
        assert!(validate_public_https_url("https://127.0.0.1/file").is_err());
        assert!(validate_public_https_url("https://169.254.169.254/latest/meta-data").is_err());
        assert!(validate_public_https_url("https://10.0.0.1/file").is_err());
        assert!(validate_public_https_url("https://localhost/file").is_err());
        assert!(validate_public_https_url("https://storage.example.com/a#frag").is_err());
    }

    #[test]
    fn test_default_config() {
        let config = StorageDownloaderConfig::default();
        assert_eq!(config.network, Network::Mainnet);
    }
}
