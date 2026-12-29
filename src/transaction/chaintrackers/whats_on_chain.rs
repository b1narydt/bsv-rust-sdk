//! WhatsOnChain chain tracker implementation.
//!
//! Verifies Merkle roots by querying the WhatsOnChain API for block headers
//! and comparing the `merkleroot` field.

use async_trait::async_trait;
use reqwest::Client;

use crate::transaction::chain_tracker::ChainTracker;
use crate::transaction::error::TransactionError;

const MAX_WOC_TRACKER_RESPONSE_BYTES: usize = 1024 * 1024;

fn build_http_client() -> Client {
    crate::http_client::build_http_client(crate::http_client::DEFAULT_REQUEST_TIMEOUT)
}

fn is_valid_hex_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// WhatsOnChain chain tracker that validates Merkle roots via the WoC API.
pub struct WhatsOnChainTracker {
    #[allow(dead_code)]
    network: String,
    base_url: String,
    api_key: Option<String>,
    client: Client,
}

impl WhatsOnChainTracker {
    /// Create a new WhatsOnChain chain tracker for the given network ("main" or "test").
    pub fn new(network: &str) -> Self {
        Self {
            network: network.to_string(),
            base_url: format!("https://api.whatsonchain.com/v1/bsv/{}", network),
            api_key: None,
            client: build_http_client(),
        }
    }

    /// Create with a custom base URL (for testing with mock servers).
    pub fn with_url(network: &str, base_url: &str) -> Self {
        Self {
            network: network.to_string(),
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key: None,
            client: build_http_client(),
        }
    }

    /// Configure an API key sent in the `Authorization` header (matches TS `WhatsOnChain`).
    pub fn with_api_key(mut self, api_key: impl Into<String>) -> Self {
        let key = api_key.into();
        self.api_key = if key.trim().is_empty() {
            None
        } else {
            Some(key)
        };
        self
    }

    /// Configure a custom `reqwest::Client`.
    pub fn with_client(mut self, client: Client) -> Self {
        self.client = client;
        self
    }

    fn apply_headers(&self, mut req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        req = req.header("Accept", "application/json");
        if let Some(ref key) = self.api_key {
            req = req.header("Authorization", key.as_str());
        }
        req
    }
}

#[async_trait]
impl ChainTracker for WhatsOnChainTracker {
    async fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> Result<bool, TransactionError> {
        // Reject empty or malformed roots immediately so a missing/empty
        // `merkleroot` field in a server response can never match `"" == ""`.
        if !is_valid_hex_hash(root) {
            return Ok(false);
        }

        let url = format!("{}/block/{}/header", self.base_url, height);

        let response = self
            .apply_headers(self.client.get(&url))
            .send()
            .await
            .map_err(|e| TransactionError::InvalidFormat(format!("network error: {}", e)))?;

        if !response.status().is_success() {
            return Err(TransactionError::InvalidFormat(format!(
                "HTTP {} from chain tracker",
                response.status()
            )));
        }

        let raw = crate::http_client::read_bounded_bytes(response, MAX_WOC_TRACKER_RESPONSE_BYTES)
            .await
            .map_err(|e| {
                TransactionError::InvalidFormat(format!("failed to read response: {e}"))
            })?;
        let body: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| {
            TransactionError::InvalidFormat(format!("failed to parse response: {}", e))
        })?;

        let Some(merkle_root) = body["merkleroot"].as_str() else {
            return Ok(false);
        };
        if !is_valid_hex_hash(merkle_root) {
            return Ok(false);
        }

        Ok(merkle_root.eq_ignore_ascii_case(root))
    }

    async fn current_height(&self) -> Result<u32, TransactionError> {
        let url = format!("{}/chain/info", self.base_url);

        let response = self
            .apply_headers(self.client.get(&url))
            .send()
            .await
            .map_err(|e| TransactionError::InvalidFormat(format!("network error: {}", e)))?;

        if !response.status().is_success() {
            return Err(TransactionError::InvalidFormat(format!(
                "HTTP {} from chain tracker",
                response.status()
            )));
        }

        let raw = crate::http_client::read_bounded_bytes(response, MAX_WOC_TRACKER_RESPONSE_BYTES)
            .await
            .map_err(|e| {
                TransactionError::InvalidFormat(format!("failed to read response: {e}"))
            })?;
        let body: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| {
            TransactionError::InvalidFormat(format!("failed to parse response: {}", e))
        })?;

        body["blocks"].as_u64().map(|h| h as u32).ok_or_else(|| {
            TransactionError::InvalidFormat("missing blocks field in chain info".to_string())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const VALID_ROOT: &str = "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
    const OTHER_ROOT: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    #[tokio::test]
    async fn test_is_valid_root_for_height_success() {
        let mock_server = MockServer::start().await;

        Mock::given(matchers::method("GET"))
            .and(matchers::path("/block/100000/header"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "merkleroot": VALID_ROOT,
                "hash": "000000000000...",
                "height": 100000
            })))
            .mount(&mock_server)
            .await;

        let tracker = WhatsOnChainTracker::with_url("main", &mock_server.uri());
        let result = tracker.is_valid_root_for_height(VALID_ROOT, 100000).await;

        assert!(result.is_ok());
        assert!(result.unwrap());
    }

    #[tokio::test]
    async fn test_is_valid_root_for_height_mismatch() {
        let mock_server = MockServer::start().await;

        Mock::given(matchers::method("GET"))
            .and(matchers::path("/block/100000/header"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "merkleroot": OTHER_ROOT,
                "hash": "000000000000...",
                "height": 100000
            })))
            .mount(&mock_server)
            .await;

        let tracker = WhatsOnChainTracker::with_url("main", &mock_server.uri());
        let result = tracker.is_valid_root_for_height(VALID_ROOT, 100000).await;

        assert!(result.is_ok());
        assert!(!result.unwrap());
    }

    #[tokio::test]
    async fn test_empty_and_malformed_roots_rejected_without_false_positive() {
        let mock_server = MockServer::start().await;

        Mock::given(matchers::method("GET"))
            .and(matchers::path("/block/100000/header"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "hash": "000000000000...",
                "height": 100000
            })))
            .mount(&mock_server)
            .await;

        let tracker = WhatsOnChainTracker::with_url("main", &mock_server.uri());
        assert!(!tracker.is_valid_root_for_height("", 100000).await.unwrap());
        assert!(!tracker
            .is_valid_root_for_height("not-hex", 100000)
            .await
            .unwrap());
        assert!(!tracker
            .is_valid_root_for_height(VALID_ROOT, 100000)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn test_woc_tracker_sends_api_key_header() {
        let mock_server = MockServer::start().await;

        Mock::given(matchers::method("GET"))
            .and(matchers::path("/block/100000/header"))
            .and(matchers::header("Authorization", "woc-secret-key"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "merkleroot": VALID_ROOT,
                "height": 100000
            })))
            .mount(&mock_server)
            .await;

        let tracker = WhatsOnChainTracker::with_url("main", &mock_server.uri())
            .with_api_key("woc-secret-key");
        assert!(tracker
            .is_valid_root_for_height(VALID_ROOT, 100000)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn test_current_height() {
        let mock_server = MockServer::start().await;

        Mock::given(matchers::method("GET"))
            .and(matchers::path("/chain/info"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "blocks": 850000,
                "chain": "main"
            })))
            .mount(&mock_server)
            .await;

        let tracker = WhatsOnChainTracker::with_url("main", &mock_server.uri());
        let result = tracker.current_height().await;

        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 850000);
    }

    #[tokio::test]
    async fn test_is_valid_root_http_error() {
        let mock_server = MockServer::start().await;

        Mock::given(matchers::method("GET"))
            .and(matchers::path("/block/999999/header"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&mock_server)
            .await;

        let tracker = WhatsOnChainTracker::with_url("main", &mock_server.uri());
        let result = tracker.is_valid_root_for_height(VALID_ROOT, 999999).await;

        assert!(result.is_err());
    }
}
