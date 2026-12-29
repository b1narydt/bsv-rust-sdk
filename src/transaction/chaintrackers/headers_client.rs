//! HeadersClient chain tracker implementation.
//!
//! Verifies Merkle roots by POSTing to a Block Headers Service endpoint
//! at `/api/v1/chain/merkleroot/verify`.

use async_trait::async_trait;
use reqwest::Client;

use crate::transaction::chain_tracker::ChainTracker;
use crate::transaction::error::TransactionError;

const MAX_HEADERS_RESPONSE_BYTES: usize = 1024 * 1024;

fn build_http_client() -> Client {
    crate::http_client::build_http_client(crate::http_client::DEFAULT_REQUEST_TIMEOUT)
}

fn is_valid_hex_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn matches_optional_root_and_height(entry: &serde_json::Value, root: &str, height: u32) -> bool {
    if let Some(resp_root) = entry
        .get("merkleRoot")
        .or_else(|| entry.get("merkleroot"))
        .and_then(|v| v.as_str())
    {
        if !is_valid_hex_hash(resp_root) || !resp_root.eq_ignore_ascii_case(root) {
            return false;
        }
    }
    if let Some(resp_height) = entry.get("blockHeight") {
        if resp_height.as_u64() != Some(height as u64) {
            return false;
        }
    }
    true
}

/// HeadersClient chain tracker that validates Merkle roots via a Block Headers Service.
pub struct HeadersClient {
    url: String,
    api_key: Option<String>,
    client: Client,
}

impl HeadersClient {
    /// Create a new HeadersClient with the given base URL and optional API key.
    pub fn new(url: &str, api_key: Option<String>) -> Self {
        Self {
            url: url.trim_end_matches('/').to_string(),
            api_key,
            client: build_http_client(),
        }
    }

    /// Configure a custom `reqwest::Client`.
    pub fn with_client(mut self, client: Client) -> Self {
        self.client = client;
        self
    }

    fn apply_auth(&self, mut req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        req = req.header("Accept", "application/json");
        if let Some(ref key) = self.api_key {
            req = req.header("Authorization", format!("Bearer {}", key));
        }
        req
    }
}

#[async_trait]
impl ChainTracker for HeadersClient {
    async fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> Result<bool, TransactionError> {
        if !is_valid_hex_hash(root) {
            return Ok(false);
        }

        let url = format!("{}/api/v1/chain/merkleroot/verify", self.url);

        let body = serde_json::json!([{
            "merkleRoot": root,
            "merkleroot": root,
            "blockHeight": height
        }]);

        let request = self.apply_auth(self.client.post(&url).json(&body));

        let response = request
            .send()
            .await
            .map_err(|e| TransactionError::InvalidFormat(format!("network error: {}", e)))?;

        if !response.status().is_success() {
            return Err(TransactionError::InvalidFormat(format!(
                "HTTP {} from headers client",
                response.status()
            )));
        }

        let raw = crate::http_client::read_bounded_bytes(response, MAX_HEADERS_RESPONSE_BYTES)
            .await
            .map_err(|e| {
                TransactionError::InvalidFormat(format!("failed to read response: {e}"))
            })?;
        let body: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| {
            TransactionError::InvalidFormat(format!("failed to parse response: {}", e))
        })?;

        // Object response: `{"confirmationState": "CONFIRMED", "confirmations": [...]}`
        // or flat object with `confirmationState`.
        if let Some(state) = body.get("confirmationState").and_then(|v| v.as_str()) {
            if state != "CONFIRMED" {
                return Ok(false);
            }
            if let Some(confirmations) = body.get("confirmations") {
                let Some(arr) = confirmations.as_array() else {
                    return Ok(false);
                };
                return Ok(arr.iter().any(|item| {
                    let item_state = item
                        .get("confirmation")
                        .or_else(|| item.get("confirmationState"))
                        .and_then(|v| v.as_str());
                    let resp_root = item
                        .get("merkleRoot")
                        .or_else(|| item.get("merkleroot"))
                        .and_then(|v| v.as_str());
                    let resp_height = item.get("blockHeight").and_then(|v| v.as_u64());
                    item_state == Some("CONFIRMED")
                        && resp_height == Some(height as u64)
                        && resp_root
                            .is_some_and(|r| is_valid_hex_hash(r) && r.eq_ignore_ascii_case(root))
                }));
            }
            return Ok(matches_optional_root_and_height(&body, root, height));
        }

        // Array of results: require an element confirmed for the requested root & height.
        if let Some(arr) = body.as_array() {
            return Ok(arr.iter().any(|item| {
                let confirmed = item
                    .get("confirmationState")
                    .or_else(|| item.get("confirmation"))
                    .and_then(|v| v.as_str())
                    == Some("CONFIRMED");
                confirmed && matches_optional_root_and_height(item, root, height)
            }));
        }

        Ok(false)
    }

    async fn current_height(&self) -> Result<u32, TransactionError> {
        let url = format!("{}/api/v1/chain/tip/longest", self.url);
        let response = self
            .apply_auth(self.client.get(&url))
            .send()
            .await
            .map_err(|e| TransactionError::InvalidFormat(format!("network error: {}", e)))?;

        if !response.status().is_success() {
            return Err(TransactionError::InvalidFormat(format!(
                "HTTP {} from headers client",
                response.status()
            )));
        }

        let raw = crate::http_client::read_bounded_bytes(response, MAX_HEADERS_RESPONSE_BYTES)
            .await
            .map_err(|e| {
                TransactionError::InvalidFormat(format!("failed to read response: {e}"))
            })?;
        let body: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| {
            TransactionError::InvalidFormat(format!("failed to parse response: {}", e))
        })?;

        let height = body.get("height").and_then(|v| v.as_u64()).ok_or_else(|| {
            TransactionError::InvalidFormat(
                "missing height field in longest tip response".to_string(),
            )
        })?;
        u32::try_from(height).map_err(|_| {
            TransactionError::InvalidFormat(format!("tip height {height} exceeds u32::MAX"))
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
    async fn test_headers_client_verify_confirmed() {
        let mock_server = MockServer::start().await;

        Mock::given(matchers::method("POST"))
            .and(matchers::path("/api/v1/chain/merkleroot/verify"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "confirmationState": "CONFIRMED"
            })))
            .mount(&mock_server)
            .await;

        let client = HeadersClient::new(&mock_server.uri(), None);
        let result = client.is_valid_root_for_height(VALID_ROOT, 100000).await;

        assert!(result.is_ok());
        assert!(result.unwrap());
    }

    #[tokio::test]
    async fn test_headers_client_verify_not_confirmed() {
        let mock_server = MockServer::start().await;

        Mock::given(matchers::method("POST"))
            .and(matchers::path("/api/v1/chain/merkleroot/verify"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "confirmationState": "UNCONFIRMED"
            })))
            .mount(&mock_server)
            .await;

        let client = HeadersClient::new(&mock_server.uri(), None);
        let result = client.is_valid_root_for_height(VALID_ROOT, 100000).await;

        assert!(result.is_ok());
        assert!(!result.unwrap());
    }

    #[tokio::test]
    async fn test_headers_client_verify_with_api_key() {
        let mock_server = MockServer::start().await;

        Mock::given(matchers::method("POST"))
            .and(matchers::path("/api/v1/chain/merkleroot/verify"))
            .and(matchers::header("Authorization", "Bearer test-api-key"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "confirmationState": "CONFIRMED"
            })))
            .mount(&mock_server)
            .await;

        let client = HeadersClient::new(&mock_server.uri(), Some("test-api-key".to_string()));
        let result = client.is_valid_root_for_height(VALID_ROOT, 100000).await;

        assert!(result.is_ok());
        assert!(result.unwrap());
    }

    #[tokio::test]
    async fn test_headers_client_http_error() {
        let mock_server = MockServer::start().await;

        Mock::given(matchers::method("POST"))
            .and(matchers::path("/api/v1/chain/merkleroot/verify"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&mock_server)
            .await;

        let client = HeadersClient::new(&mock_server.uri(), None);
        let result = client.is_valid_root_for_height(VALID_ROOT, 100000).await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_headers_client_array_response() {
        let mock_server = MockServer::start().await;

        Mock::given(matchers::method("POST"))
            .and(matchers::path("/api/v1/chain/merkleroot/verify"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "merkleroot": VALID_ROOT,
                    "blockHeight": 100000,
                    "confirmationState": "CONFIRMED"
                }
            ])))
            .mount(&mock_server)
            .await;

        let client = HeadersClient::new(&mock_server.uri(), None);
        let result = client.is_valid_root_for_height(VALID_ROOT, 100000).await;

        assert!(result.is_ok());
        assert!(result.unwrap());
    }

    #[tokio::test]
    async fn test_headers_client_rejects_mismatched_confirmations() {
        let mock_server = MockServer::start().await;

        Mock::given(matchers::method("POST"))
            .and(matchers::path("/api/v1/chain/merkleroot/verify"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "confirmationState": "CONFIRMED",
                "confirmations": [{
                    "blockHash": OTHER_ROOT,
                    "blockHeight": 100000,
                    "merkleRoot": OTHER_ROOT,
                    "confirmation": "CONFIRMED"
                }]
            })))
            .mount(&mock_server)
            .await;

        let client = HeadersClient::new(&mock_server.uri(), None);
        assert!(!client
            .is_valid_root_for_height(VALID_ROOT, 100000)
            .await
            .unwrap());
        assert!(!client.is_valid_root_for_height("", 100000).await.unwrap());
    }

    #[tokio::test]
    async fn test_headers_client_current_height() {
        let mock_server = MockServer::start().await;

        Mock::given(matchers::method("GET"))
            .and(matchers::path("/api/v1/chain/tip/longest"))
            .and(matchers::header("Authorization", "Bearer my-key"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "height": 875000
            })))
            .mount(&mock_server)
            .await;

        let client = HeadersClient::new(&mock_server.uri(), Some("my-key".to_string()));
        assert_eq!(client.current_height().await.unwrap(), 875000);
    }
}
