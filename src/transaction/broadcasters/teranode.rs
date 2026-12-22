//! Teranode transaction broadcaster implementation.
//!
//! Mirrors `@bsv/sdk` `Teranode.ts`: POSTs binary Extended Format (EF) bytes
//! directly to the configured URL (without appending `/v1/tx`) using
//! `Content-Type: application/octet-stream`.
//!
//! A bare HTTP 2xx response (such as `OK` or an empty body from a Teranode
//! node) is reported as `broadcast successful`. When the endpoint responds with
//! an ARC-style JSON body containing `txStatus`, failure statuses
//! (`DOUBLE_SPEND_ATTEMPTED`, `REJECTED`, `INVALID`, `MALFORMED`,
//! `MINED_IN_STALE_BLOCK`, or any status containing `ORPHAN`) and mismatched
//! echoed txids are surfaced as [`BroadcastFailure`].

use async_trait::async_trait;
use reqwest::Client;

use super::util::{classify_reqwest_err, MAX_BODY_PREVIEW_CHARS};
use crate::transaction::broadcaster::{BroadcastFailure, BroadcastResponse, Broadcaster};
use crate::transaction::Transaction;

const MAX_TERANODE_RESPONSE_BYTES: usize = 1024 * 1024;
const ARC_ERROR_STATUSES: &[&str] = &[
    "DOUBLE_SPEND_ATTEMPTED",
    "REJECTED",
    "INVALID",
    "MALFORMED",
    "MINED_IN_STALE_BLOCK",
];

fn is_valid_txid(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Teranode direct binary-EF transaction broadcaster.
pub struct Teranode {
    url: String,
    client: Client,
}

impl Teranode {
    /// Create a new Teranode broadcaster targeting `url`.
    pub fn new(url: &str) -> Self {
        Self {
            url: url.trim_end_matches('/').to_string(),
            client: crate::http_client::build_http_client(
                crate::http_client::DEFAULT_REQUEST_TIMEOUT,
            ),
        }
    }

    /// Configure a custom `reqwest::Client`.
    pub fn with_client(mut self, client: Client) -> Self {
        self.client = client;
        self
    }

    /// Return the configured endpoint URL.
    pub fn url(&self) -> &str {
        &self.url
    }
}

#[async_trait]
impl Broadcaster for Teranode {
    async fn broadcast(&self, tx: &Transaction) -> Result<BroadcastResponse, BroadcastFailure> {
        let mut raw_ef = Vec::new();
        tx.to_ef(&mut raw_ef).map_err(|e| BroadcastFailure {
            status: 0,
            code: "SERIALIZATION_ERROR".to_string(),
            description: format!("failed to serialize transaction to EF: {e}"),
            ..Default::default()
        })?;

        let expected_txid = tx
            .id()
            .map_err(|e| BroadcastFailure {
                status: 0,
                code: "ERR_INVALID_RESPONSE".to_string(),
                description: format!("transaction produced an invalid identifier: {e}"),
                ..Default::default()
            })?
            .to_ascii_lowercase();

        let response = self
            .client
            .post(&self.url)
            .header("Content-Type", "application/octet-stream")
            .body(raw_ef)
            .send()
            .await
            .map_err(|e| {
                let (code, description) = classify_reqwest_err(&e);
                BroadcastFailure {
                    status: 0,
                    code: code.to_string(),
                    description,
                    ..Default::default()
                }
            })?;

        let status = response.status().as_u16() as u32;
        let is_success = response.status().is_success();
        let bytes = crate::http_client::read_bounded_bytes(response, MAX_TERANODE_RESPONSE_BYTES)
            .await
            .map_err(|e| BroadcastFailure {
                status,
                code: "READ_ERROR".to_string(),
                description: format!("failed to read Teranode response body: {e}"),
                ..Default::default()
            })?;

        let parsed_json = serde_json::from_slice::<serde_json::Value>(&bytes).ok();

        if is_success {
            let Some(json) = parsed_json.as_ref().and_then(|v| v.as_object()) else {
                return Ok(BroadcastResponse {
                    status: "success".to_string(),
                    txid: expected_txid,
                    message: "broadcast successful".to_string(),
                    ..Default::default()
                });
            };

            let Some(tx_status) = json
                .get("txStatus")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
            else {
                return Ok(BroadcastResponse {
                    status: "success".to_string(),
                    txid: expected_txid,
                    message: "broadcast successful".to_string(),
                    ..Default::default()
                });
            };

            if let Some(echoed) = json.get("txid").and_then(|v| v.as_str()) {
                if is_valid_txid(echoed) && echoed.to_ascii_lowercase() != expected_txid {
                    return Err(BroadcastFailure {
                        status,
                        code: "ERR_TXID_MISMATCH".to_string(),
                        description: "Teranode acknowledged a transaction other than the submitted transaction.".to_string(),
                        ..Default::default()
                    });
                }
            }

            let extra_info = json.get("extraInfo").and_then(|v| v.as_str()).unwrap_or("");
            let message = format!("{tx_status} {extra_info}").trim().to_string();
            let competing_txs: Option<Vec<String>> = json
                .get("competingTxs")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| item.as_str().map(String::from))
                        .collect()
                });

            let upper = tx_status.trim().to_ascii_uppercase();
            if ARC_ERROR_STATUSES.contains(&upper.as_str()) || upper.contains("ORPHAN") {
                return Err(BroadcastFailure {
                    status,
                    code: tx_status.to_string(),
                    description: message,
                    txid: Some(expected_txid),
                    competing_txs,
                    ..Default::default()
                });
            }

            Ok(BroadcastResponse {
                status: "success".to_string(),
                txid: expected_txid,
                message,
                competing_txs,
            })
        } else {
            let preview: String = String::from_utf8_lossy(&bytes)
                .chars()
                .take(MAX_BODY_PREVIEW_CHARS)
                .collect();
            let detail = parsed_json
                .as_ref()
                .and_then(|v| v.get("detail").and_then(|d| d.as_str()))
                .map(String::from);
            let tx_status = parsed_json
                .as_ref()
                .and_then(|v| v.get("txStatus").and_then(|d| d.as_str()));
            let echoed_txid = parsed_json
                .as_ref()
                .and_then(|v| v.get("txid").and_then(|d| d.as_str()))
                .filter(|t| is_valid_txid(t) && t.to_ascii_lowercase() == expected_txid)
                .map(|t| t.to_ascii_lowercase());

            let description = match (tx_status, detail) {
                (Some(ts), Some(det)) => format!("{ts}: {det}"),
                (None, Some(det)) => det,
                (Some(ts), None) => ts.to_string(),
                (None, None) => {
                    if preview.is_empty() {
                        format!("HTTP {status}")
                    } else {
                        preview
                    }
                }
            };

            Err(BroadcastFailure {
                status,
                code: status.to_string(),
                description,
                txid: echoed_txid,
                ..Default::default()
            })
        }
    }
}
