//! Fee model trait and implementations for Bitcoin transaction fee calculation.
//!
//! Provides the FeeModel trait and the standard SatoshisPerKilobyte implementation
//! that computes transaction fees based on estimated transaction size.

use crate::transaction::error::TransactionError;
use crate::transaction::transaction::Transaction;

/// Trait for computing transaction fees.
///
/// Implementations estimate the fee required for a transaction based on its size
/// or other properties. The standard implementation is SatoshisPerKilobyte.
pub trait FeeModel {
    /// Compute the fee in satoshis for the given transaction.
    fn compute_fee(&self, tx: &Transaction) -> Result<u64, TransactionError>;
}

/// Fee model that charges a fixed rate per kilobyte of transaction size.
///
/// This is the standard BSV fee model. The `value` field represents the
/// number of satoshis per 1000 bytes of transaction data.
#[derive(Debug, Clone, Copy)]
pub struct SatoshisPerKilobyte {
    /// Satoshis per 1000 bytes.
    pub value: u64,
}

impl SatoshisPerKilobyte {
    /// Create a new SatoshisPerKilobyte fee model.
    pub fn new(value: u64) -> Self {
        SatoshisPerKilobyte { value }
    }
}

impl FeeModel for SatoshisPerKilobyte {
    /// Compute the fee based on estimated transaction size.
    ///
    /// For each input: 32 (txid) + 4 (output_index) + 4 (sequence) = 40 bytes fixed,
    /// plus the unlocking script length (or estimated 107 bytes for unsigned P2PKH inputs)
    /// plus the varint overhead for the script length.
    ///
    /// For each output: 8 (satoshis) + script length + varint overhead.
    ///
    /// Transaction overhead: 4 (version) + 4 (locktime) + varint(input_count) + varint(output_count).
    ///
    /// Uses ceiling division: `(size * value + 999) / 1000`.
    fn compute_fee(&self, tx: &Transaction) -> Result<u64, TransactionError> {
        for (input_index, input) in tx.inputs.iter().enumerate() {
            let source_transaction = input
                .source_transaction
                .as_ref()
                .ok_or(TransactionError::MissingInputSourceValue)?;
            if source_transaction
                .outputs
                .get(input.source_output_index as usize)
                .is_none()
            {
                return Err(TransactionError::MissingSourceOutput {
                    input_index,
                    output_index: input.source_output_index,
                });
            }
        }

        let mut size: u64 = 4; // version

        // Input count varint
        size += varint_size(tx.inputs.len() as u64);

        for input in &tx.inputs {
            size += 40; // txid(32) + output_index(4) + sequence(4)

            let script_length = if let Some(ref script) = input.unlocking_script {
                let bin = script.to_binary();
                bin.len() as u64
            } else {
                // Default estimate for unsigned P2PKH input: ~107 bytes
                107
            };

            size += varint_size(script_length);
            size += script_length;
        }

        // Output count varint
        size += varint_size(tx.outputs.len() as u64);

        for output in &tx.outputs {
            size += 8; // satoshis
            let script_bytes = output.locking_script.to_binary();
            size += varint_size(script_bytes.len() as u64);
            size += script_bytes.len() as u64;
        }

        size += 4; // locktime

        // Ceiling division: (size * value + 999) / 1000
        Ok((size * self.value).div_ceil(1000))
    }
}

/// Compute the byte size of a Bitcoin varint encoding for a given value.
fn varint_size(val: u64) -> u64 {
    if val < 0xfd {
        1
    } else if val <= 0xffff {
        3
    } else if val <= 0xffff_ffff {
        5
    } else {
        9
    }
}

/// Live ARC fee policy model that fetches mining fee rates from an ARC
/// `/v1/policy` endpoint and caches them for a configurable duration.
///
/// Mirrors TS `@bsv/sdk` `LivePolicy.ts`. Defaults to GorillaPool's mainnet
/// ARC endpoint (`https://arc.gorillapool.io/v1/policy`), a 5-minute cache
/// validity window, and falls back to the last cached rate or `100` sat/kB
/// if the policy endpoint cannot be reached or returns an invalid payload.
#[cfg(feature = "network")]
#[derive(Clone)]
pub struct LivePolicy {
    policy_url: String,
    cache_validity: std::time::Duration,
    client: reqwest::Client,
    cached: std::sync::Arc<tokio::sync::RwLock<Option<(u64, std::time::Instant)>>>,
}

#[cfg(feature = "network")]
impl LivePolicy {
    /// Default ARC policy endpoint URL (GorillaPool mainnet).
    pub const DEFAULT_POLICY_URL: &'static str = "https://arc.gorillapool.io/v1/policy";
    /// Default cache validity duration (5 minutes).
    pub const DEFAULT_CACHE_VALIDITY: std::time::Duration = std::time::Duration::from_secs(5 * 60);
    /// Fallback sat/kB rate used when no live or cached rate is available.
    pub const DEFAULT_FALLBACK_RATE_SAT_PER_KB: u64 = 100;

    /// Create a new `LivePolicy` targeting GorillaPool's mainnet ARC policy endpoint
    /// with the default 5-minute cache validity.
    pub fn new() -> Self {
        Self {
            policy_url: Self::DEFAULT_POLICY_URL.to_string(),
            cache_validity: Self::DEFAULT_CACHE_VALIDITY,
            client: crate::http_client::build_http_client(
                crate::http_client::DEFAULT_REQUEST_TIMEOUT,
            ),
            cached: std::sync::Arc::new(tokio::sync::RwLock::new(None)),
        }
    }

    /// Create a `LivePolicy` with a custom ARC `/v1/policy` URL and cache validity.
    ///
    /// Returns an error if `policy_url` is not a valid `http://` or `https://` URL.
    pub fn with_url(
        policy_url: impl Into<String>,
        cache_validity: std::time::Duration,
    ) -> Result<Self, TransactionError> {
        let url_str = policy_url.into();
        let parsed = reqwest::Url::parse(&url_str)
            .map_err(|e| TransactionError::InvalidFormat(format!("invalid LivePolicy URL: {e}")))?;
        if (parsed.scheme() != "http" && parsed.scheme() != "https") || parsed.host_str().is_none()
        {
            return Err(TransactionError::InvalidFormat(
                "policyUrl must be an http(s) URL with a host".to_string(),
            ));
        }
        Ok(Self {
            policy_url: url_str,
            cache_validity,
            client: crate::http_client::build_http_client(
                crate::http_client::DEFAULT_REQUEST_TIMEOUT,
            ),
            cached: std::sync::Arc::new(tokio::sync::RwLock::new(None)),
        })
    }

    /// Configure a custom `reqwest::Client` (for example with auth headers or custom TLS).
    pub fn with_client(mut self, client: reqwest::Client) -> Self {
        self.client = client;
        self
    }

    /// Fetch (or return cached) mining fee rate in satoshis per 1,000 bytes.
    ///
    /// Falls back to the last cached rate or [`Self::DEFAULT_FALLBACK_RATE_SAT_PER_KB`]
    /// if the policy request fails or returns malformed data, matching TS `LivePolicy`.
    pub async fn fetch_fee_rate(&self) -> u64 {
        {
            let guard = self.cached.read().await;
            if let Some((rate, ts)) = *guard {
                if ts.elapsed() < self.cache_validity {
                    return rate;
                }
            }
        }

        if let Ok(rate) = self.fetch_fee_rate_strict().await {
            let mut guard = self.cached.write().await;
            *guard = Some((rate, std::time::Instant::now()));
            return rate;
        }

        let guard = self.cached.read().await;
        if let Some((rate, _)) = *guard {
            return rate;
        }
        Self::DEFAULT_FALLBACK_RATE_SAT_PER_KB
    }

    /// Strict policy fetch returning an error instead of falling back.
    async fn fetch_fee_rate_strict(&self) -> Result<u64, TransactionError> {
        const MAX_POLICY_RESPONSE_BYTES: usize = 64 * 1024;
        const MAX_SATOSHIS: u64 = 2_100_000_000_000_000;
        const MAX_BYTES: u64 = 1_000_000_000;
        const MAX_RATE: u64 = 1_000_000_000;

        let resp = self
            .client
            .get(&self.policy_url)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| {
                TransactionError::InvalidFormat(format!("fee-policy provider request failed: {e}"))
            })?;

        if !resp.status().is_success() {
            return Err(TransactionError::InvalidFormat(format!(
                "fee-policy provider returned HTTP {}",
                resp.status()
            )));
        }

        let body = crate::http_client::read_bounded_bytes(resp, MAX_POLICY_RESPONSE_BYTES)
            .await
            .map_err(TransactionError::InvalidFormat)?;
        let json: serde_json::Value = serde_json::from_slice(&body).map_err(|e| {
            TransactionError::InvalidFormat(format!("invalid policy response JSON: {e}"))
        })?;

        let mining_fee = json
            .get("policy")
            .and_then(|p| p.get("miningFee"))
            .ok_or_else(|| {
                TransactionError::InvalidFormat("missing policy.miningFee in response".to_string())
            })?;

        let satoshis = mining_fee
            .get("satoshis")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| {
                TransactionError::InvalidFormat("invalid policy.miningFee.satoshis".to_string())
            })?;
        let bytes = mining_fee
            .get("bytes")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| {
                TransactionError::InvalidFormat("invalid policy.miningFee.bytes".to_string())
            })?;

        if !(1..=MAX_SATOSHIS).contains(&satoshis) || !(1..=MAX_BYTES).contains(&bytes) {
            return Err(TransactionError::InvalidFormat(
                "policy miningFee values out of allowed range".to_string(),
            ));
        }

        // Convert satoshis/bytes to ceiling satoshis per 1000 bytes without overflow.
        let numerator = u128::from(satoshis).saturating_mul(1000);
        let rate_u128 = numerator.div_ceil(u128::from(bytes));
        let rate = u64::try_from(rate_u128).map_err(|_| {
            TransactionError::InvalidFormat("computed fee rate overflow".to_string())
        })?;
        if rate == 0 || rate > MAX_RATE {
            return Err(TransactionError::InvalidFormat(
                "computed policy fee rate out of range".to_string(),
            ));
        }
        Ok(rate)
    }

    /// Return a [`SatoshisPerKilobyte`] snapshot populated with the current live rate.
    pub async fn satoshis_per_kilobyte(&self) -> SatoshisPerKilobyte {
        SatoshisPerKilobyte::new(self.fetch_fee_rate().await)
    }

    /// Compute the fee in satoshis for `tx` using the live policy rate.
    pub async fn compute_fee_async(&self, tx: &Transaction) -> Result<u64, TransactionError> {
        let model = self.satoshis_per_kilobyte().await;
        model.compute_fee(tx)
    }
}

#[cfg(feature = "network")]
impl Default for LivePolicy {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::script::templates::p2pkh::P2PKH;
    use crate::script::templates::ScriptTemplateLock;
    use crate::transaction::transaction_input::TransactionInput;
    use crate::transaction::transaction_output::TransactionOutput;

    fn source_transaction(satoshis: Option<u64>) -> Transaction {
        let mut source = Transaction::new();
        source
            .add_output(TransactionOutput {
                satoshis,
                change: satoshis.is_none(),
                ..Default::default()
            })
            .unwrap();
        source
    }

    #[test]
    fn test_fee_model_empty_tx() {
        let model = SatoshisPerKilobyte::new(1000);
        let tx = Transaction::new();
        let fee = model.compute_fee(&tx).unwrap();
        // Empty tx: version(4) + varint_inputs(1) + varint_outputs(1) + locktime(4) = 10 bytes
        // fee = (10 * 1000 + 999) / 1000 = 10
        assert_eq!(fee, 10);
    }

    #[test]
    fn test_fee_model_one_input_one_output() {
        let model = SatoshisPerKilobyte::new(1000);
        let mut tx = Transaction::new();

        // Add unsigned input (will use default 107 estimate)
        tx.add_input(TransactionInput {
            source_transaction: Some(Box::new(source_transaction(Some(50_000)))),
            ..Default::default()
        })
        .unwrap();

        // Add P2PKH output (25 bytes script)
        let p2pkh = P2PKH::from_public_key_hash([0xab; 20]);
        let lock_script = p2pkh.lock().unwrap();
        tx.add_output(TransactionOutput {
            satoshis: Some(50000),
            locking_script: lock_script,
            change: false,
        })
        .unwrap();

        let fee = model.compute_fee(&tx).unwrap();
        // version(4) + varint_inputs(1) + input(40 + varint(107)=1 + 107) + varint_outputs(1) + output(8 + varint(25)=1 + 25) + locktime(4)
        // = 4 + 1 + 148 + 1 + 34 + 4 = 192 bytes
        // fee = (192 * 1000 + 999) / 1000 = 192
        assert_eq!(fee, 192);
    }

    #[test]
    fn test_fee_model_standard_rate() {
        let model = SatoshisPerKilobyte::new(500);
        let tx = Transaction::new();
        let fee = model.compute_fee(&tx).unwrap();
        // 10 bytes * 500 sat/KB = 5000/1000 = 5
        assert_eq!(fee, 5);
    }

    #[test]
    fn test_fee_model_ceiling_division() {
        // Verify ceiling division works: 1 byte * 1 sat/KB = ceil(1/1000) = 1
        let model = SatoshisPerKilobyte::new(1);
        let tx = Transaction::new();
        let fee = model.compute_fee(&tx).unwrap();
        // 10 bytes * 1 sat/KB = ceil(10/1000) = 1
        assert_eq!(fee, 1);
    }

    #[test]
    fn test_fee_model_with_signed_input() {
        let model = SatoshisPerKilobyte::new(1000);
        let mut tx = Transaction::new();

        // Create a signed input with a known unlocking script
        let key = crate::primitives::private_key::PrivateKey::from_hex("1").unwrap();
        let p2pkh = P2PKH::from_private_key(key.clone());
        let unlock = p2pkh
            .unlock(
                &crate::transaction::sighash_preimage::test_support::preimage_under(
                    crate::primitives::transaction_signature::SIGHASH_ALL
                        | crate::primitives::transaction_signature::SIGHASH_FORKID,
                ),
            )
            .unwrap();
        let unlock_len = unlock.to_binary().len() as u64;

        let input = TransactionInput {
            unlocking_script: Some(unlock),
            source_transaction: Some(Box::new(source_transaction(Some(50_000)))),
            source_txid: Some("00".repeat(32)),
            ..Default::default()
        };
        tx.add_input(input).unwrap();

        let p2pkh_lock = P2PKH::from_public_key_hash([0xab; 20]);
        tx.add_output(TransactionOutput {
            satoshis: Some(50000),
            locking_script: p2pkh_lock.lock().unwrap(),
            change: false,
        })
        .unwrap();

        let fee = model.compute_fee(&tx).unwrap();

        // Calculate expected: version(4) + varint(1) + input(40 + varint(unlock_len) + unlock_len) + varint(1) + output(8 + varint(25) + 25) + locktime(4)
        let expected_size =
            4 + 1 + (40 + varint_size(unlock_len) + unlock_len) + 1 + (8 + 1 + 25) + 4;
        let expected_fee = (expected_size * 1000).div_ceil(1000);
        assert_eq!(fee, expected_fee);
    }

    #[test]
    fn test_fee_model_requires_source_transaction_for_every_input() {
        let model = SatoshisPerKilobyte::new(1000);
        let tx = Transaction {
            inputs: vec![TransactionInput {
                source_txid: Some("00".repeat(32)),
                ..Default::default()
            }],
            ..Transaction::new()
        };

        let error = model.compute_fee(&tx).unwrap_err();
        assert!(matches!(error, TransactionError::MissingInputSourceValue));
        assert_eq!(
            error.to_string(),
            "Source transactions or sourceSatoshis are required for all inputs to calculate fee"
        );
    }

    #[test]
    fn test_fee_model_accepts_input_with_source_transaction() {
        let model = SatoshisPerKilobyte::new(1000);
        let mut tx = Transaction::new();
        tx.add_input(TransactionInput {
            // The reference treats an existing source output with undefined
            // satoshis as zero rather than rejecting it.
            source_transaction: Some(Box::new(source_transaction(None))),
            ..Default::default()
        })
        .unwrap();

        assert_eq!(model.compute_fee(&tx).unwrap(), 158);
    }

    #[test]
    fn test_fee_model_rejects_missing_source_output() {
        let model = SatoshisPerKilobyte::new(1000);
        let mut tx = Transaction::new();
        tx.add_input(TransactionInput {
            source_transaction: Some(Box::new(source_transaction(Some(1)))),
            source_output_index: 1,
            ..Default::default()
        })
        .unwrap();

        let error = model.compute_fee(&tx).unwrap_err();
        assert!(matches!(
            error,
            TransactionError::MissingSourceOutput {
                input_index: 0,
                output_index: 1
            }
        ));
    }
}
