//! BRC-29 remittance module — P2PKH-based payment via BRC-29 key derivation.
//!
//! Implements the `RemittanceModule` trait with wire-format types that match
//! the TypeScript SDK `BasicBRC29` class exactly: same JSON field names (camelCase),
//! same optional/required fields, same config defaults.
//!
//! Plan 02 will implement `build_settlement` and `accept_settlement`. This plan
//! establishes the type system, config defaults, injectable traits, and validation
//! helpers so Plan 02 can operate against concrete types.

#![cfg(feature = "network")]

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::auth::utils::nonce::create_nonce;
use crate::primitives::public_key::PublicKey;
use crate::remittance::error::RemittanceError;
use crate::remittance::remittance_module::{
    AcceptSettlementResult, BuildSettlementResult, RemittanceModule,
};
use crate::remittance::types::{Invoice, ModuleContext, Settlement, Termination};
use crate::script::templates::p2pkh::P2PKH;
use crate::script::ScriptTemplateLock;
use crate::transaction::beef::{Beef, ATOMIC_BEEF, BEEF_V1, BEEF_V2};
use crate::wallet::interfaces::{
    AbortActionArgs, BasketInsertion, CreateActionArgs, CreateActionOptions, CreateActionOutput,
    GetPublicKeyArgs, InternalizeActionArgs, InternalizeOutput, Payment, SignActionArgs,
    SignActionOptions, WalletInterface,
};
use crate::wallet::types::{BooleanDefaultTrue, Counterparty, CounterpartyType, Protocol};

/// Maximum BRC-29 settlement transaction size in bytes (4 MiB, matching TS `BasicBRC29.ts`).
pub const MAX_SETTLEMENT_TRANSACTION_BYTES: usize = 4 * 1024 * 1024;
/// Maximum valid BSV satoshi amount (21 million BSV).
pub const MAX_SATOSHIS: u64 = 2_100_000_000_000_000;

// ---------------------------------------------------------------------------
// InternalizeProtocol enum — controls how the payee internalizes the output
// ---------------------------------------------------------------------------

/// How the wallet internalizes a received BRC-29 payment output.
///
/// Matches TS SDK `BasicBRC29` constructor option `internalizeProtocol`.
/// Serializes to the exact strings used by the TS SDK wire format.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum InternalizeProtocol {
    /// Standard wallet payment (default). Serializes as `"wallet payment"`.
    #[serde(rename = "wallet payment")]
    WalletPayment,
    /// Basket insertion (advanced). Serializes as `"basket insertion"`.
    #[serde(rename = "basket insertion")]
    BasketInsertion,
}

// ---------------------------------------------------------------------------
// Wire-format types (BRC29-04) — match TS SDK interface shapes exactly
// ---------------------------------------------------------------------------

/// Opaque option terms produced when a payer selects BRC-29 as the payment module.
///
/// Wire format matches TS `Brc29OptionTerms` interface: camelCase fields,
/// optional fields omitted when `None`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Brc29OptionTerms {
    /// Required positive payment amount in satoshis.
    pub amount_satoshis: u64,
    /// Required 66-char compressed public key hex of the payee.
    pub payee: String,
    /// Optional output index within the transaction (defaults to 0 in TS).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_index: Option<u32>,
    /// Optional override for the BRC-29 protocol identifier.
    /// TS field name is `protocolID` (uppercase D) — explicit rename needed
    /// because `rename_all = "camelCase"` would produce `protocolId`.
    #[serde(rename = "protocolID", skip_serializing_if = "Option::is_none")]
    pub protocol_id: Option<Protocol>,
    /// Optional label tags applied to the wallet action.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub labels: Option<Vec<String>>,
    /// Optional human-readable payment description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// The `customInstructions` object embedded in `Brc29SettlementArtifact`.
///
/// Wire format: `{"derivationPrefix":"...","derivationSuffix":"..."}` — camelCase.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Brc29SettlementCustomInstructions {
    /// BRC-29 derivation prefix (base64-encoded nonce).
    pub derivation_prefix: String,
    /// BRC-29 derivation suffix (base64-encoded nonce or label).
    pub derivation_suffix: String,
}

/// Settlement artifact produced by the payer and sent to the payee.
///
/// Wire format matches TS `Brc29SettlementArtifact`: camelCase fields,
/// `transaction` serialized as a JSON number array matching TS `number[]`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Brc29SettlementArtifact {
    /// BRC-29 derivation metadata needed by payee to internalize the output.
    pub custom_instructions: Brc29SettlementCustomInstructions,
    /// Atomic BEEF bytes. `Vec<u8>` serializes as `[n0, n1, ...]` by default —
    /// this matches TS `number[]` with no custom serde needed.
    pub transaction: Vec<u8>,
    /// Payment amount in satoshis.
    pub amount_satoshis: u64,
    /// Output index within the transaction (optional — default 0 in TS).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_index: Option<u32>,
}

/// Receipt data returned by the payee after accepting or rejecting a settlement.
///
/// Wire format matches TS `Brc29ReceiptData`: camelCase, all fields optional.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Brc29ReceiptData {
    /// Raw result from `wallet.internalizeAction` on the payee side.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub internalize_result: Option<serde_json::Value>,
    /// Human-readable reason if settlement was rejected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rejected_reason: Option<String>,
    /// Refund token sent back when settlement was rejected but payer can reclaim funds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refund: Option<Brc29RefundData>,
}

/// Refund descriptor within `Brc29ReceiptData`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Brc29RefundData {
    /// The original settlement artifact returned as a refund token.
    pub token: Brc29SettlementArtifact,
    /// Network fee consumed during the failed internalization.
    pub fee_satoshis: u64,
}

/// Private struct for the JSON string embedded in `CreateActionOutput.custom_instructions`.
///
/// NOT part of the public API — only serialized inside `build_settlement` (Plan 02).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CustomInstructionsPayload<'a> {
    derivation_prefix: &'a str,
    derivation_suffix: &'a str,
    payee: &'a str,
    thread_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<&'a str>,
}

// ---------------------------------------------------------------------------
// Injectable traits (BRC29-05)
// ---------------------------------------------------------------------------

/// Provides a nonce string for BRC-29 key derivation.
///
/// The default implementation delegates to `crate::auth::utils::nonce::create_nonce`.
/// Tests can inject a `MockNonceProvider` returning canned values.
#[async_trait]
pub trait NonceProvider: Send + Sync {
    async fn create_nonce(
        &self,
        wallet: &Arc<dyn WalletInterface>,
        originator: Option<&str>,
    ) -> Result<String, RemittanceError>;
}

/// Default `NonceProvider` using the crate's auth nonce utility.
///
/// The `create_nonce` utility always uses `Self_` counterparty and does not
/// accept an originator parameter — the `originator` argument is accepted here
/// for API consistency with the trait but ignored.
pub struct DefaultNonceProvider;

#[async_trait]
impl NonceProvider for DefaultNonceProvider {
    async fn create_nonce(
        &self,
        wallet: &Arc<dyn WalletInterface>,
        _originator: Option<&str>,
    ) -> Result<String, RemittanceError> {
        create_nonce(wallet.as_ref())
            .await
            .map_err(RemittanceError::from)
    }
}

/// Derives a P2PKH locking script from a compressed public key hex string.
///
/// The default implementation uses `P2PKH::from_public_key_hash` with the
/// RIPEMD160(SHA256(pubkey)) hash. Tests can inject a `MockLockingScriptProvider`.
#[async_trait]
pub trait LockingScriptProvider: Send + Sync {
    /// Returns a hex-encoded P2PKH locking script for the given public key.
    async fn get_locking_script(&self, public_key_hex: &str) -> Result<String, RemittanceError>;
}

/// Default `LockingScriptProvider` using the crate's P2PKH script template.
pub struct DefaultLockingScriptProvider;

#[async_trait]
impl LockingScriptProvider for DefaultLockingScriptProvider {
    async fn get_locking_script(&self, public_key_hex: &str) -> Result<String, RemittanceError> {
        let pk = PublicKey::from_string(public_key_hex)
            .map_err(|e| RemittanceError::Protocol(format!("invalid public key: {e}")))?;
        let hash_vec = pk.to_hash(); // Vec<u8>, 20 bytes
        let mut hash = [0u8; 20];
        hash.copy_from_slice(&hash_vec);
        let p2pkh = P2PKH::from_public_key_hash(hash);
        let lock_script = p2pkh
            .lock()
            .map_err(|e| RemittanceError::Protocol(format!("P2PKH lock error: {e}")))?;
        Ok(lock_script.to_hex())
    }
}

// ---------------------------------------------------------------------------
// Config (BRC29-07)
// ---------------------------------------------------------------------------

/// Configuration for `Brc29RemittanceModule`.
///
/// Defaults match the TypeScript SDK `BasicBRC29` constructor defaults exactly:
/// `protocolID=[2,"3241645161d8"]`, `labels=["brc29"]`,
/// `description="BRC-29 payment"`, `outputDescription="Payment for remittance invoice"`.
pub struct Brc29RemittanceModuleConfig {
    /// BRC-29 protocol identifier. Default: `[2, "3241645161d8"]`.
    pub protocol_id: Protocol,
    /// Wallet action labels. Default: `["brc29"]`.
    pub labels: Vec<String>,
    /// Wallet action description. Default: `"BRC-29 payment"`.
    pub description: String,
    /// Output description for the payment output. Default: `"Payment for remittance invoice"`.
    pub output_description: String,
    /// Nonce provider used inside `build_settlement`. Default: `DefaultNonceProvider`.
    pub nonce_provider: Arc<dyn NonceProvider>,
    /// Locking script provider used inside `build_settlement`. Default: `DefaultLockingScriptProvider`.
    pub locking_script_provider: Arc<dyn LockingScriptProvider>,
    /// Fee charged on refunds, in satoshis. TS default: 1000.
    pub refund_fee_satoshis: u64,
    /// Minimum refund amount in satoshis. TS default: 1000.
    pub min_refund_satoshis: u64,
    /// How the wallet internalizes the payment. TS default: "wallet payment".
    pub internalize_protocol: InternalizeProtocol,
}

impl Default for Brc29RemittanceModuleConfig {
    fn default() -> Self {
        Self {
            protocol_id: Protocol {
                security_level: 2,
                protocol: "3241645161d8".to_string(),
            },
            labels: vec!["brc29".to_string()],
            description: "BRC-29 payment".to_string(),
            output_description: "Payment for remittance invoice".to_string(),
            nonce_provider: Arc::new(DefaultNonceProvider),
            locking_script_provider: Arc::new(DefaultLockingScriptProvider),
            refund_fee_satoshis: 1000,
            min_refund_satoshis: 1000,
            internalize_protocol: InternalizeProtocol::WalletPayment,
        }
    }
}

// ---------------------------------------------------------------------------
// Module struct (BRC29-01)
// ---------------------------------------------------------------------------

/// BRC-29 remittance module implementing P2PKH payments with key derivation.
///
/// Providers (`nonce_provider`, `locking_script_provider`) live inside the config,
/// matching the TS pattern where providers are constructor options. Inject via
/// `Brc29RemittanceModuleConfig` fields before calling `Brc29RemittanceModule::new`.
pub struct Brc29RemittanceModule {
    config: Brc29RemittanceModuleConfig,
    /// When true, `accept_settlement` unconditionally requires a valid AtomicBEEF
    /// transaction paying the exact derived recipient P2PKH output and forbids
    /// `InternalizeProtocol::BasketInsertion`.
    strict_verification: bool,
}

impl Brc29RemittanceModule {
    /// Create a new BRC-29 module with the given config.
    ///
    /// Note: For production use, prefer [`Brc29RemittanceModule::new_strict`], which
    /// rejects `InternalizeProtocol::BasketInsertion` at construction time and
    /// unconditionally requires full AtomicBEEF + P2PKH output verification on
    /// `accept_settlement`.
    pub fn new(config: Brc29RemittanceModuleConfig) -> Self {
        Self {
            config,
            strict_verification: false,
        }
    }

    /// Create a strict BRC-29 module matching TS `BasicBRC29` security guarantees:
    ///
    /// - Rejects `InternalizeProtocol::BasketInsertion` (which would classify recipient
    ///   funds as custom application outputs unspendable by the automatic BRC-29 signer).
    /// - Unconditionally requires valid AtomicBEEF parsing, recipient P2PKH key derivation
    ///   (`for_self: true`), and output script/amount verification on every `accept_settlement`.
    pub fn new_strict(config: Brc29RemittanceModuleConfig) -> Result<Self, RemittanceError> {
        if config.internalize_protocol == InternalizeProtocol::BasketInsertion {
            return Err(RemittanceError::Protocol(
                "BRC-29 settlements cannot be internalized as basket insertions. \
                 Use wallet payment for spendable wallet balance."
                    .to_string(),
            ));
        }
        Ok(Self {
            config,
            strict_verification: true,
        })
    }
}

/// Returns `true` if `tx` begins with a BEEF or AtomicBEEF 4-byte version prefix.
fn has_beef_magic(tx: &[u8]) -> bool {
    if tx.len() < 4 {
        return false;
    }
    let magic = u32::from_le_bytes([tx[0], tx[1], tx[2], tx[3]]);
    magic == ATOMIC_BEEF || magic == BEEF_V1 || magic == BEEF_V2
}

/// Strictly decode standard RFC-4648 base64 (`[A-Za-z0-9+/=]` with canonical padding).
///
/// Returns `None` if `s` is empty, has non-base64 characters, invalid length, or
/// non-canonical padding bits.
pub fn decode_base64_strict(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(4) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let chunks = bytes.chunks_exact(4);
    let num_chunks = chunks.len();
    for (idx, chunk) in chunks.enumerate() {
        let is_last = idx + 1 == num_chunks;
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return None;
            }
            // Unused low 4 bits of `b` must be zero for canonical base64.
            if (b & 0x0f) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return None;
            }
            let c = val(chunk[2])?;
            // Unused low 2 bits of `c` must be zero for canonical base64.
            if (c & 0x03) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = val(chunk[2])?;
            let d = val(chunk[3])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Some(out)
}

/// Decode a BRC-29 derivation prefix or suffix string into raw bytes for `Payment`.
///
/// BRC-29 derivation nonces (from `create_nonce`) are standard base64 strings, while
/// `Payment.{derivation_prefix, derivation_suffix}` stores raw `Vec<u8>` that is
/// base64-encoded on JSON serialization. Decoding valid canonical base64 here
/// prevents double-base64 corruption on the wire.
///
/// For non-base64 legacy test strings (e.g. `"prefix-abc"`), falls back to UTF-8 bytes.
pub fn decode_derivation_bytes(s: &str) -> Vec<u8> {
    decode_base64_strict(s).unwrap_or_else(|| s.as_bytes().to_vec())
}

/// Parse an AtomicBEEF / BEEF transaction and verify that `outputs[output_index]`
/// pays `expected_satoshis` to `expected_locking_script_hex`.
pub fn validate_settlement_output(
    tx_bytes: &[u8],
    output_index: u32,
    expected_satoshis: u64,
    expected_locking_script_hex: &str,
) -> Result<(), String> {
    if tx_bytes.is_empty() || tx_bytes.len() > MAX_SETTLEMENT_TRANSACTION_BYTES {
        return Err("BRC-29 settlement transaction must be a bounded non-empty byte array".into());
    }
    let beef = Beef::from_binary_strict(tx_bytes)
        .map_err(|e| format!("invalid settlement BEEF transaction: {e}"))?;
    let tx = beef
        .into_transaction()
        .map_err(|e| format!("failed to extract subject transaction from BEEF: {e}"))?;
    let output = tx.outputs.get(output_index as usize).ok_or_else(|| {
        format!(
            "settlement output index {} out of bounds (tx has {} outputs)",
            output_index,
            tx.outputs.len()
        )
    })?;
    if output.satoshis != Some(expected_satoshis) {
        return Err(format!(
            "settlement output satoshis mismatch: expected {}, got {:?}",
            expected_satoshis, output.satoshis
        ));
    }
    let actual_script_hex = output.locking_script.to_hex();
    if !actual_script_hex.eq_ignore_ascii_case(expected_locking_script_hex) {
        return Err(
            "settlement output locking script does not pay the derived recipient P2PKH script"
                .into(),
        );
    }
    Ok(())
}

/// Verify that a built transaction contains the expected payment output at `output_index`
/// (or uniquely across all outputs if `requested_index` is `None`).
fn find_and_verify_bound_output(
    tx_bytes: &[u8],
    expected_satoshis: u64,
    expected_locking_script_hex: &str,
    requested_index: Option<u32>,
) -> Result<u32, String> {
    if tx_bytes.is_empty() || tx_bytes.len() > MAX_SETTLEMENT_TRANSACTION_BYTES {
        return Err("wallet payment transaction exceeds the remittance transport limit".into());
    }
    let beef = Beef::from_binary_strict(tx_bytes)
        .map_err(|e| format!("invalid wallet BEEF transaction: {e}"))?;
    let tx = beef
        .into_transaction()
        .map_err(|e| format!("failed to extract subject transaction from BEEF: {e}"))?;
    let matches: Vec<u32> = tx
        .outputs
        .iter()
        .enumerate()
        .filter(|(_, out)| {
            out.satoshis == Some(expected_satoshis)
                && out
                    .locking_script
                    .to_hex()
                    .eq_ignore_ascii_case(expected_locking_script_hex)
        })
        .map(|(i, _)| i as u32)
        .collect();
    if matches.len() != 1 {
        return Err("wallet transaction must contain exactly one requested payment output".into());
    }
    let idx = matches[0];
    if let Some(req) = requested_index {
        if req != idx {
            return Err(format!(
                "wallet payment output index mismatch: requested {}, found {}",
                req, idx
            ));
        }
    }
    Ok(idx)
}

#[async_trait]
impl RemittanceModule for Brc29RemittanceModule {
    type OptionTerms = Brc29OptionTerms;
    type SettlementArtifact = Brc29SettlementArtifact;
    type ReceiptData = Brc29ReceiptData;

    fn id(&self) -> &str {
        "brc29.p2pkh"
    }

    fn name(&self) -> &str {
        "BSV (BRC-29 derived P2PKH)"
    }

    fn allow_unsolicited_settlements(&self) -> bool {
        true
    }

    fn supports_create_option(&self) -> bool {
        // The TS SDK BasicBRC29 does NOT implement createOption.
        false
    }

    async fn create_option(
        &self,
        _thread_id: &str,
        _invoice: &Invoice,
        _ctx: &ModuleContext,
    ) -> Result<Brc29OptionTerms, RemittanceError> {
        Err(RemittanceError::Protocol(
            "BRC-29 module does not support create_option".into(),
        ))
    }

    async fn build_settlement(
        &self,
        thread_id: &str,
        _invoice: Option<&Invoice>,
        option: &Brc29OptionTerms,
        note: Option<&str>,
        ctx: &ModuleContext,
    ) -> Result<BuildSettlementResult<Brc29SettlementArtifact>, RemittanceError> {
        // TS buildSettlement wraps everything in try/catch and returns Terminate on any error.
        // Rust: use an inner async closure that returns Result, then map Err to Terminate.
        match self
            .build_settlement_inner(thread_id, option, note, ctx)
            .await
        {
            Ok(result) => Ok(result),
            Err(e) => Ok(BuildSettlementResult::Terminate {
                termination: Termination {
                    code: "brc29.build_failed".to_string(),
                    message: e.to_string(),
                    details: None,
                },
            }),
        }
    }

    async fn accept_settlement(
        &self,
        thread_id: &str,
        invoice: Option<&Invoice>,
        settlement: &Brc29SettlementArtifact,
        sender: &str,
        ctx: &ModuleContext,
    ) -> Result<AcceptSettlementResult<Brc29ReceiptData>, RemittanceError> {
        // Reject BasketInsertion in strict mode (matches TS BasicBRC29 constructor guard).
        if self.strict_verification
            && self.config.internalize_protocol == InternalizeProtocol::BasketInsertion
        {
            return Ok(AcceptSettlementResult::Terminate {
                termination: Termination {
                    code: "brc29.internalize_failed".to_string(),
                    message: "BRC-29 settlements cannot be internalized as basket insertions"
                        .to_string(),
                    details: None,
                },
            });
        }

        // Validate settlement structure & bounds before calling wallet.
        if let Err(msg) = ensure_valid_settlement(settlement) {
            return Ok(AcceptSettlementResult::Terminate {
                termination: Termination {
                    code: "brc29.internalize_failed".to_string(),
                    message: msg,
                    details: None,
                },
            });
        }

        // Parse sender identity key.
        let sender_pk = match PublicKey::from_string(sender) {
            Ok(pk) => pk,
            Err(e) => {
                return Ok(AcceptSettlementResult::Terminate {
                    termination: Termination {
                        code: "brc29.internalize_failed".to_string(),
                        message: format!("invalid sender key: {e}"),
                        details: None,
                    },
                });
            }
        };

        let output_index = settlement.output_index.unwrap_or(0);
        let mut protocol_id = self.config.protocol_id.clone();

        // Validate invoice binding when an invoice is provided (matches TS BasicBRC29.ts:423-435).
        if let Some(inv) = invoice {
            if inv.base.thread_id != thread_id || inv.base.payer != sender {
                return Ok(AcceptSettlementResult::Terminate {
                    termination: Termination {
                        code: "brc29.internalize_failed".to_string(),
                        message: "BRC-29 settlement parties do not match the invoice".to_string(),
                        details: None,
                    },
                });
            }
            if let Some(opt_val) = inv.options.get(self.id()) {
                let inv_opt: Brc29OptionTerms = match serde_json::from_value(opt_val.clone()) {
                    Ok(o) => o,
                    Err(e) => {
                        return Ok(AcceptSettlementResult::Terminate {
                            termination: Termination {
                                code: "brc29.internalize_failed".to_string(),
                                message: format!("invalid invoiced BRC-29 option: {e}"),
                                details: None,
                            },
                        });
                    }
                };
                if let Err(msg) = ensure_valid_option(&inv_opt) {
                    return Ok(AcceptSettlementResult::Terminate {
                        termination: Termination {
                            code: "brc29.internalize_failed".to_string(),
                            message: msg,
                            details: None,
                        },
                    });
                }
                if inv_opt.amount_satoshis != settlement.amount_satoshis
                    || inv_opt.payee != inv.base.payee
                {
                    return Ok(AcceptSettlementResult::Terminate {
                        termination: Termination {
                            code: "brc29.internalize_failed".to_string(),
                            message: "BRC-29 settlement does not satisfy the invoiced option"
                                .to_string(),
                            details: None,
                        },
                    });
                }
                if let Some(inv_proto) = inv_opt.protocol_id {
                    protocol_id = inv_proto;
                }
            }
        }

        // Verify cryptographic recipient key derivation and output script/amount on every
        // real BEEF/AtomicBEEF transaction (and unconditionally in strict mode).
        if self.strict_verification || has_beef_magic(&settlement.transaction) {
            let key_id = format!(
                "{} {}",
                settlement.custom_instructions.derivation_prefix,
                settlement.custom_instructions.derivation_suffix
            );
            let derived = match ctx
                .wallet
                .get_public_key(
                    GetPublicKeyArgs {
                        identity_key: false,
                        protocol_id: Some(protocol_id),
                        key_id: Some(key_id),
                        counterparty: Some(Counterparty {
                            counterparty_type: CounterpartyType::Other,
                            public_key: Some(sender_pk.clone()),
                        }),
                        privileged: false,
                        privileged_reason: None,
                        for_self: Some(true),
                        seek_permission: None,
                    },
                    ctx.originator.as_deref(),
                )
                .await
            {
                Ok(res) => res,
                Err(e) => {
                    return Ok(AcceptSettlementResult::Terminate {
                        termination: Termination {
                            code: "brc29.internalize_failed".to_string(),
                            message: format!("failed to derive recipient key: {e}"),
                            details: None,
                        },
                    });
                }
            };

            let canonical_pk_hex = derived.public_key.to_der_hex();
            let expected_script = match DefaultLockingScriptProvider
                .get_locking_script(&canonical_pk_hex)
                .await
            {
                Ok(s) => s,
                Err(e) => {
                    return Ok(AcceptSettlementResult::Terminate {
                        termination: Termination {
                            code: "brc29.internalize_failed".to_string(),
                            message: e.to_string(),
                            details: None,
                        },
                    });
                }
            };
            if let Ok(provider_script) = self
                .config
                .locking_script_provider
                .get_locking_script(&canonical_pk_hex)
                .await
            {
                if !provider_script.eq_ignore_ascii_case(&expected_script) {
                    return Ok(AcceptSettlementResult::Terminate {
                        termination: Termination {
                            code: "brc29.internalize_failed".to_string(),
                            message:
                                "locking script provider substituted a non-P2PKH recipient script"
                                    .to_string(),
                            details: None,
                        },
                    });
                }
            }

            if let Err(msg) = validate_settlement_output(
                &settlement.transaction,
                output_index,
                settlement.amount_satoshis,
                &expected_script,
            ) {
                return Ok(AcceptSettlementResult::Terminate {
                    termination: Termination {
                        code: "brc29.internalize_failed".to_string(),
                        message: msg,
                        details: None,
                    },
                });
            }
        }

        // Decode base64 derivation values into raw bytes so `Payment` does not
        // double-base64-encode them on JSON serialization.
        let derivation_prefix =
            decode_derivation_bytes(&settlement.custom_instructions.derivation_prefix);
        let derivation_suffix =
            decode_derivation_bytes(&settlement.custom_instructions.derivation_suffix);

        // Call internalize_action — catch errors, do NOT propagate via ?
        let internalize_result = ctx
            .wallet
            .internalize_action(
                InternalizeActionArgs {
                    tx: settlement.transaction.clone(),
                    description: "BRC-29 payment received".to_string(),
                    labels: Some(self.config.labels.clone()),
                    seek_permission: BooleanDefaultTrue(Some(true)),
                    outputs: vec![match self.config.internalize_protocol {
                        InternalizeProtocol::WalletPayment => InternalizeOutput::WalletPayment {
                            output_index,
                            payment: Payment {
                                derivation_prefix,
                                derivation_suffix,
                                sender_identity_key: sender_pk,
                            },
                        },
                        InternalizeProtocol::BasketInsertion => {
                            InternalizeOutput::BasketInsertion {
                                output_index,
                                insertion: BasketInsertion {
                                    basket: "brc29".to_string(),
                                    custom_instructions: Some(format!(
                                        "prefix={},suffix={}",
                                        settlement.custom_instructions.derivation_prefix,
                                        settlement.custom_instructions.derivation_suffix,
                                    )),
                                    tags: vec![],
                                },
                            }
                        }
                    }],
                },
                ctx.originator.as_deref(),
            )
            .await;

        match internalize_result {
            Ok(result) => Ok(AcceptSettlementResult::Accept {
                receipt_data: Some(Brc29ReceiptData {
                    internalize_result: Some(
                        serde_json::to_value(&result).unwrap_or(serde_json::Value::Null),
                    ),
                    rejected_reason: None,
                    refund: None,
                }),
            }),
            Err(e) => Ok(AcceptSettlementResult::Terminate {
                termination: Termination {
                    code: "brc29.internalize_failed".to_string(),
                    message: e.to_string(),
                    details: None,
                },
            }),
        }
    }

    async fn process_receipt(
        &self,
        _thread_id: &str,
        _invoice: Option<&Invoice>,
        _receipt_data: &Brc29ReceiptData,
        _sender: &str,
        _ctx: &ModuleContext,
    ) -> Result<(), RemittanceError> {
        // TS BasicBRC29 does not implement processReceipt — no-op.
        Ok(())
    }

    async fn process_termination(
        &self,
        _thread_id: &str,
        _invoice: Option<&Invoice>,
        _settlement: Option<&Settlement>,
        _termination: &Termination,
        _sender: &str,
        _ctx: &ModuleContext,
    ) -> Result<(), RemittanceError> {
        // TS BasicBRC29 does not implement processTermination — no-op.
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// build_settlement_inner — inner implementation called by the trait method
// ---------------------------------------------------------------------------

impl Brc29RemittanceModule {
    /// Inner implementation of build_settlement. Returns Err on any failure;
    /// the caller maps Err to Terminate with code "brc29.build_failed".
    async fn build_settlement_inner(
        &self,
        thread_id: &str,
        option: &Brc29OptionTerms,
        note: Option<&str>,
        ctx: &ModuleContext,
    ) -> Result<BuildSettlementResult<Brc29SettlementArtifact>, RemittanceError> {
        // Step 1: Validate option — return Terminate directly (not Err), matches TS behavior
        if let Err(msg) = ensure_valid_option(option) {
            return Ok(BuildSettlementResult::Terminate {
                termination: Termination {
                    code: "brc29.invalid_option".to_string(),
                    message: msg,
                    details: None,
                },
            });
        }

        // Step 2: Create two nonces (one for derivationPrefix, one for derivationSuffix)
        let derivation_prefix = self
            .config
            .nonce_provider
            .create_nonce(&ctx.wallet, ctx.originator.as_deref())
            .await?;
        let derivation_suffix = self
            .config
            .nonce_provider
            .create_nonce(&ctx.wallet, ctx.originator.as_deref())
            .await?;

        // Step 3: Determine protocol_id (option override or config default)
        let protocol_id = option
            .protocol_id
            .clone()
            .unwrap_or_else(|| self.config.protocol_id.clone());

        // Step 4: Derive payee public key and call get_public_key
        let key_id = format!("{} {}", derivation_prefix, derivation_suffix);
        let payee_pk = PublicKey::from_string(&option.payee)
            .map_err(|e| RemittanceError::Protocol(format!("invalid payee key: {e}")))?;
        let pk_result = ctx
            .wallet
            .get_public_key(
                GetPublicKeyArgs {
                    identity_key: false,
                    protocol_id: Some(protocol_id),
                    key_id: Some(key_id),
                    counterparty: Some(Counterparty {
                        counterparty_type: CounterpartyType::Other,
                        public_key: Some(payee_pk),
                    }),
                    privileged: false,
                    privileged_reason: None,
                    for_self: None,
                    seek_permission: None,
                },
                ctx.originator.as_deref(),
            )
            .await?;

        // Step 5: Get locking script hex from provider and decode to bytes
        let script_hex = self
            .config
            .locking_script_provider
            .get_locking_script(&pk_result.public_key.to_der_hex())
            .await?;
        let script_bytes = crate::primitives::utils::from_hex(&script_hex)
            .map_err(|e| RemittanceError::Protocol(format!("invalid locking script hex: {e}")))?;

        // Step 6: Build custom instructions JSON (camelCase, matching TS wire format)
        let custom_json = serde_json::to_string(&CustomInstructionsPayload {
            derivation_prefix: &derivation_prefix,
            derivation_suffix: &derivation_suffix,
            payee: &option.payee,
            thread_id,
            note,
        })
        .map_err(|e| RemittanceError::Protocol(format!("custom instructions JSON error: {e}")))?;

        // Step 7: Resolve description and labels (option overrides config defaults)
        let description = option
            .description
            .clone()
            .unwrap_or_else(|| self.config.description.clone());
        let labels = option
            .labels
            .clone()
            .unwrap_or_else(|| self.config.labels.clone());

        // Step 8: Call create_action with P2PKH output and randomize_outputs=false
        let action_result = ctx
            .wallet
            .create_action(
                CreateActionArgs {
                    description,
                    labels: Some(labels),
                    outputs: Some(vec![CreateActionOutput {
                        locking_script: Some(script_bytes),
                        satoshis: option.amount_satoshis,
                        output_description: self.config.output_description.clone(),
                        basket: None,
                        custom_instructions: Some(custom_json),
                        tags: Some(vec![]),
                    }]),
                    options: Some(CreateActionOptions {
                        randomize_outputs: BooleanDefaultTrue(Some(false)),
                        ..Default::default()
                    }),
                    input_beef: None,
                    inputs: Some(vec![]),
                    lock_time: None,
                    version: None,
                    reference: None,
                },
                ctx.originator.as_deref(),
            )
            .await?;

        // Step 9: Obtain signed transaction bytes. Never ship an unsigned
        // `signable_transaction.tx` — if the wallet deferred signing, verify the
        // bound output (when parseable as BEEF) and finalize via `sign_action`.
        let tx = if let Some(tx) = action_result.tx {
            tx
        } else if let Some(signable) = action_result.signable_transaction {
            if has_beef_magic(&signable.tx) {
                if let Err(msg) = find_and_verify_bound_output(
                    &signable.tx,
                    option.amount_satoshis,
                    &script_hex,
                    option.output_index,
                ) {
                    let _ = ctx
                        .wallet
                        .abort_action(
                            AbortActionArgs {
                                reference: signable.reference,
                            },
                            ctx.originator.as_deref(),
                        )
                        .await;
                    return Ok(BuildSettlementResult::Terminate {
                        termination: Termination {
                            code: "brc29.output_validation_failed".to_string(),
                            message: msg,
                            details: None,
                        },
                    });
                }
            }
            let signed = ctx
                .wallet
                .sign_action(
                    SignActionArgs {
                        spends: HashMap::new(),
                        reference: signable.reference,
                        options: Some(SignActionOptions {
                            accept_delayed_broadcast: BooleanDefaultTrue(Some(true)),
                            ..Default::default()
                        }),
                    },
                    ctx.originator.as_deref(),
                )
                .await?;
            match signed.tx {
                Some(tx) => tx,
                None => {
                    return Ok(BuildSettlementResult::Terminate {
                        termination: Termination {
                            code: "brc29.missing_tx".to_string(),
                            message: "wallet sign_action returned no transaction".to_string(),
                            details: None,
                        },
                    });
                }
            }
        } else {
            return Ok(BuildSettlementResult::Terminate {
                termination: Termination {
                    code: "brc29.missing_tx".to_string(),
                    message: "wallet returned no transaction".to_string(),
                    details: None,
                },
            });
        };

        if !is_atomic_beef(&tx) {
            return Ok(BuildSettlementResult::Terminate {
                termination: Termination {
                    code: "brc29.missing_tx".to_string(),
                    message: "wallet returned empty transaction".to_string(),
                    details: None,
                },
            });
        }
        if tx.len() > MAX_SETTLEMENT_TRANSACTION_BYTES {
            return Ok(BuildSettlementResult::Terminate {
                termination: Termination {
                    code: "brc29.transaction_too_large".to_string(),
                    message: "wallet payment transaction exceeds the remittance transport limit"
                        .to_string(),
                    details: None,
                },
            });
        }

        // Verify bound output index on real BEEF/AtomicBEEF transactions.
        let resolved_output_index = if has_beef_magic(&tx) {
            match find_and_verify_bound_output(
                &tx,
                option.amount_satoshis,
                &script_hex,
                option.output_index,
            ) {
                Ok(idx) => idx,
                Err(msg) => {
                    return Ok(BuildSettlementResult::Terminate {
                        termination: Termination {
                            code: "brc29.output_index_mismatch".to_string(),
                            message: msg,
                            details: None,
                        },
                    });
                }
            }
        } else {
            option.output_index.unwrap_or(0)
        };

        // Step 10: Return settlement artifact
        Ok(BuildSettlementResult::Settle {
            artifact: Brc29SettlementArtifact {
                custom_instructions: Brc29SettlementCustomInstructions {
                    derivation_prefix,
                    derivation_suffix,
                },
                transaction: tx,
                amount_satoshis: option.amount_satoshis,
                output_index: Some(resolved_output_index),
            },
        })
    }
}

// ---------------------------------------------------------------------------
// Validation helpers (BRC29-06) — match TS validation logic
// ---------------------------------------------------------------------------

/// Returns `true` if `tx` is a non-empty byte array where every byte is
/// in the valid range 0-255.
///
/// In Rust, `&[u8]` enforces the 0-255 range by type; this function therefore
/// checks non-emptiness only. This matches the TypeScript SDK `isAtomicBeef`
/// semantics where the TS version also validates each byte is an integer in
/// 0-255, which is trivially true for Rust `u8`.
pub fn is_atomic_beef(tx: &[u8]) -> bool {
    !tx.is_empty()
}

/// Validates a `Brc29OptionTerms` before use in `build_settlement`.
///
/// Mirrors TS validation in `BasicBRC29.buildSettlement` (lines 304-324):
/// - `amountSatoshis` must be a positive integer (> 0)
/// - `payee` must be a non-empty, non-whitespace string
/// - `protocolID`: if provided, the protocol string must be non-empty and non-whitespace
/// - `labels`: if provided, every label must be a non-empty, non-whitespace string
/// - `description`: if provided, must be a non-empty, non-whitespace string
///
/// Note: `outputIndex: Option<u32>` is always >= 0 by the Rust type system — no
/// runtime check is needed, matching the TS `outputIndex >= 0` check trivially.
pub fn ensure_valid_option(option: &Brc29OptionTerms) -> Result<(), String> {
    if option.amount_satoshis == 0 || option.amount_satoshis > MAX_SATOSHIS {
        return Err("BRC-29 option amount must be a positive integer within 21M BSV".into());
    }
    if option.payee.is_empty() || option.payee.trim().is_empty() {
        return Err("BRC-29 option payee is required".into());
    }
    if let Some(pid) = &option.protocol_id {
        if pid.protocol.trim().is_empty() {
            return Err("BRC-29 option protocolID must have a non-empty protocol string".into());
        }
    }
    if let Some(labels) = &option.labels {
        if labels.iter().any(|l| l.trim().is_empty()) {
            return Err("BRC-29 option labels must be a list of non-empty strings".into());
        }
    }
    if let Some(desc) = &option.description {
        if desc.trim().is_empty() {
            return Err("BRC-29 option description must be a non-empty string".into());
        }
    }
    Ok(())
}

/// Validates a `Brc29SettlementArtifact` before use in `accept_settlement`.
///
/// Mirrors TS validation in `BasicBRC29.acceptSettlement`:
/// - `transaction` must be a non-empty byte array bounded by `MAX_SETTLEMENT_TRANSACTION_BYTES`
/// - `derivationPrefix` and `derivationSuffix` must be non-empty, non-whitespace
/// - `amountSatoshis` must be a positive integer (> 0 and <= `MAX_SATOSHIS`)
///
/// outputIndex validation: Rust's `u32` type guarantees non-negative values,
/// matching the TS runtime check for `outputIndex >= 0`. No runtime code needed.
pub fn ensure_valid_settlement(artifact: &Brc29SettlementArtifact) -> Result<(), String> {
    if !is_atomic_beef(&artifact.transaction) {
        return Err("BRC-29 settlement transaction must be a non-empty byte array".into());
    }
    if artifact.transaction.len() > MAX_SETTLEMENT_TRANSACTION_BYTES {
        return Err("BRC-29 settlement transaction exceeds maximum transport size".into());
    }
    if artifact.custom_instructions.derivation_prefix.is_empty()
        || artifact
            .custom_instructions
            .derivation_prefix
            .trim()
            .is_empty()
    {
        return Err("BRC-29 settlement derivation values are required".into());
    }
    if artifact.custom_instructions.derivation_suffix.is_empty()
        || artifact
            .custom_instructions
            .derivation_suffix
            .trim()
            .is_empty()
    {
        return Err("BRC-29 settlement derivation values are required".into());
    }
    if artifact.amount_satoshis == 0 || artifact.amount_satoshis > MAX_SATOSHIS {
        return Err("BRC-29 settlement amount must be a positive integer within 21M BSV".into());
    }
    Ok(())
}
