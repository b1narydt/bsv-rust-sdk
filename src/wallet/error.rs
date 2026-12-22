//! Error types for the wallet module.

use thiserror::Error;

use crate::wallet::interfaces::SendWithResult;

/// Per-transaction status returned inside `WERR_REVIEW_ACTIONS` (code 5).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct ReviewActionResult {
    pub txid: String,
    pub status: String,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub competing_txs: Option<Vec<String>>,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub competing_beef: Option<Vec<u8>>,
}

/// Structured payload for `WERR_REVIEW_ACTIONS` (BRC-100 error code 5).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct ReviewActionsPayload {
    #[cfg_attr(feature = "serde", serde(default))]
    pub review_action_results: Vec<ReviewActionResult>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub send_with_results: Vec<SendWithResult>,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub txid: Option<String>,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub tx: Option<Vec<u8>>,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub no_send_change: Option<Vec<String>>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub message: String,
}

/// Structured payload for `WERR_INSUFFICIENT_FUNDS` (BRC-100 error code 7).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct InsufficientFundsPayload {
    pub total_satoshis_needed: u64,
    pub more_satoshis_needed: u64,
    #[cfg_attr(feature = "serde", serde(default))]
    pub message: String,
}

/// Structured payload for `WERR_INVALID_PARAMETER` (BRC-100 error code 6).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct InvalidParameterPayload {
    pub parameter: String,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub must_be: Option<String>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub message: String,
}

/// Unified error type for all wallet operations.
#[derive(Debug, Error)]
pub enum WalletError {
    /// Protocol-level error with a numeric code and message.
    #[error("protocol error (code {code}): {message}")]
    Protocol { code: u8, message: String },

    /// Invalid parameter supplied to a wallet operation.
    #[error("invalid parameter: {0}")]
    InvalidParameter(String),

    /// Structured invalid-parameter error matching TS SDK `WERR_INVALID_PARAMETER` (code 6).
    #[error("invalid parameter ({}): {}", .0.parameter, .0.message)]
    InvalidParameterDetail(Box<InvalidParameterPayload>),

    /// Requested functionality is not yet implemented.
    #[error("not implemented: {0}")]
    NotImplemented(String),

    /// Internal error wrapping lower-level failures.
    #[error("internal error: {0}")]
    Internal(String),

    /// Insufficient funds for the requested action.
    /// Matches TS SDK `WERR_INSUFFICIENT_FUNDS`.
    #[error("insufficient funds: {0}")]
    InsufficientFunds(String),

    /// Structured insufficient-funds error matching TS SDK `WERR_INSUFFICIENT_FUNDS` (code 7).
    #[error(
        "insufficient funds: need {} more satoshis (total {} needed)",
        .0.more_satoshis_needed,
        .0.total_satoshis_needed
    )]
    InsufficientFundsDetail(Box<InsufficientFundsPayload>),

    /// User must review and approve pending actions.
    /// Matches TS SDK `WERR_REVIEW_ACTIONS`.
    #[error("review actions: {0}")]
    ReviewActions(String),

    /// Structured review-actions error matching TS SDK `WERR_REVIEW_ACTIONS` (code 5).
    #[error("review actions: {}", .0.message)]
    ReviewActionsDetail(Box<ReviewActionsPayload>),

    /// HMAC verification failed.
    /// Matches TS SDK behavior which throws on invalid HMAC rather than returning false.
    #[error("HMAC is not valid")]
    InvalidHmac,

    /// Signature verification failed.
    /// Matches TS SDK behavior which throws on invalid signature rather than returning false.
    #[error("signature is not valid")]
    InvalidSignature,
}

impl WalletError {
    /// BRC-100 numeric error code (matching TS SDK `WERR_*` codes).
    pub fn code(&self) -> u8 {
        match self {
            WalletError::Protocol { code, .. } => *code,
            WalletError::ReviewActions(_) | WalletError::ReviewActionsDetail(_) => 5,
            WalletError::InvalidParameter(_) | WalletError::InvalidParameterDetail(_) => 6,
            WalletError::InsufficientFunds(_) | WalletError::InsufficientFundsDetail(_) => 7,
            WalletError::NotImplemented(_) => 2,
            WalletError::InvalidHmac | WalletError::InvalidSignature => 1,
            WalletError::Internal(_) => 1,
        }
    }

    /// Returns structured `WERR_REVIEW_ACTIONS` payload if present.
    pub fn review_actions(&self) -> Option<&ReviewActionsPayload> {
        match self {
            WalletError::ReviewActionsDetail(p) => Some(p),
            _ => None,
        }
    }

    /// Returns structured `WERR_INSUFFICIENT_FUNDS` payload if present.
    pub fn insufficient_funds(&self) -> Option<&InsufficientFundsPayload> {
        match self {
            WalletError::InsufficientFundsDetail(p) => Some(p),
            _ => None,
        }
    }

    /// Returns structured `WERR_INVALID_PARAMETER` payload if present.
    pub fn invalid_parameter_detail(&self) -> Option<&InvalidParameterPayload> {
        match self {
            WalletError::InvalidParameterDetail(p) => Some(p),
            _ => None,
        }
    }

    /// Parse a BRC-100 HTTPWalletJSON error object (`{ isError: true, code: ..., ... }`).
    #[cfg(feature = "serde")]
    pub fn from_wire_json(value: &serde_json::Value) -> Option<Self> {
        let obj = value.as_object()?;
        if !obj
            .get("isError")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            return None;
        }
        let code_u64 = obj.get("code").and_then(|v| v.as_u64())?;
        let message = obj
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        match code_u64 {
            5 => {
                let review_action_results: Vec<ReviewActionResult> = obj
                    .get("reviewActionResults")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                let send_with_results: Vec<SendWithResult> = obj
                    .get("sendWithResults")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                let txid = obj
                    .get("txid")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let tx = obj
                    .get("tx")
                    .and_then(|v| serde_json::from_value::<Vec<u8>>(v.clone()).ok());
                let no_send_change = obj
                    .get("noSendChange")
                    .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok());
                Some(WalletError::ReviewActionsDetail(Box::new(
                    ReviewActionsPayload {
                        review_action_results,
                        send_with_results,
                        txid,
                        tx,
                        no_send_change,
                        message: if message.is_empty() {
                            "Undelivered or conflicted actions require review".to_string()
                        } else {
                            message
                        },
                    },
                )))
            }
            6 => {
                let parameter = obj
                    .get("parameter")
                    .and_then(|v| v.as_str())
                    .unwrap_or("parameter")
                    .to_string();
                let must_be = obj
                    .get("mustBe")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                Some(WalletError::InvalidParameterDetail(Box::new(
                    InvalidParameterPayload {
                        parameter,
                        must_be,
                        message,
                    },
                )))
            }
            7 => {
                let total_satoshis_needed = obj
                    .get("totalSatoshisNeeded")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let more_satoshis_needed = obj
                    .get("moreSatoshisNeeded")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                Some(WalletError::InsufficientFundsDetail(Box::new(
                    InsufficientFundsPayload {
                        total_satoshis_needed,
                        more_satoshis_needed,
                        message: if message.is_empty() {
                            format!(
                                "Insufficient funds in the available inputs to cover the cost of the required outputs and the transaction fee ({more_satoshis_needed} more satoshis are needed, for a total of {total_satoshis_needed})"
                            )
                        } else {
                            message
                        },
                    },
                )))
            }
            other => {
                let code = u8::try_from(other).unwrap_or(1);
                Some(WalletError::Protocol { code, message })
            }
        }
    }

    /// Serialize this error into the canonical BRC-100 HTTPWalletJSON wire envelope.
    #[cfg(feature = "serde")]
    pub fn to_wire_json(&self) -> serde_json::Value {
        match self {
            WalletError::ReviewActionsDetail(p) => serde_json::json!({
                "isError": true,
                "code": 5,
                "message": p.message,
                "reviewActionResults": p.review_action_results,
                "sendWithResults": p.send_with_results,
                "txid": p.txid,
                "tx": p.tx,
                "noSendChange": p.no_send_change,
            }),
            WalletError::InvalidParameterDetail(p) => serde_json::json!({
                "isError": true,
                "code": 6,
                "parameter": p.parameter,
                "mustBe": p.must_be,
                "message": p.message,
            }),
            WalletError::InsufficientFundsDetail(p) => serde_json::json!({
                "isError": true,
                "code": 7,
                "totalSatoshisNeeded": p.total_satoshis_needed,
                "moreSatoshisNeeded": p.more_satoshis_needed,
                "message": p.message,
            }),
            other => serde_json::json!({
                "isError": true,
                "code": other.code(),
                "message": other.to_string(),
            }),
        }
    }
}

impl From<crate::primitives::PrimitivesError> for WalletError {
    fn from(e: crate::primitives::PrimitivesError) -> Self {
        WalletError::Internal(e.to_string())
    }
}

impl From<crate::script::ScriptError> for WalletError {
    fn from(e: crate::script::ScriptError) -> Self {
        WalletError::Internal(e.to_string())
    }
}

impl From<crate::transaction::TransactionError> for WalletError {
    fn from(e: crate::transaction::TransactionError) -> Self {
        WalletError::Internal(e.to_string())
    }
}

impl From<std::io::Error> for WalletError {
    fn from(e: std::io::Error) -> Self {
        WalletError::Internal(e.to_string())
    }
}
