//! Error types for the auth module.

use thiserror::Error;

/// Unified error type for all authentication operations.
#[derive(Debug, Error)]
pub enum AuthError {
    /// Session not found for the given identity key.
    #[error("session not found: {0}")]
    SessionNotFound(String),

    /// Peer is not authenticated.
    #[error("not authenticated: {0}")]
    NotAuthenticated(String),

    /// Authentication handshake failed.
    #[error("authentication failed: {0}")]
    AuthFailed(String),

    /// Received an invalid or malformed message.
    #[error("invalid message: {0}")]
    InvalidMessage(String),

    /// Signature verification failed.
    #[error("invalid signature: {0}")]
    InvalidSignature(String),

    /// Operation timed out.
    #[error("timeout: {0}")]
    Timeout(String),

    /// Transport is not connected.
    #[error("transport not connected: {0}")]
    TransportNotConnected(String),

    /// Nonce verification failed.
    #[error("invalid nonce: {0}")]
    InvalidNonce(String),

    /// A message replay was detected: this exact `(session, message-nonce)`
    /// pair has already been accepted. Receiver-side anti-replay guard.
    #[error("replay detected: {0}")]
    ReplayDetected(String),

    /// Required certificate is missing.
    #[error("missing certificate: {0}")]
    MissingCertificate(String),

    /// Certificate validation failed.
    #[error("certificate validation error: {0}")]
    CertificateValidation(String),

    /// Certificate admission policy was mutated after a consumer sealed it.
    #[error("certificate admission configuration is sealed")]
    CertificateAdmissionConfigurationSealed,

    /// Certificate admission changed before an expected snapshot could be sealed.
    #[error("certificate admission configuration changed before it could be sealed")]
    CertificateAdmissionConfigurationChanged,

    /// Transport-level error.
    #[error("transport error: {0}")]
    TransportError(String),

    /// Serialization or deserialization error.
    #[error("serialization error: {0}")]
    SerializationError(String),

    /// Error from the wallet layer.
    #[error("wallet error: {0}")]
    Wallet(Box<crate::wallet::WalletError>),

    /// Error from the primitives layer.
    #[error("primitives error: {0}")]
    Primitives(Box<crate::primitives::PrimitivesError>),

    /// Generic payment flow error (bad header, missing tx, etc.).
    #[error("payment flow error: {0}")]
    Payment(String),

    /// Paid request exhausted all retry attempts.
    #[error("paid request failed after {attempts}/{max_attempts} attempts: {message}")]
    PaymentFailed {
        attempts: u32,
        max_attempts: u32,
        message: String,
    },

    /// Structured non-authenticated or non-2xx HTTP status response from the transport layer.
    ///
    /// Preserves the HTTP status code, optional `Retry-After` header, and a bounded
    /// response body preview so downstream clients can handle 401/429/502/503/504
    /// programmatically without parsing error strings.
    #[error("HTTP {status}: {body}")]
    HttpStatus {
        status: u16,
        retry_after: Option<String>,
        body: String,
    },
}

impl From<crate::wallet::WalletError> for AuthError {
    fn from(err: crate::wallet::WalletError) -> Self {
        AuthError::Wallet(Box::new(err))
    }
}

impl From<crate::primitives::PrimitivesError> for AuthError {
    fn from(err: crate::primitives::PrimitivesError) -> Self {
        AuthError::Primitives(Box::new(err))
    }
}
