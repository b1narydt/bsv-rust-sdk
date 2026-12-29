//! RFC 6238 Time-based One-Time Password (TOTP) generation and validation.
//!
//! Mirrors `@bsv/sdk` `totp/totp.ts` with SHA-1, SHA-256, and SHA-512 HMAC
//! support and constant-time passcode comparison.
//!
//! Prefer [`Totp::generate_secure`] and [`Totp::validate_secure`] for new
//! authentication flows (6 zero-padded digits by default). [`Totp::generate`]
//! and [`Totp::validate`] retain the historical TS 2-digit unpadded default
//! for wire compatibility with legacy BSV flows.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::primitives::hash::{sha1_hmac, sha256_hmac, sha512_hmac};

/// Maximum accepted secret byte length (matches TS `MAX_SECRET_BYTES = 1024`).
pub const MAX_SECRET_BYTES: usize = 1024;
/// Maximum OTP digit count (matches TS `MAX_DIGITS = 10`).
pub const MAX_DIGITS: u32 = 10;
/// Maximum TOTP period in seconds (24 hours; matches TS `MAX_PERIOD_SECONDS`).
pub const MAX_PERIOD_SECONDS: u64 = 24 * 60 * 60;
/// Maximum allowed validation skew steps (matches TS `MAX_SKEW = 100`).
pub const MAX_SKEW: u64 = 100;

/// Hash algorithm used for TOTP HMAC computation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TotpAlgorithm {
    /// HMAC-SHA1 (RFC 6238 default).
    #[default]
    Sha1,
    /// HMAC-SHA256.
    Sha256,
    /// HMAC-SHA512.
    Sha512,
}

/// Validation / parameter errors for TOTP operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TotpError {
    /// Secret is empty or exceeds [`MAX_SECRET_BYTES`].
    InvalidSecret(String),
    /// Digit count is outside `1..=MAX_DIGITS`.
    InvalidDigits(u32),
    /// Period is outside `1..=MAX_PERIOD_SECONDS`.
    InvalidPeriod(u64),
    /// Skew exceeds [`MAX_SKEW`].
    InvalidSkew(u64),
}

impl fmt::Display for TotpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TotpError::InvalidSecret(msg) => write!(f, "invalid TOTP secret: {msg}"),
            TotpError::InvalidDigits(d) => {
                write!(f, "invalid TOTP digits {d}: must be in 1..={MAX_DIGITS}")
            }
            TotpError::InvalidPeriod(p) => {
                write!(
                    f,
                    "invalid TOTP period {p}: must be in 1..={MAX_PERIOD_SECONDS}"
                )
            }
            TotpError::InvalidSkew(s) => {
                write!(f, "invalid TOTP skew {s}: must be in 0..={MAX_SKEW}")
            }
        }
    }
}

impl std::error::Error for TotpError {}

/// Options controlling TOTP generation.
#[derive(Debug, Clone, Copy, Default)]
pub struct TotpOptions {
    /// Number of digits in the OTP (`1..=10`). Defaults to `6` for
    /// `generate_secure` and `2` for legacy `generate`.
    pub digits: Option<u32>,
    /// HMAC algorithm (`SHA-1`, `SHA-256`, or `SHA-512`). Defaults to `Sha1`.
    pub algorithm: TotpAlgorithm,
    /// Time step period in seconds (`1..=86400`). Defaults to `30`.
    pub period: Option<u64>,
    /// Unix timestamp in milliseconds. Defaults to current system time.
    pub timestamp_ms: Option<u64>,
}

/// Options controlling TOTP validation.
#[derive(Debug, Clone, Copy, Default)]
pub struct TotpValidateOptions {
    /// Shared TOTP generation options.
    pub options: TotpOptions,
    /// Number of time periods to check before and after the current period (`0..=100`).
    /// Defaults to `1`.
    pub skew: Option<u64>,
}

/// Time-based One-Time Password (RFC 6238) generator and validator.
pub struct Totp;

impl Totp {
    /// Generate a legacy TOTP matching TS `TOTP.generate` (defaults to 2 unpadded digits).
    pub fn generate(secret: &[u8], options: Option<TotpOptions>) -> Result<String, TotpError> {
        validate_secret(secret)?;
        let resolved = resolve_options(options, 2)?;
        let counter = counter_for(resolved.timestamp_ms, resolved.period);
        Ok(generate_hotp(
            secret,
            counter,
            resolved.digits,
            resolved.algorithm,
            false,
        ))
    }

    /// Generate an RFC 6238 zero-padded TOTP matching TS `TOTP.generateSecure`
    /// (defaults to 6 zero-padded digits).
    pub fn generate_secure(
        secret: &[u8],
        options: Option<TotpOptions>,
    ) -> Result<String, TotpError> {
        validate_secret(secret)?;
        let resolved = resolve_options(options, 6)?;
        let counter = counter_for(resolved.timestamp_ms, resolved.period);
        Ok(generate_hotp(
            secret,
            counter,
            resolved.digits,
            resolved.algorithm,
            true,
        ))
    }

    /// Validate a legacy TOTP matching TS `TOTP.validate` (defaults to 2 unpadded digits).
    pub fn validate(
        secret: &[u8],
        passcode: &str,
        options: Option<TotpValidateOptions>,
    ) -> Result<bool, TotpError> {
        Self::validate_inner(secret, passcode, options, 2, false)
    }

    /// Validate an RFC 6238 zero-padded TOTP matching TS `TOTP.validateSecure`
    /// (defaults to 6 zero-padded digits).
    pub fn validate_secure(
        secret: &[u8],
        passcode: &str,
        options: Option<TotpValidateOptions>,
    ) -> Result<bool, TotpError> {
        Self::validate_inner(secret, passcode, options, 6, true)
    }

    fn validate_inner(
        secret: &[u8],
        passcode: &str,
        options: Option<TotpValidateOptions>,
        default_digits: u32,
        zero_pad: bool,
    ) -> Result<bool, TotpError> {
        validate_secret(secret)?;
        let validate_opts = options.unwrap_or_default();
        let resolved = resolve_options(Some(validate_opts.options), default_digits)?;
        let skew = validate_opts.skew.unwrap_or(1);
        if skew > MAX_SKEW {
            return Err(TotpError::InvalidSkew(skew));
        }

        let trimmed = passcode.trim();
        if trimmed.len() != resolved.digits as usize {
            return Ok(false);
        }

        let counter = counter_for(resolved.timestamp_ms, resolved.period);
        let mut matched = false;

        let check = |c: u64| {
            let expected = generate_hotp(secret, c, resolved.digits, resolved.algorithm, zero_pad);
            constant_time_eq(trimmed.as_bytes(), expected.as_bytes())
        };

        if check(counter) {
            matched = true;
        }
        for i in 1..=skew {
            if let Some(c) = counter.checked_add(i) {
                if check(c) {
                    matched = true;
                }
            }
            if let Some(c) = counter.checked_sub(i) {
                if check(c) {
                    matched = true;
                }
            }
        }

        Ok(matched)
    }
}

struct ResolvedTotpOptions {
    digits: u32,
    algorithm: TotpAlgorithm,
    period: u64,
    timestamp_ms: u64,
}

fn validate_secret(secret: &[u8]) -> Result<(), TotpError> {
    if secret.is_empty() {
        return Err(TotpError::InvalidSecret("secret must not be empty".into()));
    }
    if secret.len() > MAX_SECRET_BYTES {
        return Err(TotpError::InvalidSecret(format!(
            "secret length {} exceeds maximum {MAX_SECRET_BYTES}",
            secret.len()
        )));
    }
    Ok(())
}

fn resolve_options(
    options: Option<TotpOptions>,
    default_digits: u32,
) -> Result<ResolvedTotpOptions, TotpError> {
    let opts = options.unwrap_or_default();
    let digits = opts.digits.unwrap_or(default_digits);
    if !(1..=MAX_DIGITS).contains(&digits) {
        return Err(TotpError::InvalidDigits(digits));
    }
    let period = opts.period.unwrap_or(30);
    if !(1..=MAX_PERIOD_SECONDS).contains(&period) {
        return Err(TotpError::InvalidPeriod(period));
    }
    let timestamp_ms = opts.timestamp_ms.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    });
    Ok(ResolvedTotpOptions {
        digits,
        algorithm: opts.algorithm,
        period,
        timestamp_ms,
    })
}

fn counter_for(timestamp_ms: u64, period: u64) -> u64 {
    (timestamp_ms / 1000) / period
}

fn generate_hotp(
    secret: &[u8],
    counter: u64,
    digits: u32,
    algorithm: TotpAlgorithm,
    zero_pad: bool,
) -> String {
    let msg = counter.to_be_bytes();
    let hash: Vec<u8> = match algorithm {
        TotpAlgorithm::Sha1 => sha1_hmac(secret, &msg).to_vec(),
        TotpAlgorithm::Sha256 => sha256_hmac(secret, &msg).to_vec(),
        TotpAlgorithm::Sha512 => sha512_hmac(secret, &msg).to_vec(),
    };
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let binary = ((u32::from(hash[offset] & 0x7f)) << 24)
        | (u32::from(hash[offset + 1]) << 16)
        | (u32::from(hash[offset + 2]) << 8)
        | u32::from(hash[offset + 3]);

    let modulus = 10u64.pow(digits);
    let otp = u64::from(binary) % modulus;
    if zero_pad {
        format!("{otp:0width$}", width = digits as usize)
    } else {
        otp.to_string()
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 Appendix B test vectors (8 digits, period 30s).
    #[test]
    fn test_rfc6238_vectors() {
        let secret_sha1 = b"12345678901234567890";
        let secret_sha256 = b"12345678901234567890123456789012";
        let secret_sha512 = b"1234567890123456789012345678901234567890123456789012345678901234";

        let cases = [
            (59_000u64, "94287082", "46119246", "90693936"),
            (1_111_111_109_000u64, "07081804", "68084774", "25091201"),
            (1_111_111_111_000u64, "14050471", "67062674", "99943326"),
            (1_234_567_890_000u64, "89005924", "91819424", "93441116"),
            (2_000_000_000_000u64, "69279037", "90698825", "38618901"),
            (20_000_000_000_000u64, "65353130", "77737706", "47863826"),
        ];

        for (ts_ms, exp_sha1, exp_sha256, exp_sha512) in cases {
            let otp1 = Totp::generate_secure(
                secret_sha1,
                Some(TotpOptions {
                    digits: Some(8),
                    algorithm: TotpAlgorithm::Sha1,
                    period: Some(30),
                    timestamp_ms: Some(ts_ms),
                }),
            )
            .unwrap();
            assert_eq!(otp1, exp_sha1);

            let otp256 = Totp::generate_secure(
                secret_sha256,
                Some(TotpOptions {
                    digits: Some(8),
                    algorithm: TotpAlgorithm::Sha256,
                    period: Some(30),
                    timestamp_ms: Some(ts_ms),
                }),
            )
            .unwrap();
            assert_eq!(otp256, exp_sha256);

            let otp512 = Totp::generate_secure(
                secret_sha512,
                Some(TotpOptions {
                    digits: Some(8),
                    algorithm: TotpAlgorithm::Sha512,
                    period: Some(30),
                    timestamp_ms: Some(ts_ms),
                }),
            )
            .unwrap();
            assert_eq!(otp512, exp_sha512);
        }
    }

    #[test]
    fn test_validate_secure_with_skew_and_bounds() {
        let secret = b"12345678901234567890";
        let ts_ms = 1_234_567_890_000u64;
        let code = Totp::generate_secure(
            secret,
            Some(TotpOptions {
                timestamp_ms: Some(ts_ms),
                ..Default::default()
            }),
        )
        .unwrap();
        assert_eq!(code.len(), 6);

        assert!(Totp::validate_secure(
            secret,
            &code,
            Some(TotpValidateOptions {
                options: TotpOptions {
                    timestamp_ms: Some(ts_ms + 30_000),
                    ..Default::default()
                },
                skew: Some(1),
            })
        )
        .unwrap());

        assert!(!Totp::validate_secure(
            secret,
            &code,
            Some(TotpValidateOptions {
                options: TotpOptions {
                    timestamp_ms: Some(ts_ms + 30_000),
                    ..Default::default()
                },
                skew: Some(0),
            })
        )
        .unwrap());

        assert!(Totp::generate_secure(b"", None).is_err());
        assert!(Totp::generate_secure(&vec![0u8; MAX_SECRET_BYTES + 1], None).is_err());
        assert!(Totp::generate_secure(
            secret,
            Some(TotpOptions {
                digits: Some(11),
                ..Default::default()
            })
        )
        .is_err());
    }
}
