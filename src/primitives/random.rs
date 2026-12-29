//! Cryptographically secure random byte generation.
//!
//! Uses the `getrandom` crate for OS-provided entropy, which delegates
//! to the appropriate platform-specific CSPRNG (e.g., /dev/urandom on
//! Linux, SecRandomCopyBytes on macOS, BCryptGenRandom on Windows).

use crate::primitives::error::PrimitivesError;

/// Generate `len` cryptographically secure random bytes without panicking.
///
/// Uses the operating system's CSPRNG via the `getrandom` crate.
/// Returns `Ok(Vec::new())` if `len` is 0, or `Err(PrimitivesError::InvalidFormat)`
/// if the OS entropy source fails.
pub fn try_random_bytes(len: usize) -> Result<Vec<u8>, PrimitivesError> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u8; len];
    getrandom::getrandom(&mut buf).map_err(|e| {
        PrimitivesError::InvalidFormat(format!("OS random number generator failed: {e}"))
    })?;
    Ok(buf)
}

/// Generate `len` cryptographically secure random bytes.
///
/// Uses the operating system's CSPRNG via the `getrandom` crate.
/// Returns an empty Vec if `len` is 0.
///
/// Prefer [`try_random_bytes`] in fallible server/relay paths.
///
/// # Panics
///
/// Panics if the OS random number generator fails, which should
/// only happen in extremely unusual circumstances (e.g., very early
/// boot on a system with no entropy sources).
#[must_use]
pub fn random_bytes(len: usize) -> Vec<u8> {
    // SAFETY: OS CSPRNG failure is unrecoverable (no entropy source available)
    try_random_bytes(len).expect("OS random number generator failed")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_random_bytes_correct_length() {
        assert_eq!(random_bytes(0).len(), 0);
        assert_eq!(random_bytes(1).len(), 1);
        assert_eq!(random_bytes(32).len(), 32);
        assert_eq!(random_bytes(64).len(), 64);
        assert_eq!(random_bytes(256).len(), 256);
    }

    #[test]
    fn test_random_bytes_empty() {
        let result = random_bytes(0);
        assert!(result.is_empty());
    }

    #[test]
    fn test_random_bytes_varying_output() {
        // Two consecutive calls should produce different output
        // (probability of collision for 32 bytes is negligible: 2^-256)
        let a = random_bytes(32);
        let b = random_bytes(32);
        assert_ne!(
            a, b,
            "Two random_bytes(32) calls should produce different output"
        );
    }

    #[test]
    fn test_random_bytes_non_zero() {
        // 64 random bytes should not all be zero
        // (probability: 2^-512, effectively impossible)
        let result = random_bytes(64);
        assert!(
            result.iter().any(|&b| b != 0),
            "64 random bytes should not all be zero"
        );
    }

    #[test]
    fn test_random_bytes_distribution() {
        // Generate a large sample and verify it's not degenerate
        // (all same byte value would indicate a broken RNG)
        let result = random_bytes(1024);
        let first = result[0];
        let all_same = result.iter().all(|&b| b == first);
        assert!(
            !all_same,
            "1024 random bytes should not all be the same value"
        );
    }
}
