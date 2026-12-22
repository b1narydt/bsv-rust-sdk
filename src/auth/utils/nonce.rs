//! Nonce creation and verification for the auth protocol.
//!
//! A nonce is 16 random bytes concatenated with their HMAC, then base64-encoded.
//! Verification decodes the nonce, splits at byte 16, and verifies the HMAC.

use crate::auth::error::AuthError;
use crate::auth::types::{NONCE_SECURITY_LEVEL, SERVER_HMAC_PROTOCOL};
use crate::primitives::random::random_bytes;
use crate::wallet::interfaces::{CreateHmacArgs, VerifyHmacArgs, WalletInterface};
use crate::wallet::types::{Counterparty, CounterpartyType, Protocol};

/// Exact decoded byte length of a BRC-103 nonce: 16 random bytes + 32-byte HMAC-SHA256.
const NONCE_BYTES: usize = 48;
/// Exact canonical base64 character length for 48 bytes (48 / 3 * 4 = 64, no padding).
const CANONICAL_NONCE_B64_LEN: usize = 64;

/// Create a new nonce using the wallet's HMAC capability with `CounterpartyType::Self_`.
///
/// Generates 16 random bytes, computes an HMAC over them using the wallet,
/// concatenates random_bytes + hmac, and returns the result as a base64 string.
pub async fn create_nonce<W: WalletInterface + ?Sized>(wallet: &W) -> Result<String, AuthError> {
    create_nonce_for_counterparty(
        wallet,
        Counterparty {
            counterparty_type: CounterpartyType::Self_,
            public_key: None,
        },
    )
    .await
}

/// Create a new nonce using the wallet's HMAC capability for a specific counterparty.
///
/// Matches TS SDK `createNonce(wallet, counterparty)` / Go SDK `CreateNonce`.
pub async fn create_nonce_for_counterparty<W: WalletInterface + ?Sized>(
    wallet: &W,
    counterparty: Counterparty,
) -> Result<String, AuthError> {
    let random = random_bytes(16);
    let key_id = String::from_utf8_lossy(&random).to_string();

    let hmac_result = wallet
        .create_hmac(
            CreateHmacArgs {
                protocol_id: Protocol {
                    security_level: NONCE_SECURITY_LEVEL,
                    protocol: SERVER_HMAC_PROTOCOL.into(),
                },
                key_id,
                counterparty,
                data: random.clone(),
                privileged: false,
                privileged_reason: None,
                seek_permission: None,
            },
            None,
        )
        .await?;

    let mut combined = random;
    combined.extend_from_slice(&hmac_result.hmac);

    Ok(base64_encode(&combined))
}

/// Verify that a nonce was created by this wallet with `CounterpartyType::Self_`.
///
/// Strictly requires canonical RFC 4648 base64 encoding of exactly 48 bytes
/// (16 random bytes + 32-byte HMAC-SHA256), with no whitespace, invalid padding,
/// or non-canonical characters. Malformed or wrong-length nonces return `Ok(false)`.
pub async fn verify_nonce<W: WalletInterface + ?Sized>(
    wallet: &W,
    nonce: &str,
) -> Result<bool, AuthError> {
    verify_nonce_for_counterparty(
        wallet,
        nonce,
        Counterparty {
            counterparty_type: CounterpartyType::Self_,
            public_key: None,
        },
    )
    .await
}

/// Verify that a nonce was created by this wallet for a specific counterparty.
///
/// Matches TS SDK `verifyNonce(nonce, wallet, counterparty)` / Go SDK `VerifyNonce`.
/// Strictly requires canonical RFC 4648 base64 encoding of exactly 48 bytes
/// (16 random bytes + 32-byte HMAC-SHA256). Malformed or wrong-length inputs return `Ok(false)`.
pub async fn verify_nonce_for_counterparty<W: WalletInterface + ?Sized>(
    wallet: &W,
    nonce: &str,
    counterparty: Counterparty,
) -> Result<bool, AuthError> {
    if nonce.len() != CANONICAL_NONCE_B64_LEN {
        return Ok(false);
    }

    let decoded = match base64_decode_strict(nonce) {
        Ok(bytes) if bytes.len() == NONCE_BYTES => bytes,
        _ => return Ok(false),
    };

    // Enforce exact canonical RFC 4648 round-trip.
    if base64_encode(&decoded) != nonce {
        return Ok(false);
    }

    let random = &decoded[..16];
    let hmac_bytes = &decoded[16..];
    let key_id = String::from_utf8_lossy(random).to_string();

    match wallet
        .verify_hmac(
            VerifyHmacArgs {
                protocol_id: Protocol {
                    security_level: NONCE_SECURITY_LEVEL,
                    protocol: SERVER_HMAC_PROTOCOL.into(),
                },
                key_id,
                counterparty,
                data: random.to_vec(),
                hmac: hmac_bytes.to_vec(),
                privileged: false,
                privileged_reason: None,
                seek_permission: None,
            },
            None,
        )
        .await
    {
        Ok(result) => Ok(result.valid),
        Err(crate::wallet::error::WalletError::InvalidHmac) => Ok(false),
        Err(err) => Err(err.into()),
    }
}

// ---------------------------------------------------------------------------
// Base64 helpers (strict RFC 4648 standard alphabet)
// ---------------------------------------------------------------------------

pub(crate) fn base64_encode(data: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < data.len() {
        let a = data[i] as u32;
        let b = if i + 1 < data.len() {
            data[i + 1] as u32
        } else {
            0
        };
        let c = if i + 2 < data.len() {
            data[i + 2] as u32
        } else {
            0
        };
        let n = (a << 16) | (b << 8) | c;
        result.push(CHARS[(n >> 18 & 0x3f) as usize] as char);
        result.push(CHARS[(n >> 12 & 0x3f) as usize] as char);
        if i + 1 < data.len() {
            result.push(CHARS[(n >> 6 & 0x3f) as usize] as char);
        } else {
            result.push('=');
        }
        if i + 2 < data.len() {
            result.push(CHARS[(n & 0x3f) as usize] as char);
        } else {
            result.push('=');
        }
        i += 3;
    }
    result
}

/// Strictly decode standard RFC 4648 base64 (no whitespace, exact multiple of 4,
/// valid padding only in the final quantum, zeroed unused pad bits).
pub(crate) fn base64_decode_strict(s: &str) -> Result<Vec<u8>, AuthError> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err(AuthError::SerializationError(
            "invalid base64 length".into(),
        ));
    }

    let mut result = Vec::with_capacity((bytes.len() / 4) * 3);
    let chunks = bytes.chunks_exact(4);
    let num_chunks = chunks.len();
    for (idx, chunk) in chunks.enumerate() {
        let is_last = idx + 1 == num_chunks;
        let a = b64_val_byte(chunk[0])?;
        let b = b64_val_byte(chunk[1])?;

        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err(AuthError::SerializationError(
                    "invalid base64 padding".into(),
                ));
            }
            if (b & 0x0f) != 0 {
                return Err(AuthError::SerializationError(
                    "non-canonical base64 trailing bits".into(),
                ));
            }
            result.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err(AuthError::SerializationError(
                    "invalid base64 padding".into(),
                ));
            }
            let c = b64_val_byte(chunk[2])?;
            if (c & 0x03) != 0 {
                return Err(AuthError::SerializationError(
                    "non-canonical base64 trailing bits".into(),
                ));
            }
            result.push((a << 2) | (b >> 4));
            result.push((b << 4) | (c >> 2));
        } else {
            let c = b64_val_byte(chunk[2])?;
            let d = b64_val_byte(chunk[3])?;
            result.push((a << 2) | (b >> 4));
            result.push((b << 4) | (c >> 2));
            result.push((c << 6) | d);
        }
    }
    Ok(result)
}

#[cfg(test)]
fn base64_decode(s: &str) -> Result<Vec<u8>, AuthError> {
    base64_decode_strict(s)
}

fn b64_val_byte(b: u8) -> Result<u8, AuthError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(AuthError::SerializationError(format!(
            "invalid base64 byte: 0x{b:02x}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::private_key::PrivateKey;
    use crate::wallet::error::WalletError;
    use crate::wallet::interfaces::*;
    use crate::wallet::ProtoWallet;

    /// Minimal WalletInterface wrapper around ProtoWallet for testing.
    /// Only create_hmac and verify_hmac are implemented; all other methods
    /// panic with unimplemented.
    struct TestWallet {
        inner: ProtoWallet,
    }

    impl TestWallet {
        fn new(pk: PrivateKey) -> Self {
            TestWallet {
                inner: ProtoWallet::new(pk),
            }
        }
    }

    /// Generates an unimplemented stub for a WalletInterface method.
    /// Uses desugared async-trait form so it works inside #[async_trait] impl blocks.
    macro_rules! stub_method {
        ($name:ident, $args:ty, $ret:ty) => {
            fn $name<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _args: $args,
                _originator: Option<&'life1 str>,
            ) -> ::core::pin::Pin<
                Box<
                    dyn ::core::future::Future<Output = Result<$ret, WalletError>>
                        + ::core::marker::Send
                        + 'async_trait,
                >,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    unimplemented!(concat!(stringify!($name), " not needed for nonce tests"))
                })
            }
        };
        ($name:ident, $ret:ty) => {
            fn $name<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _originator: Option<&'life1 str>,
            ) -> ::core::pin::Pin<
                Box<
                    dyn ::core::future::Future<Output = Result<$ret, WalletError>>
                        + ::core::marker::Send
                        + 'async_trait,
                >,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    unimplemented!(concat!(stringify!($name), " not needed for nonce tests"))
                })
            }
        };
    }

    #[async_trait::async_trait]
    impl WalletInterface for TestWallet {
        stub_method!(create_action, CreateActionArgs, CreateActionResult);
        stub_method!(sign_action, SignActionArgs, SignActionResult);
        stub_method!(abort_action, AbortActionArgs, AbortActionResult);
        stub_method!(list_actions, ListActionsArgs, ListActionsResult);
        stub_method!(
            internalize_action,
            InternalizeActionArgs,
            InternalizeActionResult
        );
        stub_method!(list_outputs, ListOutputsArgs, ListOutputsResult);
        stub_method!(
            relinquish_output,
            RelinquishOutputArgs,
            RelinquishOutputResult
        );
        stub_method!(get_public_key, GetPublicKeyArgs, GetPublicKeyResult);
        stub_method!(
            reveal_counterparty_key_linkage,
            RevealCounterpartyKeyLinkageArgs,
            RevealCounterpartyKeyLinkageResult
        );
        stub_method!(
            reveal_specific_key_linkage,
            RevealSpecificKeyLinkageArgs,
            RevealSpecificKeyLinkageResult
        );
        stub_method!(encrypt, EncryptArgs, EncryptResult);
        stub_method!(decrypt, DecryptArgs, DecryptResult);

        async fn create_hmac(
            &self,
            args: CreateHmacArgs,
            _originator: Option<&str>,
        ) -> Result<CreateHmacResult, WalletError> {
            let hmac = self.inner.create_hmac_sync(
                &args.data,
                &args.protocol_id,
                &args.key_id,
                &args.counterparty,
            )?;
            Ok(CreateHmacResult { hmac })
        }

        async fn verify_hmac(
            &self,
            args: VerifyHmacArgs,
            _originator: Option<&str>,
        ) -> Result<VerifyHmacResult, WalletError> {
            let valid = self.inner.verify_hmac_sync(
                &args.data,
                &args.hmac,
                &args.protocol_id,
                &args.key_id,
                &args.counterparty,
            )?;
            Ok(VerifyHmacResult { valid })
        }

        stub_method!(create_signature, CreateSignatureArgs, CreateSignatureResult);
        stub_method!(verify_signature, VerifySignatureArgs, VerifySignatureResult);
        stub_method!(acquire_certificate, AcquireCertificateArgs, Certificate);
        stub_method!(
            list_certificates,
            ListCertificatesArgs,
            ListCertificatesResult
        );
        stub_method!(
            prove_certificate,
            ProveCertificateArgs,
            ProveCertificateResult
        );
        stub_method!(
            relinquish_certificate,
            RelinquishCertificateArgs,
            RelinquishCertificateResult
        );
        stub_method!(
            discover_by_identity_key,
            DiscoverByIdentityKeyArgs,
            DiscoverCertificatesResult
        );
        stub_method!(
            discover_by_attributes,
            DiscoverByAttributesArgs,
            DiscoverCertificatesResult
        );
        stub_method!(is_authenticated, AuthenticatedResult);
        stub_method!(wait_for_authentication, AuthenticatedResult);
        stub_method!(get_height, GetHeightResult);
        stub_method!(get_header_for_height, GetHeaderArgs, GetHeaderResult);
        stub_method!(get_network, GetNetworkResult);
        stub_method!(get_version, GetVersionResult);
    }

    #[tokio::test]
    async fn test_create_and_verify_nonce() {
        let wallet = TestWallet::new(PrivateKey::from_random().unwrap());

        let nonce = create_nonce(&wallet).await.expect("create_nonce failed");
        assert!(!nonce.is_empty(), "nonce should not be empty");

        let valid = verify_nonce(&wallet, &nonce)
            .await
            .expect("verify_nonce failed");
        assert!(valid, "nonce should verify successfully");
    }

    #[tokio::test]
    async fn test_verify_nonce_rejects_tampered() {
        let wallet = TestWallet::new(PrivateKey::from_random().unwrap());

        let nonce = create_nonce(&wallet).await.expect("create_nonce failed");

        // Tamper with the nonce by changing a character
        let mut chars: Vec<char> = nonce.chars().collect();
        if let Some(c) = chars.get_mut(5) {
            *c = if *c == 'A' { 'B' } else { 'A' };
        }
        let tampered: String = chars.into_iter().collect();

        let valid = verify_nonce(&wallet, &tampered).await;
        // An error is also acceptable for tampered input.
        if let Ok(v) = valid {
            assert!(!v, "tampered nonce should not verify");
        }
    }

    #[tokio::test]
    async fn test_verify_nonce_rejects_different_wallet() {
        let wallet1 = TestWallet::new(PrivateKey::from_random().unwrap());
        let wallet2 = TestWallet::new(PrivateKey::from_random().unwrap());

        let nonce = create_nonce(&wallet1).await.expect("create_nonce failed");

        let valid = verify_nonce(&wallet2, &nonce).await;
        // An error is also acceptable.
        if let Ok(v) = valid {
            assert!(!v, "nonce from different wallet should not verify");
        }
    }

    #[test]
    fn test_base64_roundtrip() {
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        let encoded = base64_encode(&data);
        let decoded = base64_decode(&encoded).expect("decode failed");
        assert_eq!(data, decoded);
    }
}
