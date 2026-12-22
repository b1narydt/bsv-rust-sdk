//! CachedKeyDeriver: Wrapper around KeyDeriver with HashMap memoization.
//!
//! Caches derived keys to improve performance for repeated derivations
//! with the same parameters. Uses interior mutability (RwLock) so that
//! derive methods take `&self`, enabling shared ownership via `Arc`
//! without external locking.

use std::collections::HashMap;
use std::sync::RwLock;

use zeroize::Zeroize;

use crate::primitives::private_key::PrivateKey;
use crate::primitives::public_key::PublicKey;
use crate::primitives::symmetric_key::SymmetricKey;
use crate::wallet::error::WalletError;
use crate::wallet::key_deriver::KeyDeriver;
use crate::wallet::types::{Counterparty, CounterpartyType, Protocol};

const DEFAULT_MAX_CACHE_SIZE: usize = 1000;

/// Derivation method discriminator for structured cache keys.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
enum CacheMethod {
    Private,
    Public,
    Symmetric,
}

/// Normalized counterparty discriminator matching [`KeyDeriver`] semantics.
///
/// Crucially, `Self_` and `Anyone` ignore any populated `public_key` field
/// identically to `KeyDeriver::normalize_counterparty`, preventing
/// `{Self_, Some(bob_pk)}` from ever colliding with `{Other, Some(bob_pk)}`.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
enum NormalizedCounterpartyKey {
    Self_,
    Anyone,
    Other([u8; 33]),
}

/// Typed, collision-free cache key immune to delimiter injection (`:` in `key_id`).
#[derive(Eq, PartialEq, Hash)]
struct DeriverCacheKey {
    method: CacheMethod,
    security_level: u8,
    protocol: String,
    key_id: String,
    counterparty: NormalizedCounterpartyKey,
    for_self: bool,
}

/// Cached value stored in the cache. Wraps the three possible derived types.
enum CachedValue {
    Private(PrivateKey),
    Public(PublicKey),
    Symmetric([u8; 32]),
}

impl Zeroize for CachedValue {
    fn zeroize(&mut self) {
        match self {
            CachedValue::Private(pk) => pk.zeroize(),
            CachedValue::Public(_) => {}
            CachedValue::Symmetric(bytes) => bytes.zeroize(),
        }
    }
}

impl Drop for CachedValue {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl std::fmt::Debug for CachedValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CachedValue::Private(_) => f.write_str("CachedValue::Private([REDACTED])"),
            CachedValue::Public(pk) => f.debug_tuple("CachedValue::Public").field(pk).finish(),
            CachedValue::Symmetric(_) => f.write_str("CachedValue::Symmetric([REDACTED])"),
        }
    }
}

/// CachedKeyDeriver wraps a KeyDeriver with a HashMap cache for
/// derived key memoization. Uses interior mutability so all derive
/// methods take `&self`.
pub struct CachedKeyDeriver {
    key_deriver: KeyDeriver,
    cache: RwLock<HashMap<DeriverCacheKey, CachedValue>>,
    max_cache_size: usize,
}

impl Drop for CachedKeyDeriver {
    fn drop(&mut self) {
        if let Ok(cache) = self.cache.get_mut() {
            for val in cache.values_mut() {
                val.zeroize();
            }
            cache.clear();
        }
    }
}

impl std::fmt::Debug for CachedKeyDeriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedKeyDeriver")
            .field("identity_key", &self.key_deriver.identity_key_hex())
            .field("max_cache_size", &self.max_cache_size)
            .finish()
    }
}

impl CachedKeyDeriver {
    /// Create a new CachedKeyDeriver.
    ///
    /// `max_cache_size` defaults to 1000 if None or 0.
    #[must_use]
    pub fn new(private_key: PrivateKey, max_cache_size: Option<usize>) -> Self {
        let size = match max_cache_size {
            Some(s) if s > 0 => s,
            _ => DEFAULT_MAX_CACHE_SIZE,
        };
        CachedKeyDeriver {
            key_deriver: KeyDeriver::new(private_key),
            cache: RwLock::new(HashMap::new()),
            max_cache_size: size,
        }
    }

    /// Returns a reference to the root private key.
    ///
    /// Needed for BRC-29 key derivation and other operations that require
    /// direct access to the root key material.
    #[must_use]
    pub fn root_key(&self) -> &PrivateKey {
        self.key_deriver.root_key()
    }

    /// Returns the identity public key (delegates directly to cached value).
    #[must_use]
    pub fn identity_key(&self) -> PublicKey {
        self.key_deriver.identity_key()
    }

    /// Returns the identity key hex (delegates directly to cached value).
    #[must_use]
    pub fn identity_key_hex(&self) -> String {
        self.key_deriver.identity_key_hex()
    }

    /// Derive a private key with caching.
    pub fn derive_private_key(
        &self,
        protocol: &Protocol,
        key_id: &str,
        counterparty: &Counterparty,
    ) -> Result<PrivateKey, WalletError> {
        let cache_key =
            Self::make_cache_key(CacheMethod::Private, protocol, key_id, counterparty, false)?;

        // Check cache with read lock
        {
            let cache = self.cache.read().unwrap_or_else(|e| e.into_inner());
            if let Some(CachedValue::Private(pk)) = cache.get(&cache_key) {
                return Ok(pk.clone());
            }
        }

        let result = self
            .key_deriver
            .derive_private_key(protocol, key_id, counterparty)?;
        self.cache_set(cache_key, CachedValue::Private(result.clone()));
        Ok(result)
    }

    /// Derive a public key with caching.
    pub fn derive_public_key(
        &self,
        protocol: &Protocol,
        key_id: &str,
        counterparty: &Counterparty,
        for_self: bool,
    ) -> Result<PublicKey, WalletError> {
        let cache_key = Self::make_cache_key(
            CacheMethod::Public,
            protocol,
            key_id,
            counterparty,
            for_self,
        )?;

        // Check cache with read lock
        {
            let cache = self.cache.read().unwrap_or_else(|e| e.into_inner());
            if let Some(CachedValue::Public(pk)) = cache.get(&cache_key) {
                return Ok(pk.clone());
            }
        }

        let result =
            self.key_deriver
                .derive_public_key(protocol, key_id, counterparty, for_self)?;
        self.cache_set(cache_key, CachedValue::Public(result.clone()));
        Ok(result)
    }

    /// Derive a symmetric key with caching.
    pub fn derive_symmetric_key(
        &self,
        protocol: &Protocol,
        key_id: &str,
        counterparty: &Counterparty,
    ) -> Result<SymmetricKey, WalletError> {
        let cache_key = Self::make_cache_key(
            CacheMethod::Symmetric,
            protocol,
            key_id,
            counterparty,
            false,
        )?;

        // Check cache with read lock
        {
            let cache = self.cache.read().unwrap_or_else(|e| e.into_inner());
            if let Some(CachedValue::Symmetric(bytes)) = cache.get(&cache_key) {
                return SymmetricKey::from_bytes(bytes).map_err(WalletError::from);
            }
        }

        let result = self
            .key_deriver
            .derive_symmetric_key(protocol, key_id, counterparty)?;
        let mut bytes_vec = result.to_bytes();
        let bytes: [u8; 32] = bytes_vec.as_slice().try_into().map_err(|_| {
            bytes_vec.zeroize();
            WalletError::Internal("symmetric key was not 32 bytes".to_string())
        })?;
        bytes_vec.zeroize();
        self.cache_set(cache_key, CachedValue::Symmetric(bytes));
        Ok(result)
    }

    /// Reveal the counterparty shared secret as a public key point.
    ///
    /// Delegates uncached: the inner `KeyDeriver` already memoizes the
    /// counterparty ECDH shared secret, and a second cache layer here would
    /// duplicate its eviction policy for no gain.
    pub fn reveal_counterparty_secret(
        &self,
        counterparty: &Counterparty,
    ) -> Result<PublicKey, WalletError> {
        self.key_deriver.reveal_counterparty_secret(counterparty)
    }

    /// Reveal the specific key-association secret (delegates uncached, for the
    /// same reason as `reveal_counterparty_secret`).
    pub fn reveal_specific_secret(
        &self,
        counterparty: &Counterparty,
        protocol: &Protocol,
        key_id: &str,
    ) -> Result<Vec<u8>, WalletError> {
        self.key_deriver
            .reveal_specific_secret(counterparty, protocol, key_id)
    }

    /// Returns the number of entries currently in the cache.
    #[cfg(test)]
    pub(crate) fn cache_len(&self) -> usize {
        self.cache.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Build a validated, structured, collision-free cache key.
    fn make_cache_key(
        method: CacheMethod,
        protocol: &Protocol,
        key_id: &str,
        counterparty: &Counterparty,
        for_self: bool,
    ) -> Result<DeriverCacheKey, WalletError> {
        // Validate protocol & key_id BEFORE consulting or touching the cache.
        let _ = KeyDeriver::compute_invoice_number(protocol, key_id)?;

        // Normalize counterparty identically to KeyDeriver::normalize_counterparty.
        let norm_cp = match counterparty.counterparty_type {
            CounterpartyType::Self_ => NormalizedCounterpartyKey::Self_,
            CounterpartyType::Anyone => NormalizedCounterpartyKey::Anyone,
            CounterpartyType::Other => {
                let pk = counterparty.public_key.as_ref().ok_or_else(|| {
                    WalletError::InvalidParameter(
                        "counterparty public key required for type Other".to_string(),
                    )
                })?;
                NormalizedCounterpartyKey::Other(KeyDeriver::compressed_pubkey_key(pk)?)
            }
            CounterpartyType::Uninitialized => {
                return Err(WalletError::InvalidParameter(
                    "counterparty type is uninitialized".to_string(),
                ));
            }
        };

        Ok(DeriverCacheKey {
            method,
            security_level: protocol.security_level,
            protocol: protocol.protocol.trim().to_lowercase(),
            key_id: key_id.to_string(),
            counterparty: norm_cp,
            for_self,
        })
    }

    /// Insert a value into the cache, zeroizing and clearing all entries if max size exceeded.
    fn cache_set(&self, key: DeriverCacheKey, value: CachedValue) {
        let mut cache = self.cache.write().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= self.max_cache_size {
            for val in cache.values_mut() {
                val.zeroize();
            }
            cache.clear();
        }
        cache.insert(key, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::types::CounterpartyType;

    #[test]
    fn test_cached_matches_uncached() {
        let priv_key = PrivateKey::from_hex("abcd").unwrap();
        let priv_key2 = PrivateKey::from_hex("abcd").unwrap();

        let kd = KeyDeriver::new(priv_key);
        let ckd = CachedKeyDeriver::new(priv_key2, None);

        let protocol = Protocol {
            security_level: 2,
            protocol: "test caching".to_string(),
        };
        let counterparty = Counterparty {
            counterparty_type: CounterpartyType::Self_,
            public_key: None,
        };

        // Private key derivation
        let pk_uncached = kd
            .derive_private_key(&protocol, "1", &counterparty)
            .unwrap();
        let pk_cached = ckd
            .derive_private_key(&protocol, "1", &counterparty)
            .unwrap();
        assert_eq!(pk_uncached.to_hex(), pk_cached.to_hex());

        // Second call should hit cache
        let pk_cached2 = ckd
            .derive_private_key(&protocol, "1", &counterparty)
            .unwrap();
        assert_eq!(pk_uncached.to_hex(), pk_cached2.to_hex());

        // Public key derivation
        let pub_uncached = kd
            .derive_public_key(&protocol, "1", &counterparty, true)
            .unwrap();
        let pub_cached = ckd
            .derive_public_key(&protocol, "1", &counterparty, true)
            .unwrap();
        assert_eq!(pub_uncached.to_der_hex(), pub_cached.to_der_hex());
    }

    #[test]
    fn test_cache_eviction() {
        let priv_key = PrivateKey::from_hex("abcd").unwrap();
        let ckd = CachedKeyDeriver::new(priv_key, Some(2));

        let protocol = Protocol {
            security_level: 0,
            protocol: "evict test".to_string(),
        };
        let counterparty = Counterparty {
            counterparty_type: CounterpartyType::Self_,
            public_key: None,
        };

        // Fill cache to max
        let _ = ckd
            .derive_private_key(&protocol, "1", &counterparty)
            .unwrap();
        let _ = ckd
            .derive_private_key(&protocol, "2", &counterparty)
            .unwrap();
        // This should trigger eviction (clear all) then insert
        let _ = ckd
            .derive_private_key(&protocol, "3", &counterparty)
            .unwrap();
        // Cache should have 1 entry now
        assert_eq!(ckd.cache_len(), 1);
    }

    #[test]
    fn test_identity_key_delegates() {
        let priv_key = PrivateKey::from_hex("ff").unwrap();
        let priv_key2 = PrivateKey::from_hex("ff").unwrap();
        let kd = KeyDeriver::new(priv_key);
        let ckd = CachedKeyDeriver::new(priv_key2, None);
        assert_eq!(kd.identity_key_hex(), ckd.identity_key_hex());
    }

    #[test]
    fn test_root_key_accessor() {
        let priv_key = PrivateKey::from_hex("abcd").unwrap();
        let expected_hex = priv_key.to_hex();
        let ckd = CachedKeyDeriver::new(priv_key, None);
        assert_eq!(ckd.root_key().to_hex(), expected_hex);
    }

    #[test]
    fn test_no_cross_counterparty_cache_poisoning() {
        let alice = PrivateKey::from_hex("1111").unwrap();
        let bob = PrivateKey::from_hex("2222").unwrap();
        let bob_pk = bob.to_public_key();

        let kd = KeyDeriver::new(alice.clone());
        let ckd = CachedKeyDeriver::new(alice, None);

        let protocol = Protocol {
            security_level: 2,
            protocol: "auth session".to_string(),
        };

        // Caller A passes Self_ with a populated public_key (bob_pk).
        let cp_self_with_bob = Counterparty {
            counterparty_type: CounterpartyType::Self_,
            public_key: Some(bob_pk.clone()),
        };
        // Caller B passes Other with bob_pk.
        let cp_other_bob = Counterparty {
            counterparty_type: CounterpartyType::Other,
            public_key: Some(bob_pk.clone()),
        };
        // Caller C passes Anyone with bob_pk.
        let cp_anyone_with_bob = Counterparty {
            counterparty_type: CounterpartyType::Anyone,
            public_key: Some(bob_pk),
        };

        let self_priv = ckd
            .derive_private_key(&protocol, "k1", &cp_self_with_bob)
            .unwrap();
        let other_priv = ckd
            .derive_private_key(&protocol, "k1", &cp_other_bob)
            .unwrap();
        let anyone_priv = ckd
            .derive_private_key(&protocol, "k1", &cp_anyone_with_bob)
            .unwrap();

        assert_eq!(
            self_priv.to_hex(),
            kd.derive_private_key(&protocol, "k1", &cp_self_with_bob)
                .unwrap()
                .to_hex()
        );
        assert_eq!(
            other_priv.to_hex(),
            kd.derive_private_key(&protocol, "k1", &cp_other_bob)
                .unwrap()
                .to_hex()
        );
        assert_eq!(
            anyone_priv.to_hex(),
            kd.derive_private_key(&protocol, "k1", &cp_anyone_with_bob)
                .unwrap()
                .to_hex()
        );
        assert_ne!(self_priv.to_hex(), other_priv.to_hex());
        assert_ne!(anyone_priv.to_hex(), other_priv.to_hex());

        // Same check for symmetric keys and public keys.
        let self_sym = ckd
            .derive_symmetric_key(&protocol, "k1", &cp_self_with_bob)
            .unwrap();
        let other_sym = ckd
            .derive_symmetric_key(&protocol, "k1", &cp_other_bob)
            .unwrap();
        assert_ne!(self_sym.to_bytes(), other_sym.to_bytes());
        assert_eq!(
            other_sym.to_bytes(),
            kd.derive_symmetric_key(&protocol, "k1", &cp_other_bob)
                .unwrap()
                .to_bytes()
        );
    }

    #[test]
    fn test_colon_in_key_id_cannot_collide_cache_entries() {
        let alice = PrivateKey::from_hex("3333").unwrap();
        let bob_pk = PrivateKey::from_hex("4444").unwrap().to_public_key();
        let kd = KeyDeriver::new(alice.clone());
        let ckd = CachedKeyDeriver::new(alice, None);

        let protocol = Protocol {
            security_level: 1,
            protocol: "colon test".to_string(),
        };
        let cp_self = Counterparty {
            counterparty_type: CounterpartyType::Self_,
            public_key: None,
        };
        let cp_other = Counterparty {
            counterparty_type: CounterpartyType::Other,
            public_key: Some(bob_pk.clone()),
        };

        let crafted_key_id = format!("abc:{}:false", bob_pk.to_der_hex());
        let k1 = ckd
            .derive_private_key(&protocol, &crafted_key_id, &cp_self)
            .unwrap();
        let k2 = ckd.derive_private_key(&protocol, "abc", &cp_other).unwrap();

        assert_ne!(k1.to_hex(), k2.to_hex());
        assert_eq!(
            k1.to_hex(),
            kd.derive_private_key(&protocol, &crafted_key_id, &cp_self)
                .unwrap()
                .to_hex()
        );
        assert_eq!(
            k2.to_hex(),
            kd.derive_private_key(&protocol, "abc", &cp_other)
                .unwrap()
                .to_hex()
        );
    }
}
