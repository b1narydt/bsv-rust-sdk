//! BRC-78 Encrypted Message implementation.
//!
//! Translates the TS SDK EncryptedMessage.ts. Provides encrypt/decrypt functions
//! for the BRC-78 message encryption protocol using Type-42 key derivation
//! and AES-GCM symmetric encryption.

use zeroize::Zeroize;

use crate::primitives::private_key::PrivateKey;
use crate::primitives::public_key::PublicKey;
use crate::primitives::random::random_bytes;
use crate::primitives::symmetric_key::SymmetricKey;
use crate::primitives::utils::to_hex;
use crate::services::ServicesError;

/// BRC-78 encrypted message version bytes.
const ENCRYPTED_MESSAGE_VERSION: [u8; 4] = [0x42, 0x42, 0x10, 0x33];

/// Maximum plaintext message size accepted by BRC-78 encryption/decryption (16 MiB),
/// matching BRC-77 [`crate::services::messages::signed_message::MAX_MESSAGE_BYTES`].
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
/// Fixed header overhead: 4 (ver) + 33 (sender) + 33 (recipient) + 32 (keyID).
const HEADER_BYTES: usize = 4 + 33 + 33 + 32;
/// AES-GCM overhead: 32-byte IV + 16-byte authentication tag.
const CIPHERTEXT_OVERHEAD_BYTES: usize = 32 + 16;
/// Maximum total BRC-78 encrypted envelope size.
const MAX_ENCRYPTED_MESSAGE_BYTES: usize =
    HEADER_BYTES + CIPHERTEXT_OVERHEAD_BYTES + MAX_MESSAGE_BYTES;

/// Encrypt a message using the BRC-78 message encryption protocol.
///
/// Binary output format:
/// `[4-byte version][33-byte sender compressed pubkey]`
/// `[33-byte recipient compressed pubkey][32-byte keyID][encrypted data]`
///
/// # Errors
///
/// Returns [`ServicesError::Messages`] if `message.len() > MAX_MESSAGE_BYTES`
/// or if key derivation / encryption fails.
pub fn encrypt(
    message: &[u8],
    sender: &PrivateKey,
    recipient: &PublicKey,
) -> Result<Vec<u8>, ServicesError> {
    if message.len() > MAX_MESSAGE_BYTES {
        return Err(ServicesError::Messages(format!(
            "message length {} exceeds maximum allowed {} bytes",
            message.len(),
            MAX_MESSAGE_BYTES
        )));
    }

    let key_id = random_bytes(32);
    let key_id_base64 = to_base64(&key_id);
    let invoice_number = format!("2-message encryption-{key_id_base64}");

    // Compute the root ECDH shared secret ONCE and reuse its compressed bytes
    // for both Type-42 child derivations (H-9).
    let root_shared = sender
        .derive_shared_secret(recipient)
        .map_err(|e| ServicesError::Messages(format!("root shared secret: {e}")))?;
    let mut root_shared_bytes = root_shared.to_der(true);

    let sender_derived_priv = sender
        .derive_child_with_secret_bytes(&root_shared_bytes, &invoice_number)
        .map_err(|e| ServicesError::Messages(format!("derive sender child: {e}")));
    let recipient_derived_pub = recipient
        .derive_child_with_secret_bytes(&root_shared_bytes, &invoice_number)
        .map_err(|e| ServicesError::Messages(format!("derive recipient child: {e}")));
    root_shared_bytes.zeroize();

    let sender_derived_priv = sender_derived_priv?;
    let recipient_derived_pub = recipient_derived_pub?;

    // Compute shared secret: sender_derived_priv * recipient_derived_pub
    let shared_secret = sender_derived_priv
        .derive_shared_secret(&recipient_derived_pub)
        .map_err(|e| ServicesError::Messages(format!("shared secret: {e}")))?;

    // Derive symmetric key from shared secret (compressed, skip prefix byte).
    let mut shared_compressed = shared_secret.to_der(true);
    let sym_key = SymmetricKey::from_bytes(&shared_compressed[1..])
        .map_err(|e| ServicesError::Messages(format!("symmetric key: {e}")));
    shared_compressed.zeroize();
    let sym_key = sym_key?;

    // Encrypt the message.
    let encrypted = sym_key
        .encrypt(message)
        .map_err(|e| ServicesError::Messages(format!("encrypt: {e}")))?;

    // Assemble output.
    let sender_pubkey = sender.to_public_key().to_der();
    let recipient_pubkey = recipient.to_der();

    let mut result = Vec::with_capacity(HEADER_BYTES + encrypted.len());
    result.extend_from_slice(&ENCRYPTED_MESSAGE_VERSION);
    result.extend_from_slice(&sender_pubkey);
    result.extend_from_slice(&recipient_pubkey);
    result.extend_from_slice(&key_id);
    result.extend_from_slice(&encrypted);

    Ok(result)
}

/// Decrypt a BRC-78 encrypted message.
///
/// Returns `(plaintext, sender_pubkey)` on success.
///
/// # Errors
///
/// Returns [`ServicesError::Messages`] if the envelope is truncated, exceeds
/// `MAX_ENCRYPTED_MESSAGE_BYTES`, has a version/recipient mismatch, or fails
/// AES-GCM authentication.
pub fn decrypt(
    encrypted_message: &[u8],
    recipient: &PrivateKey,
) -> Result<(Vec<u8>, PublicKey), ServicesError> {
    if encrypted_message.len() < HEADER_BYTES {
        return Err(ServicesError::Messages(
            "encrypted message too short".to_string(),
        ));
    }
    if encrypted_message.len() > MAX_ENCRYPTED_MESSAGE_BYTES {
        return Err(ServicesError::Messages(format!(
            "encrypted message length {} exceeds maximum allowed {} bytes",
            encrypted_message.len(),
            MAX_ENCRYPTED_MESSAGE_BYTES
        )));
    }

    // Parse version.
    let version = &encrypted_message[0..4];
    if version != ENCRYPTED_MESSAGE_VERSION {
        return Err(ServicesError::Messages(format!(
            "Message version mismatch: expected {:02x}{:02x}{:02x}{:02x}, received {:02x}{:02x}{:02x}{:02x}",
            ENCRYPTED_MESSAGE_VERSION[0], ENCRYPTED_MESSAGE_VERSION[1],
            ENCRYPTED_MESSAGE_VERSION[2], ENCRYPTED_MESSAGE_VERSION[3],
            version[0], version[1], version[2], version[3]
        )));
    }

    let mut pos = 4;

    // Parse sender public key (33 bytes).
    let sender_pub = PublicKey::from_der_bytes(&encrypted_message[pos..pos + 33])
        .map_err(|e| ServicesError::Messages(format!("invalid sender pubkey: {e}")))?;
    pos += 33;

    // Parse expected recipient public key (33 bytes).
    let expected_recipient_bytes = &encrypted_message[pos..pos + 33];
    pos += 33;

    // Verify recipient matches.
    let actual_recipient_pubkey = recipient.to_public_key();
    let actual_recipient_bytes = actual_recipient_pubkey.to_der();
    if expected_recipient_bytes != actual_recipient_bytes.as_slice() {
        return Err(ServicesError::Messages(format!(
            "Recipient public key mismatch: expected {}, got {}",
            to_hex(expected_recipient_bytes),
            to_hex(&actual_recipient_bytes),
        )));
    }

    // Parse keyID (32 bytes).
    let key_id = &encrypted_message[pos..pos + 32];
    pos += 32;

    // Parse encrypted data (remaining bytes).
    let encrypted_data = &encrypted_message[pos..];

    // Recompute shared secret ONCE and reuse for both Type-42 derivations (H-9).
    let key_id_base64 = to_base64(key_id);
    let invoice_number = format!("2-message encryption-{key_id_base64}");

    let root_shared = recipient
        .derive_shared_secret(&sender_pub)
        .map_err(|e| ServicesError::Messages(format!("root shared secret: {e}")))?;
    let mut root_shared_bytes = root_shared.to_der(true);

    let sender_derived_pub = sender_pub
        .derive_child_with_secret_bytes(&root_shared_bytes, &invoice_number)
        .map_err(|e| ServicesError::Messages(format!("derive sender child pub: {e}")));
    let recipient_derived_priv = recipient
        .derive_child_with_secret_bytes(&root_shared_bytes, &invoice_number)
        .map_err(|e| ServicesError::Messages(format!("derive recipient child priv: {e}")));
    root_shared_bytes.zeroize();

    let sender_derived_pub = sender_derived_pub?;
    let recipient_derived_priv = recipient_derived_priv?;

    // shared_secret = recipient_derived_priv * sender_derived_pub
    let shared_secret = recipient_derived_priv
        .derive_shared_secret(&sender_derived_pub)
        .map_err(|e| ServicesError::Messages(format!("shared secret: {e}")))?;

    let mut shared_compressed = shared_secret.to_der(true);
    let sym_key = SymmetricKey::from_bytes(&shared_compressed[1..])
        .map_err(|e| ServicesError::Messages(format!("symmetric key: {e}")));
    shared_compressed.zeroize();
    let sym_key = sym_key?;

    let plaintext = sym_key
        .decrypt(encrypted_data)
        .map_err(|e| ServicesError::Messages(format!("decrypt: {e}")))?;

    Ok((plaintext, sender_pub))
}

/// Base64 encoder delegating to the canonical RFC 4648 encoder.
fn to_base64(data: &[u8]) -> String {
    crate::auth::utils::nonce::base64_encode(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_round_trip() {
        let sender = PrivateKey::from_hex(
            "e6baf19a8b0f6d2ab882bc22e53ef18587e1b2a35ce998d4dbeb3e5f97647e0e",
        )
        .unwrap();
        let recipient_priv = PrivateKey::from_hex(
            "c8bc2c2575f2cf350b5aa0f3497b4e38f70270cd53d23b29da54ea3a685bbf39",
        )
        .unwrap();
        let recipient_pub = recipient_priv.to_public_key();

        let message = b"Hello BRC-78!";
        let encrypted = encrypt(message, &sender, &recipient_pub).unwrap();
        let (decrypted, sender_back) = decrypt(&encrypted, &recipient_priv).unwrap();

        assert_eq!(decrypted, message);
        let expected_sender = sender.to_public_key();
        assert_eq!(sender_back.to_der(), expected_sender.to_der());
    }

    #[test]
    fn test_decrypt_wrong_recipient_fails() {
        let sender = PrivateKey::from_hex(
            "e6baf19a8b0f6d2ab882bc22e53ef18587e1b2a35ce998d4dbeb3e5f97647e0e",
        )
        .unwrap();
        let recipient_priv = PrivateKey::from_hex(
            "c8bc2c2575f2cf350b5aa0f3497b4e38f70270cd53d23b29da54ea3a685bbf39",
        )
        .unwrap();
        let wrong_recipient = PrivateKey::from_hex("1").unwrap();
        let recipient_pub = recipient_priv.to_public_key();

        let message = b"Secret!";
        let encrypted = encrypt(message, &sender, &recipient_pub).unwrap();

        let result = decrypt(&encrypted, &wrong_recipient);
        assert!(result.is_err());
    }

    #[test]
    fn test_decrypt_rejects_tampered_ciphertext() {
        let sender = PrivateKey::from_hex(
            "e6baf19a8b0f6d2ab882bc22e53ef18587e1b2a35ce998d4dbeb3e5f97647e0e",
        )
        .unwrap();
        let recipient_priv = PrivateKey::from_hex(
            "c8bc2c2575f2cf350b5aa0f3497b4e38f70270cd53d23b29da54ea3a685bbf39",
        )
        .unwrap();
        let recipient_pub = recipient_priv.to_public_key();

        let message = b"Tamper test";
        let mut encrypted = encrypt(message, &sender, &recipient_pub).unwrap();

        // Tamper with a ciphertext byte (after header).
        if encrypted.len() > 110 {
            encrypted[110] ^= 0xff;
        }

        let result = decrypt(&encrypted, &recipient_priv);
        assert!(result.is_err());
    }

    #[test]
    fn test_encrypted_message_format() {
        let sender = PrivateKey::from_hex("1").unwrap();
        let recipient_priv = PrivateKey::from_hex("2").unwrap();
        let recipient_pub = recipient_priv.to_public_key();

        let message = b"test";
        let encrypted = encrypt(message, &sender, &recipient_pub).unwrap();

        // Version (4) + sender (33) + recipient (33) + keyID (32) + encrypted data
        assert!(encrypted.len() >= 4 + 33 + 33 + 32);
        assert_eq!(&encrypted[0..4], &ENCRYPTED_MESSAGE_VERSION);
    }
}
