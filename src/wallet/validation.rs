//! Validation helpers for all wallet method arguments.
//!
//! Each validator returns `Result<(), WalletError>` using
//! `WalletError::InvalidParameter` on bad input.
//! Translated from TS SDK src/wallet/validationHelpers.ts.

use crate::wallet::error::WalletError;
use crate::wallet::interfaces::*;

// ---------------------------------------------------------------------------
// Shared validation helpers
// ---------------------------------------------------------------------------

fn invalid(field: &str, requirement: &str) -> WalletError {
    WalletError::InvalidParameter(format!("{field}: must be {requirement}"))
}

fn validate_string_length(s: &str, name: &str, min: usize, max: usize) -> Result<(), WalletError> {
    let len = s.len();
    if len < min {
        return Err(invalid(name, &format!("at least {min} bytes")));
    }
    if len > max {
        return Err(invalid(name, &format!("no more than {max} bytes")));
    }
    Ok(())
}

fn validate_label(s: &str) -> Result<(), WalletError> {
    validate_string_length(s, "label", 1, 300)
}

fn validate_tag(s: &str) -> Result<(), WalletError> {
    validate_string_length(s, "tag", 1, 300)
}

fn validate_basket(s: &str) -> Result<(), WalletError> {
    validate_basket_name(s)
}

fn validate_description(s: &str, name: &str) -> Result<(), WalletError> {
    validate_string_length(s, name, 5, 2000)
}

fn validate_optional_limit(limit: Option<u32>) -> Result<(), WalletError> {
    if let Some(v) = limit {
        if !(1..=10000).contains(&v) {
            return Err(invalid("limit", "between 1 and 10000"));
        }
    }
    Ok(())
}

/// Normalize an identifier per BRC-100: trim whitespace, lowercase.
/// Matches TS SDK `validateIdentifier` which does `trim().toLowerCase()`.
pub fn normalize_identifier(s: &str) -> String {
    s.trim().to_lowercase()
}

fn validate_protocol_id(protocol: &crate::wallet::types::Protocol) -> Result<(), WalletError> {
    if protocol.security_level > 2 {
        return Err(invalid("protocol_id.security_level", "0, 1, or 2"));
    }
    let normalized = normalize_identifier(&protocol.protocol);
    if normalized.is_empty() {
        return Err(invalid("protocol_id.protocol", "non-empty"));
    }
    validate_string_length(&normalized, "protocol_id.protocol", 1, 400)?;
    // BRC-100: must not contain multiple consecutive spaces
    if normalized.contains("  ") {
        return Err(invalid(
            "protocol_id.protocol",
            "free of consecutive spaces",
        ));
    }
    // BRC-100: must only contain lowercase letters, numbers, and spaces
    if !normalized
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == ' ')
    {
        return Err(invalid(
            "protocol_id.protocol",
            "only lowercase letters, numbers, and spaces",
        ));
    }
    // BRC-100: must not end with "protocol"
    if normalized.ends_with("protocol") {
        return Err(invalid(
            "protocol_id.protocol",
            "not ending with 'protocol'",
        ));
    }
    // The reserved namespace is the standalone token "p" — i.e. a name of the form
    // `p <something>` — NOT every name that happens to begin with the letter p.
    //
    // This used to test `starts_with('p')`, a bare character check, which rejected
    // ordinary names like "payment request auth" and "policy". Nothing else
    // implements that: the reference BRC-43 `KeyDeriver` in the TS SDK validates
    // length, charset, consecutive spaces, and the " protocol" suffix — and has no
    // p-prefix rule at all. So the strict check was not enforcing the spec, it was
    // making this SDK unable to speak the wire everyone else already speaks:
    // `[2, "payment request auth"]` is the protocol the MessageBox payment-request
    // HMAC is bound to, and no Rust client could produce it.
    if normalized == "p" || normalized.starts_with("p ") {
        return Err(invalid(
            "protocol_id.protocol",
            "not in the reserved 'p' namespace (a name of the form `p <...>`)",
        ));
    }
    Ok(())
}

/// Basket names validate to REFERENCE parity (the TS SDK's `validateBasket` →
/// `validateIdentifier(s, 'basket', 1, 300)`): trim, lowercase, 1..=300 bytes —
/// and nothing else.
///
/// Everything this function used to add on top — the `[a-z0-9 ]` charset, the
/// consecutive-space rule, the `basket` suffix, the `admin` prefix, the `p `
/// namespace — exists in NO other implementation's argument validation: the TS
/// SDK accepts `atlas-conformance`, `admin tools` and `my-basket` at this
/// layer, and reserved-name enforcement (admin baskets, special operations)
/// lives in the permission/storage layers that own those reservations. Each
/// extra rule here made this SDK refuse wire traffic every other wallet
/// already speaks — the same defect the `p`-prefix correction above fixed for
/// protocols (rust-mpc#300: `listOutputs {basket: "atlas-conformance"}`
/// answered 400 where the reference answers 200).
///
/// The `default` reservation is kept, but only where it does work: see
/// [`validate_output_basket`]. Naming that basket in a *read* is ordinary and
/// the reference does it — rejecting it here was the same defect as the
/// `atlas-conformance` case above, one site over.
fn validate_basket_name(s: &str) -> Result<(), WalletError> {
    let normalized = normalize_identifier(s);
    validate_string_length(&normalized, "basket", 1, 300)
}

/// Basket name in a position that CLAIMS the basket — a `createAction` output
/// depositing into it. Adds the one local reservation: `default` is the
/// toolbox's own change basket, and an action must not deposit into storage the
/// wallet manages itself.
///
/// Deliberately NOT applied to reads. The reference validator has no `default`
/// rule at any site, and the reference toolbox's own `balanceAndUtxos` is
/// `listOutputs(basket: 'default')` — so rejecting it made the single most
/// ordinary balance query inexpressible from Rust while every other wallet
/// answered it. The reservation exists to stop a deposit, not to make the
/// basket unreadable; this is where the deposit happens.
fn validate_output_basket(s: &str) -> Result<(), WalletError> {
    validate_basket_name(s)?;
    // Toolbox integrity (NOT reference grammar): "default" is the wallet's own
    // change basket; claiming it names storage the wallet manages itself.
    if normalize_identifier(s) == "default" {
        return Err(invalid("basket", "not 'default'"));
    }
    Ok(())
}

fn validate_key_id(key_id: &str) -> Result<(), WalletError> {
    if key_id.is_empty() {
        return Err(invalid("key_id", "non-empty"));
    }
    validate_string_length(key_id, "key_id", 1, 800)
}

fn validate_privileged_reason(
    privileged: bool,
    reason: &Option<String>,
) -> Result<(), WalletError> {
    if privileged {
        if let Some(r) = reason {
            validate_string_length(r, "privileged_reason", 5, 50)?;
        } else {
            return Err(invalid(
                "privileged_reason",
                "provided when privileged is true",
            ));
        }
    }
    Ok(())
}

fn validate_optional_privileged_reason(
    privileged: Option<bool>,
    reason: &Option<String>,
) -> Result<(), WalletError> {
    if privileged.unwrap_or(false) {
        if let Some(r) = reason {
            validate_string_length(r, "privileged_reason", 5, 50)?;
        } else {
            return Err(invalid(
                "privileged_reason",
                "provided when privileged is true",
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Public validation functions -- one per wallet method's args
// ---------------------------------------------------------------------------

/// Validate CreateActionArgs.
pub fn validate_create_action_args(args: &CreateActionArgs) -> Result<(), WalletError> {
    validate_description(&args.description, "description")?;

    for label in args.labels.iter().flatten() {
        validate_label(label)?;
    }

    for output in args.outputs.iter().flatten() {
        if output.locking_script.is_none() && output.output_description.is_empty() {
            return Err(invalid(
                "output",
                "has locking_script or output_description",
            ));
        }
        for tag in output.tags.iter().flatten() {
            validate_tag(tag)?;
        }
        if let Some(ref basket) = output.basket {
            validate_output_basket(basket)?;
        }
    }

    for input in args.inputs.iter().flatten() {
        if input.unlocking_script.is_none() && input.unlocking_script_length.is_none() {
            return Err(invalid(
                "input",
                "has unlocking_script or unlocking_script_length",
            ));
        }
        if let Some(len) = input.unlocking_script_length {
            if len == 0 {
                return Err(invalid("unlocking_script_length", "greater than 0"));
            }
        }
    }

    Ok(())
}

/// Validate SignActionArgs.
pub fn validate_sign_action_args(args: &SignActionArgs) -> Result<(), WalletError> {
    if args.reference.is_empty() {
        return Err(invalid("reference", "non-empty"));
    }
    if args.spends.is_empty() {
        return Err(invalid("spends", "at least one spend"));
    }
    for spend in args.spends.values() {
        if spend.unlocking_script.is_empty() {
            return Err(invalid("unlocking_script", "non-empty"));
        }
    }
    Ok(())
}

/// Validate AbortActionArgs.
pub fn validate_abort_action_args(args: &AbortActionArgs) -> Result<(), WalletError> {
    if args.reference.is_empty() {
        return Err(invalid("reference", "non-empty"));
    }
    Ok(())
}

/// Validate ListActionsArgs.
pub fn validate_list_actions_args(args: &ListActionsArgs) -> Result<(), WalletError> {
    // An empty label list is a meaningful query — "no label constraint" — not a
    // malformed one. The reference maps `(args.labels ?? [])` with no non-empty
    // rule and BRC-100 imposes none; requiring one made "list every action"
    // inexpressible from Rust.
    for label in &args.labels {
        validate_label(label)?;
    }
    validate_optional_limit(args.limit)?;
    Ok(())
}

/// Validate InternalizeActionArgs.
pub fn validate_internalize_action_args(args: &InternalizeActionArgs) -> Result<(), WalletError> {
    if args.tx.is_empty() {
        return Err(invalid("tx", "non-empty"));
    }
    if args.outputs.is_empty() {
        return Err(invalid("outputs", "at least one output"));
    }
    validate_description(&args.description, "description")?;
    for label in args.labels.iter().flatten() {
        validate_label(label)?;
    }
    // InternalizeOutput enum variants guarantee that the correct remittance
    // data is always present -- impossible states are unrepresentable.
    let _ = &args.outputs;
    Ok(())
}

/// Validate ListOutputsArgs.
pub fn validate_list_outputs_args(args: &ListOutputsArgs) -> Result<(), WalletError> {
    validate_basket(&args.basket)?;
    validate_optional_limit(args.limit)?;
    for tag in &args.tags {
        validate_tag(tag)?;
    }
    Ok(())
}

/// Validate RelinquishOutputArgs.
pub fn validate_relinquish_output_args(args: &RelinquishOutputArgs) -> Result<(), WalletError> {
    validate_basket(&args.basket)?;
    if args.output.is_empty() {
        return Err(invalid("output", "non-empty"));
    }
    Ok(())
}

/// Validate GetPublicKeyArgs.
pub fn validate_get_public_key_args(args: &GetPublicKeyArgs) -> Result<(), WalletError> {
    if !args.identity_key {
        if args.protocol_id.is_none() {
            return Err(invalid(
                "protocol_id",
                "provided when identity_key is false",
            ));
        }
        if args.key_id.is_none() {
            return Err(invalid("key_id", "provided when identity_key is false"));
        }
        if let Some(ref p) = args.protocol_id {
            validate_protocol_id(p)?;
        }
        if let Some(ref k) = args.key_id {
            validate_key_id(k)?;
        }
    }
    Ok(())
}

/// Validate EncryptArgs.
pub fn validate_encrypt_args(args: &EncryptArgs) -> Result<(), WalletError> {
    validate_protocol_id(&args.protocol_id)?;
    validate_key_id(&args.key_id)?;
    if args.plaintext.is_empty() {
        return Err(invalid("plaintext", "non-empty"));
    }
    validate_privileged_reason(args.privileged, &args.privileged_reason)?;
    Ok(())
}

/// Validate DecryptArgs.
pub fn validate_decrypt_args(args: &DecryptArgs) -> Result<(), WalletError> {
    validate_protocol_id(&args.protocol_id)?;
    validate_key_id(&args.key_id)?;
    if args.ciphertext.is_empty() {
        return Err(invalid("ciphertext", "non-empty"));
    }
    validate_privileged_reason(args.privileged, &args.privileged_reason)?;
    Ok(())
}

/// Validate CreateHmacArgs.
pub fn validate_create_hmac_args(args: &CreateHmacArgs) -> Result<(), WalletError> {
    validate_protocol_id(&args.protocol_id)?;
    validate_key_id(&args.key_id)?;
    if args.data.is_empty() {
        return Err(invalid("data", "non-empty"));
    }
    validate_privileged_reason(args.privileged, &args.privileged_reason)?;
    Ok(())
}

/// Validate VerifyHmacArgs.
pub fn validate_verify_hmac_args(args: &VerifyHmacArgs) -> Result<(), WalletError> {
    validate_protocol_id(&args.protocol_id)?;
    validate_key_id(&args.key_id)?;
    if args.data.is_empty() {
        return Err(invalid("data", "non-empty"));
    }
    if args.hmac.is_empty() {
        return Err(invalid("hmac", "non-empty"));
    }
    validate_privileged_reason(args.privileged, &args.privileged_reason)?;
    Ok(())
}

/// Validate CreateSignatureArgs.
pub fn validate_create_signature_args(args: &CreateSignatureArgs) -> Result<(), WalletError> {
    validate_protocol_id(&args.protocol_id)?;
    validate_key_id(&args.key_id)?;
    let has_data = args.data.as_ref().is_some_and(|d| !d.is_empty());
    let has_hash = args
        .hash_to_directly_sign
        .as_ref()
        .is_some_and(|h| !h.is_empty());
    if !has_data && !has_hash {
        return Err(invalid(
            "data",
            "provided (either data or hash_to_directly_sign)",
        ));
    }
    if has_hash {
        if let Some(ref h) = args.hash_to_directly_sign {
            if h.len() != 32 {
                return Err(invalid("hash_to_directly_sign", "exactly 32 bytes"));
            }
        }
    }
    validate_privileged_reason(args.privileged, &args.privileged_reason)?;
    Ok(())
}

/// Validate VerifySignatureArgs.
pub fn validate_verify_signature_args(args: &VerifySignatureArgs) -> Result<(), WalletError> {
    validate_protocol_id(&args.protocol_id)?;
    validate_key_id(&args.key_id)?;
    let has_data = args.data.as_ref().is_some_and(|d| !d.is_empty());
    let has_hash = args
        .hash_to_directly_verify
        .as_ref()
        .is_some_and(|h| !h.is_empty());
    if !has_data && !has_hash {
        return Err(invalid(
            "data",
            "provided (either data or hash_to_directly_verify)",
        ));
    }
    if has_hash {
        if let Some(ref h) = args.hash_to_directly_verify {
            if h.len() != 32 {
                return Err(invalid("hash_to_directly_verify", "exactly 32 bytes"));
            }
        }
    }
    if args.signature.is_empty() {
        return Err(invalid("signature", "non-empty"));
    }
    validate_privileged_reason(args.privileged, &args.privileged_reason)?;
    Ok(())
}

/// Validate AcquireCertificateArgs.
pub fn validate_acquire_certificate_args(args: &AcquireCertificateArgs) -> Result<(), WalletError> {
    match args.acquisition_protocol {
        AcquisitionProtocol::Direct => {
            if args.serial_number.is_none() {
                return Err(invalid("serial_number", "provided for direct acquisition"));
            }
            if args.signature.is_none() {
                return Err(invalid("signature", "provided for direct acquisition"));
            }
            if args.revocation_outpoint.is_none() {
                return Err(invalid(
                    "revocation_outpoint",
                    "provided for direct acquisition",
                ));
            }
            if args.keyring_revealer.is_none() {
                return Err(invalid(
                    "keyring_revealer",
                    "provided for direct acquisition",
                ));
            }
            if args.keyring_for_subject.is_none() {
                return Err(invalid(
                    "keyring_for_subject",
                    "provided for direct acquisition",
                ));
            }
        }
        AcquisitionProtocol::Issuance => {
            if args.certifier_url.is_none() {
                return Err(invalid(
                    "certifier_url",
                    "provided for issuance acquisition",
                ));
            }
        }
    }
    validate_privileged_reason(args.privileged, &args.privileged_reason)?;
    // Validate certificate field names
    for field_name in args.fields.keys() {
        validate_string_length(field_name, "field_name", 1, 50)?;
    }
    Ok(())
}

/// Validate ListCertificatesArgs.
pub fn validate_list_certificates_args(args: &ListCertificatesArgs) -> Result<(), WalletError> {
    validate_optional_limit(args.limit)?;
    validate_optional_privileged_reason(args.privileged.0, &args.privileged_reason)?;
    Ok(())
}

/// Validate ProveCertificateArgs, including metadata-only proofs with no revealed fields.
pub fn validate_prove_certificate_args(args: &ProveCertificateArgs) -> Result<(), WalletError> {
    for field in &args.fields_to_reveal {
        validate_string_length(field, "fields_to_reveal entry", 1, 50)?;
    }
    validate_optional_privileged_reason(args.privileged.0, &args.privileged_reason)?;
    Ok(())
}

/// Validate RelinquishCertificateArgs.
pub fn validate_relinquish_certificate_args(
    args: &RelinquishCertificateArgs,
) -> Result<(), WalletError> {
    // cert_type, serial_number, certifier are required typed fields -- presence is enforced by struct.
    let _ = args;
    Ok(())
}

/// Validate DiscoverByIdentityKeyArgs.
pub fn validate_discover_by_identity_key_args(
    args: &DiscoverByIdentityKeyArgs,
) -> Result<(), WalletError> {
    // identity_key is a required typed field.
    let _ = args;
    Ok(())
}

/// Validate DiscoverByAttributesArgs.
pub fn validate_discover_by_attributes_args(
    args: &DiscoverByAttributesArgs,
) -> Result<(), WalletError> {
    if args.attributes.is_empty() {
        return Err(invalid("attributes", "non-empty"));
    }
    Ok(())
}

/// Validate RevealCounterpartyKeyLinkageArgs.
pub fn validate_reveal_counterparty_key_linkage_args(
    args: &RevealCounterpartyKeyLinkageArgs,
) -> Result<(), WalletError> {
    validate_optional_privileged_reason(args.privileged, &args.privileged_reason)?;
    Ok(())
}

/// Validate RevealSpecificKeyLinkageArgs.
pub fn validate_reveal_specific_key_linkage_args(
    args: &RevealSpecificKeyLinkageArgs,
) -> Result<(), WalletError> {
    validate_protocol_id(&args.protocol_id)?;
    validate_key_id(&args.key_id)?;
    validate_optional_privileged_reason(args.privileged, &args.privileged_reason)?;
    Ok(())
}

/// Validate GetHeaderArgs.
pub fn validate_get_header_args(args: &GetHeaderArgs) -> Result<(), WalletError> {
    if args.height == 0 {
        return Err(invalid("height", "greater than 0"));
    }
    Ok(())
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    use indexmap::IndexMap;

    use crate::primitives::private_key::PrivateKey;
    use crate::wallet::types::{
        BooleanDefaultFalse, BooleanDefaultTrue, Counterparty, CounterpartyType, Protocol,
    };

    // ---- the reserved "p" NAMESPACE, not the letter p ----------------------
    //
    // These pin an interop fix. The check here used to be `starts_with('p')` — a
    // bare character test — which rejected ordinary protocol and basket names.
    // Nothing else in the ecosystem implements that: the reference BRC-43
    // KeyDeriver (TS SDK) has no p-prefix rule at all. The practical consequence
    // was that no Rust client could produce `[2, "payment request auth"]`, the
    // protocol the MessageBox payment-request HMAC is bound to — so
    // `request_payment` was unreachable from Rust entirely.
    //
    // If someone "tightens" this back to `starts_with('p')`, these go red.

    fn proto(name: &str) -> Protocol {
        Protocol {
            security_level: 2,
            protocol: name.to_string(),
        }
    }

    /// THE REGRESSION THIS FIX EXISTS FOR: the MessageBox payment-request protocol.
    #[test]
    fn payment_request_auth_is_a_valid_protocol() {
        validate_protocol_id(&proto("payment request auth"))
            .expect("the wire protocol every other SDK speaks must validate here too");
    }

    /// Ordinary names that merely BEGIN with the letter p are fine.
    #[test]
    fn protocol_names_beginning_with_the_letter_p_are_allowed() {
        for name in ["policy", "presign", "payments", "paragon vault"] {
            validate_protocol_id(&proto(name)).unwrap_or_else(|e| {
                panic!("{name:?} must be a valid protocol name, got: {e}");
            });
        }
    }

    /// The reserved namespace is `p` as a STANDALONE token — still rejected.
    #[test]
    fn the_reserved_p_namespace_is_still_rejected() {
        assert!(validate_protocol_id(&proto("p foo")).is_err());
        assert!(validate_protocol_id(&proto("p 1 bar")).is_err());
    }

    /// Basket names are validated to REFERENCE parity: everything the TS SDK's
    /// `validateIdentifier(s, 'basket', 1, 300)` accepts is accepted here —
    /// hyphens included (the rust-mpc#300 conformance basket), short names,
    /// `admin`-prefixed and `p`-namespace names whose reservations belong to
    /// the permission layer, not to argument grammar.
    #[test]
    fn basket_names_validate_to_reference_parity() {
        for name in [
            "payments",
            "presigs",
            "paragon tokens",
            "atlas-conformance",
            "todo tokens",
            "x",
            "p foo",
            "admin tools",
            "my basket",
            "two  spaces",
        ] {
            validate_basket_name(name)
                .unwrap_or_else(|e| panic!("{name:?} must be a valid basket, got: {e}"));
        }
        // The bounds the reference DOES state still hold…
        assert!(validate_basket_name("").is_err(), "1..=300 bytes");
        assert!(validate_basket_name(&"x".repeat(301)).is_err());
        // …and "default" is a READABLE name. The reference toolbox's own
        // balanceAndUtxos is listOutputs(basket: 'default'); rejecting it here
        // made the most ordinary balance query inexpressible from Rust.
        assert!(validate_basket_name("default").is_ok());
        assert!(validate_basket_name("  Default ").is_ok());
        // The reservation survives where it does work — an output CLAIMING the
        // wallet's own change basket — however it is spelled on the wire.
        assert!(validate_output_basket("default").is_err());
        assert!(validate_output_basket("  Default ").is_err());
        // …and a claim on any other basket is still fine, so the reservation
        // did not degrade into rejecting every output basket.
        validate_output_basket("payments").expect("ordinary output basket");
    }

    fn test_pubkey() -> crate::primitives::public_key::PublicKey {
        let pk = PrivateKey::from_bytes(&{
            let mut buf = [0u8; 32];
            buf[31] = 42;
            buf
        })
        .unwrap();
        pk.to_public_key()
    }

    fn test_counterparty() -> Counterparty {
        Counterparty {
            counterparty_type: CounterpartyType::Other,
            public_key: Some(test_pubkey()),
        }
    }

    fn test_protocol() -> Protocol {
        Protocol {
            security_level: 1,
            protocol: "test signing".to_string(),
        }
    }

    // ---- CreateActionArgs ----

    #[test]
    fn test_create_action_valid() {
        let args = CreateActionArgs {
            description: "Valid description text".to_string(),
            input_beef: None,
            inputs: Some(vec![]),
            outputs: Some(vec![]),
            lock_time: None,
            version: None,
            labels: Some(vec![]),
            options: None,
            reference: None,
        };
        assert!(validate_create_action_args(&args).is_ok());
    }

    #[test]
    fn test_create_action_short_description() {
        let args = CreateActionArgs {
            description: "Hi".to_string(),
            input_beef: None,
            inputs: Some(vec![]),
            outputs: Some(vec![]),
            lock_time: None,
            version: None,
            labels: Some(vec![]),
            options: None,
            reference: None,
        };
        assert!(validate_create_action_args(&args).is_err());
    }

    #[test]
    fn test_create_action_label_too_long() {
        let args = CreateActionArgs {
            description: "Valid description text".to_string(),
            input_beef: None,
            inputs: Some(vec![]),
            outputs: Some(vec![]),
            lock_time: None,
            version: None,
            labels: Some(vec!["x".repeat(301)]),
            options: None,
            reference: None,
        };
        assert!(validate_create_action_args(&args).is_err());
    }

    #[test]
    fn test_create_action_input_needs_script_or_length() {
        let args = CreateActionArgs {
            description: "Valid description text".to_string(),
            input_beef: None,
            inputs: Some(vec![CreateActionInput {
                outpoint: "abc.0".to_string(),
                input_description: "test input".to_string(),
                unlocking_script: None,
                unlocking_script_length: None,
                sequence_number: None,
            }]),
            outputs: Some(vec![]),
            lock_time: None,
            version: None,
            labels: Some(vec![]),
            options: None,
            reference: None,
        };
        assert!(validate_create_action_args(&args).is_err());
    }

    // ---- SignActionArgs ----

    #[test]
    fn test_sign_action_valid() {
        let mut spends = HashMap::new();
        spends.insert(
            0,
            SignActionSpend {
                unlocking_script: vec![1, 2, 3],
                sequence_number: None,
            },
        );
        let args = SignActionArgs {
            reference: vec![1, 2, 3],
            spends,
            options: None,
        };
        assert!(validate_sign_action_args(&args).is_ok());
    }

    #[test]
    fn test_sign_action_empty_reference() {
        let mut spends = HashMap::new();
        spends.insert(
            0,
            SignActionSpend {
                unlocking_script: vec![1],
                sequence_number: None,
            },
        );
        let args = SignActionArgs {
            reference: vec![],
            spends,
            options: None,
        };
        assert!(validate_sign_action_args(&args).is_err());
    }

    #[test]
    fn test_sign_action_empty_spends() {
        let args = SignActionArgs {
            reference: vec![1, 2, 3],
            spends: HashMap::new(),
            options: None,
        };
        assert!(validate_sign_action_args(&args).is_err());
    }

    #[test]
    fn test_sign_action_empty_unlocking_script() {
        let mut spends = HashMap::new();
        spends.insert(
            0,
            SignActionSpend {
                unlocking_script: vec![],
                sequence_number: None,
            },
        );
        let args = SignActionArgs {
            reference: vec![1, 2, 3],
            spends,
            options: None,
        };
        assert!(validate_sign_action_args(&args).is_err());
    }

    // ---- AbortActionArgs ----

    #[test]
    fn test_abort_action_valid() {
        let args = AbortActionArgs {
            reference: vec![1, 2, 3],
        };
        assert!(validate_abort_action_args(&args).is_ok());
    }

    #[test]
    fn test_abort_action_empty_reference() {
        let args = AbortActionArgs { reference: vec![] };
        assert!(validate_abort_action_args(&args).is_err());
    }

    // ---- ListActionsArgs ----

    #[test]
    fn test_list_actions_valid() {
        let args = ListActionsArgs {
            labels: vec!["test".to_string()],
            label_query_mode: None,
            include_labels: BooleanDefaultFalse(None),
            include_inputs: BooleanDefaultFalse(None),
            include_input_source_locking_scripts: BooleanDefaultFalse(None),
            include_input_unlocking_scripts: BooleanDefaultFalse(None),
            include_outputs: BooleanDefaultFalse(None),
            include_output_locking_scripts: BooleanDefaultFalse(None),
            limit: Some(10),
            offset: None,
            seek_permission: BooleanDefaultTrue(None),
        };
        assert!(validate_list_actions_args(&args).is_ok());
    }

    #[test]
    /// An empty label list is "no label constraint", the way the reference
    /// reads it — not a malformed query.
    fn test_list_actions_empty_labels_is_an_unconstrained_query() {
        let args = ListActionsArgs {
            labels: vec![],
            label_query_mode: None,
            include_labels: BooleanDefaultFalse(None),
            include_inputs: BooleanDefaultFalse(None),
            include_input_source_locking_scripts: BooleanDefaultFalse(None),
            include_input_unlocking_scripts: BooleanDefaultFalse(None),
            include_outputs: BooleanDefaultFalse(None),
            include_output_locking_scripts: BooleanDefaultFalse(None),
            limit: None,
            offset: None,
            seek_permission: BooleanDefaultTrue(None),
        };
        validate_list_actions_args(&args).expect("empty labels means no constraint");
    }

    #[test]
    fn test_list_actions_limit_too_high() {
        let args = ListActionsArgs {
            labels: vec!["test".to_string()],
            label_query_mode: None,
            include_labels: BooleanDefaultFalse(None),
            include_inputs: BooleanDefaultFalse(None),
            include_input_source_locking_scripts: BooleanDefaultFalse(None),
            include_input_unlocking_scripts: BooleanDefaultFalse(None),
            include_outputs: BooleanDefaultFalse(None),
            include_output_locking_scripts: BooleanDefaultFalse(None),
            limit: Some(10001),
            offset: None,
            seek_permission: BooleanDefaultTrue(None),
        };
        assert!(validate_list_actions_args(&args).is_err());
    }

    #[test]
    fn test_list_actions_limit_zero() {
        let args = ListActionsArgs {
            labels: vec!["test".to_string()],
            label_query_mode: None,
            include_labels: BooleanDefaultFalse(None),
            include_inputs: BooleanDefaultFalse(None),
            include_input_source_locking_scripts: BooleanDefaultFalse(None),
            include_input_unlocking_scripts: BooleanDefaultFalse(None),
            include_outputs: BooleanDefaultFalse(None),
            include_output_locking_scripts: BooleanDefaultFalse(None),
            limit: Some(0),
            offset: None,
            seek_permission: BooleanDefaultTrue(None),
        };
        assert!(validate_list_actions_args(&args).is_err());
    }

    // ---- InternalizeActionArgs ----

    #[test]
    fn test_internalize_action_valid() {
        let args = InternalizeActionArgs {
            tx: vec![1, 2, 3],
            description: "Valid description text".to_string(),
            labels: Some(vec![]),
            seek_permission: BooleanDefaultTrue(None),
            outputs: vec![InternalizeOutput::BasketInsertion {
                output_index: 0,
                insertion: BasketInsertion {
                    basket: "test-basket".to_string(),
                    custom_instructions: None,
                    tags: vec![],
                },
            }],
        };
        assert!(validate_internalize_action_args(&args).is_ok());
    }

    #[test]
    fn test_internalize_action_empty_tx() {
        let args = InternalizeActionArgs {
            tx: vec![],
            description: "Valid description text".to_string(),
            labels: Some(vec![]),
            seek_permission: BooleanDefaultTrue(None),
            outputs: vec![InternalizeOutput::BasketInsertion {
                output_index: 0,
                insertion: BasketInsertion {
                    basket: "test".to_string(),
                    custom_instructions: None,
                    tags: vec![],
                },
            }],
        };
        assert!(validate_internalize_action_args(&args).is_err());
    }

    #[test]
    fn test_internalize_action_empty_outputs() {
        let args = InternalizeActionArgs {
            tx: vec![1, 2, 3],
            description: "Valid description text".to_string(),
            labels: Some(vec![]),
            seek_permission: BooleanDefaultTrue(None),
            outputs: vec![],
        };
        assert!(validate_internalize_action_args(&args).is_err());
    }

    // ---- ListOutputsArgs ----

    #[test]
    fn test_list_outputs_valid() {
        let args = ListOutputsArgs {
            basket: "token store".to_string(),
            tags: vec![],
            tag_query_mode: None,
            include: None,
            include_custom_instructions: BooleanDefaultFalse(None),
            include_tags: BooleanDefaultFalse(None),
            include_labels: BooleanDefaultFalse(None),
            limit: Some(10),
            offset: None,
            seek_permission: BooleanDefaultTrue(None),
        };
        assert!(validate_list_outputs_args(&args).is_ok());
    }

    #[test]
    fn test_list_outputs_empty_basket() {
        let args = ListOutputsArgs {
            basket: "".to_string(),
            tags: vec![],
            tag_query_mode: None,
            include: None,
            include_custom_instructions: BooleanDefaultFalse(None),
            include_tags: BooleanDefaultFalse(None),
            include_labels: BooleanDefaultFalse(None),
            limit: None,
            offset: None,
            seek_permission: BooleanDefaultTrue(None),
        };
        assert!(validate_list_outputs_args(&args).is_err());
    }

    #[test]
    fn test_list_outputs_limit_too_high() {
        let args = ListOutputsArgs {
            basket: "token store".to_string(),
            tags: vec![],
            tag_query_mode: None,
            include: None,
            include_custom_instructions: BooleanDefaultFalse(None),
            include_tags: BooleanDefaultFalse(None),
            include_labels: BooleanDefaultFalse(None),
            limit: Some(10001),
            offset: None,
            seek_permission: BooleanDefaultTrue(None),
        };
        assert!(validate_list_outputs_args(&args).is_err());
    }

    // ---- RelinquishOutputArgs ----

    #[test]
    fn test_relinquish_output_valid() {
        let args = RelinquishOutputArgs {
            basket: "token store".to_string(),
            output: "abc123.0".to_string(),
        };
        assert!(validate_relinquish_output_args(&args).is_ok());
    }

    #[test]
    fn test_relinquish_output_empty_basket() {
        let args = RelinquishOutputArgs {
            basket: "".to_string(),
            output: "abc123.0".to_string(),
        };
        assert!(validate_relinquish_output_args(&args).is_err());
    }

    #[test]
    fn test_relinquish_output_empty_output() {
        let args = RelinquishOutputArgs {
            basket: "token store".to_string(),
            output: "".to_string(),
        };
        assert!(validate_relinquish_output_args(&args).is_err());
    }

    // ---- GetPublicKeyArgs ----

    #[test]
    fn test_get_public_key_identity() {
        let args = GetPublicKeyArgs {
            identity_key: true,
            protocol_id: None,
            key_id: None,
            counterparty: None,
            privileged: false,
            privileged_reason: None,
            for_self: None,
            seek_permission: None,
        };
        assert!(validate_get_public_key_args(&args).is_ok());
    }

    #[test]
    fn test_get_public_key_derived_valid() {
        let args = GetPublicKeyArgs {
            identity_key: false,
            protocol_id: Some(test_protocol()),
            key_id: Some("my-key".to_string()),
            counterparty: Some(test_counterparty()),
            privileged: false,
            privileged_reason: None,
            for_self: None,
            seek_permission: None,
        };
        assert!(validate_get_public_key_args(&args).is_ok());
    }

    #[test]
    fn test_get_public_key_derived_missing_protocol() {
        let args = GetPublicKeyArgs {
            identity_key: false,
            protocol_id: None,
            key_id: Some("my-key".to_string()),
            counterparty: None,
            privileged: false,
            privileged_reason: None,
            for_self: None,
            seek_permission: None,
        };
        assert!(validate_get_public_key_args(&args).is_err());
    }

    #[test]
    fn test_get_public_key_derived_missing_key_id() {
        let args = GetPublicKeyArgs {
            identity_key: false,
            protocol_id: Some(test_protocol()),
            key_id: None,
            counterparty: None,
            privileged: false,
            privileged_reason: None,
            for_self: None,
            seek_permission: None,
        };
        assert!(validate_get_public_key_args(&args).is_err());
    }

    // ---- EncryptArgs ----

    #[test]
    fn test_encrypt_valid() {
        let args = EncryptArgs {
            protocol_id: test_protocol(),
            key_id: "my-key".to_string(),
            counterparty: test_counterparty(),
            plaintext: vec![1, 2, 3],
            privileged: false,
            privileged_reason: None,
            seek_permission: None,
        };
        assert!(validate_encrypt_args(&args).is_ok());
    }

    #[test]
    fn test_encrypt_empty_plaintext() {
        let args = EncryptArgs {
            protocol_id: test_protocol(),
            key_id: "my-key".to_string(),
            counterparty: test_counterparty(),
            plaintext: vec![],
            privileged: false,
            privileged_reason: None,
            seek_permission: None,
        };
        assert!(validate_encrypt_args(&args).is_err());
    }

    #[test]
    fn test_encrypt_empty_protocol() {
        let args = EncryptArgs {
            protocol_id: Protocol {
                security_level: 1,
                protocol: "".to_string(),
            },
            key_id: "my-key".to_string(),
            counterparty: test_counterparty(),
            plaintext: vec![1, 2, 3],
            privileged: false,
            privileged_reason: None,
            seek_permission: None,
        };
        assert!(validate_encrypt_args(&args).is_err());
    }

    #[test]
    fn test_encrypt_empty_key_id() {
        let args = EncryptArgs {
            protocol_id: test_protocol(),
            key_id: "".to_string(),
            counterparty: test_counterparty(),
            plaintext: vec![1, 2, 3],
            privileged: false,
            privileged_reason: None,
            seek_permission: None,
        };
        assert!(validate_encrypt_args(&args).is_err());
    }

    #[test]
    fn test_encrypt_invalid_security_level() {
        let args = EncryptArgs {
            protocol_id: Protocol {
                security_level: 5,
                protocol: "test".to_string(),
            },
            key_id: "my-key".to_string(),
            counterparty: test_counterparty(),
            plaintext: vec![1, 2, 3],
            privileged: false,
            privileged_reason: None,
            seek_permission: None,
        };
        assert!(validate_encrypt_args(&args).is_err());
    }

    // ---- DecryptArgs ----

    #[test]
    fn test_decrypt_valid() {
        let args = DecryptArgs {
            protocol_id: test_protocol(),
            key_id: "my-key".to_string(),
            counterparty: test_counterparty(),
            ciphertext: vec![1, 2, 3],
            privileged: false,
            privileged_reason: None,
            seek_permission: None,
        };
        assert!(validate_decrypt_args(&args).is_ok());
    }

    #[test]
    fn test_decrypt_empty_ciphertext() {
        let args = DecryptArgs {
            protocol_id: test_protocol(),
            key_id: "my-key".to_string(),
            counterparty: test_counterparty(),
            ciphertext: vec![],
            privileged: false,
            privileged_reason: None,
            seek_permission: None,
        };
        assert!(validate_decrypt_args(&args).is_err());
    }

    // ---- CreateHmacArgs ----

    #[test]
    fn test_create_hmac_valid() {
        let args = CreateHmacArgs {
            protocol_id: test_protocol(),
            key_id: "my-key".to_string(),
            counterparty: test_counterparty(),
            data: vec![1, 2, 3],
            privileged: false,
            privileged_reason: None,
            seek_permission: None,
        };
        assert!(validate_create_hmac_args(&args).is_ok());
    }

    #[test]
    fn test_create_hmac_empty_data() {
        let args = CreateHmacArgs {
            protocol_id: test_protocol(),
            key_id: "my-key".to_string(),
            counterparty: test_counterparty(),
            data: vec![],
            privileged: false,
            privileged_reason: None,
            seek_permission: None,
        };
        assert!(validate_create_hmac_args(&args).is_err());
    }

    // ---- VerifyHmacArgs ----

    #[test]
    fn test_verify_hmac_valid() {
        let args = VerifyHmacArgs {
            protocol_id: test_protocol(),
            key_id: "my-key".to_string(),
            counterparty: test_counterparty(),
            data: vec![1, 2, 3],
            hmac: vec![4, 5, 6],
            privileged: false,
            privileged_reason: None,
            seek_permission: None,
        };
        assert!(validate_verify_hmac_args(&args).is_ok());
    }

    #[test]
    fn test_verify_hmac_empty_hmac() {
        let args = VerifyHmacArgs {
            protocol_id: test_protocol(),
            key_id: "my-key".to_string(),
            counterparty: test_counterparty(),
            data: vec![1, 2, 3],
            hmac: vec![],
            privileged: false,
            privileged_reason: None,
            seek_permission: None,
        };
        assert!(validate_verify_hmac_args(&args).is_err());
    }

    // ---- CreateSignatureArgs ----

    #[test]
    fn test_create_signature_valid() {
        let args = CreateSignatureArgs {
            protocol_id: test_protocol(),
            key_id: "my-key".to_string(),
            counterparty: test_counterparty(),
            data: Some(vec![1, 2, 3]),
            hash_to_directly_sign: None,
            privileged: false,
            privileged_reason: None,
            seek_permission: None,
        };
        assert!(validate_create_signature_args(&args).is_ok());
    }

    #[test]
    fn test_create_signature_empty_data() {
        let args = CreateSignatureArgs {
            protocol_id: test_protocol(),
            key_id: "my-key".to_string(),
            counterparty: test_counterparty(),
            data: Some(vec![]),
            hash_to_directly_sign: None,
            privileged: false,
            privileged_reason: None,
            seek_permission: None,
        };
        assert!(validate_create_signature_args(&args).is_err());
    }

    // ---- VerifySignatureArgs ----

    #[test]
    fn test_verify_signature_valid() {
        let args = VerifySignatureArgs {
            protocol_id: test_protocol(),
            key_id: "my-key".to_string(),
            counterparty: test_counterparty(),
            data: Some(vec![1, 2, 3]),
            hash_to_directly_verify: None,
            signature: vec![4, 5, 6],
            for_self: None,
            privileged: false,
            privileged_reason: None,
            seek_permission: None,
        };
        assert!(validate_verify_signature_args(&args).is_ok());
    }

    #[test]
    fn test_verify_signature_empty_signature() {
        let args = VerifySignatureArgs {
            protocol_id: test_protocol(),
            key_id: "my-key".to_string(),
            counterparty: test_counterparty(),
            data: Some(vec![1, 2, 3]),
            hash_to_directly_verify: None,
            signature: vec![],
            for_self: None,
            privileged: false,
            privileged_reason: None,
            seek_permission: None,
        };
        assert!(validate_verify_signature_args(&args).is_err());
    }

    // ---- AcquireCertificateArgs ----

    #[test]
    fn test_acquire_certificate_direct_valid() {
        let args = AcquireCertificateArgs {
            cert_type: CertificateType([0u8; 32]),
            certifier: test_pubkey(),
            acquisition_protocol: AcquisitionProtocol::Direct,
            fields: IndexMap::new(),
            serial_number: Some(SerialNumber([0u8; 32])),
            revocation_outpoint: Some("abc.0".to_string()),
            signature: Some(vec![1, 2, 3]),
            certifier_url: None,
            keyring_revealer: Some(KeyringRevealer::Certifier),
            keyring_for_subject: Some(IndexMap::new()),
            privileged: false,
            privileged_reason: None,
        };
        assert!(validate_acquire_certificate_args(&args).is_ok());
    }

    #[test]
    fn test_acquire_certificate_direct_missing_serial() {
        let args = AcquireCertificateArgs {
            cert_type: CertificateType([0u8; 32]),
            certifier: test_pubkey(),
            acquisition_protocol: AcquisitionProtocol::Direct,
            fields: IndexMap::new(),
            serial_number: None,
            revocation_outpoint: Some("abc.0".to_string()),
            signature: Some(vec![1, 2, 3]),
            certifier_url: None,
            keyring_revealer: Some(KeyringRevealer::Certifier),
            keyring_for_subject: Some(IndexMap::new()),
            privileged: false,
            privileged_reason: None,
        };
        assert!(validate_acquire_certificate_args(&args).is_err());
    }

    #[test]
    fn test_acquire_certificate_issuance_valid() {
        let args = AcquireCertificateArgs {
            cert_type: CertificateType([0u8; 32]),
            certifier: test_pubkey(),
            acquisition_protocol: AcquisitionProtocol::Issuance,
            fields: IndexMap::new(),
            serial_number: None,
            revocation_outpoint: None,
            signature: None,
            certifier_url: Some("https://example.com".to_string()),
            keyring_revealer: None,
            keyring_for_subject: None,
            privileged: false,
            privileged_reason: None,
        };
        assert!(validate_acquire_certificate_args(&args).is_ok());
    }

    #[test]
    fn test_acquire_certificate_issuance_missing_url() {
        let args = AcquireCertificateArgs {
            cert_type: CertificateType([0u8; 32]),
            certifier: test_pubkey(),
            acquisition_protocol: AcquisitionProtocol::Issuance,
            fields: IndexMap::new(),
            serial_number: None,
            revocation_outpoint: None,
            signature: None,
            certifier_url: None,
            keyring_revealer: None,
            keyring_for_subject: None,
            privileged: false,
            privileged_reason: None,
        };
        assert!(validate_acquire_certificate_args(&args).is_err());
    }

    // ---- ListCertificatesArgs ----

    #[test]
    fn test_list_certificates_valid() {
        let args = ListCertificatesArgs {
            certifiers: vec![],
            types: vec![],
            limit: Some(10),
            offset: None,
            privileged: BooleanDefaultFalse(None),
            privileged_reason: None,
            partial: None,
        };
        assert!(validate_list_certificates_args(&args).is_ok());
    }

    #[test]
    fn test_list_certificates_limit_too_high() {
        let args = ListCertificatesArgs {
            certifiers: vec![],
            types: vec![],
            limit: Some(10001),
            offset: None,
            privileged: BooleanDefaultFalse(None),
            privileged_reason: None,
            partial: None,
        };
        assert!(validate_list_certificates_args(&args).is_err());
    }

    // ---- ProveCertificateArgs ----

    #[test]
    fn test_prove_certificate_valid() {
        let args = ProveCertificateArgs {
            certificate: Certificate {
                cert_type: CertificateType([0u8; 32]),
                serial_number: SerialNumber([0u8; 32]),
                subject: test_pubkey(),
                certifier: test_pubkey(),
                revocation_outpoint: None,
                fields: None,
                signature: None,
            }
            .into(),
            fields_to_reveal: vec!["name".to_string()],
            verifier: test_pubkey(),
            privileged: BooleanDefaultFalse(None),
            privileged_reason: None,
        };
        assert!(validate_prove_certificate_args(&args).is_ok());
    }

    #[test]
    fn test_prove_certificate_empty_fields() {
        let mut args = ProveCertificateArgs {
            certificate: Certificate {
                cert_type: CertificateType([0u8; 32]),
                serial_number: SerialNumber([0u8; 32]),
                subject: test_pubkey(),
                certifier: test_pubkey(),
                revocation_outpoint: None,
                fields: None,
                signature: None,
            }
            .into(),
            fields_to_reveal: vec![],
            verifier: test_pubkey(),
            privileged: BooleanDefaultFalse(None),
            privileged_reason: None,
        };
        assert!(validate_prove_certificate_args(&args).is_ok());
        args.fields_to_reveal = vec![String::new()];
        assert!(validate_prove_certificate_args(&args).is_err());
        args.fields_to_reveal = vec!["x".repeat(51)];
        assert!(validate_prove_certificate_args(&args).is_err());
        args.fields_to_reveal.clear();
        args.privileged = BooleanDefaultFalse(Some(true));
        assert!(validate_prove_certificate_args(&args).is_err());
        args.privileged_reason = Some("Read certificate metadata".to_string());
        assert!(validate_prove_certificate_args(&args).is_ok());
    }

    // ---- RelinquishCertificateArgs ----

    #[test]
    fn test_relinquish_certificate_valid() {
        let args = RelinquishCertificateArgs {
            cert_type: CertificateType([0u8; 32]),
            serial_number: SerialNumber([0u8; 32]),
            certifier: test_pubkey(),
        };
        assert!(validate_relinquish_certificate_args(&args).is_ok());
    }

    // ---- DiscoverByIdentityKeyArgs ----

    #[test]
    fn test_discover_by_identity_key_valid() {
        let args = DiscoverByIdentityKeyArgs {
            identity_key: test_pubkey(),
            limit: None,
            offset: None,
            seek_permission: None,
        };
        assert!(validate_discover_by_identity_key_args(&args).is_ok());
    }

    // ---- DiscoverByAttributesArgs ----

    #[test]
    fn test_discover_by_attributes_valid() {
        let mut attrs = HashMap::new();
        attrs.insert("name".to_string(), "Alice".to_string());
        let args = DiscoverByAttributesArgs {
            attributes: attrs.into_iter().collect(),
            limit: None,
            offset: None,
            seek_permission: None,
        };
        assert!(validate_discover_by_attributes_args(&args).is_ok());
    }

    #[test]
    fn test_discover_by_attributes_empty() {
        let args = DiscoverByAttributesArgs {
            attributes: IndexMap::new(),
            limit: None,
            offset: None,
            seek_permission: None,
        };
        assert!(validate_discover_by_attributes_args(&args).is_err());
    }

    // ---- RevealCounterpartyKeyLinkageArgs ----

    #[test]
    fn test_reveal_counterparty_key_linkage_valid() {
        let args = RevealCounterpartyKeyLinkageArgs {
            counterparty: test_pubkey(),
            verifier: test_pubkey(),
            privileged: None,
            privileged_reason: None,
        };
        assert!(validate_reveal_counterparty_key_linkage_args(&args).is_ok());
    }

    // ---- RevealSpecificKeyLinkageArgs ----

    #[test]
    fn test_reveal_specific_key_linkage_valid() {
        let args = RevealSpecificKeyLinkageArgs {
            counterparty: test_counterparty(),
            verifier: test_pubkey(),
            protocol_id: test_protocol(),
            key_id: "my-key".to_string(),
            privileged: None,
            privileged_reason: None,
        };
        assert!(validate_reveal_specific_key_linkage_args(&args).is_ok());
    }

    #[test]
    fn test_reveal_specific_key_linkage_empty_key_id() {
        let args = RevealSpecificKeyLinkageArgs {
            counterparty: test_counterparty(),
            verifier: test_pubkey(),
            protocol_id: test_protocol(),
            key_id: "".to_string(),
            privileged: None,
            privileged_reason: None,
        };
        assert!(validate_reveal_specific_key_linkage_args(&args).is_err());
    }

    // ---- GetHeaderArgs ----

    #[test]
    fn test_get_header_valid() {
        let args = GetHeaderArgs { height: 100 };
        assert!(validate_get_header_args(&args).is_ok());
    }

    #[test]
    fn test_get_header_zero_height() {
        let args = GetHeaderArgs { height: 0 };
        assert!(validate_get_header_args(&args).is_err());
    }

    // ---- Privileged reason validation ----

    #[test]
    fn test_privileged_without_reason() {
        let args = EncryptArgs {
            protocol_id: test_protocol(),
            key_id: "my-key".to_string(),
            counterparty: test_counterparty(),
            plaintext: vec![1, 2, 3],
            privileged: true,
            privileged_reason: None,
            seek_permission: None,
        };
        assert!(validate_encrypt_args(&args).is_err());
    }

    #[test]
    fn test_privileged_with_short_reason() {
        let args = EncryptArgs {
            protocol_id: test_protocol(),
            key_id: "my-key".to_string(),
            counterparty: test_counterparty(),
            plaintext: vec![1, 2, 3],
            privileged: true,
            privileged_reason: Some("ab".to_string()),
            seek_permission: None,
        };
        assert!(validate_encrypt_args(&args).is_err());
    }

    #[test]
    fn test_privileged_with_valid_reason() {
        let args = EncryptArgs {
            protocol_id: test_protocol(),
            key_id: "my-key".to_string(),
            counterparty: test_counterparty(),
            plaintext: vec![1, 2, 3],
            privileged: true,
            privileged_reason: Some("Admin access required".to_string()),
            seek_permission: None,
        };
        assert!(validate_encrypt_args(&args).is_ok());
    }
}
