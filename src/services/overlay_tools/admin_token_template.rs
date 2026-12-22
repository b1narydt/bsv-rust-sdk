//! OverlayAdminTokenTemplate for SHIP/SLAP advertisement tokens.
//!
//! Translates the TS SDK OverlayAdminTokenTemplate.ts. Encodes and decodes
//! PushDrop-based tokens that advertise overlay service endpoints.

use crate::script::locking_script::LockingScript;
use crate::script::templates::push_drop::{LockPosition, PushDrop};
use crate::services::ServicesError;
use crate::wallet::interfaces::{GetPublicKeyArgs, WalletInterface};
use crate::wallet::types::{Counterparty, CounterpartyType, Protocol};

/// Decoded SHIP or SLAP advertisement token.
#[derive(Debug, Clone, PartialEq)]
pub struct OverlayAdminTokenTemplate {
    /// Protocol type: "SHIP" or "SLAP".
    pub protocol: String,
    /// Hex-encoded identity public key.
    pub identity_key: String,
    /// Domain URL where the service is hosted.
    pub domain: String,
    /// Topic (for SHIP) or service (for SLAP) name.
    pub topic_or_service: String,
}

impl OverlayAdminTokenTemplate {
    /// Create a new admin token template.
    pub fn new(
        protocol: &str,
        identity_key: &str,
        domain: &str,
        topic_or_service: &str,
    ) -> Result<Self, ServicesError> {
        if protocol != "SHIP" && protocol != "SLAP" {
            return Err(ServicesError::Overlay(format!(
                "Invalid protocol: {} (expected SHIP or SLAP)",
                protocol
            )));
        }
        Ok(OverlayAdminTokenTemplate {
            protocol: protocol.to_string(),
            identity_key: identity_key.to_string(),
            domain: domain.to_string(),
            topic_or_service: topic_or_service.to_string(),
        })
    }

    /// The canonical BRC-43 protocol ID an advertisement is signed under, per TS
    /// `OverlayAdminTokenTemplate.ts`.
    fn advertisement_protocol(protocol: &str) -> Protocol {
        Protocol {
            security_level: 2,
            protocol: if protocol == "SHIP" {
                "service host interconnect".to_string()
            } else {
                "service lookup availability".to_string()
            },
        }
    }

    /// Legacy title-case protocol ID used by older SHIP/SLAP advertisements.
    fn legacy_advertisement_protocol(protocol: &str) -> Protocol {
        Protocol {
            security_level: 2,
            protocol: if protocol == "SHIP" {
                "Service Host Interconnect".to_string()
            } else {
                "Service Lookup Availability".to_string()
            },
        }
    }

    /// Mint a SHIP/SLAP advertisement locking script compatible with legacy
    /// `@bsv/sdk 2.0.13` (`CounterpartyType::Self_`, title-case protocol).
    ///
    /// For publicly verifiable canonical advertisements matching latest TS
    /// `OverlayAdminTokenTemplate.lock()`, prefer [`Self::lock_canonical`].
    pub async fn lock<W: WalletInterface + ?Sized>(
        wallet: &W,
        originator: Option<String>,
        protocol: &str,
        domain: &str,
        topic_or_service: &str,
    ) -> Result<LockingScript, ServicesError> {
        if protocol != "SHIP" && protocol != "SLAP" {
            return Err(ServicesError::Overlay(format!(
                "Invalid protocol: {protocol} (expected SHIP or SLAP)"
            )));
        }

        let identity = wallet
            .get_public_key(
                GetPublicKeyArgs {
                    identity_key: true,
                    protocol_id: None,
                    key_id: None,
                    counterparty: None,
                    privileged: false,
                    privileged_reason: None,
                    for_self: None,
                    seek_permission: None,
                },
                originator.as_deref(),
            )
            .await
            .map_err(|e| ServicesError::Overlay(format!("getPublicKey(identityKey): {e}")))?;

        let fields = OverlayAdminTokenTemplate {
            protocol: protocol.to_string(),
            identity_key: hex_encode(&identity.public_key.to_der()),
            domain: domain.to_string(),
            topic_or_service: topic_or_service.to_string(),
        }
        .encode_fields();

        PushDrop::new(wallet, originator)
            .lock(
                fields,
                Self::legacy_advertisement_protocol(protocol),
                "1",
                Counterparty {
                    counterparty_type: CounterpartyType::Self_,
                    public_key: None,
                },
                false,
                true,
                LockPosition::Before,
            )
            .await
            .map_err(|e| ServicesError::Overlay(format!("PushDrop lock failed: {e}")))
    }

    /// Mint a canonical, publicly verifiable SHIP/SLAP advertisement locking script.
    ///
    /// Port of latest TS `OverlayAdminTokenTemplate.lock`: locks under lowercase
    /// protocol `[2, "service host interconnect" | "service lookup availability"]`,
    /// keyID `"1"`, counterparty `anyone`, `for_self = true`, `include_signature = true`,
    /// so anyone can authenticate authorship against the advertised `identity_key`
    /// via [`Self::decode_and_verify`].
    pub async fn lock_canonical<W: WalletInterface + ?Sized>(
        wallet: &W,
        originator: Option<String>,
        protocol: &str,
        domain: &str,
        topic_or_service: &str,
        allow_http: bool,
    ) -> Result<LockingScript, ServicesError> {
        if protocol != "SHIP" && protocol != "SLAP" {
            return Err(ServicesError::Overlay(format!(
                "Invalid protocol: {protocol} (expected SHIP or SLAP)"
            )));
        }
        validate_overlay_host_url(domain, allow_http)?;

        let identity = wallet
            .get_public_key(
                GetPublicKeyArgs {
                    identity_key: true,
                    protocol_id: None,
                    key_id: None,
                    counterparty: None,
                    privileged: false,
                    privileged_reason: None,
                    for_self: None,
                    seek_permission: None,
                },
                originator.as_deref(),
            )
            .await
            .map_err(|e| ServicesError::Overlay(format!("getPublicKey(identityKey): {e}")))?;

        let fields = OverlayAdminTokenTemplate {
            protocol: protocol.to_string(),
            identity_key: hex_encode(&identity.public_key.to_der()),
            domain: domain.to_string(),
            topic_or_service: topic_or_service.to_string(),
        }
        .encode_fields();

        let script = PushDrop::new(wallet, originator)
            .lock(
                fields,
                Self::advertisement_protocol(protocol),
                "1",
                Counterparty {
                    counterparty_type: CounterpartyType::Anyone,
                    public_key: None,
                },
                true,
                true,
                LockPosition::Before,
            )
            .await
            .map_err(|e| ServicesError::Overlay(format!("PushDrop lock failed: {e}")))?;

        Self::decode_and_verify(&script, Some(protocol), allow_http)?;
        Ok(script)
    }

    /// Encode this template's four payload fields (protocol, identityKey, domain,
    /// topicOrService). The signature field is appended by [`Self::lock`].
    pub fn encode_fields(&self) -> Vec<Vec<u8>> {
        vec![
            self.protocol.as_bytes().to_vec(),
            hex_decode(&self.identity_key).unwrap_or_default(),
            self.domain.as_bytes().to_vec(),
            self.topic_or_service.as_bytes().to_vec(),
        ]
    }

    /// Decode a SHIP or SLAP advertisement from a locking script (structural decode).
    ///
    /// Uses the SDK's PushDrop::decode with "before" lock position (matching
    /// the TS SDK default). The PushDrop fields are [protocol, identityKey,
    /// domain, topicOrService, signature?].
    ///
    /// Note: For security-sensitive overlay discovery, prefer [`Self::decode_and_verify`]
    /// which verifies the PushDrop signature against `identity_key` and validates
    /// the advertised host URL origin.
    pub fn decode(script: &LockingScript) -> Result<Self, ServicesError> {
        let (template, _, _) = Self::decode_raw(script)?;
        Ok(template)
    }

    /// Decode AND cryptographically authenticate a SHIP/SLAP advertisement.
    ///
    /// Verifies:
    /// 1. Structural validity and 5-field PushDrop layout (4 payload fields + DER signature).
    /// 2. Optional protocol match (`expected_protocol`).
    /// 3. Host URL origin validation (credential-free HTTPS, rejecting loopback/private
    ///    hosts unless `allow_http` is true for `Network::Local`).
    /// 4. ECDSA signature over the concatenated 4 payload fields verified against the
    ///    BRC-42 child public key derived from `identity_key` (with counterparty `anyone`,
    ///    trying canonical lowercase and legacy title-case protocol names), AND that the
    ///    derived key matches the PushDrop locking public key.
    pub fn decode_and_verify(
        script: &LockingScript,
        expected_protocol: Option<&str>,
        allow_http: bool,
    ) -> Result<Self, ServicesError> {
        let (template, locking_public_key, fields) = Self::decode_raw(script)?;

        if let Some(expected) = expected_protocol {
            if template.protocol != expected {
                return Err(ServicesError::Overlay(format!(
                    "Discovery advertisement protocol mismatch: expected {expected}, got {}",
                    template.protocol
                )));
            }
        }

        validate_overlay_host_url(&template.domain, allow_http)?;

        if fields.len() < 5 {
            return Err(ServicesError::Overlay(
                "Invalid SHIP/SLAP advertisement: missing signature field".to_string(),
            ));
        }

        let sig_bytes = &fields[4];
        if sig_bytes.len() < 8 || sig_bytes.len() > 80 {
            return Err(ServicesError::Overlay(
                "Discovery advertisement signature length is invalid".to_string(),
            ));
        }
        let signature =
            crate::primitives::signature::Signature::from_der(sig_bytes).map_err(|e| {
                ServicesError::Overlay(format!("Invalid advertisement DER signature: {e}"))
            })?;

        let identity_pubkey = crate::primitives::public_key::PublicKey::from_string(
            &template.identity_key,
        )
        .map_err(|e| ServicesError::Overlay(format!("Invalid advertisement identity key: {e}")))?;

        let payload: Vec<u8> = fields[..4].concat();
        let anyone_priv = crate::primitives::private_key::PrivateKey::from_hex("1")
            .map_err(|e| ServicesError::Overlay(format!("Failed to construct anyone key: {e}")))?;

        let canonical_proto = Self::advertisement_protocol(&template.protocol);
        let legacy_proto = Self::legacy_advertisement_protocol(&template.protocol);

        let mut verified = false;
        for proto in [&canonical_proto, &legacy_proto] {
            let invoice = format!("{}-{}-1", proto.security_level, proto.protocol);
            if let Ok(derived_key) = identity_pubkey.derive_child(&anyone_priv, &invoice) {
                if derived_key.to_der() == locking_public_key.to_der()
                    && derived_key.verify(&payload, &signature).unwrap_or(false)
                {
                    verified = true;
                    break;
                }
            }
        }

        if !verified {
            return Err(ServicesError::Overlay(
                "Discovery advertisement signature or locking key verification failed".to_string(),
            ));
        }

        Ok(template)
    }

    fn decode_raw(
        script: &LockingScript,
    ) -> Result<(Self, crate::primitives::public_key::PublicKey, Vec<Vec<u8>>), ServicesError> {
        let pd = crate::script::templates::push_drop::decode(script)
            .map_err(|e| ServicesError::Overlay(format!("PushDrop decode failed: {e}")))?;
        let fields = pd.fields;
        if fields.len() < 4 {
            return Err(ServicesError::Overlay(
                "Invalid SHIP/SLAP advertisement: fewer than 4 fields".to_string(),
            ));
        }

        let protocol = String::from_utf8(fields[0].clone())
            .map_err(|_| ServicesError::Overlay("Invalid protocol field UTF-8".to_string()))?;

        if protocol != "SHIP" && protocol != "SLAP" {
            return Err(ServicesError::Overlay(format!(
                "Invalid protocol type: {}",
                protocol
            )));
        }

        let identity_key = hex_encode(&fields[1]);

        let domain = String::from_utf8(fields[2].clone())
            .map_err(|_| ServicesError::Overlay("Invalid domain field UTF-8".to_string()))?;

        let topic_or_service = String::from_utf8(fields[3].clone()).map_err(|_| {
            ServicesError::Overlay("Invalid topicOrService field UTF-8".to_string())
        })?;

        Ok((
            OverlayAdminTokenTemplate {
                protocol,
                identity_key,
                domain,
                topic_or_service,
            },
            pd.locking_public_key,
            fields,
        ))
    }

    /// Decode from BEEF-encoded transaction bytes and a specific output index.
    ///
    /// The overlay lookup service returns BEEF-encoded transactions (not raw
    /// binary). This method hex-encodes the bytes and parses via
    /// `Transaction::from_beef` which handles the BEEF container format.
    ///
    /// Falls back to raw binary parsing if BEEF parsing fails, for backward
    /// compatibility with callers that pass raw transaction bytes.
    pub fn decode_from_beef(tx_bytes: &[u8], output_index: usize) -> Result<Self, ServicesError> {
        let output = extract_output_from_beef(tx_bytes, output_index)?;
        Self::decode(&output.locking_script)
    }

    /// Decode and cryptographically verify an overlay advertisement from BEEF bytes.
    pub fn decode_from_beef_verified(
        tx_bytes: &[u8],
        output_index: usize,
        expected_protocol: Option<&str>,
        allow_http: bool,
    ) -> Result<Self, ServicesError> {
        let output = extract_output_from_beef(tx_bytes, output_index)?;
        Self::decode_and_verify(&output.locking_script, expected_protocol, allow_http)
    }
}

fn extract_output_from_beef(
    tx_bytes: &[u8],
    output_index: usize,
) -> Result<crate::transaction::TransactionOutput, ServicesError> {
    let beef_hex: String = tx_bytes.iter().map(|b| format!("{:02x}", b)).collect();
    let tx = crate::transaction::Transaction::from_beef(&beef_hex)
        .or_else(|_| crate::transaction::Transaction::from_binary(&mut &tx_bytes[..]))
        .map_err(|e| ServicesError::Overlay(format!("Failed to parse transaction: {}", e)))?;

    tx.outputs.get(output_index).cloned().ok_or_else(|| {
        ServicesError::Overlay(format!(
            "Output index {} out of range (tx has {} outputs)",
            output_index,
            tx.outputs.len()
        ))
    })
}

/// Validate an overlay host URL origin.
///
/// Enforces credential-free HTTPS URLs without query/fragment/non-root path
/// and rejects loopback/private/link-local hosts unless `allow_http` is true
/// (for `Network::Local`).
pub(crate) fn validate_overlay_host_url(
    raw: &str,
    allow_http: bool,
) -> Result<String, ServicesError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return Err(ServicesError::Http(format!(
            "Invalid overlay host URL: {raw}"
        )));
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| ServicesError::Http(format!("Invalid overlay host URL '{raw}': {e}")))?;

    let scheme = parsed.scheme();
    if scheme != "https" && !(allow_http && scheme == "http") {
        return Err(ServicesError::Http(format!(
            "HTTPS required but host URL is: {raw}"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ServicesError::Http(format!(
            "Overlay host URL must not contain credentials: {raw}"
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ServicesError::Http(format!(
            "Overlay host URL must not contain query or fragment: {raw}"
        )));
    }
    if !allow_http {
        let host = parsed.host_str().ok_or_else(|| {
            ServicesError::Http(format!("Overlay host URL missing hostname: {raw}"))
        })?;
        if is_disallowed_public_host(host) {
            return Err(ServicesError::Http(format!(
                "Overlay host URL targets disallowed local/private host: {raw}"
            )));
        }
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

/// Returns true if a hostname or IP literal targets localhost, loopback,
/// private RFC1918/ULA, link-local, or unspecified addresses.
pub(crate) fn is_disallowed_public_host(host: &str) -> bool {
    let lower = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
    {
        return true;
    }
    if let Ok(ip) = lower.parse::<std::net::IpAddr>() {
        return is_non_public_ip(ip);
    }
    false
}

/// Returns true if an IP address is loopback, private, link-local, multicast,
/// broadcast, unspecified, or CGNAT/documentation/benchmarking space.
pub(crate) fn is_non_public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_documentation()
                || (a == 100 && (64..=127).contains(&b)) // RFC 6598 CGNAT
                || a == 0
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_public_ip(std::net::IpAddr::V4(v4));
            }
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (segs[0] & 0xffc0) == 0xfe80 // Link-local fe80::/10
        }
    }
}

/// Hex-encode bytes.
fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Hex-decode a string to bytes.
fn hex_decode(hex: &str) -> Result<Vec<u8>, ServicesError> {
    if !hex.len().is_multiple_of(2) {
        return Err(ServicesError::Serialization(
            "hex string has odd length".to_string(),
        ));
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&hex[i..i + 2], 16)
                .map_err(|_| ServicesError::Serialization("invalid hex character".to_string()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::private_key::PrivateKey;
    use crate::script::templates::push_drop::{LockPosition, PushDrop};
    use crate::wallet::proto_wallet::ProtoWallet;
    use crate::wallet::types::{Counterparty, CounterpartyType, Protocol};

    /// Build a PushDrop locking script the way production now does — through a
    /// wallet, with a derived key — so these tests exercise the real path.
    async fn test_lock(fields: Vec<Vec<u8>>) -> LockingScript {
        let w = ProtoWallet::new(PrivateKey::from_hex("1").unwrap());
        PushDrop::new(&w, None)
            .lock(
                fields,
                Protocol {
                    security_level: 2,
                    protocol: "overlay admin".to_string(),
                },
                "admin",
                Counterparty {
                    counterparty_type: CounterpartyType::Self_,
                    public_key: None,
                },
                false,
                true,
                LockPosition::Before,
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn test_encode_decode_round_trip() {
        let template = OverlayAdminTokenTemplate::new(
            "SLAP",
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            "https://overlay.example.com",
            "ls_test_service",
        )
        .unwrap();

        // Create a PushDrop locking script with the fields.
        let lock_script = test_lock(template.encode_fields()).await;

        // Decode the locking script.
        let decoded = OverlayAdminTokenTemplate::decode(&lock_script).unwrap();
        assert_eq!(decoded.protocol, "SLAP");
        assert_eq!(
            decoded.identity_key,
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );
        assert_eq!(decoded.domain, "https://overlay.example.com");
        assert_eq!(decoded.topic_or_service, "ls_test_service");
    }

    #[tokio::test]
    async fn test_encode_decode_ship_protocol() {
        let template = OverlayAdminTokenTemplate::new(
            "SHIP",
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            "https://host.example.com",
            "tm_test_topic",
        )
        .unwrap();

        let lock_script = test_lock(template.encode_fields()).await;

        let decoded = OverlayAdminTokenTemplate::decode(&lock_script).unwrap();
        assert_eq!(decoded, template);
    }

    #[test]
    fn test_invalid_protocol_rejected() {
        let result = OverlayAdminTokenTemplate::new("INVALID", "key", "domain", "service");
        assert!(result.is_err());
    }

    #[test]
    fn test_hex_encode_decode_round_trip() {
        let original = vec![0xab, 0xcd, 0xef, 0x01];
        let hex = hex_encode(&original);
        let decoded = hex_decode(&hex).unwrap();
        assert_eq!(decoded, original);
    }

    #[tokio::test]
    #[ignore] // requires network
    async fn test_decode_production_slap_response() {
        let client = reqwest::Client::new();
        let resp = client
            .post("https://overlay-us-1.bsvb.tech/lookup")
            .json(&serde_json::json!({"service":"ls_slap","query":{"service":"ls_ship"}}))
            .send()
            .await
            .expect("SLAP query");
        let data: serde_json::Value = resp.json().await.expect("parse JSON");
        let outputs = data["outputs"].as_array().expect("outputs array");
        assert!(!outputs.is_empty(), "should have SLAP outputs");

        let mut parsed_count = 0;
        for out in outputs {
            let beef: Vec<u8> = out["beef"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_u64().unwrap() as u8)
                .collect();
            let idx = out["outputIndex"].as_u64().unwrap() as usize;

            match OverlayAdminTokenTemplate::decode_from_beef(&beef, idx) {
                Ok(parsed) => {
                    eprintln!(
                        "  Parsed: {} {} {}",
                        parsed.protocol, parsed.domain, parsed.topic_or_service
                    );
                    parsed_count += 1;
                }
                Err(e) => {
                    eprintln!(
                        "  FAILED output idx={}: {} (beef len={}, first 20 bytes={:?})",
                        idx,
                        e,
                        beef.len(),
                        &beef[..20.min(beef.len())]
                    );
                }
            }
        }
        assert!(parsed_count > 0, "should parse at least one SLAP entry");
    }
}
