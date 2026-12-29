//! Comprehensive SDK Auth (BRC-103 / BRC-104 / BRC-52 / BRC-105) security &
//! wire-parity regression suite covering P0-1..P0-6, P1-1..P1-6, P1-8, and
//! `rust-authsocket#6`.

use bsv::auth::certificates::{AuthCertificate, MasterCertificate, VerifiableCertificate};
use bsv::auth::session_manager::{MarkSeen, SessionManager, DEFAULT_SEEN_NONCE_CAP};
use bsv::auth::types::{PeerSession, RequestedCertificateSet};
use bsv::auth::utils::certificates::validate_certificates;
use bsv::auth::utils::nonce::{
    create_nonce, create_nonce_for_counterparty, verify_nonce, verify_nonce_for_counterparty,
};
use bsv::primitives::private_key::PrivateKey;
use bsv::primitives::symmetric_key::SymmetricKey;
use bsv::wallet::interfaces::{
    Certificate, CertificateType, EncryptArgs, SerialNumber, WalletInterface,
};
use bsv::wallet::types::{Counterparty, CounterpartyType, Protocol};
use bsv::wallet::ProtoWallet;
use indexmap::IndexMap;

fn b64_encode(data: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let t = (b0 << 16) | (b1 << 8) | b2;
        out.push(CHARS[((t >> 18) & 0x3f) as usize] as char);
        out.push(CHARS[((t >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            CHARS[((t >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            CHARS[(t & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

// ---------------------------------------------------------------------------
// P0-4: BRC-52 bare-TXID revocationOutpoint (33 bytes) & strict validation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p0_4_bare_txid_revocation_outpoint_matches_zero_vout_preimage() {
    let certifier_wallet = ProtoWallet::new(PrivateKey::from_random().unwrap());
    let certifier = certifier_wallet
        .get_public_key(
            bsv::wallet::interfaces::GetPublicKeyArgs {
                identity_key: true,
                protocol_id: None,
                key_id: None,
                counterparty: None,
                privileged: false,
                privileged_reason: None,
                for_self: None,
                seek_permission: None,
            },
            None,
        )
        .await
        .unwrap()
        .public_key;
    let subject = PrivateKey::from_random().unwrap().to_public_key();
    let bare_txid = "00".repeat(32);
    let explicit_zero = format!("{bare_txid}.0");

    let mut cert_bare = Certificate {
        cert_type: CertificateType([0x11; 32]),
        serial_number: SerialNumber([0x22; 32]),
        subject: subject.clone(),
        certifier: certifier.clone(),
        revocation_outpoint: Some(bare_txid),
        fields: Some(IndexMap::new()),
        signature: None,
    };
    AuthCertificate::sign(&mut cert_bare, &certifier_wallet)
        .await
        .unwrap();

    // Copying the signature onto the explicit `<txid>.0` certificate MUST verify,
    // proving the signed preimage is byte-identical (33 bytes with 0x00 vout).
    let cert_zero = Certificate {
        cert_type: CertificateType([0x11; 32]),
        serial_number: SerialNumber([0x22; 32]),
        subject,
        certifier,
        revocation_outpoint: Some(explicit_zero),
        fields: Some(IndexMap::new()),
        signature: cert_bare.signature.clone(),
    };
    assert!(
        AuthCertificate::verify(&cert_bare, &certifier_wallet)
            .await
            .unwrap(),
        "bare TXID certificate must self-verify"
    );
    assert!(
        AuthCertificate::verify(&cert_zero, &certifier_wallet)
            .await
            .unwrap(),
        "signature over bare TXID must verify identically against '<txid>.0'"
    );
}

#[tokio::test]
async fn p0_4_malformed_or_missing_revocation_outpoint_is_rejected() {
    let certifier_wallet = ProtoWallet::new(PrivateKey::from_random().unwrap());
    let subject = PrivateKey::from_random().unwrap().to_public_key();
    let certifier = PrivateKey::from_random().unwrap().to_public_key();

    for bad in [
        None,
        Some(String::new()),
        Some("deadbeef".to_string()),
        Some(format!("{}.notanumber", "aa".repeat(32))),
        Some(format!("{}.-1", "aa".repeat(32))),
        Some(format!("{}.0.1", "aa".repeat(32))),
        Some(format!("{}zz.0", "aa".repeat(31))),
    ] {
        let mut cert = Certificate {
            cert_type: CertificateType([1; 32]),
            serial_number: SerialNumber([2; 32]),
            subject: subject.clone(),
            certifier: certifier.clone(),
            revocation_outpoint: bad.clone(),
            fields: Some(IndexMap::new()),
            signature: None,
        };
        assert!(
            AuthCertificate::sign(&mut cert, &certifier_wallet)
                .await
                .is_err(),
            "malformed revocation_outpoint {bad:?} must be rejected"
        );
    }
}

// ---------------------------------------------------------------------------
// P1-3: Strict canonical 48-byte nonce + counterparty nonce helpers
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p1_3_strict_canonical_nonce_and_counterparty_binding() {
    let wallet_a = ProtoWallet::new(PrivateKey::from_random().unwrap());
    let wallet_b = ProtoWallet::new(PrivateKey::from_random().unwrap());
    let pub_b = PrivateKey::from_random().unwrap().to_public_key();
    let pub_c = PrivateKey::from_random().unwrap().to_public_key();

    let nonce = create_nonce(&wallet_a).await.unwrap();
    assert_eq!(
        nonce.len(),
        64,
        "48 bytes canonical RFC 4648 base64 is 64 chars"
    );
    assert!(verify_nonce(&wallet_a, &nonce).await.unwrap());

    // Whitespace, wrong length, and non-canonical encodings must all return Ok(false)
    assert!(!verify_nonce(&wallet_a, &format!(" {nonce}")).await.unwrap());
    assert!(!verify_nonce(&wallet_a, &format!("{nonce}\n"))
        .await
        .unwrap());
    assert!(!verify_nonce(&wallet_a, &format!("{nonce}===="))
        .await
        .unwrap());
    assert!(!verify_nonce(&wallet_a, &b64_encode(&[0u8; 47]))
        .await
        .unwrap());
    assert!(!verify_nonce(&wallet_a, &b64_encode(&[0u8; 49]))
        .await
        .unwrap());
    assert!(!verify_nonce(&wallet_a, "not!valid!base64").await.unwrap());

    // Counterparty-bound nonce
    let cp_b = Counterparty {
        counterparty_type: CounterpartyType::Other,
        public_key: Some(pub_b),
    };
    let cp_c = Counterparty {
        counterparty_type: CounterpartyType::Other,
        public_key: Some(pub_c),
    };
    let cp_nonce = create_nonce_for_counterparty(&wallet_a, cp_b.clone())
        .await
        .unwrap();
    assert!(verify_nonce_for_counterparty(&wallet_a, &cp_nonce, cp_b)
        .await
        .unwrap());
    assert!(!verify_nonce_for_counterparty(&wallet_a, &cp_nonce, cp_c)
        .await
        .unwrap());
    assert!(!verify_nonce(&wallet_a, &cp_nonce).await.unwrap());
    assert!(!verify_nonce(&wallet_b, &nonce).await.unwrap());
}

// ---------------------------------------------------------------------------
// P0-2, P0-3, P1-3 (.14), P1-4: SessionManager hardening
// ---------------------------------------------------------------------------

#[test]
fn p0_2_and_p0_3_session_manager_eviction_protection_and_ranking() {
    let mut mgr = SessionManager::new();
    let victim_id = "02".to_string() + &"aa".repeat(32);

    // Fill capacity (3) with authenticated sessions.
    for i in 0..3u8 {
        let evicted = mgr
            .try_add_session_capped(
                PeerSession {
                    session_nonce: format!("auth-{i}"),
                    peer_identity_key: if i == 0 {
                        victim_id.clone()
                    } else {
                        format!("02{:064x}", i)
                    },
                    peer_nonce: format!("peer-{i}"),
                    is_authenticated: true,
                    requested_certificates: None,
                    certificates_required: false,
                    certificates_validated: true,
                },
                100 + i as u64,
                3,
            )
            .expect("authenticated insert must succeed");
        assert!(evicted.is_empty());
    }

    // P0-2: Unauthenticated session cannot evict authenticated sessions at cap.
    let unauth_insert = mgr.try_add_session_capped(
        PeerSession {
            session_nonce: "flood-1".to_string(),
            peer_identity_key: "03".to_string() + &"bb".repeat(32),
            peer_nonce: "p-flood".to_string(),
            is_authenticated: false,
            requested_certificates: None,
            certificates_required: false,
            certificates_validated: true,
        },
        200,
        3,
    );
    assert!(
        unauth_insert.is_none(),
        "unauthenticated insert must be rejected rather than evicting authenticated sessions"
    );
    assert!(mgr.has_session("auth-0"));
    assert!(mgr.has_session("auth-1"));
    assert!(mgr.has_session("auth-2"));

    // P0-3: Even when capacity permits adding an unauthenticated session for an
    // existing identity with a newer timestamp, lookups MUST still return the
    // authenticated session.
    let evicted = mgr
        .try_add_session_capped(
            PeerSession {
                session_nonce: "shadow-unauth".to_string(),
                peer_identity_key: victim_id.clone(),
                peer_nonce: "shadow-peer".to_string(),
                is_authenticated: false,
                requested_certificates: None,
                certificates_required: false,
                certificates_validated: true,
            },
            500,
            4,
        )
        .expect("spare slot admits unauthenticated session");
    assert!(evicted.is_empty());

    let selected = mgr.get_session_by_identifier(&victim_id).unwrap();
    assert_eq!(selected.session_nonce, "auth-0");
    assert!(selected.is_authenticated);

    let active = mgr.get_active_session(&victim_id, 550).unwrap();
    assert_eq!(active.session_nonce, "auth-0");
    assert!(active.is_authenticated);
}

#[test]
fn p1_4_replay_does_not_extend_ttl_and_cap_fails_closed() {
    assert_eq!(DEFAULT_SEEN_NONCE_CAP, 100_000);

    let mut mgr = SessionManager::with_config(1_000, 3);
    mgr.try_add_session_capped(
        PeerSession {
            session_nonce: "s1".to_string(),
            peer_identity_key: "02".to_string() + &"11".repeat(32),
            peer_nonce: "p1".to_string(),
            is_authenticated: true,
            requested_certificates: None,
            certificates_required: false,
            certificates_validated: true,
        },
        1_000,
        100,
    )
    .unwrap();

    assert_eq!(mgr.mark_message_seen("s1", "n1", 1_100), MarkSeen::Fresh);
    // Repeatedly replay n1 past the idle TTL window; last_used_ms must stay at 1_100.
    assert_eq!(mgr.mark_message_seen("s1", "n1", 1_900), MarkSeen::Replay);
    assert_eq!(mgr.mark_message_seen("s1", "n1", 2_050), MarkSeen::Replay);
    // At t = 2_101 (> 1_100 + 1_000), the session must be expired!
    assert!(
        mgr.get_active_session("s1", 2_101).is_none(),
        "replayed messages must not extend session idle TTL"
    );

    // Fill seen cap (3) on a fresh session and verify fail-closed CapExceeded
    // without forgetting n1.
    let mut cap_mgr = SessionManager::with_config(60_000, 3);
    cap_mgr
        .try_add_session_capped(
            PeerSession {
                session_nonce: "s2".to_string(),
                peer_identity_key: "02".to_string() + &"22".repeat(32),
                peer_nonce: "p2".to_string(),
                is_authenticated: true,
                requested_certificates: None,
                certificates_required: false,
                certificates_validated: true,
            },
            10,
            100,
        )
        .unwrap();
    assert_eq!(cap_mgr.mark_message_seen("s2", "n1", 11), MarkSeen::Fresh);
    assert_eq!(cap_mgr.mark_message_seen("s2", "n2", 12), MarkSeen::Fresh);
    assert_eq!(cap_mgr.mark_message_seen("s2", "n3", 13), MarkSeen::Fresh);
    assert_eq!(
        cap_mgr.mark_message_seen("s2", "n4", 14),
        MarkSeen::CapExceeded,
        "exceeding seen-nonce cap must fail closed"
    );
    assert_eq!(
        cap_mgr.mark_message_seen("s2", "n1", 15),
        MarkSeen::Replay,
        "oldest nonce must remain remembered at cap"
    );
}

#[test]
fn p1_3_initial_request_nonce_claim_blocks_replay() {
    let mut mgr = SessionManager::with_config(1_000, DEFAULT_SEEN_NONCE_CAP);
    let peer = "02".to_string() + &"33".repeat(32);
    assert!(mgr.claim_initial_request_nonce(&peer, "nonce-A", 100));
    assert!(
        !mgr.claim_initial_request_nonce(&peer, "nonce-A", 200),
        "replayed initialRequest nonce must be rejected"
    );
    assert!(mgr.claim_initial_request_nonce(&peer, "nonce-B", 200));
    // After TTL passes, stale entries are pruned.
    assert!(mgr.claim_initial_request_nonce(&peer, "nonce-A", 1_500));
}

// ---------------------------------------------------------------------------
// P1-6: Legacy 1..=31 byte SymmetricKey & over-disclosed field rejection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p1_6_legacy_short_symmetric_key_and_over_disclosed_field_rejection() {
    let subject_priv = PrivateKey::from_random().unwrap();
    let certifier_priv = PrivateKey::from_random().unwrap();
    let verifier_priv = PrivateKey::from_random().unwrap();

    let subject_wallet = ProtoWallet::new(subject_priv.clone());
    let certifier_wallet = ProtoWallet::new(certifier_priv.clone());
    let verifier_wallet = ProtoWallet::new(verifier_priv.clone());

    let subject_pub = subject_priv.to_public_key();
    let certifier_pub = certifier_priv.to_public_key();
    let verifier_pub = verifier_priv.to_public_key();

    // Build a legacy 29-byte symmetric key (leading 3 zero bytes stripped, as TS BigNumber did).
    let mut padded_key = [0u8; 32];
    padded_key[3..].copy_from_slice(&[0x5a; 29]);
    let legacy_short_key_bytes = padded_key[3..].to_vec(); // 29 bytes!
    let sym_key = SymmetricKey::from_bytes(&padded_key).unwrap();

    let serial = SerialNumber([0x44; 32]);
    let cert_type = CertificateType([0x55; 32]);
    let cert_type_b64 = b64_encode(&cert_type.0);

    let encrypted_field_val = sym_key.encrypt(b"alice@example.com").unwrap();
    let mut fields = IndexMap::new();
    fields.insert("email".to_string(), b64_encode(&encrypted_field_val));

    // Encrypt the legacy 29-byte key for the subject (master keyring uses field name only).
    let enc_master_key = certifier_wallet
        .encrypt(
            EncryptArgs {
                plaintext: legacy_short_key_bytes.clone(),
                protocol_id: Protocol {
                    security_level: 2,
                    protocol: "certificate field encryption".to_string(),
                },
                key_id: "email".to_string(),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Other,
                    public_key: Some(subject_pub.clone()),
                },
                privileged: false,
                privileged_reason: None,
                seek_permission: None,
            },
            None,
        )
        .await
        .unwrap();

    let mut master_keyring = IndexMap::new();
    master_keyring.insert("email".to_string(), b64_encode(&enc_master_key.ciphertext));

    let mut cert = Certificate {
        cert_type: cert_type.clone(),
        serial_number: serial.clone(),
        subject: subject_pub.clone(),
        certifier: certifier_pub.clone(),
        revocation_outpoint: Some("00".repeat(32)),
        fields: Some(fields.clone()),
        signature: None,
    };
    AuthCertificate::sign(&mut cert, &certifier_wallet)
        .await
        .unwrap();

    let master_cert = MasterCertificate::new(cert.clone(), master_keyring).unwrap();

    // 1. MasterCertificate::decrypt_fields must accept the 29-byte legacy key via left-padding.
    let decrypted = master_cert
        .decrypt_fields(&subject_wallet, &certifier_pub)
        .await
        .unwrap();
    assert_eq!(
        decrypted.get("email").map(String::as_str),
        Some("alice@example.com")
    );

    // 2. create_keyring_for_verifier must also handle the 29-byte legacy key.
    let verifier_keyring = master_cert
        .create_keyring_for_verifier(
            &verifier_pub,
            &["email".to_string()],
            &certifier_pub,
            &subject_wallet,
        )
        .await
        .unwrap();

    let verifiable = VerifiableCertificate::new(cert.clone(), verifier_keyring);

    // 3. Over-disclosed field check: request ZERO fields for this cert type while
    //    the keyring discloses "email" -> validate_certificates MUST reject!
    let mut requested_none = RequestedCertificateSet::default();
    requested_none.certifiers.push(certifier_pub.to_der_hex());
    requested_none.insert(cert_type_b64.clone(), vec![]);

    let valid_over_disclosed = validate_certificates(
        &verifier_wallet,
        std::slice::from_ref(&verifiable),
        &subject_pub,
        Some(&requested_none),
    )
    .await
    .unwrap();
    assert!(
        !valid_over_disclosed,
        "over-disclosed field outside requested set must be rejected"
    );

    // 4. Requesting "email" succeeds.
    let mut requested_email = RequestedCertificateSet::default();
    requested_email.certifiers.push(certifier_pub.to_der_hex());
    requested_email.insert(cert_type_b64, vec!["email".to_string()]);
    assert!(
        validate_certificates(
            &verifier_wallet,
            &[verifiable],
            &subject_pub,
            Some(&requested_email),
        )
        .await
        .unwrap(),
        "requested field must validate cleanly"
    );
}

// ---------------------------------------------------------------------------
// Network-gated tests: BRC-104 wire, HTTP transport, Peer, AuthFetch, WebSocket
// ---------------------------------------------------------------------------

#[cfg(feature = "network")]
mod network_tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex as StdMutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use bsv::auth::clients::auth_fetch::{
        deserialize_response, serialize_request, AuthFetch, FetchOptions,
    };
    use bsv::auth::error::AuthError;
    use bsv::auth::peer::Peer;
    use bsv::auth::transports::http::{
        deserialize_request_payload, serialize_response_payload, HEADER_AUTH_VERSION,
        HEADER_IDENTITY_KEY, HEADER_NONCE, HEADER_REQUEST_ID, HEADER_SIGNATURE, HEADER_YOUR_NONCE,
    };
    use bsv::auth::transports::{SimplifiedHTTPTransport, Transport, WebSocketTransport};
    use bsv::auth::types::{AuthMessage, MessageType, AUTH_VERSION};
    use bsv::wallet::error::WalletError;
    use bsv::wallet::interfaces::*;
    use tokio::sync::mpsc;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    struct ChannelTransport {
        tx: mpsc::Sender<AuthMessage>,
        rx: StdMutex<Option<mpsc::Receiver<AuthMessage>>>,
    }

    #[async_trait]
    impl Transport for ChannelTransport {
        async fn send(&self, message: AuthMessage) -> Result<(), AuthError> {
            self.tx
                .send(message)
                .await
                .map_err(|e| AuthError::TransportError(e.to_string()))
        }

        fn subscribe(&self) -> mpsc::Receiver<AuthMessage> {
            self.rx.lock().unwrap().take().expect("subscribed twice")
        }
    }

    fn pair_transports() -> (Arc<ChannelTransport>, Arc<ChannelTransport>) {
        let (a_to_b_tx, a_to_b_rx) = mpsc::channel(64);
        let (b_to_a_tx, b_to_a_rx) = mpsc::channel(64);
        (
            Arc::new(ChannelTransport {
                tx: a_to_b_tx,
                rx: StdMutex::new(Some(b_to_a_rx)),
            }),
            Arc::new(ChannelTransport {
                tx: b_to_a_tx,
                rx: StdMutex::new(Some(a_to_b_rx)),
            }),
        )
    }

    async fn wallet_identity(wallet: &ProtoWallet) -> String {
        wallet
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
                None,
            )
            .await
            .unwrap()
            .public_key
            .to_der_hex()
    }

    // -----------------------------------------------------------------------
    // P0-1: BRC-104 empty-body request & response preimages (vectors .17-.21)
    // -----------------------------------------------------------------------

    #[test]
    fn p0_1_empty_request_and_response_bodies_encode_varint_minus_one() {
        let req_id = [0xab; 32];
        let absent_varint = [0xffu8; 9];

        // Request: None and Some(vec![]) must produce identical canonical bytes ending in -1.
        let req_none =
            serialize_request(&req_id, "DELETE", "/items/1", "", &HashMap::new(), &None).unwrap();
        let req_empty = serialize_request(
            &req_id,
            "DELETE",
            "/items/1",
            "",
            &HashMap::new(),
            &Some(Vec::new()),
        )
        .unwrap();
        assert_eq!(req_none, req_empty);
        assert!(req_none.ends_with(&absent_varint));

        // Roundtrip through request deserializer.
        let decoded_req = deserialize_request_payload(&req_empty).unwrap();
        assert_eq!(decoded_req.method, "DELETE");
        assert_eq!(decoded_req.url_postfix, "/items/1");
        assert!(decoded_req.body.is_empty());

        // Response: 204, 200, 401, 403, 404 with empty body all encode varint(-1) (0xff * 9).
        for status in [204u16, 200, 401, 403, 404] {
            let payload = serialize_response_payload(&req_id, status, &[], &[]);
            assert!(
                payload.ends_with(&absent_varint),
                "empty HTTP {status} response must end with 9-byte varint(-1)"
            );
            let parsed = deserialize_response(&payload[32..]).unwrap();
            assert_eq!(parsed.status, status);
            assert!(parsed.body.is_empty());
        }

        // Non-empty response body encodes exact length + bytes.
        let payload = serialize_response_payload(&req_id, 200, &[], b"ok");
        assert!(payload.ends_with(&[2, b'o', b'k']));
        let parsed = deserialize_response(&payload[32..]).unwrap();
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.body, b"ok");
    }

    #[tokio::test]
    async fn p0_1_http_transport_encodes_204_empty_response_with_varint_minus_one() {
        let server = MockServer::start().await;
        let req_id = [0x42u8; 32];
        let req_id_b64 = b64_encode(&req_id);

        Mock::given(method("DELETE"))
            .and(path("/item"))
            .respond_with(
                ResponseTemplate::new(204)
                    .insert_header(HEADER_AUTH_VERSION, AUTH_VERSION)
                    .insert_header(HEADER_IDENTITY_KEY, "02".to_string() + &"11".repeat(32))
                    .insert_header(HEADER_NONCE, "server-nonce")
                    .insert_header(HEADER_YOUR_NONCE, "client-nonce")
                    .insert_header(HEADER_REQUEST_ID, req_id_b64.as_str())
                    .insert_header(HEADER_SIGNATURE, "00"),
            )
            .mount(&server)
            .await;

        let transport = SimplifiedHTTPTransport::new(&server.uri());
        let mut rx = transport.subscribe();
        let req_payload =
            serialize_request(&req_id, "DELETE", "/item", "", &HashMap::new(), &None).unwrap();

        transport
            .send(AuthMessage {
                version: AUTH_VERSION.to_string(),
                message_type: MessageType::General,
                identity_key: "02".to_string() + &"22".repeat(32),
                nonce: Some("msg-nonce".to_string()),
                your_nonce: Some("server-session".to_string()),
                initial_nonce: None,
                certificates: None,
                requested_certificates: None,
                payload: Some(req_payload),
                signature: Some(vec![0x30]),
            })
            .await
            .unwrap();

        let msg = rx.recv().await.unwrap();
        let payload = msg.payload.unwrap();
        assert!(
            payload.ends_with(&[0xffu8; 9]),
            "204 empty response payload must end with varint(-1)"
        );
    }

    // -----------------------------------------------------------------------
    // P1-1 & P1-2: Streaming cap, no redirects, structured AuthError::HttpStatus
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn p1_1_and_p1_2_response_cap_no_redirect_and_structured_http_status() {
        let server = MockServer::start().await;
        let req_id = [0x77u8; 32];
        let req_id_b64 = b64_encode(&req_id);

        // 1. Oversized signed response rejected by max_response_bytes
        Mock::given(method("GET"))
            .and(path("/big"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(HEADER_AUTH_VERSION, AUTH_VERSION)
                    .insert_header(HEADER_IDENTITY_KEY, "02".to_string() + &"11".repeat(32))
                    .insert_header(HEADER_NONCE, "sn")
                    .insert_header(HEADER_YOUR_NONCE, "cn")
                    .insert_header(HEADER_REQUEST_ID, req_id_b64.as_str())
                    .insert_header(HEADER_SIGNATURE, "00")
                    .set_body_bytes(vec![b'A'; 512]),
            )
            .mount(&server)
            .await;

        let transport = SimplifiedHTTPTransport::new(&server.uri()).with_max_response_bytes(128);
        let _rx = transport.subscribe();
        let big_req =
            serialize_request(&req_id, "GET", "/big", "", &HashMap::new(), &None).unwrap();
        let err = transport
            .send(AuthMessage {
                version: AUTH_VERSION.to_string(),
                message_type: MessageType::General,
                identity_key: "02".to_string() + &"22".repeat(32),
                nonce: Some("n".to_string()),
                your_nonce: Some("s".to_string()),
                initial_nonce: None,
                certificates: None,
                requested_certificates: None,
                payload: Some(big_req),
                signature: Some(vec![0]),
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, AuthError::TransportError(ref m) if m.contains("exceed")),
            "expected TransportError cap rejection, got {err:?}"
        );

        // 2. Unsigned 429 preserves status, Retry-After, and body in AuthError::HttpStatus
        Mock::given(method("GET"))
            .and(path("/limited"))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("Retry-After", "42")
                    .set_body_string("slow down"),
            )
            .mount(&server)
            .await;

        let lim_req =
            serialize_request(&req_id, "GET", "/limited", "", &HashMap::new(), &None).unwrap();
        let err = transport
            .send(AuthMessage {
                version: AUTH_VERSION.to_string(),
                message_type: MessageType::General,
                identity_key: "02".to_string() + &"22".repeat(32),
                nonce: Some("n".to_string()),
                your_nonce: Some("s".to_string()),
                initial_nonce: None,
                certificates: None,
                requested_certificates: None,
                payload: Some(lim_req),
                signature: Some(vec![0]),
            })
            .await
            .unwrap_err();
        match err {
            AuthError::HttpStatus {
                status,
                retry_after,
                body,
            } => {
                assert_eq!(status, 429);
                assert_eq!(retry_after.as_deref(), Some("42"));
                assert_eq!(body, "slow down");
            }
            other => panic!("expected AuthError::HttpStatus, got {other:?}"),
        }

        // 3. Redirect 302 is NOT followed (target receives 0 hits) and returns HttpStatus 302.
        Mock::given(method("GET"))
            .and(path("/redirect-target"))
            .respond_with(ResponseTemplate::new(200).set_body_string("should not reach"))
            .expect(0)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/redirect"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", format!("{}/redirect-target", server.uri())),
            )
            .mount(&server)
            .await;

        let redir_req =
            serialize_request(&req_id, "GET", "/redirect", "", &HashMap::new(), &None).unwrap();
        let err = transport
            .send(AuthMessage {
                version: AUTH_VERSION.to_string(),
                message_type: MessageType::General,
                identity_key: "02".to_string() + &"22".repeat(32),
                nonce: Some("n".to_string()),
                your_nonce: Some("s".to_string()),
                initial_nonce: None,
                certificates: None,
                requested_certificates: None,
                payload: Some(redir_req),
                signature: Some(vec![0]),
            })
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::HttpStatus { status: 302, .. }));
    }

    // -----------------------------------------------------------------------
    // P1-5: Hostile BRC-104 binary payload deserializers (no panics / bounds)
    // -----------------------------------------------------------------------

    #[test]
    fn p1_5_deserializers_reject_negative_overflow_invalid_utf8_and_trailing_bytes() {
        // Response: negative key_len (-1 = 0xff * 9) must return Err, never panic!
        let mut neg_key = vec![200u8, 1u8]; // status=200, num_headers=1
        neg_key.extend_from_slice(&[0xff; 9]); // key_len = -1
        assert!(deserialize_response(&neg_key).is_err());

        // Response: invalid status code (99 and 600)
        assert!(deserialize_response(&[99, 0, 0]).is_err());
        assert!(deserialize_response(&[0xfd, 0x58, 0x02, 0, 0]).is_err()); // 600

        // Response: header count > 512 (513 = 0xfd 0x01 0x02)
        assert!(deserialize_response(&[200, 0xfd, 0x01, 0x02]).is_err());

        // Response: body_len = -2 (0xff, 0xfe, 0xff*7)
        let mut neg_body = vec![200u8, 0u8, 0xff, 0xfe];
        neg_body.extend_from_slice(&[0xff; 7]);
        assert!(deserialize_response(&neg_body).is_err());

        // Response: trailing garbage byte
        assert!(deserialize_response(&[200, 0, 0, 0x99]).is_err());

        // Response: invalid UTF-8 header key
        assert!(deserialize_response(&[200, 1, 1, 0xff, 1, b'a', 0]).is_err());

        // Request: negative header key_len (-1) must return Err, never panic!
        let mut req = vec![0u8; 32];
        req.extend_from_slice(&[3, b'G', b'E', b'T', 0, 0, 1]); // method, path, query, 1 header
        req.extend_from_slice(&[0xff; 9]); // key_len = -1
        assert!(deserialize_request_payload(&req).is_err());

        // Request: trailing garbage bytes rejected
        let mut req_trailing = vec![0u8; 32];
        req_trailing.extend_from_slice(&[3, b'G', b'E', b'T', 0, 0, 0, 0, 0xde]);
        assert!(deserialize_request_payload(&req_trailing).is_err());
    }

    // -----------------------------------------------------------------------
    // P1-3 (.14), P0-5, P1-6, rust-authsocket#6: Peer end-to-end tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn p1_3_peer_rejects_replayed_initial_request_and_bad_general_envelope() {
        let server_wallet = ProtoWallet::new(PrivateKey::from_random().unwrap());
        let client_wallet = ProtoWallet::new(PrivateKey::from_random().unwrap());
        let client_id = wallet_identity(&client_wallet).await;
        let (t_server, _t_client) = pair_transports();
        let server_peer = Peer::new(server_wallet, t_server);

        let nonce = create_nonce(&client_wallet).await.unwrap();
        let initial_req = AuthMessage {
            version: AUTH_VERSION.to_string(),
            message_type: MessageType::InitialRequest,
            identity_key: client_id.clone(),
            nonce: None,
            your_nonce: None,
            initial_nonce: Some(nonce),
            certificates: None,
            requested_certificates: None,
            payload: None,
            signature: None,
        };

        // First initialRequest succeeds; exact replay is rejected (vector .14).
        server_peer
            .dispatch_message(initial_req.clone())
            .await
            .unwrap();
        let replay_err = server_peer.dispatch_message(initial_req).await.unwrap_err();
        assert!(
            matches!(replay_err, AuthError::ReplayDetected(_)),
            "expected ReplayDetected for replayed initialRequest, got {replay_err:?}"
        );

        // verify_general_message rejects wrong version or message_type.
        let bad_ver = AuthMessage {
            version: "0.2".to_string(),
            message_type: MessageType::General,
            identity_key: client_id.clone(),
            nonce: Some("n".to_string()),
            your_nonce: Some("s".to_string()),
            initial_nonce: None,
            certificates: None,
            requested_certificates: None,
            payload: Some(vec![]),
            signature: Some(vec![]),
        };
        assert!(matches!(
            server_peer.verify_general_message(bad_ver).await,
            Err(AuthError::InvalidMessage(_))
        ));

        let bad_type = AuthMessage {
            version: AUTH_VERSION.to_string(),
            message_type: MessageType::InitialRequest,
            identity_key: client_id,
            nonce: Some("n".to_string()),
            your_nonce: Some("s".to_string()),
            initial_nonce: None,
            certificates: None,
            requested_certificates: None,
            payload: Some(vec![]),
            signature: Some(vec![]),
        };
        assert!(matches!(
            server_peer.verify_general_message(bad_type).await,
            Err(AuthError::InvalidMessage(_))
        ));
    }

    #[tokio::test]
    async fn p1_6_peer_dispatch_raw_json_verifies_reordered_wire_json() {
        let wallet_a = Arc::new(ProtoWallet::new(PrivateKey::from_random().unwrap()));
        let wallet_b = Arc::new(ProtoWallet::new(PrivateKey::from_random().unwrap()));
        let id_a = wallet_identity(wallet_a.as_ref()).await;
        let id_b = wallet_identity(wallet_b.as_ref()).await;

        let (t_a, t_b) = pair_transports();
        let peer_a = Peer::new(wallet_a.clone(), t_a);
        let peer_b = Peer::new(wallet_b.clone(), t_b);

        let session_a = peer_a.get_authenticated_session(&id_b).await.unwrap();
        let msg_nonce = create_nonce(wallet_a.as_ref()).await.unwrap();

        // Construct requestedCertificates JSON with keys in reversed order ("types" before "certifiers"),
        // which differs from Rust struct serialization order ("certifiers" before "types").
        let raw_requested = format!(
            r#"{{"types":{{"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=":["name"]}},"certifiers":["{id_a}"]}}"#
        );
        let sig = wallet_a
            .create_signature(
                CreateSignatureArgs {
                    data: Some(raw_requested.as_bytes().to_vec()),
                    hash_to_directly_sign: None,
                    protocol_id: Protocol {
                        security_level: 2,
                        protocol: "auth message signature".to_string(),
                    },
                    key_id: format!("{} {}", msg_nonce, session_a.peer_nonce),
                    counterparty: Counterparty {
                        counterparty_type: CounterpartyType::Other,
                        public_key: Some(
                            bsv::primitives::public_key::PublicKey::from_string(&id_b).unwrap(),
                        ),
                    },
                    privileged: false,
                    privileged_reason: None,
                    seek_permission: None,
                },
                None,
            )
            .await
            .unwrap()
            .signature;

        let raw_envelope = format!(
            r#"{{"version":"0.1","messageType":"certificateRequest","identityKey":"{}","nonce":"{}","yourNonce":"{}","requestedCertificates":{},"signature":{}}}"#,
            id_a,
            msg_nonce,
            session_a.peer_nonce,
            raw_requested,
            serde_json::to_string(&sig).unwrap()
        );

        let received = Arc::new(StdMutex::new(0usize));
        let received_clone = received.clone();
        peer_b.listen_for_certificates_requested(Arc::new(move |_, _| {
            *received_clone.lock().unwrap() += 1;
        }));

        peer_b
            .dispatch_raw_json_message(raw_envelope.as_bytes())
            .await
            .expect("raw wire JSON with reversed key order must verify cleanly");
        assert_eq!(*received.lock().unwrap(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rust_authsocket_6_deterministic_initial_response_before_certificate_response() {
        // Run 15 consecutive handshakes where the server's certificate-request
        // listener immediately sends a standalone CertificateResponse upon
        // receiving InitialRequest. Because handle_initial_request now sends
        // InitialResponse BEFORE firing listeners AND the client installs a
        // handshake completion barrier, every single iteration must succeed
        // deterministically without ever dropping or racing CertificateResponse.
        let certifier_key = PrivateKey::from_random().unwrap();
        let certifier_pub = certifier_key.to_public_key();
        let cert_type_b64 = b64_encode(&[0x77; 32]);

        for iter in 0..15 {
            let client_wallet = ProtoWallet::new(PrivateKey::from_random().unwrap());
            let server_wallet = ProtoWallet::new(PrivateKey::from_random().unwrap());
            let server_id = wallet_identity(&server_wallet).await;

            let (t_client, t_server) = pair_transports();
            let client_peer = Arc::new(Peer::new(client_wallet, t_client));
            let server_peer = Arc::new(Peer::new(server_wallet, t_server));

            let mut requested = RequestedCertificateSet::default();
            requested.certifiers.push(certifier_pub.to_der_hex());
            requested.insert(cert_type_b64.clone(), vec![]);
            client_peer.set_certificates_to_request(requested);
            // Allow empty batch via authorizer so standalone empty CertificateResponse
            // from the server listener completes certificate validation cleanly.
            client_peer.set_certificate_authorizer(Arc::new(|_ctx| {
                Box::pin(async { bsv::auth::peer::CertificateAuthorizationDecision::Accept })
            }));

            let cert_received_notify = Arc::new(tokio::sync::Notify::new());
            let cert_received_count = Arc::new(AtomicUsize::new(0));
            {
                let notify = cert_received_notify.clone();
                let count = cert_received_count.clone();
                client_peer.listen_for_certificates_received(Arc::new(move |_id, _certs| {
                    count.fetch_add(1, Ordering::SeqCst);
                    notify.notify_one();
                    Box::pin(async { Ok(()) })
                }));
            }

            // Server listener immediately fires send_certificate_response on InitialRequest.
            let server_weak = Arc::downgrade(&server_peer);
            server_peer.listen_for_certificates_requested(Arc::new(move |requester_id, _req| {
                if let Some(sp) = server_weak.upgrade() {
                    tokio::spawn(async move {
                        let _ = sp
                            .send_certificate_response(&requester_id, Vec::new())
                            .await;
                    });
                }
            }));

            let session = tokio::time::timeout(
                Duration::from_secs(5),
                client_peer.get_authenticated_session(&server_id),
            )
            .await
            .unwrap_or_else(|_| panic!("handshake timed out on iteration {iter}"))
            .unwrap_or_else(|e| panic!("handshake failed on iteration {iter}: {e:?}"));

            assert!(session.is_authenticated);

            // Wait for the server listener's CertificateResponse to be received and validated.
            tokio::time::timeout(Duration::from_secs(5), async {
                while cert_received_count.load(Ordering::SeqCst) == 0 {
                    cert_received_notify.notified().await;
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!("CertificateResponse was raced/dropped on iteration {iter}")
            });
            assert_eq!(cert_received_count.load(Ordering::SeqCst), 1);
        }
    }

    // -----------------------------------------------------------------------
    // P0-6: 402 payment retry creates AT MOST ONE tx, reuses it, refuses
    //       changed requirements, handles X-BSV-Payment casing, aborts on prep fail
    // -----------------------------------------------------------------------

    #[derive(Clone)]
    struct PaymentTrackingWallet {
        inner: Arc<ProtoWallet>,
        tx_payload: Vec<u8>,
        return_txid: Option<String>,
        return_abort_ref: Option<Vec<u8>>,
        mint_calls: Arc<AtomicUsize>,
        send_with_calls: Arc<AtomicUsize>,
        abort_calls: Arc<AtomicUsize>,
        saw_no_send_true: Arc<StdMutex<Vec<bool>>>,
    }

    impl PaymentTrackingWallet {
        fn new(tx_payload: Vec<u8>) -> Self {
            Self {
                inner: Arc::new(ProtoWallet::new(PrivateKey::from_random().unwrap())),
                tx_payload,
                return_txid: Some("aa".repeat(32)),
                return_abort_ref: Some(b"abort-ref-1".to_vec()),
                mint_calls: Arc::new(AtomicUsize::new(0)),
                send_with_calls: Arc::new(AtomicUsize::new(0)),
                abort_calls: Arc::new(AtomicUsize::new(0)),
                saw_no_send_true: Arc::new(StdMutex::new(Vec::new())),
            }
        }
    }

    macro_rules! stub_wallet_method {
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
                Box::pin(async { Err(WalletError::NotImplemented(stringify!($name).to_string())) })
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
                Box::pin(async { Err(WalletError::NotImplemented(stringify!($name).to_string())) })
            }
        };
    }

    #[async_trait]
    impl WalletInterface for PaymentTrackingWallet {
        async fn create_action(
            &self,
            args: CreateActionArgs,
            _originator: Option<&str>,
        ) -> Result<CreateActionResult, WalletError> {
            let is_send_with = args
                .options
                .as_ref()
                .and_then(|o| o.send_with.as_ref())
                .is_some_and(|v| !v.is_empty());
            if is_send_with {
                self.send_with_calls.fetch_add(1, Ordering::SeqCst);
                return Ok(CreateActionResult {
                    txid: None,
                    tx: None,
                    no_send_change: None,
                    send_with_results: None,
                    signable_transaction: None,
                });
            }

            let no_send = args
                .options
                .as_ref()
                .and_then(|o| o.no_send.0)
                .unwrap_or(false);
            self.saw_no_send_true.lock().unwrap().push(no_send);
            let n = self.mint_calls.fetch_add(1, Ordering::SeqCst);

            // Make each mint return a distinct byte payload so we can prove retries
            // reused the EXACT SAME payment transaction.
            let mut tx = self.tx_payload.clone();
            tx.push(n as u8);

            Ok(CreateActionResult {
                txid: self.return_txid.clone(),
                tx: Some(tx),
                no_send_change: None,
                send_with_results: None,
                signable_transaction: self.return_abort_ref.clone().map(|reference| {
                    SignableTransaction {
                        tx: Vec::new(),
                        reference,
                    }
                }),
            })
        }

        async fn abort_action(
            &self,
            _args: AbortActionArgs,
            _originator: Option<&str>,
        ) -> Result<AbortActionResult, WalletError> {
            self.abort_calls.fetch_add(1, Ordering::SeqCst);
            Ok(AbortActionResult { aborted: true })
        }

        async fn get_public_key(
            &self,
            args: GetPublicKeyArgs,
            originator: Option<&str>,
        ) -> Result<GetPublicKeyResult, WalletError> {
            self.inner.get_public_key(args, originator).await
        }

        async fn create_hmac(
            &self,
            args: CreateHmacArgs,
            originator: Option<&str>,
        ) -> Result<CreateHmacResult, WalletError> {
            self.inner.create_hmac(args, originator).await
        }

        async fn verify_hmac(
            &self,
            args: VerifyHmacArgs,
            originator: Option<&str>,
        ) -> Result<VerifyHmacResult, WalletError> {
            self.inner.verify_hmac(args, originator).await
        }

        async fn create_signature(
            &self,
            args: CreateSignatureArgs,
            originator: Option<&str>,
        ) -> Result<CreateSignatureResult, WalletError> {
            self.inner.create_signature(args, originator).await
        }

        async fn verify_signature(
            &self,
            args: VerifySignatureArgs,
            originator: Option<&str>,
        ) -> Result<VerifySignatureResult, WalletError> {
            self.inner.verify_signature(args, originator).await
        }

        stub_wallet_method!(sign_action, SignActionArgs, SignActionResult);
        stub_wallet_method!(list_actions, ListActionsArgs, ListActionsResult);
        stub_wallet_method!(
            internalize_action,
            InternalizeActionArgs,
            InternalizeActionResult
        );
        stub_wallet_method!(list_outputs, ListOutputsArgs, ListOutputsResult);
        stub_wallet_method!(
            relinquish_output,
            RelinquishOutputArgs,
            RelinquishOutputResult
        );
        stub_wallet_method!(
            reveal_counterparty_key_linkage,
            RevealCounterpartyKeyLinkageArgs,
            RevealCounterpartyKeyLinkageResult
        );
        stub_wallet_method!(
            reveal_specific_key_linkage,
            RevealSpecificKeyLinkageArgs,
            RevealSpecificKeyLinkageResult
        );
        stub_wallet_method!(encrypt, EncryptArgs, EncryptResult);
        stub_wallet_method!(decrypt, DecryptArgs, DecryptResult);
        stub_wallet_method!(acquire_certificate, AcquireCertificateArgs, Certificate);
        stub_wallet_method!(
            list_certificates,
            ListCertificatesArgs,
            ListCertificatesResult
        );
        stub_wallet_method!(
            prove_certificate,
            ProveCertificateArgs,
            ProveCertificateResult
        );
        stub_wallet_method!(
            relinquish_certificate,
            RelinquishCertificateArgs,
            RelinquishCertificateResult
        );
        stub_wallet_method!(
            discover_by_identity_key,
            DiscoverByIdentityKeyArgs,
            DiscoverCertificatesResult
        );
        stub_wallet_method!(
            discover_by_attributes,
            DiscoverByAttributesArgs,
            DiscoverCertificatesResult
        );
        stub_wallet_method!(is_authenticated, AuthenticatedResult);
        stub_wallet_method!(wait_for_authentication, AuthenticatedResult);
        stub_wallet_method!(get_height, GetHeightResult);
        stub_wallet_method!(get_header_for_height, GetHeaderArgs, GetHeaderResult);
        stub_wallet_method!(get_network, GetNetworkResult);
        stub_wallet_method!(get_version, GetVersionResult);
    }

    fn base64_decode_test(s: &str) -> Vec<u8> {
        let s = s.trim_end_matches('=');
        let mut out = Vec::new();
        let mut buf: u32 = 0;
        let mut bits: u32 = 0;
        for b in s.bytes() {
            let v = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => continue,
            };
            buf = (buf << 6) | v as u32;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((buf >> bits) as u8);
                buf &= (1 << bits) - 1;
            }
        }
        out
    }

    fn hex_encode_test(data: &[u8]) -> String {
        let mut s = String::with_capacity(data.len() * 2);
        for b in data {
            s.push(char::from(b"0123456789abcdef"[(b >> 4) as usize]));
            s.push(char::from(b"0123456789abcdef"[(b & 0x0f) as usize]));
        }
        s
    }

    type Brc105ScriptEntry = (u16, u64, String, Vec<u8>);

    struct Brc105Responder {
        server_wallet: Arc<ProtoWallet>,
        server_id: String,
        server_session_nonce: String,
        client_session_nonce: Arc<StdMutex<String>>,
        script: Arc<StdMutex<Vec<Brc105ScriptEntry>>>,
        observed_payments: Arc<StdMutex<Vec<Option<String>>>>,
    }

    fn sign_blocking(wallet: Arc<ProtoWallet>, args: CreateSignatureArgs) -> Vec<u8> {
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(async { wallet.create_signature(args, None).await.unwrap().signature })
        })
        .join()
        .unwrap()
    }

    impl Respond for Brc105Responder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            if req.url.path() == "/.well-known/auth" {
                let body: AuthMessage = serde_json::from_slice(&req.body).unwrap();
                let peer_initial = body.initial_nonce.unwrap();
                *self.client_session_nonce.lock().unwrap() = peer_initial.clone();
                let peer_pub =
                    bsv::primitives::public_key::PublicKey::from_string(&body.identity_key)
                        .unwrap();
                let mut sign_data = base64_decode_test(&peer_initial);
                sign_data.extend_from_slice(&base64_decode_test(&self.server_session_nonce));
                let key_id = format!("{} {}", peer_initial, self.server_session_nonce);
                let sig = sign_blocking(
                    self.server_wallet.clone(),
                    CreateSignatureArgs {
                        data: Some(sign_data),
                        hash_to_directly_sign: None,
                        protocol_id: Protocol {
                            security_level: 2,
                            protocol: "auth message signature".to_string(),
                        },
                        key_id,
                        counterparty: Counterparty {
                            counterparty_type: CounterpartyType::Other,
                            public_key: Some(peer_pub),
                        },
                        privileged: false,
                        privileged_reason: None,
                        seek_permission: None,
                    },
                );

                return ResponseTemplate::new(200).set_body_json(AuthMessage {
                    version: AUTH_VERSION.to_string(),
                    message_type: MessageType::InitialResponse,
                    identity_key: self.server_id.clone(),
                    nonce: None,
                    your_nonce: Some(peer_initial),
                    initial_nonce: Some(self.server_session_nonce.clone()),
                    certificates: None,
                    requested_certificates: None,
                    payload: None,
                    signature: Some(sig),
                });
            }

            let payment_hdr = req
                .headers
                .get("x-bsv-payment")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            self.observed_payments.lock().unwrap().push(payment_hdr);

            let (status, sats, prefix, body) = self.script.lock().unwrap().remove(0);

            let client_id = req
                .headers
                .get(HEADER_IDENTITY_KEY)
                .unwrap()
                .to_str()
                .unwrap();
            let req_id_b64 = req
                .headers
                .get(HEADER_REQUEST_ID)
                .unwrap()
                .to_str()
                .unwrap();
            let req_id_bytes = base64_decode_test(req_id_b64);
            let client_session_nonce = self.client_session_nonce.lock().unwrap().clone();

            let mut resp_headers: Vec<(String, String)> = Vec::new();
            if status == 402 {
                resp_headers.push(("x-bsv-payment-version".to_string(), "1.0".to_string()));
                resp_headers.push((
                    "x-bsv-payment-satoshis-required".to_string(),
                    sats.to_string(),
                ));
                resp_headers.push(("x-bsv-payment-derivation-prefix".to_string(), prefix));
            }

            let payload_to_sign =
                serialize_response_payload(&req_id_bytes, status, &resp_headers, &body);
            let server_msg_nonce = b64_encode(&bsv::primitives::random::random_bytes(32));
            let client_pub =
                bsv::primitives::public_key::PublicKey::from_string(client_id).unwrap();
            let key_id = format!("{} {}", server_msg_nonce, client_session_nonce);
            let sig = sign_blocking(
                self.server_wallet.clone(),
                CreateSignatureArgs {
                    data: Some(payload_to_sign),
                    hash_to_directly_sign: None,
                    protocol_id: Protocol {
                        security_level: 2,
                        protocol: "auth message signature".to_string(),
                    },
                    key_id,
                    counterparty: Counterparty {
                        counterparty_type: CounterpartyType::Other,
                        public_key: Some(client_pub),
                    },
                    privileged: false,
                    privileged_reason: None,
                    seek_permission: None,
                },
            );

            let mut tpl = ResponseTemplate::new(status)
                .insert_header(HEADER_AUTH_VERSION, AUTH_VERSION)
                .insert_header(HEADER_IDENTITY_KEY, self.server_id.as_str())
                .insert_header(HEADER_NONCE, server_msg_nonce.as_str())
                .insert_header(HEADER_YOUR_NONCE, client_session_nonce.as_str())
                .insert_header(HEADER_REQUEST_ID, req_id_b64)
                .insert_header(HEADER_SIGNATURE, hex_encode_test(&sig).as_str());
            for (k, v) in &resp_headers {
                tpl = tpl.insert_header(k.as_str(), v.as_str());
            }
            if !body.is_empty() {
                tpl = tpl.set_body_bytes(body);
            }
            tpl
        }
    }

    async fn mount_brc105_server(
        script: Vec<(u16, u64, String, Vec<u8>)>,
    ) -> (MockServer, Arc<StdMutex<Vec<Option<String>>>>) {
        let server = MockServer::start().await;
        let server_wallet = Arc::new(ProtoWallet::new(PrivateKey::from_random().unwrap()));
        let server_id = wallet_identity(&server_wallet).await;
        let server_session_nonce = create_nonce(&*server_wallet).await.unwrap();
        let observed = Arc::new(StdMutex::new(Vec::new()));
        let responder = Brc105Responder {
            server_wallet,
            server_id,
            server_session_nonce,
            client_session_nonce: Arc::new(StdMutex::new(String::new())),
            script: Arc::new(StdMutex::new(script)),
            observed_payments: observed.clone(),
        };
        Mock::given(wiremock::matchers::any())
            .respond_with(responder)
            .mount(&server)
            .await;
        (server, observed)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn p0_6_402_retry_mints_once_reuses_exact_tx_and_rejects_changed_terms() {
        // Scenario A: 402 -> retry #1 gets identical 402 -> retry #2 succeeds with 200.
        // Wallet must mint ONLY ONE tx (with no_send: true), broadcast once via send_with,
        // and both paid retries must send the EXACT SAME x-bsv-payment header!
        let (server, observed) = mount_brc105_server(vec![
            (402, 100, "prefix-1".to_string(), b"pay".to_vec()),
            (402, 100, "prefix-1".to_string(), b"retry".to_vec()),
            (200, 0, String::new(), b"paid-ok".to_vec()),
        ])
        .await;
        let wallet = PaymentTrackingWallet::new(b"atomic-beef-tx".to_vec());
        let client = AuthFetch::new(wallet.clone());

        let resp = client
            .fetch_with_options(
                &format!("{}/paid", server.uri()),
                "GET",
                None,
                None,
                FetchOptions {
                    payment_retry_attempts: Some(3),
                },
            )
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"paid-ok");
        assert_eq!(
            wallet.mint_calls.load(Ordering::SeqCst),
            1,
            "must mint at most ONE payment transaction across retries (no double-spend)"
        );
        assert_eq!(wallet.send_with_calls.load(Ordering::SeqCst), 1);
        assert_eq!(*wallet.saw_no_send_true.lock().unwrap(), vec![true]);

        let seen = observed.lock().unwrap().clone();
        assert_eq!(seen.len(), 3);
        assert!(seen[0].is_none());
        assert!(seen[1].is_some());
        assert_eq!(
            seen[1], seen[2],
            "all retries must reuse the exact same x-bsv-payment payload"
        );

        // Scenario B: Changed satoshis on second 402 -> refuse immediately without minting a 2nd tx.
        let (server_b, _) = mount_brc105_server(vec![
            (402, 100, "prefix-1".to_string(), Vec::new()),
            (402, 250, "prefix-1".to_string(), Vec::new()),
        ])
        .await;
        let wallet_b = PaymentTrackingWallet::new(b"atomic-beef-b".to_vec());
        let client_b = AuthFetch::new(wallet_b.clone());
        let err = client_b
            .fetch(&format!("{}/paid", server_b.uri()), "GET", None, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, AuthError::Payment(ref m) if m.contains("changed")),
            "expected changed-terms Payment error, got {err:?}"
        );
        assert_eq!(wallet_b.mint_calls.load(Ordering::SeqCst), 1);

        // Scenario C: Caller already supplied X-BSV-Payment (mixed case) -> refuse with 0 mints.
        let (server_c, _) =
            mount_brc105_server(vec![(402, 100, "prefix-1".to_string(), Vec::new())]).await;
        let wallet_c = PaymentTrackingWallet::new(b"atomic-beef-c".to_vec());
        let client_c = AuthFetch::new(wallet_c.clone());
        let mut pre_paid = HashMap::new();
        pre_paid.insert("X-BSV-Payment".to_string(), "{}".to_string());
        let err = client_c
            .fetch(
                &format!("{}/paid", server_c.uri()),
                "GET",
                None,
                Some(pre_paid),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::Payment(_)));
        assert_eq!(wallet_c.mint_calls.load(Ordering::SeqCst), 0);

        // Scenario D: Pre-validation fails (oversized tx > 256 KiB header limit) ->
        // abort_action MUST be called and send_with MUST NOT be called.
        let (server_d, _) =
            mount_brc105_server(vec![(402, 100, "prefix-1".to_string(), Vec::new())]).await;
        let wallet_d = PaymentTrackingWallet::new(vec![0x55; 210_000]); // base64 > 256 KiB
        let client_d = AuthFetch::new(wallet_d.clone());
        let err = client_d
            .fetch(&format!("{}/paid", server_d.uri()), "GET", None, None)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::Payment(_)));
        assert_eq!(wallet_d.mint_calls.load(Ordering::SeqCst), 1);
        assert_eq!(wallet_d.abort_calls.load(Ordering::SeqCst), 1);
        assert_eq!(wallet_d.send_with_calls.load(Ordering::SeqCst), 0);
    }

    // -----------------------------------------------------------------------
    // P1-8: WebSocketTransport::subscribe() inside Tokio runtime does not panic
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn p1_8_websocket_transport_subscribe_inside_tokio_runtime_does_not_panic() {
        let wallet = ProtoWallet::new(PrivateKey::from_random().unwrap());
        let ws = Arc::new(WebSocketTransport::new("ws://127.0.0.1:1", None));
        // Peer::new synchronously invokes Transport::subscribe() inside this Tokio task.
        let _peer = Peer::new(wallet, ws.clone());
        ws.disconnect().await.unwrap();
        assert!(!ws.is_connected());
    }

    // -----------------------------------------------------------------------
    // P0-5: Peer rejects spoofed identityKey in CertificateRequest/Response
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn p0_5_peer_rejects_spoofed_identity_key_in_certificate_frames() {
        let wallet_a = Arc::new(ProtoWallet::new(PrivateKey::from_random().unwrap()));
        let wallet_b = Arc::new(ProtoWallet::new(PrivateKey::from_random().unwrap()));
        let victim_pub = PrivateKey::from_random()
            .unwrap()
            .to_public_key()
            .to_der_hex();
        let id_b = wallet_identity(wallet_b.as_ref()).await;

        let (t_a, t_b) = pair_transports();
        let peer_a = Peer::new(wallet_a.clone(), t_a);
        let peer_b = Peer::new(wallet_b.clone(), t_b);

        let session_a = peer_a.get_authenticated_session(&id_b).await.unwrap();

        // Spoofed CertificateRequest: valid session your_nonce, valid signature from A,
        // but identity_key claims victim_pub.
        let req_nonce = create_nonce(wallet_a.as_ref()).await.unwrap();
        let mut req_set = RequestedCertificateSet::default();
        req_set.certifiers.push(victim_pub.clone());
        let req_json = serde_json::to_vec(&req_set).unwrap();
        let req_sig = wallet_a
            .create_signature(
                CreateSignatureArgs {
                    data: Some(req_json),
                    hash_to_directly_sign: None,
                    protocol_id: Protocol {
                        security_level: 2,
                        protocol: "auth message signature".to_string(),
                    },
                    key_id: format!("{} {}", req_nonce, session_a.peer_nonce),
                    counterparty: Counterparty {
                        counterparty_type: CounterpartyType::Other,
                        public_key: Some(
                            bsv::primitives::public_key::PublicKey::from_string(&id_b).unwrap(),
                        ),
                    },
                    privileged: false,
                    privileged_reason: None,
                    seek_permission: None,
                },
                None,
            )
            .await
            .unwrap()
            .signature;
        let err = peer_b
            .dispatch_message(AuthMessage {
                version: AUTH_VERSION.to_string(),
                message_type: MessageType::CertificateRequest,
                identity_key: victim_pub.clone(),
                nonce: Some(req_nonce),
                your_nonce: Some(session_a.peer_nonce.clone()),
                initial_nonce: None,
                certificates: None,
                requested_certificates: Some(req_set),
                payload: None,
                signature: Some(req_sig),
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, AuthError::InvalidMessage(_)),
            "spoofed identityKey in CertificateRequest must be rejected, got {err:?}"
        );

        // Spoofed CertificateResponse: valid session your_nonce, valid signature from A,
        // but identity_key claims victim_pub.
        let resp_nonce = create_nonce(wallet_a.as_ref()).await.unwrap();
        let resp_sig = wallet_a
            .create_signature(
                CreateSignatureArgs {
                    data: Some(b"[]".to_vec()),
                    hash_to_directly_sign: None,
                    protocol_id: Protocol {
                        security_level: 2,
                        protocol: "auth message signature".to_string(),
                    },
                    key_id: format!("{} {}", resp_nonce, session_a.peer_nonce),
                    counterparty: Counterparty {
                        counterparty_type: CounterpartyType::Other,
                        public_key: Some(
                            bsv::primitives::public_key::PublicKey::from_string(&id_b).unwrap(),
                        ),
                    },
                    privileged: false,
                    privileged_reason: None,
                    seek_permission: None,
                },
                None,
            )
            .await
            .unwrap()
            .signature;
        let err = peer_b
            .dispatch_message(AuthMessage {
                version: AUTH_VERSION.to_string(),
                message_type: MessageType::CertificateResponse,
                identity_key: victim_pub,
                nonce: Some(resp_nonce),
                your_nonce: Some(session_a.peer_nonce),
                initial_nonce: None,
                certificates: Some(Vec::new()),
                requested_certificates: None,
                payload: None,
                signature: Some(resp_sig),
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, AuthError::InvalidMessage(_)),
            "spoofed identityKey in CertificateResponse must be rejected, got {err:?}"
        );
    }

    // -----------------------------------------------------------------------
    // P0-3: Unauthenticated spoofed InitialRequest cannot shadow an
    //       established authenticated Peer session
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn p0_3_peer_unauthenticated_initial_request_cannot_shadow_authenticated_session() {
        let wallet_alice = Arc::new(ProtoWallet::new(PrivateKey::from_random().unwrap()));
        let wallet_bob = Arc::new(ProtoWallet::new(PrivateKey::from_random().unwrap()));
        let id_alice = wallet_identity(wallet_alice.as_ref()).await;
        let id_bob = wallet_identity(wallet_bob.as_ref()).await;

        let (t_alice, t_bob) = pair_transports();
        let peer_alice = Peer::new(wallet_alice.clone(), t_alice);
        let peer_bob = Peer::new(wallet_bob.clone(), t_bob);

        // Alice initiates handshake and sends a signed general message so Bob promotes
        // Alice's responder session to `is_authenticated: true`.
        let mut bob_rx = peer_bob.on_general_message().unwrap();
        let mut alice_rx = peer_alice.on_general_message().unwrap();

        peer_alice
            .send_message(&id_bob, b"hello-bob".to_vec())
            .await
            .unwrap();
        let (sender, payload) = tokio::time::timeout(Duration::from_secs(5), bob_rx.recv())
            .await
            .expect("Bob must receive Alice's first signed general message")
            .expect("bob general channel open");
        assert_eq!(sender, id_alice);
        assert_eq!(payload, b"hello-bob");

        // Attacker injects a spoofed unauthenticated InitialRequest claiming Alice's identityKey.
        let attacker_nonce = b64_encode(&bsv::primitives::random::random_bytes(48));
        peer_bob
            .dispatch_message(AuthMessage {
                version: AUTH_VERSION.to_string(),
                message_type: MessageType::InitialRequest,
                identity_key: id_alice.clone(),
                nonce: None,
                your_nonce: None,
                initial_nonce: Some(attacker_nonce),
                certificates: None,
                requested_certificates: None,
                payload: None,
                signature: None,
            })
            .await
            .unwrap();

        // Bob sends a general message back to Alice — it MUST still use Alice's
        // authenticated session and be received & verified by Alice!
        peer_bob
            .send_message(&id_alice, b"reply-to-real-alice".to_vec())
            .await
            .unwrap();
        let (reply_sender, reply_payload) =
            tokio::time::timeout(Duration::from_secs(5), alice_rx.recv())
                .await
                .expect("Alice must receive Bob's reply on her unshadowed authenticated session")
                .expect("alice general channel open");
        assert_eq!(reply_sender, id_bob);
        assert_eq!(reply_payload, b"reply-to-real-alice");
    }
}
