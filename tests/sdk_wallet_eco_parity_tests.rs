//! Comprehensive parity tests for the SDK Wallet, BRC-100, Overlay, Storage,
//! Remittance (BRC-29), Messaging (BRC-77), and Ecosystem Services fixes.
//!
//! Covers every P0 (`P0-1`..`P0-8`), P1 (`P1-1`..`P1-10`), and `P2-6` finding
//! across all three cargo feature profiles (`--no-default-features`,
//! `--features serde`, `--all-features`).

use bsv::primitives::private_key::PrivateKey;
use bsv::services::messages::{sign_with_wallet, verify_with_expected_signer, verify_with_wallet};
use bsv::wallet::cached_key_deriver::CachedKeyDeriver;
use bsv::wallet::error::WalletError;
use bsv::wallet::interfaces::{
    CreateActionArgs, CreateActionOutput, CreateSignatureArgs, EncryptArgs, GetPublicKeyArgs,
    ListOutputsArgs, OutputInclude, QueryMode, VerifySignatureArgs, WalletInterface,
};
use bsv::wallet::key_deriver::KeyDeriver;
use bsv::wallet::proto_wallet::ProtoWallet;
use bsv::wallet::serializer::create_action::{
    deserialize_create_action_args, serialize_create_action_args,
};
use bsv::wallet::serializer::frame::{
    read_request_frame, read_result_frame, try_write_request_frame, write_result_frame,
    RequestFrame, MAX_ORIGINATOR_BYTES,
};
use bsv::wallet::serializer::list_outputs::{
    deserialize_list_outputs_args, serialize_list_outputs_args,
};
use bsv::wallet::types::{
    BooleanDefaultFalse, BooleanDefaultTrue, Counterparty, CounterpartyType, Protocol,
};
use bsv::wallet::validation::{validate_encrypt_args, validate_list_outputs_args};

async fn wallet_identity_key(
    wallet: &dyn WalletInterface,
) -> bsv::primitives::public_key::PublicKey {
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
        .expect("get_public_key(identity_key=true)")
        .public_key
}

// ===========================================================================
// Core (no-default-features) tests: P0-3, P1-1, P1-2, P1-3, P1-7, P1-10, P2-6
// ===========================================================================

#[test]
fn p0_3_request_frame_enforces_originator_max_250_bytes() {
    let ok_originator = "a".repeat(MAX_ORIGINATOR_BYTES);
    let ok_frame = RequestFrame {
        call: 1,
        originator: ok_originator.clone(),
        params: vec![1, 2, 3],
    };
    let encoded = try_write_request_frame(&ok_frame).expect("250-byte originator must encode");
    let decoded = read_request_frame(&encoded).expect("250-byte originator must decode");
    assert_eq!(decoded.originator, ok_originator);
    assert_eq!(decoded.params, vec![1, 2, 3]);

    let too_long = RequestFrame {
        call: 1,
        originator: "a".repeat(MAX_ORIGINATOR_BYTES + 1),
        params: vec![],
    };
    assert!(
        try_write_request_frame(&too_long).is_err(),
        "251-byte originator must be rejected on encode"
    );

    let mut bad_wire = vec![1u8, 251u8];
    bad_wire.extend(std::iter::repeat_n(b'a', 251));
    assert!(
        read_request_frame(&bad_wire).is_err(),
        "251-byte originator must be rejected on decode"
    );
}

#[test]
fn p0_3_p1_1_wallet_serializer_roundtrip_and_truncated_input_safety() {
    let args = CreateActionArgs {
        description: "Parity test action".to_string(),
        input_beef: None,
        inputs: Some(vec![]),
        outputs: Some(vec![CreateActionOutput {
            locking_script: Some(vec![0x51]),
            satoshis: 42,
            output_description: "test output".to_string(),
            basket: Some("my-basket".to_string()),
            custom_instructions: Some("{\"k\":\"v\"}".to_string()),
            tags: Some(vec!["tag-1".to_string(), "tag-2".to_string()]),
        }]),
        lock_time: Some(0),
        version: Some(1),
        labels: Some(vec!["lbl".to_string()]),
        options: None,
        reference: None,
    };
    let bytes = serialize_create_action_args(&args).expect("serialize createAction");
    let roundtrip = deserialize_create_action_args(&bytes).expect("deserialize createAction");
    assert_eq!(roundtrip.description, args.description);
    let outs = roundtrip.outputs.expect("outputs present");
    assert_eq!(outs.len(), 1);
    assert_eq!(outs[0].basket.as_deref(), Some("my-basket"));
    assert_eq!(
        outs[0].tags.as_deref(),
        Some(&["tag-1".to_string(), "tag-2".to_string()][..])
    );
    assert_eq!(
        outs[0].custom_instructions.as_deref(),
        Some("{\"k\":\"v\"}")
    );

    // Truncated bytes must return Err, never panic or OOM.
    assert!(deserialize_create_action_args(&bytes[..bytes.len() / 2]).is_err());

    let list_args = ListOutputsArgs {
        basket: "atlas-conformance".to_string(),
        tags: vec!["t1".to_string()],
        tag_query_mode: Some(QueryMode::All),
        include: Some(OutputInclude::EntireTransactions),
        include_custom_instructions: BooleanDefaultFalse(Some(true)),
        include_tags: BooleanDefaultFalse(Some(true)),
        include_labels: BooleanDefaultFalse(Some(false)),
        limit: Some(50),
        offset: Some(0),
        seek_permission: BooleanDefaultTrue(Some(true)),
    };
    let list_bytes = serialize_list_outputs_args(&list_args).expect("serialize listOutputs");
    let list_rt = deserialize_list_outputs_args(&list_bytes).expect("deserialize listOutputs");
    assert_eq!(list_rt.basket, "atlas-conformance");
    assert_eq!(list_rt.tags, vec!["t1"]);
    assert_eq!(list_rt.limit, Some(50));
}

#[test]
fn p1_2_wallet_validation_matches_ts_brc100_rules() {
    let make_list = |basket: &str| ListOutputsArgs {
        basket: basket.to_string(),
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
    // TS accepts hyphens, spaces, and "admin" prefixes in basket names.
    assert!(validate_list_outputs_args(&make_list("atlas-conformance")).is_ok());
    assert!(validate_list_outputs_args(&make_list("admin tools")).is_ok());
    assert!(validate_list_outputs_args(&make_list("my-basket")).is_ok());
    assert!(validate_list_outputs_args(&make_list("")).is_err());
    assert!(validate_list_outputs_args(&make_list(&"x".repeat(301))).is_err());

    // Protocol names starting with 'p' are valid; only standalone "p" or "p <...>" is reserved.
    let make_encrypt = |protocol_name: &str| EncryptArgs {
        protocol_id: Protocol {
            security_level: 2,
            protocol: protocol_name.to_string(),
        },
        key_id: "1".to_string(),
        counterparty: Counterparty {
            counterparty_type: CounterpartyType::Self_,
            public_key: None,
        },
        plaintext: vec![1, 2, 3],
        privileged: false,
        privileged_reason: None,
        seek_permission: None,
    };
    assert!(validate_encrypt_args(&make_encrypt("payment request auth")).is_ok());
    assert!(validate_encrypt_args(&make_encrypt("policy")).is_ok());
    assert!(validate_encrypt_args(&make_encrypt("p reserved")).is_err());
    assert!(validate_encrypt_args(&make_encrypt("foo protocol")).is_err());
    assert!(validate_encrypt_args(&make_encrypt("double  space")).is_err());
}

#[test]
fn p1_7_wallet_result_frame_preserves_protocol_error_code() {
    let err = WalletError::Protocol {
        code: 42,
        message: "user denied permission".to_string(),
    };
    let frame = write_result_frame(None, Some(&err));
    let decoded = read_result_frame(&frame).expect_err("error frame must decode as Err");
    match decoded {
        WalletError::Protocol { code, message } => {
            assert_eq!(code, 42);
            assert_eq!(message, "user denied permission");
        }
        other => panic!("expected WalletError::Protocol, got {other:?}"),
    }
}

#[tokio::test]
async fn p1_7_proto_wallet_sign_verify_for_self_and_anyone() {
    let signer_key = PrivateKey::from_random().unwrap();
    let signer = ProtoWallet::new(signer_key);
    let signer_pub = wallet_identity_key(&signer).await;
    let anyone = ProtoWallet::anyone();

    let protocol = Protocol {
        security_level: 2,
        protocol: "parity sign test".to_string(),
    };
    let payload = b"hello brc-100".to_vec();

    // Sign with counterparty = anyone, verify with ProtoWallet::anyone() using counterparty = signer_pub.
    let sig = signer
        .create_signature(
            CreateSignatureArgs {
                data: Some(payload.clone()),
                hash_to_directly_sign: None,
                protocol_id: protocol.clone(),
                key_id: "k1".to_string(),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Anyone,
                    public_key: None,
                },
                privileged: false,
                privileged_reason: None,
                seek_permission: None,
            },
            None,
        )
        .await
        .expect("create_signature");

    let verify_ok = anyone
        .verify_signature(
            VerifySignatureArgs {
                data: Some(payload.clone()),
                hash_to_directly_verify: None,
                signature: sig.signature.clone(),
                protocol_id: protocol.clone(),
                key_id: "k1".to_string(),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Other,
                    public_key: Some(signer_pub.clone()),
                },
                for_self: Some(false),
                privileged: false,
                privileged_reason: None,
                seek_permission: None,
            },
            None,
        )
        .await
        .expect("verify_signature");
    assert!(verify_ok.valid);

    let verify_tampered = anyone
        .verify_signature(
            VerifySignatureArgs {
                data: Some(b"tampered".to_vec()),
                hash_to_directly_verify: None,
                signature: sig.signature,
                protocol_id: protocol,
                key_id: "k1".to_string(),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Other,
                    public_key: Some(signer_pub),
                },
                for_self: Some(false),
                privileged: false,
                privileged_reason: None,
                seek_permission: None,
            },
            None,
        )
        .await;
    assert!(
        matches!(verify_tampered, Err(WalletError::InvalidSignature)),
        "tampered signature must return WalletError::InvalidSignature, got {verify_tampered:?}"
    );
}

#[test]
fn p2_6_cached_key_deriver_matches_key_deriver_and_evicts() {
    let root = PrivateKey::from_random().unwrap();
    let plain = KeyDeriver::new(root.clone());
    let cached = CachedKeyDeriver::new(root, Some(2));
    let counterparty = Counterparty {
        counterparty_type: CounterpartyType::Self_,
        public_key: None,
    };

    for idx in 0..5 {
        let proto = Protocol {
            security_level: 1,
            protocol: format!("cache test {idx}"),
        };
        let key_id = format!("id-{idx}");
        let p_pub = plain
            .derive_public_key(&proto, &key_id, &counterparty, true)
            .unwrap();
        let c_pub_1 = cached
            .derive_public_key(&proto, &key_id, &counterparty, true)
            .unwrap();
        let c_pub_2 = cached
            .derive_public_key(&proto, &key_id, &counterparty, true)
            .unwrap();
        assert_eq!(p_pub.to_der(), c_pub_1.to_der());
        assert_eq!(c_pub_1.to_der(), c_pub_2.to_der());

        let p_priv = plain
            .derive_private_key(&proto, &key_id, &counterparty)
            .unwrap();
        let c_priv = cached
            .derive_private_key(&proto, &key_id, &counterparty)
            .unwrap();
        assert_eq!(p_priv.to_hex(), c_priv.to_hex());

        let p_sym = plain
            .derive_symmetric_key(&proto, &key_id, &counterparty)
            .unwrap();
        let c_sym = cached
            .derive_symmetric_key(&proto, &key_id, &counterparty)
            .unwrap();
        assert_eq!(p_sym.to_bytes(), c_sym.to_bytes());
    }
}

#[tokio::test]
async fn p1_10_brc77_signed_message_wallet_and_expected_signer() {
    let alice_key = PrivateKey::from_random().unwrap();
    let bob_key = PrivateKey::from_random().unwrap();
    let mallory_key = PrivateKey::from_random().unwrap();

    let alice = ProtoWallet::new(alice_key);
    let bob = ProtoWallet::new(bob_key.clone());
    let bob_pub = wallet_identity_key(&bob).await;
    let alice_pub = wallet_identity_key(&alice).await;
    let mallory_pub = mallory_key.to_public_key();

    let msg = b"BRC-77 parity payload";

    // Specific verifier round-trip via wallet.
    let signed = sign_with_wallet(msg, &alice, Some(&bob_pub), None)
        .await
        .expect("sign_with_wallet");
    let verified_signer = verify_with_wallet(&signed, msg, Some(&bob), Some(&alice_pub), None)
        .await
        .expect("verify_with_wallet");
    assert_eq!(verified_signer.to_der(), alice_pub.to_der());

    // Expected signer matches Alice (raw key helper) -> ok.
    let verified_raw = verify_with_expected_signer(&signed, msg, Some(&bob_key), Some(&alice_pub))
        .expect("expected signer match");
    assert_eq!(verified_raw.to_der(), alice_pub.to_der());

    // Expected signer is Mallory (wrong signer) -> rejected BEFORE recipient check!
    let wrong_signer = verify_with_expected_signer(&signed, msg, None, Some(&mallory_pub));
    assert!(
        wrong_signer.is_err(),
        "wrong expected signer must be rejected before recipient check"
    );

    // Anyone-verifiable wallet round-trip.
    let signed_anyone = sign_with_wallet(msg, &alice, None, None)
        .await
        .expect("sign_with_wallet anyone");
    let anyone_signer = verify_with_wallet(&signed_anyone, msg, None, Some(&alice_pub), None)
        .await
        .expect("verify anyone");
    assert_eq!(anyone_signer.to_der(), alice_pub.to_der());
}

// ===========================================================================
// Serde tests (run under --features serde and --all-features): P0-4
// ===========================================================================

#[cfg(feature = "serde")]
mod serde_parity {
    use super::*;
    use bsv::wallet::interfaces::InternalizeActionArgs;

    #[test]
    fn p0_4_wallet_json_camel_case_and_ts_wire_shapes() {
        let proto = Protocol {
            security_level: 2,
            protocol: "my protocol name".to_string(),
        };
        let proto_json = serde_json::to_value(&proto).unwrap();
        assert_eq!(proto_json, serde_json::json!([2, "my protocol name"]));
        let proto_rt: Protocol = serde_json::from_value(proto_json).unwrap();
        assert_eq!(proto_rt.security_level, proto.security_level);
        assert_eq!(proto_rt.protocol, proto.protocol);

        let cp_self = Counterparty {
            counterparty_type: CounterpartyType::Self_,
            public_key: None,
        };
        assert_eq!(
            serde_json::to_value(&cp_self).unwrap(),
            serde_json::json!("self")
        );

        let cp_anyone = Counterparty {
            counterparty_type: CounterpartyType::Anyone,
            public_key: None,
        };
        assert_eq!(
            serde_json::to_value(&cp_anyone).unwrap(),
            serde_json::json!("anyone")
        );

        let args = GetPublicKeyArgs {
            identity_key: true,
            protocol_id: None,
            key_id: None,
            counterparty: None,
            privileged: false,
            privileged_reason: None,
            for_self: Some(true),
            seek_permission: None,
        };
        let v = serde_json::to_value(&args).unwrap();
        assert_eq!(v["identityKey"], serde_json::json!(true));
        assert_eq!(v["forSelf"], serde_json::json!(true));

        let ia = InternalizeActionArgs {
            tx: vec![1, 2, 3],
            outputs: vec![],
            description: "internalize test".to_string(),
            labels: Some(vec!["lbl".to_string()]),
            seek_permission: BooleanDefaultTrue(Some(true)),
        };
        let ia_v = serde_json::to_value(&ia).unwrap();
        assert_eq!(ia_v["tx"], serde_json::json!([1, 2, 3]));
        assert_eq!(ia_v["seekPermission"], serde_json::json!(true));
    }
}

// ===========================================================================
// Network tests (run under --all-features): P0-1, P0-2, P0-5, P0-6, P0-7,
// P0-8, P1-4, P1-5, P1-6, P1-8, P1-9
// ===========================================================================

#[cfg(feature = "network")]
mod network_parity {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use indexmap::IndexMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use bsv::primitives::hash::sha256;
    use bsv::remittance::modules::brc29::{
        Brc29OptionTerms, Brc29RemittanceModule, Brc29RemittanceModuleConfig,
        Brc29SettlementArtifact, Brc29SettlementCustomInstructions, InternalizeProtocol,
    };
    use bsv::remittance::remittance_module::{AcceptSettlementResult, RemittanceModule};
    use bsv::remittance::types::{
        Amount, InstrumentBase, Invoice, ModuleContext, RemittanceKind, Unit,
    };
    use bsv::script::locking_script::LockingScript;
    use bsv::script::templates::push_drop::{self, LockPosition, PushDrop};
    use bsv::script::unlocking_script::UnlockingScript;
    use bsv::services::identity::{Contact, ContactsManager, IdentityClient};
    use bsv::services::kvstore::{
        GlobalKvStore, KvStoreConfig, KvStoreGetOptions, KvStoreQuery, LocalKvStore,
        LocalKvStoreConfig,
    };
    use bsv::services::overlay_tools::{
        AdmittanceInstructions, LookupResolver, LookupResolverConfig, Network,
        OverlayAdminTokenTemplate, OverlayBroadcastFacilitator, TaggedBEEF, TopicBroadcaster,
        TopicBroadcasterConfig, STEAK,
    };
    use bsv::services::registry::{
        BasketDefinitionData, CertificateDefinitionData, CertificateFieldDescriptor,
        DefinitionData, DefinitionType, ProtocolDefinitionData, RegistryClient,
    };
    use bsv::services::storage::{
        build_upload_headers, decode_and_verify_uhrp_advertisement, read_compact_size_strict,
        validate_public_https_url,
    };
    use bsv::services::ServicesError;
    use bsv::transaction::beef::{Beef, ATOMIC_BEEF, BEEF_V2};
    use bsv::transaction::transaction::Transaction;
    use bsv::transaction::transaction_input::TransactionInput;
    use bsv::transaction::transaction_output::TransactionOutput;
    use bsv::wallet::interfaces::{
        AbortActionArgs, AbortActionResult, AcquireCertificateArgs, AuthenticatedResult,
        Certificate, CertificateType, CreateActionResult, CreateHmacArgs, CreateHmacResult,
        CreateSignatureResult, DecryptArgs, DecryptResult, DiscoverByAttributesArgs,
        DiscoverByIdentityKeyArgs, DiscoverCertificatesResult, EncryptResult, GetHeaderArgs,
        GetHeaderResult, GetHeightResult, GetNetworkResult, GetPublicKeyResult, GetVersionResult,
        InternalizeActionArgs, InternalizeActionResult, ListActionsArgs, ListActionsResult,
        ListCertificatesArgs, ListCertificatesResult, ListOutputsResult, Network as WalletNetwork,
        Output, ProveCertificateArgs, ProveCertificateResult, RelinquishCertificateArgs,
        RelinquishCertificateResult, RelinquishOutputArgs, RelinquishOutputResult,
        RevealCounterpartyKeyLinkageArgs, RevealCounterpartyKeyLinkageResult,
        RevealSpecificKeyLinkageArgs, RevealSpecificKeyLinkageResult, SerialNumber, SignActionArgs,
        SignActionResult, SignableTransaction, VerifyHmacArgs, VerifyHmacResult,
        VerifySignatureResult,
    };
    use bsv::wallet::substrates::HttpWalletJson;

    // -----------------------------------------------------------------------
    // Shared test helpers: MockOverlayFacilitator & MockEcosystemWallet
    // -----------------------------------------------------------------------

    #[derive(Default)]
    struct MockOverlayFacilitator {
        submissions: Mutex<Vec<(String, TaggedBEEF)>>,
    }

    impl MockOverlayFacilitator {
        fn submissions(&self) -> Vec<(String, TaggedBEEF)> {
            self.submissions.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl OverlayBroadcastFacilitator for MockOverlayFacilitator {
        async fn send(&self, host: &str, tagged_beef: &TaggedBEEF) -> Result<STEAK, ServicesError> {
            self.submissions
                .lock()
                .unwrap()
                .push((host.to_string(), tagged_beef.clone()));
            let mut steak = STEAK::new();
            for topic in &tagged_beef.topics {
                steak.insert(
                    topic.clone(),
                    AdmittanceInstructions {
                        outputs_to_admit: vec![0],
                        coins_to_retain: vec![],
                        coins_removed: None,
                    },
                );
            }
            Ok(steak)
        }
    }

    fn make_local_broadcaster(
        topics: Vec<&str>,
        facilitator: Arc<MockOverlayFacilitator>,
    ) -> TopicBroadcaster {
        let resolver = LookupResolver::new(LookupResolverConfig {
            network: Network::Local,
            ..Default::default()
        });
        TopicBroadcaster::new(
            topics.into_iter().map(String::from).collect(),
            TopicBroadcasterConfig {
                network: Network::Local,
                ..Default::default()
            },
            resolver,
        )
        .expect("build local TopicBroadcaster")
        .with_facilitator(facilitator)
    }

    #[derive(Clone)]
    struct StoredUtxo {
        outpoint: String,
        basket: String,
        tags: Vec<String>,
        custom_instructions: Option<String>,
        satoshis: u64,
        locking_script: Vec<u8>,
        tx: Transaction,
        spendable: bool,
    }

    struct PendingSignable {
        tx: Transaction,
        outputs_meta: Vec<(String, Vec<String>, Option<String>)>,
        spent_outpoints: Vec<String>,
    }

    struct MockEcosystemWallet {
        proto: ProtoWallet,
        utxos: Mutex<Vec<StoredUtxo>>,
        pending: Mutex<HashMap<Vec<u8>, PendingSignable>>,
        nonce_counter: Mutex<u64>,
        force_empty_page_bug: bool,
        omit_locking_script_in_list_outputs: bool,
    }

    impl MockEcosystemWallet {
        fn new() -> Self {
            Self {
                proto: ProtoWallet::new(PrivateKey::from_random().unwrap()),
                utxos: Mutex::new(Vec::new()),
                pending: Mutex::new(HashMap::new()),
                nonce_counter: Mutex::new(1),
                force_empty_page_bug: false,
                omit_locking_script_in_list_outputs: false,
            }
        }

        fn with_empty_page_bug(mut self) -> Self {
            self.force_empty_page_bug = true;
            self
        }

        fn with_omitted_list_locking_scripts(mut self) -> Self {
            self.omit_locking_script_in_list_outputs = true;
            self
        }

        fn next_lock_time(&self) -> u32 {
            let mut c = self.nonce_counter.lock().unwrap();
            let v = *c;
            *c += 1;
            v as u32
        }

        fn finalize_tx(
            &self,
            tx: Transaction,
            outputs_meta: Vec<(String, Vec<String>, Option<String>)>,
            spent_outpoints: Vec<String>,
        ) -> Result<(String, Vec<u8>), WalletError> {
            let txid = tx
                .id()
                .map_err(|e| WalletError::Internal(format!("tx.id: {e}")))?;

            let mut beef = Beef::new(BEEF_V2);
            beef.merge_transaction(&tx)
                .map_err(|e| WalletError::Internal(format!("merge_transaction: {e}")))?;
            let tx_bytes = beef
                .to_binary_atomic(&txid)
                .map_err(|e| WalletError::Internal(format!("to_binary_atomic: {e}")))?;

            let mut guard = self.utxos.lock().unwrap();
            for sp in &spent_outpoints {
                for u in guard.iter_mut() {
                    if u.outpoint.eq_ignore_ascii_case(sp) {
                        u.spendable = false;
                    }
                }
            }

            for (vout, (basket, tags, custom_instructions)) in outputs_meta.into_iter().enumerate()
            {
                if !basket.is_empty() {
                    let out = &tx.outputs[vout];
                    guard.push(StoredUtxo {
                        outpoint: format!("{txid}.{vout}"),
                        basket,
                        tags,
                        custom_instructions,
                        satoshis: out.satoshis.unwrap_or(1),
                        locking_script: out.locking_script.to_binary(),
                        tx: tx.clone(),
                        spendable: true,
                    });
                }
            }

            Ok((txid, tx_bytes))
        }
    }

    #[async_trait]
    impl WalletInterface for MockEcosystemWallet {
        async fn create_action(
            &self,
            args: CreateActionArgs,
            _originator: Option<&str>,
        ) -> Result<CreateActionResult, WalletError> {
            let mut tx = Transaction::new();
            tx.version = args.version.unwrap_or(1);
            tx.lock_time = args.lock_time.unwrap_or_else(|| self.next_lock_time());

            let inputs = args.inputs.unwrap_or_default();
            let mut spent_outpoints = Vec::new();
            let has_inputs = !inputs.is_empty();
            for inp in &inputs {
                let (src_txid, vout_str) = inp
                    .outpoint
                    .split_once('.')
                    .ok_or_else(|| WalletError::InvalidParameter("bad outpoint".into()))?;
                let vout: u32 = vout_str
                    .parse()
                    .map_err(|_| WalletError::InvalidParameter("bad vout".into()))?;
                let tx_in = TransactionInput {
                    source_txid: Some(src_txid.to_string()),
                    source_output_index: vout,
                    sequence: inp.sequence_number.unwrap_or(0xffffffff),
                    unlocking_script: inp
                        .unlocking_script
                        .as_ref()
                        .map(|script| UnlockingScript::from_binary(script)),
                    ..Default::default()
                };
                tx.inputs.push(tx_in);
                spent_outpoints.push(inp.outpoint.clone());
            }

            let mut outputs_meta = Vec::new();
            for out in args.outputs.unwrap_or_default() {
                let script_bytes = out.locking_script.unwrap_or_default();
                tx.outputs.push(TransactionOutput {
                    satoshis: Some(out.satoshis),
                    locking_script: LockingScript::from_binary(&script_bytes),
                    change: false,
                });
                outputs_meta.push((
                    out.basket.unwrap_or_default(),
                    out.tags.unwrap_or_default(),
                    out.custom_instructions,
                ));
            }

            if has_inputs {
                let txid = tx
                    .id()
                    .map_err(|e| WalletError::Internal(format!("tx.id: {e}")))?;
                let mut beef = Beef::new(BEEF_V2);
                beef.merge_transaction(&tx)
                    .map_err(|e| WalletError::Internal(format!("merge_transaction: {e}")))?;
                let signable_tx_bytes = beef
                    .to_binary_atomic(&txid)
                    .map_err(|e| WalletError::Internal(format!("to_binary_atomic: {e}")))?;
                let reference = txid.as_bytes().to_vec();
                self.pending.lock().unwrap().insert(
                    reference.clone(),
                    PendingSignable {
                        tx,
                        outputs_meta,
                        spent_outpoints,
                    },
                );
                return Ok(CreateActionResult {
                    txid: None,
                    tx: None,
                    no_send_change: None,
                    send_with_results: None,
                    signable_transaction: Some(SignableTransaction {
                        tx: signable_tx_bytes,
                        reference,
                    }),
                });
            }

            let (txid, tx_bytes) = self.finalize_tx(tx, outputs_meta, spent_outpoints)?;
            Ok(CreateActionResult {
                txid: Some(txid),
                tx: Some(tx_bytes),
                no_send_change: None,
                send_with_results: None,
                signable_transaction: None,
            })
        }

        async fn sign_action(
            &self,
            args: SignActionArgs,
            _originator: Option<&str>,
        ) -> Result<SignActionResult, WalletError> {
            let mut pending = self
                .pending
                .lock()
                .unwrap()
                .remove(&args.reference)
                .ok_or_else(|| WalletError::InvalidParameter("unknown reference".into()))?;
            for (idx, spend) in args.spends {
                let inp = pending.tx.inputs.get_mut(idx as usize).ok_or_else(|| {
                    WalletError::InvalidParameter("input idx out of bounds".into())
                })?;
                inp.unlocking_script = Some(UnlockingScript::from_binary(&spend.unlocking_script));
                if let Some(seq) = spend.sequence_number {
                    inp.sequence = seq;
                }
            }
            let (txid, tx_bytes) =
                self.finalize_tx(pending.tx, pending.outputs_meta, pending.spent_outpoints)?;
            Ok(SignActionResult {
                txid: Some(txid),
                tx: Some(tx_bytes),
                send_with_results: None,
            })
        }

        async fn abort_action(
            &self,
            args: AbortActionArgs,
            _originator: Option<&str>,
        ) -> Result<AbortActionResult, WalletError> {
            self.pending.lock().unwrap().remove(&args.reference);
            Ok(AbortActionResult { aborted: true })
        }

        async fn list_actions(
            &self,
            _args: ListActionsArgs,
            _originator: Option<&str>,
        ) -> Result<ListActionsResult, WalletError> {
            Ok(ListActionsResult {
                total_actions: 0,
                actions: vec![],
            })
        }

        async fn internalize_action(
            &self,
            _args: InternalizeActionArgs,
            _originator: Option<&str>,
        ) -> Result<InternalizeActionResult, WalletError> {
            Ok(InternalizeActionResult { accepted: true })
        }

        async fn list_outputs(
            &self,
            args: ListOutputsArgs,
            _originator: Option<&str>,
        ) -> Result<ListOutputsResult, WalletError> {
            if self.force_empty_page_bug {
                return Ok(ListOutputsResult {
                    total_outputs: 3,
                    beef: None,
                    outputs: vec![],
                });
            }

            let guard = self.utxos.lock().unwrap();
            let mut matched: Vec<&StoredUtxo> = guard
                .iter()
                .filter(|u| u.spendable && u.basket == args.basket)
                .filter(|u| {
                    if args.tags.is_empty() {
                        return true;
                    }
                    match args.tag_query_mode.as_ref().unwrap_or(&QueryMode::Any) {
                        QueryMode::All => args.tags.iter().all(|t| u.tags.contains(t)),
                        QueryMode::Any => args.tags.iter().any(|t| u.tags.contains(t)),
                    }
                })
                .collect();

            let total_outputs = matched.len() as u32;
            let offset = args.offset.unwrap_or(0) as usize;
            let limit = args.limit.unwrap_or(100) as usize;
            if offset >= matched.len() {
                matched.clear();
            } else {
                matched = matched.into_iter().skip(offset).take(limit).collect();
            }

            let mut beef_bytes = None;
            if matches!(args.include, Some(OutputInclude::EntireTransactions))
                && !matched.is_empty()
            {
                let mut beef = Beef::new(BEEF_V2);
                for u in &matched {
                    let _ = beef.merge_transaction(&u.tx);
                }
                let mut buf = Vec::new();
                beef.to_binary(&mut buf)
                    .map_err(|e| WalletError::Internal(format!("beef.to_binary: {e}")))?;
                beef_bytes = Some(buf);
            }

            let outputs = matched
                .into_iter()
                .map(|u| Output {
                    satoshis: u.satoshis,
                    locking_script: if self.omit_locking_script_in_list_outputs {
                        None
                    } else {
                        Some(u.locking_script.clone())
                    },
                    spendable: u.spendable,
                    custom_instructions: if args.include_custom_instructions.0.unwrap_or(false) {
                        u.custom_instructions.clone()
                    } else {
                        None
                    },
                    tags: if args.include_tags.0.unwrap_or(false) {
                        Some(u.tags.clone())
                    } else {
                        None
                    },
                    outpoint: u.outpoint.clone(),
                    labels: None,
                })
                .collect();

            Ok(ListOutputsResult {
                total_outputs,
                beef: beef_bytes,
                outputs,
            })
        }

        async fn relinquish_output(
            &self,
            _args: RelinquishOutputArgs,
            _originator: Option<&str>,
        ) -> Result<RelinquishOutputResult, WalletError> {
            Ok(RelinquishOutputResult { relinquished: true })
        }

        async fn get_public_key(
            &self,
            args: GetPublicKeyArgs,
            originator: Option<&str>,
        ) -> Result<GetPublicKeyResult, WalletError> {
            self.proto.get_public_key(args, originator).await
        }

        async fn reveal_counterparty_key_linkage(
            &self,
            args: RevealCounterpartyKeyLinkageArgs,
            originator: Option<&str>,
        ) -> Result<RevealCounterpartyKeyLinkageResult, WalletError> {
            self.proto
                .reveal_counterparty_key_linkage(args, originator)
                .await
        }

        async fn reveal_specific_key_linkage(
            &self,
            args: RevealSpecificKeyLinkageArgs,
            originator: Option<&str>,
        ) -> Result<RevealSpecificKeyLinkageResult, WalletError> {
            self.proto
                .reveal_specific_key_linkage(args, originator)
                .await
        }

        async fn encrypt(
            &self,
            args: EncryptArgs,
            originator: Option<&str>,
        ) -> Result<EncryptResult, WalletError> {
            self.proto.encrypt(args, originator).await
        }

        async fn decrypt(
            &self,
            args: DecryptArgs,
            originator: Option<&str>,
        ) -> Result<DecryptResult, WalletError> {
            self.proto.decrypt(args, originator).await
        }

        async fn create_hmac(
            &self,
            args: CreateHmacArgs,
            originator: Option<&str>,
        ) -> Result<CreateHmacResult, WalletError> {
            self.proto.create_hmac(args, originator).await
        }

        async fn verify_hmac(
            &self,
            args: VerifyHmacArgs,
            originator: Option<&str>,
        ) -> Result<VerifyHmacResult, WalletError> {
            self.proto.verify_hmac(args, originator).await
        }

        async fn create_signature(
            &self,
            args: CreateSignatureArgs,
            originator: Option<&str>,
        ) -> Result<CreateSignatureResult, WalletError> {
            self.proto.create_signature(args, originator).await
        }

        async fn verify_signature(
            &self,
            args: VerifySignatureArgs,
            originator: Option<&str>,
        ) -> Result<VerifySignatureResult, WalletError> {
            self.proto.verify_signature(args, originator).await
        }

        async fn acquire_certificate(
            &self,
            _args: AcquireCertificateArgs,
            _originator: Option<&str>,
        ) -> Result<Certificate, WalletError> {
            Err(WalletError::Internal("not used".into()))
        }

        async fn list_certificates(
            &self,
            _args: ListCertificatesArgs,
            _originator: Option<&str>,
        ) -> Result<ListCertificatesResult, WalletError> {
            Ok(ListCertificatesResult {
                total_certificates: 0,
                certificates: vec![],
            })
        }

        async fn prove_certificate(
            &self,
            args: ProveCertificateArgs,
            _originator: Option<&str>,
        ) -> Result<ProveCertificateResult, WalletError> {
            let mut keyring = IndexMap::new();
            for field in args.fields_to_reveal {
                keyring.insert(field, "cmV2ZWFsZWQta2V5".to_string());
            }
            Ok(ProveCertificateResult {
                keyring_for_verifier: keyring,
                certificate: None,
                verifier: None,
            })
        }

        async fn relinquish_certificate(
            &self,
            _args: RelinquishCertificateArgs,
            _originator: Option<&str>,
        ) -> Result<RelinquishCertificateResult, WalletError> {
            Ok(RelinquishCertificateResult { relinquished: true })
        }

        async fn discover_by_identity_key(
            &self,
            _args: DiscoverByIdentityKeyArgs,
            _originator: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, WalletError> {
            Ok(DiscoverCertificatesResult {
                total_certificates: 0,
                certificates: vec![],
            })
        }

        async fn discover_by_attributes(
            &self,
            _args: DiscoverByAttributesArgs,
            _originator: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, WalletError> {
            Ok(DiscoverCertificatesResult {
                total_certificates: 0,
                certificates: vec![],
            })
        }

        async fn is_authenticated(
            &self,
            _originator: Option<&str>,
        ) -> Result<AuthenticatedResult, WalletError> {
            Ok(AuthenticatedResult {
                authenticated: true,
            })
        }

        async fn wait_for_authentication(
            &self,
            _originator: Option<&str>,
        ) -> Result<AuthenticatedResult, WalletError> {
            Ok(AuthenticatedResult {
                authenticated: true,
            })
        }

        async fn get_height(
            &self,
            _originator: Option<&str>,
        ) -> Result<GetHeightResult, WalletError> {
            Ok(GetHeightResult { height: 850_000 })
        }

        async fn get_header_for_height(
            &self,
            _args: GetHeaderArgs,
            _originator: Option<&str>,
        ) -> Result<GetHeaderResult, WalletError> {
            Ok(GetHeaderResult {
                header: vec![0; 80],
            })
        }

        async fn get_network(
            &self,
            _originator: Option<&str>,
        ) -> Result<GetNetworkResult, WalletError> {
            Ok(GetNetworkResult {
                network: WalletNetwork::Testnet,
            })
        }

        async fn get_version(
            &self,
            _originator: Option<&str>,
        ) -> Result<GetVersionResult, WalletError> {
            Ok(GetVersionResult {
                version: "0.8.1".to_string(),
            })
        }
    }

    // -----------------------------------------------------------------------
    // P0-1, P0-2, P1-4, P1-5, P1-6: Overlay Tools
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn p0_1_p0_2_admin_token_canonical_lock_and_verified_decode() {
        let host_wallet = ProtoWallet::new(PrivateKey::from_random().unwrap());
        let expected_id = wallet_identity_key(&host_wallet).await.to_der_hex();

        let script = OverlayAdminTokenTemplate::lock_canonical(
            &host_wallet,
            None,
            "SHIP",
            "https://overlay.example.com",
            "tm_parity",
            false,
        )
        .await
        .expect("lock_canonical SHIP");

        let verified = OverlayAdminTokenTemplate::decode_and_verify(&script, Some("SHIP"), false)
            .expect("decode_and_verify");
        assert_eq!(verified.protocol, "SHIP");
        assert_eq!(verified.identity_key, expected_id);
        assert_eq!(verified.domain, "https://overlay.example.com");
        assert_eq!(verified.topic_or_service, "tm_parity");

        // HTTP rejected unless allow_http = true.
        assert!(OverlayAdminTokenTemplate::lock_canonical(
            &host_wallet,
            None,
            "SHIP",
            "http://overlay.example.com",
            "tm_parity",
            false,
        )
        .await
        .is_err());

        // Tampering with the advertised domain in the PushDrop script fails ECDSA verification.
        let mut bad_bytes = script.to_binary();
        let needle = b"overlay.example.com";
        let pos = bad_bytes
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("domain bytes must be present in PushDrop script");
        bad_bytes[pos] = b'e'; // "overlay..." -> "everlay..."
        let tampered = LockingScript::from_binary(&bad_bytes);
        assert!(
            OverlayAdminTokenTemplate::decode_and_verify(&tampered, Some("SHIP"), false).is_err()
        );
    }

    #[tokio::test]
    async fn p0_2_p1_4_topic_broadcaster_strips_atomic_beef_prefix() {
        let facilitator = Arc::new(MockOverlayFacilitator::default());
        let broadcaster = make_local_broadcaster(vec!["tm_parity"], facilitator.clone());

        let mut tx = Transaction::new();
        tx.outputs.push(TransactionOutput {
            satoshis: Some(1),
            locking_script: LockingScript::from_binary(&[0x51]),
            change: false,
        });
        let txid = tx.id().unwrap();
        let mut beef = Beef::new(BEEF_V2);
        beef.merge_transaction(&tx).unwrap();
        let atomic = beef.to_binary_atomic(&txid).unwrap();
        assert_eq!(
            u32::from_le_bytes([atomic[0], atomic[1], atomic[2], atomic[3]]),
            ATOMIC_BEEF
        );

        let resp = broadcaster
            .broadcast_beef(atomic)
            .await
            .expect("broadcast_beef");
        assert_eq!(resp.txid, txid);

        let subs = facilitator.submissions();
        assert_eq!(subs.len(), 1);
        let sent_beef = &subs[0].1.beef;
        assert_ne!(
            u32::from_le_bytes([sent_beef[0], sent_beef[1], sent_beef[2], sent_beef[3]]),
            ATOMIC_BEEF,
            "SHIP /submit must receive plain BRC-62 BEEF without AtomicBEEF prefix"
        );
    }

    // -----------------------------------------------------------------------
    // P0-5: HTTPWalletJSON
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn p0_5_http_wallet_json_origin_headers_and_protocol_error_mapping() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let captured_request = Arc::new(Mutex::new(String::new()));
        let cap_clone = captured_request.clone();

        let server = tokio::spawn(async move {
            // Request 1: /getVersion -> 200 OK
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req_str = String::from_utf8_lossy(&buf[..n]).to_string();
            *cap_clone.lock().unwrap() = req_str;
            let body = r#"{"version":"1.2.3"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            drop(sock);

            // Request 2: /getHeight -> 403 structured BRC-100 wallet error
            let (mut sock2, _) = listener.accept().await.unwrap();
            let mut buf2 = vec![0u8; 4096];
            let _ = sock2.read(&mut buf2).await.unwrap();
            let err_body = r#"{"isError":true,"code":42,"message":"originator rejected"}"#;
            let resp2 = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                err_body.len(),
                err_body
            );
            sock2.write_all(resp2.as_bytes()).await.unwrap();
        });

        let client = HttpWalletJson::new("example.com", &format!("http://{addr}"));
        let version = client.get_version(None).await.expect("get_version");
        assert_eq!(version.version, "1.2.3");

        let raw_req = captured_request.lock().unwrap().to_ascii_lowercase();
        assert!(
            raw_req.contains("origin: http://example.com"),
            "expected normalized Origin header, got: {raw_req}"
        );
        assert!(
            raw_req.contains("originator: http://example.com"),
            "expected normalized Originator header, got: {raw_req}"
        );

        let err = client
            .get_height(None)
            .await
            .expect_err("403 must map to error");
        match err {
            WalletError::Protocol { code, message } => {
                assert_eq!(code, 42);
                assert!(message.contains("originator rejected"));
            }
            other => panic!("expected WalletError::Protocol(42), got {other:?}"),
        }

        server.await.unwrap();
    }

    // -----------------------------------------------------------------------
    // P0-6: BRC-29 Remittance
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn p0_6_brc29_strict_mode_and_accept_validation() {
        // Brc29RemittanceModule::new_strict rejects BasketInsertion.
        let cfg = Brc29RemittanceModuleConfig {
            internalize_protocol: InternalizeProtocol::BasketInsertion,
            ..Default::default()
        };
        assert!(
            Brc29RemittanceModule::new_strict(cfg).is_err(),
            "new_strict must reject BasketInsertion"
        );

        // accept_settlement rejects a settlement whose BEEF output does not match derived payee P2PKH.
        let payee_wallet = Arc::new(MockEcosystemWallet::new());
        let payer_wallet = Arc::new(MockEcosystemWallet::new());
        let payee_pub = wallet_identity_key(payee_wallet.as_ref())
            .await
            .to_der_hex();
        let payer_pub = wallet_identity_key(payer_wallet.as_ref())
            .await
            .to_der_hex();

        let module = Brc29RemittanceModule::new_strict(Brc29RemittanceModuleConfig::default())
            .expect("strict BRC-29");
        let terms = Brc29OptionTerms {
            amount_satoshis: 1000,
            payee: payee_pub.clone(),
            output_index: Some(0),
            protocol_id: None,
            labels: None,
            description: Some("test invoice".into()),
        };
        let mut options = HashMap::new();
        options.insert("brc29".to_string(), serde_json::to_value(&terms).unwrap());

        let invoice = Invoice {
            kind: RemittanceKind::Invoice,
            expires_at: Some(1_800_000_000),
            options,
            base: InstrumentBase {
                thread_id: "thread-1".to_string(),
                payee: payee_pub.clone(),
                payer: payer_pub.clone(),
                note: None,
                line_items: vec![],
                total: Amount {
                    value: "1000".to_string(),
                    unit: Unit {
                        code: "SAT".to_string(),
                        decimals: Some(0),
                        namespace: "bsv".to_string(),
                    },
                },
                invoice_number: "inv-1".to_string(),
                created_at: 1_700_000_000,
                arbitrary: None,
            },
        };

        // Forge a transaction paying 1000 sats to OP_TRUE instead of derived payee P2PKH.
        let mut forged_tx = Transaction::new();
        forged_tx.outputs.push(TransactionOutput {
            satoshis: Some(1000),
            locking_script: LockingScript::from_binary(&[0x51]),
            change: false,
        });
        let forged_txid = forged_tx.id().unwrap();
        let mut beef = Beef::new(BEEF_V2);
        beef.merge_transaction(&forged_tx).unwrap();
        let forged_atomic = beef.to_binary_atomic(&forged_txid).unwrap();

        let forged_artifact = Brc29SettlementArtifact {
            custom_instructions: Brc29SettlementCustomInstructions {
                derivation_prefix: "AAAAAAAAAAAAAAAAAAAAAA==".to_string(),
                derivation_suffix: "BBBBBBBBBBBBBBBBBBBBBB==".to_string(),
            },
            transaction: forged_atomic,
            amount_satoshis: 1000,
            output_index: Some(0),
        };
        let ctx = ModuleContext {
            wallet: payee_wallet.clone(),
            originator: None,
            now: Arc::new(|| 1_700_000_010),
            logger: None,
        };
        let outcome = module
            .accept_settlement(
                "thread-1",
                Some(&invoice),
                &forged_artifact,
                &payer_pub,
                &ctx,
            )
            .await
            .expect("accept_settlement should return Terminate, not panic");
        assert!(
            matches!(outcome, AcceptSettlementResult::Terminate { .. }),
            "forged non-P2PKH settlement must be terminated, got: {outcome:?}"
        );
    }

    // -----------------------------------------------------------------------
    // P0-7 & P1-8: Storage Downloader & Uploader
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn p0_7_p1_8_storage_uhrp_verification_ssrf_and_upload_headers() {
        // Build a cryptographically valid UHRP advertisement PushDrop token.
        let host_wallet = ProtoWallet::new(PrivateKey::from_random().unwrap());
        let host_id_bytes = wallet_identity_key(&host_wallet).await.to_der();
        let file_hash = sha256(b"hello uhrp").to_vec();
        let url_bytes = b"https://cdn.example.com/file.bin".to_vec();
        let expiry_bytes = vec![0xfe, 0x00, 0x00, 0x00, 0x70]; // CompactSize u32 > 0
        let size_bytes = vec![0x0a]; // CompactSize = 10

        let fields = vec![
            host_id_bytes,
            file_hash.clone(),
            url_bytes,
            expiry_bytes,
            size_bytes,
        ];
        let protocol = Protocol {
            security_level: 2,
            protocol: "uhrp advertisement".to_string(),
        };
        let script = PushDrop::new(&host_wallet, None)
            .lock(
                fields,
                protocol,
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
            .expect("lock UHRP advertisement");

        let verified = decode_and_verify_uhrp_advertisement(&script)
            .await
            .expect("verify UHRP advertisement");
        assert_eq!(verified.hash, file_hash);
        assert_eq!(
            verified.hosted_file_location,
            "https://cdn.example.com/file.bin"
        );
        assert_eq!(verified.file_size, 10);

        // Non-minimal CompactSize rejected.
        assert!(read_compact_size_strict(&[0xfd, 0x05, 0x00]).is_err());
        assert!(read_compact_size_strict(&[0x00]).is_err());

        // SSRF / non-HTTPS blocked.
        assert!(validate_public_https_url("https://storage.example.com/obj").is_ok());
        assert!(validate_public_https_url("http://storage.example.com/obj").is_err());
        assert!(validate_public_https_url("https://localhost/obj").is_err());
        assert!(validate_public_https_url("https://127.0.0.1/obj").is_err());
        assert!(validate_public_https_url("https://169.254.169.254/latest").is_err());
        assert!(validate_public_https_url("https://10.0.0.1/internal").is_err());

        // P1-8: StorageUploader header deduplication and unsafe header rejection.
        let mut custom = HashMap::new();
        custom.insert("content-type".to_string(), "text/plain".to_string());
        custom.insert("X-Custom".to_string(), "ok".to_string());
        let headers =
            build_upload_headers("application/octet-stream", &custom).expect("dedup headers");
        let ct_count = headers
            .iter()
            .filter(|(k, _)| k.as_str().eq_ignore_ascii_case("content-type"))
            .count();
        assert_eq!(ct_count, 1);

        let mut unsafe_hdrs = HashMap::new();
        unsafe_hdrs.insert("Host".to_string(), "evil.example.com".to_string());
        assert!(build_upload_headers("application/octet-stream", &unsafe_hdrs).is_err());

        let mut crlf_hdrs = HashMap::new();
        crlf_hdrs.insert("X-Test".to_string(), "val\r\nInjected: 1".to_string());
        assert!(build_upload_headers("application/octet-stream", &crlf_hdrs).is_err());
    }

    // -----------------------------------------------------------------------
    // P0-8 & P1-9: ContactsManager, IdentityClient, LocalKvStore, GlobalKvStore,
    // RegistryClient end-to-end PushDrop CRUD
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn p0_8_p1_9_contacts_manager_end_to_end_pushdrop_crud() {
        let wallet = Arc::new(MockEcosystemWallet::new());
        let alice_key = PrivateKey::from_random()
            .unwrap()
            .to_public_key()
            .to_der_hex();

        let cm = ContactsManager::new(wallet.clone(), None);
        let contact = Contact {
            name: "Alice".to_string(),
            avatar_url: "https://example.com/a.png".to_string(),
            abbreviated_key: "02ab...cd".to_string(),
            identity_key: alice_key.clone(),
            badge_icon_url: String::new(),
            badge_label: String::new(),
            badge_click_url: String::new(),
            metadata: None,
        };

        cm.add_contact(&contact)
            .await
            .expect("add_contact persists PushDrop UTXO");

        // Verify a fresh ContactsManager reads back from wallet PushDrop UTXOs (P1-9 fix).
        let cm2 = ContactsManager::new(wallet.clone(), None);
        let loaded = cm2
            .get_contacts(Some(&alice_key), true, 100)
            .await
            .expect("get_contacts from wallet");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].name, "Alice");

        // Update contact: spends previous PushDrop UTXO via sign_action and persists new PushDrop UTXO.
        let mut updated = contact;
        updated.name = "Alice Updated".to_string();
        cm2.add_contact(&updated)
            .await
            .expect("update contact spends old UTXO");

        let cm3 = ContactsManager::new(wallet.clone(), None);
        let reloaded = cm3
            .get_contacts(Some(&alice_key), true, 100)
            .await
            .expect("reload updated contact");
        assert_eq!(reloaded.len(), 1);
        assert_eq!(reloaded[0].name, "Alice Updated");

        // Remove contact: spends UTXO and removes from cache & basket.
        cm3.remove_contact(&alice_key)
            .await
            .expect("remove_contact");
        let cm4 = ContactsManager::new(wallet.clone(), None);
        let after_remove = cm4
            .get_contacts(Some(&alice_key), true, 100)
            .await
            .expect("get_contacts after remove");
        assert!(after_remove.is_empty());
    }

    #[tokio::test]
    async fn p0_8_identity_client_publicly_reveal_attributes_broadcasts_pushdrop() {
        let wallet = Arc::new(MockEcosystemWallet::new());
        let facilitator = Arc::new(MockOverlayFacilitator::default());
        let broadcaster = make_local_broadcaster(vec!["tm_identity"], facilitator.clone());
        let client = IdentityClient::new(wallet.clone(), None, None).with_broadcaster(broadcaster);

        let subject = wallet_identity_key(wallet.as_ref()).await;
        let certifier = PrivateKey::from_random().unwrap().to_public_key();
        let mut fields = IndexMap::new();
        fields.insert("firstName".to_string(), "enc-alice".to_string());
        let cert = Certificate {
            cert_type: CertificateType([1u8; 32]),
            serial_number: SerialNumber([2u8; 32]),
            subject,
            certifier,
            revocation_outpoint: Some("00".repeat(32) + ".0"),
            fields: Some(fields),
            signature: Some(vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]),
        };

        client
            .publicly_reveal_attributes(&cert, &["firstName".to_string()])
            .await
            .expect("publicly_reveal_attributes");

        let subs = facilitator.submissions();
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0].1.topics, vec!["tm_identity"]);

        // Decode broadcasted BEEF and verify output 0 is a valid PushDrop token with keyring JSON.
        let beef = Beef::from_binary_strict(&subs[0].1.beef).expect("valid BEEF");
        let tx = beef.into_transaction().expect("extract tx");
        let decoded = push_drop::decode(&tx.outputs[0].locking_script)
            .or_else(|_| {
                push_drop::decode_with_position(&tx.outputs[0].locking_script, LockPosition::After)
            })
            .expect("valid PushDrop token");
        let payload: serde_json::Value =
            serde_json::from_slice(&decoded.fields[0]).expect("JSON payload in PushDrop field 0");
        assert_eq!(payload["keyring"]["firstName"], "cmV2ZWFsZWQta2V5");
    }

    #[tokio::test]
    async fn p0_8_local_kvstore_end_to_end_and_ts_1472_empty_page_guard() {
        let wallet = MockEcosystemWallet::new();
        let store = LocalKvStore::new(
            wallet,
            LocalKvStoreConfig {
                context: "kv parity".to_string(),
                encrypt: true,
                originator: None,
                accept_delayed_broadcast: false,
            },
        )
        .expect("LocalKvStore::new");

        assert_eq!(store.get("greeting", None).await.unwrap(), None);
        let outpoint_1 = store.set("greeting", "hello").await.expect("set 1");
        assert!(outpoint_1.contains('.'));
        assert_eq!(
            store.get("greeting", None).await.unwrap().as_deref(),
            Some("hello")
        );

        let outpoint_2 = store
            .set("greeting", "world")
            .await
            .expect("set 2 overwrite");
        assert_ne!(outpoint_1, outpoint_2);
        assert_eq!(
            store.get("greeting", None).await.unwrap().as_deref(),
            Some("world")
        );

        let keys = store.list_keys().await.expect("list_keys");
        assert_eq!(keys, vec!["greeting".to_string()]);

        let txids = store.remove("greeting").await.expect("remove");
        assert_eq!(txids.len(), 1);
        assert_eq!(store.get("greeting", None).await.unwrap(), None);

        // TS #1472: buggy wallet returning total_outputs > 0 with empty outputs must fail fast, not spin forever.
        let buggy_store = LocalKvStore::new(
            MockEcosystemWallet::new().with_empty_page_bug(),
            LocalKvStoreConfig {
                context: "kv bug".to_string(),
                encrypt: false,
                originator: None,
                accept_delayed_broadcast: false,
            },
        )
        .unwrap();
        assert!(
            buggy_store.remove("stuck").await.is_err(),
            "empty page with positive total_outputs must error cleanly"
        );
    }

    #[tokio::test]
    async fn p0_8_global_kvstore_set_get_remove_and_ts_1573_tag_caps() {
        let wallet = MockEcosystemWallet::new();
        let controller = wallet_identity_key(&wallet).await.to_der_hex();
        let facilitator = Arc::new(MockOverlayFacilitator::default());
        let broadcaster = make_local_broadcaster(vec!["tm_kvstore"], facilitator.clone());

        // Local mock overlay /lookup server that serves empty outputs initially,
        // and then serves the latest broadcasted BEEF output from `facilitator`.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let fac_for_server = facilitator.clone();
        let lookup_server = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let subs = fac_for_server.submissions();
                let outputs: Vec<serde_json::Value> = subs
                    .last()
                    .map(|(_, tb)| {
                        vec![serde_json::json!({
                            "beef": tb.beef,
                            "outputIndex": 0
                        })]
                    })
                    .unwrap_or_default();
                let body = serde_json::json!({
                    "type": "output-list",
                    "outputs": outputs
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let mut host_overrides = HashMap::new();
        host_overrides.insert("ls_kvstore".to_string(), vec![format!("http://{addr}")]);
        let resolver = LookupResolver::new(LookupResolverConfig {
            network: Network::Local,
            host_overrides,
            ..Default::default()
        });
        let config = KvStoreConfig {
            network_preset: "local".to_string(),
            topics: vec!["tm_kvstore".to_string()],
            ..Default::default()
        };
        let store = GlobalKvStore::new_with_overlay(wallet, config, resolver, broadcaster);

        // TS #1573: > 20 tags or > 300-byte tag must be rejected on query.
        let too_many_tags = KvStoreQuery {
            key: None,
            controller: None,
            protocol_id: None,
            tags: Some((0..21).map(|i| format!("t{i}")).collect()),
            tag_query_mode: None,
            limit: None,
            skip: None,
            sort_order: None,
        };
        assert!(store
            .get(&too_many_tags, KvStoreGetOptions::default())
            .await
            .is_err());

        let overlong_tag = KvStoreQuery {
            key: None,
            controller: None,
            protocol_id: None,
            tags: Some(vec!["x".repeat(301)]),
            tag_query_mode: None,
            limit: None,
            skip: None,
            sort_order: None,
        };
        assert!(store
            .get(&overlong_tag, KvStoreGetOptions::default())
            .await
            .is_err());

        // 1. Set creates a real PushDrop token and broadcasts it to tm_kvstore.
        let outpoint = store
            .set("profile/bio", "hello overlay", &controller)
            .await
            .expect("GlobalKvStore::set");
        assert!(outpoint.contains('.'));
        let subs = facilitator.submissions();
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0].1.topics, vec!["tm_kvstore"]);

        let beef = Beef::from_binary_strict(&subs[0].1.beef).expect("valid BEEF");
        let tx = beef.into_transaction().expect("extract tx");
        let decoded = push_drop::decode(&tx.outputs[0].locking_script)
            .or_else(|_| {
                push_drop::decode_with_position(&tx.outputs[0].locking_script, LockPosition::After)
            })
            .expect("GlobalKvStore output must be PushDrop");
        assert!(decoded.fields.len() >= 5);
        assert_eq!(decoded.fields[1], b"profile/bio");
        assert_eq!(decoded.fields[2], b"hello overlay");

        // 2. Get resolves the PushDrop token from the mock /lookup server via decode_output.
        let entries = store
            .get(
                &KvStoreQuery {
                    key: Some("profile/bio".to_string()),
                    controller: Some(controller.clone()),
                    protocol_id: None,
                    tags: None,
                    tag_query_mode: None,
                    limit: None,
                    skip: None,
                    sort_order: None,
                },
                KvStoreGetOptions {
                    history: false,
                    include_token: true,
                    service_name: None,
                },
            )
            .await
            .expect("GlobalKvStore::get");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].key, "profile/bio");
        assert_eq!(entries[0].value, "hello overlay");

        // 3. Remove spends the existing PushDrop token via sign_action and broadcasts to overlay.
        let remove_txid = store
            .remove("profile/bio")
            .await
            .expect("GlobalKvStore::remove");
        assert_eq!(remove_txid.len(), 64);
        assert_eq!(facilitator.submissions().len(), 2);

        lookup_server.await.unwrap();
    }

    #[tokio::test]
    async fn p0_8_registry_client_pushdrop_crud_all_definition_types() {
        // Test with omit_locking_script_in_list_outputs=true to verify BEEF extraction too!
        let wallet = Arc::new(MockEcosystemWallet::new().with_omitted_list_locking_scripts());
        let facilitator = Arc::new(MockOverlayFacilitator::default());
        let broadcaster = make_local_broadcaster(
            vec!["tm_basketmap", "tm_protomap", "tm_certmap"],
            facilitator.clone(),
        );
        let resolver = LookupResolver::new(LookupResolverConfig {
            network: Network::Local,
            ..Default::default()
        });
        let mut client = RegistryClient::new(wallet.clone(), None, Some(resolver), None)
            .with_broadcaster(broadcaster);

        // 1. Basket definition
        let basket_def = DefinitionData::Basket(BasketDefinitionData {
            basket_id: "b1".to_string(),
            name: "My Basket".to_string(),
            icon_url: "https://example.com/icon.png".to_string(),
            description: "Basket description".to_string(),
            documentation_url: "https://example.com/docs".to_string(),
            registry_operator: None,
        });
        client
            .register_definition(&basket_def)
            .await
            .expect("register basket");

        // 2. Protocol definition
        let proto_def = DefinitionData::Protocol(ProtocolDefinitionData {
            protocol_id: Protocol {
                security_level: 2,
                protocol: "demo proto".to_string(),
            },
            name: "Demo Protocol".to_string(),
            icon_url: "https://example.com/p.png".to_string(),
            description: "Protocol description".to_string(),
            documentation_url: "https://example.com/pdocs".to_string(),
            registry_operator: None,
        });
        client
            .register_definition(&proto_def)
            .await
            .expect("register protocol");

        // 3. Certificate definition
        let mut cert_fields = HashMap::new();
        cert_fields.insert(
            "email".to_string(),
            CertificateFieldDescriptor {
                friendly_name: "Email".to_string(),
                description: "User email".to_string(),
                field_type: "text".to_string(),
                field_icon: "https://example.com/e.png".to_string(),
            },
        );
        let cert_def = DefinitionData::Certificate(CertificateDefinitionData {
            cert_type: "cert-type-1".to_string(),
            name: "Email Cert".to_string(),
            icon_url: "https://example.com/c.png".to_string(),
            description: "Cert description".to_string(),
            documentation_url: "https://example.com/cdocs".to_string(),
            fields: cert_fields,
            registry_operator: None,
        });
        client
            .register_definition(&cert_def)
            .await
            .expect("register certificate");

        // Confirm every registered output is a real PushDrop script (not raw JSON).
        assert_eq!(facilitator.submissions().len(), 3);
        for (_, tb) in facilitator.submissions() {
            let beef = Beef::from_binary_strict(&tb.beef).expect("valid BEEF");
            let tx = beef.into_transaction().expect("extract tx");
            let decoded = push_drop::decode(&tx.outputs[0].locking_script)
                .or_else(|_| {
                    push_drop::decode_with_position(
                        &tx.outputs[0].locking_script,
                        LockPosition::After,
                    )
                })
                .expect("registry output must be PushDrop");
            assert!(decoded.fields.len() >= 6);
        }

        // list_own_registry_entries resolves scripts from BEEF and decodes all 3 types.
        let baskets = client
            .list_own_registry_entries(&DefinitionType::Basket)
            .await
            .expect("list baskets");
        assert_eq!(baskets.len(), 1);
        assert_eq!(baskets[0].data.definition_type(), DefinitionType::Basket);

        let protos = client
            .list_own_registry_entries(&DefinitionType::Protocol)
            .await
            .expect("list protocols");
        assert_eq!(protos.len(), 1);
        assert_eq!(protos[0].data.definition_type(), DefinitionType::Protocol);

        let certs = client
            .list_own_registry_entries(&DefinitionType::Certificate)
            .await
            .expect("list certs");
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].data.definition_type(), DefinitionType::Certificate);

        // Update basket definition (spends old UTXO via sign_action and broadcasts updated PushDrop).
        let updated_basket = DefinitionData::Basket(BasketDefinitionData {
            basket_id: "b1".to_string(),
            name: "My Basket V2".to_string(),
            icon_url: "https://example.com/icon2.png".to_string(),
            description: "Updated description".to_string(),
            documentation_url: "https://example.com/docs2".to_string(),
            registry_operator: None,
        });
        client
            .update_definition(&baskets[0], &updated_basket)
            .await
            .expect("update_definition");

        let baskets_v2 = client
            .list_own_registry_entries(&DefinitionType::Basket)
            .await
            .expect("list updated baskets");
        assert_eq!(baskets_v2.len(), 1);
        match &baskets_v2[0].data {
            DefinitionData::Basket(b) => assert_eq!(b.name, "My Basket V2"),
            other => panic!("expected Basket, got {other:?}"),
        }

        // Remove updated basket definition.
        client
            .remove_definition(&baskets_v2[0])
            .await
            .expect("remove_definition");
        let baskets_after = client
            .list_own_registry_entries(&DefinitionType::Basket)
            .await
            .expect("list after remove");
        assert!(baskets_after.is_empty());
    }
}
