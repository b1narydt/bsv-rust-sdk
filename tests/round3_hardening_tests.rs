//! Round 3 adversarial hardening & TS/Go parity regression tests for `bsv-sdk`.

use bsv::primitives::hash::sha1_hmac;
use bsv::primitives::utils::to_hex;
use bsv::script::locking_script::LockingScript;
use bsv::totp::{Totp, TotpAlgorithm, TotpOptions, TotpValidateOptions};
use bsv::transaction::beef::Beef;
use bsv::transaction::merkle_path::{MerklePath, MerklePathLeaf};
use bsv::transaction::{Transaction, TransactionInput, TransactionOutput};

fn make_proven_base_tx() -> Transaction {
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput {
        source_txid: Some("00".repeat(32)),
        source_output_index: 0,
        ..Default::default()
    })
    .expect("add_input");
    tx.add_output(TransactionOutput {
        satoshis: Some(10_000),
        locking_script: LockingScript::from_binary(&[0x51]),
        ..Default::default()
    })
    .expect("add_output");
    let txid = tx.id().expect("base txid");
    let leaf = MerklePathLeaf {
        offset: 0,
        hash: Some(txid),
        txid: true,
        duplicate: false,
    };
    tx.merkle_path = Some(MerklePath::new(100, vec![vec![leaf]]).expect("merkle path"));
    tx
}

#[test]
fn test_sha1_hmac_rfc2202_vector() {
    // RFC 2202 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
    let mac = sha1_hmac(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(to_hex(&mac), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
}

#[test]
fn test_totp_rfc6238_and_validation() {
    let secret = b"12345678901234567890";
    let code = Totp::generate_secure(
        secret,
        Some(TotpOptions {
            digits: Some(8),
            algorithm: TotpAlgorithm::Sha1,
            period: Some(30),
            timestamp_ms: Some(59_000),
        }),
    )
    .expect("generate_secure");
    assert_eq!(code, "94287082");

    assert!(Totp::validate_secure(
        secret,
        &code,
        Some(TotpValidateOptions {
            options: TotpOptions {
                digits: Some(8),
                algorithm: TotpAlgorithm::Sha1,
                period: Some(30),
                timestamp_ms: Some(89_000),
            },
            skew: Some(1),
        })
    )
    .expect("validate_secure"));
}

#[test]
fn test_build_beef_and_merge_transaction_uppercase_source_txid() {
    let base = make_proven_base_tx();
    let base_txid_upper = base.id().expect("base txid").to_ascii_uppercase();

    // Child references base via input 0 (owned source_transaction) AND input 1
    // (uppercase source_txid only, no source_transaction) to exercise txid_index
    // case-insensitive lookup in both build_beef (P1-3) and merge_transaction (P1-5).
    let mut child = Transaction::new();
    child
        .add_input(TransactionInput {
            source_transaction: Some(Box::new(base.clone())),
            source_output_index: 0,
            ..Default::default()
        })
        .expect("add_input");
    child
        .add_input(TransactionInput {
            source_txid: Some(base_txid_upper),
            source_output_index: 0,
            ..Default::default()
        })
        .expect("add_input");
    child
        .add_output(TransactionOutput {
            satoshis: Some(5_000),
            locking_script: LockingScript::from_binary(&[0x51]),
            ..Default::default()
        })
        .expect("add_output");

    let beef_bytes = child
        .to_beef()
        .expect("to_beef must accept uppercase source_txid");
    assert!(!beef_bytes.is_empty());

    let mut beef = Beef::new(bsv::transaction::beef::BEEF_V2);
    let merged = beef
        .merge_transaction(&child)
        .expect("merge_transaction must accept uppercase source_txid");
    assert_eq!(merged.txid, child.id().expect("child txid"));
}

#[test]
fn test_build_beef_iterative_deep_chain_no_stack_overflow() {
    // 250-deep unmined chain anchored at a proven base tx.
    let mut current = make_proven_base_tx();
    for i in 0..250u32 {
        let mut next = Transaction::new();
        next.add_input(TransactionInput {
            source_transaction: Some(Box::new(current)),
            source_output_index: 0,
            ..Default::default()
        })
        .expect("add_input");
        next.add_output(TransactionOutput {
            satoshis: Some(10_000 - u64::from(i)),
            locking_script: LockingScript::from_binary(&[0x51]),
            ..Default::default()
        })
        .expect("add_output");
        current = next;
    }

    let beef_bytes = current.to_beef().expect("iterative build_beef succeeds");
    assert!(!beef_bytes.is_empty());
}

#[cfg(feature = "network")]
mod network_tests {
    use super::*;
    use async_trait::async_trait;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use bsv::auth::transports::websocket::{WebSocketTransport, WsOptions};
    use bsv::services::overlay_tools::{
        with_double_spend_retry, AckPolicy, AckTopics, LookupAnswer, LookupFacilitator,
        LookupOutputEntry, LookupQuestion, LookupResolver, LookupResolverConfig, Network,
        OverlayBroadcastFacilitator, TaggedBEEF, TopicBroadcaster, TopicBroadcasterConfig,
        MAX_CONFIGURED_RETRIES, STEAK,
    };
    use bsv::services::ServicesError;
    use bsv::transaction::broadcaster::Broadcaster;
    use bsv::transaction::broadcasters::arc::ArcConfig;
    use bsv::transaction::broadcasters::default_broadcaster;
    use bsv::transaction::broadcasters::teranode::Teranode;
    use bsv::transaction::chaintrackers::default_chain_tracker;
    use bsv::transaction::LivePolicy;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn test_teratestnet_network_preset() {
        assert_eq!(
            Network::TeraTestnet.default_slap_trackers(),
            vec!["https://staging-overlay.babbage.systems".to_string()]
        );
    }

    struct PartialFailBroadcaster {
        ok_host: String,
    }

    #[async_trait]
    impl OverlayBroadcastFacilitator for PartialFailBroadcaster {
        async fn send(
            &self,
            host: &str,
            _tagged_beef: &TaggedBEEF,
        ) -> Result<STEAK, ServicesError> {
            if host == self.ok_host {
                let mut steak = STEAK::new();
                steak.insert(
                    "tm_test".to_string(),
                    bsv::services::overlay_tools::AdmittanceInstructions {
                        outputs_to_admit: vec![0],
                        coins_to_retain: vec![],
                        coins_removed: None,
                    },
                );
                Ok(steak)
            } else {
                Err(ServicesError::Http("simulated timeout / HTTP 500".into()))
            }
        }
    }

    /// P0-1 & P1-7 regression: `TopicBroadcaster::with_facilitator` wires cleanly
    /// and returns `ERR_REQUIRE_ACK_FROM_ALL_HOSTS_FAILED` when host errors.
    #[tokio::test]
    async fn test_topic_broadcaster_require_from_all_hosts_fails_when_host_errors() {
        let base = make_proven_base_tx();
        let beef = base.to_beef().expect("beef");

        let resolver = LookupResolver::for_network(Network::Local);
        let broadcaster = TopicBroadcaster::new(
            vec!["tm_test".to_string()],
            TopicBroadcasterConfig {
                network: Network::Local,
                ack_policy: AckPolicy {
                    require_from_all_hosts: Some(AckTopics::All),
                    require_from_any_host: None,
                    require_from_specific_hosts: HashMap::new(),
                },
                ..Default::default()
            },
            resolver,
        )
        .expect("broadcaster")
        .with_facilitator(Arc::new(PartialFailBroadcaster {
            ok_host: "http://non-matching-host:9999".to_string(),
        }));

        let err = broadcaster
            .broadcast_beef(beef.clone())
            .await
            .expect_err("must fail when the sole local host errors");
        assert_eq!(err.code, "ERR_ALL_HOSTS_REJECTED");

        let ok_broadcaster = TopicBroadcaster::new(
            vec!["tm_test".to_string()],
            TopicBroadcasterConfig {
                network: Network::Local,
                ack_policy: AckPolicy {
                    require_from_all_hosts: Some(AckTopics::All),
                    require_from_any_host: None,
                    require_from_specific_hosts: HashMap::new(),
                },
                ..Default::default()
            },
            LookupResolver::for_network(Network::Local),
        )
        .expect("broadcaster")
        .with_facilitator(Arc::new(PartialFailBroadcaster {
            ok_host: "http://localhost:8080".to_string(),
        }));
        let res = ok_broadcaster
            .broadcast_beef(beef)
            .await
            .expect("custom facilitator ack succeeds");
        assert_eq!(res.status, "success");
    }

    struct MockLookupFacilitator;

    #[async_trait]
    impl LookupFacilitator for MockLookupFacilitator {
        async fn lookup(
            &self,
            host: &str,
            _question: &LookupQuestion,
            _timeout_ms: u64,
        ) -> Result<LookupAnswer, ServicesError> {
            if host.contains("18091") {
                Ok(LookupAnswer::OutputList {
                    outputs: vec![LookupOutputEntry {
                        beef: vec![1, 2, 3],
                        output_index: 0,
                        context: None,
                    }],
                })
            } else {
                Err(ServicesError::Http("host B down".into()))
            }
        }
    }

    /// P1-4 & P1-7 regression: `cache_ttl_ms: u64::MAX` does not panic, and
    /// `with_facilitator` + `query_detailed` returns per-host diagnostics.
    #[tokio::test]
    async fn test_lookup_resolver_facilitator_detailed_and_max_ttl_no_panic() {
        let mut overrides = HashMap::new();
        overrides.insert(
            "ls_custom".to_string(),
            vec![
                "http://127.0.0.1:18091".to_string(),
                "http://127.0.0.1:18092".to_string(),
            ],
        );
        let resolver = LookupResolver::new(LookupResolverConfig {
            network: Network::Local,
            host_overrides: overrides,
            cache_ttl_ms: u64::MAX,
            ..Default::default()
        })
        .with_facilitator(Arc::new(MockLookupFacilitator));

        let detailed = resolver
            .query_detailed(
                &LookupQuestion {
                    service: "ls_custom".to_string(),
                    query: serde_json::json!({"ping": true}),
                },
                Some(2000),
            )
            .await
            .expect("query_detailed succeeds when one host responds");

        assert_eq!(detailed.host_results.len(), 2);
        assert!(detailed.host_results.iter().any(|r| r.result.is_ok()));
        assert!(detailed.host_results.iter().any(|r| r.result.is_err()));
        match detailed.answer {
            LookupAnswer::OutputList { outputs } => assert_eq!(outputs.len(), 1),
            other => panic!("unexpected answer: {other:?}"),
        }
    }

    /// P1-1 regression: binary lookup response amplification exceeding 64 MiB
    /// cumulative BEEF bytes is rejected cleanly.
    #[tokio::test]
    async fn test_lookup_resolver_binary_response_aggregated_beef_cap() {
        let mock_server = MockServer::start().await;

        // Build a valid proven transaction with ~100 KiB script so 700 repeated
        // outpoint references amplify > 64 MiB while the HTTP payload itself is ~130 KiB.
        let mut tx = Transaction::new();
        tx.add_input(TransactionInput {
            source_txid: Some("11".repeat(32)),
            source_output_index: 0,
            ..Default::default()
        })
        .expect("add_input");
        let big_script = vec![0x6a; 100 * 1024];
        tx.add_output(TransactionOutput {
            satoshis: Some(1000),
            locking_script: LockingScript::from_binary(&big_script),
            ..Default::default()
        })
        .expect("add_output");
        let txid_hex = tx.id().expect("txid");
        let txid_bytes: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&txid_hex[i * 2..i * 2 + 2], 16).unwrap())
            .collect();
        let leaf = MerklePathLeaf {
            offset: 0,
            hash: Some(txid_hex.clone()),
            txid: true,
            duplicate: false,
        };
        tx.merkle_path = Some(MerklePath::new(200, vec![vec![leaf]]).expect("merkle path"));
        let beef_bytes = tx.to_beef().expect("beef");

        // Binary lookup answer format:
        // version (u32 LE = 1), count (varint = 700), 700 * (txid[32] + vout(0) + ctx_len(0)), trailing BEEF.
        let mut body = Vec::new();
        body.extend_from_slice(&1u32.to_le_bytes());
        body.push(0xfd);
        body.extend_from_slice(&700u16.to_le_bytes());
        for i in 0..700u16 {
            body.extend_from_slice(&txid_bytes);
            if i < 0xfd {
                body.push(i as u8);
            } else {
                body.push(0xfd);
                body.extend_from_slice(&i.to_le_bytes());
            }
            body.push(0); // context len = 0
        }
        body.extend_from_slice(&beef_bytes);

        Mock::given(method("POST"))
            .and(path("/lookup"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/octet-stream")
                    .set_body_bytes(body),
            )
            .mount(&mock_server)
            .await;

        let mut overrides = HashMap::new();
        overrides.insert("ls_amp".to_string(), vec![mock_server.uri()]);
        let resolver = LookupResolver::new(LookupResolverConfig {
            network: Network::Local,
            host_overrides: overrides,
            ..Default::default()
        });

        let err = resolver
            .query(
                &LookupQuestion {
                    service: "ls_amp".to_string(),
                    query: serde_json::json!({}),
                },
                Some(5000),
            )
            .await
            .expect_err("amplified binary lookup response must be rejected");
        assert!(err.to_string().contains("All hosts failed"));
    }

    /// P1-2 regression: WebSocketTransport with `reconnect == false` restores
    /// `outgoing_rx` after disconnect so a subsequent `connect()` succeeds.
    #[tokio::test]
    async fn test_websocket_transport_reconnect_false_restores_outgoing_rx() {
        use tokio::net::TcpListener;
        use tokio_tungstenite::accept_async;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");

        // Accept two sequential connections, immediately closing the first so the
        // client driver exits with `options.reconnect == false`.
        let server = tokio::spawn(async move {
            let (stream1, _) = listener.accept().await.expect("accept 1");
            let ws1 = accept_async(stream1).await.expect("ws1");
            drop(ws1);

            let (stream2, _) = listener.accept().await.expect("accept 2");
            let _ws2 = accept_async(stream2).await.expect("ws2");
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let transport = WebSocketTransport::new(
            &format!("ws://{addr}"),
            Some(WsOptions {
                reconnect: false,
                max_retries: 0,
                backoff_ms: 10,
            }),
        );

        transport.connect().await.expect("first connect");
        // Wait briefly for the first connection close to be processed by driver task.
        for _ in 0..50 {
            if !transport.is_connected() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!transport.is_connected());

        // Second connect must succeed instead of failing with "already connected".
        transport
            .connect()
            .await
            .expect("second connect after disconnect");
        transport.disconnect().await.expect("disconnect");
        let _ = server.await;
    }

    /// P1-8 regression: LivePolicy fetches ARC policy, caches it, and falls back.
    #[tokio::test]
    async fn test_live_policy_fetches_caches_and_falls_back() {
        assert!(LivePolicy::with_url("ftp://bad.example/policy", Duration::from_secs(60)).is_err());

        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/policy"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "policy": {
                    "miningFee": {
                        "satoshis": 250,
                        "bytes": 1000
                    }
                }
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let policy = LivePolicy::with_url(
            format!("{}/v1/policy", mock_server.uri()),
            Duration::from_secs(60),
        )
        .expect("valid URL");

        assert_eq!(policy.fetch_fee_rate().await, 250);
        // Second call must hit cache (mock expects 1).
        assert_eq!(policy.fetch_fee_rate().await, 250);

        // Unreachable endpoint falls back to default 100 sat/kB.
        let unreachable =
            LivePolicy::with_url("http://127.0.0.1:1/v1/policy", Duration::from_secs(1)).unwrap();
        assert_eq!(
            unreachable.fetch_fee_rate().await,
            LivePolicy::DEFAULT_FALLBACK_RATE_SAT_PER_KB
        );
    }

    /// P1-9 regression: Teranode broadcaster + default_broadcaster / default_chain_tracker.
    #[tokio::test]
    async fn test_teranode_and_default_factories() {
        let mock_server = MockServer::start().await;
        let base = make_proven_base_tx();
        let mut tx = Transaction::new();
        tx.add_input(TransactionInput {
            source_transaction: Some(Box::new(base)),
            source_output_index: 0,
            ..Default::default()
        })
        .expect("add_input");
        tx.add_output(TransactionOutput {
            satoshis: Some(9_000),
            locking_script: LockingScript::from_binary(&[0x51]),
            ..Default::default()
        })
        .expect("add_output");
        let txid = tx.id().expect("txid");

        // 1. Bare 200 OK
        Mock::given(method("POST"))
            .and(path("/tx"))
            .and(header("Content-Type", "application/octet-stream"))
            .respond_with(ResponseTemplate::new(200).set_body_string("OK"))
            .mount(&mock_server)
            .await;

        let teranode = Teranode::new(&format!("{}/tx", mock_server.uri()));
        let ok = teranode.broadcast(&tx).await.expect("bare 200 OK");
        assert_eq!(ok.status, "success");
        assert_eq!(ok.txid, txid);

        // 2. ARC-style 200 with ORPHAN txStatus must fail
        let mock_server_orphan = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/tx"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "txStatus": "SEEN_IN_ORPHAN_MEMPOOL",
                "txid": txid,
                "extraInfo": "missing parent"
            })))
            .mount(&mock_server_orphan)
            .await;

        let teranode_orphan = Teranode::new(&format!("{}/tx", mock_server_orphan.uri()));
        let err = teranode_orphan
            .broadcast(&tx)
            .await
            .expect_err("ORPHAN txStatus must fail");
        assert_eq!(err.code, "SEEN_IN_ORPHAN_MEMPOOL");

        // 3. Default factories construct cleanly
        let _arc_main = default_broadcaster(false, ArcConfig::default());
        let _arc_test = default_broadcaster(true, ArcConfig::default());
        let _tracker = default_chain_tracker();
    }

    /// P2-3 regression: `with_double_spend_retry` caps max_retries at MAX_CONFIGURED_RETRIES
    /// and recognizes `WERR_REVIEW_ACTIONS`.
    #[tokio::test]
    async fn test_double_spend_retry_ceiling_and_review_actions() {
        let attempts = Arc::new(AtomicU32::new(0));
        let c = attempts.clone();
        let res: Result<(), ServicesError> = with_double_spend_retry(
            move || {
                let c = c.clone();
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Err(ServicesError::Overlay(
                        "WERR_REVIEW_ACTIONS conflict".into(),
                    ))
                }
            },
            Some(u32::MAX),
        )
        .await;
        assert!(res.is_err());
        assert_eq!(attempts.load(Ordering::SeqCst), MAX_CONFIGURED_RETRIES);
    }
}
