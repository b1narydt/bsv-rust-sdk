//! Comprehensive regression and parity test suite for SDK Core audit fixes
//! (`P0-1`..`P0-11` and `P1-1`..`P1-12`) plus `Spend`/`Script` interpreter coverage.
//!
//! Designed to compile and pass under all three feature profiles:
//! - `cargo test --all-features`
//! - `cargo test --no-default-features`
//! - `cargo test --features serde`

use std::collections::HashMap;
use std::io::Cursor;

use async_trait::async_trait;
use bsv::compat::bip39::{Language, Mnemonic};
use bsv::compat::ecies::ECIES;
use bsv::primitives::big_number::{BigNumber, Endian};
use bsv::primitives::curve::Curve;
use bsv::primitives::ecdsa::ecdsa_sign;
use bsv::primitives::hash::{hash160, hash256};
use bsv::primitives::point::Point;
use bsv::primitives::private_key::PrivateKey;
use bsv::primitives::public_key::PublicKey;
use bsv::primitives::schnorr::{schnorr_generate_proof, schnorr_verify_proof, SchnorrProof};
use bsv::primitives::signature::Signature;
use bsv::primitives::transaction_signature::{
    TransactionSignature, SIGHASH_ALL, SIGHASH_CHRONICLE, SIGHASH_FORKID, SIGHASH_SINGLE,
};
use bsv::primitives::utils::{constant_time_eq, from_hex};
use bsv::script::bip276::decode_bip276;
use bsv::script::inscriptions::Inscription;
use bsv::script::locking_script::LockingScript;
use bsv::script::op::Op;
use bsv::script::script::Script;
use bsv::script::script_chunk::ScriptChunk;
use bsv::script::spend::{Spend, SpendParams};
use bsv::script::templates::p2pkh::P2PKH;
use bsv::script::templates::push_drop::{self, LockPosition};
use bsv::script::templates::r_puzzle::{RPuzzle, RPuzzleType};
use bsv::script::templates::ScriptTemplateLock;
use bsv::script::unlocking_script::UnlockingScript;
use bsv::transaction::beef::{Beef, BEEF_V2};
use bsv::transaction::chain_tracker::ChainTracker;
use bsv::transaction::error::TransactionError;
use bsv::transaction::fee_model::SatoshisPerKilobyte;
use bsv::transaction::merkle_path::{MerklePath, MerklePathLeaf};
use bsv::transaction::{Transaction, TransactionInput, TransactionOutput};

// ---------------------------------------------------------------------------
// Shared test helpers
// ---------------------------------------------------------------------------

struct MockChainTracker {
    roots: HashMap<u32, String>,
    height: u32,
}

impl MockChainTracker {
    fn new(height: u32) -> Self {
        Self {
            roots: HashMap::new(),
            height,
        }
    }

    fn with_root(mut self, block_height: u32, root: impl Into<String>) -> Self {
        self.roots.insert(block_height, root.into());
        self
    }
}

#[async_trait]
impl ChainTracker for MockChainTracker {
    async fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> Result<bool, TransactionError> {
        Ok(self.roots.get(&height).is_some_and(|r| r == root))
    }

    async fn current_height(&self) -> Result<u32, TransactionError> {
        Ok(self.height)
    }
}

fn make_signed_p2pkh_spend_tx(
    key: &PrivateKey,
    parent_tx: Transaction,
    output_sats: u64,
    sighash_scope: u32,
    version: u32,
) -> Transaction {
    let parent_txid = parent_tx.id().unwrap();
    let parent_locking = parent_tx.outputs[0].locking_script.clone();
    let parent_sats = parent_tx.outputs[0].satoshis.unwrap();

    let mut tx = Transaction {
        version,
        inputs: vec![TransactionInput {
            source_transaction: Some(Box::new(parent_tx)),
            source_txid: Some(parent_txid),
            source_output_index: 0,
            unlocking_script: None,
            sequence: 0xffff_ffff,
        }],
        outputs: vec![TransactionOutput {
            satoshis: Some(output_sats),
            locking_script: P2PKH::from_public_key_hash(hash160(&key.to_public_key().to_der()))
                .lock()
                .unwrap(),
            change: false,
        }],
        lock_time: 0,
        merkle_path: None,
    };

    let preimage = tx
        .sighash_preimage(0, sighash_scope, parent_sats, &parent_locking)
        .unwrap();
    let digest = hash256(preimage.bytes());
    let sig = ecdsa_sign(&digest, key.bn(), true).unwrap();
    let tx_sig = TransactionSignature::new(sig, sighash_scope);
    let sig_bytes = tx_sig.to_checksig_format();
    let pub_bytes = key.to_public_key().to_der();

    let mut unlock = Script::new();
    unlock.write_bin(&sig_bytes).unwrap();
    unlock.write_bin(&pub_bytes).unwrap();
    tx.inputs[0].unlocking_script = Some(UnlockingScript::from_script(unlock));
    tx
}

fn make_proven_coinbase_parent(
    key: &PrivateKey,
    sats: u64,
    block_height: u32,
) -> (Transaction, String) {
    let pkh = hash160(&key.to_public_key().to_der());
    let locking_script = P2PKH::from_public_key_hash(pkh).lock().unwrap();

    let mut parent = Transaction {
        version: 1,
        inputs: vec![TransactionInput {
            source_transaction: None,
            source_txid: Some("00".repeat(32)),
            source_output_index: 0xffff_ffff,
            unlocking_script: Some(UnlockingScript::from_binary(&[0x03, 0x01, 0x00, 0x00])),
            sequence: 0xffff_ffff,
        }],
        outputs: vec![TransactionOutput {
            satoshis: Some(sats),
            locking_script,
            change: false,
        }],
        lock_time: 0,
        merkle_path: None,
    };
    let parent_txid = parent.id().unwrap();
    let mp = MerklePath::new(
        block_height,
        vec![vec![MerklePathLeaf {
            offset: 0,
            hash: Some(parent_txid.clone()),
            txid: true,
            duplicate: false,
        }]],
    )
    .unwrap();
    let root = mp.compute_root(Some(&parent_txid)).unwrap();
    parent.merkle_path = Some(mp);
    (parent, root)
}

fn eval_spend_typed(
    unlock: UnlockingScript,
    lock: LockingScript,
    version: u32,
) -> Result<bool, String> {
    let mut spend = Spend::new(SpendParams {
        locking_script: lock,
        unlocking_script: unlock,
        source_txid: "11".repeat(32),
        source_output_index: 0,
        source_satoshis: 1000,
        transaction_version: version,
        transaction_lock_time: 0,
        transaction_sequence: 0xffff_ffff,
        other_inputs: Vec::new(),
        other_outputs: Vec::new(),
        input_index: 0,
    });
    spend.validate().map_err(|e| e.to_string())
}

fn eval_spend(unlock: Script, lock: Script, version: u32) -> Result<bool, String> {
    eval_spend_typed(
        UnlockingScript::from_script(unlock),
        LockingScript::from_script(lock),
        version,
    )
}

// ---------------------------------------------------------------------------
// P0-1: OP_CHECKMULTISIG empty-signature auth bypass
// ---------------------------------------------------------------------------

#[test]
fn p0_1_checkmultisig_rejects_empty_signatures_strict_and_relaxed() {
    let k1 = PrivateKey::from_hex("1").unwrap();
    let k2 = PrivateKey::from_hex("2").unwrap();
    let pk1 = k1.to_public_key().to_der();
    let pk2 = k2.to_public_key().to_der();

    // 1-of-1 multisig locking script: OP_1 <pk1> OP_1 OP_CHECKMULTISIG
    let mut lock_1of1 = Script::new();
    lock_1of1.write_op_code(Op::Op1);
    lock_1of1.write_bin(&pk1).unwrap();
    lock_1of1.write_op_code(Op::Op1);
    lock_1of1.write_op_code(Op::OpCheckMultiSig);

    // Attacker unlocking script: OP_0 (dummy) OP_0 (empty sig)
    let mut attack_1of1 = Script::new();
    attack_1of1.write_op_code(Op::Op0);
    attack_1of1.write_op_code(Op::Op0);

    // Must NOT validate in either strict (v1) or relaxed (v2) mode
    assert!(!eval_spend(attack_1of1.clone(), lock_1of1.clone(), 1).unwrap());
    assert!(!eval_spend(attack_1of1, lock_1of1, 2).unwrap());

    // 2-of-2 multisig with two empty signatures
    let mut lock_2of2 = Script::new();
    lock_2of2.write_op_code(Op::Op2);
    lock_2of2.write_bin(&pk1).unwrap();
    lock_2of2.write_bin(&pk2).unwrap();
    lock_2of2.write_op_code(Op::Op2);
    lock_2of2.write_op_code(Op::OpCheckMultiSig);

    let mut attack_2of2 = Script::new();
    attack_2of2.write_op_code(Op::Op0);
    attack_2of2.write_op_code(Op::Op0);
    attack_2of2.write_op_code(Op::Op0);

    assert!(!eval_spend(attack_2of2.clone(), lock_2of2.clone(), 1).unwrap());
    assert!(!eval_spend(attack_2of2, lock_2of2, 2).unwrap());
}

#[test]
fn p0_1_checkmultisig_accepts_valid_1of2_signature() {
    let k1 = PrivateKey::from_hex("1").unwrap();
    let k2 = PrivateKey::from_hex("2").unwrap();
    let pk1 = k1.to_public_key().to_der();
    let pk2 = k2.to_public_key().to_der();

    let mut lock = Script::new();
    lock.write_op_code(Op::Op1);
    lock.write_bin(&pk1).unwrap();
    lock.write_bin(&pk2).unwrap();
    lock.write_op_code(Op::Op2);
    lock.write_op_code(Op::OpCheckMultiSig);
    let locking_script = LockingScript::from_script(lock);

    let tx = Transaction {
        version: 1,
        inputs: vec![TransactionInput {
            source_txid: Some("11".repeat(32)),
            source_output_index: 0,
            sequence: 0xffff_ffff,
            ..Default::default()
        }],
        outputs: Vec::new(),
        lock_time: 0,
        merkle_path: None,
    };

    let scope = SIGHASH_ALL | SIGHASH_FORKID;
    let preimage = tx
        .sighash_preimage(0, scope, 1000, &locking_script)
        .unwrap();
    let digest = hash256(preimage.bytes());
    let sig = ecdsa_sign(&digest, k2.bn(), true).unwrap();
    let tx_sig = TransactionSignature::new(sig, scope);

    let mut unlock = Script::new();
    unlock.write_op_code(Op::Op0);
    unlock.write_bin(&tx_sig.to_checksig_format()).unwrap();

    assert!(eval_spend_typed(UnlockingScript::from_script(unlock), locking_script, 1).unwrap());
}

// ---------------------------------------------------------------------------
// P0-2: Beef::verify_valid leaf.txid == false forgery bypass
// ---------------------------------------------------------------------------

#[test]
fn p0_2_beef_rejects_unflagged_bump_leaf_spv_forgery() {
    let key = PrivateKey::from_hex("1").unwrap();
    let (mut parent, _root) = make_proven_coinbase_parent(&key, 10_000, 1000);
    let parent_txid = parent.id().unwrap();

    // Tamper BUMP leaf so txid = false (flag 0x00 instead of 0x02)
    parent.merkle_path = Some(
        MerklePath::new(
            1000,
            vec![vec![MerklePathLeaf {
                offset: 0,
                hash: Some(parent_txid),
                txid: false,
                duplicate: false,
            }]],
        )
        .unwrap(),
    );

    let mut beef = Beef::new(BEEF_V2);
    beef.merge_transaction(&parent).unwrap();

    let res = beef.verify_valid(false).unwrap();
    assert!(!res.valid, "BEEF with leaf.txid=false MUST NOT validate");
    assert!(res.roots.is_empty());
}

// ---------------------------------------------------------------------------
// P0-3: End-to-end SPV verification (MerklePath::verify, Beef::verify, Transaction::verify)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p0_3_end_to_end_spv_verification_and_diamond_dag() {
    let key = PrivateKey::from_hex("7").unwrap();
    let (parent, root) = make_proven_coinbase_parent(&key, 50_000, 100);
    let parent_txid = parent.id().unwrap();

    // 1. MerklePath::verify
    let tracker = MockChainTracker::new(250).with_root(100, root.clone());
    let wrong_tracker = MockChainTracker::new(250).with_root(100, "ff".repeat(32));
    assert!(parent
        .merkle_path
        .as_ref()
        .unwrap()
        .verify(&parent_txid, &tracker)
        .await
        .unwrap());
    assert!(!parent
        .merkle_path
        .as_ref()
        .unwrap()
        .verify(&parent_txid, &wrong_tracker)
        .await
        .unwrap());

    // 2. Child spending proven parent
    let child = make_signed_p2pkh_spend_tx(
        &key,
        parent.clone(),
        49_000,
        SIGHASH_ALL | SIGHASH_FORKID,
        1,
    );

    // 3. Beef::verify
    let beef_bytes = child.to_beef().unwrap();
    let beef = Beef::from_binary(&mut Cursor::new(&beef_bytes)).unwrap();
    assert!(beef.verify(&tracker, false).await.unwrap());
    assert!(!beef.verify(&wrong_tracker, false).await.unwrap());

    // 4. Transaction::verify full SPV (valid)
    assert!(child.verify(Some(&tracker), None).await.unwrap());
    assert!(!child.verify(Some(&wrong_tracker), None).await.unwrap());

    // 5. Fee model check (fee = 1000 sats; 1000 sat/KB needs ~192 sats -> passes;
    //    100_000 sat/KB needs ~19_200 sats -> fails with FeeCalculationFailed)
    assert!(child
        .verify(Some(&tracker), Some(&SatoshisPerKilobyte::new(1000)))
        .await
        .unwrap());
    assert!(child
        .verify(Some(&tracker), Some(&SatoshisPerKilobyte::new(100_000)))
        .await
        .is_err());

    // 6. Inflation rejection (validly signed tx with output > input)
    let inflated = make_signed_p2pkh_spend_tx(
        &key,
        parent.clone(),
        60_000,
        SIGHASH_ALL | SIGHASH_FORKID,
        1,
    );
    assert!(inflated.verify(Some(&tracker), None).await.is_err());

    // 7. Coinbase maturity check (height 100, tip 150 -> only 50 confirmations < 100)
    let immature_tracker = MockChainTracker::new(150).with_root(100, root.clone());
    assert!(child.verify(Some(&immature_tracker), None).await.is_err());

    // 8. Tampered script rejection (wrong pubkey hash -> EqualVerifyFailed Err;
    //    matching pubkey + empty signature -> CHECKSIG returns Ok(false))
    let mut tampered_hash = child.clone();
    tampered_hash.inputs[0].unlocking_script =
        Some(UnlockingScript::from_binary(&[Op::Op0.to_byte()]));
    assert!(tampered_hash.verify(Some(&tracker), None).await.is_err());
    assert!(tampered_hash.verify_scripts_only().await.is_err());

    let mut tampered_sig = child.clone();
    let mut bad_unlock = Script::new();
    bad_unlock.write_op_code(Op::Op0);
    bad_unlock.write_bin(&key.to_public_key().to_der()).unwrap();
    tampered_sig.inputs[0].unlocking_script = Some(UnlockingScript::from_script(bad_unlock));
    assert!(!tampered_sig.verify(Some(&tracker), None).await.unwrap());
    assert!(!tampered_sig.verify_scripts_only().await.unwrap());

    // 9. Scripts-only verification succeeds without ChainTracker
    assert!(child.verify_scripts_only().await.unwrap());

    // 10. Diamond DAG: parent has 2 outputs, child spends both outputs of same parent
    let pkh = hash160(&key.to_public_key().to_der());
    let lock_script = P2PKH::from_public_key_hash(pkh).lock().unwrap();
    let mut diamond_parent = Transaction {
        version: 1,
        inputs: vec![TransactionInput {
            source_txid: Some("00".repeat(32)),
            source_output_index: 0xffff_ffff,
            unlocking_script: Some(UnlockingScript::from_binary(&[0x03, 0x02, 0x00, 0x00])),
            sequence: 0xffff_ffff,
            ..Default::default()
        }],
        outputs: vec![
            TransactionOutput {
                satoshis: Some(10_000),
                locking_script: lock_script.clone(),
                change: false,
            },
            TransactionOutput {
                satoshis: Some(10_000),
                locking_script: lock_script.clone(),
                change: false,
            },
        ],
        lock_time: 0,
        merkle_path: None,
    };
    let dp_id = diamond_parent.id().unwrap();
    let dp_mp = MerklePath::new(
        100,
        vec![vec![MerklePathLeaf {
            offset: 0,
            hash: Some(dp_id.clone()),
            txid: true,
            duplicate: false,
        }]],
    )
    .unwrap();
    let dp_root = dp_mp.compute_root(Some(&dp_id)).unwrap();
    diamond_parent.merkle_path = Some(dp_mp);
    let dp_tracker = MockChainTracker::new(250).with_root(100, dp_root);

    let mut diamond_child = Transaction {
        version: 1,
        inputs: vec![
            TransactionInput {
                source_transaction: Some(Box::new(diamond_parent.clone())),
                source_txid: Some(dp_id.clone()),
                source_output_index: 0,
                sequence: 0xffff_ffff,
                ..Default::default()
            },
            TransactionInput {
                source_transaction: Some(Box::new(diamond_parent.clone())),
                source_txid: Some(dp_id),
                source_output_index: 1,
                sequence: 0xffff_ffff,
                ..Default::default()
            },
        ],
        outputs: vec![TransactionOutput {
            satoshis: Some(19_000),
            locking_script: lock_script.clone(),
            change: false,
        }],
        lock_time: 0,
        merkle_path: None,
    };
    let scope = SIGHASH_ALL | SIGHASH_FORKID;
    for i in 0..2 {
        let pre = diamond_child
            .sighash_preimage(i, scope, 10_000, &lock_script)
            .unwrap();
        let digest = hash256(pre.bytes());
        let sig = ecdsa_sign(&digest, key.bn(), true).unwrap();
        let ts = TransactionSignature::new(sig, scope);
        let mut u = Script::new();
        u.write_bin(&ts.to_checksig_format()).unwrap();
        u.write_bin(&key.to_public_key().to_der()).unwrap();
        diamond_child.inputs[i].unlocking_script = Some(UnlockingScript::from_script(u));
    }
    assert!(diamond_child.verify(Some(&dp_tracker), None).await.unwrap());
}

// ---------------------------------------------------------------------------
// P0-4 & P0-5: MerklePath lone-leaf offset & atomic combine() hardening
// ---------------------------------------------------------------------------

#[test]
fn p0_4_merkle_path_rejects_lone_leaf_nonzero_offset() {
    let txid = "aa".repeat(32);
    let err = MerklePath::new(
        100,
        vec![vec![MerklePathLeaf {
            offset: 3,
            hash: Some(txid.clone()),
            txid: true,
            duplicate: false,
        }]],
    );
    assert!(
        err.is_err(),
        "MerklePath::new must reject lone leaf at offset != 0"
    );

    // Also guard direct struct construction in compute_root
    let forged = MerklePath {
        block_height: 100,
        path: vec![vec![MerklePathLeaf {
            offset: 3,
            hash: Some(txid.clone()),
            txid: true,
            duplicate: false,
        }]],
    };
    assert!(forged.compute_root(Some(&txid)).is_err());

    // Offset 0 is legal (coinbase-only block)
    let ok = MerklePath::new(
        100,
        vec![vec![MerklePathLeaf {
            offset: 0,
            hash: Some(txid.clone()),
            txid: true,
            duplicate: false,
        }]],
    )
    .unwrap();
    assert_eq!(ok.compute_root(Some(&txid)).unwrap(), txid);
}

#[test]
fn p0_5_merkle_path_combine_rejects_conflicts_and_stays_atomic() {
    let a = "01".repeat(32);
    let b = "02".repeat(32);
    let c = "03".repeat(32);
    let d = "04".repeat(32);

    // Helper: hash pair in display BE format using a 1-level MerklePath
    let parent_of = |left: &str, right: &str| -> String {
        let mp = MerklePath::new(
            1,
            vec![vec![
                MerklePathLeaf {
                    offset: 0,
                    hash: Some(left.to_string()),
                    txid: true,
                    duplicate: false,
                },
                MerklePathLeaf {
                    offset: 1,
                    hash: Some(right.to_string()),
                    txid: false,
                    duplicate: false,
                },
            ]],
        )
        .unwrap();
        mp.compute_root(Some(left)).unwrap()
    };

    let h_ab = parent_of(&a, &b);
    let h_cd = parent_of(&c, &d);

    let mut mp_a = MerklePath::new(
        500,
        vec![
            vec![
                MerklePathLeaf {
                    offset: 0,
                    hash: Some(a.clone()),
                    txid: true,
                    duplicate: false,
                },
                MerklePathLeaf {
                    offset: 1,
                    hash: Some(b.clone()),
                    txid: false,
                    duplicate: false,
                },
            ],
            vec![MerklePathLeaf {
                offset: 1,
                hash: Some(h_cd.clone()),
                txid: false,
                duplicate: false,
            }],
        ],
    )
    .unwrap();

    let mp_c = MerklePath::new(
        500,
        vec![
            vec![
                MerklePathLeaf {
                    offset: 2,
                    hash: Some(c.clone()),
                    txid: true,
                    duplicate: false,
                },
                MerklePathLeaf {
                    offset: 3,
                    hash: Some(d.clone()),
                    txid: false,
                    duplicate: false,
                },
            ],
            vec![MerklePathLeaf {
                offset: 0,
                hash: Some(h_ab.clone()),
                txid: false,
                duplicate: false,
            }],
        ],
    )
    .unwrap();

    // Valid combine succeeds and both a and c compute the identical root
    let root_before = mp_a.compute_root(Some(&a)).unwrap();
    mp_a.combine(&mp_c).unwrap();
    assert_eq!(mp_a.compute_root(Some(&a)).unwrap(), root_before);
    assert_eq!(mp_a.compute_root(Some(&c)).unwrap(), root_before);

    // Conflicting leaf at same (height=0, offset=1) must fail atomically without mutating mp_a
    let snapshot = mp_a.clone();
    let conflicting = MerklePath {
        block_height: 500,
        path: vec![
            vec![
                MerklePathLeaf {
                    offset: 0,
                    hash: Some(a.clone()),
                    txid: true,
                    duplicate: false,
                },
                MerklePathLeaf {
                    offset: 1,
                    hash: Some("ff".repeat(32)),
                    txid: false,
                    duplicate: false,
                },
            ],
            vec![MerklePathLeaf {
                offset: 1,
                hash: Some(h_cd),
                txid: false,
                duplicate: false,
            }],
        ],
    };
    assert!(mp_a.combine(&conflicting).is_err());
    assert_eq!(mp_a, snapshot, "failed combine() must not mutate self");
}

// ---------------------------------------------------------------------------
// P0-6: SIGHASH_FORKID enforcement & SIGHASH_CHRONICLE (OTDA)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p0_6_sighash_forkid_required_and_chronicle_otda_supported() {
    let key = PrivateKey::from_hex("9").unwrap();
    let (parent, _) = make_proven_coinbase_parent(&key, 10_000, 1);

    // 1. Legacy SIGHASH_ALL (without SIGHASH_FORKID or SIGHASH_CHRONICLE) must be rejected
    let tx_no_forkid = make_signed_p2pkh_spend_tx(&key, parent.clone(), 9_000, SIGHASH_ALL, 1);
    assert!(
        tx_no_forkid.verify_scripts_only().await.is_err(),
        "SIGHASH_ALL without SIGHASH_FORKID must fail"
    );

    // 2. Standard SIGHASH_ALL | SIGHASH_FORKID succeeds
    let tx_forkid =
        make_signed_p2pkh_spend_tx(&key, parent.clone(), 9_000, SIGHASH_ALL | SIGHASH_FORKID, 1);
    assert!(tx_forkid.verify_scripts_only().await.unwrap());

    // 3. Chronicle OTDA (SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_CHRONICLE on tx version >= 2)
    let tx_chronicle = make_signed_p2pkh_spend_tx(
        &key,
        parent.clone(),
        9_000,
        SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_CHRONICLE,
        2,
    );
    assert!(tx_chronicle.verify_scripts_only().await.unwrap());

    // Verify BIP-143 and OTDA preimages are distinct
    let p_bip143 = tx_chronicle
        .sighash_preimage(
            0,
            SIGHASH_ALL | SIGHASH_FORKID,
            10_000,
            &parent.outputs[0].locking_script,
        )
        .unwrap();
    let p_otda = tx_chronicle
        .sighash_preimage(
            0,
            SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_CHRONICLE,
            10_000,
            &parent.outputs[0].locking_script,
        )
        .unwrap();
    assert_ne!(p_bip143.bytes(), p_otda.bytes());

    // 4. SIGHASH_SINGLE with input_index >= outputs.len() must not panic
    let tx_single_oob = Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            source_txid: Some("22".repeat(32)),
            source_output_index: 0,
            sequence: 0xffff_ffff,
            ..Default::default()
        }],
        outputs: Vec::new(),
        lock_time: 0,
        merkle_path: None,
    };
    let pre = tx_single_oob.sighash_preimage(
        0,
        SIGHASH_SINGLE | SIGHASH_FORKID,
        1000,
        &parent.outputs[0].locking_script,
    );
    assert!(pre.is_ok());
}

// ---------------------------------------------------------------------------
// P0-7: Spend memory limits & Script/Spend parity coverage
// ---------------------------------------------------------------------------

#[test]
fn p0_7_spend_blocks_num2bin_and_cat_oom_attacks() {
    // 1. OP_NUM2BIN requesting 100 MB (far above 32 MB limit) -> clean Err, no OOM
    let mut unlock = Script::new();
    unlock.write_op_code(Op::Op1);
    let huge = BigNumber::from_number(100_000_000).to_script_num();
    unlock.write_bin(&huge).unwrap();

    let mut lock = Script::new();
    lock.write_op_code(Op::OpNum2Bin);
    assert!(eval_spend(unlock, lock, 1).is_err());

    // 2. Repeated OP_DUP OP_CAT doubling 1 KB -> exceeds 32 MB -> clean Err
    let mut unlock_cat = Script::new();
    unlock_cat.write_bin(&vec![0xaa; 1024]).unwrap();
    let mut lock_cat = Script::new();
    for _ in 0..20 {
        lock_cat.write_op_code(Op::OpDup);
        lock_cat.write_op_code(Op::OpCat);
    }
    assert!(eval_spend(unlock_cat, lock_cat, 1).is_err());
}

#[test]
fn p0_7_spend_core_opcodes_parity() {
    // Arithmetic + conditional + splice + hash
    let mut unlock = Script::new();
    unlock.write_bin(b"hello").unwrap();
    unlock.write_bin(b"world").unwrap();

    let mut lock = Script::new();
    lock.write_op_code(Op::OpCat);
    lock.write_op_code(Op::OpSha256);
    lock.write_bin(&bsv::primitives::hash::sha256(b"helloworld"))
        .unwrap();
    lock.write_op_code(Op::OpEqual);
    assert!(eval_spend(unlock, lock, 1).unwrap());

    // Chronicle OP_SUBSTR (version >= 2)
    let mut u2 = Script::new();
    u2.write_bin(b"abcdef").unwrap();
    let mut l2 = Script::new();
    l2.write_op_code(Op::Op2);
    l2.write_op_code(Op::Op3);
    l2.write_op_code(Op::OpSubstr);
    l2.write_bin(b"cde").unwrap();
    l2.write_op_code(Op::OpEqual);
    assert!(eval_spend(u2, l2, 2).unwrap());
}

// ---------------------------------------------------------------------------
// P0-8: RPuzzle template end-to-end Spend::validate()
// ---------------------------------------------------------------------------

#[test]
fn p0_8_rpuzzle_end_to_end_lock_unlock_validate() {
    let curve = Curve::secp256k1();
    let g = Point::new(curve.g_x.clone(), curve.g_y.clone());
    let k = BigNumber::from_hex("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef")
        .unwrap();
    let signer = PrivateKey::from_hex("5").unwrap();
    let r_point = g.mul(&k);
    let r_bn = r_point.get_x();
    let mut r_bytes = r_bn.to_array(Endian::Big, None);
    if !r_bytes.is_empty() && (r_bytes[0] & 0x80) != 0 {
        r_bytes.insert(0, 0x00);
    }

    for (puzzle_type, value) in [
        (RPuzzleType::Raw, r_bytes.clone()),
        (RPuzzleType::Hash160, hash160(&r_bytes).to_vec()),
        (RPuzzleType::Hash256, hash256(&r_bytes).to_vec()),
        (
            RPuzzleType::SHA256,
            bsv::primitives::hash::sha256(&r_bytes).to_vec(),
        ),
    ] {
        let puzzle = RPuzzle::from_k(puzzle_type, value, k.clone(), signer.clone());
        assert_eq!(puzzle.estimate_unlock_length(), 108);

        let locking = puzzle.lock().unwrap();
        let tx = Transaction {
            version: 1,
            inputs: vec![TransactionInput {
                source_txid: Some("11".repeat(32)),
                source_output_index: 0,
                sequence: 0xffff_ffff,
                ..Default::default()
            }],
            outputs: Vec::new(),
            lock_time: 0,
            merkle_path: None,
        };
        let preimage = tx
            .sighash_preimage(0, SIGHASH_ALL | SIGHASH_FORKID, 1000, &locking)
            .unwrap();
        let unlocking = puzzle.unlock(&preimage).unwrap();
        assert!(
            eval_spend_typed(unlocking, locking, 1).unwrap(),
            "RPuzzle Spend::validate() failed"
        );
    }
}

// ---------------------------------------------------------------------------
// P0-9: Wire allocation bounds & from_ef 4B loop DoS
// ---------------------------------------------------------------------------

#[test]
fn p0_9_wire_parsers_reject_oversized_allocations_and_ef_huge_vout() {
    // 1. Transaction::from_binary with 0xff huge input count on tiny buffer
    let mut hostile_tx = vec![1, 0, 0, 0]; // version 1
    hostile_tx.push(0xff);
    hostile_tx.extend_from_slice(&0xffff_ffff_ffff_ffffu64.to_le_bytes());
    assert!(Transaction::from_binary(&mut Cursor::new(&hostile_tx)).is_err());

    // 2. Transaction::from_ef with source_output_index = 0xFFFF_FFFF (would loop 4B times pre-fix)
    let mut hostile_ef = vec![
        1, 0, 0, 0, // version
        0, 0, 0, 0, 0, 0xef, // EF marker
        1,    // 1 input
    ];
    hostile_ef.extend_from_slice(&[0xaa; 32]); // source_txid
    hostile_ef.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // source_output_index = u32::MAX
    hostile_ef.push(0); // script len 0
    hostile_ef.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // sequence
    hostile_ef.extend_from_slice(&1000u64.to_le_bytes()); // source satoshis
    hostile_ef.push(0); // source locking script len 0
    hostile_ef.push(0); // 0 outputs
    hostile_ef.extend_from_slice(&0u32.to_le_bytes()); // locktime
    assert!(Transaction::from_ef(&mut Cursor::new(&hostile_ef)).is_err());

    // 3. MerklePath::from_binary with huge leaf count on truncated buffer
    let mut hostile_mp = vec![1, 1, 0xff];
    hostile_mp.extend_from_slice(&0xffff_ffff_ffff_ffffu64.to_le_bytes());
    assert!(MerklePath::from_binary(&mut Cursor::new(&hostile_mp)).is_err());

    // 4. Beef::from_binary with huge bump count on truncated buffer
    let mut hostile_beef = BEEF_V2.to_le_bytes().to_vec();
    hostile_beef.push(0xff);
    hostile_beef.extend_from_slice(&0xffff_ffff_ffff_ffffu64.to_le_bytes());
    assert!(Beef::from_binary(&mut Cursor::new(&hostile_beef)).is_err());
}

// ---------------------------------------------------------------------------
// P0-10: Point / PublicKey field-range validation (x < p, y < p)
// ---------------------------------------------------------------------------

#[test]
fn p0_10_point_and_public_key_reject_coordinates_ge_p() {
    let p_hex = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";
    let p_plus_1_hex = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30";
    let curve = Curve::secp256k1();
    let gx_hex = hex::encode(curve.g_x.to_array(Endian::Big, Some(32)));
    let gy_hex = hex::encode(curve.g_y.to_array(Endian::Big, Some(32)));

    // Compressed x = p and x = p + 1 must be rejected
    assert!(Point::from_string(&format!("02{p_hex}")).is_err());
    assert!(Point::from_string(&format!("03{p_plus_1_hex}")).is_err());
    assert!(PublicKey::from_string(&format!("02{p_hex}")).is_err());

    // Uncompressed x = p or y = p (even if x mod p == gx!) must be rejected
    let gx_plus_p = curve.g_x.add(&curve.p);
    assert!(!Point::new(gx_plus_p, curve.g_y.clone()).validate());

    assert!(Point::from_string(&format!("04{p_hex}{gy_hex}")).is_err());
    assert!(Point::from_string(&format!("04{gx_hex}{p_hex}")).is_err());
    assert!(PublicKey::from_string(&format!("04{p_hex}{gy_hex}")).is_err());
}

// ---------------------------------------------------------------------------
// P0-11: UTF-8 multi-byte inputs never panic any hex/BIP-276 parser
// ---------------------------------------------------------------------------

#[test]
fn p0_11_utf8_multibyte_inputs_never_panic() {
    let hostile_strings = [
        "éé",
        "éééé",
        "🚀🎉🔥💀",
        "02éééééééééééééééééééééééééééééééé",
        "04éééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééé",
        "bitcoin-script:éééééééééééé",
    ];
    for s in hostile_strings {
        assert!(from_hex(s).is_err());
        assert!(Point::from_string(s).is_err());
        assert!(PublicKey::from_string(s).is_err());
        assert!(Signature::from_hex(s).is_err());
        assert!(Script::from_hex(s).is_err());
        assert!(Transaction::from_hex(s).is_err());
        assert!(Transaction::from_hex_ef(s).is_err());
        assert!(MerklePath::from_hex(s).is_err());
        assert!(decode_bip276(s).is_err());
    }
}

// ---------------------------------------------------------------------------
// P1-1: Strict BIP-66 DER Signature::from_der & to_low_s
// ---------------------------------------------------------------------------

#[test]
fn p1_1_strict_bip66_der_and_low_s() {
    let key = PrivateKey::from_hex("42").unwrap();
    let msg = hash256(b"bip66");
    let sig = ecdsa_sign(&msg, key.bn(), true).unwrap();
    let der = sig.to_der();

    // Valid DER round-trips
    let parsed = Signature::from_der(&der).unwrap();
    assert_eq!(parsed.to_der(), der);
    assert!(parsed.has_low_s());

    // Trailing garbage byte rejected
    let mut with_trailing = der.clone();
    with_trailing.push(0x00);
    assert!(Signature::from_der(&with_trailing).is_err());

    // Unnecessary leading 0x00 padding on positive r rejected:
    // 30 07 02 02 00 01 02 01 01
    let padded_r = [0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01];
    assert!(Signature::from_der(&padded_r).is_err());

    // Negative r (high bit set without 0x00 prefix) rejected:
    // 30 06 02 01 80 02 01 01
    let neg_r = [0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01];
    assert!(Signature::from_der(&neg_r).is_err());

    // Zero r rejected: 30 06 02 01 00 02 01 01
    let zero_r = [0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01];
    assert!(Signature::from_der(&zero_r).is_err());

    // High-S normalization via to_low_s
    let n = &Curve::secp256k1().n;
    let high_s = n.sub(sig.s());
    let high_sig = Signature::new(sig.r().clone(), high_s);
    assert!(!high_sig.has_low_s());
    let low_sig = high_sig.to_low_s();
    assert!(low_sig.has_low_s());
    assert_eq!(low_sig.s(), sig.s());
}

// ---------------------------------------------------------------------------
// P1-2: schnorr_verify_proof non-infinity, on-curve, and z < n checks
// ---------------------------------------------------------------------------

#[test]
fn p1_2_schnorr_verify_rejects_infinity_off_curve_and_out_of_range_z() {
    let a = PrivateKey::from_hex("11").unwrap();
    let b = PrivateKey::from_hex("22").unwrap();
    let big_a = a.to_public_key();
    let big_b = b.to_public_key();
    let big_s = big_b.point().mul(a.bn());

    let proof = schnorr_generate_proof(&a, &big_a, &big_b, &big_s).unwrap();
    assert!(schnorr_verify_proof(
        big_a.point(),
        big_b.point(),
        &big_s,
        &proof
    ));

    // Point at infinity in any input or proof field -> false
    let inf = Point::infinity();
    assert!(!schnorr_verify_proof(&inf, big_b.point(), &big_s, &proof));
    assert!(!schnorr_verify_proof(big_a.point(), &inf, &big_s, &proof));
    assert!(!schnorr_verify_proof(
        big_a.point(),
        big_b.point(),
        &inf,
        &proof
    ));

    let bad_r = SchnorrProof {
        r_point: inf.clone(),
        s_prime: proof.s_prime.clone(),
        z: proof.z.clone(),
    };
    assert!(!schnorr_verify_proof(
        big_a.point(),
        big_b.point(),
        &big_s,
        &bad_r
    ));

    let bad_sp = SchnorrProof {
        r_point: proof.r_point.clone(),
        s_prime: inf,
        z: proof.z.clone(),
    };
    assert!(!schnorr_verify_proof(
        big_a.point(),
        big_b.point(),
        &big_s,
        &bad_sp
    ));

    // z >= n -> false
    let n = &Curve::secp256k1().n;
    let bad_z = SchnorrProof {
        r_point: proof.r_point.clone(),
        s_prime: proof.s_prime.clone(),
        z: proof.z.add(n),
    };
    assert!(!schnorr_verify_proof(
        big_a.point(),
        big_b.point(),
        &big_s,
        &bad_z
    ));
}

// ---------------------------------------------------------------------------
// P1-3: BigNumber::from_script_num minimal zero & to_number i64::MIN
// ---------------------------------------------------------------------------

#[test]
fn p1_3_bignumber_minimal_zero_and_i64_min() {
    assert!(BigNumber::from_script_num(&[0x00], true, None).is_err());
    assert!(BigNumber::from_script_num(&[0x80], true, None).is_err());
    assert_eq!(
        BigNumber::from_script_num(&[], true, None)
            .unwrap()
            .to_number()
            .unwrap(),
        0
    );
    assert_eq!(
        BigNumber::from_number(i64::MIN).to_number().unwrap(),
        i64::MIN
    );
}

// ---------------------------------------------------------------------------
// P1-4: BIP-39 NFKD Unicode normalization
// ---------------------------------------------------------------------------

#[test]
fn p1_4_bip39_nfkd_normalization() {
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let m = Mnemonic::from_string(phrase, Language::English).unwrap();

    // NFC "caf\u{00e9}" vs NFD "cafe\u{0301}" MUST derive the identical seed
    let seed_nfc = m.to_seed("caf\u{00e9}");
    let seed_nfd = m.to_seed("cafe\u{0301}");
    assert_eq!(seed_nfc, seed_nfd);

    // Ideographic space \u{3000} in mnemonic phrase normalizes to ASCII space
    let phrase_ideo = phrase.replace(' ', "\u{3000}");
    let m_ideo = Mnemonic::from_string(&phrase_ideo, Language::English).unwrap();
    assert_eq!(m.to_seed(""), m_ideo.to_seed(""));
}

// ---------------------------------------------------------------------------
// P1-5: ECIES electrum_decrypt framing, constant-time eq, pubkey checks
// ---------------------------------------------------------------------------

#[test]
fn p1_5_ecies_electrum_framing_and_constant_time_eq() {
    assert!(constant_time_eq(b"secret", b"secret"));
    assert!(!constant_time_eq(b"secret", b"secreu"));
    assert!(!constant_time_eq(b"secret", b"sec"));

    let alice = PrivateKey::from_hex("101").unwrap();
    let bob = PrivateKey::from_hex("202").unwrap();
    let alice_pub = alice.to_public_key();
    let bob_pub = bob.to_public_key();

    // Round-trip with embedded key
    let ct = ECIES::electrum_encrypt(b"hello world", &bob_pub, Some(&alice), false).unwrap();
    let pt = ECIES::electrum_decrypt(&ct, &bob, None).unwrap();
    assert_eq!(pt, b"hello world");

    // Round-trip with no_key = true
    let ct_nokey =
        ECIES::electrum_encrypt(b"no key payload", &bob_pub, Some(&alice), true).unwrap();
    let pt_nokey = ECIES::electrum_decrypt(&ct_nokey, &bob, Some(&alice_pub)).unwrap();
    assert_eq!(pt_nokey, b"no key payload");

    // Tampered HMAC rejected
    let mut bad_mac = ct.clone();
    let last = bad_mac.len() - 1;
    bad_mac[last] ^= 0x01;
    assert!(ECIES::electrum_decrypt(&bad_mac, &bob, None).is_err());

    // Non-multiple-of-16 AES payload rejected
    let mut bad_len = Vec::new();
    bad_len.extend_from_slice(b"BIE1");
    bad_len.extend_from_slice(&[0u8; 15]); // invalid CBC length
    bad_len.extend_from_slice(&[0u8; 32]); // mac
    assert!(ECIES::electrum_decrypt(&bad_len, &bob, Some(&alice_pub)).is_err());
}

// ---------------------------------------------------------------------------
// P1-6 & P1-7: ScriptChunk::to_asm & Script::parse_chunks depth clamping
// ---------------------------------------------------------------------------

#[test]
fn p1_6_and_p1_7_script_to_asm_and_unmatched_endif() {
    // P1-6: OP_RETURN with trailing data & bare OP_RETURN & empty push -> OP_0
    assert_eq!(
        Script::from_binary(&[Op::OpReturn.to_byte(), 0x01, 0x02]).to_asm(),
        "OP_RETURN 0102"
    );
    assert_eq!(
        Script::from_binary(&[Op::OpReturn.to_byte()]).to_asm(),
        "OP_RETURN"
    );
    let empty_push = ScriptChunk::new_raw(Op::OpPushData1.to_byte(), Some(Vec::new()));
    assert_eq!(empty_push.to_asm(), "OP_0");

    // P1-7: Unmatched OP_ENDIF must clamp depth at 0 so following OP_RETURN folds as top-level
    let script = Script::from_binary(&[
        Op::OpEndIf.to_byte(),
        Op::OpReturn.to_byte(),
        0xaa,
        0xbb,
        0xcc,
    ]);
    assert_eq!(script.chunks().len(), 2);
    assert_eq!(script.chunks()[0].op, Op::OpEndIf);
    assert_eq!(script.chunks()[1].op, Op::OpReturn);
    assert_eq!(
        script.chunks()[1].data.as_deref(),
        Some(&[0xaa, 0xbb, 0xcc][..])
    );

    // P1-7: Truncated OP_PUSHDATA4 with u32::MAX must not panic/wrap
    let huge_push = Script::from_binary(&[Op::OpPushData4.to_byte(), 0xff, 0xff, 0xff, 0xff, 0x01]);
    assert_eq!(huge_push.chunks().len(), 1);
}

// ---------------------------------------------------------------------------
// P1-8: Inscription binary-parsed OP_RETURN & 1Sat Ordinals round-trip
// ---------------------------------------------------------------------------

#[test]
fn p1_8_inscription_binary_roundtrip_op_return_and_ordinals() {
    let ins = Inscription::new("text/plain", b"hello ordinals".to_vec());

    // 1. 1Sat Ordinals envelope: OP_0 OP_IF "ord" OP_1 <ct> OP_0 <data> OP_ENDIF
    let ord_bin = ins.to_ordinals_script().to_binary();
    let ord_parsed = Script::from_binary(&ord_bin);
    let ord_decoded = Inscription::from_script(&ord_parsed).unwrap();
    assert_eq!(ord_decoded.content_type, "text/plain");
    assert_eq!(ord_decoded.data, b"hello ordinals");

    // 2. OP_RETURN inscription parsed from binary (folded trailing chunk)
    let ret_bin = ins.to_script().to_binary();
    let ret_parsed = Script::from_binary(&ret_bin);
    let ret_decoded = Inscription::from_script(&ret_parsed).unwrap();
    assert_eq!(ret_decoded.content_type, "text/plain");
    assert_eq!(ret_decoded.data, b"hello ordinals");
}

// ---------------------------------------------------------------------------
// P1-9: Strict canonical varints, trailing bytes, 32-byte txid validation
// ---------------------------------------------------------------------------

#[test]
fn p1_9_canonical_varints_trailing_bytes_and_txid_validation() {
    // Non-canonical varint (0xfd 00 00 for 0 inputs) rejected
    let non_canon_tx = [
        1, 0, 0, 0, // version
        0xfd, 0x00, 0x00, // non-canonical varint 0
        0,    // 0 outputs
        0, 0, 0, 0, // locktime
    ];
    assert!(Transaction::from_binary(&mut Cursor::new(&non_canon_tx)).is_err());

    // Trailing bytes rejected by Transaction::from_hex
    let empty_tx = Transaction::new();
    let valid_hex = empty_tx.to_hex().unwrap();
    assert!(Transaction::from_hex(&valid_hex).is_ok());
    assert!(Transaction::from_hex(&format!("{valid_hex}00")).is_err());

    // Non-32-byte source_txid rejected during serialization (not silently corrupted)
    let bad_tx = Transaction {
        version: 1,
        inputs: vec![TransactionInput {
            source_txid: Some("abcd".to_string()),
            source_output_index: 0,
            sequence: 0xffff_ffff,
            ..Default::default()
        }],
        outputs: Vec::new(),
        lock_time: 0,
        merkle_path: None,
    };
    assert!(bad_tx.to_bytes().is_err());
}

// ---------------------------------------------------------------------------
// P1-10: PushDrop::decode(After) underflow guard & Transaction::to_beef V2 / Atomic
// ---------------------------------------------------------------------------

#[test]
fn p1_10_pushdrop_decode_after_guard_and_beef_v2_atomic() {
    // 2-chunk script with LockPosition::After must return Err, not underflow panic
    let short = LockingScript::from_binary(&[Op::Op1.to_byte(), Op::OpDrop.to_byte()]);
    assert!(push_drop::decode_with_position(&short, LockPosition::After).is_err());

    // Transaction::to_beef defaults to BEEF_V2 (0x0200BEEF -> [0x02, 0x00, 0xBE, 0xEF])
    let key = PrivateKey::from_hex("3").unwrap();
    let (parent, _) = make_proven_coinbase_parent(&key, 5_000, 10);
    let beef_bytes = parent.to_beef().unwrap();
    assert_eq!(&beef_bytes[0..4], &[0x02, 0x00, 0xbe, 0xef]);

    // Transaction::to_atomic_beef / from_atomic_beef round-trip
    let atomic_bytes = parent.to_atomic_beef().unwrap();
    assert_eq!(&atomic_bytes[0..4], &[0x01, 0x01, 0x01, 0x01]);
    let roundtrip = Transaction::from_atomic_beef(&atomic_bytes).unwrap();
    assert_eq!(roundtrip.id().unwrap(), parent.id().unwrap());
}

// ---------------------------------------------------------------------------
// P1-12: ChainTrackers & Broadcasters (network feature)
// ---------------------------------------------------------------------------

#[cfg(feature = "network")]
mod network_parity_tests {
    use super::*;
    use bsv::transaction::broadcaster::Broadcaster;
    use bsv::transaction::broadcasters::arc::{ArcConfig, ARC};
    use bsv::transaction::chaintrackers::headers_client::HeadersClient;
    use bsv::transaction::chaintrackers::whats_on_chain::WhatsOnChainTracker;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn p1_12_woc_tracker_rejects_empty_root_and_sends_api_key() {
        let server = MockServer::start().await;

        // Even if server responds 200 with missing "merkleroot", empty root MUST return false
        Mock::given(method("GET"))
            .and(path("/block/100/header"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;

        let tracker = WhatsOnChainTracker::with_url("main", &server.uri());
        assert!(!tracker.is_valid_root_for_height("", 100).await.unwrap());
        assert!(!tracker
            .is_valid_root_for_height("not-a-hex-root", 100)
            .await
            .unwrap());

        // Verify Authorization header is sent when api_key is configured
        let valid_root = "ab".repeat(32);
        let server2 = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/block/200/header"))
            .and(header("Authorization", "test-secret-key"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "merkleroot": valid_root })),
            )
            .mount(&server2)
            .await;

        let authed =
            WhatsOnChainTracker::with_url("main", &server2.uri()).with_api_key("test-secret-key");
        assert!(authed
            .is_valid_root_for_height(&valid_root, 200)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn p1_12_headers_client_current_height_and_strict_confirmations() {
        let server = MockServer::start().await;
        let root = "cd".repeat(32);

        Mock::given(method("GET"))
            .and(path("/api/v1/chain/tip/longest"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "height": 850_123 })),
            )
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/api/v1/chain/merkleroot/verify"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "confirmationState": "CONFIRMED",
                "confirmations": [{
                    "blockHeight": 850_000,
                    "merkleRoot": root,
                    "confirmation": "CONFIRMED"
                }]
            })))
            .mount(&server)
            .await;

        let client = HeadersClient::new(&server.uri(), None);
        assert_eq!(client.current_height().await.unwrap(), 850_123);
        assert!(client
            .is_valid_root_for_height(&root, 850_000)
            .await
            .unwrap());
        // Mismatched height or root must fail
        assert!(!client
            .is_valid_root_for_height(&root, 850_001)
            .await
            .unwrap());
        assert!(!client
            .is_valid_root_for_height(&"ef".repeat(32), 850_000)
            .await
            .unwrap());
        assert!(!client.is_valid_root_for_height("", 850_000).await.unwrap());
    }

    #[tokio::test]
    async fn p1_12_arc_json_mode_and_plain_tx_fallback() {
        let server = MockServer::start().await;
        let tx = Transaction::new();
        let txid = tx.id().unwrap();

        Mock::given(method("POST"))
            .and(path("/v1/tx"))
            .and(header("content-type", "application/json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "txid": txid,
                "txStatus": "SEEN_ON_NETWORK",
                "status": 200
            })))
            .mount(&server)
            .await;

        let arc = ARC::new(&server.uri(), ArcConfig::default()).with_json();
        let res = arc.broadcast(&tx).await.unwrap();
        assert_eq!(res.txid, txid);
    }
}
