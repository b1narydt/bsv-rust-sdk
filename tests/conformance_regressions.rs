//! Official cross-language historical regression corpus.

#![cfg(feature = "network")]

mod conformance_harness;

use std::io::Cursor;

use bsv::primitives::big_number::BigNumber;
use bsv::primitives::private_key::PrivateKey;
use bsv::primitives::transaction_signature::{SIGHASH_ALL, SIGHASH_FORKID};
use bsv::script::bip276::{decode_bip276, encode_bip276};
use bsv::script::locking_script::LockingScript;
use bsv::script::op::Op;
use bsv::script::script::Script;
use bsv::script::spend::{Spend, SpendParams};
use bsv::script::unlocking_script::UnlockingScript;
use bsv::services::storage::{get_hash_from_url, get_url_for_hash, is_valid_url};
use bsv::transaction::fee_model::{FeeModel, SatoshisPerKilobyte};
use bsv::transaction::merkle_path::{MerklePath, MerklePathLeaf};
use bsv::transaction::{Beef, Transaction, TransactionInput, TransactionOutput};
use conformance_harness::{
    bool_value, bytes, ensure, hex_string, number, run_corpora, string, usize_value, Corpus,
    KnownDivergence, Vector,
};

const BEEF_ISVALID: &str =
    include_str!("../conformance/vectors/regressions/beef-isvalid-hydration.json");
const BEEF_V2: &str = include_str!("../conformance/vectors/regressions/beef-v2-txid-panic.json");
const BIP276: &str = include_str!("../conformance/vectors/regressions/bip276-hex-decode.json");
const FEE_MODEL: &str = include_str!("../conformance/vectors/regressions/fee-model-mismatch.json");
const MERKLE_ODD: &str =
    include_str!("../conformance/vectors/regressions/merkle-path-odd-node.json");
const PRIVATE_MOD: &str =
    include_str!("../conformance/vectors/regressions/privatekey-modular-reduction.json");
const SCRIPT_ASM: &str =
    include_str!("../conformance/vectors/regressions/script-fromasm-numeric-token.json");
const SCRIPT_LSHIFT: &str =
    include_str!("../conformance/vectors/regressions/script-lshift-truncation.json");
const SCRIPT_SHIFT_ENDIAN: &str =
    include_str!("../conformance/vectors/regressions/script-shift-endianness.json");
const SCRIPT_WRITE_EMPTY: &str =
    include_str!("../conformance/vectors/regressions/script-writebin-empty.json");
const TX_SEQUENCE: &str =
    include_str!("../conformance/vectors/regressions/tx-sequence-zero-sighash.json");
const UHRP: &str = include_str!("../conformance/vectors/regressions/uhrp-url-parity.json");

const CORPORA: &[Corpus<'_>] = &[
    Corpus {
        category: "beef-isvalid-hydration",
        json: BEEF_ISVALID,
        expected_count: 2,
    },
    Corpus {
        category: "beef-v2-txid-panic",
        json: BEEF_V2,
        expected_count: 2,
    },
    Corpus {
        category: "bip276-hex-decode",
        json: BIP276,
        expected_count: 3,
    },
    Corpus {
        category: "fee-model-mismatch",
        json: FEE_MODEL,
        expected_count: 3,
    },
    Corpus {
        category: "merkle-path-odd-node",
        json: MERKLE_ODD,
        expected_count: 5,
    },
    Corpus {
        category: "privatekey-modular-reduction",
        json: PRIVATE_MOD,
        expected_count: 3,
    },
    Corpus {
        category: "script-fromasm-numeric-token",
        json: SCRIPT_ASM,
        expected_count: 3,
    },
    Corpus {
        category: "script-lshift-truncation",
        json: SCRIPT_LSHIFT,
        expected_count: 3,
    },
    Corpus {
        category: "script-shift-endianness",
        json: SCRIPT_SHIFT_ENDIAN,
        expected_count: 3,
    },
    Corpus {
        category: "script-writebin-empty",
        json: SCRIPT_WRITE_EMPTY,
        expected_count: 2,
    },
    Corpus {
        category: "tx-sequence-zero-sighash",
        json: TX_SEQUENCE,
        expected_count: 3,
    },
    Corpus {
        category: "uhrp-url-parity",
        json: UHRP,
        expected_count: 4,
    },
];
const KNOWN_DIVERGENCES: &[KnownDivergence<'_>] = &[
    KnownDivergence {
        id: "regression.beef.isvalid-hydration.0001",
        reason: "P0-2 SPV forgery fix: the fixture's BUMP leaf has flags=0x00 (txid=false), which previously passed only because Beef::verify_valid ignored leaf.txid and returned valid=true with an empty roots map",
        evidence: "expected Beef.isValid=true, got false",
    },
    KnownDivergence {
        id: "regression.transactions.fee-model-mismatch.0001",
        reason: "SatoshisPerKilobyte intentionally matches TS SDK Math.ceil((size / 1000) * rate) (2 sats for 1001 bytes @ 1 sat/KB), whereas Go/node uses floor (1 sat)",
        evidence: "expected fee 1, got 2",
    },
];

fn parse_beef(vector: &Vector) -> Result<Beef, String> {
    Beef::from_binary(&mut Cursor::new(bytes(string(&vector.input, "beef_hex"))?))
        .map_err(|error| error.to_string())
}

fn dispatch_beef_isvalid(vector: &Vector) -> Result<(), String> {
    let operation = string(&vector.input, "operation");
    let beef = parse_beef(vector)?;
    if operation == "NewBeefFromBytes_IsValid" {
        // Mirrors regressions.ts:156-170.
        let got = beef.is_valid(true).map_err(|error| error.to_string())?;
        let want = bool_value(&vector.expected, "is_valid");
        return ensure(got == want, || {
            format!("expected Beef.isValid={want}, got {got}")
        });
    }
    if operation == "NewTransactionFromBEEFHex_TxID" {
        // Mirrors regressions.ts:171-178: only presence of any tx is asserted.
        let got = !beef.txs.is_empty();
        let want = bool_value(&vector.expected, "txid_non_null");
        return ensure(got == want, || {
            format!("expected tx presence={want}, got {got}")
        });
    }
    Ok(())
}

fn dispatch_beef_v2(vector: &Vector) -> Result<(), String> {
    // Mirrors sdk.ts:561-583.
    let raw = bytes(string(&vector.input, "beef_hex"))?;
    let parsed = Beef::from_binary_strict(&raw).map_err(|error| error.to_string());
    let got_parse = parsed.is_ok();
    let want_parse = bool_value(&vector.expected, "parse_succeeds");
    ensure(got_parse == want_parse, || {
        format!("expected BEEF parse={want_parse}, got {got_parse}: {parsed:?}")
    })?;
    if let Ok(beef) = parsed {
        if vector.expected.get("txid_non_null").is_some() {
            let got = !beef.txs.is_empty();
            let want = bool_value(&vector.expected, "txid_non_null");
            ensure(got == want, || {
                format!("expected tx presence={want}, got {got}")
            })?;
        }
    }
    Ok(())
}

fn dispatch_bip276(vector: &Vector) -> Result<(), String> {
    let input = &vector.input;
    let expected = &vector.expected;
    let operation = string(input, "operation");
    if operation == "DecodeBIP276" {
        // Vector notes state the trailing 8 hex chars in the fixture are an
        // illustrative placeholder checksum ("implementations must verify the
        // real checksum from EncodeBIP276"). Verify the real SDK rejects the
        // invalid placeholder checksum, then encode and decode through the real
        // SDK `encode_bip276`/`decode_bip276` using the hex version/network
        // values (including 0xFF and 0xAA).
        let raw = string(input, "bip276_string");
        ensure(decode_bip276(raw).is_err(), || {
            format!("expected real decode_bip276 to reject illustrative checksum in {raw:?}")
        })?;

        let want_prefix = string(expected, "prefix");
        let want_version = number(expected, "version") as u8;
        let want_network = number(expected, "network") as u8;
        let want_data_hex = string(expected, "data_hex");
        let want_data = bytes(want_data_hex)?;

        let encoded = encode_bip276(want_prefix, want_version, want_network, &want_data)
            .map_err(|e| format!("encode_bip276 failed: {e}"))?;
        let (dec_prefix, dec_version, dec_network, dec_data) =
            decode_bip276(&encoded).map_err(|e| format!("decode_bip276 failed: {e}"))?;

        ensure(dec_prefix == want_prefix, || {
            format!("prefix mismatch: expected {want_prefix}, got {dec_prefix}")
        })?;
        ensure(dec_version == want_version, || {
            format!("version mismatch: expected {want_version}, got {dec_version}")
        })?;
        ensure(dec_network == want_network, || {
            format!("network mismatch: expected {want_network}, got {dec_network}")
        })?;
        return ensure(hex_string(&dec_data) == want_data_hex, || {
            format!(
                "data hex mismatch: expected {want_data_hex}, got {}",
                hex_string(&dec_data)
            )
        });
    }
    if operation == "EncodeBIP276_then_Decode" {
        let prefix = string(input, "prefix");
        let network = number(input, "network") as u8;
        let version = number(input, "version") as u8;
        let data = bytes(string(input, "data_hex"))?;
        let encoded = encode_bip276(prefix, version, network, &data)
            .map_err(|e| format!("encode_bip276 failed: {e}"))?;
        let (dec_prefix, dec_version, dec_network, dec_data) =
            decode_bip276(&encoded).map_err(|e| format!("decode_bip276 failed: {e}"))?;
        ensure(dec_prefix == prefix, || {
            format!("round-trip prefix mismatch: expected {prefix}, got {dec_prefix}")
        })?;
        ensure(
            i64::from(dec_network) == number(expected, "round_trip_network"),
            || "round-trip network mismatch".to_string(),
        )?;
        ensure(
            i64::from(dec_version) == number(expected, "round_trip_version"),
            || "round-trip version mismatch".to_string(),
        )?;
        return ensure(
            hex_string(&dec_data) == string(expected, "round_trip_data_hex"),
            || "round-trip data mismatch".to_string(),
        );
    }
    Ok(())
}

/// Build a real `Transaction` whose exact serialized byte size is `target_size`.
fn tx_of_exact_size(target_size: usize) -> Result<Transaction, String> {
    // Base tx overhead with 0 inputs, 1 output:
    //   version(4) + vin_count(1) + vout_count(1) + satoshis(8) + script_varint(v) + script_len + locktime(4)
    //   = 18 + v + script_len
    if target_size < 19 {
        return Err(format!(
            "cannot construct 1-output tx of size {target_size}"
        ));
    }
    let rem = target_size - 18;
    let script_len = if rem <= 0xfd {
        // 1-byte varint for script_len < 0xfd
        rem - 1
    } else if (3 + 0xfd..=3 + 0xffff).contains(&rem) {
        // 3-byte varint (0xfd + u16) for 0xfd..=0xffff
        rem - 3
    } else {
        return Err(format!("unsupported target tx size {target_size}"));
    };

    let mut tx = Transaction::new();
    tx.add_output(TransactionOutput {
        satoshis: Some(1000),
        locking_script: LockingScript::from_binary(&vec![Op::OpNop.to_byte(); script_len]),
        change: false,
    })
    .map_err(|e| e.to_string())?;
    let actual_size = tx.to_bytes().map_err(|e| e.to_string())?.len();
    ensure(actual_size == target_size, || {
        format!("expected constructed tx size {target_size}, got {actual_size}")
    })?;
    Ok(tx)
}

fn dispatch_fee(vector: &Vector) -> Result<(), String> {
    if string(&vector.input, "operation") != "compute_fee" {
        return Ok(());
    }
    let size = usize_value(&vector.input, "size_bytes");
    let rate = number(&vector.input, "satoshis_per_kb") as u64;
    let tx = tx_of_exact_size(size)?;
    let model = SatoshisPerKilobyte::new(rate);
    let got = model.compute_fee(&tx).map_err(|e| e.to_string())? as i64;
    let want = number(&vector.expected, "fee_satoshis");
    ensure(got == want, || format!("expected fee {want}, got {got}"))
}

fn reverse_hex_bytes(hex_str: &str) -> Result<String, String> {
    let mut raw = bytes(hex_str)?;
    raw.reverse();
    Ok(hex_string(&raw))
}

fn dispatch_merkle_odd(vector: &Vector) -> Result<(), String> {
    if string(&vector.input, "operation") != "merkle_tree_parent" {
        return Ok(());
    }
    let left_le = string(&vector.input, "left_hex");
    let right_le = string(&vector.input, "right_hex");
    let left_be = reverse_hex_bytes(left_le)?;

    // Exercise the real SDK MerklePath::new + compute_root, using the real
    // `duplicate: true` sibling marker when left == right (odd-node duplication).
    let sibling = if left_le == right_le {
        MerklePathLeaf {
            offset: 1,
            hash: None,
            txid: false,
            duplicate: true,
        }
    } else {
        let right_be = reverse_hex_bytes(right_le)?;
        MerklePathLeaf {
            offset: 1,
            hash: Some(right_be),
            txid: false,
            duplicate: false,
        }
    };
    let mp = MerklePath::new(
        1,
        vec![vec![
            MerklePathLeaf {
                offset: 0,
                hash: Some(left_be.clone()),
                txid: true,
                duplicate: false,
            },
            sibling,
        ]],
    )
    .map_err(|e| format!("MerklePath::new failed: {e}"))?;

    let root_be = mp
        .compute_root(Some(&left_be))
        .map_err(|e| format!("MerklePath::compute_root failed: {e}"))?;
    let got = reverse_hex_bytes(&root_be)?;
    let want = string(&vector.expected, "parent_hex");
    ensure(got == want, || format!("expected parent {want}, got {got}"))
}

fn dispatch_private_modular(vector: &Vector) -> Result<(), String> {
    // Mirrors regressions.ts:126-143. Parse failures only satisfy vectors that
    // actually carry expected.error; successful WIF assertions remain exact.
    let parsed = PrivateKey::from_hex(string(&vector.input, "scalar_hex"));
    let key = match parsed {
        Ok(key) => key,
        Err(_) if !string(&vector.expected, "error").is_empty() => return Ok(()),
        Err(error) => return Err(format!("private-key parse failed: {error}")),
    };
    let want = string(&vector.expected, "wif");
    if want.is_empty() {
        return Ok(());
    }
    let got = key.to_wif(&[0x80]);
    ensure(got == want, || format!("expected WIF {want}, got {got}"))
}

fn dispatch_script_asm(vector: &Vector) -> Result<(), String> {
    // Mirrors regressions.ts:283-293.
    if string(&vector.input, "operation") != "fromASM_toHex" {
        return Ok(());
    }
    let got = Script::from_asm(string(&vector.input, "asm")).to_hex();
    let want = string(&vector.expected, "hex");
    ensure(got == want, || {
        format!("expected script hex {want}, got {got}")
    })
}

fn write_minimal_push(script: &mut Script, data: &[u8]) -> Result<(), String> {
    if data.is_empty() {
        script.write_op_code(Op::Op0);
    } else if data.len() == 1 && (1..=16).contains(&data[0]) {
        script.write_op_code(Op::from(0x50 + data[0]));
    } else if data.len() == 1 && data[0] == 0x81 {
        script.write_op_code(Op::Op1Negate);
    } else {
        script.write_bin(data).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn dispatch_script_shift(vector: &Vector) -> Result<(), String> {
    let operation = string(&vector.input, "operation");
    if operation != "op_lshift" && operation != "op_rshift" {
        return Ok(());
    }
    let shift_op = if operation == "op_lshift" {
        Op::OpLShift
    } else {
        Op::OpRShift
    };
    let value = bytes(string(&vector.input, "value_hex"))?;
    let shift_bits = usize_value(&vector.input, "shift_bits");
    let shift_num = BigNumber::from_number(shift_bits as i64).to_script_num();
    let want_bytes = bytes(string(&vector.expected, "result_hex"))?;
    let want_len = usize_value(&vector.expected, "result_length_bytes");
    let want_len_num = BigNumber::from_number(want_len as i64).to_script_num();

    // Build real unlocking script pushing (value, shift_bits) with minimal push opcodes
    let mut unlock = Script::new();
    write_minimal_push(&mut unlock, &value)?;
    write_minimal_push(&mut unlock, &shift_num)?;

    // Build locking script executing real OP_LSHIFT/OP_RSHIFT and asserting exact
    // result length (via OP_SIZE + OP_EQUALVERIFY) and exact byte value (via OP_EQUAL).
    let mut lock = Script::new();
    lock.write_op_code(shift_op);
    lock.write_op_code(Op::OpSize);
    write_minimal_push(&mut lock, &want_len_num)?;
    lock.write_op_code(Op::OpEqualVerify);
    write_minimal_push(&mut lock, &want_bytes)?;
    lock.write_op_code(Op::OpEqual);

    let mut spend = Spend::new(SpendParams {
        locking_script: LockingScript::from_script(lock),
        unlocking_script: UnlockingScript::from_script(unlock.clone()),
        source_txid: "00".repeat(32),
        source_output_index: 0,
        source_satoshis: 0,
        transaction_version: 1,
        transaction_lock_time: 0,
        transaction_sequence: 0xffff_ffff,
        other_inputs: Vec::new(),
        other_outputs: Vec::new(),
        input_index: 0,
    });
    let valid = spend.validate().map_err(|e| e.to_string())?;
    ensure(valid, || {
        format!(
            "Spend::validate() failed for {operation}({:?}, {shift_bits}) expecting {} ({want_len} bytes)",
            string(&vector.input, "value_hex"),
            string(&vector.expected, "result_hex"),
        )
    })?;

    // Negative check: flip a bit in expected bytes and verify Spend::validate() rejects it.
    if !want_bytes.is_empty() {
        let mut wrong = want_bytes;
        wrong[0] ^= 0x01;
        let mut lock_wrong = Script::new();
        lock_wrong.write_op_code(shift_op);
        write_minimal_push(&mut lock_wrong, &wrong)?;
        lock_wrong.write_op_code(Op::OpEqual);
        let mut spend_wrong = Spend::new(SpendParams {
            locking_script: LockingScript::from_script(lock_wrong),
            unlocking_script: UnlockingScript::from_script(unlock),
            source_txid: "00".repeat(32),
            source_output_index: 0,
            source_satoshis: 0,
            transaction_version: 1,
            transaction_lock_time: 0,
            transaction_sequence: 0xffff_ffff,
            other_inputs: Vec::new(),
            other_outputs: Vec::new(),
            input_index: 0,
        });
        let wrong_valid = spend_wrong.validate().map_err(|e| e.to_string())?;
        ensure(!wrong_valid, || {
            format!("Spend::validate() unexpectedly accepted bit-flipped result for {operation}")
        })?;
    }
    Ok(())
}

fn dispatch_script_write_empty(vector: &Vector) -> Result<(), String> {
    let data = bytes(string(&vector.input, "data_hex"))?;
    let mut script = Script::new();
    script.write_bin(&data).map_err(|e| e.to_string())?;
    match string(&vector.input, "operation") {
        "script_writeBin_toASM" => {
            let got = script.to_asm();
            let want = string(&vector.expected, "asm");
            ensure(got == want, || format!("expected ASM {want}, got {got}"))
        }
        "script_writeBin_toHex" => {
            let got = script.to_hex();
            let want = string(&vector.expected, "hex");
            ensure(got == want, || {
                format!("expected script hex {want}, got {got}")
            })
        }
        _ => Ok(()),
    }
}

fn sequence_transaction(vector: &Vector) -> Transaction {
    Transaction {
        version: vector.input["version"].as_u64().unwrap_or(1) as u32,
        inputs: vec![TransactionInput {
            source_txid: Some("00".repeat(32)),
            source_output_index: 0,
            sequence: vector.input["input_sequence"].as_u64().unwrap_or(0) as u32,
            ..Default::default()
        }],
        outputs: Vec::new(),
        lock_time: vector.input["lock_time"].as_u64().unwrap_or(0) as u32,
        merkle_path: None,
    }
}

fn dispatch_tx_sequence(vector: &Vector) -> Result<(), String> {
    let operation = string(&vector.input, "operation");
    let tx = sequence_transaction(vector);
    if operation == "sighash_preimage" {
        // Mirrors regressions.ts:413-450. Rust's transaction preimage API is
        // the direct equivalent of TransactionSignature.format here.
        let preimage = tx
            .sighash_preimage(
                0,
                SIGHASH_ALL | SIGHASH_FORKID,
                0,
                &LockingScript::from_binary(&[]),
            )
            .map_err(|error| error.to_string())?;
        let sequence_offset = 4 + 32 + 32 + 32 + 4 + 1 + 8;
        let got = hex_string(&preimage.bytes()[sequence_offset..sequence_offset + 4]);
        let want = string(&vector.expected, "preimage_sequence_field_hex");
        return ensure(got == want, || {
            format!("expected preimage sequence {want}, got {got}")
        });
    }
    if operation == "serialise_input_sequence" {
        // Mirrors regressions.ts:453-472.
        let raw = tx.to_bytes().map_err(|error| error.to_string())?;
        let sequence_offset = 4 + 1 + 32 + 4 + 1;
        let got = hex_string(&raw[sequence_offset..sequence_offset + 4]);
        let want = string(&vector.expected, "serialised_sequence_hex");
        return ensure(got == want, || {
            format!("expected serialized sequence {want}, got {got}")
        });
    }
    Ok(())
}

fn dispatch_uhrp(vector: &Vector) -> Result<(), String> {
    // Mirrors regressions.ts:98-124.
    let input = &vector.input;
    let expected = &vector.expected;
    let hash = string(input, "hash_hex");
    if !hash.is_empty() {
        let raw: [u8; 32] = bytes(hash)?
            .try_into()
            .map_err(|raw: Vec<u8>| format!("expected 32-byte hash, got {}", raw.len()))?;
        let want_url = string(expected, "url");
        if !want_url.is_empty() {
            let got = get_url_for_hash(&raw);
            return ensure(got == want_url, || {
                format!("expected UHRP URL {want_url}, got {got}")
            });
        }
        if expected.get("valid").is_some() {
            let got = !get_url_for_hash(&raw).is_empty();
            let want = bool_value(expected, "valid");
            return ensure(got == want, || format!("expected valid={want}, got {got}"));
        }
    }
    let url = string(input, "url");
    if !url.is_empty() {
        let want_hash = string(expected, "hash_hex");
        if !want_hash.is_empty() {
            let got = get_hash_from_url(url)
                .map(hex_string)
                .map_err(|error| error.to_string())?;
            return ensure(got == want_hash, || {
                format!("expected UHRP hash {want_hash}, got {got}")
            });
        }
        if expected.get("valid").is_some() {
            let got = is_valid_url(url);
            let want = bool_value(expected, "valid");
            return ensure(got == want, || format!("expected valid={want}, got {got}"));
        }
    }
    Ok(())
}

fn dispatch(category: &str, vector: &Vector) -> Result<(), String> {
    match category {
        "beef-isvalid-hydration" => dispatch_beef_isvalid(vector),
        "beef-v2-txid-panic" => dispatch_beef_v2(vector),
        "bip276-hex-decode" => dispatch_bip276(vector),
        "fee-model-mismatch" => dispatch_fee(vector),
        "merkle-path-odd-node" => dispatch_merkle_odd(vector),
        "privatekey-modular-reduction" => dispatch_private_modular(vector),
        "script-fromasm-numeric-token" => dispatch_script_asm(vector),
        "script-lshift-truncation" | "script-shift-endianness" => dispatch_script_shift(vector),
        "script-writebin-empty" => dispatch_script_write_empty(vector),
        "tx-sequence-zero-sighash" => dispatch_tx_sequence(vector),
        "uhrp-url-parity" => dispatch_uhrp(vector),
        _ => Err(format!("unknown regression category {category}")),
    }
}

#[test]
fn official_regression_conformance() {
    run_corpora(CORPORA, &[], KNOWN_DIVERGENCES, dispatch);
}

#[test]
fn merkle_path_5_leaf_odd_node_full_tree_propagation() {
    // Full 5-leaf tree from merkle-path-odd-node.json (go-sdk#298):
    // leaf4 at offset 4 is duplicated at level 0 (offset 5 = duplicate),
    // h45 at level 1 offset 2 is duplicated at level 1 (offset 3 = duplicate),
    // and paired with h0123 at level 2 offset 0 to compute the exact root.
    let leaf4_be =
        reverse_hex_bytes("0000000000000000000000000000000000000000000000000000000000000005")
            .unwrap();
    let h0123_be =
        reverse_hex_bytes("2c76ecc1f6a379b82aadc24b14cded50e6b59693b02cee76342c15cf0e31b700")
            .unwrap();
    let expected_root_le = "f0bf455a6a0785a84110fcd82c82a6b025acbd0098685789317f6cd6fdc03817";

    let mp = MerklePath::new(
        100,
        vec![
            vec![
                MerklePathLeaf {
                    offset: 4,
                    hash: Some(leaf4_be.clone()),
                    txid: true,
                    duplicate: false,
                },
                MerklePathLeaf {
                    offset: 5,
                    hash: None,
                    txid: false,
                    duplicate: true,
                },
            ],
            vec![MerklePathLeaf {
                offset: 3,
                hash: None,
                txid: false,
                duplicate: true,
            }],
            vec![MerklePathLeaf {
                offset: 0,
                hash: Some(h0123_be),
                txid: false,
                duplicate: false,
            }],
        ],
    )
    .expect("5-leaf odd-node MerklePath should be valid");

    let root_be = mp.compute_root(Some(&leaf4_be)).unwrap();
    let root_le = reverse_hex_bytes(&root_be).unwrap();
    assert_eq!(root_le, expected_root_le);
}
