//! Official BSV SDK script evaluation conformance corpus (`sdk/scripts/evaluation.json`).

mod conformance_harness;

use bsv::primitives::big_number::BigNumber;
use bsv::primitives::hash::hash256;
use bsv::script::locking_script::LockingScript;
use bsv::script::op::Op;
use bsv::script::script::Script;
use bsv::script::spend::{Spend, SpendParams};
use bsv::script::unlocking_script::UnlockingScript;
use bsv::transaction::{Transaction, TransactionInput, TransactionOutput};
use conformance_harness::{
    bool_value, bytes, ensure, hex_string, number, run_corpora, string, usize_value, Corpus,
    GovernedSkip, KnownDivergence, Vector,
};
use serde_json::Value;

const EVALUATION: &str = include_str!("../conformance/vectors/sdk/scripts/evaluation.json");

const CORPORA: &[Corpus<'_>] = &[Corpus {
    category: "evaluation",
    json: EVALUATION,
    expected_count: 5122,
}];

// Upstream `skip: true` and `parity_class: "intended"` + `skip_reason` entries in
// `sdk/scripts/evaluation.json`:
// - `script-023` & `script-027` (`skip: true`): omit explicit verification flags while testing
//   pre-Genesis flag-specific semantics; their `node-script` counterparts with `flags_csv` are
//   asserted in full.
// - `node.tx-invalid.shared.{0031,0034,0037,0039,0040}` (`parity_class: "intended"` +
//   `skip_reason`): preserved from upstream `tx_invalid.json`, but require full transaction
//   consensus checks (duplicate outpoints, coinbase scriptSig bounds, non-coinbase null prevout)
//   outside the standalone script interpreter; the other 30 `full-transaction-consensus` vectors
//   already fail parse/prevout/script validation and remain asserted.
const GOVERNED_SKIPS: &[GovernedSkip<'_>] = &[
    GovernedSkip {
        id: "script-023",
        reason: "upstream skip: true — non-minimal PUSHDATA1 0-byte push without explicit verifyFlags",
    },
    GovernedSkip {
        id: "script-027",
        reason: "upstream skip: true — OP_DEPTH with extra stack item without explicit verifyFlags",
    },
    GovernedSkip {
        id: "node.tx-invalid.shared.0031",
        reason: "upstream parity_class=intended skip_reason: duplicate input outpoint requires full transaction consensus checks beyond standalone Spend",
    },
    GovernedSkip {
        id: "node.tx-invalid.shared.0034",
        reason: "upstream parity_class=intended skip_reason: coinbase scriptSig < 2 bytes requires full transaction consensus checks beyond standalone Spend",
    },
    GovernedSkip {
        id: "node.tx-invalid.shared.0037",
        reason: "upstream parity_class=intended skip_reason: coinbase scriptSig > 100 bytes requires full transaction consensus checks beyond standalone Spend",
    },
    GovernedSkip {
        id: "node.tx-invalid.shared.0039",
        reason: "upstream parity_class=intended skip_reason: non-coinbase null prevout (input 0) requires full transaction consensus checks beyond standalone Spend",
    },
    GovernedSkip {
        id: "node.tx-invalid.shared.0040",
        reason: "upstream parity_class=intended skip_reason: non-coinbase null prevout (input 1) requires full transaction consensus checks beyond standalone Spend",
    },
];

const KNOWN_DIVERGENCES: &[KnownDivergence<'_>] = &[];

const ZERO_TXID: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn parse_fill_byte(raw: &str) -> Result<u8, String> {
    let trimmed = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    u8::from_str_radix(trimmed, 16).map_err(|error| format!("invalid fill byte {raw:?}: {error}"))
}

fn string_array(value: &Value, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn eval_write_bn(input: &Value, expected: &Value) -> Result<(), String> {
    let value = number(input, "value");
    let mut script = Script::new();
    script
        .write_bn(&BigNumber::from_number(value))
        .map_err(|e| e.to_string())?;
    if expected.get("chunk_0_op").is_some() {
        let want = usize_value(expected, "chunk_0_op") as u8;
        let got = script
            .chunks()
            .first()
            .ok_or_else(|| "writeBn produced empty script".to_string())?
            .op_byte;
        ensure(got == want, || {
            format!("chunk_0_op mismatch: got {got}, expected {want}")
        })?;
    }
    Ok(())
}

fn eval_write_bn_range(input: &Value, expected: &Value) -> Result<(), String> {
    let values = input
        .get("values")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing values array".to_string())?;
    let expected_ops = expected
        .get("opcodes")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing opcodes array".to_string())?;
    for (idx, val) in values.iter().enumerate() {
        let n = val
            .as_i64()
            .ok_or_else(|| format!("values[{idx}] is not i64"))?;
        let mut script = Script::new();
        script
            .write_bn(&BigNumber::from_number(n))
            .map_err(|e| e.to_string())?;
        if let Some(want_op) = expected_ops.get(idx).and_then(Value::as_u64) {
            let got = script
                .chunks()
                .first()
                .ok_or_else(|| format!("writeBn({n}) produced empty script"))?
                .op_byte;
            ensure(got as u64 == want_op, || {
                format!("writeBn({n}) opcode mismatch: got {got}, expected {want_op}")
            })?;
        }
    }
    Ok(())
}

fn eval_find_and_delete(input: &Value, expected: &Value) -> Result<(), String> {
    let data_len = usize_value(input, "data_length_bytes");
    let fill_byte = parse_fill_byte(string(input, "fill_byte"))?;
    let has_trailing_op1 = bool_value(input, "source_has_trailing_op1");

    let data = vec![fill_byte; data_len];
    let mut source = Script::new();
    source.write_bin(&data).map_err(|e| e.to_string())?;
    source.write_bin(&data).map_err(|e| e.to_string())?;
    if has_trailing_op1 {
        source.write_op_code(Op::Op1);
    }

    let mut needle = Script::new();
    needle.write_bin(&data).map_err(|e| e.to_string())?;

    let result = source.find_and_delete(&needle);
    if expected.get("remaining_chunks_count").is_some() {
        let want = usize_value(expected, "remaining_chunks_count");
        ensure(result.chunks().len() == want, || {
            format!(
                "remaining_chunks_count mismatch: got {}, expected {want}",
                result.chunks().len()
            )
        })?;
    }
    if expected.get("remaining_chunk_0_op").is_some() {
        let want = usize_value(expected, "remaining_chunk_0_op") as u8;
        let got = result
            .chunks()
            .first()
            .ok_or_else(|| "findAndDelete left empty script".to_string())?
            .op_byte;
        ensure(got == want, || {
            format!("remaining_chunk_0_op mismatch: got {got}, expected {want}")
        })?;
    }
    Ok(())
}

fn eval_hex(input: &Value, expected: &Value) -> Result<(), String> {
    let hex_in = string(input, "hex");
    if bool_value(expected, "throws") {
        let res = Script::from_hex(hex_in);
        ensure(res.is_err(), || {
            format!("expected Script::from_hex({hex_in:?}) to fail, got Ok")
        })?;
        return Ok(());
    }
    let script = Script::from_hex(hex_in).map_err(|e| format!("Script::from_hex failed: {e}"))?;
    if expected.get("chunks_count").is_some() {
        let want = usize_value(expected, "chunks_count");
        ensure(script.chunks().len() == want, || {
            format!(
                "chunks_count mismatch: got {}, expected {want}",
                script.chunks().len()
            )
        })?;
    }
    if expected.get("chunk_0_op").is_some() && !script.chunks().is_empty() {
        let want = usize_value(expected, "chunk_0_op") as u8;
        let got = script.chunks()[0].op_byte;
        ensure(got == want, || {
            format!("chunk_0_op mismatch: got {got}, expected {want}")
        })?;
    }
    let roundtrip = string(expected, "hex_roundtrip");
    if !roundtrip.is_empty() {
        let got = script.to_hex();
        ensure(got == roundtrip, || {
            format!("hex_roundtrip mismatch: got {got}, expected {roundtrip}")
        })?;
    }
    Ok(())
}

fn eval_binary(input: &Value, expected: &Value) -> Result<(), String> {
    let raw: Vec<u8> = input
        .get("binary")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing binary array".to_string())?
        .iter()
        .map(|v| {
            v.as_u64()
                .and_then(|n| u8::try_from(n).ok())
                .ok_or_else(|| format!("invalid byte {v}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let script = Script::from_binary(&raw);
    if expected.get("chunks_count").is_some() {
        let want = usize_value(expected, "chunks_count");
        ensure(script.chunks().len() == want, || {
            format!(
                "chunks_count mismatch: got {}, expected {want}",
                script.chunks().len()
            )
        })?;
    }
    if let Some(want_data) = expected.get("chunk_0_data").and_then(Value::as_array) {
        let want: Vec<u8> = want_data
            .iter()
            .map(|v| {
                v.as_u64()
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or_else(|| format!("invalid expected byte {v}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let got = script
            .chunks()
            .first()
            .and_then(|c| c.data.as_deref())
            .unwrap_or(&[]);
        ensure(got == want.as_slice(), || {
            format!("chunk_0_data mismatch: got {got:?}, expected {want:?}")
        })?;
    }
    Ok(())
}

fn eval_p2pkh(input: &Value, expected: &Value) -> Result<(), String> {
    let hash_bytes = bytes(string(input, "pubkey_hash_hex"))?;
    let mut script_bytes = vec![0x76, 0xa9, 0x14];
    script_bytes.extend_from_slice(&hash_bytes);
    script_bytes.extend_from_slice(&[0x88, 0xac]);
    let script = Script::from_binary(&script_bytes);

    let want_hex = string(expected, "hex");
    if !want_hex.is_empty() {
        let got = script.to_hex();
        ensure(got == want_hex, || {
            format!("P2PKH hex mismatch: got {got}, expected {want_hex}")
        })?;
    }
    if expected.get("byte_length").is_some() {
        let want = usize_value(expected, "byte_length");
        ensure(script_bytes.len() == want, || {
            format!(
                "P2PKH byte_length mismatch: got {}, expected {want}",
                script_bytes.len()
            )
        })?;
    }
    let asm = script.to_asm();
    let prefix = string(expected, "asm_prefix");
    if !prefix.is_empty() {
        ensure(asm.starts_with(prefix), || {
            format!("P2PKH asm {asm:?} does not start with {prefix:?}")
        })?;
    }
    let suffix = string(expected, "asm_suffix");
    if !suffix.is_empty() {
        ensure(asm.ends_with(suffix), || {
            format!("P2PKH asm {asm:?} does not end with {suffix:?}")
        })?;
    }
    Ok(())
}

fn eval_script_pubkey(input: &Value, expected: &Value) -> Result<(), String> {
    let sig_hex = string(input, "script_sig_hex");
    let locking_script = LockingScript::from_hex(string(input, "script_pubkey_hex"))
        .map_err(|e| format!("locking script hex error: {e}"))?;
    let unlocking_script = if sig_hex.is_empty() {
        UnlockingScript::from_binary(&[])
    } else {
        UnlockingScript::from_hex(sig_hex)
            .map_err(|e| format!("unlocking script hex error: {e}"))?
    };

    let mut spend = Spend::new(SpendParams {
        locking_script,
        unlocking_script,
        source_txid: ZERO_TXID.to_string(),
        source_output_index: 0,
        source_satoshis: 0,
        transaction_version: 1,
        transaction_lock_time: 0,
        transaction_sequence: 0xffff_ffff,
        other_inputs: vec![],
        other_outputs: vec![],
        input_index: 0,
    });
    if bool_value(input, "isRelaxed") || bool_value(input, "is_relaxed") {
        spend.set_relaxed_override(true);
    }

    let valid = spend.validate().unwrap_or(false);
    let want = bool_value(expected, "valid");
    ensure(valid == want, || {
        format!("eval_script_pubkey valid mismatch: got {valid}, expected {want}")
    })
}

fn eval_data_length_bytes(input: &Value, expected: &Value) -> Result<(), String> {
    let d_len = usize_value(input, "data_length_bytes");
    let fill_byte = parse_fill_byte(string(input, "data_fill_byte"))?;
    let data = vec![fill_byte; d_len];
    let mut script = Script::new();
    script.write_bin(&data).map_err(|e| e.to_string())?;
    if expected.get("chunk_0_op").is_some() {
        let want = usize_value(expected, "chunk_0_op") as u8;
        let got = script
            .chunks()
            .first()
            .ok_or_else(|| "writeBin produced empty script".to_string())?
            .op_byte;
        ensure(got == want, || {
            format!("chunk_0_op mismatch: got {got}, expected {want}")
        })?;
    }
    Ok(())
}

fn eval_script_asm(input: &Value, expected: &Value) -> Result<(), String> {
    let asm = string(input, "script_asm");
    let mut s1 = Script::from_asm(asm);

    if input.get("append_asm").is_some() {
        let s2 = Script::from_asm(string(input, "append_asm"));
        s1.write_script(&s2);
        let want = string(expected, "result_asm");
        if !want.is_empty() {
            let got = s1.to_asm();
            ensure(got == want, || {
                format!("result_asm mismatch: got {got:?}, expected {want:?}")
            })?;
        }
        return Ok(());
    }

    if input.get("index").is_some() {
        let idx = usize_value(input, "index");
        let new_op_byte = usize_value(input, "new_op") as u8;
        let op = Op::from(new_op_byte);
        s1.set_chunk_op_code(idx, op).map_err(|e| e.to_string())?;
        let key = format!("chunk_{idx}_op");
        if expected.get(&key).is_some() {
            let want = usize_value(expected, &key) as u8;
            let got = s1.chunks()[idx].op_byte;
            ensure(got == want, || {
                format!("{key} mismatch: got {got}, expected {want}")
            })?;
        }
    }
    Ok(())
}

fn build_crediting_tx(locking_script: &LockingScript, amount: u64) -> Transaction {
    let mut unlock = Script::new();
    unlock.write_op_code(Op::Op0).write_op_code(Op::Op0);
    let mut tx = Transaction::new();
    tx.version = 1;
    tx.lock_time = 0;
    let input = TransactionInput {
        source_txid: Some(ZERO_TXID.to_string()),
        source_output_index: 0xffff_ffff,
        unlocking_script: Some(UnlockingScript::from_script(unlock)),
        sequence: 0xffff_ffff,
        ..Default::default()
    };
    tx.inputs.push(input);
    tx.outputs.push(TransactionOutput {
        satoshis: Some(amount),
        locking_script: locking_script.clone(),
        change: false,
    });
    tx
}

fn dispatch_node_script(input: &Value, expected: &Value) -> Result<(), String> {
    let amount = input
        .get("amount_satoshis")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let locking_script = LockingScript::from_hex(string(input, "script_pubkey_hex"))
        .map_err(|e| format!("locking script hex error: {e}"))?;
    let sig_hex = string(input, "script_sig_hex");
    let unlocking_script = if sig_hex.is_empty() {
        UnlockingScript::from_binary(&[])
    } else {
        UnlockingScript::from_hex(sig_hex)
            .map_err(|e| format!("unlocking script hex error: {e}"))?
    };

    let credit_tx = build_crediting_tx(&locking_script, amount);
    let credit_txid = credit_tx
        .id()
        .map_err(|e| format!("credit txid error: {e}"))?;

    let tx_version = input
        .get("tx_version")
        .and_then(Value::as_i64)
        .map(|v| v as u32)
        .unwrap_or(1);

    let mut spend = Spend::new(SpendParams {
        locking_script,
        unlocking_script,
        source_txid: credit_txid,
        source_output_index: 0,
        source_satoshis: amount,
        transaction_version: tx_version,
        transaction_lock_time: 0,
        transaction_sequence: 0xffff_ffff,
        other_inputs: vec![],
        other_outputs: vec![TransactionOutput {
            satoshis: Some(amount),
            locking_script: LockingScript::from_binary(&[]),
            change: false,
        }],
        input_index: 0,
    });
    spend.set_verify_flags(string(input, "flags_csv"));

    let outcome = spend.validate();
    let valid = matches!(outcome, Ok(true));
    let want = bool_value(expected, "valid");
    ensure(valid == want, || {
        format!(
            "node-script valid mismatch: got {valid} ({outcome:?}), expected {want} (flags={:?}, sig={:?}, pubkey={:?})",
            string(input, "flags_csv"),
            sig_hex,
            string(input, "script_pubkey_hex")
        )
    })
}

fn dispatch_node_sighash(input: &Value, expected: &Value) -> Result<(), String> {
    let tx_hex = string(input, "tx_hex");
    let tx = Transaction::from_hex(tx_hex).map_err(|e| format!("tx hex error: {e}"))?;
    let input_index = usize_value(input, "input_index");
    let tx_input = tx
        .inputs
        .get(input_index)
        .ok_or_else(|| format!("input_index {input_index} out of range"))?;
    let mut other_inputs = tx.inputs.clone();
    other_inputs.remove(input_index);

    let subscript = Script::from_hex(string(input, "script_hex"))
        .map_err(|e| format!("subscript hex error: {e}"))?;
    let hash_type = number(input, "hash_type") as u32;
    let ignore_chronicle = string_array(input, "sources")
        .iter()
        .any(|source| source == "teranode");

    let spend = Spend::new(SpendParams {
        locking_script: LockingScript::from_binary(&[]),
        unlocking_script: UnlockingScript::from_binary(&[]),
        source_txid: tx_input.source_txid.clone().unwrap_or_default(),
        source_output_index: tx_input.source_output_index as usize,
        source_satoshis: 0,
        transaction_version: tx.version,
        transaction_lock_time: tx.lock_time,
        transaction_sequence: tx_input.sequence,
        other_inputs,
        other_outputs: tx.outputs.clone(),
        input_index,
    });

    let mut regular = hash256(&spend.sighash_preimage(&subscript, hash_type, ignore_chronicle));
    regular.reverse();
    let regular_hex = hex_string(regular);
    let want_regular = string(expected, "regular_hash");
    ensure(regular_hex == want_regular, || {
        format!("regular_hash mismatch: got {regular_hex}, expected {want_regular} (hash_type={hash_type:#x})")
    })?;

    let mut original = hash256(&spend.sighash_preimage_otda(&subscript, hash_type));
    original.reverse();
    let original_hex = hex_string(original);
    let want_original = string(expected, "original_hash");
    ensure(original_hex == want_original, || {
        format!("original_hash mismatch: got {original_hex}, expected {want_original} (hash_type={hash_type:#x})")
    })?;

    Ok(())
}

fn validate_node_transaction_spend(
    tx: &Transaction,
    prevouts: &[Value],
    flags: &str,
    input_index: usize,
) -> Result<bool, String> {
    let tx_input = &tx.inputs[input_index];
    let source_txid = tx_input.source_txid.as_deref().unwrap_or("");
    let prevout = prevouts
        .iter()
        .find(|candidate| {
            string(candidate, "txid") == source_txid
                && (number(candidate, "vout") as u32) == tx_input.source_output_index
        })
        .ok_or_else(|| format!("missing prevout fixture for input {input_index}"))?;
    let unlocking_script = tx_input
        .unlocking_script
        .clone()
        .ok_or_else(|| format!("missing unlocking script for input {input_index}"))?;

    let mut other_inputs = tx.inputs.clone();
    other_inputs.remove(input_index);

    let locking_script = LockingScript::from_hex(string(prevout, "script_pubkey_hex"))
        .map_err(|e| format!("prevout script hex error: {e}"))?;
    let amount = prevout
        .get("amount_satoshis")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let mut spend = Spend::new(SpendParams {
        locking_script,
        unlocking_script,
        source_txid: source_txid.to_string(),
        source_output_index: tx_input.source_output_index as usize,
        source_satoshis: amount,
        transaction_version: tx.version,
        transaction_lock_time: tx.lock_time,
        transaction_sequence: tx_input.sequence,
        other_inputs,
        other_outputs: tx.outputs.clone(),
        input_index,
    });
    spend.set_verify_flags(flags);
    spend.validate().map_err(|e| e.to_string())
}

fn dispatch_node_transaction(input: &Value, expected: &Value) -> Result<(), String> {
    let tx_hex = string(input, "tx_hex");
    let expect_valid = bool_value(expected, "valid");

    let tx = match Transaction::from_hex(tx_hex) {
        Ok(tx) => {
            let roundtrip = tx.to_hex().map_err(|e| format!("tx to_hex error: {e}"))?;
            ensure(roundtrip == tx_hex, || {
                format!("tx hex roundtrip mismatch: got {roundtrip}, expected {tx_hex}")
            })?;
            tx
        }
        Err(error) => {
            if expect_valid {
                return Err(format!("expected valid tx parse, got error: {error}"));
            }
            return Ok(());
        }
    };

    let prevouts = input
        .get("prevouts")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let flag_strings = string_array(input, "flag_strings");

    let mut rejected = 0usize;
    for flags in &flag_strings {
        for input_index in 0..tx.inputs.len() {
            match validate_node_transaction_spend(&tx, prevouts, flags, input_index) {
                Ok(true) => {}
                Ok(false) => {
                    if expect_valid {
                        return Err(format!(
                            "expected valid spend for input {input_index} (flags={flags:?}), got false"
                        ));
                    }
                    rejected += 1;
                }
                Err(error) => {
                    if expect_valid {
                        return Err(format!(
                            "expected valid spend for input {input_index} (flags={flags:?}), got error: {error}"
                        ));
                    }
                    rejected += 1;
                }
            }
        }
    }

    if !expect_valid {
        ensure(rejected > 0, || {
            format!(
                "expected at least one rejected spend across flags={flag_strings:?}, but all passed"
            )
        })?;
    }
    Ok(())
}

fn dispatch(vector: &Vector) -> Result<(), String> {
    let input = &vector.input;
    let expected = &vector.expected;

    match string(input, "fixture_type") {
        "node-script" => return dispatch_node_script(input, expected),
        "node-sighash" => return dispatch_node_sighash(input, expected),
        "node-transaction" => return dispatch_node_transaction(input, expected),
        _ => {}
    }

    match string(input, "operation") {
        "writeBn" => return eval_write_bn(input, expected),
        "writeBn_range" => return eval_write_bn_range(input, expected),
        "findAndDelete" => return eval_find_and_delete(input, expected),
        "" => {}
        other => return Err(format!("unhandled operation {other:?}")),
    }

    if input.get("hex").is_some() {
        return eval_hex(input, expected);
    }
    if input.get("binary").is_some() {
        return eval_binary(input, expected);
    }
    if string(input, "type") == "P2PKH_lock" {
        return eval_p2pkh(input, expected);
    }
    if input.get("script_pubkey_hex").is_some() {
        return eval_script_pubkey(input, expected);
    }
    if input.get("data_length_bytes").is_some() {
        return eval_data_length_bytes(input, expected);
    }
    if input.get("script_asm").is_some() {
        return eval_script_asm(input, expected);
    }

    Err(format!("unhandled script evaluation vector: {input}"))
}

#[test]
fn official_script_evaluation_conformance_corpus() {
    let asserted = run_corpora(CORPORA, GOVERNED_SKIPS, KNOWN_DIVERGENCES, |_, vector| {
        dispatch(vector)
    });
    assert_eq!(asserted, 5115);
}
