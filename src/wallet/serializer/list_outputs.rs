//! ListOutputs args/result serialization.

use super::*;
use crate::wallet::error::WalletError;
use crate::wallet::interfaces::*;
use crate::wallet::types::{BooleanDefaultFalse, BooleanDefaultTrue};

const TAG_QUERY_MODE_ALL: u8 = 1;
const TAG_QUERY_MODE_ANY: u8 = 2;
const OUTPUT_INCLUDE_LOCKING_SCRIPTS: u8 = 1;
const OUTPUT_INCLUDE_ENTIRE_TRANSACTIONS: u8 = 2;
const LIST_OUTPUTS_SPENDABLE_EXTENSION_BYTE: u8 = 1;

pub fn serialize_list_outputs_args(args: &ListOutputsArgs) -> Result<Vec<u8>, WalletError> {
    serialize_list_outputs_args_with_encoding(args, false)
}

/// Serialize `listOutputs` args, optionally appending the trailing `0x01` byte
/// that negotiates the explicit per-output `spendable` result encoding (TS/Go PR #390).
pub fn serialize_list_outputs_args_with_encoding(
    args: &ListOutputsArgs,
    spendable: bool,
) -> Result<Vec<u8>, WalletError> {
    serialize_to_vec(|w| {
        write_string(w, &args.basket)?;
        // The TypeScript transceiver collapses omitted and empty tags to a
        // zero count on this call, unlike the nil-able arrays on createAction.
        write_string_slice(w, &Some(args.tags.clone()))?;
        match args.tag_query_mode {
            Some(QueryMode::All) => write_byte(w, TAG_QUERY_MODE_ALL)?,
            Some(QueryMode::Any) => write_byte(w, TAG_QUERY_MODE_ANY)?,
            None => write_byte(w, NEGATIVE_ONE_BYTE)?,
        }
        match args.include {
            Some(OutputInclude::LockingScripts) => write_byte(w, OUTPUT_INCLUDE_LOCKING_SCRIPTS)?,
            Some(OutputInclude::EntireTransactions) => {
                write_byte(w, OUTPUT_INCLUDE_ENTIRE_TRANSACTIONS)?
            }
            None => write_byte(w, NEGATIVE_ONE_BYTE)?,
        }
        write_optional_bool(w, args.include_custom_instructions.0)?;
        write_optional_bool(w, args.include_tags.0)?;
        write_optional_bool(w, args.include_labels.0)?;
        write_optional_uint32(w, args.limit)?;
        match args.offset {
            Some(offset) => write_varint(w, offset as u64)?,
            None => write_varint(w, NEGATIVE_ONE)?,
        }
        write_optional_bool(w, args.seek_permission.0)?;
        if spendable {
            write_byte(w, LIST_OUTPUTS_SPENDABLE_EXTENSION_BYTE)?;
        }
        Ok(())
    })
}

fn read_list_outputs_args_fields(
    r: &mut std::io::Cursor<&[u8]>,
) -> Result<ListOutputsArgs, WalletError> {
    let basket = read_string(r)?;
    let tags = read_string_slice(r)?.unwrap_or_default();
    let tq_byte = read_byte(r)?;
    let tag_query_mode = match tq_byte {
        TAG_QUERY_MODE_ALL => Some(QueryMode::All),
        TAG_QUERY_MODE_ANY => Some(QueryMode::Any),
        _ => None,
    };
    let inc_byte = read_byte(r)?;
    let include = match inc_byte {
        OUTPUT_INCLUDE_LOCKING_SCRIPTS => Some(OutputInclude::LockingScripts),
        OUTPUT_INCLUDE_ENTIRE_TRANSACTIONS => Some(OutputInclude::EntireTransactions),
        _ => None,
    };
    let include_custom_instructions = BooleanDefaultFalse(read_optional_bool(r)?);
    let include_tags = BooleanDefaultFalse(read_optional_bool(r)?);
    let include_labels = BooleanDefaultFalse(read_optional_bool(r)?);
    let limit = read_optional_uint32(r)?;
    // Match WalletWireProcessor: negative offsets are carried by the caller's
    // signed varint but decoded as undefined at the receiving boundary.
    let signed_offset = read_varint(r)? as i64;
    let offset = (signed_offset >= 0).then_some(signed_offset);
    let seek_permission = BooleanDefaultTrue(read_optional_bool(r)?);
    Ok(ListOutputsArgs {
        basket,
        tags,
        tag_query_mode,
        include,
        include_custom_instructions,
        include_tags,
        include_labels,
        limit,
        offset,
        seek_permission,
    })
}

pub fn deserialize_list_outputs_args(data: &[u8]) -> Result<ListOutputsArgs, WalletError> {
    let mut r = std::io::Cursor::new(data);
    let args = read_list_outputs_args_fields(&mut r)?;
    if (r.position() as usize) != data.len() {
        return Err(WalletError::Internal(
            "unexpected trailing bytes in legacy listOutputs args".to_string(),
        ));
    }
    Ok(args)
}

/// Deserialize `listOutputs` args and return `(args, spendable_extension_requested)`.
pub fn deserialize_list_outputs_args_with_encoding(
    data: &[u8],
) -> Result<(ListOutputsArgs, bool), WalletError> {
    let mut r = std::io::Cursor::new(data);
    let args = read_list_outputs_args_fields(&mut r)?;
    let spendable = if (r.position() as usize) < data.len() {
        let ext = read_byte(&mut r)?;
        if ext != LIST_OUTPUTS_SPENDABLE_EXTENSION_BYTE {
            return Err(WalletError::Internal(format!(
                "invalid listOutputs encoding extension: expected 1, received {ext}"
            )));
        }
        true
    } else {
        false
    };
    if (r.position() as usize) != data.len() {
        return Err(WalletError::Internal(
            "unexpected trailing bytes in listOutputs args".to_string(),
        ));
    }
    Ok((args, spendable))
}

pub fn serialize_list_outputs_result(result: &ListOutputsResult) -> Result<Vec<u8>, WalletError> {
    serialize_list_outputs_result_with_encoding(result, false)
}

/// Serialize `listOutputs` result. When `spendable` is true, prefixes the frame
/// with a `NEGATIVE_ONE` varint acknowledgement marker and emits an explicit
/// `0`/`1` spendable byte after each output's `locking_script`. In legacy mode
/// (`spendable == false`), any output with `spendable == false` is rejected.
pub fn serialize_list_outputs_result_with_encoding(
    result: &ListOutputsResult,
    spendable: bool,
) -> Result<Vec<u8>, WalletError> {
    if !spendable && result.outputs.iter().any(|o| !o.spendable) {
        return Err(WalletError::Internal(
            "non-spendable listOutputs records require the spendable encoding extension or JSON"
                .to_string(),
        ));
    }
    serialize_to_vec(|w| {
        if spendable {
            write_varint(w, NEGATIVE_ONE)?;
        }
        write_varint(w, result.total_outputs as u64)?;
        // Optional BEEF
        if let Some(ref beef) = result.beef {
            write_bytes(w, beef)?;
        } else {
            write_varint(w, NEGATIVE_ONE)?;
        }
        // Outputs
        for output in &result.outputs {
            write_outpoint(w, &output.outpoint)?;
            write_varint(w, output.satoshis)?;
            if let Some(ref script) = output.locking_script {
                write_bytes(w, script)?;
            } else {
                write_varint(w, NEGATIVE_ONE)?;
            }
            if spendable {
                write_byte(w, if output.spendable { 1 } else { 0 })?;
            }
            write_string_optional(w, &output.custom_instructions.clone().unwrap_or_default())?;
            write_string_slice(w, &output.tags)?;
            write_string_slice(w, &output.labels)?;
        }
        Ok(())
    })
}

pub fn deserialize_list_outputs_result(data: &[u8]) -> Result<ListOutputsResult, WalletError> {
    deserialize_list_outputs_result_with_encoding(data, false)
}

/// Deserialize `listOutputs` result with optional explicit per-output spendability.
pub fn deserialize_list_outputs_result_with_encoding(
    data: &[u8],
    spendable: bool,
) -> Result<ListOutputsResult, WalletError> {
    let mut r = std::io::Cursor::new(data);
    if spendable {
        let marker = read_varint(&mut r)?;
        if marker != NEGATIVE_ONE {
            return Err(WalletError::Internal(
                "missing listOutputs spendable encoding acknowledgement".to_string(),
            ));
        }
    }
    let total_outputs = read_varint_u32(&mut r)?;
    // BEEF
    let beef_len = read_varint(&mut r)?;
    let beef = if beef_len == NEGATIVE_ONE {
        None
    } else {
        Some(read_exact_bounded(&mut r, beef_len)?)
    };
    let mut outputs = Vec::with_capacity(bounded_capacity(total_outputs as u64)?);
    for _ in 0..total_outputs {
        let outpoint = read_outpoint(&mut r)?;
        let satoshis = read_varint(&mut r)?;
        let ls_len = read_varint(&mut r)?;
        let locking_script = if ls_len == NEGATIVE_ONE {
            None
        } else {
            Some(read_exact_bounded(&mut r, ls_len)?)
        };
        let is_spendable = if spendable {
            match read_byte(&mut r)? {
                0 => false,
                1 => true,
                b => {
                    return Err(WalletError::Internal(format!(
                        "invalid listOutputs spendable flag: expected 0 or 1, received {b}"
                    )));
                }
            }
        } else {
            true
        };
        let custom_str = read_string(&mut r)?;
        let custom_instructions = if custom_str.is_empty() {
            None
        } else {
            Some(custom_str)
        };
        let tags = read_string_slice(&mut r)?;
        let labels = read_string_slice(&mut r)?;
        outputs.push(Output {
            satoshis,
            locking_script,
            spendable: is_spendable,
            custom_instructions,
            tags,
            outpoint,
            labels,
        });
    }
    Ok(ListOutputsResult {
        total_outputs,
        beef,
        outputs,
    })
}
