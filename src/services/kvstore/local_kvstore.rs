//! LocalKVStore: wallet basket-backed key-value storage.
//!
//! Translates the TS SDK LocalKVStore.ts. Implements a local key-value
//! storage system backed by wallet basket outputs. Each key-value pair
//! is a PushDrop token output in a specific wallet basket (context).
//! Supports encryption of values and per-key locking for concurrent safety.

use std::collections::{HashMap, HashSet};

use crate::script::locking_script::LockingScript;
use crate::script::templates::push_drop::{self, LockPosition, PushDrop};
use crate::script::templates::ScriptTemplateUnlock;
use crate::services::ServicesError;
use crate::transaction::beef::Beef;
use crate::wallet::interfaces::{
    AbortActionArgs, CreateActionArgs, CreateActionInput, CreateActionOptions, CreateActionOutput,
    DecryptArgs, EncryptArgs, ListOutputsArgs, ListOutputsResult, OutputInclude, QueryMode,
    SignActionArgs, SignActionSpend, VerifySignatureArgs, WalletInterface,
};
use crate::wallet::types::{
    BooleanDefaultFalse, BooleanDefaultTrue, Counterparty, CounterpartyType, Protocol,
};

use super::global_kvstore::KeyLocks;

const MAX_LOCAL_OUTPUTS: u32 = 10_000;

/// Authenticated local KVStore output resolved from `list_outputs`.
struct LocalKvOutput {
    outpoint: String,
    satoshis: u64,
    locking_script: LockingScript,
    value_field: Vec<u8>,
}

fn parse_outpoint(outpoint: &str) -> Option<(String, usize)> {
    let (txid, vout_str) = outpoint.split_once('.')?;
    if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let vout: usize = vout_str.parse().ok()?;
    Some((txid.to_ascii_lowercase(), vout))
}

fn tx_input_outpoint(
    input: &crate::transaction::TransactionInput,
) -> Result<String, ServicesError> {
    let txid = if let Some(ref s) = input.source_txid {
        s.to_ascii_lowercase()
    } else if let Some(ref src_tx) = input.source_transaction {
        src_tx
            .id()
            .map_err(|e| ServicesError::KvStore(format!("Failed to compute input txid: {e}")))?
            .to_ascii_lowercase()
    } else {
        return Err(ServicesError::KvStore(
            "Signable KVStore transaction input is missing source txid".to_string(),
        ));
    };
    Ok(format!("{txid}.{}", input.source_output_index))
}

/// Configuration for LocalKVStore.
#[derive(Debug, Clone)]
pub struct LocalKvStoreConfig {
    /// Basket name (context) for namespacing keys.
    pub context: String,
    /// Whether to encrypt values before storing.
    pub encrypt: bool,
    /// Originator for wallet operations.
    pub originator: Option<String>,
    /// Whether to accept delayed broadcast.
    pub accept_delayed_broadcast: bool,
}

impl Default for LocalKvStoreConfig {
    fn default() -> Self {
        LocalKvStoreConfig {
            context: "kvstore default".to_string(),
            encrypt: true,
            originator: None,
            accept_delayed_broadcast: false,
        }
    }
}

/// Local key-value store backed by wallet basket outputs.
///
/// Each key-value pair is stored as a PushDrop token in a wallet basket.
/// The key is used as a tag for efficient lookup. Values can optionally
/// be encrypted using the wallet's encrypt/decrypt capabilities.
///
/// Per-key locking via tokio::sync::Mutex ensures concurrent write safety.
pub struct LocalKvStore<W: WalletInterface> {
    /// Wallet interface for output management and crypto operations.
    wallet: W,
    /// Configuration.
    config: LocalKvStoreConfig,
    /// Per-key locks.
    key_locks: KeyLocks,
}

impl<W: WalletInterface> LocalKvStore<W> {
    /// Create a new LocalKvStore with the given wallet and configuration.
    pub fn new(wallet: W, config: LocalKvStoreConfig) -> Result<Self, ServicesError> {
        if config.context.is_empty() || config.context.len() > 300 {
            return Err(ServicesError::KvStore(
                "a context of 1-300 UTF-8 bytes is required".into(),
            ));
        }
        Ok(LocalKvStore {
            wallet,
            config,
            key_locks: KeyLocks::new(),
        })
    }

    /// Get the protocol parameters for a key: `[2, context]`, `keyID: key`.
    fn get_protocol(&self, key: &str) -> (Protocol, String) {
        (
            Protocol {
                security_level: 2,
                protocol: self.config.context.clone(),
            },
            key.to_string(),
        )
    }

    fn self_counterparty() -> Counterparty {
        Counterparty {
            counterparty_type: CounterpartyType::Self_,
            public_key: None,
        }
    }

    async fn list_key_outputs(
        &self,
        key: &str,
        limit: u32,
    ) -> Result<ListOutputsResult, ServicesError> {
        if key.is_empty() {
            return Err(ServicesError::KvStore(
                "key must be a non-empty string".into(),
            ));
        }
        self.wallet
            .list_outputs(
                ListOutputsArgs {
                    basket: self.config.context.clone(),
                    tags: vec![key.to_string()],
                    tag_query_mode: Some(QueryMode::All),
                    include: Some(OutputInclude::EntireTransactions),
                    include_custom_instructions: BooleanDefaultFalse(Some(false)),
                    include_tags: BooleanDefaultFalse(Some(false)),
                    include_labels: BooleanDefaultFalse(Some(false)),
                    limit: Some(limit),
                    offset: None,
                    seek_permission: BooleanDefaultTrue(Some(true)),
                },
                self.config.originator.as_deref(),
            )
            .await
            .map_err(|e| ServicesError::KvStore(format!("Failed to list KVStore outputs: {e}")))
    }

    async fn authenticate_outputs(
        &self,
        key: &str,
        result: &ListOutputsResult,
    ) -> Result<Vec<LocalKvOutput>, ServicesError> {
        if result.outputs.is_empty() {
            return Ok(Vec::new());
        }

        let parsed_beef = match result.beef.as_deref() {
            Some(bytes) if !bytes.is_empty() => Some(
                Beef::from_binary_strict(bytes)
                    .map_err(|e| ServicesError::KvStore(format!("Invalid KVStore BEEF: {e}")))?,
            ),
            _ => None,
        };

        let (protocol_id, key_id) = self.get_protocol(key);
        let mut seen = HashSet::new();
        let mut authenticated = Vec::with_capacity(result.outputs.len());

        for output in &result.outputs {
            let outpoint_norm = output.outpoint.to_ascii_lowercase();
            if !seen.insert(outpoint_norm) {
                return Err(ServicesError::KvStore(
                    "Wallet returned a duplicate KVStore output".into(),
                ));
            }
            if !output.spendable {
                return Err(ServicesError::KvStore(format!(
                    "KVStore output {} is not spendable",
                    output.outpoint
                )));
            }

            let (locking_script, satoshis) = if let (Some(ref beef), Some((txid, vout))) =
                (&parsed_beef, parse_outpoint(&output.outpoint))
            {
                let src_tx = beef
                    .find_txid(&txid)
                    .and_then(|btx| btx.tx.as_ref())
                    .ok_or_else(|| {
                        ServicesError::KvStore(format!(
                            "KVStore BEEF does not contain listed transaction {txid}"
                        ))
                    })?;
                let src_out = src_tx.outputs.get(vout).ok_or_else(|| {
                    ServicesError::KvStore(format!(
                        "KVStore BEEF output index {vout} out of bounds for {txid}"
                    ))
                })?;
                if let Some(ref listed_script) = output.locking_script {
                    if src_out.locking_script.to_binary() != *listed_script {
                        return Err(ServicesError::KvStore(
                            "KVStore BEEF locking script does not match listed output".into(),
                        ));
                    }
                }
                (
                    src_out.locking_script.clone(),
                    src_out.satoshis.unwrap_or(output.satoshis),
                )
            } else if let Some(ref script_bytes) = output.locking_script {
                (LockingScript::from_binary(script_bytes), output.satoshis)
            } else {
                return Err(ServicesError::KvStore(format!(
                    "KVStore output {} is missing BEEF and locking script",
                    output.outpoint
                )));
            };

            let decoded = push_drop::decode(&locking_script)
                .or_else(|_| push_drop::decode_with_position(&locking_script, LockPosition::After))
                .map_err(|e| {
                    ServicesError::KvStore(format!("Failed to decode KVStore PushDrop script: {e}"))
                })?;
            if decoded.fields.is_empty() {
                return Err(ServicesError::KvStore(
                    "KVStore PushDrop token contains no value field".into(),
                ));
            }

            // If a PushDrop signature field is present (standard signed token), verify it.
            if decoded.fields.len() >= 2 {
                let verify = self
                    .wallet
                    .verify_signature(
                        VerifySignatureArgs {
                            data: Some(decoded.fields[0].clone()),
                            hash_to_directly_verify: None,
                            signature: decoded.fields[1].clone(),
                            protocol_id: protocol_id.clone(),
                            key_id: key_id.clone(),
                            counterparty: Self::self_counterparty(),
                            for_self: Some(false),
                            privileged: false,
                            privileged_reason: None,
                            seek_permission: None,
                        },
                        self.config.originator.as_deref(),
                    )
                    .await
                    .map_err(|e| {
                        ServicesError::KvStore(format!(
                            "KVStore signature verification failed: {e}"
                        ))
                    })?;
                if !verify.valid {
                    return Err(ServicesError::KvStore(
                        "KVStore token signature is invalid".into(),
                    ));
                }
            }

            authenticated.push(LocalKvOutput {
                outpoint: output.outpoint.clone(),
                satoshis,
                locking_script,
                value_field: decoded.fields[0].clone(),
            });
        }

        Ok(authenticated)
    }

    async fn decode_value_field(
        &self,
        key: &str,
        value_field: &[u8],
    ) -> Result<String, ServicesError> {
        let plaintext = if self.config.encrypt {
            let (protocol_id, key_id) = self.get_protocol(key);
            self.wallet
                .decrypt(
                    DecryptArgs {
                        protocol_id,
                        key_id,
                        counterparty: Self::self_counterparty(),
                        ciphertext: value_field.to_vec(),
                        privileged: false,
                        privileged_reason: None,
                        seek_permission: None,
                    },
                    self.config.originator.as_deref(),
                )
                .await
                .map_err(|e| {
                    ServicesError::KvStore(format!("Failed to decrypt KVStore value: {e}"))
                })?
                .plaintext
        } else {
            value_field.to_vec()
        };

        String::from_utf8(plaintext)
            .map_err(|e| ServicesError::KvStore(format!("KVStore value is not valid UTF-8: {e}")))
    }

    /// Complete a create_action result, signing any PushDrop inputs if needed.
    /// Returns `(txid, optional_tx_bytes)`.
    async fn complete_kv_action(
        &self,
        key: &str,
        create_result: crate::wallet::interfaces::CreateActionResult,
        inputs_meta: &[LocalKvOutput],
    ) -> Result<(String, Option<Vec<u8>>), ServicesError> {
        let (protocol_id, key_id) = self.get_protocol(key);

        if let Some(signable) = create_result.signable_transaction {
            let reference = signable.reference.clone();
            let sign_outcome: Result<HashMap<u32, SignActionSpend>, ServicesError> = async {
                let beef = Beef::from_binary_strict(&signable.tx).map_err(|e| {
                    ServicesError::KvStore(format!("Invalid signable KVStore BEEF: {e}"))
                })?;
                let tx = beef.into_transaction().map_err(|e| {
                    ServicesError::KvStore(format!(
                        "Failed to extract signable KVStore transaction: {e}"
                    ))
                })?;

                let by_outpoint: HashMap<String, &LocalKvOutput> = inputs_meta
                    .iter()
                    .map(|o| (o.outpoint.to_ascii_lowercase(), o))
                    .collect();

                let pushdrop = PushDrop::new(&self.wallet, self.config.originator.clone());
                let scope = PushDrop::<W>::default_sighash_type() as u32;
                let mut spends = HashMap::new();

                for (idx, input) in tx.inputs.iter().enumerate() {
                    let outpoint = tx_input_outpoint(input)?;
                    if let Some(spec) = by_outpoint.get(&outpoint) {
                        let preimage = tx
                            .sighash_preimage(idx, scope, spec.satoshis, &spec.locking_script)
                            .map_err(|e| {
                                ServicesError::KvStore(format!(
                                    "Failed to compute KVStore sighash preimage: {e}"
                                ))
                            })?;
                        let unlocking_script = pushdrop
                            .unlock(protocol_id.clone(), &key_id, Self::self_counterparty())
                            .sign(&preimage)
                            .await
                            .map_err(|e| {
                                ServicesError::KvStore(format!(
                                    "Failed to sign KVStore PushDrop input: {e}"
                                ))
                            })?;
                        spends.insert(
                            idx as u32,
                            SignActionSpend {
                                unlocking_script: unlocking_script.to_binary(),
                                sequence_number: None,
                            },
                        );
                    }
                }

                if spends.len() != inputs_meta.len() {
                    return Err(ServicesError::KvStore(format!(
                        "Signable KVStore transaction matched {} of {} expected inputs",
                        spends.len(),
                        inputs_meta.len()
                    )));
                }

                Ok(spends)
            }
            .await;

            let spends = match sign_outcome {
                Ok(spends) => spends,
                Err(err) => {
                    let _ = self
                        .wallet
                        .abort_action(
                            AbortActionArgs { reference },
                            self.config.originator.as_deref(),
                        )
                        .await;
                    return Err(err);
                }
            };

            let signed = self
                .wallet
                .sign_action(
                    SignActionArgs {
                        reference,
                        spends,
                        options: None,
                    },
                    self.config.originator.as_deref(),
                )
                .await
                .map_err(|e| {
                    ServicesError::KvStore(format!("Failed to sign KVStore action: {e}"))
                })?;

            let txid = if let Some(ref tx_bytes) = signed.tx {
                let tx = Beef::from_binary_strict(tx_bytes)
                    .and_then(|b| b.into_transaction())
                    .map_err(|e| {
                        ServicesError::KvStore(format!("Invalid signed KVStore BEEF: {e}"))
                    })?;
                tx.id()
                    .map_err(|e| ServicesError::KvStore(format!("Failed to compute txid: {e}")))?
            } else if let Some(txid) = signed.txid {
                txid
            } else {
                return Err(ServicesError::KvStore(
                    "Wallet sign_action returned neither tx nor txid".into(),
                ));
            };

            return Ok((txid, signed.tx));
        }

        let txid = if let Some(ref tx_bytes) = create_result.tx {
            let tx = Beef::from_binary_strict(tx_bytes)
                .and_then(|b| b.into_transaction())
                .map_err(|e| {
                    ServicesError::KvStore(format!("Invalid created KVStore BEEF: {e}"))
                })?;
            tx.id()
                .map_err(|e| ServicesError::KvStore(format!("Failed to compute txid: {e}")))?
        } else if let Some(txid) = create_result.txid {
            txid
        } else {
            return Err(ServicesError::KvStore(
                "Wallet create_action returned neither tx, txid, nor signable_transaction".into(),
            ));
        };

        Ok((txid, create_result.tx))
    }

    /// Retrieve the value for a given key.
    ///
    /// Acquires a per-key lock, lists wallet outputs in the basket
    /// tagged with the key, decodes the PushDrop output, and optionally
    /// decrypts the value.
    ///
    /// Returns `default_value` (or `None`) if the key does not exist.
    pub async fn get(
        &self,
        key: &str,
        default_value: Option<&str>,
    ) -> Result<Option<String>, ServicesError> {
        let _guard = self.key_locks.acquire(key).await;

        let lor = self.list_key_outputs(key, 5).await?;
        if lor.outputs.is_empty() {
            return Ok(default_value.map(|s| s.to_string()));
        }
        if lor.outputs.len() != 1 || lor.total_outputs != 1 {
            return Err(ServicesError::KvStore(
                "Multiple KVStore outputs make the current value ambiguous; call set to collapse them"
                    .into(),
            ));
        }

        let authenticated = self.authenticate_outputs(key, &lor).await?;
        let selected = match authenticated.last() {
            Some(out) => out,
            None => return Ok(default_value.map(|s| s.to_string())),
        };

        let value = self.decode_value_field(key, &selected.value_field).await?;
        Ok(Some(value))
    }

    /// Set or update the value for a given key.
    ///
    /// Acquires a per-key lock, encrypts the value (if configured), creates a
    /// PushDrop token, spends any existing output(s) for this key, and creates
    /// the new output via `wallet.create_action` (+ `wallet.sign_action`).
    ///
    /// Returns the outpoint string (`<txid>.<vout>`) of the new or unchanged token.
    pub async fn set(&self, key: &str, value: &str) -> Result<String, ServicesError> {
        if key.is_empty() {
            return Err(ServicesError::KvStore(
                "key must be a non-empty string".into(),
            ));
        }
        let _guard = self.key_locks.acquire(key).await;

        let lor = self.list_key_outputs(key, MAX_LOCAL_OUTPUTS).await?;
        if lor.outputs.len() != lor.total_outputs as usize {
            return Err(ServicesError::KvStore(
                "Wallet did not return every KVStore output needed for an atomic collapse".into(),
            ));
        }

        let existing = self.authenticate_outputs(key, &lor).await?;
        if existing.len() == 1 {
            if let Ok(current_val) = self.decode_value_field(key, &existing[0].value_field).await {
                if current_val == value {
                    return Ok(existing[0].outpoint.clone());
                }
            }
        }

        let (protocol_id, key_id) = self.get_protocol(key);
        let value_bytes = if self.config.encrypt {
            self.wallet
                .encrypt(
                    EncryptArgs {
                        protocol_id: protocol_id.clone(),
                        key_id: key_id.clone(),
                        counterparty: Self::self_counterparty(),
                        plaintext: value.as_bytes().to_vec(),
                        privileged: false,
                        privileged_reason: None,
                        seek_permission: None,
                    },
                    self.config.originator.as_deref(),
                )
                .await
                .map_err(|e| {
                    ServicesError::KvStore(format!("Failed to encrypt KVStore value: {e}"))
                })?
                .ciphertext
        } else {
            value.as_bytes().to_vec()
        };

        let locking_script = PushDrop::new(&self.wallet, self.config.originator.clone())
            .lock(
                vec![value_bytes],
                protocol_id,
                &key_id,
                Self::self_counterparty(),
                false,
                true,
                LockPosition::Before,
            )
            .await
            .map_err(|e| ServicesError::KvStore(format!("PushDrop lock failed: {}", e)))?;
        let locking_script_bytes = locking_script.to_binary();

        let inputs: Vec<CreateActionInput> = existing
            .iter()
            .map(|out| CreateActionInput {
                outpoint: out.outpoint.clone(),
                input_description: "Previous key-value token".to_string(),
                unlocking_script: None,
                unlocking_script_length: Some(74),
                sequence_number: None,
            })
            .collect();
        let has_inputs = !inputs.is_empty();

        let create_result = self
            .wallet
            .create_action(
                CreateActionArgs {
                    description: format!("Update {} in {}", key, self.config.context),
                    input_beef: if has_inputs { lor.beef } else { None },
                    inputs: if has_inputs { Some(inputs) } else { None },
                    outputs: Some(vec![CreateActionOutput {
                        locking_script: Some(locking_script_bytes.clone()),
                        satoshis: 1,
                        output_description: "Key-value token".to_string(),
                        basket: Some(self.config.context.clone()),
                        custom_instructions: None,
                        tags: Some(vec![key.to_string()]),
                    }]),
                    lock_time: None,
                    version: None,
                    labels: None,
                    options: Some(CreateActionOptions {
                        accept_delayed_broadcast: BooleanDefaultTrue(Some(
                            self.config.accept_delayed_broadcast,
                        )),
                        randomize_outputs: BooleanDefaultTrue(Some(false)),
                        ..Default::default()
                    }),
                    reference: None,
                },
                self.config.originator.as_deref(),
            )
            .await
            .map_err(|e| ServicesError::KvStore(format!("Failed to create KVStore action: {e}")))?;

        let (txid, tx_bytes_opt) = self
            .complete_kv_action(key, create_result, &existing)
            .await?;

        if let Some(ref tx_bytes) = tx_bytes_opt {
            let tx = Beef::from_binary_strict(tx_bytes)
                .and_then(|b| b.into_transaction())
                .map_err(|e| ServicesError::KvStore(format!("Invalid final KVStore BEEF: {e}")))?;
            let matching_indices: Vec<usize> = tx
                .outputs
                .iter()
                .enumerate()
                .filter(|(_, o)| {
                    o.satoshis == Some(1) && o.locking_script.to_binary() == locking_script_bytes
                })
                .map(|(i, _)| i)
                .collect();
            if matching_indices.len() != 1 {
                return Err(ServicesError::KvStore(
                    "Final transaction does not contain one unique KVStore token".into(),
                ));
            }
            return Ok(format!("{txid}.{}", matching_indices[0]));
        }

        Ok(format!("{txid}.0"))
    }

    /// Remove the key-value pair for a given key.
    ///
    /// Acquires a per-key lock, finds all outputs for the key, and spends them
    /// without creating new outputs. Guards against wallets that return an empty
    /// page while reporting positive `total_outputs` (TS `#1472`) or repeat
    /// already-spent outpoints.
    ///
    /// Returns the txids of the removal transactions.
    pub async fn remove(&self, key: &str) -> Result<Vec<String>, ServicesError> {
        if key.is_empty() {
            return Err(ServicesError::KvStore(
                "key must be a non-empty string".into(),
            ));
        }
        let _guard = self.key_locks.acquire(key).await;

        let mut txids = Vec::new();
        let mut consumed = HashSet::new();

        loop {
            let lor = self.list_key_outputs(key, MAX_LOCAL_OUTPUTS).await?;
            let returned = lor.outputs.len();
            let total = lor.total_outputs as usize;

            if returned > 0 {
                let authenticated = self.authenticate_outputs(key, &lor).await?;
                for out in &authenticated {
                    if !consumed.insert(out.outpoint.to_ascii_lowercase()) {
                        return Err(ServicesError::KvStore(
                            "Wallet repeated a KVStore output after it was removed".into(),
                        ));
                    }
                }

                let inputs: Vec<CreateActionInput> = authenticated
                    .iter()
                    .map(|out| CreateActionInput {
                        outpoint: out.outpoint.clone(),
                        input_description: "Previous key-value token".to_string(),
                        unlocking_script: None,
                        unlocking_script_length: Some(74),
                        sequence_number: None,
                    })
                    .collect();

                let create_result = self
                    .wallet
                    .create_action(
                        CreateActionArgs {
                            description: format!("Remove {} in {}", key, self.config.context),
                            input_beef: lor.beef,
                            inputs: Some(inputs),
                            outputs: Some(vec![]),
                            lock_time: None,
                            version: None,
                            labels: None,
                            options: Some(CreateActionOptions {
                                accept_delayed_broadcast: BooleanDefaultTrue(Some(
                                    self.config.accept_delayed_broadcast,
                                )),
                                randomize_outputs: BooleanDefaultTrue(Some(false)),
                                ..Default::default()
                            }),
                            reference: None,
                        },
                        self.config.originator.as_deref(),
                    )
                    .await
                    .map_err(|e| {
                        ServicesError::KvStore(format!(
                            "Failed to create KVStore removal action: {e}"
                        ))
                    })?;

                let (txid, _) = self
                    .complete_kv_action(key, create_result, &authenticated)
                    .await?;
                txids.push(txid);
            } else if total > 0 {
                // TS #1472: empty page with positive totalOutputs cannot make progress.
                return Err(ServicesError::KvStore(format!(
                    "Wallet returned an empty page (offset 0) for key \"{key}\" while reporting {total} total outputs"
                )));
            }

            if returned >= total {
                break;
            }
        }

        Ok(txids)
    }

    /// List all keys in the KVStore.
    ///
    /// Lists all outputs in the basket with their tags and returns the unique
    /// key tags of spendable outputs.
    pub async fn list_keys(&self) -> Result<Vec<String>, ServicesError> {
        let lor = self
            .wallet
            .list_outputs(
                ListOutputsArgs {
                    basket: self.config.context.clone(),
                    tags: vec![],
                    tag_query_mode: None,
                    include: None,
                    include_custom_instructions: BooleanDefaultFalse(Some(false)),
                    include_tags: BooleanDefaultFalse(Some(true)),
                    include_labels: BooleanDefaultFalse(Some(false)),
                    limit: Some(MAX_LOCAL_OUTPUTS),
                    offset: None,
                    seek_permission: BooleanDefaultTrue(Some(true)),
                },
                self.config.originator.as_deref(),
            )
            .await
            .map_err(|e| ServicesError::KvStore(format!("Failed to list KVStore keys: {e}")))?;

        let mut seen = HashSet::new();
        let mut keys = Vec::new();
        for output in lor.outputs {
            if !output.spendable {
                continue;
            }
            if let Some(tags) = output.tags {
                for tag in tags {
                    if seen.insert(tag.clone()) {
                        keys.push(tag);
                    }
                }
            }
        }

        Ok(keys)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::private_key::PrivateKey;
    use crate::wallet::proto_wallet::ProtoWallet;
    use std::sync::Arc;

    #[test]
    fn test_default_config() {
        let config = LocalKvStoreConfig::default();
        assert_eq!(config.context, "kvstore default");
        assert!(config.encrypt);
        assert!(!config.accept_delayed_broadcast);
        assert!(config.originator.is_none());
    }

    /// An empty context must be REJECTED by the constructor.
    ///
    /// This used to declare a `DummyWallet` it never constructed and then assert
    /// `config.context.is_empty()` — i.e. it restated its own input and never
    /// called `LocalKvStore::new` at all, so it could not have caught a missing
    /// validation. The comment blamed "no WalletInterface impl"; `ProtoWallet` is
    /// one. Now it actually exercises the constructor.
    #[test]
    fn test_empty_context_rejected() {
        let wallet = ProtoWallet::new(PrivateKey::from_bytes(&[0x11u8; 32]).unwrap());
        let config = LocalKvStoreConfig {
            context: String::new(),
            ..Default::default()
        };

        let result = LocalKvStore::new(wallet, config);
        assert!(
            result.is_err(),
            "an empty context must be rejected by LocalKvStore::new"
        );
    }

    #[tokio::test]
    async fn test_key_locks_in_local_kvstore() {
        use std::sync::atomic::{AtomicU32, Ordering};

        let locks = KeyLocks::new();
        let counter = Arc::new(AtomicU32::new(0));

        // Acquire lock, verify serialization.
        let guard = locks.acquire("test_key").await;
        let counter2 = counter.clone();

        let locks2 = KeyLocks {
            locks: locks.locks.clone(),
        };

        let handle = tokio::spawn(async move {
            let _guard2 = locks2.acquire("test_key").await;
            counter2.fetch_add(1, Ordering::SeqCst);
        });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(counter.load(Ordering::SeqCst), 0);

        drop(guard);
        handle.await.unwrap();
        assert_eq!(counter.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_key_locks_different_keys() {
        let locks = KeyLocks::new();

        // Different keys should not block each other.
        let _guard1 = locks.acquire("key_a").await;
        let _guard2 = locks.acquire("key_b").await;
        // If we got here, different keys are independent -- good.
    }
}
