//! GlobalKVStore: overlay-backed key-value storage.
//!
//! Translates the TS SDK GlobalKVStore.ts. Implements a global key-value
//! storage system backed by an overlay service. Each key-value pair is
//! represented by a PushDrop token output. Uses Historian for UTXO chain
//! history traversal and with_double_spend_retry for conflict resolution.

use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::Mutex;

use crate::primitives::utils::to_hex;
use crate::script::locking_script::LockingScript;
use crate::script::templates::push_drop::{self, LockPosition, PushDrop};
use crate::script::templates::ScriptTemplateUnlock;
use crate::services::overlay_tools::historian::Historian;
use crate::services::overlay_tools::lookup_resolver::LookupResolver;
use crate::services::overlay_tools::retry::with_double_spend_retry;
use crate::services::overlay_tools::topic_broadcaster::TopicBroadcaster;
use crate::services::overlay_tools::types::{
    LookupAnswer, LookupQuestion, LookupResolverConfig, Network, TopicBroadcasterConfig,
};
use crate::services::ServicesError;
use crate::transaction::beef::{Beef, BEEF_V2};
use crate::wallet::interfaces::{
    AbortActionArgs, CreateActionArgs, CreateActionInput, CreateActionOptions, CreateActionOutput,
    GetPublicKeyArgs, SignActionArgs, SignActionSpend, WalletInterface,
};
use crate::wallet::types::{
    BooleanDefaultFalse, BooleanDefaultTrue, Counterparty, CounterpartyType, Protocol,
};

use super::interpreter::kv_store_interpreter;
use super::types::{
    KvContext, KvProtocol, KvStoreConfig, KvStoreEntry, KvStoreGetOptions, KvStoreQuery,
    KvStoreToken,
};

/// Maximum number of tags allowed on a KVStore token or query (TS `#1573`).
const MAX_KVSTORE_TAGS: usize = 20;
/// Maximum byte length of a single KVStore tag.
const MAX_KVSTORE_TAG_BYTES: usize = 300;
/// Maximum number of outputs accepted from a single overlay lookup.
const MAX_KVSTORE_LOOKUP_OUTPUTS: usize = 1000;

fn validate_tags(tags: &[String]) -> Result<(), ServicesError> {
    if tags.len() > MAX_KVSTORE_TAGS {
        return Err(ServicesError::KvStore(format!(
            "KVStore tags exceed maximum of {MAX_KVSTORE_TAGS} tags"
        )));
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_KVSTORE_TAG_BYTES {
            return Err(ServicesError::KvStore(format!(
                "KVStore tag must be 1-{MAX_KVSTORE_TAG_BYTES} bytes"
            )));
        }
    }
    Ok(())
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

struct GlobalSpendSpec {
    outpoint: String,
    satoshis: u64,
    locking_script: LockingScript,
}

/// Per-key lock manager using tokio::sync::Mutex.
///
/// Ensures that concurrent operations on the same key are serialized
/// to prevent data races and double-spends.
pub struct KeyLocks {
    pub(crate) locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
}

impl KeyLocks {
    /// Create a new empty KeyLocks instance.
    pub fn new() -> Self {
        KeyLocks {
            locks: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Acquire the lock for a given key.
    ///
    /// Returns a guard that, when dropped, releases the lock. Idle entries with
    /// no other holders (`Arc::strong_count == 1`) are swept opportunistically
    /// so long-lived services do not accumulate unbounded lock entries (H-3).
    pub async fn acquire(&self, key: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = {
            let mut map = self.locks.lock().await;
            if map.len() >= 64 {
                map.retain(|existing_key, entry| {
                    existing_key == key || Arc::strong_count(entry) > 1
                });
                let target = map.len().max(64);
                if map.capacity() > target.saturating_mul(4) {
                    map.shrink_to(target);
                }
            }
            map.entry(key.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };
        lock.lock_owned().await
    }
}

impl Default for KeyLocks {
    fn default() -> Self {
        Self::new()
    }
}

/// Global key-value store backed by overlay services.
///
/// Each key-value pair is a PushDrop token output tracked by the overlay.
/// Supports get, set, and remove operations with per-key locking and
/// double-spend retry for writes.
pub struct GlobalKvStore<W: WalletInterface> {
    /// Wallet used to derive the PushDrop locking key, build/sign actions, and authenticate tokens.
    wallet: W,
    /// Configuration.
    config: KvStoreConfig,
    /// LookupResolver for overlay queries.
    resolver: LookupResolver,
    /// TopicBroadcaster for overlay submissions.
    broadcaster: TopicBroadcaster,
    /// Historian for UTXO chain history.
    historian: std::sync::Mutex<Historian<String, KvContext>>,
    /// Per-key locks for atomic operations.
    key_locks: KeyLocks,
}

impl<W: WalletInterface> GlobalKvStore<W> {
    /// Create a new GlobalKvStore with the given wallet and configuration.
    pub fn new(wallet: W, config: KvStoreConfig) -> Result<Self, ServicesError> {
        let network = match config.network_preset.as_str() {
            "testnet" => Network::Testnet,
            "teratestnet" => Network::TeraTestnet,
            "local" => Network::Local,
            _ => Network::Mainnet,
        };

        let resolver_config = LookupResolverConfig {
            network: network.clone(),
            ..Default::default()
        };
        let resolver = LookupResolver::new(resolver_config);

        // Share the same LookupResolver (and its Arc-backed HTTP client,
        // host reputation tracker, and SLAP cache) with TopicBroadcaster (H-3).
        let broadcaster_config = TopicBroadcasterConfig {
            network,
            ..Default::default()
        };
        let broadcaster =
            TopicBroadcaster::new(config.topics.clone(), broadcaster_config, resolver.clone())?;

        Ok(Self::new_with_overlay(
            wallet,
            config,
            resolver,
            broadcaster,
        ))
    }

    /// Create a new GlobalKvStore with custom overlay `LookupResolver` and `TopicBroadcaster`.
    pub fn new_with_overlay(
        wallet: W,
        config: KvStoreConfig,
        resolver: LookupResolver,
        broadcaster: TopicBroadcaster,
    ) -> Self {
        let historian = Historian::new(Box::new(kv_store_interpreter));
        GlobalKvStore {
            wallet,
            config,
            resolver,
            broadcaster,
            historian: std::sync::Mutex::new(historian),
            key_locks: KeyLocks::new(),
        }
    }

    fn anyone_counterparty() -> Counterparty {
        Counterparty {
            counterparty_type: CounterpartyType::Anyone,
            public_key: None,
        }
    }

    async fn get_identity_key(&self) -> Result<(String, Vec<u8>), ServicesError> {
        let result = self
            .wallet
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
                self.config.originator.as_deref(),
            )
            .await
            .map_err(|e| {
                ServicesError::KvStore(format!("getPublicKey(identityKey) failed: {e}"))
            })?;
        Ok((result.public_key.to_der_hex(), result.public_key.to_der()))
    }

    /// Merge BEEF bytes from existing tokens and extract their source locking scripts.
    #[allow(clippy::type_complexity)]
    fn prepare_existing_spends(
        existing_tokens: &[KvStoreToken],
    ) -> Result<(Vec<u8>, Vec<CreateActionInput>, Vec<GlobalSpendSpec>), ServicesError> {
        let mut merged = Beef::new(BEEF_V2);
        let mut inputs = Vec::with_capacity(existing_tokens.len());
        let mut specs = Vec::with_capacity(existing_tokens.len());

        for token in existing_tokens {
            let beef = Beef::from_binary_strict(&token.beef).map_err(|e| {
                ServicesError::KvStore(format!("Invalid existing KVStore token BEEF: {e}"))
            })?;
            let tx = beef
                .find_txid(&token.txid)
                .and_then(|btx| btx.tx.as_ref())
                .cloned()
                .or_else(|| beef.clone().into_transaction().ok())
                .ok_or_else(|| {
                    ServicesError::KvStore(format!(
                        "Existing KVStore token BEEF missing transaction {}",
                        token.txid
                    ))
                })?;
            let out = tx.outputs.get(token.output_index as usize).ok_or_else(|| {
                ServicesError::KvStore(format!(
                    "Existing KVStore token output index {} out of bounds",
                    token.output_index
                ))
            })?;
            merged.merge_beef(&beef).map_err(|e| {
                ServicesError::KvStore(format!("Failed to merge existing KVStore BEEFs: {e}"))
            })?;

            let outpoint = format!("{}.{}", token.txid, token.output_index);
            inputs.push(CreateActionInput {
                outpoint: outpoint.clone(),
                input_description: "Previous KVStore token".to_string(),
                unlocking_script: None,
                unlocking_script_length: Some(74),
                sequence_number: None,
            });
            specs.push(GlobalSpendSpec {
                outpoint,
                satoshis: out.satoshis.unwrap_or(token.satoshis),
                locking_script: out.locking_script.clone(),
            });
        }

        let mut beef_bytes = Vec::new();
        merged.to_binary(&mut beef_bytes).map_err(|e| {
            ServicesError::KvStore(format!("Failed to serialize merged input BEEF: {e}"))
        })?;

        Ok((beef_bytes, inputs, specs))
    }

    /// Complete a create_action result (signing PushDrop inputs when needed) and return
    /// `(txid, final_tx_bytes)`.
    async fn complete_action(
        &self,
        protocol_id: &Protocol,
        key: &str,
        create_result: crate::wallet::interfaces::CreateActionResult,
        spend_specs: &[GlobalSpendSpec],
    ) -> Result<(String, Vec<u8>), ServicesError> {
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

                let by_outpoint: HashMap<String, &GlobalSpendSpec> = spend_specs
                    .iter()
                    .map(|s| (s.outpoint.to_ascii_lowercase(), s))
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
                            .unlock(protocol_id.clone(), key, Self::anyone_counterparty())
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

                if spends.len() != spend_specs.len() {
                    return Err(ServicesError::KvStore(format!(
                        "Signable KVStore transaction matched {} of {} expected inputs",
                        spends.len(),
                        spend_specs.len()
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

            let tx_bytes = signed.tx.ok_or_else(|| {
                ServicesError::KvStore("Wallet sign_action did not return tx bytes".into())
            })?;
            let tx = Beef::from_binary_strict(&tx_bytes)
                .and_then(|b| b.into_transaction())
                .map_err(|e| ServicesError::KvStore(format!("Invalid signed KVStore BEEF: {e}")))?;
            let txid = tx
                .id()
                .map_err(|e| ServicesError::KvStore(format!("Failed to compute txid: {e}")))?;
            return Ok((txid, tx_bytes));
        }

        let tx_bytes = create_result.tx.ok_or_else(|| {
            ServicesError::KvStore(
                "Wallet create_action returned neither tx nor signable_transaction".into(),
            )
        })?;
        let tx = Beef::from_binary_strict(&tx_bytes)
            .and_then(|b| b.into_transaction())
            .map_err(|e| ServicesError::KvStore(format!("Invalid created KVStore BEEF: {e}")))?;
        let txid = tx
            .id()
            .map_err(|e| ServicesError::KvStore(format!("Failed to compute txid: {e}")))?;
        Ok((txid, tx_bytes))
    }

    async fn submit_to_overlay(
        &self,
        tx_bytes: Vec<u8>,
        expected_txid: &str,
    ) -> Result<(), ServicesError> {
        let resp = self
            .broadcaster
            .broadcast_beef(tx_bytes)
            .await
            .map_err(|failure| {
                ServicesError::Overlay(format!(
                    "KVStore overlay rejected transaction ({}): {}",
                    failure.code, failure.description
                ))
            })?;
        if !resp.txid.is_empty() && !resp.txid.eq_ignore_ascii_case(expected_txid) {
            return Err(ServicesError::Overlay(
                "KVStore overlay acknowledged a different transaction".into(),
            ));
        }
        Ok(())
    }

    /// Retrieve a value from the KVStore by query.
    ///
    /// Returns a single entry for key+controller queries, or a list for
    /// broader queries.
    pub async fn get(
        &self,
        query: &KvStoreQuery,
        options: KvStoreGetOptions,
    ) -> Result<Vec<KvStoreEntry>, ServicesError> {
        if let Some(ref tags) = query.tags {
            validate_tags(tags)?;
        }
        let _guard = if let Some(ref key) = query.key {
            Some(self.key_locks.acquire(key).await)
        } else {
            None
        };

        self.query_overlay(query, &options).await
    }

    /// Set a key-value pair in the KVStore.
    ///
    /// Creates a new PushDrop token or updates an existing one, signs any spent
    /// inputs via `wallet.sign_action`, and broadcasts the transaction to the
    /// overlay via `TopicBroadcaster`. Uses `with_double_spend_retry` to handle
    /// conflicts. Returns the real `<txid>.<vout>` outpoint of the created token.
    pub async fn set(
        &self,
        key: &str,
        value: &str,
        _controller: &str,
    ) -> Result<String, ServicesError> {
        if key.is_empty() {
            return Err(ServicesError::KvStore(
                "key must be a non-empty string".into(),
            ));
        }

        let _guard = self.key_locks.acquire(key).await;

        let config = self.config.clone();
        let protocol_str = format!("[{},\"{}\"]", config.protocol_id.0, config.protocol_id.1);
        let protocol_id = Protocol {
            security_level: config.protocol_id.0 as u8,
            protocol: config.protocol_id.1.clone(),
        };

        // Match TS GlobalKVStore: controller is the wallet's identity key,
        // and PushDrop locks with `counterparty = 'anyone', forSelf = true`.
        let (controller_hex, controller_der) = self.get_identity_key().await?;

        let fields = vec![
            protocol_str.as_bytes().to_vec(),
            key.as_bytes().to_vec(),
            value.as_bytes().to_vec(),
            controller_der,
        ];

        let locking_script = PushDrop::new(&self.wallet, self.config.originator.clone())
            .lock(
                fields,
                protocol_id.clone(),
                key,
                Self::anyone_counterparty(),
                true,
                true,
                LockPosition::Before,
            )
            .await
            .map_err(|e| ServicesError::KvStore(format!("PushDrop lock failed: {}", e)))?;
        let locking_script_bytes = locking_script.to_binary();

        let token_set_desc = if config.token_set_description.is_empty() {
            format!("Create KVStore value for {key}")
        } else {
            config.token_set_description.clone()
        };
        let token_update_desc = if config.token_update_description.is_empty() {
            format!("Update KVStore value for {key}")
        } else {
            config.token_update_description.clone()
        };

        let result = with_double_spend_retry(
            || {
                let controller_hex = controller_hex.clone();
                let protocol_id = protocol_id.clone();
                let locking_script_bytes = locking_script_bytes.clone();
                let token_set_desc = token_set_desc.clone();
                let token_update_desc = token_update_desc.clone();
                let config = config.clone();
                async move {
                    let existing_entries = self
                        .query_overlay(
                            &KvStoreQuery {
                                key: Some(key.to_string()),
                                controller: Some(controller_hex),
                                protocol_id: Some(config.protocol_id.clone()),
                                tags: None,
                                tag_query_mode: None,
                                limit: None,
                                skip: None,
                                sort_order: None,
                            },
                            &KvStoreGetOptions {
                                include_token: true,
                                ..Default::default()
                            },
                        )
                        .await?;

                    let existing_tokens: Vec<KvStoreToken> = existing_entries
                        .into_iter()
                        .filter_map(|e| e.token)
                        .collect();

                    let (input_beef, inputs, spend_specs, description) =
                        if existing_tokens.is_empty() {
                            (None, None, Vec::new(), token_set_desc)
                        } else {
                            let (beef_bytes, inputs, specs) =
                                Self::prepare_existing_spends(&existing_tokens)?;
                            (Some(beef_bytes), Some(inputs), specs, token_update_desc)
                        };

                    let create_result = self
                        .wallet
                        .create_action(
                            CreateActionArgs {
                                description,
                                input_beef,
                                inputs,
                                outputs: Some(vec![CreateActionOutput {
                                    locking_script: Some(locking_script_bytes.clone()),
                                    satoshis: config.token_amount,
                                    output_description: "KVStore token".to_string(),
                                    basket: None,
                                    custom_instructions: None,
                                    tags: None,
                                }]),
                                lock_time: None,
                                version: None,
                                labels: None,
                                options: Some(CreateActionOptions {
                                    accept_delayed_broadcast: BooleanDefaultTrue(Some(
                                        config.accept_delayed_broadcast,
                                    )),
                                    no_send: BooleanDefaultFalse(Some(config.overlay_broadcast)),
                                    randomize_outputs: BooleanDefaultTrue(Some(false)),
                                    ..Default::default()
                                }),
                                reference: None,
                            },
                            config.originator.as_deref(),
                        )
                        .await
                        .map_err(|e| {
                            ServicesError::KvStore(format!("Failed to create KVStore action: {e}"))
                        })?;

                    let (txid, tx_bytes) = self
                        .complete_action(&protocol_id, key, create_result, &spend_specs)
                        .await?;

                    // Locate the unique token output index before broadcasting.
                    let final_tx = Beef::from_binary_strict(&tx_bytes)
                        .and_then(|b| b.into_transaction())
                        .map_err(|e| {
                            ServicesError::KvStore(format!("Invalid final KVStore BEEF: {e}"))
                        })?;
                    let matching_indices: Vec<usize> = final_tx
                        .outputs
                        .iter()
                        .enumerate()
                        .filter(|(_, o)| {
                            o.satoshis == Some(config.token_amount)
                                && o.locking_script.to_binary() == locking_script_bytes
                        })
                        .map(|(i, _)| i)
                        .collect();
                    if matching_indices.len() != 1 {
                        return Err(ServicesError::KvStore(
                            "Final transaction does not contain one unique KVStore token".into(),
                        ));
                    }

                    self.submit_to_overlay(tx_bytes, &txid).await?;
                    Ok::<String, ServicesError>(format!("{txid}.{}", matching_indices[0]))
                }
            },
            None,
        )
        .await?;

        Ok(result)
    }

    /// Remove a key-value pair from the KVStore.
    ///
    /// Spends the current UTXO(s) for the key without creating a new output
    /// and broadcasts the removal transaction to the overlay.
    pub async fn remove(&self, key: &str) -> Result<String, ServicesError> {
        if key.is_empty() {
            return Err(ServicesError::KvStore(
                "key must be a non-empty string".into(),
            ));
        }

        let _guard = self.key_locks.acquire(key).await;
        let (controller_hex, _) = self.get_identity_key().await?;
        let protocol_id = Protocol {
            security_level: self.config.protocol_id.0 as u8,
            protocol: self.config.protocol_id.1.clone(),
        };
        let removal_desc = if self.config.token_removal_description.is_empty() {
            format!("Remove KVStore value for {key}")
        } else {
            self.config.token_removal_description.clone()
        };

        let txid = with_double_spend_retry(
            || {
                let controller_hex = controller_hex.clone();
                let protocol_id = protocol_id.clone();
                let removal_desc = removal_desc.clone();
                async move {
                    let query = KvStoreQuery {
                        key: Some(key.to_string()),
                        controller: Some(controller_hex),
                        protocol_id: Some(self.config.protocol_id.clone()),
                        tags: None,
                        tag_query_mode: None,
                        limit: None,
                        skip: None,
                        sort_order: None,
                    };

                    let entries = self
                        .query_overlay(
                            &query,
                            &KvStoreGetOptions {
                                include_token: true,
                                ..Default::default()
                            },
                        )
                        .await?;

                    let existing_tokens: Vec<KvStoreToken> =
                        entries.into_iter().filter_map(|e| e.token).collect();
                    if existing_tokens.is_empty() {
                        return Err(ServicesError::KvStore(
                            "the item did not exist, no item was deleted".into(),
                        ));
                    }

                    let (beef_bytes, inputs, spend_specs) =
                        Self::prepare_existing_spends(&existing_tokens)?;

                    let create_result = self
                        .wallet
                        .create_action(
                            CreateActionArgs {
                                description: removal_desc,
                                input_beef: Some(beef_bytes),
                                inputs: Some(inputs),
                                outputs: Some(vec![]),
                                lock_time: None,
                                version: None,
                                labels: None,
                                options: Some(CreateActionOptions {
                                    accept_delayed_broadcast: BooleanDefaultTrue(Some(
                                        self.config.accept_delayed_broadcast,
                                    )),
                                    no_send: BooleanDefaultFalse(Some(
                                        self.config.overlay_broadcast,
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

                    let (txid, tx_bytes) = self
                        .complete_action(&protocol_id, key, create_result, &spend_specs)
                        .await?;

                    self.submit_to_overlay(tx_bytes, &txid).await?;
                    Ok::<String, ServicesError>(txid)
                }
            },
            None,
        )
        .await?;

        Ok(txid)
    }

    /// Query the overlay service for KV entries.
    async fn query_overlay(
        &self,
        query: &KvStoreQuery,
        options: &KvStoreGetOptions,
    ) -> Result<Vec<KvStoreEntry>, ServicesError> {
        let service_name = options
            .service_name
            .as_deref()
            .unwrap_or(&self.config.service_name);

        let question = LookupQuestion {
            service: service_name.to_string(),
            query: serde_json::to_value(query)
                .map_err(|e| ServicesError::Serialization(e.to_string()))?,
        };

        let answer = self.resolver.query(&question, None).await?;

        match answer {
            LookupAnswer::OutputList { outputs } => {
                if outputs.len() > MAX_KVSTORE_LOOKUP_OUTPUTS {
                    return Err(ServicesError::KvStore(format!(
                        "KVStore lookup returned too many outputs (max {MAX_KVSTORE_LOOKUP_OUTPUTS})"
                    )));
                }
                let mut entries = Vec::new();

                for result in &outputs {
                    if let Ok(entry) =
                        self.decode_output(&result.beef, result.output_index as usize, options)
                    {
                        entries.push(entry);
                    }
                }

                Ok(entries)
            }
            _ => Ok(Vec::new()),
        }
    }

    /// Decode a single overlay output into a KvStoreEntry.
    fn decode_output(
        &self,
        beef_bytes: &[u8],
        output_index: usize,
        options: &KvStoreGetOptions,
    ) -> Result<KvStoreEntry, ServicesError> {
        let beef = Beef::from_binary_strict(beef_bytes)
            .map_err(|e| ServicesError::KvStore(format!("failed to parse BEEF: {}", e)))?;

        let tx = beef
            .into_transaction()
            .map_err(|e| ServicesError::KvStore(format!("failed to extract tx from BEEF: {e}")))?;
        let txid = tx
            .id()
            .map_err(|e| ServicesError::KvStore(format!("failed to compute txid: {e}")))?;

        if output_index >= tx.outputs.len() {
            return Err(ServicesError::KvStore("output index out of bounds".into()));
        }

        let output = &tx.outputs[output_index];

        // Decode PushDrop script properly (supports both LockPosition::Before and After).
        let decoded = push_drop::decode(&output.locking_script)
            .or_else(|_| {
                push_drop::decode_with_position(&output.locking_script, LockPosition::After)
            })
            .map_err(|e| ServicesError::KvStore(format!("invalid PushDrop script: {e}")))?;
        let fields = &decoded.fields;

        let has_tags = fields.len() == KvProtocol::FIELD_COUNT;
        let is_old_format = fields.len() == KvProtocol::OLD_FIELD_COUNT;

        if !has_tags && !is_old_format {
            return Err(ServicesError::KvStore(
                "invalid PushDrop field count".into(),
            ));
        }

        let key = String::from_utf8(fields[KvProtocol::KEY].clone())
            .map_err(|e| ServicesError::KvStore(format!("invalid key: {}", e)))?;
        let value = String::from_utf8(fields[KvProtocol::VALUE].clone())
            .map_err(|e| ServicesError::KvStore(format!("invalid value: {}", e)))?;
        let controller = to_hex(&fields[KvProtocol::CONTROLLER]);
        let protocol_str = String::from_utf8(fields[KvProtocol::PROTOCOL_ID].clone())
            .map_err(|e| ServicesError::KvStore(format!("invalid protocol: {}", e)))?;

        // Parse protocol ID from JSON array string "[level,\"name\"]".
        let protocol_id = parse_protocol_id(&protocol_str)?;

        // Parse and bound tags if present (TS #1573).
        let tags = if has_tags {
            let tags_str = String::from_utf8(fields[KvProtocol::TAGS].clone())
                .map_err(|e| ServicesError::KvStore(format!("invalid tags UTF-8: {e}")))?;
            let parsed_tags: Vec<String> = serde_json::from_str(&tags_str)
                .map_err(|e| ServicesError::KvStore(format!("invalid tags JSON: {e}")))?;
            validate_tags(&parsed_tags)?;
            Some(parsed_tags)
        } else {
            None
        };

        let mut entry = KvStoreEntry {
            key: key.clone(),
            value,
            controller,
            protocol_id: protocol_id.clone(),
            tags,
            token: None,
            history: None,
        };

        if options.include_token {
            entry.token = Some(KvStoreToken {
                txid,
                output_index: output_index as u32,
                satoshis: output.satoshis.unwrap_or(1),
                beef: beef_bytes.to_vec(),
            });
        }

        if options.history {
            let ctx = KvContext { key, protocol_id };
            let history = self
                .historian
                .lock()
                .map_err(|_| ServicesError::KvStore("historian lock poisoned".into()))?
                .build_history(&tx, Some(&ctx));
            entry.history = Some(history);
        }

        Ok(entry)
    }
}

/// Parse a protocol ID from its JSON string representation.
/// Expected format: `[level,"name"]`
fn parse_protocol_id(s: &str) -> Result<(u32, String), ServicesError> {
    let trimmed = s.trim();
    if !trimmed.starts_with('[') || !trimmed.ends_with(']') {
        return Err(ServicesError::KvStore(format!(
            "invalid protocol ID format: {}",
            s
        )));
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let comma_pos = inner
        .find(',')
        .ok_or_else(|| ServicesError::KvStore(format!("invalid protocol ID: {}", s)))?;

    let level_str = inner[..comma_pos].trim();
    let name_str = inner[comma_pos + 1..].trim();

    let level: u32 = level_str
        .parse()
        .map_err(|_| ServicesError::KvStore(format!("invalid protocol level: {}", level_str)))?;

    // Strip quotes from name.
    let name = name_str.trim_matches('"').to_string();

    Ok((level, name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_protocol_id() {
        let (level, name) = parse_protocol_id("[1,\"kvstore\"]").unwrap();
        assert_eq!(level, 1);
        assert_eq!(name, "kvstore");
    }

    #[test]
    fn test_parse_protocol_id_with_spaces() {
        let (level, name) = parse_protocol_id("[ 2 , \"myprotocol\" ]").unwrap();
        assert_eq!(level, 2);
        assert_eq!(name, "myprotocol");
    }

    #[test]
    fn test_parse_protocol_id_invalid() {
        assert!(parse_protocol_id("not-valid").is_err());
        assert!(parse_protocol_id("[abc,\"name\"]").is_err());
    }

    #[tokio::test]
    async fn test_key_locks_serialization() {
        use std::sync::atomic::{AtomicU32, Ordering};

        let locks = KeyLocks::new();
        let counter = Arc::new(AtomicU32::new(0));

        // Acquire lock for "key1".
        let guard = locks.acquire("key1").await;
        let c1 = counter.clone();

        // Spawn a task that tries to acquire the same lock.
        let locks2 = KeyLocks {
            locks: locks.locks.clone(),
        };
        let handle = tokio::spawn(async move {
            let _guard2 = locks2.acquire("key1").await;
            c1.fetch_add(1, Ordering::SeqCst);
        });

        // Give the spawned task time to attempt lock acquisition.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Counter should still be 0 because the lock is held.
        assert_eq!(counter.load(Ordering::SeqCst), 0);

        // Drop the guard to release the lock.
        drop(guard);

        // Wait for the spawned task to complete.
        handle.await.unwrap();
        assert_eq!(counter.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_key_locks_different_keys_independent() {
        use std::sync::atomic::{AtomicU32, Ordering};

        let locks = Arc::new(KeyLocks::new());
        let counter = Arc::new(AtomicU32::new(0));

        // Hold lock on "key1".
        let _guard = locks.acquire("key1").await;

        // "key2" should be independently lockable.
        let locks2 = Arc::clone(&locks);
        let c = counter.clone();
        let handle = tokio::spawn(async move {
            let _guard2 = locks2.acquire("key2").await;
            c.fetch_add(1, Ordering::SeqCst);
        });

        handle.await.unwrap();
        assert_eq!(counter.load(Ordering::SeqCst), 1);
    }
}
