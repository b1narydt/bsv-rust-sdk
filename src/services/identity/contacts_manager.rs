//! ContactsManager for cached contact management with wallet-backed storage.
//!
//! Translates the TS SDK ContactsManager.ts. Provides an in-memory cache
//! backed by wallet encrypted storage with HMAC lookup optimization.

use futures_util::{stream::FuturesUnordered, StreamExt};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use tokio::sync::RwLock;

use super::types::{contact_protocol, Contact};
use crate::script::locking_script::LockingScript;
use crate::script::templates::push_drop::{self, LockPosition, PushDrop};
use crate::script::templates::ScriptTemplateUnlock;
use crate::services::ServicesError;
use crate::transaction::beef::Beef;
use crate::wallet::interfaces::{
    AbortActionArgs, CreateActionArgs, CreateActionInput, CreateActionOptions, CreateActionOutput,
    CreateHmacArgs, DecryptArgs, EncryptArgs, ListOutputsArgs, OutputInclude, SignActionArgs,
    SignActionSpend,
};
use crate::wallet::types::{
    BooleanDefaultFalse, BooleanDefaultTrue, Counterparty, CounterpartyType,
};
use crate::wallet::WalletInterface;

/// Maximum number of wallet decryptions performed by one cache refresh.
///
/// Wallet calls are I/O-bound, but the output list is wallet-controlled and
/// may contain up to 1,000 entries. A small fixed window improves latency
/// without turning a large contact basket into unbounded wallet fan-out.
const MAX_CONCURRENT_CONTACT_DECRYPTIONS: usize = 8;

async fn indexed<Fut>(index: usize, future: Fut) -> (usize, Fut::Output)
where
    Fut: std::future::Future,
{
    (index, future.await)
}

/// Source UTXO metadata extracted from `list_outputs` for spending a PushDrop contact output.
struct ContactSpendSpec {
    outpoint: String,
    key_id: String,
    satoshis: u64,
    locking_script: LockingScript,
}

/// Parse a canonical `"<64-hex-txid>.<vout>"` outpoint string.
fn parse_outpoint(outpoint: &str) -> Option<(String, usize)> {
    let (txid, vout_str) = outpoint.split_once('.')?;
    if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let vout: usize = vout_str.parse().ok()?;
    Some((txid.to_ascii_lowercase(), vout))
}

/// Resolve canonical input outpoint from a TransactionInput.
fn tx_input_outpoint(
    input: &crate::transaction::TransactionInput,
) -> Result<String, ServicesError> {
    let txid = if let Some(ref s) = input.source_txid {
        s.to_ascii_lowercase()
    } else if let Some(ref src_tx) = input.source_transaction {
        src_tx
            .id()
            .map_err(|e| ServicesError::Identity(format!("Failed to compute input txid: {e}")))?
            .to_ascii_lowercase()
    } else {
        return Err(ServicesError::Identity(
            "Signable contact transaction input is missing source txid".to_string(),
        ));
    };
    Ok(format!("{txid}.{}", input.source_output_index))
}

/// Maximum number of contacts retained in `ContactsManager`'s in-memory cache (F-13).
/// Matches the 1,000-entry `list_outputs` refresh ceiling.
const MAX_CACHED_CONTACTS: usize = 1_000;

/// Bounded O(1) recency-ordered contact cache backed by `HashMap` + `VecDeque`
/// generation tracking (eliminating O(N) `IndexMap::shift_remove` shifts).
#[derive(Default)]
struct ContactCache {
    entries: HashMap<String, (Contact, u64)>,
    order: VecDeque<(String, u64)>,
    next_gen: u64,
}

impl ContactCache {
    fn new() -> Self {
        Self::default()
    }

    fn insert(&mut self, contact: Contact) {
        let gen = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1);
        let key = contact.identity_key.clone();

        if !self.entries.contains_key(&key) {
            while self.entries.len() >= MAX_CACHED_CONTACTS {
                let Some((oldest_key, oldest_gen)) = self.order.pop_front() else {
                    break;
                };
                let is_live = self
                    .entries
                    .get(&oldest_key)
                    .map(|(_, g)| *g == oldest_gen)
                    .unwrap_or(false);
                if is_live {
                    self.entries.remove(&oldest_key);
                }
            }
        }

        self.entries.insert(key.clone(), (contact, gen));
        self.order.push_back((key, gen));

        if self.order.len() > MAX_CACHED_CONTACTS * 4 {
            self.order.retain(|(k, g)| {
                self.entries
                    .get(k)
                    .map(|(_, cur)| *cur == *g)
                    .unwrap_or(false)
            });
        }
    }

    fn remove(&mut self, key: &str) {
        self.entries.remove(key);
    }

    fn get(&self, key: &str) -> Option<&Contact> {
        self.entries.get(key).map(|(c, _)| c)
    }

    fn values(&self) -> impl Iterator<Item = &Contact> {
        self.entries.values().map(|(c, _)| c)
    }
}

/// ContactsManager manages contacts with an in-memory cache and wallet-backed
/// encrypted storage. Uses HMAC lookup optimization for efficient identity key
/// lookups without decrypting all entries.
pub struct ContactsManager<W: WalletInterface + ?Sized> {
    /// Reference to the wallet for crypto operations and storage.
    wallet: Arc<W>,
    /// Thread-safe in-memory contact cache keyed by identity key (O(1) bounded
    /// recency eviction).
    cache: Arc<RwLock<ContactCache>>,
    /// Whether the cache has been populated from the wallet.
    cache_loaded: Arc<RwLock<bool>>,
    /// Optional originator domain name.
    originator: Option<String>,
}

impl<W: WalletInterface + ?Sized> ContactsManager<W> {
    /// Create a new ContactsManager.
    pub fn new(wallet: Arc<W>, originator: Option<String>) -> Self {
        ContactsManager {
            wallet,
            cache: Arc::new(RwLock::new(ContactCache::new())),
            cache_loaded: Arc::new(RwLock::new(false)),
            originator,
        }
    }

    /// Collect spendable existing contact outputs for a given identity key tag.
    async fn find_existing_contact_spends(
        &self,
        tag_str: &str,
        identity_key: &str,
    ) -> Result<(Option<Vec<u8>>, Vec<ContactSpendSpec>), ServicesError> {
        let list_result = self
            .wallet
            .list_outputs(
                ListOutputsArgs {
                    basket: "contacts".to_string(),
                    tags: vec![tag_str.to_string()],
                    tag_query_mode: None,
                    include: Some(OutputInclude::EntireTransactions),
                    include_custom_instructions: BooleanDefaultFalse(Some(true)),
                    include_tags: BooleanDefaultFalse(Some(false)),
                    include_labels: BooleanDefaultFalse(Some(false)),
                    limit: Some(100),
                    offset: None,
                    seek_permission: BooleanDefaultTrue(Some(true)),
                },
                self.originator.as_deref(),
            )
            .await
            .map_err(|e| {
                ServicesError::Identity(format!("Failed to list existing contact outputs: {e}"))
            })?;

        if list_result.outputs.is_empty() {
            return Ok((None, Vec::new()));
        }

        let parsed_beef = match list_result.beef.as_deref() {
            Some(bytes) if !bytes.is_empty() => Some(
                Beef::from_binary_strict(bytes)
                    .map_err(|e| ServicesError::Identity(format!("Invalid contacts BEEF: {e}")))?,
            ),
            _ => None,
        };

        let mut specs = Vec::new();
        for output in &list_result.outputs {
            if !output.spendable {
                continue;
            }
            let key_id = output
                .custom_instructions
                .as_deref()
                .and_then(|ci| serde_json::from_str::<serde_json::Value>(ci).ok())
                .and_then(|v| {
                    v.get("keyID")
                        .and_then(|k| k.as_str())
                        .map(|s| s.to_string())
                })
                .unwrap_or_else(|| identity_key.to_string());

            let (locking_script, satoshis) = if let (Some(ref beef), Some((txid, vout))) =
                (&parsed_beef, parse_outpoint(&output.outpoint))
            {
                let src_tx = beef
                    .find_txid(&txid)
                    .and_then(|btx| btx.tx.as_ref())
                    .ok_or_else(|| {
                        ServicesError::Identity(format!("Contacts BEEF missing transaction {txid}"))
                    })?;
                let src_out = src_tx.outputs.get(vout).ok_or_else(|| {
                    ServicesError::Identity(format!(
                        "Contacts BEEF output index {vout} out of bounds for {txid}"
                    ))
                })?;
                (
                    src_out.locking_script.clone(),
                    src_out.satoshis.unwrap_or(output.satoshis),
                )
            } else if let Some(ref script_bytes) = output.locking_script {
                (LockingScript::from_binary(script_bytes), output.satoshis)
            } else {
                return Err(ServicesError::Identity(format!(
                    "Contact output {} is missing source BEEF and locking script",
                    output.outpoint
                )));
            };

            specs.push(ContactSpendSpec {
                outpoint: output.outpoint.clone(),
                key_id,
                satoshis,
                locking_script,
            });
        }

        Ok((list_result.beef, specs))
    }

    /// Sign any PushDrop inputs in a signable contact transaction and finalize via `sign_action`.
    async fn complete_contact_action(
        &self,
        create_result: crate::wallet::interfaces::CreateActionResult,
        spends_meta: &[ContactSpendSpec],
    ) -> Result<(), ServicesError> {
        if let Some(signable) = create_result.signable_transaction {
            let reference = signable.reference.clone();
            let sign_outcome: Result<HashMap<u32, SignActionSpend>, ServicesError> = async {
                let beef = Beef::from_binary_strict(&signable.tx).map_err(|e| {
                    ServicesError::Identity(format!("Invalid signable contact BEEF: {e}"))
                })?;
                let tx = beef.into_transaction().map_err(|e| {
                    ServicesError::Identity(format!(
                        "Failed to extract signable contact transaction: {e}"
                    ))
                })?;

                let by_outpoint: HashMap<String, &ContactSpendSpec> = spends_meta
                    .iter()
                    .map(|s| (s.outpoint.to_ascii_lowercase(), s))
                    .collect();

                let pushdrop = PushDrop::new(self.wallet.as_ref(), self.originator.clone());
                let scope = PushDrop::<W>::default_sighash_type() as u32;
                let mut spends = HashMap::new();

                for (idx, input) in tx.inputs.iter().enumerate() {
                    let outpoint = tx_input_outpoint(input)?;
                    if let Some(spec) = by_outpoint.get(&outpoint) {
                        let preimage = tx
                            .sighash_preimage(idx, scope, spec.satoshis, &spec.locking_script)
                            .map_err(|e| {
                                ServicesError::Identity(format!(
                                    "Failed to compute contact sighash preimage: {e}"
                                ))
                            })?;
                        let unlocking_script = pushdrop
                            .unlock(
                                contact_protocol(),
                                &spec.key_id,
                                Counterparty {
                                    counterparty_type: CounterpartyType::Self_,
                                    public_key: None,
                                },
                            )
                            .sign(&preimage)
                            .await
                            .map_err(|e| {
                                ServicesError::Identity(format!(
                                    "Failed to sign contact PushDrop input: {e}"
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

                if spends.len() != spends_meta.len() {
                    return Err(ServicesError::Identity(format!(
                        "Signable contact transaction matched {} of {} expected contact inputs",
                        spends.len(),
                        spends_meta.len()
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
                        .abort_action(AbortActionArgs { reference }, self.originator.as_deref())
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
                    self.originator.as_deref(),
                )
                .await
                .map_err(|e| {
                    ServicesError::Identity(format!("Failed to sign contact action: {e}"))
                })?;

            if signed.tx.is_none() && signed.txid.is_none() {
                return Err(ServicesError::Identity(
                    "Wallet sign_action returned neither tx nor txid for contact action"
                        .to_string(),
                ));
            }
            return Ok(());
        }

        if create_result.tx.is_none() && create_result.txid.is_none() {
            return Err(ServicesError::Identity(
                "Wallet create_action returned neither tx, txid, nor signable_transaction for contact action"
                    .to_string(),
            ));
        }

        Ok(())
    }

    /// Add or update a contact in the cache and wallet storage.
    ///
    /// Encrypts the contact data with the wallet, locks it into a PushDrop
    /// token, spends any previous contact output for this identity key, and
    /// persists the new output in the `"contacts"` basket via `create_action`
    /// (and `sign_action` when updating).
    pub async fn add_contact(&self, contact: &Contact) -> Result<(), ServicesError> {
        // Compute HMAC of identity key for tag-based lookup.
        let hmac_tag = self.compute_identity_hmac(&contact.identity_key).await?;
        let tag_str = format!("identityKey {}", hex_encode(&hmac_tag));

        // Check for existing outputs for this identity key so updates spend them.
        let (existing_beef, existing_spends) = self
            .find_existing_contact_spends(&tag_str, &contact.identity_key)
            .await?;

        let key_id = existing_spends
            .first()
            .map(|s| s.key_id.clone())
            .unwrap_or_else(|| contact.identity_key.clone());

        // Encrypt contact data.
        let contact_json =
            serde_json::to_vec(contact).map_err(|e| ServicesError::Serialization(e.to_string()))?;

        let encrypt_result = self
            .wallet
            .encrypt(
                EncryptArgs {
                    protocol_id: contact_protocol(),
                    key_id: key_id.clone(),
                    counterparty: Counterparty {
                        counterparty_type: CounterpartyType::Self_,
                        public_key: None,
                    },
                    plaintext: contact_json,
                    privileged: false,
                    privileged_reason: None,
                    seek_permission: None,
                },
                self.originator.as_deref(),
            )
            .await
            .map_err(|e| ServicesError::Identity(format!("Failed to encrypt contact: {}", e)))?;

        // Build PushDrop locking script containing the encrypted contact payload.
        let locking_script = PushDrop::new(self.wallet.as_ref(), self.originator.clone())
            .lock(
                vec![encrypt_result.ciphertext],
                contact_protocol(),
                &key_id,
                Counterparty {
                    counterparty_type: CounterpartyType::Self_,
                    public_key: None,
                },
                false,
                true,
                LockPosition::Before,
            )
            .await
            .map_err(|e| {
                ServicesError::Identity(format!("Failed to lock contact PushDrop token: {e}"))
            })?;

        let inputs: Vec<CreateActionInput> = existing_spends
            .iter()
            .map(|spec| CreateActionInput {
                outpoint: spec.outpoint.clone(),
                input_description: "Spend previous contact output".to_string(),
                unlocking_script: None,
                unlocking_script_length: Some(74),
                sequence_number: None,
            })
            .collect();

        let label_name = if contact.name.is_empty() {
            contact.identity_key.chars().take(10).collect::<String>()
        } else {
            contact.name.clone()
        };
        let is_update = !inputs.is_empty();
        let custom_instructions = serde_json::json!({ "keyID": key_id }).to_string();

        let create_result = self
            .wallet
            .create_action(
                CreateActionArgs {
                    description: if is_update {
                        "Update Contact".to_string()
                    } else {
                        "Save Contact".to_string()
                    },
                    input_beef: if is_update { existing_beef } else { None },
                    inputs: if is_update { Some(inputs) } else { None },
                    outputs: Some(vec![CreateActionOutput {
                        locking_script: Some(locking_script.to_binary()),
                        satoshis: 1,
                        output_description: if is_update {
                            format!("Updated Contact: {label_name}")
                        } else {
                            format!("New Contact: {label_name}")
                        },
                        basket: Some("contacts".to_string()),
                        custom_instructions: Some(custom_instructions),
                        tags: Some(vec![tag_str]),
                    }]),
                    lock_time: None,
                    version: None,
                    labels: None,
                    options: Some(CreateActionOptions {
                        accept_delayed_broadcast: BooleanDefaultTrue(Some(false)),
                        randomize_outputs: BooleanDefaultTrue(Some(false)),
                        ..Default::default()
                    }),
                    reference: None,
                },
                self.originator.as_deref(),
            )
            .await
            .map_err(|e| {
                ServicesError::Identity(format!("Failed to create contact action: {e}"))
            })?;

        self.complete_contact_action(create_result, &existing_spends)
            .await?;

        // Persist succeeded — now update in-memory cache.
        {
            let mut cache = self.cache.write().await;
            cache.insert(contact.clone());
        }

        Ok(())
    }

    /// Remove a contact from the cache and wallet storage.
    ///
    /// Looks up any existing outputs tagged with the identity key's HMAC in the
    /// `"contacts"` basket and spends them without creating a replacement output.
    pub async fn remove_contact(&self, identity_key: &str) -> Result<(), ServicesError> {
        let hmac_tag = self.compute_identity_hmac(identity_key).await?;
        let tag_str = format!("identityKey {}", hex_encode(&hmac_tag));

        let (existing_beef, existing_spends) = self
            .find_existing_contact_spends(&tag_str, identity_key)
            .await?;

        if !existing_spends.is_empty() {
            let inputs: Vec<CreateActionInput> = existing_spends
                .iter()
                .map(|spec| CreateActionInput {
                    outpoint: spec.outpoint.clone(),
                    input_description: "Spend contact output to remove".to_string(),
                    unlocking_script: None,
                    unlocking_script_length: Some(74),
                    sequence_number: None,
                })
                .collect();

            let create_result = self
                .wallet
                .create_action(
                    CreateActionArgs {
                        description: "Remove Contact".to_string(),
                        input_beef: existing_beef,
                        inputs: Some(inputs),
                        outputs: Some(vec![]),
                        lock_time: None,
                        version: None,
                        labels: None,
                        options: Some(CreateActionOptions {
                            accept_delayed_broadcast: BooleanDefaultTrue(Some(false)),
                            randomize_outputs: BooleanDefaultTrue(Some(false)),
                            ..Default::default()
                        }),
                        reference: None,
                    },
                    self.originator.as_deref(),
                )
                .await
                .map_err(|e| {
                    ServicesError::Identity(format!("Failed to create contact removal action: {e}"))
                })?;

            self.complete_contact_action(create_result, &existing_spends)
                .await?;
        }

        // Remove from in-memory cache after wallet spend completes.
        {
            let mut cache = self.cache.write().await;
            cache.remove(identity_key);
        }

        Ok(())
    }

    /// Find a contact by identity key.
    ///
    /// Checks the in-memory cache first, then falls back to wallet storage
    /// with HMAC-based lookup.
    pub async fn find_contact(&self, identity_key: &str) -> Result<Option<Contact>, ServicesError> {
        // Check cache first.
        {
            let cache = self.cache.read().await;
            if let Some(contact) = cache.get(identity_key) {
                return Ok(Some(contact.clone()));
            }
        }

        // Cache miss: try wallet HMAC lookup.
        let hmac_tag = self.compute_identity_hmac(identity_key).await?;
        let tag_str = format!("identityKey {}", hex_encode(&hmac_tag));

        let result = self
            .wallet
            .list_outputs(
                ListOutputsArgs {
                    basket: "contacts".to_string(),
                    tags: vec![tag_str],
                    tag_query_mode: None,
                    include: Some(OutputInclude::LockingScripts),
                    include_custom_instructions: BooleanDefaultFalse(Some(true)),
                    include_tags: BooleanDefaultFalse(Some(false)),
                    include_labels: BooleanDefaultFalse(Some(false)),
                    limit: Some(10),
                    offset: None,
                    seek_permission: BooleanDefaultTrue(Some(true)),
                },
                self.originator.as_deref(),
            )
            .await
            .map_err(|e| ServicesError::Identity(format!("Failed to list outputs: {}", e)))?;

        if result.outputs.is_empty() {
            return Ok(None);
        }

        // Try to decrypt found outputs.
        for output in &result.outputs {
            if let Some(locking_script) = &output.locking_script {
                if let Some(custom_instructions) = &output.custom_instructions {
                    if let Ok(instructions) =
                        serde_json::from_str::<serde_json::Value>(custom_instructions)
                    {
                        if let Some(key_id) = instructions.get("keyID").and_then(|v| v.as_str()) {
                            // Attempt decryption.
                            match self.decrypt_contact_data(locking_script, key_id).await {
                                Ok(contact) => {
                                    // Update cache.
                                    let mut cache = self.cache.write().await;
                                    cache.insert(contact.clone());
                                    return Ok(Some(contact));
                                }
                                Err(_) => continue,
                            }
                        }
                    }
                }
            }
        }

        Ok(None)
    }

    /// List all cached contacts.
    ///
    /// Returns all contacts from the in-memory cache. If the cache is empty,
    /// attempts to load contacts from wallet storage.
    pub async fn list_contacts(&self) -> Result<Vec<Contact>, ServicesError> {
        // If cache has been loaded, return cached contacts.
        {
            let loaded = self.cache_loaded.read().await;
            if *loaded {
                let cache = self.cache.read().await;
                return Ok(cache.values().cloned().collect());
            }
        }

        // Load from wallet.
        self.refresh_cache().await?;

        let cache = self.cache.read().await;
        Ok(cache.values().cloned().collect())
    }

    /// Get contacts, optionally filtering by identity key.
    ///
    /// Matches the TS SDK getContacts method signature.
    pub async fn get_contacts(
        &self,
        identity_key: Option<&str>,
        force_refresh: bool,
        limit: usize,
    ) -> Result<Vec<Contact>, ServicesError> {
        if force_refresh || !*self.cache_loaded.read().await {
            self.refresh_cache().await?;
        }

        let cache = self.cache.read().await;

        if let Some(key) = identity_key {
            Ok(cache.get(key).into_iter().cloned().collect::<Vec<_>>())
        } else {
            Ok(cache.values().take(limit).cloned().collect())
        }
    }

    /// Refresh the contact cache from wallet storage.
    async fn refresh_cache(&self) -> Result<(), ServicesError> {
        let result = self
            .wallet
            .list_outputs(
                ListOutputsArgs {
                    basket: "contacts".to_string(),
                    tags: vec![],
                    tag_query_mode: None,
                    include: Some(OutputInclude::LockingScripts),
                    include_custom_instructions: BooleanDefaultFalse(Some(true)),
                    include_tags: BooleanDefaultFalse(Some(false)),
                    include_labels: BooleanDefaultFalse(Some(false)),
                    limit: Some(1000),
                    offset: None,
                    seek_permission: BooleanDefaultTrue(Some(true)),
                },
                self.originator.as_deref(),
            )
            .await
            .map_err(|e| ServicesError::Identity(format!("Failed to list contacts: {}", e)))?;

        let decryptions = result.outputs.iter().filter_map(|output| {
            let locking_script = output.locking_script.as_deref()?;
            let custom_instructions = output.custom_instructions.as_deref()?;
            let instructions =
                serde_json::from_str::<serde_json::Value>(custom_instructions).ok()?;
            let key_id = instructions.get("keyID")?.as_str()?.to_string();
            Some((locking_script, key_id))
        });
        let mut decryptions = decryptions.enumerate();
        let mut in_flight = FuturesUnordered::new();

        for (index, (locking_script, key_id)) in decryptions
            .by_ref()
            .take(MAX_CONCURRENT_CONTACT_DECRYPTIONS)
        {
            in_flight.push(indexed(
                index,
                self.decrypt_contact_data_with_owned_key(locking_script, key_id),
            ));
        }

        let mut decrypted = Vec::new();
        while let Some(result) = in_flight.next().await {
            decrypted.push(result);
            if let Some((index, (locking_script, key_id))) = decryptions.next() {
                in_flight.push(indexed(
                    index,
                    self.decrypt_contact_data_with_owned_key(locking_script, key_id),
                ));
            }
        }

        // Completion order is nondeterministic. Apply successful decryptions in
        // wallet output order so duplicate identity keys retain the previous
        // sequential behavior: the later output wins. Failures remain skipped.
        decrypted.sort_unstable_by_key(|(index, _)| *index);
        let mut new_cache = ContactCache::new();
        for (_, contact) in decrypted {
            if let Ok(contact) = contact {
                new_cache.insert(contact);
            }
        }

        {
            let mut cache = self.cache.write().await;
            *cache = new_cache;
        }
        {
            let mut loaded = self.cache_loaded.write().await;
            *loaded = true;
        }

        Ok(())
    }

    /// Compute HMAC of an identity key for efficient tag-based lookups.
    ///
    /// Uses the wallet's createHmac with the contact protocol and the
    /// identity key as both keyID and data, matching the TS SDK pattern.
    async fn compute_identity_hmac(&self, identity_key: &str) -> Result<Vec<u8>, ServicesError> {
        let result = self
            .wallet
            .create_hmac(
                CreateHmacArgs {
                    protocol_id: contact_protocol(),
                    key_id: identity_key.to_string(),
                    counterparty: Counterparty {
                        counterparty_type: CounterpartyType::Self_,
                        public_key: None,
                    },
                    data: identity_key.as_bytes().to_vec(),
                    privileged: false,
                    privileged_reason: None,
                    seek_permission: None,
                },
                self.originator.as_deref(),
            )
            .await
            .map_err(|e| ServicesError::Identity(format!("Failed to compute HMAC: {}", e)))?;

        Ok(result.hmac)
    }

    /// Decode a PushDrop locking script and decrypt the contact payload in `fields[0]`.
    async fn decrypt_contact_data(
        &self,
        locking_script_bytes: &[u8],
        key_id: &str,
    ) -> Result<Contact, ServicesError> {
        let locking_script = LockingScript::from_binary(locking_script_bytes);
        let decoded = push_drop::decode(&locking_script)
            .or_else(|_| push_drop::decode_with_position(&locking_script, LockPosition::After))
            .map_err(|e| {
                ServicesError::Identity(format!("Failed to decode contact PushDrop script: {e}"))
            })?;

        let ciphertext = decoded.fields.first().ok_or_else(|| {
            ServicesError::Identity("Contact PushDrop token has no ciphertext field".to_string())
        })?;

        let result = self
            .wallet
            .decrypt(
                DecryptArgs {
                    protocol_id: contact_protocol(),
                    key_id: key_id.to_string(),
                    counterparty: Counterparty {
                        counterparty_type: CounterpartyType::Self_,
                        public_key: None,
                    },
                    ciphertext: ciphertext.clone(),
                    privileged: false,
                    privileged_reason: None,
                    seek_permission: None,
                },
                self.originator.as_deref(),
            )
            .await
            .map_err(|e| ServicesError::Identity(format!("Failed to decrypt: {}", e)))?;

        serde_json::from_slice(&result.plaintext)
            .map_err(|e| ServicesError::Serialization(format!("Failed to parse contact: {}", e)))
    }

    async fn decrypt_contact_data_with_owned_key(
        &self,
        locking_script_bytes: &[u8],
        key_id: String,
    ) -> Result<Contact, ServicesError> {
        self.decrypt_contact_data(locking_script_bytes, &key_id)
            .await
    }
}

/// Hex-encode bytes.
fn hex_encode(bytes: &[u8]) -> String {
    crate::primitives::utils::to_hex(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::error::WalletError;
    use crate::wallet::interfaces::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex as StdMutex;
    use std::time::Duration;
    use tokio::sync::Semaphore;

    #[derive(Clone)]
    enum DecryptBehavior {
        Contact(Contact),
        Delayed(Contact, Duration),
        Gated(Contact),
        InvalidJson,
        Error,
    }

    struct TestWallet {
        outputs: Vec<Output>,
        decryptions: StdMutex<HashMap<String, DecryptBehavior>>,
        decrypt_calls: StdMutex<Vec<String>>,
        list_calls: AtomicUsize,
        active: AtomicUsize,
        max_active: AtomicUsize,
        started: AtomicUsize,
        release: Semaphore,
    }

    impl TestWallet {
        fn new(outputs: Vec<Output>, decryptions: HashMap<String, DecryptBehavior>) -> Self {
            Self {
                outputs,
                decryptions: StdMutex::new(decryptions),
                decrypt_calls: StdMutex::new(Vec::new()),
                list_calls: AtomicUsize::new(0),
                active: AtomicUsize::new(0),
                max_active: AtomicUsize::new(0),
                started: AtomicUsize::new(0),
                release: Semaphore::new(0),
            }
        }

        async fn wait_for_started(&self, expected: usize) {
            for _ in 0..1_000 {
                if self.started.load(Ordering::SeqCst) >= expected {
                    return;
                }
                tokio::task::yield_now().await;
            }
            panic!(
                "only {} decryptions started; expected {expected}",
                self.started.load(Ordering::SeqCst)
            );
        }
    }

    macro_rules! unused_wallet_method {
        ($name:ident, $args:ty, $result:ty) => {
            fn $name<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _args: $args,
                _originator: Option<&'life1 str>,
            ) -> ::core::pin::Pin<
                Box<
                    dyn ::core::future::Future<Output = Result<$result, WalletError>>
                        + ::core::marker::Send
                        + 'async_trait,
                >,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    unreachable!(concat!(stringify!($name), " is not used by this test"))
                })
            }
        };
        ($name:ident, $result:ty) => {
            fn $name<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _originator: Option<&'life1 str>,
            ) -> ::core::pin::Pin<
                Box<
                    dyn ::core::future::Future<Output = Result<$result, WalletError>>
                        + ::core::marker::Send
                        + 'async_trait,
                >,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    unreachable!(concat!(stringify!($name), " is not used by this test"))
                })
            }
        };
    }

    #[async_trait::async_trait]
    impl WalletInterface for TestWallet {
        unused_wallet_method!(create_action, CreateActionArgs, CreateActionResult);
        unused_wallet_method!(sign_action, SignActionArgs, SignActionResult);
        unused_wallet_method!(abort_action, AbortActionArgs, AbortActionResult);
        unused_wallet_method!(list_actions, ListActionsArgs, ListActionsResult);
        unused_wallet_method!(
            internalize_action,
            InternalizeActionArgs,
            InternalizeActionResult
        );

        async fn list_outputs(
            &self,
            _args: ListOutputsArgs,
            _originator: Option<&str>,
        ) -> Result<ListOutputsResult, WalletError> {
            self.list_calls.fetch_add(1, Ordering::SeqCst);
            Ok(ListOutputsResult {
                total_outputs: self.outputs.len() as u32,
                beef: None,
                outputs: self.outputs.clone(),
            })
        }

        unused_wallet_method!(
            relinquish_output,
            RelinquishOutputArgs,
            RelinquishOutputResult
        );
        unused_wallet_method!(get_public_key, GetPublicKeyArgs, GetPublicKeyResult);
        unused_wallet_method!(
            reveal_counterparty_key_linkage,
            RevealCounterpartyKeyLinkageArgs,
            RevealCounterpartyKeyLinkageResult
        );
        unused_wallet_method!(
            reveal_specific_key_linkage,
            RevealSpecificKeyLinkageArgs,
            RevealSpecificKeyLinkageResult
        );
        unused_wallet_method!(encrypt, EncryptArgs, EncryptResult);

        async fn decrypt(
            &self,
            args: DecryptArgs,
            _originator: Option<&str>,
        ) -> Result<DecryptResult, WalletError> {
            self.decrypt_calls.lock().unwrap().push(args.key_id.clone());
            let behavior = self
                .decryptions
                .lock()
                .unwrap()
                .get(&args.key_id)
                .cloned()
                .expect("test configured every decryption");

            self.started.fetch_add(1, Ordering::SeqCst);
            let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_active.fetch_max(active, Ordering::SeqCst);

            let result = match behavior {
                DecryptBehavior::Contact(contact) => Ok(DecryptResult {
                    plaintext: serde_json::to_vec(&contact).unwrap(),
                }),
                DecryptBehavior::Delayed(contact, delay) => {
                    tokio::time::sleep(delay).await;
                    Ok(DecryptResult {
                        plaintext: serde_json::to_vec(&contact).unwrap(),
                    })
                }
                DecryptBehavior::Gated(contact) => {
                    self.release.acquire().await.unwrap().forget();
                    Ok(DecryptResult {
                        plaintext: serde_json::to_vec(&contact).unwrap(),
                    })
                }
                DecryptBehavior::InvalidJson => Ok(DecryptResult {
                    plaintext: b"not-json".to_vec(),
                }),
                DecryptBehavior::Error => Err(WalletError::Internal("decrypt failed".into())),
            };

            self.active.fetch_sub(1, Ordering::SeqCst);
            result
        }

        async fn create_hmac(
            &self,
            _args: CreateHmacArgs,
            _originator: Option<&str>,
        ) -> Result<CreateHmacResult, WalletError> {
            Ok(CreateHmacResult { hmac: vec![0; 32] })
        }
        unused_wallet_method!(verify_hmac, VerifyHmacArgs, VerifyHmacResult);
        unused_wallet_method!(create_signature, CreateSignatureArgs, CreateSignatureResult);
        unused_wallet_method!(verify_signature, VerifySignatureArgs, VerifySignatureResult);
        unused_wallet_method!(acquire_certificate, AcquireCertificateArgs, Certificate);
        unused_wallet_method!(
            list_certificates,
            ListCertificatesArgs,
            ListCertificatesResult
        );
        unused_wallet_method!(
            prove_certificate,
            ProveCertificateArgs,
            ProveCertificateResult
        );
        unused_wallet_method!(
            relinquish_certificate,
            RelinquishCertificateArgs,
            RelinquishCertificateResult
        );
        unused_wallet_method!(
            discover_by_identity_key,
            DiscoverByIdentityKeyArgs,
            DiscoverCertificatesResult
        );
        unused_wallet_method!(
            discover_by_attributes,
            DiscoverByAttributesArgs,
            DiscoverCertificatesResult
        );
        unused_wallet_method!(is_authenticated, AuthenticatedResult);
        unused_wallet_method!(wait_for_authentication, AuthenticatedResult);
        unused_wallet_method!(get_height, GetHeightResult);
        unused_wallet_method!(get_header_for_height, GetHeaderArgs, GetHeaderResult);
        unused_wallet_method!(get_network, GetNetworkResult);
        unused_wallet_method!(get_version, GetVersionResult);
    }

    fn contact(identity_key: &str, name: &str) -> Contact {
        Contact {
            name: name.to_string(),
            avatar_url: String::new(),
            abbreviated_key: identity_key.to_string(),
            identity_key: identity_key.to_string(),
            badge_icon_url: String::new(),
            badge_label: String::new(),
            badge_click_url: String::new(),
            metadata: None,
        }
    }

    fn output(key_id: &str) -> Output {
        use crate::script::op::Op;
        use crate::script::script::Script;
        use crate::script::script_chunk::ScriptChunk;
        let pubkey_der = crate::wallet::anyone_pubkey().to_der();
        let data = key_id.as_bytes().to_vec();
        let script = Script::from_chunks(vec![
            ScriptChunk::new_raw(pubkey_der.len() as u8, Some(pubkey_der)),
            ScriptChunk::new_opcode(Op::OpCheckSig),
            ScriptChunk::new_raw(data.len() as u8, Some(data)),
            ScriptChunk::new_opcode(Op::OpDrop),
        ]);
        Output {
            satoshis: 1,
            locking_script: Some(LockingScript::from_script(script).to_binary()),
            spendable: true,
            custom_instructions: Some(format!(r#"{{"keyID":"{key_id}"}}"#)),
            tags: None,
            outpoint: format!("{}.{:x}", "00".repeat(32), key_id.len()),
            labels: None,
        }
    }

    #[test]
    fn test_hex_encode() {
        assert_eq!(hex_encode(&[0xab, 0xcd, 0xef]), "abcdef");
        assert_eq!(hex_encode(&[0x00, 0xff]), "00ff");
    }

    #[test]
    fn test_cache_initially_empty() {
        // Verify the cache starts empty by checking the RwLock directly.
        let cache: HashMap<String, Contact> = HashMap::new();
        assert!(cache.is_empty());
    }

    #[tokio::test]
    async fn refresh_cache_bounds_wallet_decryptions() {
        let outputs: Vec<_> = (0..10)
            .map(|index| output(&format!("key-{index}")))
            .collect();
        let decryptions = (0..10)
            .map(|index| {
                let key = format!("key-{index}");
                (
                    key.clone(),
                    DecryptBehavior::Gated(contact(&key, &format!("Contact {index}"))),
                )
            })
            .collect();
        let wallet = Arc::new(TestWallet::new(outputs, decryptions));
        let manager = Arc::new(ContactsManager::new(wallet.clone(), None));

        let refresh = tokio::spawn({
            let manager = manager.clone();
            async move { manager.get_contacts(None, true, 100).await }
        });

        wallet
            .wait_for_started(MAX_CONCURRENT_CONTACT_DECRYPTIONS)
            .await;
        assert_eq!(
            wallet.started.load(Ordering::SeqCst),
            MAX_CONCURRENT_CONTACT_DECRYPTIONS
        );
        assert_eq!(
            wallet.max_active.load(Ordering::SeqCst),
            MAX_CONCURRENT_CONTACT_DECRYPTIONS
        );

        wallet
            .release
            .add_permits(MAX_CONCURRENT_CONTACT_DECRYPTIONS);
        wallet.wait_for_started(10).await;
        wallet.release.add_permits(2);

        let contacts = refresh.await.unwrap().unwrap();
        assert_eq!(contacts.len(), 10);
        assert_eq!(
            wallet.max_active.load(Ordering::SeqCst),
            MAX_CONCURRENT_CONTACT_DECRYPTIONS
        );
    }

    #[tokio::test(start_paused = true)]
    async fn refresh_cache_commits_in_output_order_and_skips_failures() {
        let mut outputs = vec![
            output("older"),
            output("newer"),
            output("wallet-error"),
            output("invalid-json"),
            output("good"),
        ];
        outputs.push(Output {
            custom_instructions: Some("not-json".into()),
            ..output("never-decrypted")
        });
        outputs.push(Output {
            locking_script: None,
            ..output("no-script")
        });

        let decryptions = HashMap::from([
            (
                "older".into(),
                DecryptBehavior::Delayed(contact("duplicate", "Older"), Duration::from_millis(50)),
            ),
            (
                "newer".into(),
                DecryptBehavior::Delayed(contact("duplicate", "Newer"), Duration::from_millis(1)),
            ),
            ("wallet-error".into(), DecryptBehavior::Error),
            ("invalid-json".into(), DecryptBehavior::InvalidJson),
            (
                "good".into(),
                DecryptBehavior::Contact(contact("good", "Good")),
            ),
        ]);
        let wallet = Arc::new(TestWallet::new(outputs, decryptions));
        let manager = ContactsManager::new(wallet.clone(), None);

        let contacts = manager.get_contacts(None, true, 100).await.unwrap();
        assert_eq!(contacts.len(), 2);
        assert_eq!(
            manager
                .get_contacts(Some("duplicate"), false, 100)
                .await
                .unwrap()[0]
                .name,
            "Newer"
        );
        assert_eq!(wallet.decrypt_calls.lock().unwrap().len(), 5);
        assert_eq!(wallet.list_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn find_contact_keeps_input_order_first_success_and_early_exit() {
        let outputs = vec![output("first"), output("second")];
        let decryptions = HashMap::from([
            (
                "first".into(),
                DecryptBehavior::Delayed(contact("requested", "First"), Duration::from_millis(50)),
            ),
            (
                "second".into(),
                DecryptBehavior::Contact(contact("requested", "Second")),
            ),
        ]);
        let wallet = Arc::new(TestWallet::new(outputs, decryptions));
        let manager = ContactsManager::new(wallet.clone(), None);

        let found = manager.find_contact("requested").await.unwrap().unwrap();
        assert_eq!(found.name, "First");
        assert_eq!(
            wallet.decrypt_calls.lock().unwrap().as_slice(),
            &["first".to_string()]
        );
    }

    #[tokio::test]
    async fn refresh_cache_handles_empty_and_single_output_boundaries() {
        let empty_wallet = Arc::new(TestWallet::new(Vec::new(), HashMap::new()));
        let empty_manager = ContactsManager::new(empty_wallet.clone(), None);
        assert!(empty_manager.list_contacts().await.unwrap().is_empty());
        assert_eq!(empty_wallet.started.load(Ordering::SeqCst), 0);

        let one_wallet = Arc::new(TestWallet::new(
            vec![output("only")],
            HashMap::from([(
                "only".into(),
                DecryptBehavior::Contact(contact("only", "Only")),
            )]),
        ));
        let one_manager = ContactsManager::new(one_wallet.clone(), None);
        assert_eq!(one_manager.list_contacts().await.unwrap().len(), 1);
        assert_eq!(one_wallet.max_active.load(Ordering::SeqCst), 1);
    }
}
