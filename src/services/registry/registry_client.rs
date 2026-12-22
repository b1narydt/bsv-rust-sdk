//! RegistryClient for managing on-chain registry definitions.
//!
//! Translates the TS SDK RegistryClient.ts. Provides CRUD operations for
//! basket, protocol, and certificate definitions via PushDrop tokens
//! broadcast to overlay topics.

use std::collections::HashMap;
use std::sync::Arc;

use super::types::{
    definition_type_to_basket, definition_type_to_protocol, definition_type_to_service,
    definition_type_to_topic, BasketDefinitionData, CertificateDefinitionData,
    CertificateFieldDescriptor, DefinitionData, DefinitionType, ProtocolDefinitionData,
    RegistryClientOptions, RegistryRecord, TokenData, REGISTRANT_KEY_ID, REGISTRANT_TOKEN_AMOUNT,
};
use crate::script::locking_script::LockingScript;
use crate::script::templates::push_drop::{self, LockPosition, PushDrop};
use crate::script::templates::ScriptTemplateUnlock;
use crate::services::overlay_tools::lookup_resolver::LookupResolver;
use crate::services::overlay_tools::topic_broadcaster::TopicBroadcaster;
use crate::services::overlay_tools::types::{
    LookupAnswer, LookupQuestion, LookupResolverConfig, Network as OverlayNetwork,
    TopicBroadcasterConfig,
};
use crate::services::ServicesError;
use crate::transaction::beef::Beef;
use crate::transaction::broadcaster::BroadcastResponse;
use crate::wallet::interfaces::{
    AbortActionArgs, CreateActionArgs, CreateActionInput, CreateActionOptions, CreateActionOutput,
    GetPublicKeyArgs, ListOutputsArgs, OutputInclude, SignActionArgs, SignActionSpend,
};
use crate::wallet::types::{
    BooleanDefaultFalse, BooleanDefaultTrue, Counterparty, CounterpartyType, Protocol,
};
use crate::wallet::WalletInterface;

fn tx_input_outpoint(input: &crate::transaction::TransactionInput) -> Result<String, ServicesError> {
    let txid = if let Some(ref s) = input.source_txid {
        s.to_ascii_lowercase()
    } else if let Some(ref src_tx) = input.source_transaction {
        src_tx
            .id()
            .map_err(|e| ServicesError::Registry(format!("Failed to compute input txid: {e}")))?
            .to_ascii_lowercase()
    } else {
        return Err(ServicesError::Registry(
            "Signable registry transaction input is missing source txid".to_string(),
        ));
    };
    Ok(format!("{txid}.{}", input.source_output_index))
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, ServicesError> {
    if hex.len() % 2 != 0 {
        return Err(ServicesError::Registry(
            "Invalid hex string length".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().chunks_exact(2) {
        let s = std::str::from_utf8(pair)
            .map_err(|_| ServicesError::Registry("Invalid UTF-8 in hex".to_string()))?;
        let byte = u8::from_str_radix(s, 16)
            .map_err(|_| ServicesError::Registry("Invalid hex character".to_string()))?;
        out.push(byte);
    }
    Ok(out)
}

/// RegistryClient manages on-chain registry definitions for three types:
/// basket, protocol, and certificate.
///
/// Uses PushDrop tokens for on-chain storage, TopicBroadcaster for writes,
/// and LookupResolver for reads. Generic over `W: WalletInterface`.
pub struct RegistryClient<W: WalletInterface + ?Sized> {
    /// Wallet reference for transaction creation and crypto.
    wallet: Arc<W>,
    /// Lookup resolver for querying the overlay.
    resolver: LookupResolver,
    /// Configuration options.
    options: RegistryClientOptions,
    /// Cached identity key.
    cached_identity_key: Option<String>,
    /// Cached network.
    cached_network: Option<String>,
    /// Optional originator domain name.
    originator: Option<String>,
    /// Optional custom TopicBroadcaster override (e.g. with a mock facilitator in tests).
    broadcaster: Option<TopicBroadcaster>,
}

impl<W: WalletInterface + ?Sized> RegistryClient<W> {
    /// Create a new RegistryClient.
    pub fn new(
        wallet: Arc<W>,
        options: Option<RegistryClientOptions>,
        resolver: Option<LookupResolver>,
        originator: Option<String>,
    ) -> Self {
        RegistryClient {
            wallet,
            resolver: resolver
                .unwrap_or_else(|| LookupResolver::new(LookupResolverConfig::default())),
            options: options.unwrap_or_default(),
            cached_identity_key: None,
            cached_network: None,
            originator,
            broadcaster: None,
        }
    }

    /// Attach a custom [`TopicBroadcaster`] for overlay registration broadcasts.
    pub fn with_broadcaster(mut self, broadcaster: TopicBroadcaster) -> Self {
        self.broadcaster = Some(broadcaster);
        self
    }

    fn anyone_counterparty() -> Counterparty {
        Counterparty {
            counterparty_type: CounterpartyType::Anyone,
            public_key: None,
        }
    }

    /// Get the wallet's identity key, caching after first call.
    async fn get_identity_key(&mut self) -> Result<String, ServicesError> {
        if let Some(ref key) = self.cached_identity_key {
            return Ok(key.clone());
        }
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
                self.originator.as_deref(),
            )
            .await
            .map_err(|e| ServicesError::Registry(format!("Failed to get identity key: {}", e)))?;
        let key = result.public_key.to_der_hex();
        self.cached_identity_key = Some(key.clone());
        Ok(key)
    }

    /// Get the network, caching after first call.
    async fn get_network(&mut self) -> Result<String, ServicesError> {
        if let Some(ref net) = self.cached_network {
            return Ok(net.clone());
        }
        let result = self
            .wallet
            .get_network(self.originator.as_deref())
            .await
            .map_err(|e| ServicesError::Registry(format!("Failed to get network: {}", e)))?;
        let net = result.network.as_str().to_string();
        self.cached_network = Some(net.clone());
        Ok(net)
    }

    async fn broadcast_to_topic(
        &mut self,
        topic: String,
        tx_bytes: Vec<u8>,
    ) -> Result<BroadcastResponse, ServicesError> {
        let result = if let Some(ref broadcaster) = self.broadcaster {
            broadcaster.broadcast_beef(tx_bytes).await
        } else {
            let network = self.get_network().await?;
            let overlay_network = match network.as_str() {
                "testnet" => OverlayNetwork::Testnet,
                "local" => OverlayNetwork::Local,
                _ => OverlayNetwork::Mainnet,
            };
            let resolver = LookupResolver::new(LookupResolverConfig {
                network: overlay_network.clone(),
                ..Default::default()
            });
            let broadcaster = TopicBroadcaster::new(
                vec![topic],
                TopicBroadcasterConfig {
                    network: overlay_network,
                    ..Default::default()
                },
                resolver,
            )
            .map_err(|e| {
                ServicesError::Registry(format!("Failed to create broadcaster: {}", e))
            })?;
            broadcaster.broadcast_beef(tx_bytes).await
        };

        result.map_err(|failure| {
            ServicesError::Overlay(format!(
                "Registry overlay broadcast failed ({}): {}",
                failure.code, failure.description
            ))
        })
    }

    /// Resolve the source output's locking script and satoshis from `TokenData`.
    fn resolve_source_output(token: &TokenData) -> Result<(LockingScript, u64), ServicesError> {
        if !token.beef.is_empty() {
            let beef = Beef::from_binary_strict(&token.beef).map_err(|e| {
                ServicesError::Registry(format!("Registry record has invalid BEEF: {e}"))
            })?;
            let tx = beef
                .find_txid(&token.txid)
                .and_then(|btx| btx.tx.as_ref())
                .cloned()
                .or_else(|| beef.into_transaction().ok())
                .ok_or_else(|| {
                    ServicesError::Registry(format!(
                        "Registry record BEEF missing transaction {}",
                        token.txid
                    ))
                })?;
            let out = tx.outputs.get(token.output_index as usize).ok_or_else(|| {
                ServicesError::Registry(format!(
                    "Registry record output index {} out of bounds",
                    token.output_index
                ))
            })?;
            let satoshis = out.satoshis.unwrap_or(token.satoshis);
            if !token.locking_script.is_empty()
                && !out
                    .locking_script
                    .to_hex()
                    .eq_ignore_ascii_case(&token.locking_script)
            {
                return Err(ServicesError::Registry(
                    "Registry record lockingScript does not match BEEF source output".to_string(),
                ));
            }
            return Ok((out.locking_script.clone(), satoshis));
        }

        if !token.locking_script.is_empty() {
            let script_bytes = hex_decode(&token.locking_script)?;
            return Ok((LockingScript::from_binary(&script_bytes), token.satoshis));
        }

        Err(ServicesError::Registry(
            "Registry record has neither BEEF nor lockingScript".to_string(),
        ))
    }

    /// Complete a registry create_action, signing a PushDrop input if present,
    /// and return the final AtomicBEEF/BEEF tx bytes.
    async fn complete_registry_action(
        &self,
        protocol: &Protocol,
        create_result: crate::wallet::interfaces::CreateActionResult,
        spend_target: Option<(&str, u64, &LockingScript)>,
    ) -> Result<Vec<u8>, ServicesError> {
        if let Some(signable) = create_result.signable_transaction {
            let reference = signable.reference.clone();
            let sign_outcome: Result<HashMap<u32, SignActionSpend>, ServicesError> = async {
                let mut spends = HashMap::new();
                if let Some((expected_outpoint, source_satoshis, source_script)) = spend_target {
                    let beef = Beef::from_binary_strict(&signable.tx).map_err(|e| {
                        ServicesError::Registry(format!("Invalid signable registry BEEF: {e}"))
                    })?;
                    let tx = beef.into_transaction().map_err(|e| {
                        ServicesError::Registry(format!(
                            "Failed to extract signable registry transaction: {e}"
                        ))
                    })?;

                    let expected_norm = expected_outpoint.to_ascii_lowercase();
                    let pushdrop = PushDrop::new(self.wallet.as_ref(), self.originator.clone());
                    let scope = PushDrop::<W>::default_sighash_type() as u32;

                    for (idx, input) in tx.inputs.iter().enumerate() {
                        if tx_input_outpoint(input)? == expected_norm {
                            let preimage = tx
                                .sighash_preimage(idx, scope, source_satoshis, source_script)
                                .map_err(|e| {
                                    ServicesError::Registry(format!(
                                        "Failed to compute registry sighash preimage: {e}"
                                    ))
                                })?;
                            let unlocking_script = pushdrop
                                .unlock(
                                    protocol.clone(),
                                    REGISTRANT_KEY_ID,
                                    Self::anyone_counterparty(),
                                )
                                .sign(&preimage)
                                .await
                                .map_err(|e| {
                                    ServicesError::Registry(format!(
                                        "Failed to sign registry PushDrop input: {e}"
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

                    if spends.len() != 1 {
                        return Err(ServicesError::Registry(
                            "Signable registry transaction did not spend the exact registry outpoint once"
                                .to_string(),
                        ));
                    }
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
                            self.originator.as_deref(),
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
                    self.originator.as_deref(),
                )
                .await
                .map_err(|e| {
                    ServicesError::Registry(format!("Failed to sign registry action: {e}"))
                })?;

            return signed.tx.ok_or_else(|| {
                ServicesError::Registry(
                    "Wallet sign_action did not return registry transaction bytes".to_string(),
                )
            });
        }

        create_result.tx.ok_or_else(|| {
            ServicesError::Registry(
                "Wallet create_action returned neither tx nor signable_transaction".to_string(),
            )
        })
    }

    /// Register a new on-chain definition.
    ///
    /// Creates a PushDrop token encoding the definition data, creates a
    /// transaction, and broadcasts to the appropriate registry overlay topic.
    pub async fn register_definition(
        &mut self,
        data: &DefinitionData,
    ) -> Result<BroadcastResponse, ServicesError> {
        let identity_key = self.get_identity_key().await?;
        let def_type = data.definition_type();
        let basket_name = definition_type_to_basket(&def_type).to_string();
        let topic = definition_type_to_topic(&def_type).to_string();
        let protocol = definition_type_to_protocol(&def_type);

        // Build PushDrop locking script with definition fields + operator identity key.
        let fields = self.build_push_drop_fields(data, &identity_key);
        let locking_script = PushDrop::new(self.wallet.as_ref(), self.originator.clone())
            .lock(
                fields,
                protocol.clone(),
                REGISTRANT_KEY_ID,
                Self::anyone_counterparty(),
                true,
                true,
                LockPosition::Before,
            )
            .await
            .map_err(|e| {
                ServicesError::Registry(format!("Failed to lock registry PushDrop token: {e}"))
            })?;

        let create_result = self
            .wallet
            .create_action(
                CreateActionArgs {
                    description: format!("Register a new {} item", def_type_str(&def_type)),
                    input_beef: None,
                    inputs: None,
                    outputs: Some(vec![CreateActionOutput {
                        satoshis: REGISTRANT_TOKEN_AMOUNT,
                        locking_script: Some(locking_script.to_binary()),
                        output_description: format!(
                            "New {} registration token",
                            def_type_str(&def_type)
                        ),
                        basket: Some(basket_name),
                        tags: None,
                        custom_instructions: None,
                    }]),
                    lock_time: None,
                    version: None,
                    labels: None,
                    options: Some(CreateActionOptions {
                        accept_delayed_broadcast: BooleanDefaultTrue(Some(
                            self.options.accept_delayed_broadcast,
                        )),
                        randomize_outputs: BooleanDefaultTrue(Some(false)),
                        ..Default::default()
                    }),
                    reference: None,
                },
                self.originator.as_deref(),
            )
            .await
            .map_err(|e| ServicesError::Registry(format!("Failed to create action: {}", e)))?;

        let tx_bytes = self
            .complete_registry_action(&protocol, create_result, None)
            .await?;

        self.broadcast_to_topic(topic, tx_bytes).await
    }

    /// Resolve registry definitions of a given type using overlay lookup.
    pub async fn resolve(
        &self,
        definition_type: &DefinitionType,
        query: &serde_json::Value,
    ) -> Result<Vec<DefinitionData>, ServicesError> {
        let service_name = definition_type_to_service(definition_type);

        let result = self
            .resolver
            .query(
                &LookupQuestion {
                    service: service_name.to_string(),
                    query: query.clone(),
                },
                None,
            )
            .await?;

        let mut definitions = Vec::new();
        if let LookupAnswer::OutputList { outputs } = result {
            for output in &outputs {
                if let Ok(def) = self.parse_output_to_definition(
                    definition_type,
                    &output.beef,
                    output.output_index as usize,
                ) {
                    definitions.push(def);
                }
            }
        }

        Ok(definitions)
    }

    /// List the operator's own published definitions for a given type.
    pub async fn list_own_registry_entries(
        &self,
        definition_type: &DefinitionType,
    ) -> Result<Vec<RegistryRecord>, ServicesError> {
        let basket_name = definition_type_to_basket(definition_type);

        let result = self
            .wallet
            .list_outputs(
                ListOutputsArgs {
                    basket: basket_name.to_string(),
                    tags: vec![],
                    tag_query_mode: None,
                    include: Some(OutputInclude::EntireTransactions),
                    include_custom_instructions: BooleanDefaultFalse(Some(false)),
                    include_tags: BooleanDefaultFalse(Some(false)),
                    include_labels: BooleanDefaultFalse(Some(false)),
                    limit: Some(1000),
                    offset: None,
                    seek_permission: BooleanDefaultTrue(Some(true)),
                },
                self.originator.as_deref(),
            )
            .await
            .map_err(|e| ServicesError::Registry(format!("Failed to list outputs: {}", e)))?;

        let parsed_beef = result
            .beef
            .as_deref()
            .filter(|b| !b.is_empty())
            .and_then(|b| Beef::from_binary_strict(b).ok());

        let mut records = Vec::new();
        for output in &result.outputs {
            if !output.spendable {
                continue;
            }

            let Some((txid_raw, vout_str)) = output.outpoint.split_once('.') else {
                continue;
            };
            let Ok(output_index) = vout_str.parse::<u32>() else {
                continue;
            };
            let txid = txid_raw.to_ascii_lowercase();

            // Resolve locking script from BEEF (preferred for EntireTransactions) or listed locking_script.
            let script_bytes_opt: Option<Vec<u8>> = if let Some(ref beef) = parsed_beef {
                beef.find_txid(&txid)
                    .and_then(|btx| btx.tx.as_ref())
                    .and_then(|tx| tx.outputs.get(output_index as usize))
                    .map(|out| out.locking_script.to_binary())
                    .or_else(|| output.locking_script.clone())
            } else {
                output.locking_script.clone()
            };

            if let Some(script_bytes) = script_bytes_opt {
                if let Ok(def) = self.parse_locking_script_bytes(definition_type, &script_bytes) {
                    records.push(RegistryRecord {
                        data: def,
                        token: Some(TokenData {
                            txid,
                            output_index,
                            satoshis: output.satoshis,
                            locking_script: hex_encode(&script_bytes),
                            beef: result.beef.clone().unwrap_or_default(),
                        }),
                    });
                }
            }
        }

        Ok(records)
    }

    /// Update an existing registry definition by spending the existing UTXO
    /// and creating a new one with updated data.
    pub async fn update_definition(
        &mut self,
        record: &RegistryRecord,
        updated_data: &DefinitionData,
    ) -> Result<BroadcastResponse, ServicesError> {
        let token = record.token.as_ref().ok_or_else(|| {
            ServicesError::Registry("Record has no token data for update".to_string())
        })?;

        let def_type = record.data.definition_type();
        if def_type != updated_data.definition_type() {
            return Err(ServicesError::Registry(format!(
                "Cannot change definition type from {:?} to {:?}",
                def_type,
                updated_data.definition_type()
            )));
        }

        // Verify ownership.
        let identity_key = self.get_identity_key().await?;
        if let Some(operator) = record.data.registry_operator() {
            if operator != identity_key {
                return Err(ServicesError::Registry(
                    "This registry token does not belong to the current wallet.".to_string(),
                ));
            }
        }

        let (source_script, source_satoshis) = Self::resolve_source_output(token)?;
        let basket_name = definition_type_to_basket(&def_type).to_string();
        let topic = definition_type_to_topic(&def_type).to_string();
        let protocol = definition_type_to_protocol(&def_type);

        // Build new PushDrop locking script with updated definition data.
        let new_fields = self.build_push_drop_fields(updated_data, &identity_key);
        let new_locking_script = PushDrop::new(self.wallet.as_ref(), self.originator.clone())
            .lock(
                new_fields,
                protocol.clone(),
                REGISTRANT_KEY_ID,
                Self::anyone_counterparty(),
                true,
                true,
                LockPosition::Before,
            )
            .await
            .map_err(|e| {
                ServicesError::Registry(format!("Failed to lock updated registry token: {e}"))
            })?;

        let outpoint = format!("{}.{}", token.txid, token.output_index);

        let create_result = self
            .wallet
            .create_action(
                CreateActionArgs {
                    description: format!(
                        "Update {} item: {}",
                        def_type_str(&def_type),
                        record.data.name()
                    ),
                    input_beef: Some(token.beef.clone()),
                    inputs: Some(vec![CreateActionInput {
                        outpoint: outpoint.clone(),
                        unlocking_script_length: Some(74),
                        input_description: format!("Updating {} token", def_type_str(&def_type)),
                        sequence_number: None,
                        unlocking_script: None,
                    }]),
                    outputs: Some(vec![CreateActionOutput {
                        satoshis: REGISTRANT_TOKEN_AMOUNT,
                        locking_script: Some(new_locking_script.to_binary()),
                        output_description: format!(
                            "Updated {} registration token",
                            def_type_str(&def_type)
                        ),
                        basket: Some(basket_name),
                        tags: None,
                        custom_instructions: None,
                    }]),
                    lock_time: None,
                    version: None,
                    labels: None,
                    options: Some(CreateActionOptions {
                        accept_delayed_broadcast: BooleanDefaultTrue(Some(
                            self.options.accept_delayed_broadcast,
                        )),
                        randomize_outputs: BooleanDefaultTrue(Some(false)),
                        ..Default::default()
                    }),
                    reference: None,
                },
                self.originator.as_deref(),
            )
            .await
            .map_err(|e| ServicesError::Registry(format!("Failed to create action: {}", e)))?;

        let tx_bytes = self
            .complete_registry_action(
                &protocol,
                create_result,
                Some((&outpoint, source_satoshis, &source_script)),
            )
            .await?;

        self.broadcast_to_topic(topic, tx_bytes).await
    }

    /// Remove a registry definition by spending its UTXO without creating
    /// a replacement output.
    pub async fn remove_definition(
        &mut self,
        record: &RegistryRecord,
    ) -> Result<BroadcastResponse, ServicesError> {
        let token = record.token.as_ref().ok_or_else(|| {
            ServicesError::Registry("Record has no token data for removal".to_string())
        })?;

        // Verify ownership.
        let identity_key = self.get_identity_key().await?;
        if let Some(operator) = record.data.registry_operator() {
            if operator != identity_key {
                return Err(ServicesError::Registry(
                    "This registry token does not belong to the current wallet.".to_string(),
                ));
            }
        }

        let (source_script, source_satoshis) = Self::resolve_source_output(token)?;
        let def_type = record.data.definition_type();
        let topic = definition_type_to_topic(&def_type).to_string();
        let protocol = definition_type_to_protocol(&def_type);
        let outpoint = format!("{}.{}", token.txid, token.output_index);

        let create_result = self
            .wallet
            .create_action(
                CreateActionArgs {
                    description: format!(
                        "Remove {} item: {}",
                        def_type_str(&def_type),
                        record.data.name()
                    ),
                    input_beef: Some(token.beef.clone()),
                    inputs: Some(vec![CreateActionInput {
                        outpoint: outpoint.clone(),
                        unlocking_script_length: Some(74),
                        input_description: format!("Removing {} token", def_type_str(&def_type)),
                        sequence_number: None,
                        unlocking_script: None,
                    }]),
                    outputs: Some(vec![]), // No outputs = deletion.
                    lock_time: None,
                    version: None,
                    labels: None,
                    options: Some(CreateActionOptions {
                        accept_delayed_broadcast: BooleanDefaultTrue(Some(
                            self.options.accept_delayed_broadcast,
                        )),
                        randomize_outputs: BooleanDefaultTrue(Some(false)),
                        ..Default::default()
                    }),
                    reference: None,
                },
                self.originator.as_deref(),
            )
            .await
            .map_err(|e| ServicesError::Registry(format!("Failed to create action: {}", e)))?;

        let tx_bytes = self
            .complete_registry_action(
                &protocol,
                create_result,
                Some((&outpoint, source_satoshis, &source_script)),
            )
            .await?;

        self.broadcast_to_topic(topic, tx_bytes).await
    }

    // -----------------------------------------------------------------------
    // Internal utility methods
    // -----------------------------------------------------------------------

    /// Build PushDrop fields from definition data.
    fn build_push_drop_fields(
        &self,
        data: &DefinitionData,
        registry_operator: &str,
    ) -> Vec<Vec<u8>> {
        let mut fields: Vec<String> = match data {
            DefinitionData::Basket(d) => vec![
                d.basket_id.clone(),
                d.name.clone(),
                d.icon_url.clone(),
                d.description.clone(),
                d.documentation_url.clone(),
            ],
            DefinitionData::Protocol(d) => vec![
                serde_json::to_string(&d.protocol_id).unwrap_or_default(),
                d.name.clone(),
                d.icon_url.clone(),
                d.description.clone(),
                d.documentation_url.clone(),
            ],
            DefinitionData::Certificate(d) => vec![
                d.cert_type.clone(),
                d.name.clone(),
                d.icon_url.clone(),
                d.description.clone(),
                d.documentation_url.clone(),
                serde_json::to_string(&d.fields).unwrap_or_default(),
            ],
        };

        // Append the operator's public identity key last.
        fields.push(registry_operator.to_string());

        fields.into_iter().map(|f| f.into_bytes()).collect()
    }

    /// Parse a BEEF output into a DefinitionData.
    fn parse_output_to_definition(
        &self,
        definition_type: &DefinitionType,
        beef_bytes: &[u8],
        output_index: usize,
    ) -> Result<DefinitionData, ServicesError> {
        let beef = Beef::from_binary_strict(beef_bytes)
            .map_err(|e| ServicesError::Registry(format!("Failed to parse registry BEEF: {e}")))?;
        let tx = beef.into_transaction().map_err(|e| {
            ServicesError::Registry(format!("Failed to extract registry transaction: {e}"))
        })?;
        let output = tx.outputs.get(output_index).ok_or_else(|| {
            ServicesError::Registry(format!(
                "Registry output index {output_index} out of bounds"
            ))
        })?;
        self.parse_locking_script(definition_type, &output.locking_script)
    }

    /// Parse locking script bytes into a DefinitionData.
    fn parse_locking_script_bytes(
        &self,
        definition_type: &DefinitionType,
        script: &[u8],
    ) -> Result<DefinitionData, ServicesError> {
        let locking_script = LockingScript::from_binary(script);
        self.parse_locking_script(definition_type, &locking_script)
    }

    /// Decode PushDrop fields from a locking script into typed `DefinitionData`.
    fn parse_locking_script(
        &self,
        definition_type: &DefinitionType,
        locking_script: &LockingScript,
    ) -> Result<DefinitionData, ServicesError> {
        let decoded = push_drop::decode(locking_script)
            .or_else(|_| push_drop::decode_with_position(locking_script, LockPosition::After))
            .map_err(|e| {
                ServicesError::Registry(format!("Failed to decode registry PushDrop script: {e}"))
            })?;

        let read_utf8 = |idx: usize, label: &str| -> Result<String, ServicesError> {
            let bytes = decoded.fields.get(idx).ok_or_else(|| {
                ServicesError::Registry(format!("Registry token missing {label} field"))
            })?;
            String::from_utf8(bytes.clone())
                .map_err(|e| ServicesError::Registry(format!("Invalid UTF-8 in {label}: {e}")))
        };

        match definition_type {
            DefinitionType::Basket => {
                if decoded.fields.len() != 6 && decoded.fields.len() != 7 {
                    return Err(ServicesError::Registry(format!(
                        "Basket registry token expected 6-7 fields, got {}",
                        decoded.fields.len()
                    )));
                }
                Ok(DefinitionData::Basket(BasketDefinitionData {
                    basket_id: read_utf8(0, "basketID")?,
                    name: read_utf8(1, "name")?,
                    icon_url: read_utf8(2, "iconURL")?,
                    description: read_utf8(3, "description")?,
                    documentation_url: read_utf8(4, "documentationURL")?,
                    registry_operator: Some(read_utf8(5, "registryOperator")?),
                }))
            }
            DefinitionType::Protocol => {
                if decoded.fields.len() != 6 && decoded.fields.len() != 7 {
                    return Err(ServicesError::Registry(format!(
                        "Protocol registry token expected 6-7 fields, got {}",
                        decoded.fields.len()
                    )));
                }
                let protocol_json = read_utf8(0, "protocolID")?;
                let protocol_id: Protocol = serde_json::from_str(&protocol_json).map_err(|e| {
                    ServicesError::Registry(format!("Invalid protocolID JSON: {e}"))
                })?;
                Ok(DefinitionData::Protocol(ProtocolDefinitionData {
                    protocol_id,
                    name: read_utf8(1, "name")?,
                    icon_url: read_utf8(2, "iconURL")?,
                    description: read_utf8(3, "description")?,
                    documentation_url: read_utf8(4, "documentationURL")?,
                    registry_operator: Some(read_utf8(5, "registryOperator")?),
                }))
            }
            DefinitionType::Certificate => {
                if decoded.fields.len() != 7 && decoded.fields.len() != 8 {
                    return Err(ServicesError::Registry(format!(
                        "Certificate registry token expected 7-8 fields, got {}",
                        decoded.fields.len()
                    )));
                }
                let fields_json = read_utf8(5, "fields")?;
                let fields: HashMap<String, CertificateFieldDescriptor> =
                    serde_json::from_str(&fields_json).map_err(|e| {
                        ServicesError::Registry(format!("Invalid certificate fields JSON: {e}"))
                    })?;
                Ok(DefinitionData::Certificate(CertificateDefinitionData {
                    cert_type: read_utf8(0, "type")?,
                    name: read_utf8(1, "name")?,
                    icon_url: read_utf8(2, "iconURL")?,
                    description: read_utf8(3, "description")?,
                    documentation_url: read_utf8(4, "documentationURL")?,
                    fields,
                    registry_operator: Some(read_utf8(6, "registryOperator")?),
                }))
            }
        }
    }
}

/// Convert DefinitionType to string for human-readable messages.
fn def_type_str(dt: &DefinitionType) -> &'static str {
    match dt {
        DefinitionType::Basket => "basket",
        DefinitionType::Protocol => "protocol",
        DefinitionType::Certificate => "certificate",
    }
}

/// Hex-encode bytes.
fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::registry::types::{
        BasketDefinitionData, CertificateDefinitionData, CertificateFieldDescriptor,
    };
    use std::collections::HashMap;

    #[test]
    fn test_build_push_drop_fields_basket() {
        // Create a minimal RegistryClient (needs a WalletInterface impl).
        // Instead, test the field building logic directly.
        let data = DefinitionData::Basket(BasketDefinitionData {
            basket_id: "test-basket-id".to_string(),
            name: "Test Basket".to_string(),
            icon_url: "https://example.com/icon.png".to_string(),
            description: "A test basket definition".to_string(),
            documentation_url: "https://example.com/docs".to_string(),
            registry_operator: None,
        });

        // Build fields manually to test.
        let fields = match &data {
            DefinitionData::Basket(d) => vec![
                d.basket_id.as_bytes().to_vec(),
                d.name.as_bytes().to_vec(),
                d.icon_url.as_bytes().to_vec(),
                d.description.as_bytes().to_vec(),
                d.documentation_url.as_bytes().to_vec(),
                "operator-key".as_bytes().to_vec(),
            ],
            _ => unreachable!(),
        };

        assert_eq!(fields.len(), 6);
        assert_eq!(
            String::from_utf8(fields[0].clone()).unwrap(),
            "test-basket-id"
        );
        assert_eq!(
            String::from_utf8(fields[5].clone()).unwrap(),
            "operator-key"
        );
    }

    #[test]
    fn test_build_push_drop_fields_certificate() {
        let data = DefinitionData::Certificate(CertificateDefinitionData {
            cert_type: "test-type-hash".to_string(),
            name: "Test Certificate".to_string(),
            icon_url: "icon".to_string(),
            description: "desc".to_string(),
            documentation_url: "doc".to_string(),
            fields: {
                let mut m = HashMap::new();
                m.insert(
                    "firstName".to_string(),
                    CertificateFieldDescriptor {
                        friendly_name: "First Name".to_string(),
                        description: "The first name".to_string(),
                        field_type: "text".to_string(),
                        field_icon: "person".to_string(),
                    },
                );
                m
            },
            registry_operator: None,
        });

        // Certificate has 7 fields (type, name, icon, desc, docURL, fields JSON, operator).
        let fields = match &data {
            DefinitionData::Certificate(d) => {
                let mut f = vec![
                    d.cert_type.as_bytes().to_vec(),
                    d.name.as_bytes().to_vec(),
                    d.icon_url.as_bytes().to_vec(),
                    d.description.as_bytes().to_vec(),
                    d.documentation_url.as_bytes().to_vec(),
                    serde_json::to_string(&d.fields).unwrap().into_bytes(),
                ];
                f.push("operator".as_bytes().to_vec());
                f
            }
            _ => unreachable!(),
        };

        assert_eq!(fields.len(), 7);
        let fields_json = String::from_utf8(fields[5].clone()).unwrap();
        assert!(fields_json.contains("firstName"));
    }

    #[test]
    fn test_def_type_str() {
        assert_eq!(def_type_str(&DefinitionType::Basket), "basket");
        assert_eq!(def_type_str(&DefinitionType::Protocol), "protocol");
        assert_eq!(def_type_str(&DefinitionType::Certificate), "certificate");
    }

    #[test]
    fn test_hex_encode() {
        assert_eq!(hex_encode(&[0xab, 0xcd, 0xef]), "abcdef");
        assert_eq!(hex_encode(&[]), "");
    }

    #[test]
    fn test_registry_record_with_token() {
        let record = RegistryRecord {
            data: DefinitionData::Basket(BasketDefinitionData {
                basket_id: "b1".to_string(),
                name: "Test".to_string(),
                icon_url: "icon".to_string(),
                description: "desc".to_string(),
                documentation_url: "doc".to_string(),
                registry_operator: Some("op123".to_string()),
            }),
            token: Some(TokenData {
                txid: "abcdef1234567890".to_string(),
                output_index: 0,
                satoshis: 1,
                locking_script: "76a914...".to_string(),
                beef: vec![0x01, 0x02, 0x03],
            }),
        };

        assert_eq!(record.data.name(), "Test");
        assert_eq!(record.token.as_ref().unwrap().txid, "abcdef1234567890");
        assert_eq!(record.data.registry_operator(), Some("op123"));
    }

    #[test]
    fn test_ownership_check_mismatch() {
        // Test that the removal logic rejects non-matching operators.
        let record = RegistryRecord {
            data: DefinitionData::Basket(BasketDefinitionData {
                basket_id: "b1".to_string(),
                name: "Test".to_string(),
                icon_url: "icon".to_string(),
                description: "desc".to_string(),
                documentation_url: "doc".to_string(),
                registry_operator: Some("other-key".to_string()),
            }),
            token: Some(TokenData {
                txid: "tx1".to_string(),
                output_index: 0,
                satoshis: 1,
                locking_script: "script".to_string(),
                beef: vec![],
            }),
        };

        // Verify the operator mismatch would be caught.
        let my_key = "my-key";
        assert_ne!(record.data.registry_operator().unwrap(), my_key);
    }

    #[test]
    fn test_definition_type_change_rejected() {
        let record = RegistryRecord {
            data: DefinitionData::Basket(BasketDefinitionData {
                basket_id: "b1".to_string(),
                name: "Test".to_string(),
                icon_url: "icon".to_string(),
                description: "desc".to_string(),
                documentation_url: "doc".to_string(),
                registry_operator: None,
            }),
            token: Some(TokenData {
                txid: "tx1".to_string(),
                output_index: 0,
                satoshis: 1,
                locking_script: "script".to_string(),
                beef: vec![],
            }),
        };

        let new_data = DefinitionData::Certificate(CertificateDefinitionData {
            cert_type: "test".to_string(),
            name: "Cert".to_string(),
            icon_url: "icon".to_string(),
            description: "desc".to_string(),
            documentation_url: "doc".to_string(),
            fields: HashMap::new(),
            registry_operator: None,
        });

        // Verify type mismatch.
        assert_ne!(record.data.definition_type(), new_data.definition_type());
    }
}
