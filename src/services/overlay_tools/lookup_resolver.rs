//! LookupResolver for querying overlay services via SLAP trackers.
//!
//! Translates the TS SDK LookupResolver.ts. Discovers competent hosts for a
//! given lookup service via SLAP tracker queries, caches results with TTL,
//! and tracks host reputation for intelligent ranking.

use futures_util::{stream::FuturesUnordered, StreamExt};
use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::RwLock;

use super::admin_token_template::{validate_overlay_host_url, OverlayAdminTokenTemplate};
use super::host_reputation::HostReputationTracker;
use super::types::{
    LookupAnswer, LookupOutputEntry, LookupQuestion, LookupResolverConfig, Network,
};
use crate::services::ServicesError;
use crate::transaction::beef::Beef;

/// Maximum wait time for SLAP tracker queries (ms).
const MAX_TRACKER_WAIT_TIME_MS: u64 = 5000;
/// Default request timeout (ms).
const DEFAULT_TIMEOUT_MS: u64 = 5000;
/// Maximum number of outputs accepted in a single binary lookup response.
const MAX_LOOKUP_OUTPUTS: usize = 100_000;
/// Maximum context byte length for a single lookup output entry (16 MiB).
const MAX_LOOKUP_CONTEXT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of overlay hosts queried at once.
///
/// Lookup is network-bound, so a fixed socket/request cap keeps fan-out and
/// remote load predictable across machines; CPU parallelism is not relevant.
/// Eight lets a broad federation finish in one wave without an excessive
/// per-query connection burst.
const MAX_CONCURRENT_HOST_QUERIES: usize = 8;

/// Cached host list entry with expiration.
#[derive(Debug, Clone)]
struct HostsCacheEntry {
    hosts: Vec<String>,
    expires_at: Instant,
}

/// Resolves lookup questions against overlay service hosts.
///
/// Discovers competent hosts via SLAP trackers, caches results,
/// and ranks hosts by reputation for reliable queries.
#[derive(Clone)]
pub struct LookupResolver {
    /// HTTP client (reused across requests).
    client: reqwest::Client,
    /// Network preset.
    network: Network,
    /// SLAP tracker URLs.
    slap_trackers: Vec<String>,
    /// Service-to-hosts overrides.
    host_overrides: HashMap<String, Vec<String>>,
    /// Additional hosts per service.
    additional_hosts: HashMap<String, Vec<String>>,
    /// Host reputation tracker.
    reputation: Arc<RwLock<HostReputationTracker>>,
    /// Hosts cache with TTL.
    hosts_cache: Arc<RwLock<HashMap<String, HostsCacheEntry>>>,
    /// Cache TTL duration.
    cache_ttl: std::time::Duration,
    /// Maximum cache entries.
    cache_max_entries: usize,
    /// Whether to allow plain HTTP (for local development).
    allow_http: bool,
}

impl LookupResolver {
    /// Create a new LookupResolver with the given configuration.
    pub fn new(config: LookupResolverConfig) -> Self {
        let slap_trackers = config
            .slap_trackers
            .unwrap_or_else(|| config.network.default_slap_trackers());
        let allow_http = config.network == Network::Local;
        let client = if allow_http {
            crate::http_client::build_http_client(crate::http_client::DEFAULT_REQUEST_TIMEOUT)
        } else {
            crate::http_client::build_public_http_client(
                crate::http_client::DEFAULT_REQUEST_TIMEOUT,
            )
        };

        LookupResolver {
            client,
            network: config.network,
            slap_trackers,
            host_overrides: config.host_overrides,
            additional_hosts: config.additional_hosts,
            reputation: Arc::new(RwLock::new(HostReputationTracker::new())),
            hosts_cache: Arc::new(RwLock::new(HashMap::new())),
            cache_ttl: std::time::Duration::from_millis(config.cache_ttl_ms),
            cache_max_entries: config.cache_max_entries,
            allow_http,
        }
    }

    /// Create a LookupResolver with default configuration for the given network.
    pub fn for_network(network: Network) -> Self {
        Self::new(LookupResolverConfig {
            network,
            ..Default::default()
        })
    }

    /// Query the overlay network for a lookup answer.
    ///
    /// Discovers competent hosts, queries them in reputation order,
    /// and aggregates results with deduplication.
    pub async fn query(
        &self,
        question: &LookupQuestion,
        timeout_ms: Option<u64>,
    ) -> Result<LookupAnswer, ServicesError> {
        let timeout = timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
        let mut competent_hosts = self.resolve_hosts(&question.service).await?;

        // Add additional hosts.
        if let Some(extra) = self.additional_hosts.get(&question.service) {
            for h in extra {
                if !competent_hosts.contains(h) {
                    competent_hosts.push(h.clone());
                }
            }
        }

        if competent_hosts.is_empty() {
            return Err(ServicesError::Overlay(format!(
                "No competent hosts found for lookup service: {}",
                question.service
            )));
        }

        // Rank hosts by reputation and filter out those in backoff.
        let now_ms = current_time_ms();
        let available_hosts = {
            let mut rep = self.reputation.write().await;
            let ranked = rep.rank_hosts(&competent_hosts, now_ms);
            let available: Vec<String> = ranked
                .into_iter()
                .filter(|rh| rh.backoff_until <= now_ms)
                .map(|rh| rh.host)
                .collect();
            available
        };

        if available_hosts.is_empty() {
            return Err(ServicesError::Overlay(format!(
                "All hosts for {} are temporarily unavailable due to backoff",
                question.service
            )));
        }

        let host_queries: Vec<_> = available_hosts
            .iter()
            .map(|host| self.lookup_host_with_tracking(host, question, timeout))
            .collect();
        collect_lookup_answers(&question.service, host_queries).await
    }

    /// Resolve competent hosts for a service.
    async fn resolve_hosts(&self, service: &str) -> Result<Vec<String>, ServicesError> {
        // SHIP and SLAP service queries go directly to the trackers: they ARE
        // the bootstrap oracles (TS `LookupResolver` resolves both against its
        // tracker set). Routing `ls_ship` through SLAP discovery instead asks
        // the network who hosts it — on mainnet that returns a single
        // third-party registration, and every SHIP host-discovery (so every
        // TopicBroadcaster submit) then lives or dies on that one stranger's
        // uptime. Observed live 2026-08-19: the sole discovered host answered
        // HTTP 500 and every broadcast failed with "All hosts failed for
        // lookup service: ls_ship" while all four trackers served `ls_ship`
        // correctly the whole time.
        if service == "ls_slap" || service == "ls_ship" {
            return Ok(if self.network == Network::Local {
                vec!["http://localhost:8080".to_string()]
            } else {
                self.slap_trackers.clone()
            });
        }

        // Check overrides.
        if let Some(overrides) = self.host_overrides.get(service) {
            return Ok(overrides.clone());
        }

        // Local mode goes directly to localhost.
        if self.network == Network::Local {
            return Ok(vec!["http://localhost:8080".to_string()]);
        }

        // Check cache.
        {
            let cache = self.hosts_cache.read().await;
            if let Some(entry) = cache.get(service) {
                if entry.expires_at > Instant::now() {
                    return Ok(entry.hosts.clone());
                }
            }
        }

        // Discover via SLAP trackers.
        let hosts = self.find_competent_hosts(service).await?;

        // Update cache.
        {
            let mut cache = self.hosts_cache.write().await;
            // Bounded cache with FIFO eviction.
            if !cache.contains_key(service) && cache.len() >= self.cache_max_entries {
                if let Some(oldest_key) = cache.keys().next().cloned() {
                    cache.remove(&oldest_key);
                }
            }
            cache.insert(
                service.to_string(),
                HostsCacheEntry {
                    hosts: hosts.clone(),
                    expires_at: Instant::now() + self.cache_ttl,
                },
            );
        }

        Ok(hosts)
    }

    /// Discover competent hosts for a service via SLAP trackers.
    async fn find_competent_hosts(&self, service: &str) -> Result<Vec<String>, ServicesError> {
        let query = LookupQuestion {
            service: "ls_slap".to_string(),
            query: serde_json::json!({ "service": service }),
        };

        let mut all_hosts = Vec::new();

        for tracker in &self.slap_trackers {
            match self
                .lookup_host_with_tracking(tracker, &query, MAX_TRACKER_WAIT_TIME_MS)
                .await
            {
                Ok(answer) => {
                    let hosts = self.extract_hosts_from_answer(&answer, service);
                    for h in hosts {
                        if !all_hosts.contains(&h) {
                            all_hosts.push(h);
                        }
                    }
                    if !all_hosts.is_empty() {
                        // Resolve as soon as we have hosts from any tracker.
                        return Ok(all_hosts);
                    }
                }
                Err(_) => continue,
            }
        }

        Ok(all_hosts)
    }

    /// Extract verified host domains from a SLAP tracker answer.
    fn extract_hosts_from_answer(&self, answer: &LookupAnswer, service: &str) -> Vec<String> {
        let mut hosts = Vec::new();
        if let LookupAnswer::OutputList { outputs } = answer {
            for output in outputs {
                if let Ok(parsed) = OverlayAdminTokenTemplate::decode_from_beef_verified(
                    &output.beef,
                    output.output_index as usize,
                    Some("SLAP"),
                    self.allow_http,
                ) {
                    if parsed.protocol == "SLAP"
                        && parsed.topic_or_service == service
                        && !parsed.domain.is_empty()
                    {
                        hosts.push(parsed.domain);
                    }
                }
            }
        }
        hosts
    }

    /// Perform a lookup request to a single host, tracking reputation.
    async fn lookup_host_with_tracking(
        &self,
        host: &str,
        question: &LookupQuestion,
        timeout_ms: u64,
    ) -> Result<LookupAnswer, ServicesError> {
        // Validate URL scheme and origin (rejects non-HTTPS / private hosts unless Local).
        let normalized_host = validate_overlay_host_url(host, self.allow_http)?;

        let url = format!("{normalized_host}/lookup");
        let started_at = Instant::now();

        let result = self
            .client
            .post(&url)
            .header("Content-Type", "application/json")
            .header("X-Aggregation", "yes")
            .timeout(std::time::Duration::from_millis(timeout_ms))
            .json(&serde_json::json!({
                "service": question.service,
                "query": question.query,
            }))
            .send()
            .await;

        let latency_ms = started_at.elapsed().as_millis() as f64;

        match result {
            Ok(response) => {
                let status = response.status();
                if !status.is_success() {
                    let code = status.as_u16();
                    // 4xx responses (except 408 Request Timeout and 429 Too Many Requests)
                    // are treated as neutral rather than host failures (TS LookupResolver parity).
                    let should_penalize = code == 408 || code == 429 || !(400..500).contains(&code);
                    if should_penalize {
                        let mut rep = self.reputation.write().await;
                        rep.record_failure(host, Some(&format!("HTTP {code}")));
                    }
                    return Err(ServicesError::Http(format!("Lookup failed: HTTP {status}")));
                }

                let content_type = response
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();

                let mime_essence = content_type
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();

                const MAX_LOOKUP_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

                let answer = if mime_essence == "application/octet-stream" {
                    let bytes =
                        crate::http_client::read_bounded_bytes(response, MAX_LOOKUP_RESPONSE_BYTES)
                            .await
                            .map_err(ServicesError::Http)?;
                    self.parse_binary_response(&bytes)?
                } else {
                    let bytes =
                        crate::http_client::read_bounded_bytes(response, MAX_LOOKUP_RESPONSE_BYTES)
                            .await
                            .map_err(ServicesError::Http)?;
                    serde_json::from_slice::<LookupAnswer>(&bytes)
                        .map_err(|e| ServicesError::Serialization(e.to_string()))?
                };

                // Record success for any well-formed LookupAnswer, including empty
                // OutputList and FreeformResult (do not penalize healthy hosts for
                // returning zero matching results or freeform payloads).
                {
                    let mut rep = self.reputation.write().await;
                    rep.record_success(host, latency_ms);
                }

                Ok(answer)
            }
            Err(e) => {
                let mut rep = self.reputation.write().await;
                rep.record_failure(host, Some(&e.to_string()));
                Err(ServicesError::Http(e.to_string()))
            }
        }
    }

    /// Parse a binary overlay response (`application/octet-stream`).
    ///
    /// Format: `varint(count) [32-byte txid, varint(outputIndex), varint(contextLen), context...]* [BEEF]`
    ///
    /// Extracts a per-entry AtomicBEEF (`beef.to_binary_atomic(&txid)`) for each
    /// outpoint so every `LookupOutputEntry` resolves to its own subject transaction
    /// rather than cloning the shared multi-transaction BEEF (TS `LookupResolver.ts:969-1005`).
    pub(crate) fn parse_binary_response(&self, data: &[u8]) -> Result<LookupAnswer, ServicesError> {
        let mut pos = 0;
        let n_outpoints_u64 = read_varint_u64(data, &mut pos)?;
        let n_outpoints = usize::try_from(n_outpoints_u64).map_err(|_| {
            ServicesError::Serialization("binary response: outpoint count overflow".to_string())
        })?;
        if n_outpoints > MAX_LOOKUP_OUTPUTS {
            return Err(ServicesError::Serialization(format!(
                "binary response: outpoint count {n_outpoints} exceeds maximum {MAX_LOOKUP_OUTPUTS}"
            )));
        }
        // Each outpoint requires at least 32 (txid) + 1 (outputIndex) + 1 (contextLen) = 34 bytes.
        let min_bytes = n_outpoints.checked_mul(34).ok_or_else(|| {
            ServicesError::Serialization("binary response: outpoint size overflow".to_string())
        })?;
        if min_bytes > data.len().saturating_sub(pos) {
            return Err(ServicesError::Serialization(
                "binary response: declared outpoint count exceeds remaining bytes".to_string(),
            ));
        }

        let mut outpoints = Vec::with_capacity(n_outpoints);
        for _ in 0..n_outpoints {
            if pos + 32 > data.len() {
                return Err(ServicesError::Serialization(
                    "binary response: truncated txid".to_string(),
                ));
            }
            let txid = hex_encode(&data[pos..pos + 32]);
            pos += 32;

            let output_index_u64 = read_varint_u64(data, &mut pos)?;
            let output_index = u32::try_from(output_index_u64).map_err(|_| {
                ServicesError::Serialization(
                    "binary response: output index exceeds u32::MAX".to_string(),
                )
            })?;

            let context_length_u64 = read_varint_u64(data, &mut pos)?;
            let context_length = usize::try_from(context_length_u64).map_err(|_| {
                ServicesError::Serialization("binary response: context length overflow".to_string())
            })?;
            if context_length > MAX_LOOKUP_CONTEXT_BYTES {
                return Err(ServicesError::Serialization(format!(
                    "binary response: context length {context_length} exceeds maximum"
                )));
            }
            let context = if context_length > 0 {
                if context_length > data.len().saturating_sub(pos) {
                    return Err(ServicesError::Serialization(
                        "binary response: truncated context".to_string(),
                    ));
                }
                let ctx = data[pos..pos + context_length].to_vec();
                pos += context_length;
                Some(ctx)
            } else {
                None
            };

            outpoints.push((txid, output_index, context));
        }

        if outpoints.is_empty() {
            return Ok(LookupAnswer::OutputList {
                outputs: Vec::new(),
            });
        }

        // Remaining data is the shared BEEF containing all referenced transactions.
        if pos >= data.len() {
            return Err(ServicesError::Serialization(
                "binary response: missing trailing BEEF payload".to_string(),
            ));
        }
        let beef_obj = Beef::from_binary(&mut std::io::Cursor::new(&data[pos..])).map_err(|e| {
            ServicesError::Serialization(format!("binary response: failed to parse BEEF: {e}"))
        })?;

        let mut beef_by_txid: HashMap<String, Vec<u8>> = HashMap::new();
        let mut outputs = Vec::with_capacity(outpoints.len());
        for (txid, output_index, context) in outpoints {
            let atomic_beef = if let Some(cached) = beef_by_txid.get(&txid) {
                cached.clone()
            } else {
                let bytes = beef_obj.to_binary_atomic(&txid).map_err(|e| {
                    ServicesError::Serialization(format!(
                        "binary response: txid {txid} missing or invalid in BEEF: {e}"
                    ))
                })?;
                beef_by_txid.insert(txid.clone(), bytes.clone());
                bytes
            };

            outputs.push(LookupOutputEntry {
                beef: atomic_beef,
                output_index,
                context,
            });
        }

        Ok(LookupAnswer::OutputList { outputs })
    }
}

/// Compute a canonical deduplication key `(subject_txid, output_index)` for a
/// lookup output entry so identical outpoints served with different BEEF ancestry
/// deduplicate cleanly. Falls back to raw BEEF hex if `beef` is not parseable BEEF.
fn output_dedup_key(output: &LookupOutputEntry) -> String {
    if let Ok(parsed) = Beef::from_binary(&mut std::io::Cursor::new(&output.beef)) {
        if let Some(txid) = parsed
            .atomic_txid
            .or_else(|| parsed.txs.last().map(|t| t.txid.clone()))
        {
            return format!("{}.{}", txid, output.output_index);
        }
    }
    format!("{}.{}", hex_encode(&output.beef), output.output_index)
}

/// Collect host answers while preserving best-effort aggregation semantics.
async fn collect_lookup_answers<I, F>(
    service: &str,
    host_queries: I,
) -> Result<LookupAnswer, ServicesError>
where
    I: IntoIterator<Item = F>,
    F: Future<Output = Result<LookupAnswer, ServicesError>>,
{
    let mut outputs_map: HashMap<String, LookupOutputEntry> = HashMap::new();
    let mut any_success = false;
    let mut remaining = host_queries.into_iter();
    let mut in_flight = FuturesUnordered::new();

    for _ in 0..MAX_CONCURRENT_HOST_QUERIES {
        let Some(host_query) = remaining.next() else {
            break;
        };
        in_flight.push(host_query);
    }

    while let Some(answer) = in_flight.next().await {
        match answer {
            Ok(LookupAnswer::OutputList { outputs }) => {
                any_success = true;
                for output in outputs {
                    let key = output_dedup_key(&output);
                    outputs_map.entry(key).or_insert(output);
                }
            }
            Ok(LookupAnswer::FreeformResult { result }) => {
                // Return freeform immediately.
                return Ok(LookupAnswer::FreeformResult { result });
            }
            Err(_) => {}
        }

        if let Some(host_query) = remaining.next() {
            in_flight.push(host_query);
        }
    }

    if !any_success && outputs_map.is_empty() {
        return Err(ServicesError::Overlay(format!(
            "All hosts failed for lookup service: {service}"
        )));
    }

    Ok(LookupAnswer::OutputList {
        outputs: outputs_map.into_values().collect(),
    })
}

/// Read a varint (`u64`) from a byte slice at the given position.
fn read_varint_u64(data: &[u8], pos: &mut usize) -> Result<u64, ServicesError> {
    if *pos >= data.len() {
        return Err(ServicesError::Serialization(
            "varint: unexpected end of data".to_string(),
        ));
    }
    let first = data[*pos];
    *pos += 1;
    match first {
        0..=0xfc => Ok(first as u64),
        0xfd => {
            if *pos + 2 > data.len() {
                return Err(ServicesError::Serialization(
                    "varint: truncated u16".to_string(),
                ));
            }
            let val = u16::from_le_bytes([data[*pos], data[*pos + 1]]) as u64;
            *pos += 2;
            Ok(val)
        }
        0xfe => {
            if *pos + 4 > data.len() {
                return Err(ServicesError::Serialization(
                    "varint: truncated u32".to_string(),
                ));
            }
            let val =
                u32::from_le_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]])
                    as u64;
            *pos += 4;
            Ok(val)
        }
        0xff => {
            if *pos + 8 > data.len() {
                return Err(ServicesError::Serialization(
                    "varint: truncated u64".to_string(),
                ));
            }
            let val = u64::from_le_bytes([
                data[*pos],
                data[*pos + 1],
                data[*pos + 2],
                data[*pos + 3],
                data[*pos + 4],
                data[*pos + 5],
                data[*pos + 6],
                data[*pos + 7],
            ]);
            *pos += 8;
            Ok(val)
        }
    }
}

/// Hex-encode bytes.
fn hex_encode(bytes: &[u8]) -> String {
    crate::primitives::utils::to_hex(bytes)
}

/// Get current time in milliseconds.
fn current_time_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    const TEST_SERVICE: &str = "ls_concurrent_test";
    const HOST_DELAY: Duration = Duration::from_millis(100);
    type SyntheticQuery =
        Pin<Box<dyn Future<Output = Result<LookupAnswer, ServicesError>> + Send + 'static>>;

    #[derive(Clone, Default)]
    struct InFlightProbe {
        current: Arc<AtomicUsize>,
        peak: Arc<AtomicUsize>,
        calls: Arc<AtomicUsize>,
    }

    impl InFlightProbe {
        fn enter(&self) -> InFlightGuard {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let current = self.current.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(current, Ordering::SeqCst);
            InFlightGuard {
                current: Arc::clone(&self.current),
            }
        }
    }

    struct InFlightGuard {
        current: Arc<AtomicUsize>,
    }

    impl Drop for InFlightGuard {
        fn drop(&mut self) {
            self.current.fetch_sub(1, Ordering::SeqCst);
        }
    }

    fn output(beef: &[u8], output_index: u32) -> LookupOutputEntry {
        LookupOutputEntry {
            beef: beef.to_vec(),
            output_index,
            context: None,
        }
    }

    fn output_answer(outputs: Vec<LookupOutputEntry>) -> Result<LookupAnswer, ServicesError> {
        Ok(LookupAnswer::OutputList { outputs })
    }

    fn synthetic_queries(
        results: Vec<Result<LookupAnswer, ServicesError>>,
        probe: &InFlightProbe,
    ) -> Vec<SyntheticQuery> {
        results
            .into_iter()
            .map(|result| {
                let probe = probe.clone();
                Box::pin(async move {
                    let _guard = probe.enter();
                    tokio::time::sleep(HOST_DELAY).await;
                    result
                }) as SyntheticQuery
            })
            .collect()
    }

    fn expect_outputs(answer: LookupAnswer) -> Vec<LookupOutputEntry> {
        match answer {
            LookupAnswer::OutputList { outputs } => outputs,
            LookupAnswer::FreeformResult { .. } => panic!("expected output-list"),
        }
    }

    #[test]
    fn test_read_varint_single_byte() {
        let data = [0x42];
        let mut pos = 0;
        assert_eq!(read_varint_u64(&data, &mut pos).unwrap(), 0x42);
        assert_eq!(pos, 1);
    }

    #[test]
    fn test_read_varint_two_byte() {
        let data = [0xfd, 0x00, 0x01];
        let mut pos = 0;
        assert_eq!(read_varint_u64(&data, &mut pos).unwrap(), 256);
        assert_eq!(pos, 3);
    }

    #[test]
    fn test_parse_binary_response_empty() {
        let resolver = LookupResolver::for_network(Network::Local);
        let data = [0x00]; // 0 outpoints, no beef
        let answer = resolver.parse_binary_response(&data).unwrap();
        match answer {
            LookupAnswer::OutputList { outputs } => assert!(outputs.is_empty()),
            _ => panic!("expected OutputList"),
        }
    }

    #[test]
    fn test_hex_encode() {
        assert_eq!(hex_encode(&[0xab, 0xcd, 0xef]), "abcdef");
    }

    #[test]
    fn test_default_config() {
        let config = LookupResolverConfig::default();
        assert_eq!(config.network, Network::Mainnet);
        assert_eq!(config.cache_ttl_ms, 300_000);
        assert_eq!(config.cache_max_entries, 128);
    }

    /// SHIP and SLAP both bootstrap at the trackers. Routing `ls_ship`
    /// through SLAP discovery makes every TopicBroadcaster submit depend on
    /// whatever single host happens to hold the network's `ls_ship`
    /// registration (observed live: one third-party host, answering 500).
    #[tokio::test]
    async fn ship_and_slap_resolve_to_the_trackers_not_slap_discovery() {
        let resolver = LookupResolver::new(LookupResolverConfig {
            network: Network::Mainnet,
            ..Default::default()
        });
        let trackers = Network::Mainnet.default_slap_trackers();
        for service in ["ls_ship", "ls_slap"] {
            let hosts = resolver.resolve_hosts(service).await.unwrap();
            assert_eq!(hosts, trackers, "{service} must resolve to the trackers");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn overlay_host_queries_complete_in_one_concurrent_wave() {
        let probe = InFlightProbe::default();
        let queries = synthetic_queries(
            (0..3)
                .map(|index| output_answer(vec![output(&[index], 0)]))
                .collect(),
            &probe,
        );
        let started = tokio::time::Instant::now();

        let outputs = expect_outputs(collect_lookup_answers(TEST_SERVICE, queries).await.unwrap());

        assert_eq!(started.elapsed(), HOST_DELAY);
        assert_eq!(outputs.len(), 3);
        assert_eq!(probe.calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn overlay_host_query_fanout_never_exceeds_the_cap() {
        let host_count = MAX_CONCURRENT_HOST_QUERIES + 2;
        let probe = InFlightProbe::default();
        let queries = synthetic_queries(
            (0..host_count)
                .map(|index| output_answer(vec![output(&[index as u8], 0)]))
                .collect(),
            &probe,
        );
        let started = tokio::time::Instant::now();

        let outputs = expect_outputs(collect_lookup_answers(TEST_SERVICE, queries).await.unwrap());

        let peak = probe.peak.load(Ordering::SeqCst);
        assert!(peak <= MAX_CONCURRENT_HOST_QUERIES);
        assert_eq!(peak, MAX_CONCURRENT_HOST_QUERIES);
        assert_eq!(probe.calls.load(Ordering::SeqCst), host_count);
        assert_eq!(outputs.len(), host_count);
        assert_eq!(started.elapsed(), HOST_DELAY * 2);
    }

    #[tokio::test(start_paused = true)]
    async fn partial_host_failure_keeps_successful_outputs() {
        let host_count = MAX_CONCURRENT_HOST_QUERIES + 2;
        let probe = InFlightProbe::default();
        let mut results: Vec<_> = (0..MAX_CONCURRENT_HOST_QUERIES)
            .map(|_| Err(ServicesError::Http("synthetic failure".to_string())))
            .collect();
        results.extend([
            output_answer(vec![output(&[1], 0)]),
            output_answer(vec![output(&[2], 1)]),
        ]);
        let queries = synthetic_queries(results, &probe);
        let started = tokio::time::Instant::now();

        let outputs = expect_outputs(collect_lookup_answers(TEST_SERVICE, queries).await.unwrap());

        assert_eq!(started.elapsed(), HOST_DELAY * 2);
        assert_eq!(probe.calls.load(Ordering::SeqCst), host_count);
        assert_eq!(outputs.len(), 2);
        assert!(outputs.iter().any(|entry| entry.beef == [1]));
        assert!(outputs.iter().any(|entry| entry.beef == [2]));
    }

    #[tokio::test(start_paused = true)]
    async fn total_host_failure_preserves_existing_error() {
        let host_count = MAX_CONCURRENT_HOST_QUERIES + 2;
        let probe = InFlightProbe::default();
        let queries = synthetic_queries(
            (0..host_count)
                .map(|_| Err(ServicesError::Http("synthetic failure".to_string())))
                .collect(),
            &probe,
        );
        let started = tokio::time::Instant::now();

        let error = collect_lookup_answers(TEST_SERVICE, queries)
            .await
            .unwrap_err();

        assert_eq!(started.elapsed(), HOST_DELAY * 2);
        assert_eq!(probe.calls.load(Ordering::SeqCst), host_count);
        assert!(matches!(
            error,
            ServicesError::Overlay(message)
                if message == format!("All hosts failed for lookup service: {TEST_SERVICE}")
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn duplicate_outputs_from_concurrent_hosts_are_merged_once() {
        let duplicate = output(&[0xaa, 0xbb], 7);
        let probe = InFlightProbe::default();
        let queries = synthetic_queries(
            vec![
                output_answer(vec![duplicate.clone()]),
                output_answer(vec![duplicate]),
            ],
            &probe,
        );
        let started = tokio::time::Instant::now();

        let outputs = expect_outputs(collect_lookup_answers(TEST_SERVICE, queries).await.unwrap());

        assert_eq!(started.elapsed(), HOST_DELAY);
        assert_eq!(outputs.len(), 1);
        assert_eq!(outputs[0].beef, [0xaa, 0xbb]);
        assert_eq!(outputs[0].output_index, 7);
    }
}
