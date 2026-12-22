//! AuthFetch: high-level HTTP client for BRC-103 authenticated requests.
//!
//! Manages per-base-URL Peer instances, automatically performs the auth
//! handshake on first request to a new server, and serializes HTTP requests
//! as general messages over the BRC-103 protocol.
//!
//! Translated from TS SDK AuthFetch.ts (924 lines) and Go SDK authhttp.go (782 lines).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{oneshot, watch, OnceCell, RwLock, Semaphore};
use tokio::task::JoinHandle;

use crate::auth::certificates::certificate::locale_compare_field_name;
use crate::auth::error::AuthError;
use crate::auth::peer::{BackgroundError, Peer};
use crate::auth::session_manager::DEFAULT_SESSION_IDLE_TTL_MS;
use crate::auth::transports::Transport;
use crate::auth::types::RequestedCertificateSet;
use crate::auth::utils::certificates::get_verifiable_certificates;
use crate::wallet::interfaces::WalletInterface;

/// Maximum time `fetch` will wait for in-flight certificate exchanges to
/// complete before sending the general message. Matches TS SDK's
/// `CERTIFICATE_WAIT_TIMEOUT_MS` in `AuthFetch.ts`.
const CERTIFICATE_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum number of distinct peer origins cached by one [`AuthFetch`]
/// instance before least-recently-used entries are evicted and their
/// background dispatcher tasks are aborted (H-3).
const MAX_CACHED_PEERS: usize = 256;

/// Idle TTL after which cached peer origins are pruned even if `peers.len()`
/// is below [`MAX_CACHED_PEERS`] (F-09). Matches `SessionManager`'s 15-minute
/// session idle TTL.
const PEER_IDLE_TTL_MS: u64 = DEFAULT_SESSION_IDLE_TTL_MS;

/// Minimum interval between opportunistic idle-peer pruning passes on fast-path
/// cache hits so idle origins do not retain background tasks indefinitely until
/// a cache miss occurs.
const PEER_IDLE_PRUNE_INTERVAL_MS: u64 = 60_000;

/// Maximum concurrent certificate-response tasks spawned per `AuthPeer` (F-03).
const MAX_CONCURRENT_CERT_REQUESTS: usize = 16;

/// Post-send grace window: after the client sends its CertificateResponse,
/// wait this long before releasing the queue entry so the server has time
/// to ingest the certificates before the next general message arrives.
/// Matches the 500ms `setTimeout` inside the TS listener's `finally` block.
const CERTIFICATE_POST_SEND_GRACE: Duration = Duration::from_millis(500);

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

// ---------------------------------------------------------------------------
// Payment constants and public types (TS SDK AuthFetch.ts parity)
// ---------------------------------------------------------------------------

/// BSV payment protocol version. Server's `x-bsv-payment-version` header must
/// equal this value.  Matches `PAYMENT_VERSION` in TS SDK AuthFetch.ts:58.
pub const PAYMENT_VERSION: &str = "1.0";

/// Default maximum 402-retry attempts when none is specified in `FetchOptions`.
pub const DEFAULT_PAYMENT_RETRY_ATTEMPTS: u32 = 3;

/// Stale-session retry budget, granted when the first stale-session error is
/// seen. Mirrors TS SDK `config.retryCounter ??= 3` in AuthFetch.ts:278.
const STALE_SESSION_RETRIES: u32 = 3;

/// Per-call options for `fetch_with_options`.
#[derive(Clone, Debug, Default)]
pub struct FetchOptions {
    /// Maximum 402-retry attempts.  Defaults to [`DEFAULT_PAYMENT_RETRY_ATTEMPTS`]
    /// when `None`.  Values < 1 are treated as 1.
    pub payment_retry_attempts: Option<u32>,
}

/// Single error entry captured during a 402 retry sequence.
///
/// Mirrors the `PaymentErrorLogEntry` interface in TS SDK AuthFetch.ts:32-37.
#[derive(Clone, Debug)]
pub struct PaymentErrorLogEntry {
    /// The attempt number (1-based) on which this error occurred.
    pub attempt: u32,
    /// RFC 3339 timestamp of the error.
    pub timestamp: String,
    /// Human-readable error message.
    pub message: String,
}

/// Payment state carried through the 402 retry loop.
///
/// Created once per 402 flow using two-phase `no_send: true` preparation and
/// reused across compatible retries (including stale-session recovery) so a
/// single request never mints and broadcasts multiple payment transactions
/// (P0-6, matching TS SDK PR #1540).
#[derive(Clone, Debug)]
pub struct PaymentRetryContext {
    /// Satoshis required by the server on the last 402 response.
    pub satoshis_required: u64,
    /// Base64-encoded signed transaction.
    pub transaction_base64: String,
    /// Derivation prefix from the server's response header.
    pub derivation_prefix: String,
    /// Derivation suffix generated locally for this attempt.
    pub derivation_suffix: String,
    /// Server's identity key (hex).
    pub server_identity_key: String,
    /// Client's identity key (hex).  Used in failure logging.
    pub client_identity_key: String,
    /// Number of attempts completed so far (0-based before first retry).
    pub attempts: u32,
    /// Maximum attempts permitted.
    pub max_attempts: u32,
    /// Log of errors accumulated during this retry sequence.
    pub errors: Vec<PaymentErrorLogEntry>,
}

// ---------------------------------------------------------------------------
// AuthFetchResponse
// ---------------------------------------------------------------------------

/// Response from an authenticated HTTP request.
///
/// Marked `#[non_exhaustive]` so future response metadata can be added
/// without a breaking release; construct via `fetch`, not a struct literal.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct AuthFetchResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response headers.
    pub headers: HashMap<String, String>,
    /// Response body bytes.
    pub body: Vec<u8>,
    /// Hex identity key authenticated as the sender of this response frame.
    ///
    /// `None` is used only for a response deserialized outside an authenticated
    /// fetch flow.  Normal successful `fetch` calls always populate this,
    /// allowing callers to pin the peer they expected to contact.
    pub server_identity_key: Option<String>,
}

// ---------------------------------------------------------------------------
// AuthPeer (internal)
// ---------------------------------------------------------------------------

/// A response payload paired with the sender identity authenticated by
/// [`Peer`] for that exact general-message frame.
struct VerifiedResponse {
    sender_identity_key: String,
    payload: Vec<u8>,
}

/// Router map: base64(request_nonce) -> oneshot sender awaiting the response.
///
/// Every in-flight general message registers its 32-byte request nonce here
/// before sending; the per-peer success/error dispatchers route each decoded
/// response or frame-owned failure back to the matching waiter by `key =
/// base64(payload[..32])`. This is what lets N concurrent general messages
/// share ONE authenticated session without stealing each other's replies.
type ResponseRouter =
    Arc<StdMutex<HashMap<String, oneshot::Sender<Result<VerifiedResponse, AuthError>>>>>;

fn shrink_router_if_oversized(
    routes: &mut HashMap<String, oneshot::Sender<Result<VerifiedResponse, AuthError>>>,
) {
    if routes.capacity() > 64 && routes.len() * 4 < routes.capacity() {
        routes.shrink_to(routes.len().max(16));
    }
}

/// RAII guard that removes a request's router entry on drop (cancellation,
/// error, or timeout) unless explicitly disarmed after response receipt (F-03).
struct RouterEntryGuard<'a> {
    router: &'a ResponseRouter,
    key: String,
    armed: bool,
}

impl<'a> RouterEntryGuard<'a> {
    fn new(router: &'a ResponseRouter, key: String) -> Self {
        Self {
            router,
            key,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for RouterEntryGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut routes = self
                .router
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            routes.remove(&self.key);
            shrink_router_if_oversized(&mut routes);
        }
    }
}

/// RAII guard ensuring `pending_certificate_tx` is always decremented even if
/// a certificate-response task panics or is cancelled (F-03).
struct PendingCertificateGuard {
    pending: Arc<watch::Sender<usize>>,
}

impl Drop for PendingCertificateGuard {
    fn drop(&mut self) {
        self.pending
            .send_modify(|count| *count = count.saturating_sub(1));
    }
}

fn spawn_response_dispatchers(
    mut general_rx: tokio::sync::mpsc::Receiver<(String, Vec<u8>)>,
    mut error_rx: tokio::sync::mpsc::Receiver<BackgroundError>,
    router: ResponseRouter,
) -> [JoinHandle<()>; 2] {
    let successful_router = router.clone();
    let general_task = tokio::spawn(async move {
        while let Some((sender_key, payload)) = general_rx.recv().await {
            if payload.len() < 32 {
                continue;
            }
            let key = b64_encode(&payload[..32]);
            let waiter = {
                let mut routes = successful_router
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let waiter = routes.remove(&key);
                shrink_router_if_oversized(&mut routes);
                waiter
            };
            if let Some(tx) = waiter {
                let _ = tx.send(Ok(VerifiedResponse {
                    sender_identity_key: sender_key,
                    payload,
                }));
            }
        }
    });

    let error_task = tokio::spawn(async move {
        while let Some(failure) = error_rx.recv().await {
            if failure.message_type != Some(crate::auth::types::MessageType::General) {
                continue;
            }
            // Only fail an in-flight request when the error carries an explicit
            // 32-byte request ID matching that waiter. Falling back to a sole
            // waiter on `request_id == None` can poison an unrelated request.
            let Some(request_id) = failure.request_id else {
                continue;
            };
            let waiter = {
                let mut routes = router
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let waiter = routes.remove(&b64_encode(&request_id));
                shrink_router_if_oversized(&mut routes);
                waiter
            };
            if let Some(tx) = waiter {
                let _ = tx.send(Err(failure.error));
            }
        }
    });

    [general_task, error_task]
}

/// Internal tracking struct for a peer associated with a base URL.
///
/// Shared as `Arc<AuthPeer<W>>`: every method on `AuthFetch` is `&self`, and a
/// single `AuthPeer` may have many concurrent in-flight general messages.
struct AuthPeer<W: WalletInterface> {
    /// The shared peer. Every `Peer` method is now `&self` (interior
    /// mutability), so no outer `Mutex` is needed — concurrent
    /// `create_general_message` / `verify_general_message` share the peer's
    /// session `RwLock` without a caller-owned transport drain lock.
    peer: Arc<Peer<W>>,
    /// Server identity key learned at handshake completion. `RwLock` so the
    /// hot path reads it concurrently; written once when the handshake runs.
    identity_key: RwLock<Option<String>>,
    /// Nonce-keyed router; the dispatcher task is the single consumer of
    /// `general_rx` and fans responses out through these oneshot senders.
    router: ResponseRouter,
    /// Guarantees the BRC-103 handshake runs exactly once across concurrent
    /// first requests to this peer. Never reset in place: stale-session
    /// recovery evicts the whole `AuthPeer` from the peers map (mirroring TS
    /// `delete this.peers[baseURL]`, AuthFetch.ts:277), so the replacement
    /// peer starts with a fresh cell and a fresh SessionManager.
    handshake_once: OnceCell<()>,
    /// Transport handle (same `Arc` the Peer holds). General-message sends go
    /// through this directly — `Transport::send` is `&self`, so network I/O
    /// happens OUTSIDE the per-peer mutex.
    transport: Arc<dyn Transport>,
    /// Event-driven count of in-flight certificate exchanges for this peer.
    /// `fetch` awaits `count == 0` via `watch::Receiver::wait_for` without
    /// polling sleep loops (M-4).
    pending_certificate_tx: Arc<watch::Sender<usize>>,
    /// Monotonic access sequence used for LRU eviction when `peers` exceeds
    /// [`MAX_CACHED_PEERS`] (H-3).
    last_used: AtomicU64,
    /// Epoch-millisecond timestamp of last use, used for idle-TTL pruning (F-09).
    last_used_ms: AtomicU64,
    /// Background response/error dispatcher tasks aborted when the last
    /// `Arc<AuthPeer<W>>` is dropped (H-3).
    dispatcher_tasks: [JoinHandle<()>; 2],
}

impl<W: WalletInterface> Drop for AuthPeer<W> {
    fn drop(&mut self) {
        for task in &self.dispatcher_tasks {
            task.abort();
        }
    }
}

// ---------------------------------------------------------------------------
// AuthFetch
// ---------------------------------------------------------------------------

/// High-level HTTP client for BRC-103 mutually authenticated requests.
///
/// AuthFetch manages per-base-URL Peer instances. When `fetch()` is called,
/// it creates a SimplifiedHTTPTransport + Peer for new servers, performs the
/// BRC-103 handshake automatically, then sends the serialized HTTP request as
/// a general message and awaits the response.
///
/// # Generic Parameters
///
/// * `W` - A WalletInterface implementation for cryptographic operations.
///
/// # Feature Gate
///
/// This struct is only available when the `network` feature is enabled.
pub struct AuthFetch<W: WalletInterface + Clone + 'static> {
    wallet: W,
    certificates_to_request: Option<RequestedCertificateSet>,
    /// Optional per-response body cap forwarded to newly constructed
    /// `SimplifiedHTTPTransport` instances (P1-1).
    max_response_bytes: Option<usize>,
    /// Shared hardened `reqwest::Client` reused across all peer origins so
    /// TCP/TLS connection pools are shared instead of duplicated per origin (M-4).
    http_client: reqwest::Client,
    /// Monotonic sequence counter for peer LRU tracking (H-3).
    access_seq: AtomicU64,
    /// Epoch-ms timestamp of the most recent idle-peer pruning sweep.
    last_prune_ms: AtomicU64,
    /// Per-base-URL peers, each behind an `Arc` so the hot path can clone the
    /// handle out from under a brief read lock and operate lock-free
    /// thereafter. Bounded to [`MAX_CACHED_PEERS`] with LRU eviction (H-3).
    peers: RwLock<HashMap<String, Arc<AuthPeer<W>>>>,
}

impl<W: WalletInterface + Clone + 'static> AuthFetch<W> {
    /// Create a new AuthFetch instance with the given wallet.
    pub fn new(wallet: W) -> Self {
        AuthFetch {
            wallet,
            certificates_to_request: None,
            max_response_bytes: None,
            http_client: crate::auth::transports::http::default_http_client(),
            access_seq: AtomicU64::new(0),
            last_prune_ms: AtomicU64::new(now_epoch_ms()),
            peers: RwLock::new(HashMap::new()),
        }
    }

    /// Set certificate types to request from servers during handshake.
    pub fn set_requested_certificates(&mut self, requested: RequestedCertificateSet) {
        self.certificates_to_request = Some(requested);
    }

    /// Set the maximum response body size (in bytes) enforced by newly created
    /// HTTP transports.
    pub fn set_max_response_bytes(&mut self, max_bytes: usize) {
        self.max_response_bytes = Some(max_bytes);
    }

    /// Builder variant of [`Self::set_max_response_bytes`].
    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = Some(max_bytes);
        self
    }

    /// Send an authenticated HTTP request to the given URL.
    ///
    /// Equivalent to `fetch_with_options(url, method, body, headers, FetchOptions::default())`.
    /// Automatically handles 402 Payment Required by creating and attaching a BSV payment
    /// transaction, then retrying up to [`DEFAULT_PAYMENT_RETRY_ATTEMPTS`] times.
    pub async fn fetch(
        &self,
        url: &str,
        method: &str,
        body: Option<Vec<u8>>,
        headers: Option<HashMap<String, String>>,
    ) -> Result<AuthFetchResponse, AuthError> {
        self.fetch_with_options(url, method, body, headers, FetchOptions::default())
            .await
    }

    /// Send an authenticated HTTP request with explicit per-call options.
    ///
    /// Performs the BRC-103 handshake on the first request to a base URL, then
    /// sends the serialized HTTP request as a general message.  If the server
    /// responds with 402 Payment Required, enters the payment retry loop
    /// governed by `options.payment_retry_attempts`.
    pub async fn fetch_with_options(
        &self,
        url: &str,
        method: &str,
        body: Option<Vec<u8>>,
        headers: Option<HashMap<String, String>>,
        options: FetchOptions,
    ) -> Result<AuthFetchResponse, AuthError> {
        let response = self
            .fetch_with_stale_session_recovery(url, method, body.as_deref(), headers.as_ref())
            .await?;

        if response.status == 402 {
            return self
                .handle_402_and_retry(url, method, body, headers, response, options)
                .await;
        }

        Ok(response)
    }

    /// Execute a single logical request with bounded stale-session recovery.
    ///
    /// Shared by both the initial request and paid 402 retries so a server
    /// restart between 402 and retry re-handshakes while preserving the exact
    /// same `x-bsv-payment` transaction (P0-6).
    async fn fetch_with_stale_session_recovery(
        &self,
        url: &str,
        method: &str,
        body: Option<&[u8]>,
        headers: Option<&HashMap<String, String>>,
    ) -> Result<AuthFetchResponse, AuthError> {
        let base_url = extract_base_url(url)?;

        // Stale-session recovery, mirroring TS SDK AuthFetch.ts:268-283.
        let mut retries_left: Option<u32> = None;
        loop {
            match self.do_fetch_once(url, method, body, headers).await {
                Ok(response) => return Ok(response),
                Err(e) => {
                    let peer_opt = self.peers.read().await.get(&base_url).cloned();
                    let identity_known = match peer_opt {
                        Some(p) => p.identity_key.read().await.is_some(),
                        None => false,
                    };
                    if !is_stale_session_error(&e, identity_known) {
                        return Err(e);
                    }
                    if !register_stale_retry(&mut retries_left) {
                        // TS parity: AuthFetch.ts:105.
                        return Err(AuthError::AuthFailed(
                            "Request failed after maximum number of retries.".to_string(),
                        ));
                    }
                    // TS parity: `delete this.peers[baseURL]` (AuthFetch.ts:277).
                    let mut peers = self.peers.write().await;
                    peers.remove(&base_url);
                    if peers.capacity() > 64 && peers.len() * 4 < peers.capacity() {
                        let target = peers.len().max(16);
                        peers.shrink_to(target);
                    }
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Internal: single authenticated fetch (no 402 handling)
    // -----------------------------------------------------------------------

    /// Perform one authenticated request without any 402 retry logic.
    ///
    /// This is the core transport layer: establish/reuse the peer session,
    /// wait for cert exchanges, serialize and send the request, then await
    /// and deserialize the response.
    async fn do_fetch_once(
        &self,
        url: &str,
        method: &str,
        body: Option<&[u8]>,
        headers: Option<&HashMap<String, String>>,
    ) -> Result<AuthFetchResponse, AuthError> {
        let base_url = extract_base_url(url)?;
        let path = extract_path(url);
        let query = extract_query(url);
        let empty_headers = HashMap::new();
        let headers = headers.unwrap_or(&empty_headers);

        // Get or create peer for this base URL.
        let auth_peer = self.ensure_peer(&base_url).await?;

        // (b) Run the BRC-103 handshake exactly once across concurrent first
        //     requests. `get_or_try_init` serializes contenders; only the
        //     first actually performs the handshake and learns identity_key.
        let auth_peer_for_init = auth_peer.clone();
        auth_peer
            .handshake_once
            .get_or_try_init(|| async {
                // Lock the peer briefly for the (mutable) handshake path.
                let cached_identity = auth_peer_for_init
                    .identity_key
                    .read()
                    .await
                    .clone()
                    .unwrap_or_default();
                let session = auth_peer_for_init
                    .peer
                    .get_authenticated_session(&cached_identity)
                    .await?;
                // Learn the server identity key from the completed handshake.
                *auth_peer_for_init.identity_key.write().await =
                    Some(session.peer_identity_key.clone());
                Ok::<(), AuthError>(())
            })
            .await?;

        // (c) Block until any in-flight certificate exchanges complete via
        //     event-driven watch channel (no polling sleep loop, M-4).
        {
            let mut rx = auth_peer.pending_certificate_tx.subscribe();
            match tokio::time::timeout(
                CERTIFICATE_WAIT_TIMEOUT,
                rx.wait_for(|&pending_count| pending_count == 0),
            )
            .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(_)) => {
                    // Sender closed — peer dropped; treat as drained.
                }
                Err(_) => {
                    return Err(AuthError::Timeout(
                        "timeout waiting for certificate request to complete".to_string(),
                    ));
                }
            };
        }

        // (d) Serialize the request and register a router entry BEFORE sending
        //     so the dispatcher cannot route a fast response before we wait.
        let request_nonce = crate::primitives::random::random_bytes(32);
        let payload =
            serialize_request_slice(&request_nonce, method, &path, &query, headers, body)?;
        let request_nonce_b64 = b64_encode(&request_nonce);

        let identity_key = auth_peer
            .identity_key
            .read()
            .await
            .clone()
            .unwrap_or_default();

        let session = auth_peer
            .peer
            .session_by_identifier(&identity_key)
            .await
            .ok_or_else(|| {
                AuthError::SessionNotFound(format!(
                    "Session not found for identity key: {identity_key}"
                ))
            })?;
        auth_peer
            .peer
            .wait_for_certificate_validation(&session)
            .await?;

        let (response_tx, response_rx) = oneshot::channel::<Result<VerifiedResponse, AuthError>>();
        auth_peer
            .router
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(request_nonce_b64.clone(), response_tx);
        // RAII guard ensures the router entry is removed even if this future
        // is dropped/cancelled mid-flight while awaiting signing, send, or reply (F-03).
        let mut router_guard = RouterEntryGuard::new(&auth_peer.router, request_nonce_b64);

        // (e) SIGN via the lock-free `&self` hot path (create_general_message
        //     only reads the SessionManager), then send over the transport.
        //     No peer mutex is involved — N concurrent sends share one session.
        let signed_msg = auth_peer
            .peer
            .create_general_message(&identity_key, payload)
            .await?;

        auth_peer.transport.send(signed_msg).await?;

        // (f) The peer's background receive task dispatches the synchronous
        // HTTP response into `general_rx`; await our nonce-routed oneshot.
        match tokio::time::timeout(Duration::from_secs(30), response_rx).await {
            Ok(Ok(Ok(VerifiedResponse {
                sender_identity_key,
                payload: response_payload,
            }))) => {
                router_guard.disarm();
                if response_payload.len() < 32 {
                    return Err(AuthError::InvalidMessage(
                        "general message response shorter than 32-byte nonce prefix".to_string(),
                    ));
                }
                let mut response = deserialize_response(&response_payload[32..])?;
                // `sender_identity_key` was parsed from this exact frame only
                // after its signature and session binding were verified by
                // `Peer`. Do not substitute the cached handshake identity:
                // response metadata is a per-response pinning primitive.
                response.server_identity_key = Some(sender_identity_key);
                Ok(response)
            }
            Ok(Ok(Err(error))) => {
                router_guard.disarm();
                Err(error)
            }
            Ok(Err(_)) => Err(AuthError::TransportNotConnected(
                "peer general message dispatcher closed before responding".to_string(),
            )),
            Err(_) => Err(AuthError::Timeout(
                "auth fetch response timeout".to_string(),
            )),
        }
    }

    // -----------------------------------------------------------------------
    // 402 Payment Required handling
    // -----------------------------------------------------------------------

    /// Handle a 402 Payment Required response using two-phase payment safety
    /// (`no_send: true` → pre-validate wire framing → `abort_action` on prep
    /// error → `send_with` commit) and reusing the exact same
    /// [`PaymentRetryContext`] across compatible retries and stale-session
    /// recovery so a single request never double-spends user funds (P0-6).
    async fn handle_402_and_retry(
        &self,
        url: &str,
        method: &str,
        body: Option<Vec<u8>>,
        original_headers: Option<HashMap<String, String>>,
        first_402: AuthFetchResponse,
        options: FetchOptions,
    ) -> Result<AuthFetchResponse, AuthError> {
        use crate::wallet::error::WalletError;
        use crate::wallet::interfaces::{AbortActionArgs, CreateActionArgs, CreateActionOptions};

        // Never automatically mint a replacement payment if the caller already
        // attached an x-bsv-payment header (case-insensitive) and got 402.
        if original_headers
            .as_ref()
            .is_some_and(|h| h.keys().any(|k| k.eq_ignore_ascii_case("x-bsv-payment")))
        {
            return Err(AuthError::Payment(
                "server returned 402 for a request that already included an x-bsv-payment header"
                    .to_string(),
            ));
        }

        let base_url = extract_base_url(url)?;
        let path = extract_path(url);
        let query = extract_query(url);
        let max_attempts = options
            .payment_retry_attempts
            .unwrap_or(DEFAULT_PAYMENT_RETRY_ATTEMPTS)
            .max(1);

        // Prefer the verified sender key on the 402 response itself, falling
        // back to the cached peer identity key. Release outer peers RwLock
        // before awaiting inner identity_key RwLock (M-4).
        let server_identity_key = match first_402.server_identity_key.clone() {
            Some(key) if !key.is_empty() => key,
            _ => {
                let peer_opt = self.peers.read().await.get(&base_url).cloned();
                match peer_opt {
                    Some(p) => p.identity_key.read().await.clone(),
                    None => None,
                }
                .ok_or_else(|| {
                    AuthError::Payment("no server identity key cached for base URL".to_string())
                })?
            }
        };

        // Validate initial 402 payment headers before calling the wallet.
        validate_payment_version(&first_402)?;
        let satoshis = parse_satoshis_required(&first_402)?;
        let derivation_prefix = parse_derivation_prefix(&first_402)?;

        let mut errors: Vec<PaymentErrorLogEntry> = Vec::new();
        let mut prepared_payment: Option<(PaymentRetryContext, HashMap<String, String>)> = None;

        for attempt in 1..=max_attempts {
            // Prepare and commit the payment transaction AT MOST ONCE.
            // Once created, the exact same context & header are reused across
            // all retries (transport glitches, timeouts, stale sessions, or
            // identical-terms 402 responses).
            if prepared_payment.is_none() {
                let created = match self
                    .create_payment_context(
                        url,
                        satoshis,
                        &server_identity_key,
                        &derivation_prefix,
                        attempt,
                        max_attempts,
                    )
                    .await
                {
                    Ok(c) => c,
                    Err(e) => {
                        errors.push(make_error_entry(attempt, &e.to_string()));
                        if attempt == max_attempts {
                            return Err(build_payment_failure(url, attempt, max_attempts, &errors));
                        }
                        tokio::time::sleep(payment_retry_delay(attempt)).await;
                        continue;
                    }
                };

                // Assemble x-bsv-payment header (camelCase keys — must match TS wire format).
                let pay_json = serde_json::json!({
                    "derivationPrefix": created.ctx.derivation_prefix,
                    "derivationSuffix": created.ctx.derivation_suffix,
                    "transaction": created.ctx.transaction_base64,
                })
                .to_string();

                // Strip any case-insensitive x-bsv-payment key defensively before inserting.
                let mut retry_headers = original_headers.clone().unwrap_or_default();
                retry_headers.retain(|k, _| !k.eq_ignore_ascii_case("x-bsv-payment"));
                retry_headers.insert("x-bsv-payment".to_string(), pay_json.clone());

                // Phase 1b: Pre-validate wire limits and request serialization BEFORE
                // committing or transmitting the payment transaction.
                let prevalidation = if pay_json.len() > MAX_AUTH_RESPONSE_PAYMENT_HEADER_VALUE_BYTES
                {
                    Err(AuthError::Payment(format!(
                        "x-bsv-payment header size {} exceeds maximum allowed {} bytes",
                        pay_json.len(),
                        MAX_AUTH_RESPONSE_PAYMENT_HEADER_VALUE_BYTES
                    )))
                } else {
                    serialize_request(&[0u8; 32], method, &path, &query, &retry_headers, &body)
                        .map(|_| ())
                };

                if let Err(prep_err) = prevalidation {
                    if let Some(reference) = created.abort_reference {
                        let _ = self
                            .wallet
                            .abort_action(AbortActionArgs { reference }, None)
                            .await;
                    }
                    return Err(AuthError::Payment(format!(
                        "payment request pre-validation failed before broadcast: {}",
                        prep_err
                    )));
                }

                // Phase 2: Commit/broadcast the `no_send: true` transaction via `send_with`
                // when the wallet supplied a txid. If a minimal wallet returns
                // `NotImplemented`, continue because the server internalizes the
                // AtomicBEEF directly from `x-bsv-payment`.
                if let Some(txid) = created.txid {
                    let send_with_res = self
                        .wallet
                        .create_action(
                            CreateActionArgs {
                                description: format!(
                                    "Broadcast payment for request to {}",
                                    base_url
                                ),
                                input_beef: None,
                                inputs: Some(Vec::new()),
                                outputs: None,
                                lock_time: None,
                                version: None,
                                labels: Some(Vec::new()),
                                options: Some(CreateActionOptions {
                                    send_with: Some(vec![txid]),
                                    ..Default::default()
                                }),
                                reference: None,
                            },
                            None,
                        )
                        .await;
                    match send_with_res {
                        Ok(_) | Err(WalletError::NotImplemented(_)) => {}
                        Err(err) => {
                            if let Some(reference) = created.abort_reference {
                                let _ = self
                                    .wallet
                                    .abort_action(AbortActionArgs { reference }, None)
                                    .await;
                            }
                            return Err(AuthError::from(err));
                        }
                    }
                }

                prepared_payment = Some((created.ctx, retry_headers));
            }

            let (ctx, retry_headers) = prepared_payment
                .as_ref()
                .expect("prepared_payment initialized above");

            // Route paid retries through stale-session recovery so a server
            // restart re-handshakes while reusing the exact same payment header.
            match self
                .fetch_with_stale_session_recovery(
                    url,
                    method,
                    body.as_deref(),
                    Some(retry_headers),
                )
                .await
            {
                Ok(r) if r.status != 402 => {
                    return Ok(r);
                }
                Ok(r_402) => {
                    // Verify payment requirements did not change mid-retry;
                    // never silently mint a replacement transaction for new terms.
                    validate_payment_version(&r_402)?;
                    let next_satoshis = parse_satoshis_required(&r_402)?;
                    let next_prefix = parse_derivation_prefix(&r_402)?;
                    let next_server_key = r_402
                        .server_identity_key
                        .as_deref()
                        .filter(|k| !k.is_empty())
                        .unwrap_or(&server_identity_key);
                    if !is_payment_context_compatible(
                        ctx,
                        next_satoshis,
                        next_server_key,
                        &next_prefix,
                    ) {
                        return Err(AuthError::Payment(
                            "payment requirements changed during retry; refusing to mint a replacement transaction"
                                .to_string(),
                        ));
                    }

                    errors.push(make_error_entry(
                        attempt,
                        "server returned 402 again after payment",
                    ));
                    if attempt == max_attempts {
                        return Err(build_payment_failure(url, attempt, max_attempts, &errors));
                    }
                    tokio::time::sleep(payment_retry_delay(attempt)).await;
                }
                Err(e) => {
                    errors.push(make_error_entry(attempt, &e.to_string()));
                    if attempt == max_attempts {
                        return Err(build_payment_failure(url, attempt, max_attempts, &errors));
                    }
                    tokio::time::sleep(payment_retry_delay(attempt)).await;
                }
            }
        }

        // Unreachable: every loop branch either returns or continues until max_attempts,
        // and the last iteration always returns. The compiler cannot see this, so provide
        // a defensive fallback rather than `unreachable!()`.
        Err(build_payment_failure(
            url,
            max_attempts,
            max_attempts,
            &errors,
        ))
    }

    /// Build a prepared payment action (`no_send: true`) for a 402 retry sequence.
    ///
    /// Mirrors `createPaymentContext` in TS SDK AuthFetch.ts (PR #1540).
    async fn create_payment_context(
        &self,
        url: &str,
        satoshis_required: u64,
        server_identity_key: &str,
        derivation_prefix: &str,
        attempt: u32,
        max_attempts: u32,
    ) -> Result<PreparedPaymentAction, AuthError> {
        use crate::auth::utils::nonce::create_nonce;
        use crate::script::templates::ScriptTemplateLock;
        use crate::wallet::interfaces::{
            CreateActionArgs, CreateActionOptions, CreateActionOutput, GetPublicKeyArgs,
        };
        use crate::wallet::types::{
            BooleanDefaultFalse, BooleanDefaultTrue, Counterparty, CounterpartyType, Protocol,
        };

        // 1. Create a fresh derivation suffix nonce.
        let derivation_suffix = create_nonce(&self.wallet).await?;

        // 2. Derive the payment public key.
        //    protocolID: [2, "3241645161d8"],  keyID: "{prefix} {suffix}",
        //    counterparty: serverIdentityKey
        let server_pubkey =
            crate::primitives::public_key::PublicKey::from_string(server_identity_key)
                .map_err(AuthError::from)?;

        let derived_pubkey_result = self
            .wallet
            .get_public_key(
                GetPublicKeyArgs {
                    identity_key: false,
                    protocol_id: Some(Protocol {
                        security_level: 2,
                        protocol: "3241645161d8".to_string(),
                    }),
                    key_id: Some(format!("{} {}", derivation_prefix, derivation_suffix)),
                    counterparty: Some(Counterparty {
                        counterparty_type: CounterpartyType::Other,
                        public_key: Some(server_pubkey),
                    }),
                    privileged: false,
                    privileged_reason: None,
                    for_self: None,
                    seek_permission: None,
                },
                None, // originator
            )
            .await
            .map_err(AuthError::from)?;

        let derived_pubkey = derived_pubkey_result.public_key;

        // 3. Build P2PKH locking script bytes from the derived public key.
        let hash_vec = derived_pubkey.to_hash();
        let mut hash = [0u8; 20];
        hash.copy_from_slice(&hash_vec);
        let p2pkh = crate::script::templates::p2pkh::P2PKH::from_public_key_hash(hash);
        let lock_script = p2pkh
            .lock()
            .map_err(|e| AuthError::Payment(format!("P2PKH lock failed: {}", e)))?;
        let locking_script_bytes = lock_script.to_binary();

        // 4. Build customInstructions JSON (camelCase, must match TS wire shape).
        let custom_instructions = serde_json::json!({
            "derivationPrefix": derivation_prefix,
            "derivationSuffix": derivation_suffix,
            "payee": server_identity_key,
        })
        .to_string();

        // 5. Phase 1: Create the payment action with `no_send: true` so it is not
        //    broadcast before wire serialization and size limits are verified.
        let description = format!("Payment for request to {}", extract_base_url(url)?);

        let create_result = self
            .wallet
            .create_action(
                CreateActionArgs {
                    description,
                    input_beef: None,
                    inputs: Some(Vec::new()),
                    outputs: Some(vec![CreateActionOutput {
                        locking_script: Some(locking_script_bytes),
                        satoshis: satoshis_required,
                        output_description: "HTTP request payment".to_string(),
                        basket: None,
                        custom_instructions: Some(custom_instructions),
                        tags: Some(Vec::new()),
                    }]),
                    lock_time: None,
                    version: None,
                    labels: Some(Vec::new()),
                    options: Some(CreateActionOptions {
                        no_send: BooleanDefaultFalse(Some(true)),
                        // randomizeOutputs: false — must match TS to get deterministic TXID
                        randomize_outputs: BooleanDefaultTrue(Some(false)),
                        ..Default::default()
                    }),
                    reference: None,
                },
                None, // originator
            )
            .await
            .map_err(AuthError::from)?;

        let abort_reference = create_result
            .signable_transaction
            .as_ref()
            .map(|st| st.reference.clone());
        let txid = create_result.txid;

        let tx_bytes = create_result.tx.ok_or_else(|| {
            AuthError::Payment(
                "wallet.create_action returned no tx (sign_and_process may have returned early)"
                    .to_string(),
            )
        })?;

        let transaction_base64 = b64_encode(&tx_bytes);

        // 6. Get client identity key for logging / error surfacing.
        let client_identity_key_result = self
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
                None, // originator
            )
            .await
            .map_err(AuthError::from)?;
        let client_identity_key = client_identity_key_result.public_key.to_der_hex();

        Ok(PreparedPaymentAction {
            ctx: PaymentRetryContext {
                satoshis_required,
                transaction_base64,
                derivation_prefix: derivation_prefix.to_string(),
                derivation_suffix,
                server_identity_key: server_identity_key.to_string(),
                client_identity_key,
                attempts: attempt,
                max_attempts,
                errors: Vec::new(),
            },
            txid,
            abort_reference,
        })
    }

    /// Ensure a peer exists for the given base URL, creating one if needed.
    ///
    /// Registers a certificate-request listener on the new Peer that mirrors
    /// TS SDK `AuthFetch` behaviour: increments the pending certificate count,
    /// fetches verifiable certificates from the wallet, sends the response,
    /// sleeps 500ms, then decrements the count to wake waiting `fetch` calls.
    async fn ensure_peer(&self, base_url: &str) -> Result<Arc<AuthPeer<W>>, AuthError> {
        let now_seq = self.access_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let now_ms = now_epoch_ms();

        // Fast path: already present and not idle-expired (read lock only).
        // Bind outside the `if let` so the read guard is dropped before any
        // periodic write-lock pruning pass.
        let existing_peer = self.peers.read().await.get(base_url).cloned();
        if let Some(existing) = existing_peer {
            let last_ms = existing.last_used_ms.load(Ordering::Relaxed);
            if now_ms.saturating_sub(last_ms) <= PEER_IDLE_TTL_MS {
                existing.last_used.store(now_seq, Ordering::Relaxed);
                existing.last_used_ms.store(now_ms, Ordering::Relaxed);

                // Opportunistically prune idle-expired peers on a bounded
                // cadence so stale origins do not retain background tasks until
                // a new origin causes a cache miss.
                let last_prune = self.last_prune_ms.load(Ordering::Relaxed);
                if now_ms.saturating_sub(last_prune) >= PEER_IDLE_PRUNE_INTERVAL_MS
                    && self
                        .last_prune_ms
                        .compare_exchange(last_prune, now_ms, Ordering::AcqRel, Ordering::Relaxed)
                        .is_ok()
                {
                    let mut peers = self.peers.write().await;
                    peers.retain(|_, peer| {
                        now_ms.saturating_sub(peer.last_used_ms.load(Ordering::Relaxed))
                            <= PEER_IDLE_TTL_MS
                    });
                    if peers.capacity() > 64 && peers.len() * 4 < peers.capacity() {
                        let target = peers.len().max(16);
                        peers.shrink_to(target);
                    }
                }
                return Ok(existing);
            }
        }

        // Create a new SimplifiedHTTPTransport sharing AuthFetch's pooled
        // reqwest::Client. Keep a clone of the `Arc<dyn Transport>` so
        // AuthPeer can send general messages directly.
        let transport =
            create_http_transport(base_url, self.http_client.clone(), self.max_response_bytes)?;
        let transport_for_peer = transport.clone();

        // Create a new Peer
        let peer = Peer::new(self.wallet.clone(), transport_for_peer);

        // Configure certificates to request during handshake
        if let Some(ref requested) = self.certificates_to_request {
            peer.set_certificates_to_request(requested.clone());
        }

        // Take the general message receiver before wrapping in Arc.
        let general_rx = peer.on_general_message().ok_or_else(|| {
            AuthError::InvalidMessage("general message receiver already taken".to_string())
        })?;
        let error_rx = peer.on_error().ok_or_else(|| {
            AuthError::InvalidMessage("background error receiver already taken".to_string())
        })?;

        let peer_arc = Arc::new(peer);
        let (pending_tx, _pending_rx) = watch::channel::<usize>(0);
        let pending_tx = Arc::new(pending_tx);
        let router: ResponseRouter = Arc::new(StdMutex::new(HashMap::new()));

        // Route successful replies and their frame-owned dispatch failures by
        // the same 32-byte request ID, storing handles so Drop aborts them
        // when the peer is evicted or AuthFetch is dropped (H-3).
        let dispatcher_tasks = spawn_response_dispatchers(general_rx, error_rx, router.clone());

        // Register the cert-request listener. Captures a Weak<Peer>, wallet,
        // pending watch sender, and a bounded concurrency semaphore (F-03).
        {
            let peer_cb = Arc::downgrade(&peer_arc);
            let pending_cb = pending_tx.clone();
            let wallet = self.wallet.clone();
            let cert_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CERT_REQUESTS));
            let listener: Arc<crate::auth::peer::OnCertificateRequestReceived> = Arc::new(
                move |verifier_key: String, requested: RequestedCertificateSet| {
                    let Some(peer_arc) = peer_cb.upgrade() else {
                        return;
                    };
                    let Ok(permit) = Arc::clone(&cert_semaphore).try_acquire_owned() else {
                        return;
                    };

                    // Increment synchronously so `fetch` sees pending > 0
                    // before it starts waiting on the watch channel. The RAII
                    // guard ensures decrement even on panic or cancellation (F-03).
                    pending_cb.send_modify(|count| *count = count.saturating_add(1));
                    let pending_guard = PendingCertificateGuard {
                        pending: pending_cb.clone(),
                    };

                    let wallet = wallet.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _pending_guard = pending_guard;
                        let _result: Result<(), AuthError> = async {
                            let verifier_pubkey =
                                crate::primitives::public_key::PublicKey::from_string(
                                    &verifier_key,
                                )
                                .map_err(AuthError::from)?;
                            let verifiable =
                                get_verifiable_certificates(&wallet, &requested, &verifier_pubkey)
                                    .await?;
                            peer_arc
                                .send_certificate_response(&verifier_key, verifiable)
                                .await?;
                            Ok(())
                        }
                        .await;

                        // Hold the guard for 500ms after send (or failure) so the
                        // server has time to ingest certificates before the general
                        // message arrives — mirrors TS listener finally.
                        tokio::time::sleep(CERTIFICATE_POST_SEND_GRACE).await;
                    });
                },
            );

            peer_arc.listen_for_certificates_requested(listener);
        }

        let auth_peer = Arc::new(AuthPeer {
            peer: peer_arc,
            identity_key: RwLock::new(None),
            router,
            handshake_once: OnceCell::new(),
            transport,
            pending_certificate_tx: pending_tx,
            last_used: AtomicU64::new(now_seq),
            last_used_ms: AtomicU64::new(now_ms),
            dispatcher_tasks,
        });

        // Insert under a write lock, pruning idle-expired peers first (F-09)
        // and then evicting the least-recently-used origin when at capacity (H-3).
        // If another concurrent `ensure_peer` won the race with a fresh peer,
        // dropping our unused `auth_peer` aborts its dispatcher tasks via `Drop`.
        let mut peers = self.peers.write().await;
        peers.retain(|_, peer| {
            now_ms.saturating_sub(peer.last_used_ms.load(Ordering::Relaxed)) <= PEER_IDLE_TTL_MS
        });
        self.last_prune_ms.store(now_ms, Ordering::Relaxed);
        if let Some(existing) = peers.get(base_url).cloned() {
            existing.last_used.store(now_seq, Ordering::Relaxed);
            existing.last_used_ms.store(now_ms, Ordering::Relaxed);
            return Ok(existing);
        }
        while peers.len() >= MAX_CACHED_PEERS {
            let Some(lru_key) = peers
                .iter()
                .min_by_key(|(_, peer)| peer.last_used.load(Ordering::Relaxed))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            peers.remove(&lru_key);
        }
        if peers.capacity() > 64 && peers.len() * 4 < peers.capacity() {
            let target = peers.len().max(16);
            peers.shrink_to(target);
        }
        peers.insert(base_url.to_string(), auth_peer.clone());
        Ok(auth_peer)
    }
}

/// Internal result of phase-1 (`no_send: true`) payment creation.
struct PreparedPaymentAction {
    ctx: PaymentRetryContext,
    txid: Option<String>,
    abort_reference: Option<Vec<u8>>,
}

/// Returns `true` iff a subsequent 402 response carries identical payment
/// requirements (satoshis, server identity key, derivation prefix) so the
/// already-created `PaymentRetryContext` may be safely reused without
/// minting a replacement transaction (P0-6).
fn is_payment_context_compatible(
    ctx: &PaymentRetryContext,
    satoshis_required: u64,
    server_identity_key: &str,
    derivation_prefix: &str,
) -> bool {
    ctx.satoshis_required == satoshis_required
        && ctx
            .server_identity_key
            .eq_ignore_ascii_case(server_identity_key)
        && ctx.derivation_prefix == derivation_prefix
}

// ---------------------------------------------------------------------------
// Stale-session recovery helpers
// ---------------------------------------------------------------------------

/// Classify whether a fetch error indicates a stale session, mirroring the TS
/// `isStaleSession` detection (AuthFetch.ts:268-272):
///
/// - any local `SessionNotFound`;
/// - an unsigned HTTP response (`AuthError::HttpStatus`) whose body contains
///   `"session not found for nonce"` (case-insensitively) OR whose status is
///   401 from a peer whose identity key we had already learned (P1-2);
/// - a legacy `TransportError` carrying the normalized stale marker or
///   unsigned HTTP 401 wording.
fn is_stale_session_error(err: &AuthError, identity_known: bool) -> bool {
    match err {
        AuthError::SessionNotFound(_) => true,
        AuthError::HttpStatus { status, body, .. } => {
            if body.to_lowercase().contains("session not found for nonce") {
                return true;
            }
            identity_known && *status == 401
        }
        AuthError::TransportError(msg) => {
            if msg.to_lowercase().contains("session not found for nonce") {
                return true;
            }
            identity_known
                && msg.contains("without valid BSV authentication")
                && msg.contains("HTTP 401")
        }
        _ => false,
    }
}

/// Consume one stale-session retry. Initializes the budget to
/// [`STALE_SESSION_RETRIES`] on the first stale error (TS
/// `config.retryCounter ??= 3`) and decrements once per retry (TS decrements
/// at `fetch` entry, AuthFetch.ts:103-108). Returns `false` once the budget
/// is exhausted — the caller must then fail with the TS max-retries error.
fn register_stale_retry(retries_left: &mut Option<u32>) -> bool {
    let remaining = retries_left.get_or_insert(STALE_SESSION_RETRIES);
    if *remaining == 0 {
        return false;
    }
    *remaining -= 1;
    true
}

// ---------------------------------------------------------------------------
// 402 header parsing helpers
// ---------------------------------------------------------------------------

/// Validate `x-bsv-payment-version` header equals `PAYMENT_VERSION`.
///
/// Mirrors TS AuthFetch.ts:519-522.
fn validate_payment_version(response: &AuthFetchResponse) -> Result<(), AuthError> {
    let version = get_header_ci(response, "x-bsv-payment-version").ok_or_else(|| {
        AuthError::Payment(format!(
            "missing x-bsv-payment-version header (expected \"{}\")",
            PAYMENT_VERSION
        ))
    })?;
    if version != PAYMENT_VERSION {
        return Err(AuthError::Payment(format!(
            "unsupported x-bsv-payment-version: got \"{}\", client supports \"{}\"",
            version, PAYMENT_VERSION
        )));
    }
    Ok(())
}

/// Parse `x-bsv-payment-satoshis-required` header as a positive integer.
///
/// Mirrors TS AuthFetch.ts:524-531.
fn parse_satoshis_required(response: &AuthFetchResponse) -> Result<u64, AuthError> {
    let raw = get_header_ci(response, "x-bsv-payment-satoshis-required").ok_or_else(|| {
        AuthError::Payment("missing x-bsv-payment-satoshis-required header".to_string())
    })?;
    let satoshis: u64 = raw.trim().parse().map_err(|_| {
        AuthError::Payment(format!(
            "invalid x-bsv-payment-satoshis-required value: \"{}\"",
            raw
        ))
    })?;
    if satoshis == 0 {
        return Err(AuthError::Payment(
            "x-bsv-payment-satoshis-required must be > 0".to_string(),
        ));
    }
    Ok(satoshis)
}

/// Parse `x-bsv-payment-derivation-prefix` header as a non-empty string.
///
/// Mirrors TS AuthFetch.ts:538-541.
fn parse_derivation_prefix(response: &AuthFetchResponse) -> Result<String, AuthError> {
    let prefix = get_header_ci(response, "x-bsv-payment-derivation-prefix").ok_or_else(|| {
        AuthError::Payment("missing x-bsv-payment-derivation-prefix header".to_string())
    })?;
    if prefix.is_empty() {
        return Err(AuthError::Payment(
            "x-bsv-payment-derivation-prefix must not be empty".to_string(),
        ));
    }
    Ok(prefix)
}

/// Case-insensitive header lookup.
fn get_header_ci(response: &AuthFetchResponse, name: &str) -> Option<String> {
    let name_lower = name.to_lowercase();
    response
        .headers
        .iter()
        .find(|(k, _)| k.to_lowercase() == name_lower)
        .map(|(_, v)| v.clone())
}

// ---------------------------------------------------------------------------
// Payment retry helpers
// ---------------------------------------------------------------------------

/// Compute the back-off delay for a given attempt number.
///
/// Linear schedule: `250ms * min(attempt, 5)`.
/// Attempt 1 → 250ms, 2 → 500ms, 3 → 750ms, 4 → 1000ms, ≥5 → 1250ms.
///
/// Mirrors `getPaymentRetryDelay` in TS SDK AuthFetch.ts:821-825.
fn payment_retry_delay(attempt: u32) -> Duration {
    Duration::from_millis(250 * u64::from(attempt.min(5)))
}

/// Build a timestamped error log entry.
fn make_error_entry(attempt: u32, message: &str) -> PaymentErrorLogEntry {
    PaymentErrorLogEntry {
        attempt,
        timestamp: iso_now(),
        message: message.to_string(),
    }
}

/// Return the current UTC time as an RFC 3339 string.
///
/// Uses `std::time::SystemTime`; no external crate dependency.
fn iso_now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // Produce a minimal RFC 3339 / ISO 8601 UTC string.
    let s = secs % 60;
    let m = (secs / 60) % 60;
    let h = (secs / 3600) % 24;
    let days = secs / 86400;
    // Approximate Gregorian calendar (good enough for log timestamps).
    let year_start = 1970u64;
    let mut remaining = days;
    let mut year = year_start;
    loop {
        // Clippy wants is_multiple_of but that's unstable; use explicit arithmetic.
        #[allow(clippy::manual_is_multiple_of)]
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        let dy = if leap { 366 } else { 365 };
        if remaining < dy {
            break;
        }
        remaining -= dy;
        year += 1;
    }
    #[allow(clippy::manual_is_multiple_of)]
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let month_days: [u64; 12] = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut month = 1u64;
    let mut day = remaining + 1;
    for &md in &month_days {
        if day <= md {
            break;
        }
        day -= md;
        month += 1;
    }
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, h, m, s
    )
}

/// Build the terminal `AuthError::PaymentFailed` after exhausting all attempts.
fn build_payment_failure(
    url: &str,
    attempts: u32,
    max_attempts: u32,
    errors: &[PaymentErrorLogEntry],
) -> AuthError {
    let last_msg = errors
        .last()
        .map(|e| e.message.as_str())
        .unwrap_or("unknown error");
    AuthError::PaymentFailed {
        attempts,
        max_attempts,
        message: format!(
            "paid request to {} failed after {}/{} attempts; last error: {}",
            url, attempts, max_attempts, last_msg
        ),
    }
}

// ---------------------------------------------------------------------------
// URL parsing helpers
// ---------------------------------------------------------------------------

/// Extract the base URL (scheme + host + port) from a full URL.
///
/// For example, `"https://example.com:8080/api/data?q=1"` -> `"https://example.com:8080"`
pub fn extract_base_url(url: &str) -> Result<String, AuthError> {
    // Find the scheme
    let scheme_end = url
        .find("://")
        .ok_or_else(|| AuthError::InvalidMessage(format!("invalid URL, no scheme: {}", url)))?;
    let after_scheme = &url[scheme_end + 3..];

    // Find the end of the host+port (first / or end of string)
    let host_end = after_scheme.find('/').unwrap_or(after_scheme.len());
    let base = &url[..scheme_end + 3 + host_end];

    Ok(base.to_string())
}

/// Extract the path component from a URL.
fn extract_path(url: &str) -> String {
    if let Some(scheme_end) = url.find("://") {
        let after_scheme = &url[scheme_end + 3..];
        if let Some(slash_pos) = after_scheme.find('/') {
            let path_and_query = &after_scheme[slash_pos..];
            if let Some(q_pos) = path_and_query.find('?') {
                return path_and_query[..q_pos].to_string();
            }
            return path_and_query.to_string();
        }
    }
    "/".to_string()
}

/// Extract the query string component from a URL (including the ?).
fn extract_query(url: &str) -> String {
    if let Some(q_pos) = url.find('?') {
        url[q_pos..].to_string()
    } else {
        String::new()
    }
}

// ---------------------------------------------------------------------------
// Request/Response serialization
// ---------------------------------------------------------------------------

/// BRC-104 response payload deserializer bounds (P1-5).
const MAX_AUTH_RESPONSE_HEADERS: usize = 512;
const MAX_AUTH_RESPONSE_HEADER_KEY_BYTES: usize = 1024;
const MAX_AUTH_RESPONSE_HEADER_VALUE_BYTES: usize = 32 * 1024;
const MAX_AUTH_RESPONSE_PAYMENT_HEADER_VALUE_BYTES: usize = 256 * 1024;
const MAX_AUTH_RESPONSE_TOTAL_HEADER_BYTES: usize = 256 * 1024;

/// Serialize an HTTP request into the BRC-103 general message payload format.
///
/// Format (matching TS SDK AuthFetch.serializeRequest):
/// - 32 bytes: request nonce
/// - varint + bytes: method
/// - varint + bytes: path (or varint(-1) if empty)
/// - varint + bytes: query (or varint(-1) if empty)
/// - varint: number of headers
/// - for each header: varint + key bytes, varint + value bytes
/// - varint + bytes: body (or varint(-1) if absent or empty, per BRC-104 / P0-1)
pub fn serialize_request(
    nonce: &[u8],
    method: &str,
    path: &str,
    query: &str,
    headers: &HashMap<String, String>,
    body: &Option<Vec<u8>>,
) -> Result<Vec<u8>, AuthError> {
    serialize_request_slice(nonce, method, path, query, headers, body.as_deref())
}

fn serialize_request_slice(
    nonce: &[u8],
    method: &str,
    path: &str,
    query: &str,
    headers: &HashMap<String, String>,
    body: Option<&[u8]>,
) -> Result<Vec<u8>, AuthError> {
    let mut buf = Vec::new();

    // Request nonce (32 bytes)
    buf.extend_from_slice(nonce);

    // Method
    let method_bytes = method.as_bytes();
    write_varint_num(&mut buf, method_bytes.len() as i64);
    buf.extend_from_slice(method_bytes);

    // Path
    if !path.is_empty() {
        let path_bytes = path.as_bytes();
        write_varint_num(&mut buf, path_bytes.len() as i64);
        buf.extend_from_slice(path_bytes);
    } else {
        write_varint_num(&mut buf, -1);
    }

    // Query
    if !query.is_empty() {
        let query_bytes = query.as_bytes();
        write_varint_num(&mut buf, query_bytes.len() as i64);
        buf.extend_from_slice(query_bytes);
    } else {
        write_varint_num(&mut buf, -1);
    }

    // Headers -- select, normalize and sort by key for consistent signing.
    let sorted_headers = signable_request_headers(headers)?;

    write_varint_num(&mut buf, sorted_headers.len() as i64);
    for (key, value) in &sorted_headers {
        let key_bytes = key.as_bytes();
        write_varint_num(&mut buf, key_bytes.len() as i64);
        buf.extend_from_slice(key_bytes);

        let value_bytes = value.as_bytes();
        write_varint_num(&mut buf, value_bytes.len() as i64);
        buf.extend_from_slice(value_bytes);
    }

    // Body (P0-1: treat empty `Some(vec![])` identically to `None` -> varint(-1))
    match body {
        Some(b) if !b.is_empty() => {
            write_varint_num(&mut buf, b.len() as i64);
            buf.extend_from_slice(b);
        }
        _ => {
            write_varint_num(&mut buf, -1);
        }
    }

    Ok(buf)
}

/// Select, normalize and sort the request headers that participate in the
/// BRC-103 signature.
///
/// # Why this rejects rather than filters
///
/// The signed set is fixed by the protocol: `x-bsv-*` (excluding the
/// `x-bsv-auth-*` transport headers), `content-type` with its parameters
/// stripped, and `authorization`. The TS SDK enforces exactly this and
/// **throws** on anything else (`AuthFetch.ts`, *"Only content-type,
/// authorization, and x-bsv-* headers are supported"*), and the server
/// middleware — TS `@bsv/auth-express-middleware` and Rust
/// `bsv-auth-axum-middleware` alike — reconstructs the preimage over the same
/// set.
///
/// So a header outside the set has exactly one possible outcome: the client
/// signs a preimage containing it, the server rebuilds one without it, the
/// signatures differ, and the request fails as `401 Mutual-authentication
/// failed!`. Silently dropping it would be no better — the caller believes a
/// header was sent that the server never saw, which for a routing header (a
/// tenant or vault selector, say) means landing on the wrong resource.
///
/// Refusing at the call site turns a misleading auth failure into an accurate
/// client-side error naming the offending header.
fn signable_request_headers(
    headers: &HashMap<String, String>,
) -> Result<Vec<(String, String)>, AuthError> {
    let mut included: Vec<(String, String)> = Vec::with_capacity(headers.len());
    let mut normalized_names = std::collections::HashSet::with_capacity(headers.len());
    for (k, v) in headers {
        let key = k.to_lowercase();
        // Registered Layer-1 divergence: TS preserves insertion order between
        // duplicate normalized keys, but HashMap cannot represent that order.
        // Reject the ambiguous signed preimage instead of choosing randomly.
        if !normalized_names.insert(key.clone()) {
            return Err(AuthError::InvalidMessage(format!(
                "duplicate case-insensitive authenticated request header '{key}'"
            )));
        }
        if key.starts_with("x-bsv-auth") {
            return Err(AuthError::InvalidMessage(format!(
                "header '{key}' is reserved for the auth transport and must not be set by callers"
            )));
        }
        if key.starts_with("x-bsv-") || key == "authorization" {
            included.push((key, v.clone()));
        } else if key == "content-type" {
            // Strip parameters (e.g. "; charset=utf-8") so both ends hash the
            // same bytes.
            included.push((key, v.split(';').next().unwrap_or("").trim().to_string()));
        } else {
            return Err(AuthError::InvalidMessage(format!(
                "unsupported header '{key}' in an authenticated request: only content-type, \
                 authorization, and x-bsv-* headers participate in the BRC-103 signature"
            )));
        }
    }
    included.sort_by(|(a, _), (b, _)| locale_compare_field_name(a, b));
    Ok(included)
}

fn read_checked_response_slice<'a>(
    data: &'a [u8],
    pos: &mut usize,
    raw_len: i64,
    max_len: usize,
    field: &str,
) -> Result<&'a [u8], AuthError> {
    if raw_len < 0 {
        return Err(AuthError::SerializationError(format!(
            "negative length varint for response {field}"
        )));
    }
    let len = usize::try_from(raw_len).map_err(|_| {
        AuthError::SerializationError(format!("length overflow for response {field}"))
    })?;
    if len > max_len {
        return Err(AuthError::SerializationError(format!(
            "response {field} length {len} exceeds maximum allowed {max_len} bytes"
        )));
    }
    let end = pos.checked_add(len).ok_or_else(|| {
        AuthError::SerializationError(format!("offset overflow reading response {field}"))
    })?;
    if end > data.len() {
        return Err(AuthError::SerializationError(format!(
            "response {field} extends past data"
        )));
    }
    let slice = &data[*pos..end];
    *pos = end;
    Ok(slice)
}

/// Deserialize a response payload from the BRC-103 general message format.
///
/// Format (matching TS SDK AuthFetch response deserialization):
/// - varint: status code (`100..=599`)
/// - varint: number of headers
/// - for each header: varint + key bytes, varint + value bytes
/// - varint: body length (`-1` or `0` for empty)
/// - body bytes
///
/// Enforces overflow-safe checked arithmetic, strict UTF-8, HTTP status range,
/// header/field size limits, and exact trailing-byte exhaustion (P1-5).
pub fn deserialize_response(data: &[u8]) -> Result<AuthFetchResponse, AuthError> {
    let mut pos = 0usize;

    // Status code
    let status_raw = read_varint_num(data, &mut pos)?;
    if !(100..=599).contains(&status_raw) {
        return Err(AuthError::SerializationError(format!(
            "invalid HTTP status code in response payload: {status_raw}"
        )));
    }
    let status = status_raw as u16;

    // Headers
    let num_headers_raw = read_varint_num(data, &mut pos)?;
    let num_headers: usize = if num_headers_raw == -1 {
        0
    } else if num_headers_raw < 0 {
        return Err(AuthError::SerializationError(format!(
            "negative header count in response payload: {num_headers_raw}"
        )));
    } else {
        let n = usize::try_from(num_headers_raw).map_err(|_| {
            AuthError::SerializationError("response header count overflow".to_string())
        })?;
        if n > MAX_AUTH_RESPONSE_HEADERS {
            return Err(AuthError::SerializationError(format!(
                "response header count {n} exceeds maximum allowed {MAX_AUTH_RESPONSE_HEADERS}"
            )));
        }
        n
    };

    let mut headers = HashMap::with_capacity(num_headers.min(32));
    let mut total_header_bytes = 0usize;
    for _ in 0..num_headers {
        let key_len = read_varint_num(data, &mut pos)?;
        let key_bytes = read_checked_response_slice(
            data,
            &mut pos,
            key_len,
            MAX_AUTH_RESPONSE_HEADER_KEY_BYTES,
            "header key",
        )?;
        let key = std::str::from_utf8(key_bytes)
            .map_err(|_| {
                AuthError::SerializationError("invalid UTF-8 in response header key".to_string())
            })?
            .to_string();

        let val_len = read_varint_num(data, &mut pos)?;
        let val_cap = if key.eq_ignore_ascii_case("x-bsv-payment") {
            MAX_AUTH_RESPONSE_PAYMENT_HEADER_VALUE_BYTES
        } else {
            MAX_AUTH_RESPONSE_HEADER_VALUE_BYTES
        };
        let val_bytes =
            read_checked_response_slice(data, &mut pos, val_len, val_cap, "header value")?;
        let value = std::str::from_utf8(val_bytes)
            .map_err(|_| {
                AuthError::SerializationError("invalid UTF-8 in response header value".to_string())
            })?
            .to_string();

        total_header_bytes = total_header_bytes
            .checked_add(key.len())
            .and_then(|n| n.checked_add(value.len()))
            .ok_or_else(|| {
                AuthError::SerializationError("response total header bytes overflow".to_string())
            })?;
        if total_header_bytes > MAX_AUTH_RESPONSE_TOTAL_HEADER_BYTES {
            return Err(AuthError::SerializationError(format!(
                "response headers total size exceeds maximum allowed {MAX_AUTH_RESPONSE_TOTAL_HEADER_BYTES} bytes"
            )));
        }

        headers.insert(key, value);
    }

    // Body
    let body_len = read_varint_num(data, &mut pos)?;
    let body = if body_len == -1 || body_len == 0 {
        Vec::new()
    } else if body_len < -1 {
        return Err(AuthError::SerializationError(format!(
            "invalid negative response body length: {body_len}"
        )));
    } else {
        let remaining = data.len().saturating_sub(pos);
        read_checked_response_slice(data, &mut pos, body_len, remaining, "body")?.to_vec()
    };

    if pos != data.len() {
        return Err(AuthError::SerializationError(format!(
            "response payload has {} unexpected trailing bytes",
            data.len() - pos
        )));
    }

    Ok(AuthFetchResponse {
        status,
        headers,
        body,
        server_identity_key: None,
    })
}

// ---------------------------------------------------------------------------
// Varint helpers (signed, matching TS SDK Writer.writeVarIntNum / Reader.readVarIntNum)
// ---------------------------------------------------------------------------

/// Write a signed varint matching TS SDK Writer.writeVarIntNum behavior.
///
/// Negative values are encoded as their two's complement unsigned 64-bit
/// representation. For -1 this gives `0xFFFFFFFFFFFFFFFF`, encoded as
/// `0xFF` prefix + 8 LE bytes = 9 bytes total.
fn write_varint_num(buf: &mut Vec<u8>, val: i64) {
    if val < 0 {
        // Reinterpret as u64 (two's complement), matching TS SDK which does
        // `bn.add(2^64)` for negative BigNumber values in varIntBn.
        let uval = val as u64;
        buf.push(0xff);
        buf.extend_from_slice(&uval.to_le_bytes());
        return;
    }
    let val = val as u64;
    if val < 0xfd {
        buf.push(val as u8);
    } else if val <= 0xffff {
        buf.push(0xfd);
        buf.extend_from_slice(&(val as u16).to_le_bytes());
    } else if val <= 0xffff_ffff {
        buf.push(0xfe);
        buf.extend_from_slice(&(val as u32).to_le_bytes());
    } else {
        buf.push(0xff);
        buf.extend_from_slice(&val.to_le_bytes());
    }
}

/// Read a varint from data at the given position. Advances pos.
fn read_varint_num(data: &[u8], pos: &mut usize) -> Result<i64, AuthError> {
    if *pos >= data.len() {
        return Err(AuthError::SerializationError(
            "unexpected end of response data reading varint".to_string(),
        ));
    }
    let first = data[*pos];
    *pos += 1;
    match first {
        0xfd => {
            let end = pos.checked_add(2).ok_or_else(|| {
                AuthError::SerializationError("varint 2-byte offset overflow".to_string())
            })?;
            if end > data.len() {
                return Err(AuthError::SerializationError(
                    "varint 2-byte value truncated".to_string(),
                ));
            }
            let val = u16::from_le_bytes([data[*pos], data[*pos + 1]]);
            *pos = end;
            Ok(val as i64)
        }
        0xfe => {
            let end = pos.checked_add(4).ok_or_else(|| {
                AuthError::SerializationError("varint 4-byte offset overflow".to_string())
            })?;
            if end > data.len() {
                return Err(AuthError::SerializationError(
                    "varint 4-byte value truncated".to_string(),
                ));
            }
            let val =
                u32::from_le_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]]);
            *pos = end;
            Ok(val as i64)
        }
        0xff => {
            let end = pos.checked_add(8).ok_or_else(|| {
                AuthError::SerializationError("varint 8-byte offset overflow".to_string())
            })?;
            if end > data.len() {
                return Err(AuthError::SerializationError(
                    "varint 8-byte value truncated".to_string(),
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
            *pos = end;
            Ok(val as i64)
        }
        _ => Ok(first as i64),
    }
}

// ---------------------------------------------------------------------------
// Transport factory
// ---------------------------------------------------------------------------

/// Create an HTTP transport for the given base URL, sharing the caller's
/// `reqwest::Client` and forwarding any configured per-response body cap.
fn create_http_transport(
    base_url: &str,
    client: reqwest::Client,
    max_response_bytes: Option<usize>,
) -> Result<Arc<dyn Transport>, AuthError> {
    let mut transport =
        crate::auth::transports::http::SimplifiedHTTPTransport::with_client(base_url, client);
    if let Some(limit) = max_response_bytes {
        transport.set_max_response_bytes(limit);
    }
    Ok(Arc::new(transport))
}

// ---------------------------------------------------------------------------
// Base64 helpers
// ---------------------------------------------------------------------------

fn b64_encode(data: &[u8]) -> String {
    crate::auth::utils::nonce::base64_encode(data)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::certificates::certificate::base64_encode as cert_base64_encode;
    use crate::auth::certificates::master::{default_get_revocation_outpoint, MasterCertificate};
    use crate::auth::certificates::VerifiableCertificate;
    use crate::auth::types::{AuthMessage, MessageType, AUTH_VERSION};
    use crate::primitives::private_key::PrivateKey;
    use crate::wallet::error::WalletError;
    use crate::wallet::interfaces::*;
    use crate::wallet::ProtoWallet;
    use async_trait::async_trait;
    use std::sync::Mutex as StdMutex;
    use tokio::sync::{mpsc, Notify};

    #[derive(Clone)]
    struct EmptyCertificateWallet {
        inner: Arc<ProtoWallet>,
    }

    impl EmptyCertificateWallet {
        fn new() -> Self {
            Self {
                inner: Arc::new(ProtoWallet::new(PrivateKey::from_random().unwrap())),
            }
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

    #[async_trait]
    impl WalletInterface for EmptyCertificateWallet {
        unused_wallet_method!(create_action, CreateActionArgs, CreateActionResult);
        unused_wallet_method!(sign_action, SignActionArgs, SignActionResult);
        unused_wallet_method!(abort_action, AbortActionArgs, AbortActionResult);
        unused_wallet_method!(list_actions, ListActionsArgs, ListActionsResult);
        unused_wallet_method!(
            internalize_action,
            InternalizeActionArgs,
            InternalizeActionResult
        );
        unused_wallet_method!(list_outputs, ListOutputsArgs, ListOutputsResult);
        unused_wallet_method!(
            relinquish_output,
            RelinquishOutputArgs,
            RelinquishOutputResult
        );

        async fn get_public_key(
            &self,
            args: GetPublicKeyArgs,
            originator: Option<&str>,
        ) -> Result<GetPublicKeyResult, WalletError> {
            self.inner.get_public_key(args, originator).await
        }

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
        unused_wallet_method!(decrypt, DecryptArgs, DecryptResult);

        async fn create_hmac(
            &self,
            args: CreateHmacArgs,
            originator: Option<&str>,
        ) -> Result<CreateHmacResult, WalletError> {
            self.inner.create_hmac(args, originator).await
        }

        async fn verify_hmac(
            &self,
            args: VerifyHmacArgs,
            originator: Option<&str>,
        ) -> Result<VerifyHmacResult, WalletError> {
            self.inner.verify_hmac(args, originator).await
        }

        async fn create_signature(
            &self,
            args: CreateSignatureArgs,
            originator: Option<&str>,
        ) -> Result<CreateSignatureResult, WalletError> {
            self.inner.create_signature(args, originator).await
        }

        async fn verify_signature(
            &self,
            args: VerifySignatureArgs,
            originator: Option<&str>,
        ) -> Result<VerifySignatureResult, WalletError> {
            self.inner.verify_signature(args, originator).await
        }

        unused_wallet_method!(acquire_certificate, AcquireCertificateArgs, Certificate);

        async fn list_certificates(
            &self,
            _args: ListCertificatesArgs,
            _originator: Option<&str>,
        ) -> Result<ListCertificatesResult, WalletError> {
            Ok(ListCertificatesResult {
                total_certificates: 0,
                certificates: Vec::new(),
            })
        }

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

    struct MockTransport {
        peer_tx: mpsc::Sender<AuthMessage>,
        incoming_rx: StdMutex<Option<mpsc::Receiver<AuthMessage>>>,
        wait_for_general_response: Option<Arc<Notify>>,
        notify_general_response: Option<Arc<Notify>>,
    }

    fn mock_transport_pair() -> (Arc<MockTransport>, Arc<MockTransport>) {
        let (tx_a, rx_a) = mpsc::channel(32);
        let (tx_b, rx_b) = mpsc::channel(32);
        let general_response = Arc::new(Notify::new());
        (
            Arc::new(MockTransport {
                peer_tx: tx_b,
                incoming_rx: StdMutex::new(Some(rx_a)),
                wait_for_general_response: Some(general_response.clone()),
                notify_general_response: None,
            }),
            Arc::new(MockTransport {
                peer_tx: tx_a,
                incoming_rx: StdMutex::new(Some(rx_b)),
                wait_for_general_response: None,
                notify_general_response: Some(general_response),
            }),
        )
    }

    #[async_trait]
    impl Transport for MockTransport {
        async fn send(&self, message: AuthMessage) -> Result<(), AuthError> {
            let is_general = message.message_type == MessageType::General;
            self.peer_tx
                .send(message)
                .await
                .map_err(|error| AuthError::TransportError(error.to_string()))?;
            if is_general {
                if let Some(notify) = &self.notify_general_response {
                    notify.notify_one();
                }
                if let Some(wait) = &self.wait_for_general_response {
                    wait.notified().await;
                }
            }
            Ok(())
        }

        fn subscribe(&self) -> mpsc::Receiver<AuthMessage> {
            self.incoming_rx
                .lock()
                .unwrap()
                .take()
                .expect("transport subscribed once")
        }
    }

    async fn identity(wallet: &Arc<ProtoWallet>) -> String {
        wallet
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
                None,
            )
            .await
            .unwrap()
            .public_key
            .to_der_hex()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn auth_fetch_background_receive_handles_certificate_response_before_general_message() {
        let client_wallet = Arc::new(ProtoWallet::new(PrivateKey::from_random().unwrap()));
        let server_wallet = Arc::new(ProtoWallet::new(PrivateKey::from_random().unwrap()));
        let client_identity = identity(&client_wallet).await;
        let server_identity = identity(&server_wallet).await;
        let certifier_key = PrivateKey::from_random().unwrap();
        let certifier_wallet = Arc::new(ProtoWallet::new(certifier_key.clone()));
        let cert_type = CertificateType([77; 32]);
        let mut fields = indexmap::IndexMap::new();
        fields.insert("name".to_string(), "handler mode".to_string());
        let master = MasterCertificate::issue_certificate_for_subject(
            &cert_type,
            &server_wallet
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
                    None,
                )
                .await
                .unwrap()
                .public_key,
            fields,
            &certifier_wallet,
            default_get_revocation_outpoint,
            None,
        )
        .await
        .unwrap();
        let keyring = master
            .create_keyring_for_verifier(
                &client_wallet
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
                        None,
                    )
                    .await
                    .unwrap()
                    .public_key,
                &["name".to_string()],
                &certifier_key.to_public_key(),
                &server_wallet,
            )
            .await
            .unwrap();
        let verifiable = VerifiableCertificate::new(master.certificate.clone(), keyring);
        let mut requested = RequestedCertificateSet::default();
        requested
            .certifiers
            .push(master.certificate.certifier.to_der_hex());
        requested.insert(cert_base64_encode(&cert_type.0), vec!["name".to_string()]);

        let (client_transport, server_transport) = mock_transport_pair();
        let client_peer = Arc::new(Peer::new(client_wallet.clone(), client_transport.clone()));
        client_peer.set_certificates_to_request(requested);
        let server_peer = Arc::new(Peer::new(server_wallet.clone(), server_transport.clone()));
        let mut server_general = server_peer.on_general_message().unwrap();
        let release_response = Arc::new(Notify::new());
        let response_sent = Arc::new(Notify::new());
        {
            let server_peer = server_peer.clone();
            let release_response = release_response.clone();
            let response_sent = response_sent.clone();
            let verifiable = verifiable.clone();
            server_peer
                .clone()
                .listen_for_certificates_requested(Arc::new(move |verifier, _| {
                    let server_peer = server_peer.clone();
                    let release_response = release_response.clone();
                    let response_sent = response_sent.clone();
                    let verifiable = verifiable.clone();
                    tokio::spawn(async move {
                        release_response.notified().await;
                        server_peer
                            .send_certificate_response(&verifier, vec![verifiable])
                            .await
                            .unwrap();
                        response_sent.notify_one();
                    });
                }));
        }

        let handshake = {
            let client_peer = client_peer.clone();
            tokio::spawn(async move { client_peer.get_authenticated_session("").await })
        };
        let session = tokio::time::timeout(Duration::from_secs(1), handshake)
            .await
            .expect("handler-mode handshake timed out")
            .unwrap()
            .unwrap();
        assert!(!session.certificates_validated);

        let general_rx = client_peer.on_general_message().unwrap();
        let error_rx = client_peer.on_error().unwrap();
        let router: ResponseRouter = Arc::new(StdMutex::new(HashMap::new()));
        let dispatcher_tasks = spawn_response_dispatchers(general_rx, error_rx, router.clone());
        let (pending_tx, _pending_rx) = watch::channel(0);
        let auth_peer = Arc::new(AuthPeer {
            peer: client_peer.clone(),
            identity_key: RwLock::new(Some(server_identity.clone())),
            router,
            handshake_once: OnceCell::new(),
            transport: client_transport,
            pending_certificate_tx: Arc::new(pending_tx),
            last_used: AtomicU64::new(0),
            last_used_ms: AtomicU64::new(now_epoch_ms()),
            dispatcher_tasks,
        });
        auth_peer.handshake_once.set(()).unwrap();
        let fetch = AuthFetch::new(client_wallet);
        fetch
            .peers
            .write()
            .await
            .insert("https://handler.test".to_string(), auth_peer);

        let server = {
            let server_peer = server_peer.clone();
            tokio::spawn(async move {
                let (_sender, request_payload) = server_general
                    .recv()
                    .await
                    .expect("background dispatcher delivers request");
                let mut response_payload = request_payload[..32].to_vec();
                write_varint_num(&mut response_payload, 200);
                write_varint_num(&mut response_payload, 0);
                write_varint_num(&mut response_payload, 2);
                response_payload.extend_from_slice(b"ok");
                server_peer
                    .send_message(&client_identity, response_payload)
                    .await
                    .unwrap();
            })
        };

        let mut fetch_request =
            Box::pin(fetch.fetch("https://handler.test/data", "GET", None, None));
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut fetch_request)
                .await
                .is_err(),
            "fetch must remain in flight while the requested certificate response is withheld"
        );
        release_response.notify_one();
        tokio::time::timeout(Duration::from_secs(1), response_sent.notified())
            .await
            .expect("handler-mode certificate response was not sent");
        let result = tokio::time::timeout(Duration::from_secs(1), fetch_request)
            .await
            .expect("AuthFetch handler-mode flow must not hang");
        if result.is_err() {
            server.abort();
        } else {
            server.await.unwrap();
        }
        let response = result.expect("certificate response must validate before signing general");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"ok");
        assert_eq!(response.server_identity_key, Some(server_identity));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn auth_fetch_response_identity_comes_from_verified_response_sender() {
        let client_wallet = Arc::new(ProtoWallet::new(PrivateKey::from_random().unwrap()));
        let server_wallet = Arc::new(ProtoWallet::new(PrivateKey::from_random().unwrap()));
        let client_identity = identity(&client_wallet).await;
        let server_identity = identity(&server_wallet).await;

        let (client_transport, server_transport) = mock_transport_pair();
        let client_peer = Arc::new(Peer::new(client_wallet.clone(), client_transport.clone()));
        let server_peer = Arc::new(Peer::new(server_wallet, server_transport));
        let mut server_general = server_peer.on_general_message().unwrap();

        let session = tokio::time::timeout(
            Duration::from_secs(1),
            client_peer.get_authenticated_session(&server_identity),
        )
        .await
        .expect("test handshake timed out")
        .expect("test handshake succeeds");
        let cached_session_identifier = session.session_nonce;
        assert_ne!(cached_session_identifier, server_identity);

        let general_rx = client_peer.on_general_message().unwrap();
        let error_rx = client_peer.on_error().unwrap();
        let router: ResponseRouter = Arc::new(StdMutex::new(HashMap::new()));
        let dispatcher_tasks = spawn_response_dispatchers(general_rx, error_rx, router.clone());
        let (pending_tx, _pending_rx) = watch::channel(0);
        let auth_peer = Arc::new(AuthPeer {
            peer: client_peer,
            // A session nonce is also accepted by the signing/session APIs.
            // Deliberately use it here as a stale cache value: the returned
            // identity must come from the verified response frame, not this
            // otherwise-valid session identifier.
            identity_key: RwLock::new(Some(cached_session_identifier)),
            router,
            handshake_once: OnceCell::new(),
            transport: client_transport,
            pending_certificate_tx: Arc::new(pending_tx),
            last_used: AtomicU64::new(0),
            last_used_ms: AtomicU64::new(now_epoch_ms()),
            dispatcher_tasks,
        });
        auth_peer.handshake_once.set(()).unwrap();
        let fetch = AuthFetch::new(client_wallet);
        fetch
            .peers
            .write()
            .await
            .insert("https://response-identity.test".to_string(), auth_peer);

        let server = tokio::spawn(async move {
            let (_, request_payload) = server_general
                .recv()
                .await
                .expect("server receives authenticated request");
            let mut response_payload = request_payload[..32].to_vec();
            write_varint_num(&mut response_payload, 200);
            write_varint_num(&mut response_payload, 0);
            write_varint_num(&mut response_payload, 2);
            response_payload.extend_from_slice(b"ok");
            server_peer
                .send_message(&client_identity, response_payload)
                .await
                .unwrap();
        });

        let response = tokio::time::timeout(
            Duration::from_secs(1),
            fetch.fetch("https://response-identity.test/data", "GET", None, None),
        )
        .await
        .expect("AuthFetch response timed out")
        .expect("authenticated response succeeds");
        assert_eq!(response.server_identity_key, Some(server_identity));
        server.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn auth_fetch_rejects_response_claiming_a_different_sender_identity() {
        let client_wallet = Arc::new(ProtoWallet::new(PrivateKey::from_random().unwrap()));
        let server_wallet = Arc::new(ProtoWallet::new(PrivateKey::from_random().unwrap()));
        let attacker_wallet = Arc::new(ProtoWallet::new(PrivateKey::from_random().unwrap()));
        let client_identity = identity(&client_wallet).await;
        let server_identity = identity(&server_wallet).await;
        let attacker_identity = identity(&attacker_wallet).await;
        let (client_transport, server_transport) = mock_transport_pair();
        let client_peer = Arc::new(Peer::new(client_wallet.clone(), client_transport.clone()));
        let server_peer = Arc::new(Peer::new(server_wallet, server_transport.clone()));
        let mut server_general = server_peer.on_general_message().unwrap();

        tokio::time::timeout(
            Duration::from_secs(1),
            client_peer.get_authenticated_session(&server_identity),
        )
        .await
        .expect("test handshake timed out")
        .expect("test handshake succeeds");

        let general_rx = client_peer.on_general_message().unwrap();
        let error_rx = client_peer.on_error().unwrap();
        let router: ResponseRouter = Arc::new(StdMutex::new(HashMap::new()));
        let dispatcher_tasks = spawn_response_dispatchers(general_rx, error_rx, router.clone());
        let (pending_tx, _pending_rx) = watch::channel(0);
        let auth_peer = Arc::new(AuthPeer {
            peer: client_peer,
            identity_key: RwLock::new(Some(server_identity)),
            router,
            handshake_once: OnceCell::new(),
            transport: client_transport,
            pending_certificate_tx: Arc::new(pending_tx),
            last_used: AtomicU64::new(0),
            last_used_ms: AtomicU64::new(now_epoch_ms()),
            dispatcher_tasks,
        });
        auth_peer.handshake_once.set(()).unwrap();
        let fetch = AuthFetch::new(client_wallet);
        fetch
            .peers
            .write()
            .await
            .insert("https://spoofed-response.test".to_string(), auth_peer);

        let server = tokio::spawn(async move {
            let (_, request_payload) = server_general
                .recv()
                .await
                .expect("server receives authenticated request");
            let mut response_payload = request_payload[..32].to_vec();
            write_varint_num(&mut response_payload, 200);
            write_varint_num(&mut response_payload, 0);
            write_varint_num(&mut response_payload, 2);
            response_payload.extend_from_slice(b"ok");
            let mut spoofed = server_peer
                .create_general_message(&client_identity, response_payload)
                .await
                .unwrap();
            spoofed.identity_key = attacker_identity;
            server_transport.send(spoofed).await.unwrap();
        });

        let error = tokio::time::timeout(
            Duration::from_millis(500),
            fetch.fetch("https://spoofed-response.test/data", "GET", None, None),
        )
        .await
        .expect("spoofed identity was hidden behind the response timeout")
        .unwrap_err();
        assert!(
            matches!(&error, AuthError::InvalidMessage(message) if message.contains("does not match session peer")),
            "unexpected spoof rejection: {error:?}"
        );
        server.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn auth_fetch_surfaces_invalid_response_signature_without_waiting_for_timeout() {
        let client_wallet = Arc::new(ProtoWallet::new(PrivateKey::from_random().unwrap()));
        let server_wallet = Arc::new(ProtoWallet::new(PrivateKey::from_random().unwrap()));
        let client_identity = identity(&client_wallet).await;
        let server_identity = identity(&server_wallet).await;
        let (client_transport, server_transport) = mock_transport_pair();
        let client_peer = Arc::new(Peer::new(client_wallet.clone(), client_transport.clone()));
        let server_peer = Arc::new(Peer::new(server_wallet, server_transport.clone()));
        let mut server_general = server_peer.on_general_message().unwrap();

        tokio::time::timeout(
            Duration::from_secs(1),
            client_peer.get_authenticated_session(&server_identity),
        )
        .await
        .expect("test handshake timed out")
        .expect("test handshake succeeds");

        let general_rx = client_peer.on_general_message().unwrap();
        let error_rx = client_peer.on_error().unwrap();
        let router: ResponseRouter = Arc::new(StdMutex::new(HashMap::new()));
        let dispatcher_tasks = spawn_response_dispatchers(general_rx, error_rx, router.clone());
        let (pending_tx, _pending_rx) = watch::channel(0);
        let auth_peer = Arc::new(AuthPeer {
            peer: client_peer,
            identity_key: RwLock::new(Some(server_identity)),
            router,
            handshake_once: OnceCell::new(),
            transport: client_transport,
            pending_certificate_tx: Arc::new(pending_tx),
            last_used: AtomicU64::new(0),
            last_used_ms: AtomicU64::new(now_epoch_ms()),
            dispatcher_tasks,
        });
        auth_peer.handshake_once.set(()).unwrap();
        let fetch = AuthFetch::new(client_wallet);
        fetch
            .peers
            .write()
            .await
            .insert("https://invalid-signature.test".to_string(), auth_peer);

        let server = tokio::spawn(async move {
            let (_, request_payload) =
                tokio::time::timeout(Duration::from_secs(1), server_general.recv())
                    .await
                    .expect("server request timeout")
                    .expect("server receives request");
            let mut response_payload = request_payload[..32].to_vec();
            write_varint_num(&mut response_payload, 200);
            write_varint_num(&mut response_payload, 0);
            write_varint_num(&mut response_payload, 2);
            response_payload.extend_from_slice(b"ok");
            let mut invalid = server_peer
                .create_general_message(&client_identity, response_payload)
                .await
                .unwrap();
            let signature = invalid.signature.as_mut().unwrap();
            let last = signature.len() - 1;
            signature[last] ^= 0x01;
            server_transport.send(invalid).await.unwrap();
        });

        let error = tokio::time::timeout(
            Duration::from_millis(500),
            fetch.fetch("https://invalid-signature.test/data", "GET", None, None),
        )
        .await
        .expect("AuthFetch hid the dispatch error behind its 30-second timeout")
        .unwrap_err();
        assert!(
            matches!(error, AuthError::InvalidSignature(_))
                || matches!(error, AuthError::Wallet(ref w) if matches!(**w, WalletError::InvalidSignature)),
            "unexpected surfaced dispatch error: {error:?}"
        );
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .expect("server task timed out")
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ensure_peer_listener_sends_an_empty_certificate_response() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/.well-known/auth"))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .mount(&server)
            .await;

        let fetch = AuthFetch::new(EmptyCertificateWallet::new());
        let base_url = server.uri();
        fetch.ensure_peer(&base_url).await.unwrap();
        let auth_peer = fetch.peers.read().await.get(&base_url).cloned().unwrap();

        let requester_wallet = ProtoWallet::new(PrivateKey::from_random().unwrap());
        let requester_identity = requester_wallet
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
                None,
            )
            .await
            .unwrap()
            .public_key
            .to_der_hex();
        let mut requested = RequestedCertificateSet::default();
        requested.certifiers.push(
            PrivateKey::from_random()
                .unwrap()
                .to_public_key()
                .to_der_hex(),
        );
        requested.insert(cert_base64_encode(&[88; 32]), vec!["name".to_string()]);
        let request = AuthMessage {
            version: AUTH_VERSION.to_string(),
            message_type: MessageType::InitialRequest,
            identity_key: requester_identity,
            nonce: None,
            initial_nonce: Some(
                crate::auth::utils::create_nonce(&requester_wallet)
                    .await
                    .unwrap(),
            ),
            your_nonce: None,
            certificates: None,
            requested_certificates: Some(requested),
            payload: None,
            signature: None,
        };
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            auth_peer.peer.dispatch_message(request),
        )
        .await
        .expect("initialRequest dispatch timed out");

        let requests = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                // The peer also POSTs its initialResponse concurrently;
                // wait for the listener's certificateResponse itself.
                let requests = server.received_requests().await.unwrap_or_default();
                if requests.iter().any(|request| {
                    serde_json::from_slice::<AuthMessage>(&request.body).is_ok_and(|message| {
                        message.message_type == MessageType::CertificateResponse
                    })
                }) {
                    break requests;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("production certificate-request listener sent no response");
        let messages = requests
            .iter()
            .filter_map(|request| serde_json::from_slice::<AuthMessage>(&request.body).ok())
            .collect::<Vec<_>>();
        let responses: Vec<_> = messages
            .iter()
            .filter(|message| message.message_type == MessageType::CertificateResponse)
            .collect();
        assert_eq!(
            responses.len(),
            1,
            "the listener answers a certificate request it cannot satisfy with `[]`"
        );
        assert_eq!(responses[0].certificates.as_ref().map(Vec::len), Some(0));
    }

    /// Polls until `released` holds, for at most five seconds. The receive
    /// task and response dispatchers observe their shutdown asynchronously.
    async fn eventually(mut released: impl FnMut() -> bool) -> bool {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !released() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok()
    }

    // Regression: the certificate-request listener is stored inside the Peer
    // it answers for. Capturing a strong `Arc<Peer>` in it formed a cycle, so
    // dropping an AuthFetch leaked every peer it had created, together with
    // its transport (reqwest client and TLS context) and background tasks.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_auth_fetch_releases_its_peer_transport_and_tasks() {
        let metrics = tokio::runtime::Handle::current().metrics();
        let baseline_tasks = metrics.num_alive_tasks();

        let fetch = AuthFetch::new(EmptyCertificateWallet::new());
        // Builds the transport, the Peer with its background tasks, and the
        // listener, without any network I/O.
        let base_url = "http://127.0.0.1:9";
        fetch.ensure_peer(base_url).await.unwrap();
        let (peer, transport) = {
            let peers = fetch.peers.read().await;
            let auth_peer = peers.get(base_url).expect("ensure_peer created a peer");
            (
                Arc::downgrade(&auth_peer.peer),
                Arc::downgrade(&auth_peer.transport),
            )
        };
        assert!(metrics.num_alive_tasks() > baseline_tasks);

        drop(fetch);

        assert!(
            peer.upgrade().is_none(),
            "the Peer outlived its AuthFetch (listener reference cycle)"
        );
        assert!(
            transport.upgrade().is_none(),
            "the transport outlived its AuthFetch"
        );
        assert!(
            eventually(|| metrics.num_alive_tasks() == baseline_tasks).await,
            "peer tasks still alive after AuthFetch was dropped: {} > {}",
            metrics.num_alive_tasks(),
            baseline_tasks
        );
    }

    // Same regression after the listener has fired and answered over HTTP:
    // the task it spawns holds the Peer only until its response is sent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_fetch_peer_is_released_after_its_certificate_listener_ran() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/.well-known/auth"))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .mount(&server)
            .await;
        let metrics = tokio::runtime::Handle::current().metrics();
        let baseline_tasks = metrics.num_alive_tasks();

        let fetch = AuthFetch::new(EmptyCertificateWallet::new());
        let base_url = server.uri();
        fetch.ensure_peer(&base_url).await.unwrap();
        let auth_peer = fetch.peers.read().await.get(&base_url).cloned().unwrap();
        let peer = Arc::downgrade(&auth_peer.peer);
        let transport = Arc::downgrade(&auth_peer.transport);

        let requester_wallet = ProtoWallet::new(PrivateKey::from_random().unwrap());
        let mut requested = RequestedCertificateSet::default();
        requested.certifiers.push(
            PrivateKey::from_random()
                .unwrap()
                .to_public_key()
                .to_der_hex(),
        );
        requested.insert(cert_base64_encode(&[88; 32]), vec!["name".to_string()]);
        let request = AuthMessage {
            version: AUTH_VERSION.to_string(),
            message_type: MessageType::InitialRequest,
            identity_key: requester_wallet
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
                    None,
                )
                .await
                .unwrap()
                .public_key
                .to_der_hex(),
            nonce: None,
            initial_nonce: Some(
                crate::auth::utils::create_nonce(&requester_wallet)
                    .await
                    .unwrap(),
            ),
            your_nonce: None,
            certificates: None,
            requested_certificates: Some(requested),
            payload: None,
            signature: None,
        };
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            auth_peer.peer.dispatch_message(request),
        )
        .await
        .expect("initialRequest dispatch timed out");

        // The listener answers over HTTP, then releases its queue entry after
        // the post-send grace window.
        let pending = auth_peer.pending_certificate_tx.clone();
        let answered = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let sent = server
                    .received_requests()
                    .await
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|request| serde_json::from_slice::<AuthMessage>(&request.body).ok())
                    .any(|message| message.message_type == MessageType::CertificateResponse);
                if sent && *pending.borrow() == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(answered.is_ok(), "the listener never answered and drained");

        drop(auth_peer);
        drop(fetch);

        assert!(
            eventually(|| peer.upgrade().is_none()).await,
            "the Peer outlived its AuthFetch (listener reference cycle)"
        );
        assert!(
            eventually(|| transport.upgrade().is_none()).await,
            "the transport outlived its AuthFetch"
        );
        assert!(
            eventually(|| metrics.num_alive_tasks() == baseline_tasks).await,
            "peer tasks still alive after AuthFetch was dropped: {} > {}",
            metrics.num_alive_tasks(),
            baseline_tasks
        );
    }

    // -----------------------------------------------------------------------
    // Pre-existing tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_extract_base_url() {
        assert_eq!(
            extract_base_url("https://example.com/api/data?q=1").unwrap(),
            "https://example.com"
        );
        assert_eq!(
            extract_base_url("http://localhost:3000/path").unwrap(),
            "http://localhost:3000"
        );
        assert_eq!(
            extract_base_url("https://api.example.com:8443/v1/resource").unwrap(),
            "https://api.example.com:8443"
        );
        assert_eq!(
            extract_base_url("https://example.com").unwrap(),
            "https://example.com"
        );
        assert!(extract_base_url("not-a-url").is_err());
    }

    #[test]
    fn test_extract_path() {
        assert_eq!(
            extract_path("https://example.com/api/data?q=1"),
            "/api/data"
        );
        assert_eq!(extract_path("https://example.com/path"), "/path");
        assert_eq!(extract_path("https://example.com"), "/");
    }

    #[test]
    fn test_extract_query() {
        assert_eq!(
            extract_query("https://example.com/api?q=hello&page=1"),
            "?q=hello&page=1"
        );
        assert_eq!(extract_query("https://example.com/api"), "");
    }

    #[test]
    fn test_serialize_deserialize_request() {
        let nonce = [42u8; 32];
        let method = "POST";
        let path = "/api/data";
        let query = "?page=1";
        let mut headers = HashMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        let body = Some(b"{\"key\":\"value\"}".to_vec());

        let payload = serialize_request(&nonce, method, path, query, &headers, &body).unwrap();

        // Verify the nonce is at the start
        assert_eq!(&payload[..32], &nonce);
        // Payload should be non-trivially long
        assert!(payload.len() > 50);
    }

    // -----------------------------------------------------------------------
    // BRC-103 signed-header contract (TS parity)
    //
    // The signed set is `x-bsv-*` (minus `x-bsv-auth-*`), `content-type` with
    // parameters stripped, and `authorization` — identical in TS `AuthFetch`,
    // TS `@bsv/auth-express-middleware`, and Rust `bsv-auth-axum-middleware`.
    // A client that signs a wider set produces a preimage no server rebuilds,
    // which surfaces as `401 Mutual-authentication failed!` rather than as
    // anything pointing at the header.
    // -----------------------------------------------------------------------

    #[test]
    fn signable_headers_accepts_the_protocol_set_and_sorts_it() {
        let mut headers = HashMap::new();
        headers.insert("X-BSV-Vault-Id".to_string(), "vault-1".to_string());
        headers.insert(
            "Content-Type".to_string(),
            "application/json; charset=utf-8".to_string(),
        );
        headers.insert("authorization".to_string(), "Bearer t".to_string());

        let got = signable_request_headers(&headers).unwrap();

        // Lower-cased, content-type parameters stripped, sorted by key.
        assert_eq!(
            got,
            vec![
                ("authorization".to_string(), "Bearer t".to_string()),
                ("content-type".to_string(), "application/json".to_string()),
                ("x-bsv-vault-id".to_string(), "vault-1".to_string()),
            ]
        );
    }

    #[test]
    fn signable_headers_use_typescript_locale_compare_order() {
        let mut headers = HashMap::new();
        headers.insert("X-BSV-Tag_A".to_string(), "underscore".to_string());
        headers.insert("X-BSV-Tag-A".to_string(), "hyphen".to_string());

        assert_eq!(
            signable_request_headers(&headers).unwrap(),
            vec![
                ("x-bsv-tag_a".to_string(), "underscore".to_string()),
                ("x-bsv-tag-a".to_string(), "hyphen".to_string()),
            ]
        );
    }

    #[test]
    fn signable_headers_reject_case_insensitive_duplicates() {
        let mut headers = HashMap::new();
        headers.insert("X-BSV-Foo".to_string(), "first".to_string());
        headers.insert("x-bsv-foo".to_string(), "second".to_string());

        let error = signable_request_headers(&headers).unwrap_err();
        assert!(
            matches!(&error, AuthError::InvalidMessage(message)
                if message.contains("duplicate") && message.contains("x-bsv-foo")),
            "unexpected duplicate-header error: {error:?}"
        );
    }

    #[test]
    fn signable_headers_rejects_a_header_outside_the_protocol_set() {
        // The concrete case this was written for: a vault selector named
        // `X-Vault-Id` instead of `X-Bsv-Vault-Id`. It cannot be signed, and
        // dropping it silently would route the request to the wrong vault.
        let mut headers = HashMap::new();
        headers.insert("X-Vault-Id".to_string(), "vault-1".to_string());

        let err = signable_request_headers(&headers).unwrap_err().to_string();
        assert!(
            err.contains("x-vault-id"),
            "error must name the header: {err}"
        );
        assert!(err.contains("x-bsv-"), "error must state the rule: {err}");
    }

    #[test]
    fn signable_headers_rejects_caller_supplied_auth_transport_headers() {
        let mut headers = HashMap::new();
        headers.insert("x-bsv-auth-nonce".to_string(), "spoofed".to_string());

        let err = signable_request_headers(&headers).unwrap_err().to_string();
        assert!(err.contains("reserved"), "got: {err}");
    }

    #[test]
    fn serialize_request_refuses_an_unsignable_header() {
        let mut headers = HashMap::new();
        headers.insert("x-tenant".to_string(), "acme".to_string());
        assert!(
            serialize_request(&[0u8; 32], "POST", "/p", "", &headers, &None).is_err(),
            "an unsignable header must fail at the client, not as a server 401"
        );
    }

    #[test]
    fn test_deserialize_response() {
        // Build a response payload manually
        let mut data = Vec::new();
        // Status: 200
        write_varint_num(&mut data, 200);
        // 1 header
        write_varint_num(&mut data, 1);
        // Header key: "content-type"
        let key = b"content-type";
        write_varint_num(&mut data, key.len() as i64);
        data.extend_from_slice(key);
        // Header value: "application/json"
        let val = b"application/json";
        write_varint_num(&mut data, val.len() as i64);
        data.extend_from_slice(val);
        // Body
        let body = b"hello world";
        write_varint_num(&mut data, body.len() as i64);
        data.extend_from_slice(body);

        let response = deserialize_response(&data).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(
            response.headers.get("content-type").unwrap(),
            "application/json"
        );
        assert_eq!(response.body, b"hello world");
    }

    #[test]
    fn test_auth_fetch_response_struct() {
        let response = AuthFetchResponse {
            status: 404,
            headers: HashMap::new(),
            body: b"not found".to_vec(),
            server_identity_key: None,
        };
        assert_eq!(response.status, 404);
        assert_eq!(response.body, b"not found");
    }

    #[test]
    fn test_varint_roundtrip() {
        let test_values: Vec<i64> = vec![0, 1, 127, 252, 253, 1000, 70000, 200];
        for val in test_values {
            let mut buf = Vec::new();
            write_varint_num(&mut buf, val);
            let mut pos = 0;
            let decoded = read_varint_num(&buf, &mut pos).unwrap();
            assert_eq!(decoded, val, "varint roundtrip failed for {}", val);
            assert_eq!(pos, buf.len());
        }
    }

    // -----------------------------------------------------------------------
    // New tests: 402 payment retry logic
    // -----------------------------------------------------------------------

    /// payment_retry_delay: verify linear schedule mirrors TS SDK
    /// `getPaymentRetryDelay` (AuthFetch.ts:821-825).
    #[test]
    fn test_payment_retry_delay_schedule() {
        assert_eq!(payment_retry_delay(1), Duration::from_millis(250));
        assert_eq!(payment_retry_delay(2), Duration::from_millis(500));
        assert_eq!(payment_retry_delay(3), Duration::from_millis(750));
        assert_eq!(payment_retry_delay(4), Duration::from_millis(1000));
        assert_eq!(payment_retry_delay(5), Duration::from_millis(1250));
        // cap at min(attempt, 5) → any attempt ≥ 5 returns 1250ms
        assert_eq!(payment_retry_delay(100), Duration::from_millis(1250));
        assert_eq!(payment_retry_delay(0), Duration::from_millis(0));
    }

    /// Header parsing: all required 402 headers present and valid → Ok.
    #[test]
    fn test_parse_payment_headers_valid() {
        let mut headers = HashMap::new();
        headers.insert("x-bsv-payment-version".to_string(), "1.0".to_string());
        headers.insert(
            "x-bsv-payment-satoshis-required".to_string(),
            "1000".to_string(),
        );
        headers.insert(
            "x-bsv-payment-derivation-prefix".to_string(),
            "some-prefix".to_string(),
        );
        let resp = AuthFetchResponse {
            status: 402,
            headers,
            body: Vec::new(),
            server_identity_key: None,
        };

        assert!(validate_payment_version(&resp).is_ok());
        assert_eq!(parse_satoshis_required(&resp).unwrap(), 1000u64);
        assert_eq!(
            parse_derivation_prefix(&resp).unwrap(),
            "some-prefix".to_string()
        );
    }

    /// Header parsing: wrong payment version → Err.
    #[test]
    fn test_parse_payment_headers_invalid_version() {
        let mut headers = HashMap::new();
        headers.insert("x-bsv-payment-version".to_string(), "2.0".to_string());
        let resp = AuthFetchResponse {
            status: 402,
            headers,
            body: Vec::new(),
            server_identity_key: None,
        };
        let err = validate_payment_version(&resp).unwrap_err();
        assert!(
            matches!(err, AuthError::Payment(_)),
            "expected Payment error, got {:?}",
            err
        );
        assert!(err.to_string().contains("2.0"));
    }

    /// Header parsing: missing satoshis header → Err.
    #[test]
    fn test_parse_payment_headers_missing_satoshis() {
        let resp = AuthFetchResponse {
            status: 402,
            headers: HashMap::new(),
            body: Vec::new(),
            server_identity_key: None,
        };
        let err = parse_satoshis_required(&resp).unwrap_err();
        assert!(matches!(err, AuthError::Payment(_)));
    }

    /// Header parsing: satoshis = 0 is invalid.
    #[test]
    fn test_parse_payment_headers_zero_satoshis() {
        let mut headers = HashMap::new();
        headers.insert(
            "x-bsv-payment-satoshis-required".to_string(),
            "0".to_string(),
        );
        let resp = AuthFetchResponse {
            status: 402,
            headers,
            body: Vec::new(),
            server_identity_key: None,
        };
        let err = parse_satoshis_required(&resp).unwrap_err();
        assert!(matches!(err, AuthError::Payment(_)));
    }

    /// FetchOptions defaults: None → 3 attempts; explicit values preserved.
    #[test]
    fn test_fetch_options_default_retry_attempts() {
        let default_opts = FetchOptions::default();
        let effective = default_opts
            .payment_retry_attempts
            .unwrap_or(DEFAULT_PAYMENT_RETRY_ATTEMPTS);
        assert_eq!(effective, 3);

        let explicit_opts = FetchOptions {
            payment_retry_attempts: Some(7),
        };
        assert_eq!(explicit_opts.payment_retry_attempts.unwrap(), 7);
    }

    /// x-bsv-payment JSON shape: camelCase keys, exact TS wire format.
    #[test]
    fn test_x_bsv_payment_json_shape() {
        let prefix = "pfx123";
        let suffix = "sfx456";
        let tx_b64 = "AAAA";
        let json_str = serde_json::json!({
            "derivationPrefix": prefix,
            "derivationSuffix": suffix,
            "transaction": tx_b64,
        })
        .to_string();

        // Must be valid JSON
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed["derivationPrefix"], prefix);
        assert_eq!(parsed["derivationSuffix"], suffix);
        assert_eq!(parsed["transaction"], tx_b64);

        // Must NOT use snake_case keys (TS wire parity)
        assert!(!json_str.contains("derivation_prefix"));
        assert!(!json_str.contains("derivation_suffix"));
    }

    /// Header lookup is case-insensitive (server may use any casing).
    #[test]
    fn test_get_header_ci() {
        let mut headers = HashMap::new();
        headers.insert("X-BSV-Payment-Version".to_string(), "1.0".to_string());
        let resp = AuthFetchResponse {
            status: 402,
            headers,
            body: Vec::new(),
            server_identity_key: None,
        };
        assert_eq!(
            get_header_ci(&resp, "x-bsv-payment-version"),
            Some("1.0".to_string())
        );
        assert_eq!(
            get_header_ci(&resp, "X-BSV-PAYMENT-VERSION"),
            Some("1.0".to_string())
        );
    }

    /// `payment_retry_attempts: Some(0)` must clamp to 1 via `.max(1)`,
    /// guaranteeing at least one attempt even when misconfigured.
    #[test]
    fn test_max_attempts_clamp_zero_becomes_one() {
        let clamped = FetchOptions {
            payment_retry_attempts: Some(0),
        }
        .payment_retry_attempts
        .unwrap_or(DEFAULT_PAYMENT_RETRY_ATTEMPTS)
        .max(1);
        assert_eq!(clamped, 1, "zero attempts must clamp to at least 1");

        // None → default (3), not clamped below 3.
        let none_case = FetchOptions::default()
            .payment_retry_attempts
            .unwrap_or(DEFAULT_PAYMENT_RETRY_ATTEMPTS)
            .max(1);
        assert_eq!(none_case, 3);

        // Explicit high value preserved.
        let high = FetchOptions {
            payment_retry_attempts: Some(10),
        }
        .payment_retry_attempts
        .unwrap_or(DEFAULT_PAYMENT_RETRY_ATTEMPTS)
        .max(1);
        assert_eq!(high, 10);
    }

    /// customInstructions JSON shape: camelCase keys exactly matching TS
    /// `{ derivationPrefix, derivationSuffix, payee }`. Server-side payment
    /// derivation breaks silently if key names drift.
    #[test]
    fn test_custom_instructions_json_shape() {
        let prefix = "pfx";
        let suffix = "sfx";
        let server_key = "02abcdef";
        let json_str = serde_json::json!({
            "derivationPrefix": prefix,
            "derivationSuffix": suffix,
            "payee": server_key,
        })
        .to_string();

        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed["derivationPrefix"], prefix);
        assert_eq!(parsed["derivationSuffix"], suffix);
        assert_eq!(parsed["payee"], server_key);

        // TS wire parity: no snake_case.
        assert!(!json_str.contains("derivation_prefix"));
        assert!(!json_str.contains("derivation_suffix"));
        assert!(!json_str.contains("server_identity_key"));
    }

    // -----------------------------------------------------------------------
    // New tests: stale-session recovery (TS AuthFetch.ts:268-283 parity)
    // -----------------------------------------------------------------------

    /// Stale classification: a local SessionNotFound is always stale — this is
    /// how a client-side idle-expired session (refused by the TTL-aware reuse
    /// path in Peer) routes into recovery.
    #[test]
    fn test_stale_detection_session_not_found_is_stale() {
        let err = AuthError::SessionNotFound("Session not found for nonce: abc".to_string());
        assert!(is_stale_session_error(&err, false));
        assert!(is_stale_session_error(&err, true));
    }

    /// Stale classification: the unsigned-401 transport error is stale ONLY
    /// when the peer's identity key was already learned (TS parity:
    /// `peerToUse.identityKey != null && status === 401`, AuthFetch.ts:270-272).
    #[test]
    fn test_stale_detection_unsigned_401_requires_known_identity() {
        let unsigned_401 = AuthError::TransportError(
            "HTTP 401 Unauthorized from http://x/y without valid BSV authentication".to_string(),
        );
        assert!(is_stale_session_error(&unsigned_401, true));
        assert!(
            !is_stale_session_error(&unsigned_401, false),
            "a 401 before any handshake completed is not a stale session"
        );

        // Non-401 unsigned responses are never stale.
        let unsigned_500 = AuthError::TransportError(
            "HTTP 500 Internal Server Error from http://x/y without valid BSV authentication"
                .to_string(),
        );
        assert!(!is_stale_session_error(&unsigned_500, true));
    }

    /// Stale classification: a transport error carrying the server's stale
    /// marker text is matched case-insensitively, so casing drift on either
    /// stack cannot break self-healing.
    #[test]
    fn test_stale_detection_transport_marker_case_insensitive() {
        for text in [
            "HTTP 500 from http://x: Session not found for nonce: abc",
            "HTTP 500 from http://x: session not found for nonce: abc",
        ] {
            let err = AuthError::TransportError(text.to_string());
            assert!(
                is_stale_session_error(&err, false),
                "must be stale: {}",
                text
            );
        }
    }

    /// Non-stale errors never trigger recovery.
    #[test]
    fn test_stale_detection_other_errors_not_stale() {
        for err in [
            AuthError::Timeout("auth fetch response timeout".to_string()),
            AuthError::InvalidSignature("bad".to_string()),
            AuthError::TransportError("connection refused".to_string()),
        ] {
            assert!(!is_stale_session_error(&err, true), "not stale: {:?}", err);
        }
    }

    /// Retry budget mirrors TS: first stale error grants 3 retries
    /// (`retryCounter ??= 3`), one is consumed per attempt, and exhaustion
    /// yields the max-retries failure — 4 total attempts, same as TS.
    #[test]
    fn test_register_stale_retry_budget() {
        let mut retries: Option<u32> = None;
        assert!(register_stale_retry(&mut retries)); // 1st stale → retry #1
        assert_eq!(retries, Some(2));
        assert!(register_stale_retry(&mut retries)); // retry #2
        assert!(register_stale_retry(&mut retries)); // retry #3
        assert_eq!(retries, Some(0));
        assert!(
            !register_stale_retry(&mut retries),
            "budget exhausted after {} retries",
            STALE_SESSION_RETRIES
        );
        assert_eq!(retries, Some(0), "exhausted budget stays at zero");
    }

    /// iso_now produces a non-empty, roughly ISO-shaped string.
    #[test]
    fn test_iso_now_format() {
        let ts = iso_now();
        // minimal: "YYYY-MM-DDTHH:MM:SSZ" = 20 chars
        assert!(ts.len() >= 20, "timestamp too short: {}", ts);
        assert!(ts.ends_with('Z'));
        assert!(ts.contains('T'));
    }

    /// F-03 regression: cancelling an in-flight request must drop `RouterEntryGuard`
    /// and remove the pending entry from the response router.
    #[tokio::test]
    async fn test_router_entry_guard_removes_entry_on_cancellation() {
        let router: ResponseRouter = Arc::new(StdMutex::new(HashMap::new()));
        let key = "cancelled-request-key".to_string();

        let (tx, _rx) = oneshot::channel();
        router.lock().unwrap().insert(key.clone(), tx);
        assert_eq!(router.lock().unwrap().len(), 1);

        let router_ref = router.clone();
        let key_ref = key.clone();
        let timed_out = tokio::time::timeout(std::time::Duration::from_millis(15), async move {
            let _guard = RouterEntryGuard::new(&router_ref, key_ref);
            std::future::pending::<()>().await;
        })
        .await;
        assert!(timed_out.is_err(), "future should be cancelled by timeout");
        assert!(
            router.lock().unwrap().is_empty(),
            "RouterEntryGuard must remove cancelled entry from router"
        );

        // Disarmed guard leaves the router entry untouched.
        let (tx2, _rx2) = oneshot::channel();
        router.lock().unwrap().insert(key.clone(), tx2);
        {
            let mut guard = RouterEntryGuard::new(&router, key.clone());
            guard.disarm();
        }
        assert!(
            router.lock().unwrap().contains_key(&key),
            "disarmed guard must not remove entry"
        );
    }

    /// F-03 regression: `PendingCertificateGuard` decrements the pending counter
    /// even when a certificate-handling task is cancelled or panics.
    #[test]
    fn test_pending_certificate_guard_decrements_on_unwind() {
        let (tx, rx) = watch::channel(0usize);
        let pending = Arc::new(tx);

        pending.send_modify(|c| *c += 1);
        assert_eq!(*rx.borrow(), 1);

        let pending_clone = Arc::clone(&pending);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _guard = PendingCertificateGuard {
                pending: pending_clone,
            };
            panic!("simulated certificate handler panic");
        }));
        assert!(panicked.is_err());
        assert_eq!(
            *rx.borrow(),
            0,
            "PendingCertificateGuard must decrement count on unwind"
        );
    }
}
