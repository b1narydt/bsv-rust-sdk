//! Session management for the BRC-103 authentication protocol.
//!
//! SessionManager tracks authenticated sessions by both session nonce
//! (primary key) and peer identity key (secondary index), supporting
//! multiple concurrent sessions per identity key.
//!
//! Translated from TS SDK SessionManager.ts and Go SDK session_manager.go.

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, Hasher};

use indexmap::IndexSet;

use super::types::PeerSession;

type SessionRank = (bool, bool, u64, u64);
type Hash128 = (u64, u64);

/// Default idle TTL for a session: 15 minutes.
///
/// A session untouched for longer than this is considered dead: lookups honor
/// it via [`SessionManager::get_active_session`] (returning `None` so the peer
/// simply re-handshakes) and [`SessionManager::reap_idle`] physically evicts it
/// and frees its replay seen-set. 15 min is *far* larger than the normal
/// sub-second idle gap between authenticated messages, so a live client never
/// trips it; a stale/captured `yourNonce` no longer resolves a session forever.
///
/// **Intentional deviation from the TS SDK**: TS `SessionManager` never
/// expires or reaps (`lastUpdate` is only a best-session tiebreaker), which
/// leaks session + replay-set memory on long-lived processes. Rust keeps the
/// reap as a memory-bound improvement. This is safe because expiry is
/// enforced consistently on *both* the verify path (`get_active_session`) and
/// the reuse paths (`Peer::get_authenticated_session`,
/// `Peer::create_general_message`), and clients self-heal: `AuthFetch`
/// detects the resulting `SessionNotFound` / unsigned-401 as a stale session
/// and re-handshakes (mirroring TS AuthFetch.ts:268-283).
pub const DEFAULT_SESSION_IDLE_TTL_MS: u64 = 15 * 60 * 1000;

/// Default per-session cap on remembered message nonces (fail-closed, matching TS 100,000 cap).
///
/// Bounds memory for a long-lived busy session without sliding a replay window:
/// once the cap is reached, [`SessionManager::mark_message_seen`] returns
/// [`MarkSeen::CapExceeded`] so the peer fails closed and forces re-handshake
/// rather than forgetting previously accepted nonces.
pub const DEFAULT_SEEN_NONCE_CAP: usize = 100_000;

/// Maximum accepted byte length for BRC-103/104 auth nonces (`nonce`, `initialNonce`).
///
/// Standard BRC-103 nonces are 32 random bytes base64-encoded (44 ASCII bytes).
/// Capping at 256 bytes accommodates custom/interoperable nonces while preventing
/// memory amplification via multi-kilobyte attacker-supplied nonce strings.
pub const MAX_AUTH_NONCE_BYTES: usize = 256;

/// Global cap on remembered `(identity_key, initial_nonce)` pairs for `initialRequest`
/// anti-replay protection (matches TS `SessionManager.ts`).
pub const MAX_INITIAL_REQUEST_NONCES_GLOBAL: usize = 100_000;

/// Per-identity cap on remembered `initial_nonce` values for `initialRequest`
/// anti-replay protection (matches TS `SessionManager.ts`).
pub const MAX_INITIAL_REQUEST_NONCES_PER_IDENTITY: usize = 256;

fn shrink_hash_map<K: Eq + std::hash::Hash, V>(map: &mut HashMap<K, V>, min_cap: usize) {
    let target = map.len().max(min_cap);
    if map.capacity() > target.saturating_mul(4) {
        map.shrink_to(target);
    }
}

fn shrink_vec_deque<T>(deque: &mut VecDeque<T>, min_cap: usize) {
    let target = deque.len().max(min_cap);
    if deque.capacity() > target.saturating_mul(4) {
        deque.shrink_to(target);
    }
}

/// Outcome of an anti-replay check-and-insert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkSeen {
    /// First time this `(session, message-nonce)` pair was seen — accept.
    Fresh,
    /// Byte-for-byte replay of an already-seen message nonce — reject.
    Replay,
    /// The session no longer exists (never added, or reaped) — reject.
    SessionGone,
    /// The per-session seen-nonce cap has been reached — fail closed and require re-handshake.
    CapExceeded,
}

/// Per-session anti-replay + activity bookkeeping.
///
/// Kept out of [`PeerSession`] itself so the session stays cheap to `.clone()`
/// out of the read lock on the hot verify path; this metadata is only touched
/// under the (brief, `.await`-free) write lock during the replay check.
struct SessionMeta {
    /// Wall-clock ms of the last successful activity on this session.
    last_used_ms: u64,
    /// Monotonic local activity order for deterministic LRU eviction when
    /// several sessions are touched in the same wall-clock millisecond.
    last_used_order: u64,
    /// Membership set of 128-bit keyed SipHash nonce digests for O(1) replay
    /// detection with zero per-entry heap allocations.
    seen: HashSet<Hash128>,
}

/// Manages authenticated peer sessions with dual-index tracking.
///
/// Sessions are indexed by:
/// - Session nonce (primary key, unique per session)
/// - Identity key (secondary index, one-to-many)
///
/// This allows lookup by either nonce or identity key, with the identity
/// key lookup returning the "best" session (preferring authenticated ones).
pub struct SessionManager {
    /// Maps session_nonce -> PeerSession (primary index).
    nonce_to_session: HashMap<String, PeerSession>,
    /// Maps identity_key -> set of session nonces (secondary index).
    identity_to_nonces: HashMap<String, IndexSet<String>>,
    /// Per-session replay + activity bookkeeping, keyed by session_nonce.
    /// Created lazily on first `touch`/`mark_message_seen`; dropped whenever the
    /// session is removed or reaped, which frees its seen-set (memory bound).
    session_meta: HashMap<String, SessionMeta>,
    /// Idle TTL in ms (see [`DEFAULT_SESSION_IDLE_TTL_MS`]).
    idle_ttl_ms: u64,
    /// Per-session remembered-nonce cap (see [`DEFAULT_SEEN_NONCE_CAP`]). This
    /// is always at least one so configuration cannot disable replay checks.
    seen_nonce_cap: usize,
    /// Monotonic activity counter. Internal only; it never reaches the wire.
    activity_sequence: u64,
    /// Two independent keyed SipHash hashers (fresh OS-random keys per
    /// `SessionManager` instance) producing 128-bit in-memory replay digests
    /// with zero heap allocations and hash-flooding DoS resistance.
    hasher_lo: RandomState,
    hasher_hi: RandomState,
    /// Monotonic insertion sequence counter for `initial_request_nonces` so
    /// tombstones left by per-identity eviction are never confused with a
    /// freshly re-inserted entry in the same millisecond.
    initial_request_seq: u64,
    /// Bounded `hash(identity_key, initial_nonce) -> (hash(identity_key), first_seen_ms, seq)`
    /// set preventing `initialRequest` replays (BRC-31 conformance vector .14,
    /// TS SessionManager parity).
    initial_request_nonces: HashMap<Hash128, (Hash128, u64, u64)>,
    /// Global FIFO insertion order `(pair_hash, seq)` for
    /// `initial_request_nonces` bounding and expiry pruning.
    initial_request_order: VecDeque<(Hash128, u64)>,
    /// Per-identity FIFO insertion order (`identity_hash -> queue of pair_hash`)
    /// for `initial_request_nonces` bounding.
    initial_request_per_identity: HashMap<Hash128, VecDeque<Hash128>>,
}

impl SessionManager {
    /// Create a new empty SessionManager with default TTL / seen-set cap.
    pub fn new() -> Self {
        Self::with_config(DEFAULT_SESSION_IDLE_TTL_MS, DEFAULT_SEEN_NONCE_CAP)
    }

    /// Create a new empty SessionManager with an explicit idle TTL and
    /// per-session replay seen-set cap. Used by tests and by callers that want
    /// a different reaping policy. A zero cap is normalized to one: accepting
    /// zero verbatim would disable replay protection.
    pub fn with_config(idle_ttl_ms: u64, seen_nonce_cap: usize) -> Self {
        SessionManager {
            nonce_to_session: HashMap::new(),
            identity_to_nonces: HashMap::new(),
            session_meta: HashMap::new(),
            idle_ttl_ms,
            seen_nonce_cap: seen_nonce_cap.max(1),
            activity_sequence: 0,
            hasher_lo: RandomState::new(),
            hasher_hi: RandomState::new(),
            initial_request_seq: 0,
            initial_request_nonces: HashMap::new(),
            initial_request_order: VecDeque::new(),
            initial_request_per_identity: HashMap::new(),
        }
    }

    /// Hash a per-message nonce into a fixed 128-bit keyed SipHash digest.
    ///
    /// Eliminates per-entry heap allocations and reduces replay-set memory by ~4x
    /// while keeping collision probability negligible (~1.5e-29 at 100k entries).
    fn hash_nonce_128(&self, nonce: &str) -> Hash128 {
        let bytes = nonce.as_bytes();
        (
            self.hasher_lo.hash_one(bytes),
            self.hasher_hi.hash_one(bytes),
        )
    }

    /// Hash `(identity_key, initial_nonce)` with unambiguous length-prefixed domain
    /// separation into `(identity_hash_128, pair_hash_128)` with zero heap allocations.
    fn hash_initial_request_keys(
        &self,
        identity_key: &str,
        initial_nonce: &str,
    ) -> (Hash128, Hash128) {
        let id = identity_key.as_bytes();
        let nonce = initial_nonce.as_bytes();

        let id_hash = (self.hasher_lo.hash_one(id), self.hasher_hi.hash_one(id));

        let mut h_lo = self.hasher_lo.build_hasher();
        h_lo.write_usize(id.len());
        h_lo.write(id);
        h_lo.write(nonce);

        let mut h_hi = self.hasher_hi.build_hasher();
        h_hi.write_usize(id.len());
        h_hi.write(id);
        h_hi.write(nonce);

        (id_hash, (h_lo.finish(), h_hi.finish()))
    }

    /// The configured idle TTL in milliseconds.
    pub fn idle_ttl_ms(&self) -> u64 {
        self.idle_ttl_ms
    }

    /// The configured per-session seen-nonce cap.
    pub fn seen_nonce_cap(&self) -> usize {
        self.seen_nonce_cap
    }

    /// Add a session to the manager.
    ///
    /// Indexes by session_nonce (primary) and peer_identity_key (secondary).
    /// Does NOT overwrite existing sessions for the same identity key,
    /// allowing multiple concurrent sessions per peer.
    pub fn add_session(&mut self, session: PeerSession) {
        let nonce = session.session_nonce.clone();
        let identity = session.peer_identity_key.clone();

        self.nonce_to_session.insert(nonce.clone(), session);

        self.identity_to_nonces
            .entry(identity)
            .or_default()
            .insert(nonce);
    }

    /// Fallibly add and touch a session while enforcing a hard live-session limit
    /// and protecting authenticated sessions from unauthenticated eviction.
    ///
    /// - When admitting an **unauthenticated** session (`!session.is_authenticated`):
    ///   only evicts unauthenticated LRU sessions. If all slots are occupied by
    ///   authenticated sessions, refuses admission (`None`) instead of evicting
    ///   any authenticated session (TS `SessionManager.ts` parity).
    /// - When admitting an **authenticated** session: evicts unauthenticated LRU
    ///   sessions first, and only falls back to authenticated LRU sessions if
    ///   no unauthenticated sessions exist.
    ///
    /// Returns `Some(evicted_nonces)` when the session was admitted, or `None`
    /// if admission was refused to protect authenticated sessions.
    pub fn try_add_session_capped(
        &mut self,
        session: PeerSession,
        now_ms: u64,
        max_sessions: usize,
    ) -> Option<Vec<String>> {
        if max_sessions == 0 {
            return None;
        }
        let incoming_nonce = session.session_nonce.clone();
        let incoming_authenticated = session.is_authenticated;
        let mut evicted = Vec::new();
        while !self.nonce_to_session.contains_key(&incoming_nonce)
            && self.session_count() >= max_sessions
        {
            let candidate = if incoming_authenticated {
                self.least_recently_used_nonce_filtered(false)
                    .or_else(|| self.least_recently_used_nonce_filtered(true))
            } else {
                // Unauthenticated incoming sessions must NEVER evict authenticated sessions.
                self.least_recently_used_nonce_filtered(false)
            };
            let lru_nonce = candidate?;
            if self.remove_session(&lru_nonce).is_some() {
                evicted.push(lru_nonce);
            }
        }
        self.add_session(session);
        self.touch(&incoming_nonce, now_ms);
        Some(evicted)
    }

    /// Add and touch a session while enforcing a hard live-session limit.
    ///
    /// Protects authenticated sessions from eviction by unauthenticated sessions:
    /// if the table is full of authenticated sessions and the incoming session is
    /// unauthenticated, admission is refused (returns empty `Vec` without inserting
    /// or evicting). Returns evicted nonces for cleanup of nonce-keyed state owned
    /// by `Peer`.
    pub fn add_session_capped(
        &mut self,
        session: PeerSession,
        now_ms: u64,
        max_sessions: usize,
    ) -> Vec<String> {
        self.try_add_session_capped(session, now_ms, max_sessions)
            .unwrap_or_default()
    }

    fn least_recently_used_nonce_filtered(&self, is_authenticated: bool) -> Option<String> {
        self.nonce_to_session
            .iter()
            .filter(|(_, session)| session.is_authenticated == is_authenticated)
            .min_by_key(|(nonce, _)| {
                (
                    self.session_meta
                        .get(*nonce)
                        .map(|meta| meta.last_used_order)
                        .unwrap_or(0),
                    nonce.as_str(),
                )
            })
            .map(|(nonce, _)| nonce.clone())
    }

    /// Number of live sessions, for bounds tests and diagnostics.
    pub fn session_count(&self) -> usize {
        self.nonce_to_session.len()
    }

    /// Get a session by nonce (immutable reference).
    pub fn get_session(&self, nonce: &str) -> Option<&PeerSession> {
        self.nonce_to_session.get(nonce)
    }

    /// Get a session by nonce (mutable reference).
    pub fn get_session_mut(&mut self, nonce: &str) -> Option<&mut PeerSession> {
        self.nonce_to_session.get_mut(nonce)
    }

    /// Get all sessions for a given identity key.
    pub fn get_sessions_for_identity(&self, identity_key: &str) -> Vec<&PeerSession> {
        match self.identity_to_nonces.get(identity_key) {
            Some(nonces) => nonces
                .iter()
                .filter_map(|n| self.nonce_to_session.get(n))
                .collect(),
            None => Vec::new(),
        }
    }

    fn session_selection_rank(&self, session: &PeerSession) -> SessionRank {
        let meta = self.session_meta.get(&session.session_nonce);
        let last_used_ms = meta.map(|m| m.last_used_ms).unwrap_or(0);
        let last_used_order = meta.map(|m| m.last_used_order).unwrap_or(0);
        let certs_ready = !session.certificates_required || session.certificates_validated;
        (
            session.is_authenticated,
            certs_ready,
            last_used_ms,
            last_used_order,
        )
    }

    /// Get the best session for a nonce or identity key.
    ///
    /// If `identifier` is a session nonce, returns that exact session.
    /// If it is an identity key, prefers authenticated sessions over unauthenticated
    /// sessions (preventing unauthenticated `initialRequest` shadowing), then
    /// certificate-ready sessions, then most recently active sessions.
    pub fn get_session_by_identifier(&self, identifier: &str) -> Option<&PeerSession> {
        // Try as direct nonce first
        if let Some(session) = self.nonce_to_session.get(identifier) {
            return Some(session);
        }

        // Try as identity key
        let nonces = self.identity_to_nonces.get(identifier)?;
        let mut best: Option<(&PeerSession, SessionRank)> = None;
        for nonce in nonces {
            if let Some(session) = self.nonce_to_session.get(nonce) {
                let rank = self.session_selection_rank(session);
                if best.is_none_or(|(_, best_rank)| rank > best_rank) {
                    best = Some((session, rank));
                }
            }
        }
        best.map(|(session, _)| session)
    }

    /// Check if a session exists for a given nonce.
    pub fn has_session(&self, nonce: &str) -> bool {
        self.nonce_to_session.contains_key(nonce)
    }

    /// Check if any session exists for a given identifier (nonce or identity key).
    pub fn has_session_by_identifier(&self, identifier: &str) -> bool {
        if self.nonce_to_session.contains_key(identifier) {
            return true;
        }
        match self.identity_to_nonces.get(identifier) {
            Some(nonces) => !nonces.is_empty(),
            None => false,
        }
    }

    /// Replace an existing session at the given nonce.
    ///
    /// Returns `false` if the session was removed while its caller was awaiting.
    /// A stale clone must never recreate a reaped session.
    pub fn update_session(&mut self, nonce: &str, session: PeerSession) -> bool {
        if !self.nonce_to_session.contains_key(nonce) {
            return false;
        }

        // Remove old identity mapping if the identity key changed
        if let Some(old_session) = self.nonce_to_session.get(nonce) {
            let old_identity = old_session.peer_identity_key.clone();
            if old_identity != session.peer_identity_key {
                if let Some(nonces) = self.identity_to_nonces.get_mut(&old_identity) {
                    nonces.shift_remove(nonce);
                    if nonces.is_empty() {
                        self.identity_to_nonces.remove(&old_identity);
                    }
                }
            }
        }

        let new_identity = session.peer_identity_key.clone();
        self.nonce_to_session.insert(nonce.to_string(), session);
        self.identity_to_nonces
            .entry(new_identity)
            .or_default()
            .insert(nonce.to_string());
        true
    }

    /// Remove a session by nonce. Returns the removed session if found.
    ///
    /// Also drops the session's replay/activity metadata, freeing its seen-set.
    pub fn remove_session(&mut self, nonce: &str) -> Option<PeerSession> {
        // Drop replay/activity bookkeeping regardless of session presence.
        self.session_meta.remove(nonce);
        if let Some(session) = self.nonce_to_session.remove(nonce) {
            // Clean up identity index
            if let Some(nonces) = self.identity_to_nonces.get_mut(&session.peer_identity_key) {
                nonces.shift_remove(nonce);
                if nonces.is_empty() {
                    self.identity_to_nonces.remove(&session.peer_identity_key);
                }
            }
            self.compact_session_maps();
            Some(session)
        } else {
            None
        }
    }

    // -----------------------------------------------------------------------
    // Anti-replay + idle-TTL eviction (receiver-side, wire-compatible).
    // -----------------------------------------------------------------------

    /// Record activity on an existing session, creating its metadata if absent
    /// and advancing `last_used_ms` to `now_ms`. No-op if the session is unknown.
    ///
    /// Call this right after a handshake adds/promotes a session so that idle
    /// reaping has a baseline, and on every accepted message thereafter.
    pub fn touch(&mut self, session_nonce: &str, now_ms: u64) {
        if !self.nonce_to_session.contains_key(session_nonce) {
            return;
        }
        self.activity_sequence = self.activity_sequence.saturating_add(1);
        let last_used_order = self.activity_sequence;
        if let Some(meta) = self.session_meta.get_mut(session_nonce) {
            meta.last_used_ms = now_ms;
            meta.last_used_order = last_used_order;
        } else {
            self.session_meta.insert(
                session_nonce.to_string(),
                SessionMeta {
                    last_used_ms: now_ms,
                    last_used_order,
                    seen: HashSet::new(),
                },
            );
        }
    }

    /// True if the session has recorded activity AND has been idle longer than
    /// the configured TTL. A session with no recorded activity yet (freshly
    /// added, not touched) is treated as fresh (not expired).
    pub fn is_expired(&self, session_nonce: &str, now_ms: u64) -> bool {
        match self.session_meta.get(session_nonce) {
            Some(m) => now_ms.saturating_sub(m.last_used_ms) > self.idle_ttl_ms,
            None => false,
        }
    }

    /// Look up an active (non-expired) session by identifier (nonce or identity key).
    ///
    /// For direct nonce lookup, returns `None` if missing or expired.
    /// For identity lookup, ignores expired sessions and selects the best active
    /// session (authenticated > certificate-ready > most recently used).
    pub fn get_active_session(&self, identifier: &str, now_ms: u64) -> Option<&PeerSession> {
        if let Some(session) = self.nonce_to_session.get(identifier) {
            return if self.is_expired(&session.session_nonce, now_ms) {
                None
            } else {
                Some(session)
            };
        }

        let nonces = self.identity_to_nonces.get(identifier)?;
        let mut best: Option<(&PeerSession, SessionRank)> = None;
        for nonce in nonces {
            if let Some(session) = self.nonce_to_session.get(nonce) {
                if self.is_expired(&session.session_nonce, now_ms) {
                    continue;
                }
                let rank = self.session_selection_rank(session);
                if best.is_none_or(|(_, best_rank)| rank > best_rank) {
                    best = Some((session, rank));
                }
            }
        }
        best.map(|(session, _)| session)
    }

    /// Anti-replay check-and-insert for a single per-message nonce, scoped to a
    /// session. Atomic under `&mut self` (the caller's brief write lock), so
    /// concurrent verifies of the SAME captured message resolve to exactly one
    /// [`MarkSeen::Fresh`] and the rest [`MarkSeen::Replay`].
    ///
    /// Replays are checked BEFORE advancing `last_used_ms` / `last_used_order`
    /// so an attacker replaying captured frames cannot extend a session's idle TTL
    /// or MRU priority. When the per-session seen-nonce cap is reached, fails closed
    /// with [`MarkSeen::CapExceeded`] rather than FIFO-evicting older nonces.
    pub fn mark_message_seen(
        &mut self,
        session_nonce: &str,
        message_nonce: &str,
        now_ms: u64,
    ) -> MarkSeen {
        if !self.nonce_to_session.contains_key(session_nonce) {
            return MarkSeen::SessionGone;
        }
        let cap = self.seen_nonce_cap();
        let nonce_hash = self.hash_nonce_128(message_nonce);

        // Check replay and cap BEFORE touching TTL/MRU metadata so replayed or
        // rejected messages can never extend session lifetime or LRU priority.
        if let Some(meta) = self.session_meta.get_mut(session_nonce) {
            if meta.seen.contains(&nonce_hash) {
                return MarkSeen::Replay;
            }
            if meta.seen.len() >= cap {
                return MarkSeen::CapExceeded;
            }
            self.activity_sequence = self.activity_sequence.saturating_add(1);
            meta.last_used_ms = now_ms;
            meta.last_used_order = self.activity_sequence;
            meta.seen.insert(nonce_hash);
            return MarkSeen::Fresh;
        }

        self.activity_sequence = self.activity_sequence.saturating_add(1);
        let last_used_order = self.activity_sequence;
        let mut seen = HashSet::new();
        seen.insert(nonce_hash);
        self.session_meta.insert(
            session_nonce.to_string(),
            SessionMeta {
                last_used_ms: now_ms,
                last_used_order,
                seen,
            },
        );
        MarkSeen::Fresh
    }

    /// Read-only check whether `(identity_key, initial_nonce)` is currently
    /// claimed within the active TTL window (does not mutate or prune).
    #[cfg(feature = "network")]
    pub(crate) fn is_initial_request_nonce_claimed(
        &self,
        identity_key: &str,
        initial_nonce: &str,
        now_ms: u64,
    ) -> bool {
        if initial_nonce.is_empty() || initial_nonce.len() > MAX_AUTH_NONCE_BYTES {
            return false;
        }
        let (_, pair_hash) = self.hash_initial_request_keys(identity_key, initial_nonce);
        self.initial_request_nonces
            .get(&pair_hash)
            .is_some_and(|&(_, seen_at, _)| now_ms.saturating_sub(seen_at) <= self.idle_ttl_ms)
    }

    /// Claim an `(identity_key, initial_nonce)` pair for `initialRequest` replay
    /// protection (BRC-31 conformance vector .14, TS `SessionManager.ts:294-336`).
    ///
    /// Returns `true` if this `(identity_key, initial_nonce)` is fresh and has now
    /// been claimed, or `false` if it was already claimed within the active TTL
    /// window (replay) or if `initial_nonce` is empty or exceeds [`MAX_AUTH_NONCE_BYTES`].
    /// Bounded globally to [`MAX_INITIAL_REQUEST_NONCES_GLOBAL`] and per identity
    /// to [`MAX_INITIAL_REQUEST_NONCES_PER_IDENTITY`].
    pub fn claim_initial_request_nonce(
        &mut self,
        identity_key: &str,
        initial_nonce: &str,
        now_ms: u64,
    ) -> bool {
        if initial_nonce.is_empty() || initial_nonce.len() > MAX_AUTH_NONCE_BYTES {
            return false;
        }

        self.prune_expired_initial_request_nonces(now_ms);

        let (identity_hash, pair_hash) =
            self.hash_initial_request_keys(identity_key, initial_nonce);
        if let Some(&(owner_id_hash, seen_at, _)) = self.initial_request_nonces.get(&pair_hash) {
            if now_ms.saturating_sub(seen_at) <= self.idle_ttl_ms {
                return false;
            }
            self.initial_request_nonces.remove(&pair_hash);
            if let Some(queue) = self.initial_request_per_identity.get_mut(&owner_id_hash) {
                if let Some(pos) = queue.iter().position(|p| p == &pair_hash) {
                    queue.remove(pos);
                }
                if queue.is_empty() {
                    self.initial_request_per_identity.remove(&owner_id_hash);
                }
            }
        }

        // Enforce per-identity cap (evict oldest for this identity if needed).
        let per_id = self
            .initial_request_per_identity
            .entry(identity_hash)
            .or_default();
        while per_id.len() >= MAX_INITIAL_REQUEST_NONCES_PER_IDENTITY {
            let Some(oldest_pair) = per_id.pop_front() else {
                break;
            };
            self.initial_request_nonces.remove(&oldest_pair);
        }

        // Enforce global cap (evict oldest live entry globally if needed).
        while self.initial_request_nonces.len() >= MAX_INITIAL_REQUEST_NONCES_GLOBAL {
            let Some((oldest_pair, oldest_seq)) = self.initial_request_order.pop_front() else {
                break;
            };
            let is_live = self
                .initial_request_nonces
                .get(&oldest_pair)
                .is_some_and(|&(_, _, seq)| seq == oldest_seq);
            if !is_live {
                continue;
            }
            if let Some((owner_id_hash, _, _)) = self.initial_request_nonces.remove(&oldest_pair) {
                if let Some(queue) = self.initial_request_per_identity.get_mut(&owner_id_hash) {
                    if let Some(pos) = queue.iter().position(|p| p == &oldest_pair) {
                        queue.remove(pos);
                    }
                    if queue.is_empty() {
                        self.initial_request_per_identity.remove(&owner_id_hash);
                    }
                }
            }
        }

        self.initial_request_seq = self.initial_request_seq.wrapping_add(1);
        let seq = self.initial_request_seq;
        self.initial_request_nonces
            .insert(pair_hash, (identity_hash, now_ms, seq));
        self.initial_request_order.push_back((pair_hash, seq));
        self.initial_request_per_identity
            .entry(identity_hash)
            .or_default()
            .push_back(pair_hash);

        // Compact stale tombstones created by per-identity eviction so a single
        // pinned front entry cannot cause `initial_request_order` to grow without
        // bound (F-01). Amortized O(1) per insert.
        let compact_threshold = self
            .initial_request_nonces
            .len()
            .saturating_mul(2)
            .max(MAX_INITIAL_REQUEST_NONCES_PER_IDENTITY);
        if self.initial_request_order.len() > compact_threshold {
            self.compact_initial_request_order();
        }
        true
    }

    fn compact_initial_request_order(&mut self) {
        let live = &self.initial_request_nonces;
        self.initial_request_order.retain(|(pair_hash, entry_seq)| {
            live.get(pair_hash)
                .is_some_and(|&(_, _, seq)| seq == *entry_seq)
        });
        shrink_vec_deque(&mut self.initial_request_order, 1024);
    }

    fn prune_expired_initial_request_nonces(&mut self, now_ms: u64) {
        let ttl = self.idle_ttl_ms;
        while let Some(&(front_pair, front_seq)) = self.initial_request_order.front() {
            match self.initial_request_nonces.get(&front_pair) {
                Some(&(_, seen_at, seq))
                    if seq == front_seq && now_ms.saturating_sub(seen_at) <= ttl =>
                {
                    break;
                }
                Some(&(_, _, seq)) if seq != front_seq => {
                    // Stale tombstone for a key that was re-inserted with a newer seq.
                    self.initial_request_order.pop_front();
                }
                _ => {
                    if let Some((expired_pair, _)) = self.initial_request_order.pop_front() {
                        if let Some((owner_id_hash, _, _)) =
                            self.initial_request_nonces.remove(&expired_pair)
                        {
                            if let Some(queue) =
                                self.initial_request_per_identity.get_mut(&owner_id_hash)
                            {
                                if let Some(pos) = queue.iter().position(|p| p == &expired_pair) {
                                    queue.remove(pos);
                                }
                                if queue.is_empty() {
                                    self.initial_request_per_identity.remove(&owner_id_hash);
                                }
                            }
                        }
                    }
                }
            }
        }
        shrink_vec_deque(&mut self.initial_request_order, 1024);
        shrink_hash_map(&mut self.initial_request_nonces, 1024);
        shrink_hash_map(&mut self.initial_request_per_identity, 256);
    }

    fn compact_session_maps(&mut self) {
        shrink_hash_map(&mut self.nonce_to_session, 64);
        shrink_hash_map(&mut self.identity_to_nonces, 64);
        shrink_hash_map(&mut self.session_meta, 64);
    }

    /// Evict every session idle longer than the configured TTL, freeing each
    /// one's replay seen-set. Returns the reaped nonces so the owning `Peer`
    /// can remove its nonce-indexed async state too.
    ///
    /// Intended to be called on the low-frequency handshake path or periodic
    /// reaper (not the hot verify path), which bounds memory without serializing
    /// message verifies.
    pub fn reap_idle(&mut self, now_ms: u64) -> Vec<String> {
        self.prune_expired_initial_request_nonces(now_ms);
        let ttl = self.idle_ttl_ms;
        let expired: Vec<String> = self
            .session_meta
            .iter()
            .filter(|(_, m)| now_ms.saturating_sub(m.last_used_ms) > ttl)
            .map(|(nonce, _)| nonce.clone())
            .collect();
        let mut reaped = Vec::new();
        for nonce in expired {
            if self.remove_session(&nonce).is_some() {
                reaped.push(nonce);
            }
        }
        self.compact_session_maps();
        reaped
    }

    /// Public entry point to reap idle sessions older than the configured TTL
    /// and compact oversized internal maps.
    pub fn reap_idle_sessions(&mut self, now_ms: u64) -> Vec<String> {
        self.reap_idle(now_ms)
    }

    /// Return the number of remembered message nonces for caller diagnostics.
    ///
    /// Returns 0 if the session has no replay metadata.
    pub fn seen_nonce_count(&self, session_nonce: &str) -> usize {
        self.session_meta
            .get(session_nonce)
            .map(|m| m.seen.len())
            .unwrap_or(0)
    }
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_session(nonce: &str, identity: &str, authenticated: bool) -> PeerSession {
        PeerSession {
            session_nonce: nonce.to_string(),
            peer_identity_key: identity.to_string(),
            peer_nonce: format!("peer_{nonce}"),
            is_authenticated: authenticated,
            requested_certificates: None,
            certificates_required: false,
            certificates_validated: true,
        }
    }

    #[test]
    fn test_add_and_get_session() {
        let mut mgr = SessionManager::new();
        let session = make_session("nonce1", "id_key_A", true);
        mgr.add_session(session.clone());

        let retrieved = mgr.get_session("nonce1").unwrap();
        assert_eq!(retrieved.session_nonce, "nonce1");
        assert_eq!(retrieved.peer_identity_key, "id_key_A");
        assert!(retrieved.is_authenticated);
    }

    #[test]
    fn test_has_session() {
        let mut mgr = SessionManager::new();
        assert!(!mgr.has_session("nonce1"));

        mgr.add_session(make_session("nonce1", "id_key_A", true));
        assert!(mgr.has_session("nonce1"));
        assert!(!mgr.has_session("nonce2"));
    }

    #[test]
    fn test_remove_session() {
        let mut mgr = SessionManager::new();
        mgr.add_session(make_session("nonce1", "id_key_A", true));

        let removed = mgr.remove_session("nonce1").unwrap();
        assert_eq!(removed.session_nonce, "nonce1");
        assert!(!mgr.has_session("nonce1"));

        // Identity index should also be cleaned up
        let sessions = mgr.get_sessions_for_identity("id_key_A");
        assert!(sessions.is_empty());
    }

    #[test]
    fn test_get_sessions_for_identity() {
        let mut mgr = SessionManager::new();
        mgr.add_session(make_session("nonce1", "id_key_A", true));
        mgr.add_session(make_session("nonce2", "id_key_A", false));
        mgr.add_session(make_session("nonce3", "id_key_B", true));

        let a_sessions = mgr.get_sessions_for_identity("id_key_A");
        assert_eq!(a_sessions.len(), 2);

        let b_sessions = mgr.get_sessions_for_identity("id_key_B");
        assert_eq!(b_sessions.len(), 1);

        let c_sessions = mgr.get_sessions_for_identity("id_key_C");
        assert!(c_sessions.is_empty());
    }

    #[test]
    fn test_get_session_by_identifier() {
        let mut mgr = SessionManager::new();
        mgr.add_session(make_session("nonce1", "id_key_A", false));
        mgr.add_session(make_session("nonce2", "id_key_A", true));

        // Direct nonce lookup
        let s = mgr.get_session_by_identifier("nonce1").unwrap();
        assert_eq!(s.session_nonce, "nonce1");

        // Identity lookup prefers authenticated sessions over unauthenticated ones.
        let best = mgr.get_session_by_identifier("id_key_A").unwrap();
        assert_eq!(best.session_nonce, "nonce2");
    }

    #[test]
    fn test_identity_lookup_selects_most_recent_session() {
        let mut mgr = SessionManager::new();
        mgr.add_session(make_session("nonce1", "id_key_A", true));
        mgr.add_session(make_session("nonce2", "id_key_A", true));
        let first_in_hash_iteration = mgr.identity_to_nonces["id_key_A"]
            .iter()
            .next()
            .unwrap()
            .clone();
        let newest = if first_in_hash_iteration == "nonce1" {
            "nonce2"
        } else {
            "nonce1"
        };
        mgr.touch(&first_in_hash_iteration, 1);
        mgr.touch(newest, 2);

        assert_eq!(
            mgr.get_session_by_identifier("id_key_A")
                .unwrap()
                .session_nonce,
            newest,
            "identity lookup must match TS by choosing max lastUpdate"
        );
    }

    #[test]
    fn test_has_session_by_identifier() {
        let mut mgr = SessionManager::new();
        mgr.add_session(make_session("nonce1", "id_key_A", true));

        assert!(mgr.has_session_by_identifier("nonce1"));
        assert!(mgr.has_session_by_identifier("id_key_A"));
        assert!(!mgr.has_session_by_identifier("unknown"));
    }

    #[test]
    fn test_update_session() {
        let mut mgr = SessionManager::new();
        mgr.add_session(make_session("nonce1", "id_key_A", false));

        // Update to authenticated
        let updated = make_session("nonce1", "id_key_A", true);
        mgr.update_session("nonce1", updated);

        let s = mgr.get_session("nonce1").unwrap();
        assert!(s.is_authenticated);
    }

    #[test]
    fn test_update_session_does_not_resurrect_removed_session() {
        let mut mgr = SessionManager::new();
        mgr.add_session(make_session("nonce1", "id_key_A", false));
        let stale = mgr.get_session("nonce1").unwrap().clone();
        mgr.remove_session("nonce1");

        mgr.update_session("nonce1", stale);

        assert!(
            !mgr.has_session("nonce1"),
            "a stale clone must not resurrect a session removed during an await"
        );
        assert!(!mgr.has_session_by_identifier("id_key_A"));
    }

    #[test]
    fn test_get_session_mut() {
        let mut mgr = SessionManager::new();
        mgr.add_session(make_session("nonce1", "id_key_A", false));

        let s = mgr.get_session_mut("nonce1").unwrap();
        s.is_authenticated = true;

        let s2 = mgr.get_session("nonce1").unwrap();
        assert!(s2.is_authenticated);
    }

    #[test]
    fn test_remove_nonexistent() {
        let mut mgr = SessionManager::new();
        assert!(mgr.remove_session("nonexistent").is_none());
    }

    #[test]
    fn test_identity_cleanup_on_remove_last_session() {
        let mut mgr = SessionManager::new();
        mgr.add_session(make_session("nonce1", "id_key_A", true));
        mgr.add_session(make_session("nonce2", "id_key_A", true));

        mgr.remove_session("nonce1");
        // Still has one session for identity
        assert!(mgr.has_session_by_identifier("id_key_A"));

        mgr.remove_session("nonce2");
        // Now identity should be cleaned up
        assert!(!mgr.has_session_by_identifier("id_key_A"));
    }

    // -----------------------------------------------------------------------
    // Anti-replay + idle-TTL eviction tests
    // -----------------------------------------------------------------------

    /// Item 1: a replayed (same session + same message nonce) is REJECTED while
    /// a fresh per-message nonce always passes.
    #[test]
    fn test_replay_seen_set_rejects_duplicate_but_accepts_fresh() {
        let mut mgr = SessionManager::new();
        mgr.add_session(make_session("sess1", "id_key_A", true));
        mgr.touch("sess1", 1_000);

        // First sighting of msg nonce "m1" is fresh.
        assert_eq!(mgr.mark_message_seen("sess1", "m1", 1_000), MarkSeen::Fresh);
        // Byte-replay of the exact same message nonce is rejected.
        assert_eq!(
            mgr.mark_message_seen("sess1", "m1", 1_001),
            MarkSeen::Replay
        );
        // A different fresh nonce still passes on the same session.
        assert_eq!(mgr.mark_message_seen("sess1", "m2", 1_002), MarkSeen::Fresh);
        // Unknown session cannot be marked.
        assert_eq!(
            mgr.mark_message_seen("ghost", "m1", 1_003),
            MarkSeen::SessionGone
        );
    }

    #[test]
    fn test_seen_nonce_count_reports_replay_bookkeeping() {
        let mut mgr = SessionManager::new();
        mgr.add_session(make_session("sess1", "id_key_A", true));

        assert_eq!(mgr.seen_nonce_count("sess1"), 0);
        assert_eq!(mgr.seen_nonce_count("unknown"), 0);

        assert_eq!(mgr.mark_message_seen("sess1", "m1", 1_000), MarkSeen::Fresh);
        assert_eq!(mgr.seen_nonce_count("sess1"), 1);

        assert_eq!(
            mgr.mark_message_seen("sess1", "m1", 1_001),
            MarkSeen::Replay
        );
        assert_eq!(mgr.seen_nonce_count("sess1"), 1);
    }

    /// Item 2: a session past its TTL is evicted and its seen-set freed.
    #[test]
    fn test_reap_idle_evicts_expired_and_frees_seen_set() {
        let ttl = 60_000; // 1 minute
        let mut mgr = SessionManager::with_config(ttl, DEFAULT_SEEN_NONCE_CAP);
        mgr.add_session(make_session("sess1", "id_key_A", true));
        mgr.touch("sess1", 10_000);
        mgr.mark_message_seen("sess1", "m1", 10_000);
        mgr.mark_message_seen("sess1", "m2", 10_000);
        assert_eq!(mgr.seen_nonce_count("sess1"), 2);

        // Well within TTL: still present, still remembers nonces.
        assert!(!mgr.is_expired("sess1", 10_000 + ttl));
        assert!(mgr.reap_idle(10_000 + ttl).is_empty());
        assert!(mgr.has_session("sess1"));

        // Past TTL: expired, reaped, seen-set freed.
        assert!(mgr.is_expired("sess1", 10_000 + ttl + 1));
        assert_eq!(mgr.reap_idle(10_000 + ttl + 1), vec!["sess1"]);
        assert!(!mgr.has_session("sess1"));
        assert_eq!(mgr.seen_nonce_count("sess1"), 0);
        // After eviction the captured nonce no longer resolves a session.
        assert!(mgr.get_active_session("sess1", 10_000 + ttl + 2).is_none());
    }

    /// Item 3: two different sessions do not cross-contaminate their seen-sets.
    #[test]
    fn test_two_sessions_do_not_cross_contaminate() {
        let mut mgr = SessionManager::new();
        mgr.add_session(make_session("sessA", "id_key_A", true));
        mgr.add_session(make_session("sessB", "id_key_B", true));

        // Same message nonce value on two distinct sessions: both fresh.
        assert_eq!(
            mgr.mark_message_seen("sessA", "shared", 1_000),
            MarkSeen::Fresh
        );
        assert_eq!(
            mgr.mark_message_seen("sessB", "shared", 1_000),
            MarkSeen::Fresh
        );
        // Replays are still caught per-session.
        assert_eq!(
            mgr.mark_message_seen("sessA", "shared", 1_001),
            MarkSeen::Replay
        );
        assert_eq!(
            mgr.mark_message_seen("sessB", "shared", 1_001),
            MarkSeen::Replay
        );
    }

    /// The per-session seen-set is bounded and fails closed at cap rather than
    /// FIFO-evicting older nonces (prevents sliding-window replay bypass).
    #[test]
    fn test_seen_set_is_bounded_by_cap() {
        let cap = 4;
        let mut mgr = SessionManager::with_config(DEFAULT_SESSION_IDLE_TTL_MS, cap);
        mgr.add_session(make_session("sess1", "id_key_A", true));

        for i in 0..cap {
            let n = format!("m{i}");
            assert_eq!(mgr.mark_message_seen("sess1", &n, 1_000), MarkSeen::Fresh);
        }
        // Memory is bounded to `cap`.
        assert_eq!(mgr.seen_nonce_count("sess1"), cap);
        // Existing nonces are still recognized as replays.
        assert_eq!(
            mgr.mark_message_seen("sess1", "m0", 1_000),
            MarkSeen::Replay
        );
        // Any additional fresh nonce beyond cap fails closed with CapExceeded.
        assert_eq!(
            mgr.mark_message_seen("sess1", "m4", 1_000),
            MarkSeen::CapExceeded
        );
        assert_eq!(mgr.seen_nonce_count("sess1"), cap);
    }

    #[test]
    fn test_zero_seen_nonce_cap_cannot_disable_replay_protection() {
        let mut mgr = SessionManager::with_config(DEFAULT_SESSION_IDLE_TTL_MS, 0);
        mgr.add_session(make_session("sess1", "id_key_A", true));

        assert_eq!(mgr.mark_message_seen("sess1", "m1", 1_000), MarkSeen::Fresh);
        assert_eq!(mgr.seen_nonce_count("sess1"), 1);
        assert_eq!(
            mgr.mark_message_seen("sess1", "m1", 1_001),
            MarkSeen::Replay,
            "a zero configured cap must not make a signed replay fresh"
        );
    }

    /// A freshly-added session with no recorded activity is never treated as
    /// expired (avoids reaping a session before its first message).
    #[test]
    fn test_new_session_without_activity_is_not_expired() {
        let mut mgr = SessionManager::with_config(1, DEFAULT_SEEN_NONCE_CAP);
        mgr.add_session(make_session("sess1", "id_key_A", true));
        // No touch yet -> no metadata -> not expired regardless of clock.
        assert!(!mgr.is_expired("sess1", u64::MAX));
        assert!(mgr.get_active_session("sess1", u64::MAX).is_some());
        assert!(mgr.reap_idle(u64::MAX).is_empty());
    }

    /// F-01 regression: a single pinned front entry must not let per-identity
    /// churn cause unbounded tombstone growth in `initial_request_order`.
    #[test]
    fn test_initial_request_order_compacts_under_pinned_front_churn() {
        let mut mgr = SessionManager::new();
        let now = 10_000;

        // Pin the front of `initial_request_order` with a non-expiring entry.
        assert!(mgr.claim_initial_request_nonce("pinned_id", "pinned_nonce", now));

        // Churn 20,000 distinct nonces from another identity at the same timestamp.
        for i in 0..20_000usize {
            let nonce = format!("churn_nonce_{i}");
            assert!(mgr.claim_initial_request_nonce("churn_id", &nonce, now));
        }

        let max_live = MAX_INITIAL_REQUEST_NONCES_PER_IDENTITY + 1;
        assert!(
            mgr.initial_request_nonces.len() <= max_live,
            "live initial_request_nonces exceeded bound: {} > {}",
            mgr.initial_request_nonces.len(),
            max_live
        );
        assert!(
            mgr.initial_request_order.len() <= 2 * max_live,
            "initial_request_order tombstones leaked: {} > {}",
            mgr.initial_request_order.len(),
            2 * max_live
        );
        // Pinned entry must still be live and reject replays.
        assert!(!mgr.claim_initial_request_nonce("pinned_id", "pinned_nonce", now));
    }

    /// F-07 regression: oversized initial_nonce (> MAX_AUTH_NONCE_BYTES) is rejected,
    /// while a nonce at the exact limit is accepted and tracked for replay.
    #[test]
    fn test_initial_request_rejects_oversized_nonce() {
        let mut mgr = SessionManager::new();
        let now = 5_000;

        let oversized = "a".repeat(MAX_AUTH_NONCE_BYTES + 1);
        assert!(!mgr.claim_initial_request_nonce("id_A", &oversized, now));
        assert!(mgr.initial_request_nonces.is_empty());

        let exact = "b".repeat(MAX_AUTH_NONCE_BYTES);
        assert!(mgr.claim_initial_request_nonce("id_A", &exact, now));
        assert!(!mgr.claim_initial_request_nonce("id_A", &exact, now));
    }

    #[test]
    fn test_keyed_siphash_domain_separation_and_per_instance_keys() {
        let mut mgr_a = SessionManager::new();
        let mgr_b = SessionManager::new();
        let now = 5_000;

        // Length-prefixed domain separation: ("ab", "c") vs ("a", "bc") must not collide.
        let (_, pair_ab_c) = mgr_a.hash_initial_request_keys("ab", "c");
        let (_, pair_a_bc) = mgr_a.hash_initial_request_keys("a", "bc");
        assert_ne!(pair_ab_c, pair_a_bc);
        assert!(mgr_a.claim_initial_request_nonce("ab", "c", now));
        assert!(mgr_a.claim_initial_request_nonce("a", "bc", now));
        assert!(!mgr_a.claim_initial_request_nonce("ab", "c", now));
        assert!(!mgr_a.claim_initial_request_nonce("a", "bc", now));

        // Independent lo/hi hashers within an instance and across instances.
        let digest_a = mgr_a.hash_nonce_128("nonce-value");
        let digest_b = mgr_b.hash_nonce_128("nonce-value");
        assert_ne!(digest_a.0, digest_a.1);
        assert_ne!(digest_a, digest_b);
    }

    /// P1-3 regression: re-inserting an evicted `(identity, nonce)` in the SAME
    /// millisecond must not collide with its earlier tombstone during compaction
    /// or global-cap eviction, nor leave duplicate `per_id` entries on expiry.
    #[test]
    fn test_initial_request_same_ms_reinsertion_tombstone_and_per_id_cleanup() {
        let mut mgr = SessionManager::with_config(1_000, DEFAULT_SEEN_NONCE_CAP);
        let t = 50_000;

        // 1. Insert target_nonce at timestamp `t`, then push MAX_INITIAL_REQUEST_NONCES_PER_IDENTITY
        //    more nonces for the same identity at the exact same timestamp `t` so `target_nonce`
        //    is evicted from `per_id` and leaves a tombstone in `initial_request_order`.
        assert!(mgr.claim_initial_request_nonce("id_same_ms", "target_nonce", t));
        for i in 0..MAX_INITIAL_REQUEST_NONCES_PER_IDENTITY {
            assert!(mgr.claim_initial_request_nonce("id_same_ms", &format!("filler_{i}"), t));
        }

        // 2. Re-insert `target_nonce` in the exact same millisecond `t`.
        assert!(
            mgr.claim_initial_request_nonce("id_same_ms", "target_nonce", t),
            "re-inserting evicted nonce in same ms must succeed"
        );

        // 3. Trigger compaction and verify `target_nonce` appears exactly once in
        //    `initial_request_order` and remains live (replay rejected).
        mgr.compact_initial_request_order();
        let (_, target_pair_hash) = mgr.hash_initial_request_keys("id_same_ms", "target_nonce");
        let order_matches = mgr
            .initial_request_order
            .iter()
            .filter(|(pair, _)| *pair == target_pair_hash)
            .count();
        assert_eq!(
            order_matches, 1,
            "compaction must drop same-ms tombstone and keep only the live entry"
        );
        assert!(
            !mgr.claim_initial_request_nonce("id_same_ms", "target_nonce", t),
            "re-inserted nonce must still reject replays"
        );

        // 4. Verify non-monotonic/expired re-insertion removes the stale `pair_hash`
        //    from `per_id` instead of leaving a duplicate that later evicts the live entry.
        let mut mgr2 = SessionManager::with_config(100, DEFAULT_SEEN_NONCE_CAP);
        // Pin front with a future timestamp so `prune_expired_initial_request_nonces`
        // stops at front while `expiring_nonce` is already expired at `t = 500`.
        assert!(mgr2.claim_initial_request_nonce("id_pin", "pin_future", 10_000));
        assert!(mgr2.claim_initial_request_nonce("id_exp", "expiring_nonce", 100));
        // Re-claim at t = 500 (> 100 + 100ms TTL): expired entry removed and re-inserted.
        assert!(mgr2.claim_initial_request_nonce("id_exp", "expiring_nonce", 500));
        let (id_exp_hash, exp_pair_hash) =
            mgr2.hash_initial_request_keys("id_exp", "expiring_nonce");
        let per_id_count = mgr2
            .initial_request_per_identity
            .get(&id_exp_hash)
            .map(|q| q.iter().filter(|p| **p == exp_pair_hash).count())
            .unwrap_or(0);
        assert_eq!(
            per_id_count, 1,
            "expired re-insertion must not leave duplicate pair_hash in per_id"
        );
    }
}
