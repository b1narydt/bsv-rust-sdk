# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `Peer::with_session_manager` lets hosts supply a `SessionManager` configured
  with a custom session idle TTL and replay-cache capacity. `Peer::new` retains
  the existing 15-minute/default-capacity behavior. A configured zero replay
  capacity is normalized to one so configuration cannot disable replay checks.
- `Script::bytes_eq` provides an explicit serialized-byte comparison while
  preserving `PartialEq`'s historical parsed-chunk semantics. Public rustdoc
  now calls out that semantically equal scripts can retain different wire
  encodings. (#42)

### Fixed

- Dropping an `AuthFetch`, or evicting one of its peers after a stale session,
  now releases the peer. The certificate-request listener held a strong
  reference to the `Peer` it is stored in, so every peer leaked together with
  its HTTP transport (a `reqwest::Client` and its TLS context) and its receive
  and response-dispatch tasks. Hosts that build an `AuthFetch` per request
  leaked memory linearly.
- `AuthFetchResponse::server_identity_key` now comes from the cryptographically
  verified sender of that exact response frame, rather than the cached
  handshake identity. This matches the TypeScript SDK and keeps response
  pinning bound to the signed message that produced the response. (#41)
- Bound contact-cache refresh to eight concurrent wallet decryptions while
  preserving wallet output-order replacement and best-effort failure skipping.
  Direct contact lookup remains sequential so its first-success selection stays
  deterministic. (#49)

## [0.8.1] - 2026-09-15

### Fixed

- Certificate authentication accepts a signed core with an empty verifier keyring
  only when the verifier's exact requested type maps to an empty field list.
  It retains subject, issuer, type and core-signature checks, rejects unexpected
  keyring entries for that request, and performs no field decryption. Other
  requests retain the existing decryption path.
- Certificate responses containing a locally requested metadata-only proof now
  require the verified frame identity to match the authenticated session peer,
  before replay marking, certificate completion or listeners. This includes
  mixed proof batches and refuses pending sessions. Existing signature wire
  semantics and the legacy nonempty-proof frame-identity behavior are unchanged;
  consumers still need session binding for those legacy responses. This remains
  a disclosed legacy seam without a verified issue tracker.
- BRC-52 certificate deserialization defaults an omitted keyring to empty.
  `decrypt_fields` still requires a nonempty keyring; this does not change the
  JSON signature preimage rules for authentication messages.
- Wallet prove-argument validation accepts an empty field list while preserving
  validation of supplied names and privileged reasons. Certificate retrieval
  still invokes the wallet's prove method for the exact verifier/type/fields.

- Crate packaging excludes the developer-local `.ref` symlink, allowing release
  archives to be produced from a fresh clone without that private reference path.
- Session-cap enforcement now uses the public live-session count, keeping the
  production capacity check and diagnostic API on the same path.
- Certificate-validation timing tests now assert the sequential path without the
  `network` feature and bounded concurrency with it, including stopping before
  a trailing certificate after an error. Single-worker builds are tested too.

## [0.8.0] - 2026-08-23

### Fixed

- **`LookupResolver` now queries overlay hosts concurrently with a fixed
  eight-request window.** Host failures remain best-effort, successful output
  lists are merged and deduplicated by `(beef, output_index)`, and total failure
  retains the existing error. This changes multi-host latency from the sum of
  host delays to bounded concurrent waves while preventing discovery-controlled
  host lists from creating unbounded network fan-out. (#48)
- **Breaking wire correction:** authentication messages now carry
  `VerifiableCertificate` values end-to-end, including the verifier keyring in
  `JSON.stringify(certificates)` parity with @bsv/sdk 2.4.1. Previously Rust
  discarded `keyring` both when receiving and sending, so TypeScript and Rust
  peers computed different `certificateResponse` signature preimages and a TS
  peer could not decrypt fields from a Rust response. The signed `fields` and
  `keyring` maps both preserve JSON insertion order during verification.
  `AuthMessage::certificates` and `Peer::send_certificate_response` therefore
  expose `VerifiableCertificate` rather than bare `Certificate`;
  `VerifiableCertificate::keyring` is now an `IndexMap` so
  an inbound signed map retains its wire order. Patched peers no longer
  interoperate with unpatched 0.7.1 Rust peers for certificate exchange because
  the corrected signed preimage intentionally includes `keyring`.
- **Certificate validation now proves selective disclosure is readable.** After
  subject and signature checks, Rust now rejects unrequested certifiers before
  unrequested types, then decrypts every revealed field with the verifier wallet,
  matching @bsv/sdk 2.4.1. Certificate discovery also forwards the requested
  certifier set to `list_certificates` instead of querying every certifier.
- **`Peer` owns a background receive task; callers no longer pump transport
  progress.** `initialResponse` frames route to nonce-keyed handshake waiters;
  general frames run in arrival order through one lazy worker per session, and
  control frames retain a separate 16-slot lane. Each general-worker queue is
  capped at 64 waiting frames with non-blocking newest-drop overflow, and live
  sessions are capped at 1024 with expired-first/LRU eviction so abandoned
  sessions cannot refuse a new handshake. Certificate-gated general frames wait
  only inside their own session worker while the receiver continues accepting
  the control response that releases them. The deferred-message queue and
  pending-initial-response store, including their expiry/overflow/flush
  machinery, are removed. Direct dispatch still returns its own error;
  background receive/dispatch errors are exposed through the bounded,
  best-effort `Peer::on_error()` receiver and never become sticky session state.
  No logging dependency was added.
- **Empty certificate responses match each @bsv/sdk 2.4.1 producer site.** A
  standalone `certificateRequest` receives signed `[]`; an embedded request in
  `initialRequest` retains `certificates: []`; the post-handshake and AuthFetch
  guards suppress empty standalone responses. Receiving `[]` notifies listeners
  but leaves the gate pending and does not poison later valid responses.
- **Handshake envelope bytes now match the real @bsv/sdk 2.4.1 constructors.**
  `initialRequest` and `initialResponse` always include the default
  `requestedCertificates: { certifiers: [], types: {} }`; `general` omits
  `initialNonce`; and `initialNonce` precedes `yourNonce` on the three message
  shapes where TS constructs them in that order. These are intentional wire
  changes from 0.7.1.
- **Every map in the signed certificate-response preimage preserves wire
  insertion order.** `VerifiableCertificate::decrypted_fields` and the
  decryption return value, locally produced verifier keyrings, and wallet
  `ProveCertificateResult::keyring_for_verifier` now use `IndexMap`, closing the
  same randomized JSON ordering class previously fixed for inbound `fields` and
  `keyring`. The Rust-to-TS vector carries `zeta, alpha, middle` in both maps.
- **Issued and discovered certificate maps retain deterministic order.**
  `MasterCertificate::issue_certificate_for_subject` accepts `IndexMap` and
  preserves it through encryption; `IdentityCertificate` keyring/decrypted maps
  and wallet-wire serialization do the same. `decrypt_fields` no longer mutates
  the serializable certificate.
- **Certificate delivery is lossless and ordered.** The bounded 32-entry channel
  has been replaced by sequentially awaited callbacks. Listener failures
  propagate. Matching @bsv/sdk 2.4.1, non-empty certificate validation is
  committed before listeners run, so a later listener failure does not roll it
  back.

### Changed — breaking

- `Peer::on_certificates()` has been removed. Register an async callback with
  `Peer::listen_for_certificates_received()` and remove it with
  `Peer::stop_listening_for_certificates_received()`. Callbacks return
  `CertificateReceivedFuture` (`Result<(), AuthError>`) so delivery backpressure
  and failures are observable.
- `AuthMessage::certificates` and `Peer::send_certificate_response` now use
  `Vec<VerifiableCertificate>` instead of `Vec<Certificate>` so the verifier
  keyring remains part of the signed wire value.
- `VerifiableCertificate::decrypted_fields`, its non-mutating
  `decrypt_fields` return value, constructor keyring, master-certificate
  keyrings, `ProveCertificateResult::keyring_for_verifier`, certificate issue
  fields, and identity discovery maps now expose `IndexMap<String, String>`
  instead of `HashMap<String, String>`.
- `SessionManager::update_session` now returns `bool` (`false` means the session
  was evicted) instead of `()`, and `reap_idle` returns the removed nonces so
  `Peer` can clean its nonce-keyed handshake and certificate waiters.
- `PeerSession` adds public `requested_certificates`; certificate-gate failure
  is deliberately not retained as session-wide error state.
- `Peer::process_next` and `Peer::process_pending` are removed. `Peer::new`
  starts receive processing immediately and therefore must be called inside a
  Tokio runtime. `Peer` is cloneable; its background task shuts down when the
  final handle is dropped.
- Embedded certificate requests retain Rust's deliberate proof-first wire
  order: `certificateResponse` is sent before the initiating call can emit its
  first `general` frame. @bsv/sdk 2.4.1 permits the opposite race; Rust keeps
  proof-first ordering so receivers never need to defer that first frame (#23).

### Fixed

- Bound `TopicBroadcaster` host submissions to 16 concurrent requests so a remote SLAP tracker cannot create an unbounded number of in-flight HTTP sends; every interested host is still contacted and every result is still collected. (#50)

## [0.7.1] - 2026-08-23

Fixes two regressions introduced by the certificate-verification work in 0.7.0. **0.7.0 is yanked**:
on it, BRC-103 certificate exchange fails for any certificate carrying more than one field.

### Fixed

- **Signed certificate payloads were re-serialised from a `HashMap`, so verification failed on the wire.** `serde_json` emits a `HashMap` in iteration order, which Rust randomises per process. 0.7.0 began verifying inbound certificate messages by re-serialising the received certificates to rebuild the signed preimage — the sender's order and the receiver's order differed, so the signature never matched. `Certificate.fields` and `RequestedCertificateSet.types` are now `IndexMap`, so a deserialise/serialise round trip reproduces the sender's bytes. This mirrors the reference, where a parsed JS object's insertion order is the order its keys appeared in the JSON text: verified against @bsv/sdk 2.4.1, whose re-`stringify` is byte-identical to the wire while a sorted re-serialisation is not. The maps that are wallet RPC data rather than signed auth JSON — `PartialCertificate.fields`, `AcquireCertificateArgs.fields`, `AcquireCertificateArgs.keyring_for_subject`, `CertificateResult.keyring` — are deliberately still `HashMap`.
- **Certificate signature verification depended on the receiving wallet's identity.** It verified through whichever wallet received the certificate. The reference constructs `new ProtoWallet('anyone')` for exactly this (`Certificate.ts:213-229`) — a certificate signature is made for the special `anyone` counterparty, so any party can check it and the outcome must not depend on who holds it. Now verifies through `ProtoWallet::anyone()`.

The regression escaped 0.7.0's tests because they sign and verify the same in-memory map inside one process, where the ordering trivially agrees. A sign / JSON round-trip / verify test now covers it, and `bsv-auth-axum-middleware`'s end-to-end HTTP suite — which is what caught this — passes 4/4 again.

### Changed — breaking

- `Certificate.fields` and `RequestedCertificateSet.types` are `IndexMap<String, _>` rather than `HashMap<String, _>`. A consumer storing these in its own `HashMap` needs `.into_iter().collect()` at the boundary.


## [0.7.0] - 2026-08-22

Wires this crate to the **official cross-implementation conformance corpus** from
`bsv-blockchain/ts-stack` — the same vectors the Go and TypeScript toolboxes are held to — and
fixes every disagreement it surfaced. `conformance/DIVERGENCES.md` is empty. The parity reference
for this release is **@bsv/sdk 2.4.1**.

### Changed — breaking

- **`RevealSpecificKeyLinkageResult.counterparty` / `RevealSpecificResult.counterparty` are now `Counterparty`**, not `PublicKey`, so they can carry the `self`/`anyone` sentinels the reference has always allowed. Previously the crypto completed and the result was discarded because the type could not hold a legal value. A caller matching on the old concrete key must now handle the sentinels. (0.6.0 shipped this; restated here for callers upgrading across both.)
- **`CertificateResult.verifier` is now `Option<String>`.** The reference types it as a string; this crate held hex bytes, so wire bytes `[104, 105]` surfaced as `"6869"` where the reference gives `"hi"`.
- **Optional arrays that the wire distinguishes are now `Option<Vec<_>>`.** The reference encodes absent as `-1` and empty as `0` and round-trips the difference; this crate collapsed both to an empty `Vec` in each direction. Affects `CreateActionArgs.{inputs,outputs,labels}`, `CreateActionOutput.tags`, `CreateActionOptions.{known_txids,no_send_change,send_with}`, `SignActionOptions.send_with`, `InternalizeActionArgs.labels`, `CreateActionResult.{no_send_change,send_with_results}`, `SignActionResult.send_with_results`, and the `Action`/`Output` siblings. `ListOutputsArgs.tags` and `BasketInsertion.tags` are deliberately unchanged — the reference collapses omitted and `[]` to the same encoding for those.
- **`ListOutputsArgs.offset` is now `Option<i64>`.** The reference documents negative offsets as a query mode — "outputs are returned newest first and offset of -1 is the newest output" — which `Option<u32>` could not express at all.
- **`Transaction::add_input` returns `Result`.** It accepted an input with no source reference; the reference rejects it.
- **`ecdsa_verify` returns `Result<bool>`.** It returned `false` for an infinity public key, conflating "this key is not a valid point" with "this signature does not verify".
- **`PeerSession` gains `certificates_required` and `certificates_validated`**, which the reference carries and this crate had no counterpart for.

### Fixed

- **Certificate exchange signatures failed after a JSON wire round-trip when a certificate had multiple fields.** Inbound verification re-serialized fields stored in a randomized `HashMap`, changing the bytes signed by the sender. Signed certificate fields and certificate-request type maps now preserve JSON insertion order, matching JavaScript object semantics and TypeScript senders.
- **Inbound certificate validation only worked when the receiver wallet used the special `anyone` identity key.** Certificate signatures are issued for the public `anyone` counterparty, but 0.7.0 tried to verify them through the receiver's identity-derived key. Verification now derives the public signing key directly, so ordinary receiver wallets validate correctly.
- **Compound BUMPs (BRC-74) were rejected.** `compute_root` used the number of serialized path levels as the tree height, where a level-0-only compound path needs it inferred from the largest leaf offset; odd right-edge nodes were not implicitly duplicated. Every official compound BUMP failed with "Mismatched roots" — the shape that occurs whenever one block proves two of a wallet's transactions, so ordinary production BEEF. The guard itself is retained: genuinely inconsistent compound paths still reject.
- **Inbound `certificateResponse` was dispatched with no verification** — no signature check, no session lookup, no `yourNonce` validation, no replay gate — and the identity handed to consumers was the raw envelope claim. Four of the five message types delegated to a handler that authenticates first; this one did not, and no `process_certificate_response` existed. It now performs the reference's full sequence before anything reaches a consumer. (#45)
- **Certificates arriving on `initialResponse` were delivered without content validation.** The peer identity was genuinely verified there, but certifier signatures, subject binding and agreement with the requested set were never checked. Now ports the reference's `validateInitialResponseCertificates`.
- **`Transaction::to_beef` resolved ancestry by placement rather than by txid**, so a valid repeated-ancestor DAG failed to re-serialize when the incomplete placement was reached first. `merge_transaction` and `Historian` shared the defect.
- **AES-192 was unsupported** across GCM and CBC.
- **Compact signatures accepted an out-of-range recovery id** (4); valid ids are 0..=3.
- **`PrivateKey::from_hex` rejected scalars at or above `n`** instead of reducing modulo the curve order.
- **`Script::to_asm` rendered `OP_0` as `0`**; the sweep also corrected `OP_1NEGATE`, `OP_CHECKLOCKTIMEVERIFY` and `OP_CHECKSEQUENCEVERIFY`.
- **`Transaction::add_output` accepted an output with neither satoshis nor `change`**, and **`SatoshisPerKilobyte::compute_fee` computed a fee for an input with no source value** — a silently wrong number that costs real satoshis.
- **`ECIES::electrum_encrypt` had no `noKey` mode**, so a legal reference call was unrepresentable.
- **The checksig parser was duplicated inline** in both spend paths rather than calling `TransactionSignature::from_checksig_format`. Behaviour-preserving, but two copies of signature parsing in a consensus-critical path can drift.

### Added

- `conformance/` — vendored official vectors pinned in `SOURCE`, `refresh-vectors.sh` so the pin cannot rot silently, a generated `COVERAGE.md` listing every upstream file including those not covered, and `DIVERGENCES.md`.
- `scripts/unwired-pub-fns.py` + a CI job: a ratchet against `pub fn`s that only tests reference. `dead_code` never fires on a `pub` item, which is how a fully implemented, fully tested `validate_certificates` sat unwired while the certificate path skipped validation. The predicate cannot separate a disconnected helper from a genuine entry point on its own, so the current set is baselined as reviewed and CI fails only on a new one.


### Changed

- **Breaking:** BRC-100 arrays whose binary wire format distinguishes omission (`-1`) from an explicit empty list (`0`) now use `Option<Vec<_>>`. This applies to `CreateActionArgs::{inputs, outputs, labels}`, `CreateActionOutput::tags`, `CreateActionOptions::{known_txids, no_send_change, send_with}`, `SignActionOptions::send_with`, `InternalizeActionArgs::labels`, `CreateActionResult::{no_send_change, send_with_results}`, `SignActionResult::send_with_results`, `Action::{labels, inputs, outputs}`, and `Output::{tags, labels}`. Callers must use `None` to omit a field and `Some(vec![])` to send or return an explicit empty array. `ListOutputsArgs::tags` and `BasketInsertion::tags` remain plain `Vec<_>` because their TypeScript wire paths collapse omitted and empty arrays.
- **Breaking:** `CertificateResult::verifier` is now `Option<String>` instead of hex-serialized `Option<Vec<u8>>`, matching the TypeScript result shape and UTF-8 wire decoder. Callers now pass and receive verifier text directly.
- **Breaking:** `ListOutputsArgs::offset` is now `Option<i64>` instead of `Option<u32>`, so callers can express the documented negative-offset query mode (for example, `Some(-1)` for the newest output). The wire processor continues to decode incoming negative offsets as absent, matching `@bsv/sdk` 2.4.1.
- **Breaking:** `ECIES::electrum_encrypt` now takes a `no_key: bool` argument, and `ECIES::electrum_decrypt` now takes an optional sender public key. Existing embedded-key callers pass `false` and `None`; sender-key-free ECDH callers pass `true` when encrypting and `Some(&sender_public_key)` when decrypting.

### Added

- Vendored and pinned 259 vectors from the official `bsv-blockchain/ts-stack` cross-implementation conformance corpus, with grouped hermetic Rust runners, a refresh workflow, generated all-corpus coverage ledger, and an explicit per-vector divergence ledger. The runners assert 258 vectors and preserve the upstream governed skip for `sdk.crypto.ecies.17`; the 5,116-vector script-evaluation file remains visibly out of scope.

## [0.6.0] - 2026-08-22

### Fixed

- **`Beef::to_binary_atomic` emits the BRC-95 dependency closure, byte-exact with TS.** It truncated `txs` after the subject in insertion order — keeping unrelated transactions that happened to precede the subject, silently dropping an ancestor merged after it, and carrying every bump whether referenced or not (the rust-mpc#352 shape; rust-wallet-toolbox's `serialize_beef_atomic` now delegates here). The walk now follows `input_txids` from the subject (derived from txids, not array position, so an unsorted beef gives the same bytes as a sorted one), stops at bump-proven or txid-only entries, drops everything else, prunes unreferenced bumps and re-indexes the survivors in first-use order, and writes the inner BEEF in dependency order. Byte-exact against every case of `test-vectors/beef_atomic_closure.json` and `beef_spend_closure.json`. Success is not a completeness guarantee: a subject whose parent is absent serializes as an Atomic BEEF of just the subject (TS does the same); `verify_valid` on the result is what reports the gap. (#44)
- **`Beef::to_binary` no longer re-emits the Atomic prefix** because an `atomic_txid` survived a parse — TS `toBinary` never does. A parsed Atomic BEEF that was merged into and re-serialized came back out framed as Atomic for a subject it no longer closed over. `atomic_txid` is a parse-side fact; `to_binary_atomic` is how Atomic BEEF is produced. (#44)
- **`Beef::to_binary` writes dependency order once the beef has been touched.** TS `toBinary` sorts before writing unless it can hand back its parse-time byte cache; a beef parsed by `from_binary` and not touched since re-emits its input bytes, and anything built or merged since serializes in `sort_txs()` order. Callers no longer have to remember to sort before writing. Mechanism, for the record: TS never clears `needsSort` in `fromReader` — the round-trip identity comes from `rawBytesCache`, which `getSerializedBytes` hands back while the captured transaction/bump state still matches (so `mergeBump`'s `markMutated(false)` invalidates the cache and the next `toBinary` sorts; `synchronizeNestedBumpMutations` catches in-place leaf edits). This port keeps one private `needs_sort` flag instead: cleared by `from_binary` and `sort_txs`, set by every mutating method. Residual divergence: a PARSED beef whose public `txs`/`bumps`/`version` fields are edited directly still emits its parse order here, where TS would notice the cache-state mismatch and re-sort — call `sort_txs()` after direct field edits. (#44)
- **The sort matches TS `sortTxs`.** Kahn's algorithm in array order placed dependents by discovery, not by the reference's round-bucketed order, and treated every entry alike; TS partitions first (unsortable entries lead, then input-less txid-only entries, then proven transactions in their existing order, then dependents). Pinned byte-exact by `test-vectors/beef_sort_order.json`. (#44)
- **`Beef::merge_bump` flags the bump leaf as a txid leaf and clears the proven transaction's `input_txids`**, as the TS `bumpIndex` setter does. Without the leaf flag, structural verification (which reads txid leaves) could not see a merged proof; without clearing the inputs, a proven transaction was still chased as a dependent. (#44)
- **`Beef::merge_raw_tx` / `merge_beef` replace an existing entry in place** rather than remove-and-append, preserving the relative order the sort's tie-breaks read. A txid-only entry never downgrades a full transaction; a full transaction upgrades a txid-only one; `bump_index` is always re-derived against this beef's bumps. (#44)
- **`BeefParty::merge` routes through `Beef::merge_beef`.** It copied `other`'s entries verbatim, carrying `bump_index` values that indexed `other`'s bumps array into a differently-indexed one — a transaction could claim a bump that proves something else. Bumps now dedupe by (height, root) and every merged transaction's proof is re-derived. (#44)
- **`MerklePath::combine` no longer panics on a shorter path.** It walked `other`'s levels by `self`'s level count. Two BEEFs that both parse cleanly can carry paths with the same block height and the same computed root but different tree heights — a one-leaf path whose leaf hash IS the other's root — and `Beef::merge_bump` pairs exactly those and combines them, so `host.merge_beef_from_binary(other)` panicked with index out of bounds on remote input. TS reads past the end of the shorter array and throws a catchable TypeError, leaving its host usable. `combine` now refuses a tree-height mismatch by name and leaves both paths untouched. (#44)
- **A zero-height BUMP no longer panics the parser.** `0200beef01010000` (V2, one BUMP whose tree-height byte is 0, no transactions) hit `path[0]` on an empty path and panicked with index out of bounds — reachable from any wire input, where TS throws a catchable error from the `MerklePath` constructor. `MerklePath::new`/`from_binary` now reject an empty path, and every level-0 read on a `MerklePath` (whose `path` is a public field) is guarded: `compute_root`, `trim`, `Beef::merge_bump`, `verify_valid` (which errors on an empty bump, as TS does), and the txid-to-bump lookups. A `bump_index` past the end of `bumps` fails verification and is never used to index. (#44)
- **`Beef::merge_beef` merges graph-built entries as graphs.** TS `mergeBeefTxEntry` routes an entry holding a `Transaction` object (`_tx`) through `mergeTransactionGraph`, which merges its merkle path and descends `sourceTransaction`; only raw entries (`_rawTx`) are merged alone. This port merged every full entry alone, so merging a beef whose ancestor entry had been removed (or reduced to txid-only) lost the ancestor even though it still hung off the dependent's `Transaction` — a transaction gone and `verify_valid` flipped to false where TS says true. An entry whose `Transaction` carries a `merkle_path` or a `source_transaction` on any input now goes through `merge_transaction`. Pinned by the `D`/`D2` scenarios of `test-vectors/beef_ts_differential.json`.

  **Not full parity, by choice.** TS's predicate is `_tx != null`, and `BeefTx.tx` is a lazy getter that materializes `_tx` from the raw bytes on first access — `findAtomicTransaction` then links the graph into those objects **in place**. So in TS a *parsed* entry starts without a graph and acquires one the moment anything reads it, and the `_tx` branch fires from then on: parse → `findAtomicTransaction` → `removeExistingTxid` → `mergeBeef` restores the removed ancestor. `Beef::find_atomic_transaction` here returns a tree without mutating the beef — a read that silently rewrote the receiver would be the greater surprise in Rust, and it is what keeps the bound above meaningful — so a parsed entry stays graph-free and that removal stands. Pinned as scenario `D3`. (#44)
- **Parsing no longer pre-links `source_transaction` on every entry; `into_transaction` returns the whole proof tree.** `from_binary` cloned each input's source into the entry one level deep, which pre-empted `into_transaction`'s own linking (it skips inputs that already have a source), so `Transaction::from_beef` handed back sources WITHOUT their merkle paths and without their own sources. TS `fromReader` links nothing; `findAtomicTransaction` builds the tree on demand. New **`Beef::find_atomic_transaction`** does that here — merkle path on every bump-proven ancestor, sources resolved below unproven ones, all the way down, built iteratively — and `into_transaction` uses it. (#44)
- **The proof tree is bounded, and no longer depends on the order `txs` arrives in.** Two defects in the first cut of `find_atomic_transaction`, both reachable from `Transaction::from_beef` on a caller-supplied BEEF:
  - It walked the `sort_txs` order and linked each ancestor as it went. A subject with one absent input sorts into `with_missing_inputs`, ahead of everything — so it was built before the ancestors it *could* resolve, and came back with none of them linked. TS's `addInputProof` is a walk from the subject with no ordering dependency, and returns the resolvable ancestor with its merkle path; so does this now. `from_beef(..).sign_all_inputs()` works again on a partial BEEF, as it did before `find_atomic_transaction` existed.
  - It cloned each built ancestor into every dependent, which is exponential in a diamond graph: a 4.7 KB BEEF naming 41 transactions (20 levels, each spending both transactions below) produced **2,097,151 nodes in 1.96 s**, against 40 nodes and 5 ms for TS. It is now **79 nodes in under a millisecond**, pinned by a regression test. TS assigns the same `Transaction` object everywhere an ancestor is spent, so its result is a DAG; `source_transaction` here owns its value (`Option<Box<_>>`), so that aliasing is not representable. The rule chosen instead: **every input the beef can resolve still gets its transaction — so satoshis and locking scripts are present at every level — but only the first placement of a given ancestor carries that ancestor's own ancestry.** Proven ancestors are unaffected (the walk stops at them in TS too). Total nodes are bounded by transactions + input edges.

    **The contract that follows, for callers.** The BEEF paths in this crate — `to_beef`, `merge_transaction`, `Historian` — resolve a repeated ancestor by txid, so they see complete ancestry wherever the beef holds it, whichever placement they reach first. Hand-walking `source_transaction` recursively does not: at a repeat placement you get the transaction and its merkle path, not that placement's own ancestry. Walk by txid over the beef, or use those paths. (#44)
- **`Transaction::to_beef` resolves ancestry by txid, not by the placement it happens to reach first.** It walked `source_transaction` recursively and failed at the first input whose source carried no ancestry — so a valid DAG whose ancestor is spent from two places (`great` proven; unproven `grandparent` spending it; unproven `parent` spending `grandparent`; a subject spending both `parent` and `grandparent`) errored with "has no source transaction" when the shallow placement came first, while TS re-serialized it. TS's `collectBEEFTransactions` keys by txid and fails only when a transaction is unresolvable anywhere in the graph; this now does the same, so the result no longer depends on input order. `Beef::merge_transaction` and `services::overlay_tools::Historian` had the same order sensitivity and are fixed with it. (#44)
- **`BeefParty::get_trimmed_beef_for_party` trims txid-only entries only.** It dropped any transaction the party knew, full ones included; TS `trimKnownTxids` removes `isTxidOnly` entries only, since a full transaction is validity data the rest of the beef depends on. Bumps left unreferenced by the trim are pruned and re-indexed. (#44)

### Added

- **`Beef::sort_txs` returns `BeefSortResult`** — `missing_inputs`, `not_valid`, `valid`, `with_missing_inputs`, `txid_only`, in TS `sortTxs` order. `Beef::get_valid_txids` exposes the `valid` partition without mutating. The report lists `valid` in array order at call time, so a repeat `sort_txs()` on an already-sorted beef can list the same set in a different order (TS memoizes the first result in `sortResultCache`; differential scenario `H`). (#44)
- **`Beef::verify_valid(allow_txid_only) -> BeefVerifyResult`** and **`Beef::is_valid`** — TS structural validation: atomic closure, no duplicate txids, no missing or unplaceable inputs, per-height merkle-root agreement across bumps, every `bump_index` names a bump carrying the txid, and dependency order. `roots` carries the per-height roots for a chain tracker to confirm. Also **`Beef::has_duplicate_txids`** and **`Beef::is_atomic`**. Verdicts pinned by `test-vectors/beef_invalid.json`, including the case TS accepts (trailing garbage, lenient parser). Unlike TS, `verify_valid`, `is_valid` and `get_valid_txids` take `&self` and do NOT reorder `txs` (TS sorts in place on the way in, so a TS caller's subsequent `toBinary` emits sorted bytes; a parsed beef verified here still emits its parsed order until merged or `sort_txs()`-ed — differential scenario `B`). (#44)
- **`Beef::merge_transaction`** — TS `mergeTransaction`: merges a `Transaction` with its `merkle_path` and, recursively, every `source_transaction` below an unproven input; this is the `graph_route` half of `beef_spend_closure.json`. Also **`merge_txid_only`**, **`merge_beef_tx`**, **`make_txid_only`**, **`trim_known_txids`**, **`find_bump`**. (#44)
- **`Beef::from_binary_strict`** — TS `fromBinaryView`: rejects trailing data, the verdict to apply at a wire boundary. `from_binary` and `from_hex` stay the lenient prefix parsers TS `fromBinary`/`fromString` are. (#44)
- **`BeefTx::set_bump_index`** — the TS `bumpIndex` setter: assigning a proof clears `input_txids`; clearing the proof re-derives them. (#44)
- **`BeefParty::get_known_txids_for_party` returns ascending txid order.** It returned `HashMap` key order, which is not stable between calls on one build, let alone between builds. `known_to` maps txids by hash, so there is no arrival order to preserve; sorting is what makes successive calls agree. TS returns `Object.keys`, i.e. the order the party learned them in — a documented divergence (differential scenario `C`), and every consumer of the list, trimming above all, is set-based. (#44)
- **`BeefParty::merge_beef_from_party`** — TS `mergeBeefFromParty`: merge and record every txid the incoming beef proves as known to that party. It reads `other` without reordering it (TS `getValidTxids` sorts the incoming beef in place); merged bytes agree, `other.txs`'s array order differs afterwards (differential scenario `C`). (#44)
- `tests/beef_ts_differential.rs` + `test-vectors/beef_ts_differential.json` (+ its generator under `test-vectors/generator/`) — a differential replay of call sequences the golden corpus does not pin, recorded from @bsv/sdk 2.3.1: merges after a sort, graph-built merges after removals, txid-only subjects, hostile bumps, party trimming. Where Rust deliberately keeps a TS side effect out, the test pins both sides. `tests/beef_hostile_input.rs` — the zero-height BUMP repro and out-of-range `bump_index` / empty-path cases across the merge and verify paths. (#44)
- `tests/conformance_beef_vectors.rs` — every case of every `test-vectors/beef_*.json` file, asserted per `test-vectors/README.md`: byte-exact for atomic/spend/sort, structural for merge, rule-named TS verdicts for invalid. (#44)

### Changed

- **Breaking:** `proto_wallet::RevealSpecificResult::counterparty` and `wallet::interfaces::RevealSpecificKeyLinkageResult::counterparty` now use `Counterparty` instead of `PublicKey`, so reveal-specific results can preserve every legal BRC-100 `WalletCounterparty`. Serde encodes the field as the string `"self"`, the string `"anyone"`, or the 33-byte compressed public key as hex. Callers that previously used or matched the `PublicKey` directly must now match `counterparty.counterparty_type` and read `counterparty.public_key` for the `CounterpartyType::Other` case.
- **Breaking:** `Beef` carries a private field (the TS `needsSort` flag), so it can no longer be built with a struct literal — use `Beef::new(version)` and assign `bumps`/`txs` or use the merge API. Known literal sites: rust-mpc `mpc-cosigner-core/src/ops/revocation_proof.rs` (tests) and `bins/enterprise-wallet/tests/enterprise_box_e2e.rs`. (#44)
- **Breaking:** `Beef::sort_txs` returns `BeefSortResult` instead of `()`; callers that ignore the value keep compiling. (#44)
- `BeefTx::from_tx` identifies an input by hashing its `source_transaction` when `source_txid` is absent (TS `materializeSourceTXIDs`). (#44)

## [0.5.1] - 2026-08-19

### Fixed

- **`ls_ship` bootstraps at the SLAP trackers, like `ls_slap`.** The resolver
  routed `ls_ship` through SLAP discovery — asking the network who hosts it —
  which on mainnet returns a single third-party registration, so every SHIP
  host-discovery (and therefore every `TopicBroadcaster` submit) lived or died
  on one stranger's uptime. Observed live 2026-08-19: the sole discovered host
  answered HTTP 500 and every broadcast failed with "All hosts failed for
  lookup service: ls_ship" while all four trackers served `ls_ship` correctly
  the whole time. TS `LookupResolver` resolves both SHIP and SLAP against its
  tracker set; now this SDK does too. Found by the PARAGON enterprise box's
  overlay-advert publish (rust-mpc#326).

## [0.5.0] - 2026-08-19

### Fixed

- **The sighash scope can no longer disagree with itself.** A signature commits to the scope twice — in the trailing four bytes of the preimage that is hashed and signed, and as the byte appended to the DER in the unlocking script — and a verifier recomputes the preimage from the byte in the script. This SDK let the two be set independently: `Transaction::sign` took a `scope` and computed the preimage under it, while `PushDrop::unlock` captured a `sighash_type` of its own and stamped *that* into the script (`P2PKH` and `RPuzzle` carried the same loose field). A mismatched pair compiled, signed, and produced a transaction the network rejects. `sighash_preimage` also ORed in `SIGHASH_FORKID` for the preimage while templates stamped the un-ORed value, so even a plain `SIGHASH_ALL` caller was split.

  `Transaction::sighash_preimage` now returns **`SighashPreimage`**, carrying the bytes and the effective scope serialized into them; its constructor is visible only inside `crate::transaction`. `ScriptTemplateUnlock::sign` takes `&SighashPreimage`, templates append `preimage.scope() as u8`, and no template stores a scope at all. One value, reachable only through the object built from it. `SighashPreimage` derefs to `[u8]`, so `hash256(&preimage)`-style callers are unaffected.

  TS achieves the same by computing `computeSignatureScope(signOutputs, anyoneCanPay)` once inside `sign` and feeding both halves (`PushDrop.ts:220,226,243`); Go likewise (`pushdrop.go:200-213,229`). This port's `sign` receives a preimage rather than a transaction, so the scope rides along with it. **`PushDrop::unlock` deliberately does not take TS's `signOutputs`/`anyoneCanPay` pair** — that would put a scope back on the template. `PushDrop::default_sighash_type()` is the same value TS's defaults compute.

### Removed

- **`PushDropSigner`, `PushDrop::unlock_with_signature`, `PushDropUnlock::from_signature`** — the supplied-signature seam made `sign(preimage)` silently discard its argument and emit a script with no binding between the signature and the transaction. Neither reference SDK has such an arm. Its intended consumer (an MPC box whose ceremony runs once for the whole transaction) never used it: it calls the public **`push_drop_unlocking_script`** directly, which stays.
- **`P2PKH::sighash_type` and `RPuzzle::sighash_type` fields** — the scope now arrives with the preimage.

### Changed

- **`PushDrop::unlock` defers signing, as TS does.** It signed on the spot through `wallet.create_signature`; TS's `PushDrop.unlock` returns `{ sign, estimateLength }` and signs nothing until the transaction machinery asks. Signing on the spot locked out the callers that need PushDrop most — a wallet with no local key (an MPC vault, an HSM) produces a signature by running a ceremony ONCE for the whole transaction, so `unlock` would convene a second one at the wrong moment. Such callers hand-rolled the one-push script assembly instead, duplicating it per site. `unlock` is now synchronous and returns **`PushDropUnlock`**, which implements `ScriptTemplateUnlock` (`sign(&preimage)`, `estimate_length() == 73`); a caller that only wants the bytes calls the public `push_drop_unlocking_script` directly. **Breaking:** `unlock` loses its `preimage` and `sighash_type` arguments, is no longer `async`, and returns `PushDropUnlock` rather than `UnlockingScript`.

- **`ScriptTemplateUnlock::sign` is `async`, and `Transaction::{sign, sign_all_inputs}` are `async` in consequence.** TS's unlocker signs through a `Promise` because signing is not always a local computation. Rust's synchronous trait meant `PushDropUnlock`'s wallet arm — which awaits `create_signature` — had to REFUSE inside `sign()` and be driven through a separate `sign_async`, so a wallet-arm unlocker handed to `Transaction::sign` failed at runtime: a compile-time error wearing a runtime costume, and two signing entry points where TS has one. There is now exactly one. `#[async_trait]` rather than a native `async fn` in trait, because `Transaction::sign` drives templates as `&dyn ScriptTemplateUnlock` and native async fns are not dyn-compatible; `async-trait` was already a hard dependency, so no new one. P2PKH and R-Puzzle sign with a local key, so their futures never yield. **Breaking:** callers of `Transaction::{sign, sign_all_inputs}` add `.await`; `PushDropUnlock::sign_async` and `PushDropUnlock::unlocking_script` are gone, both replaced by the trait's `sign`.

- **PushDrop normalises DER as TS does.** The bare DER is now PARSED and RE-SERIALIZED (`Signature::from_der` → `TransactionSignature::to_checksig_format`), where the old code appended the sighash byte to whatever the signer returned. For canonical DER — what `create_signature` and an MPC ceremony both produce — the bytes are unchanged; non-canonical input is now refused at assembly, naming PushDrop, instead of being relayed into a transaction that fails later somewhere unhelpful. `S` is untouched: TS's `toChecksigFormat` does not force low-S either.

- **`ScriptTemplateUnlock::estimate_length` is synchronous.** An estimate is arithmetic over the template's own fields; Go's is `EstimateLength() uint32`, and TS's returns a Promise only because `Transaction.fee()` awaits it while passing `(tx, inputIndex)` — parameters this port does not take. `sign` stays `async`.
- **`ScriptTemplateUnlock` implementors must be `Sync`, and `Transaction::sign` takes `&(dyn ScriptTemplateUnlock + Sync)`.** This is fallout from `sign` going async: `Transaction::sign` holds its template across an `.await`, and `&T` is `Send` only when `T: Sync`. The bound is written at that one call site rather than as a supertrait, so it does not leak into `Box<dyn ScriptTemplateUnlock>` or into generic code over `T: ScriptTemplateUnlock` — but it is unavoidable wherever `sign` is implemented, because `#[async_trait]` boxes `sign`'s future as `+ Send` and that future captures `&self`. A template holding an `Rc` or a `RefCell` cannot implement `sign` no matter what the supertrait list says.
- **`P2PKH::unlock` and `RPuzzle::unlock`** take `&SighashPreimage` instead of `&[u8]`.

### Compatibility

This release pairs with a **`bsv-wallet-toolbox`** release: published 0.7.1's `signer/complete_signed.rs` calls `Transaction::sign`, which is `async` as of this version, so 0.7.1 does not compile against it.

## [0.4.0] - 2026-08-13

### Fixed

- **`Script` preserves the bytes it was parsed from.** Script decoding is deliberately permissive so that callers can inspect malformed scripts, but `to_binary()` re-serialized from the parsed chunks — so a read-only parse/serialize round trip silently REPAIRED a truncated or non-canonical push, and the bytes that went back out were not the bytes that came in. `Script::from_binary`/`from_hex` now retain the original bytes and `to_binary()` returns them verbatim; any mutation (`from_chunks`, chunk removal, …) drops that cache and falls back to re-serializing. `PartialEq`/`Eq` are hand-written over the chunks alone, keeping equality's historical meaning: the raw bytes are a serialization cache, not part of the semantic representation.

- **`ProtoWallet` wraps the key deriver, not its root key.** *(breaking)* TS builds its wallet from the deriver — `new ProtoWallet(args.keyDeriver)` — and its constructor accepts either a root key or a `KeyDeriverApi`. The Rust port reached past the interface and rebuilt from `root_key()`, which silently discarded two things the deriver carries: an identity that differs from the root, and derive operations that deliberately fail. For a threshold wallet — identity `Q`, no local private key, a throwaway root that exists only to satisfy construction — `get_public_key { identity_key: true }` returned the THROWAWAY's public key instead of `Q`, and real derivations answered with throwaway-derived keys instead of erroring. No error, no crash: a certificate acquired that way is bound to a key that differs on every construction and that nobody controls. `ProtoWallet`'s field is now `Arc<dyn KeyDeriverApi>` and `from_key_deriver` takes one. Every `ProtoWallet` operation already went through trait-shaped methods, so nothing changes for a concrete deriver.

### Added

- **`AuthFetchResponse::server_identity_key`** — the hex identity key of the server authenticated by the BRC-103 handshake, so a caller can pin the peer it expected to contact rather than trusting the URL it dialled. Populated on every successful authenticated `fetch`; `None` only for a response deserialized outside that flow.

## [0.3.4] - 2026-07-28

### Fixed

- **`AuthFetch` now enforces the BRC-103 signed-header set, as TS does.** The signed set is fixed by the protocol — `x-bsv-*` (excluding the `x-bsv-auth-*` transport headers), `content-type` with its parameters stripped, and `authorization` — and every other implementation already agreed on it: TS `AuthFetch` filters to exactly that set and **throws** on anything else, TS `@bsv/auth-express-middleware` and Rust `bsv-auth-axum-middleware` both rebuild the signature preimage over the same set. Rust's `AuthFetch` was the sole outlier: it signed *every* header it was handed.

  The consequence was not a dropped header but a broken request. A caller passing, say, `X-Vault-Id` signed a preimage containing it while the server rebuilt one without it, so the signatures could never match and the request failed as `401 Mutual-authentication failed!` — an error naming nothing that would lead anyone to the header. Silently filtering instead would be no better: for a routing header (a tenant or vault selector) the caller would believe it was sent and the request would land on the wrong resource.

  `AuthFetch` now refuses such a request at the call site with an error naming the offending header and stating the rule, and rejects caller-supplied `x-bsv-auth-*` headers outright. **Behaviour change:** a request that previously failed with a server-side 401 now fails locally with `AuthError::InvalidMessage`. No request that previously succeeded is affected — the rejected set is exactly the set that could never have authenticated.

### Fixed

- **`ProtoWallet::create_hmac` / `verify_hmac` now key the HMAC with the MINIMAL big-endian encoding of the symmetric key, matching TS.** TS `ProtoWallet.createHmac` keys with `key.toArray()` — no length argument — so a derived symmetric key whose leading byte is zero is a **31-byte** HMAC key there. Rust keyed with a fixed 32 bytes (`SymmetricKey::to_bytes`), so for roughly **one derived key in 256** the two stacks produced different digests: no error, no crash, the HMAC simply failed to verify against a TS peer. That reaches real interop surfaces — BRC-103 nonce verification and MessageBox — so it is a correctness bug, not a cosmetic divergence. New `SymmetricKey::to_hmac_key_bytes()` carries the encoding, including `BigNumber`'s rendering of zero as a single `0x00` rather than an empty slice. AES keying is untouched: that uses the full 32 bytes on both stacks. Found while porting the TS delegated-crypto path to Rust; pinned by a test that constructs a leading-zero key deliberately, since a random key exercises the bug only 1 time in 256.

### Added

- **Blanket `impl WalletInterface for Arc<W>`** (including `Arc<dyn WalletInterface>`). In TS a wallet is passed by reference and `new AuthFetch(wallet)` imposes nothing on the caller; the Rust translation is `AuthFetch<W: WalletInterface + Clone + 'static>`, and the natural wallet to hand it — `ProtoWallet` — is not `Clone`, because its `KeyDeriver` owns an `RwLock` shared-secret cache. That type's own docs say it is *"safe to share via `Arc`"*, so `Arc` was always the intended sharing mechanism and the `Clone` bound was the only obstacle.

  Without this, every consumer wrote the same newtype-over-`Arc` plus a 28-method delegation block purely to satisfy the bound — three independent copies in one downstream repo alone, ~750 lines of pure ceremony. `Arc<ProtoWallet>` now satisfies `WalletInterface + Clone` directly. Purely additive: no existing impl changes meaning.

- **`wallet::KeyDeriverApi` trait**, mirroring the `KeyDeriverApi` interface upstream TS declares at `wallet/KeyDeriver.d.ts` — the same seven members (`root_key`, `identity_key`, `derive_public_key`, `derive_private_key`, `derive_symmetric_key`, `reveal_counterparty_secret`, `reveal_specific_secret`), plus `identity_key_hex` as a provided method. Rust had the members but only as inherent methods on `KeyDeriver` and `CachedKeyDeriver`, so `class KeyDeriver implements KeyDeriverApi` had no Rust counterpart and a deriver could never be named abstractly.

  The consequence was that key derivation could not be decoupled from a locally-held root key. A deriver whose identity key is a joint or threshold public key — private half distributed as shares, no local root — is inexpressible when every signature demands the concrete struct, and the downstream workaround was ~912 lines. The trait is object safe (`&self` throughout, no generics, no `Self` returns, no associated types), so callers hold `Arc<dyn KeyDeriverApi + Send + Sync>`; `root_key` stays by reference because `ProtoWallet`'s Schnorr DLEQ proof passes it onward borrowed. Both impls are pure delegation to the existing inherent methods, which are unchanged — zero behaviour change, purely additive.

- **`CachedKeyDeriver::reveal_counterparty_secret` and `reveal_specific_secret`** — the two `KeyDeriverApi` members it was missing, leaving it with five of seven where `KeyDeriver` had all seven. Both delegate uncached to the inner `KeyDeriver`, which already memoizes the counterparty ECDH shared secret these calls depend on; a second cache layer would duplicate its eviction policy for no gain.

## [0.2.89] - 2026-07-12

### Added

- **`serde` feature split out of `network`** — a new `serde = ["dep:serde"]` feature provides the type-level `Serialize`/`Deserialize` derives on the wallet/certificate/remittance/kvstore data types **without** pulling the async network stack (`tokio`/`reqwest`/`tokio-tungstenite`). `network` now depends on `serde`, so existing `--features network` consumers are unchanged. Enables `wasm32-unknown-unknown` builds that need cert/wallet (de)serialization but not the network clients.
- **`wasm-js` feature** (`= ["getrandom/js"]`) — explicit, opt-in selection of the `getrandom` browser/Node backend for `wasm32-unknown-unknown`. The SDK no longer *forces* the `js` backend; wasm consumers choose their entropy source (browser/Node via `wasm-js`, or a custom/attested backend for WASI/enclave hosts). A wasm build with no chosen backend now fails to compile rather than silently trusting the host RNG.
- **`MasterCertificate::issue_certificate_for_subject`** now takes a `get_revocation_outpoint` callback and an optional `serial_number`, matching TS `@bsv/sdk` `issueCertificateForSubject(..., getRevocationOutpoint, serialNumber?)`. The callback receives the finalized base64 serial and returns the revocation outpoint (default reproduces the TS sentinel exactly). **Breaking**: callers must pass the callback + serial args.

### Fixed

- **KVStore interpreter field extraction** — `kv_store_interpreter` now uses `PushDrop::decode()` (matching TS `kvStoreInterpreter`) instead of hand-walking script chunks. The old logic assumed data pushes precede opcodes, but the default PushDrop "before" layout is `<pubkey> OP_CHECKSIG <fields…> OP_DROP…`, so it grabbed the pubkey, hit `OP_CHECKSIG`, and returned `None` for every valid token.
- **Certificate revocation-outpoint serialization now byte-matches TS `Certificate.toBinary`** — including the default sentinel. TS serializes a no-`.vout` outpoint (`"00".repeat(32)`) as `txid(32) || varIntNum(NaN)` = `0xff` + 8 zero bytes; the Rust default now emits the identical 41-byte encoding (previously emitted a diverging 33-byte form and dropped the block for dot-less outpoints), so Rust- and TS-issued certs with default revocation share an identical signing preimage.

### CI

- Test/build matrix now covers every feature shape (`default` / `serde` / `network`) plus a `wasm32-unknown-unknown + serde,wasm-js` build, guarding the new shapes against regression.

### Known issues

- Certificate signed-field **name sort order** diverges from TS (`localeCompare` vs byte-sort) for mixed-case/non-ASCII field names — see [#37](https://github.com/b1narydt/bsv-rust-sdk/issues/37). Low real-world risk (ASCII/camelCase names agree); needs a cross-SDK spec decision.

## [0.2.85] - 2026-05-24

### Added

- **`SymmetricKey::encrypt_with_iv(plaintext, iv: &[u8; 32])`** (#33) — test-only deterministic AES-256-GCM encryption with a caller-supplied 32-byte IV. **Production code MUST continue to use `encrypt()`** — IV reuse with the same key breaks AES-GCM authenticity. Required for cross-implementation conformance byte-locks (MPC-Spec §06.16 / ADR-0030, tracking issue B1nary-Calhoun-Partnership/MPC-Spec#9). Same key derivation, same AAD framing, same output layout `IV(32) || ciphertext || authTag(16)` — only the IV source differs. Mirrors the established bsv-mpc precedent `wrap_round_message_deterministic`.
- **`ProtoWallet::encrypt_with_iv_sync(plaintext, protocol, key_id, counterparty, iv: &[u8; 32])`** (#33) — wallet-layer analog of `SymmetricKey::encrypt_with_iv`. Routes through the same `KeyDeriver::derive_symmetric_key` path as the production `encrypt_sync` so the byte-locked output matches end-to-end. Same security caveat applies — test-only.

### Tests

- `test_encrypt_with_iv_deterministic` + `test_encrypt_with_iv_decrypts_via_encrypt` on `SymmetricKey`. Hard-coded `EXPECTED_HEX` regression fence on the deterministic path.
- `test_encrypt_with_iv_sync_byte_locks_under_fixed_inputs` on `ProtoWallet`. Hard-coded `EXPECTED_HEX` byte-lock proving the wallet-layer key derivation is byte-identical between `encrypt_sync` and `encrypt_with_iv_sync`.

## [0.2.84] - 2026-05-06

### Fixed

- **Top-level `OP_RETURN` is a successful early termination, not a hard failure** (#30) — pre-Genesis BSV treated `OP_RETURN` as `ErrInvalidScript`; post-Genesis it cleanly exits the script with validity decided by the current stack. The interpreter now matches `ts-sdk Spend.ts:902-913` and `go-sdk operations.go:585-598`. Required by every BSV covenant pattern (STAS-3, sCrypt-emitted contracts) that ends with `OP_RETURN` as a success marker.
- **`OP_RETURN` inside an open `OP_IF` defers termination until matching `OP_ENDIF`** (#30) — the previous unconditional jump to end-of-script left `if_stack` non-empty and triggered the post-loop balance check, returning `ErrUnbalancedConditional` on scripts that TS/Go canonical accept. Adds `Spend::returning_from_conditional` mirroring TS field; `step()` gate is now `in_exec = !returning_from_conditional && all_true(if_stack)` (matches `Spend.ts:641 isScriptExecuting`); `OP_ENDIF` in the skip path jumps to end when `if_stack` becomes empty (matches `Spend.ts:1435-1436`).
- **BIP-143 `hashPrevouts` / `hashSequence` input ordering for `input_index > 0`** (#30) — previously placed the current input's outpoint/sequence at position 0 in the preimage regardless of `input_index`, only correct for `input_index == 0`. Multi-input spends signing input >0 (STAS-3 covenant + funding-input pattern, BRC-29 batch payments) produced invalid signatures. Splice the current input back in at `input_index` to match `ts-sdk TransactionSignature.ts:142-183` and `go-sdk transaction/txinput.go:52-78`. Surfaced by 6-of-12 P2PKH conformance vectors failing at input 1.
- **`Spend::sighash_preimage` `input_index` bounds enforcement** (#30) — the precondition guard at function entry was `debug_assert!`, stripped in release. Out-of-range `input_index` would silently drop the current input from the splice loops, producing a syntactically-valid but invalid signature. Promoted to `assert!` so release builds enforce the signing-correctness invariant. (Quaakee F30-3 review fix.)

### Added

- TODO note in `OP_RETURN` handler documenting the deliberate post-Genesis-only divergence from `ts-sdk Spend.ts:903-905` (TS errors when `hasExplicitFlags() && !isAfterGenesis()`; Rust matches go-sdk and assumes Genesis is active — true for all live BSV networks since 2020-02-04). (Quaakee F30-8 review fix.)

### Tests

- 5 new `OP_RETURN` behavioral tests: falsy-stack → `Ok(false)`, `OP_FALSE OP_RETURN <data>` data-carrier idiom, `OP_RETURN` inside an unexecuted `OP_IF` branch, `OP_RETURN` inside an executing `OP_IF` (deferred termination), `OP_RETURN` nested inside two `OP_IFs`.
- Strengthened `sighash_preimage_orders_by_input_index` — both sequences were `0xffffffff` so the hashSequence ordering swap was a no-op. Distinct sequences (`fffffffe`, `fffffffd`) plus a new assertion on `preimage[36..68]` now lock down the hashSequence section in addition to hashPrevouts.

## [0.2.83] - 2026-05-05

### Added

- **Arcade broadcaster** (#32, EXPERIMENTAL) — POST `/tx` (no `/v1/` prefix), `Content-Type: application/octet-stream`, no auth. Asserts `{"status":"submitted"}` on a 202 and returns the locally-computed canonical txid (`Transaction::id()`). Module doc carries an EXPERIMENTAL warning + pinned full-SHA upstream reference (no `@bsv/sdk` parity reference exists yet).
- **Full TS `SHIPBroadcaster.ts` parity for `TopicBroadcaster`** (#32):
  - **Three-field `AckPolicy`** mirroring TS lines 67-71 — `require_from_all_hosts`, `require_from_any_host`, `require_from_specific_hosts`, each accepting an `AckTopics` selector (`All` / `Any` / `List(Vec<String>)`). Compound checks evaluate in canonical order (AllHosts → AnyHost → SpecificHosts) with three distinct error codes (`ERR_REQUIRE_ACK_FROM_{ALL_HOSTS,ANY_HOST,SPECIFIC_HOSTS}_FAILED`).
  - **5-min `interestedHostsCache` + in-flight dedup** — `Arc<Mutex<InterestedHostsCache>>` with leader/follower pattern via `tokio::sync::broadcast`. Concurrent broadcasts share one SHIP query rather than firing duplicates. Cache untouched on leader error (matches TS finally-block at lines 487-488).
  - **`offChainValues` body framing** — `TaggedBEEF.off_chain_values: Option<Vec<u8>>`. When set, the request body is `varint(beef.len()) || beef || off_chain_values` and the `x-includes-off-chain-values: true` header is added (matches TS lines 100-110). New public method `broadcast_beef_with_off_chain` since the Rust SDK has no `Transaction.metadata` facility.
  - **Concurrent host fan-out** via `futures::future::join_all` (matches TS line 213 `Promise.all`); wall-clock is now max(host_latency) instead of sum.
  - **Partial-success message** appends per-host failure details so 1/10 vs 9/10 success is visible to operators.
- **Typed structured fields on `BroadcastResponse` / `BroadcastFailure`** (#32, Quaakee F32-2 review fix) — `competing_txs: Option<Vec<String>>`, `txid: Option<String>` (failure path), `more: Option<serde_json::Value>` (raw upstream JSON). Mirrors TS `Broadcaster.ts:11-34`. Programmatic callers can now recover ARC's `competingTxs`, failure-path `txid`, and RFC-7807 problem-details fields structurally rather than regex-parsing description text. Both structs derive `Default`.
- **`broadcast_beef_with_off_chain` public API** on `TopicBroadcaster` (#32) — explicit off-chain-payload submit; the SDK's `Transaction` has no `metadata` bag, so callers pass off-chain bytes directly.
- **`Transaction::to_bytes_ef`** (#32) — sibling of `to_hex_ef` returning `Vec<u8>`. Used by ARC for canonical octet-stream wire form.
- **`WhatsOnChainBroadcaster::wait_for_visibility`** (#32) — bounded exponential backoff (≈ `0, 2s, 6s, 14s, 30s, 60s`) waiting for a tx to appear via WoC GET. Bails fast on 400/401/403 (caller-side errors no amount of waiting will fix).
- **Network error classification helper `classify_reqwest_err`** (#32, Quaakee F32-13 review fix) — distinguishes `NETWORK_TIMEOUT` / `NETWORK_CONNECT` / `NETWORK_REQUEST` / `NETWORK_ERROR` via `reqwest::Error::is_*()` predicates with `source()` chaining preserved in the description. Applied at all 4 broadcaster send-error sites + WoC body-read site. Retry policies can now branch on transient (timeout/connect) vs permanent (request-build) class.

### Fixed

- **ARC: canonical octet-stream + binary EF body** (#32) — Content-Type now pairs with raw binary bytes (was hex-string body). `X-Api-Key` replaced with `Authorization: Bearer` per spec. Adds `XDeployment-ID: rust-sdk-{16-hex}` per canonical convention. Falls back to literal `rust-sdk-no-entropy` instead of panicking on `getrandom` failure (sandboxed/no-entropy environments).
- **ARC: 200 OK with error `txStatus` is a broadcast failure** (#32) — surfaces `DOUBLE_SPEND_ATTEMPTED`, `REJECTED`, `INVALID`, `MALFORMED`, `MINED_IN_STALE_BLOCK` plus any `ORPHAN` substring (case-insensitive in `txStatus` or `extraInfo`) as `BroadcastFailure`. Previously the Rust port reported these as success with txid set, which is dangerous in mint-and-merge flows where a `DOUBLE_SPEND_ATTEMPTED` would be persisted as confirmed.
- **ARC error description: prefer RFC-7807 `body.detail`** (#32, Quaakee F32-3 review fix) — canonical TS `ARC.ts:213-215` reads `body.detail`, the field real ARC servers actually emit. Rust now uses fallback chain `detail → description → title → message`.
- **ARC failure code = HTTP status** (#32, Quaakee F32-4 review fix) — canonical TS `ARC.ts:189-195` uses `response.status.toString()`. Structured `body.code` (when present) is now preserved on `more`. Cross-SDK retry policies keying on `code` now match.
- **ARC `MALFORMED_SUCCESS_BODY` extended to validate `competingTxs`** (#32, Quaakee F32-17 review fix) — must be a JSON array of strings per OpenAPI; non-array (or non-string elements) now surfaces as `MALFORMED_SUCCESS_BODY` rather than being silently coerced.
- **ARC success message includes `extraInfo`** (#32) — matches TS `ARC.ts:182` `message: \`${txStatus} ${extraInfo}\``.
- **WhatsOnChain: failure code = upstream HTTP status** (#32) — was hardcoded `"BROADCAST_FAILED"`. Matches TS `WhatsOnChainBroadcaster.ts:67-69`. Test updated.
- **WhatsOnChain: 64-char hex txid validation** (#32, Quaakee F32-18 review fix) — `trim_matches('"')` strips multiple quote layers; previously a 200 body of `"error: invalid"` would slip through as a "success" txid, poisoning STAS3's `wait_for_visibility` path. Tightens to `len() == 64 && all-ascii-hexdigit`.
- **WhatsOnChain: collapsed duplicate `Broadcaster` impls** (#32) — `WhatsOnChainBroadcaster` and `WhatsOnChainBroadcasterWithUrl` now share `broadcast_to_woc_url` so any future error-handling fix applies once.
- **WhatsOnChain: `Accept: text/plain` header** (#32) — matches canonical TS request shape.
- **`TopicBroadcaster` non-2xx response body now read** (#32, Quaakee F32-14 review fix) — overlay hosts emit `{"error": …, "code": …}` on failure; previously the body was dropped. Now read + truncated to `MAX_BODY_PREVIEW_CHARS` and embedded in the error string.
- **`TopicBroadcaster` follower path receives leader's actual error** (#32, Quaakee F32-20 review fix) — in-flight broadcast channel type changed from `HashMap<…>` to `Result<HashMap<…>, String>`. Concurrent followers now see the leader's real error (timeout / lookup-server 5xx / BEEF decode failure) rather than collapsing to `RecvError::Closed` and a generic "leader errored" string.
- **`TopicBroadcaster` BEEF decode-failure visibility** (#32) — when SHIP discovery returns adverts but every BEEF fails to decode, `ERR_NO_HOSTS_INTERESTED` description includes "(N SHIP advert(s) failed to decode — possible BEEF corruption)" so silent corruption is distinguishable from no-hosts.
- **Arcade callback headers gated on `callback_url`** (#32, Quaakee F32-11 review fix) — `X-CallbackToken` and `X-FullStatusUpdates` are now nested inside the `if let Some(callback_url)` branch. Without an URL the server has nowhere to deliver notifications.
- **`Spend::write_varint_to_vec` promoted to `pub(crate)`** (#32) — needed by `TopicBroadcaster` for off-chain body framing.

### Changed

- **`TopicBroadcasterConfig.acknowledgment_mode` → `ack_policy`** (#32) — type changed from `AcknowledgmentMode` enum to `AckPolicy` struct (three independent fields). The legacy `AcknowledgmentMode` enum is now `#[deprecated]`; convertible to `AckPolicy` via `From`/`.into()`. **Breaking** for callers using struct-literal init with the old field.
- **`serde_json` is now a non-optional dependency** — required by `BroadcastFailure.more: Option<serde_json::Value>` which is unconditionally available on the public type. Negligible binary-size cost (pure Rust, ~100KB).

### Tests

- **31 new tests across broadcasters** (#32):
  - 13 ARC tests including `MALFORMED_SUCCESS_BODY` for non-string txStatus / non-array competingTxs / non-array elements, `body.detail` (RFC-7807) preference, `body.code` routed to `more`, custom-headers passthrough, deployment-ID uniqueness per call, auth-bearer presence/absence.
  - 7 WhatsOnChain tests including hex-txid validation, network-error classification, body-read failure, `wait_for_visibility` schedule (success / 404-exhaustion / mid-budget / fast-bail-on-401 / network-error).
  - 7 Arcade tests including callback gate (assert headers absent without URL), 4xx/5xx body parsing, status-not-submitted MALFORMED.
  - 13 TopicBroadcaster tests including 6 ack-policy variants (list-named-only, any-host-any-topic, specific-host-missing, specific-host-passes, two compound-policy ordering tests), 3 cache tests (TTL hit, expired-not-returned, not-poisoned-on-leader-error), 5 off-chain framing tests (framed-body-and-header, no-framing-without, empty-vec-still-frames, varint-3-byte-boundary at BEEF len 253, end-to-end via public API), partial-success message format, all-hosts-fail surfaces `ERR_ALL_HOSTS_REJECTED`, `ERR_BEEF_PARSE` typed error.
- **2 new util tests** (#32) — `MAX_BODY_PREVIEW_CHARS` truncation lower/upper bounds.

## [0.2.82] - 2026-04-15

### Added

- **`Transaction::to_beef()`** (#28) — serializes a transaction and its source chain to BEEF V1 format by delegating to the existing `Beef` struct, so BUMP deduplication, topological sorting, and wire serialization go through one code path instead of an inline reimplementation. Matches TS SDK `Transaction.toBEEF()`.
- **`TopicBroadcaster::broadcast_beef(Vec<u8>)`** (#28) — broadcasts pre-built BEEF bytes directly. Lets callers that already hold BEEF (e.g. from `create_action` / `sign_action` results) skip the `Transaction → to_beef()` round-trip. `broadcast()` is refactored to share the HTTP/error-collection path via a shared `broadcast_beef_inner()`.

### Fixed

- **`TopicBroadcaster` sent raw tx bytes instead of BEEF** (#28, redo of reverted #26/#27) — overlay SHIP hosts parse bodies with `Transaction.fromBEEF`, so every Rust-SDK submission was rejected with `ERR_ALL_HOSTS_REJECTED`. `broadcast()` now calls `tx.to_beef()` and posts the BEEF body. Returns a clear error when an input lacks `source_transaction` (required to build BEEF) and validates that the assembled BEEF contains at least one BUMP before submitting.
- **`Beef::into_transaction()` dropped merkle paths on reconstruction** (#28) — proven txs carry their proof via `bump_index` into `self.bumps`, but `into_transaction()` wasn't copying the referenced `MerklePath` onto the subject tx or any source tx in the chain. Result: `from_beef → to_beef` round-trips lost proofs and re-serialized output differed from input. Now attaches `merkle_path` from the bump index on both the subject and any linked source transactions. Also returns an error on out-of-bounds `bump_index` instead of silently skipping, so corrupt BEEF surfaces immediately rather than producing a half-populated `Transaction`.
- **Silent failures in `TopicBroadcaster` error paths** (#28) — `unwrap_or_default()` on `tx.id()` produced an empty txid string on failure, and `unwrap_or_default()` on the `X-Topics` header silently dropped serialization errors. Both now propagate real errors. Per-host broadcast failures are collected and included in the `ERR_ALL_HOSTS_REJECTED` message instead of being swallowed, so operators can see which hosts rejected and why. The misleading "broadcast succeeded but..." wording on the final error has been corrected.

### Tests

- Added 5 tests covering the BEEF round-trip and broadcaster error paths: `to_beef` round-trip across all `beef_valid.json` vectors, byte-equal re-serialization, multi-tx source chain with topological ordering, missing-merkle-proofs error, missing-source-transaction error. Plus `into_transaction` coverage for merkle-path attachment on the subject (vector 0) and on a 2-tx source chain (vector 1).

## [0.2.81] - 2026-04-14

### Fixed

- **BRC-100 JSON wire-format parity with TS SDK** (#24) — two classes of drift in `HttpWalletJson` substrate types (`src/wallet/interfaces.rs`). Binary serializers under `src/wallet/serializer/` were already correct and are unchanged.
  - **`reference` field encoding**: `SignActionArgs.reference`, `AbortActionArgs.reference`, and `SignableTransaction.reference` now use `serde_helpers::bytes_as_base64` instead of `bytes_as_array`, matching the TS `Base64String` type. Previously, deserializing TS-produced JSON failed outright (`invalid type: string "dGVzdA==", expected a sequence`). `SignableTransaction.tx` correctly stays on `bytes_as_array` (TS type is `AtomicBEEF = Byte[]`).
  - **Default-valued field omission**: TS uses `JSON.stringify(args)` which omits `undefined` properties. Rust was emitting `"forSelf": null`, `"identityKey": false`, `"seekPermission": true`, etc. for fields the caller never set. Resolution: `BooleanDefaultTrue` / `BooleanDefaultFalse` newtypes gain a `none()` constructor returning `Self(None)`; all 22 `BooleanDefault*` field annotations now use `default = "BooleanDefault*::none"` + `skip_serializing_if = "BooleanDefault*::is_none"` so missing JSON deserializes to `None` (omitted on re-serialize) while explicit `true`/`false` round-trips intact. `Default::default()` still returns `Self(Some(default))` for runtime convenience, so no caller breaks. Also added `skip_serializing_if = "Option::is_none"` to 9 `Option<bool>` fields (`VerifySignatureArgs.for_self` + 8 `seek_permission` occurrences) and an `is_false` skip on `GetPublicKeyArgs.identity_key`. Verified against `rust-wallet-toolbox/tests/brc100_vectors.rs` reproducer: 49 pass / 8 fail → 57 pass / 0 fail.

## [0.2.8] - 2026-04-13

### Fixed

- **`write_send_with_results` empty-array encoding** (#23) — writer now emits the `NEGATIVE_ONE` varint sentinel (9 bytes of `0xFF`) for empty `sendWithResults`, matching BRC-100 canonical universal test vectors and the Go SDK wire format. Previously wrote `varint(0)`. Reader accepts both `0` and `NEGATIVE_ONE` as empty for backward compatibility. Affects both `serialize_create_action_result` and `serialize_sign_action_result` (shared helper in `src/wallet/serializer/create_action.rs`).

### Tests

- Added 8 BRC-100 universal test vectors, bringing wire-format coverage from 54 to 62 (all canonical vectors now covered): `getNetwork-simple-args`, `getVersion-simple-args`, `createAction-1-out-result`, `createAction-no-signAndProcess-{args,result}`, `signAction-simple-result`, `acquireCertificate-issuance-result`, `listCertificates-full-args`. All vector files are byte-identical copies from `universal-test-vectors/generated/brc100/`.

## [0.2.7] - 2026-04-13

### Added

- **`AuthFetch` HTTP 402 Payment Required auto-retry** (#21) — ports TS SDK `AuthFetch.handlePaymentAndRetry`. When a paid endpoint returns 402, `AuthFetch::fetch` now automatically reads `x-bsv-payment-version`, `x-bsv-payment-satoshis-required`, and `x-bsv-payment-derivation-prefix` from the response, derives a BRC-29 payee key (`Protocol { security_level: 2, protocol: "3241645161d8" }`, `keyID = "{prefix} {suffix}"`, `counterparty = serverIdentityKey`), builds a P2PKH locking script, calls `wallet.create_action`, and re-sends the request with an `x-bsv-payment` header carrying `{derivationPrefix, derivationSuffix, transaction}` camelCase JSON. Wire-compatible with TS AuthFetch.
- **`AuthFetch::fetch_with_options`** public API — accepts a `FetchOptions { payment_retry_attempts: Option<u32> }` for configurable retry limits. Default is 3 attempts, clamped to minimum 1.
- **Public types**: `FetchOptions`, `PaymentErrorLogEntry`, `PaymentRetryContext`, `PAYMENT_VERSION` constant. Re-exported from `bsv::auth::clients` and `bsv::auth`.
- **New `AuthError` variants**: `Payment(String)` for per-attempt failures (missing/invalid headers, no tx bytes from wallet), `PaymentFailed { attempts, max_attempts, message }` for retry exhaustion.

### Changed

- **Retry transaction regeneration** — intentional divergence from TS SDK: the Rust implementation regenerates the payment transaction on every retry attempt, rather than reusing a cached transaction when server parameters haven't changed. The TS cache (`isPaymentContextCompatible`) risks double-spend rejection if the server rebroadcasts the same tx on a second 402. Rust always creates a fresh `PaymentRetryContext` per attempt — safer, with identical wire behavior per attempt.
- Retry backoff is linear: `250ms × min(attempt, 5)`, matching TS `getPaymentRetryDelay` exactly.

## [0.2.6] - 2026-04-12

### Added

- **`Peer::listen_for_certificates_requested` / `stop_listening_for_certificates_requested`** (#19) — new public API mirroring TS SDK `Peer.listenForCertificatesRequested` / `stopListeningForCertificatesRequested`. Registered callbacks override the default auto-response so consumers can supply their own certificate-resolution logic. Observer channel exposed via `on_certificate_request()` continues to fire regardless of listener registration.
- **`OnCertificateRequestReceived`** public type alias (`dyn Fn(String, RequestedCertificateSet) + Send + Sync + 'static`) for the listener callback.

### Fixed

- **`Peer::dispatch_message` auto-responds to inbound `CertificateRequest`** (#19) — previously the `CertificateRequest` arm forwarded the message to the `certificate_request_tx` observer channel and returned `Ok(())` without invoking `send_certificate_response`. Downstream middleware (e.g. `bsv-auth-axum-middleware` 0.1.1) had to re-implement the auto-response round trip with a 500ms timeout workaround. Now ports the full TS `Peer.processCertificateRequest` flow: nonce verification, signature verification over `JSON.stringify(requestedCertificates)`, then listener-registered callbacks OR wallet-driven auto-response via `get_verifiable_certificates` + `send_certificate_response`. Same branching added to `handle_initial_request` (single-round-trip embed in `initialResponse.certificates`) and `complete_handshake` (separate follow-up `CertificateResponse`).
- **`Peer::send_certificate_response` signs outgoing messages** (#19) — the Rust port previously shipped `CertificateResponse` AuthMessages with `signature: None`, causing any receiver performing TS-parity signature verification to reject them. Now signs `JSON.stringify(certificates)` inline at the Peer level with `keyID = "{requestNonce} {peerNonce}"` and `counterparty = peerIdentityKey`, matching TS `Peer.sendCertificateResponse` exactly.
- **`AuthFetch` cert-exchange serialization matches TS `pendingCertificateRequests` semantics** (#19) — replaced the inline channel-drain (`process_certificate_requests`) with a registered cert-request listener. `fetch()` now polls an `Arc<Mutex<Vec<bool>>>` queue (30s timeout, 100ms interval — `CERTIFICATE_WAIT_TIMEOUT` / `CERTIFICATE_WAIT_POLL_INTERVAL`) before emitting its general message, and the listener sleeps `CERTIFICATE_POST_SEND_GRACE` (500ms) after sending the `CertificateResponse` before shifting the queue. Mirrors TS `AuthFetch.ts:131-264`.
- **`Peer` observer channel is non-blocking** — the three sites that push to `certificate_request_tx` now use `try_send` instead of awaiting `send`. A full buffer with no consumer can no longer stall `dispatch_message`.

## [0.2.5] - 2026-04-12

### Added

- **PushDrop `lock_position` support** — aligns with TS SDK parity for lock positioning in PushDrop script construction.

### Fixed

- **`AuthFetch` session reuse** (#18) — `AuthFetch::fetch()` now passes the cached `auth_peer.identity_key` to `get_authenticated_session()` after the first handshake, eliminating a redundant handshake on every subsequent request. Matches TS SDK behavior where `peers[baseURL].identityKey` is learned from the server's initial response and reused.
- **BRC-100 arg structs accept omitted optional fields** (#11/#12) — added `#[serde(default)]` to boolean, `BooleanDefaultTrue`, `BooleanDefaultFalse`, and `Counterparty` fields across 16 arg structs so TS SDK clients can omit optional fields without triggering 422 errors.
- **`Counterparty::default()` now returns `Uninitialized`** (#12) — preserves `ProtoWallet::default_counterparty()` per-op dispatch so `createSignature` with an omitted `counterparty` correctly defaults to `Anyone` (matching TS `ProtoWallet.ts:259`) instead of silently deriving against `Self_`. Fixes cross-SDK signature divergence.
- **`Counterparty::deserialize` accepts explicit JSON `null`** (#12) — both omitted and `null` `counterparty` now map to `Uninitialized`, matching TS `??` nullish-coalesce semantics.
- **`list_certificates` keyring three-state serialization** (#12) — serializer preserves `None` / `Some(empty)` / `Some(populated)` distinction on the wire per Go SDK `list_certificates.go:101-119`. Previously `Some(empty)` was folded into the same flag byte as `None`.
- **Overlay `PushDrop` field extraction for SHIP/SLAP tokens** (#15) — corrected field extraction logic.
- **`OverlayAdminTokenTemplate::decode_from_beef` parses BEEF format** (#14) — previously failed on BEEF-encoded inputs.

## [0.2.4] - 2026-04-06

### Fixed

- **`GetPublicKeyArgs` optional field serialization** — Added `skip_serializing_if = "Option::is_none"` to `for_self` and `seek_permission` fields, preventing `null` values from appearing on the wire when unset.

## [0.2.3] - 2026-03-30

### Added

- **`ReviewActionResult` and `ReviewActionResultStatus` types** — New types for undelayed broadcast result handling.

## [0.2.2] - 2026-03-30

### Fixed

- **`InternalizeOutput` enum serde field rename** — Added explicit
  `#[serde(rename = "outputIndex")]` to `output_index` fields in both
  `WalletPayment` and `BasketInsertion` variants. The enum-level
  `rename_all = "camelCase"` does not cascade into internally-tagged
  enum variant fields, causing `output_index` to appear on the wire
  instead of `outputIndex`. Required for TS wallet-toolbox wire parity.

## [0.2.1] - 2026-03-30

### Fixed

- **JSON serde annotations for HttpWalletJson interop** — Corrected three
  `serde(with)` mismatches in `wallet/interfaces.rs` that caused
  `HttpWalletJson` to fail when communicating with BSV Desktop wallet:
  - `CreateSignatureResult.signature`: `bytes_as_hex` → `bytes_as_array`
    (TS SDK returns `Byte[]`, Go SDK uses `BytesList` — both are number arrays)
  - `VerifySignatureArgs.signature`: `bytes_as_hex` → `bytes_as_array`
    (same mismatch)
  - `Payment.derivation_prefix/suffix`: `bytes_as_array` → `bytes_as_base64`
    (TS SDK uses `Base64String`, Go's default `json.Marshal` for `[]byte` is base64)

### Added

- **`bytes_as_base64` serde helper** — Serialize/deserialize `Vec<u8>` as
  base64 strings, matching Go SDK and TS SDK `Base64String` wire format.
  Used for `Payment.derivation_prefix` and `Payment.derivation_suffix`.

## [0.2.0] - 2026-03-26

### Added

- **Complete remittance protocol module** — Full port of the TypeScript SDK's
  remittance system with wire-format parity, gated behind the `network` feature.

- **RemittanceManager** — 20+ public async methods covering the full payment
  lifecycle: `send_invoice`, `pay`, `sync_threads`, `start_listening`,
  `wait_for_receipt`, `wait_for_state`, `wait_for_identity`,
  `wait_for_settlement`, `send_unsolicited_settlement`, with event system
  (subscribe + unsubscribe), state persistence, and message deduplication.

- **BRC-29 module** (`Brc29RemittanceModule`) — P2PKH settlement module with
  `build_settlement` (nonce generation, derived keys, wallet.createAction) and
  `accept_settlement` (wallet.internalizeAction with WalletPayment and
  BasketInsertion support). Configurable via `Brc29RemittanceModuleConfig`
  with 9 fields matching TS SDK defaults.

- **Trait interfaces** — `CommsLayer` (message transport), `IdentityLayer`
  (certificate exchange), `RemittanceModule` (typed) with `ErasedRemittanceModule`
  (type-erased via blanket impl for heterogeneous module registry).

- **9-state thread machine** — New, IdentityRequested, IdentityResponded,
  IdentityAcknowledged, Invoiced, Settled, Receipted, Terminated, Errored
  with validated transitions matching TypeScript SDK exactly.

- **Identity exchange** — Identity-before-settlement and identity-before-invoicing
  guards, phase-aware role inference for identity messages on new threads,
  full request/response/acknowledgment flow.

- **Wire format parity** — All protocol types serialize to identical JSON as
  the TypeScript SDK (camelCase fields, protocolID casing, optional field
  omission). Verified with TS-originated JSON deserialization test vectors.

- **ThreadHandle and InvoiceHandle** — Ergonomic wrappers with `wait_for_state`,
  `wait_for_receipt`, `wait_for_identity`, `wait_for_settlement`, and
  `InvoiceHandle.pay()`.

- **InternalizeProtocol enum** — `WalletPayment` and `BasketInsertion` variants
  with serde support, wired into `accept_settlement` dispatch.

- **Validation helpers** — `ensure_valid_option` (amount, payee, protocolID,
  labels, description), `ensure_valid_settlement` (transaction, derivation,
  amount), `is_atomic_beef`.

### Fixed

- **Pre-existing wallet compilation errors** — Wrapped `None` values in
  `BooleanDefaultTrue`/`BooleanDefaultFalse` newtypes in `substrates/tests.rs`
  and `token_lifecycle` example. Fixed `std::sync::Mutex` lock call in
  `auth/transports/http.rs` that was incorrectly awaited as async. Unblocks
  `cargo test --features network` for the full test suite.

- **`receipt_provided` default** — Changed from `false` to `true` to match
  TypeScript SDK.

- **`identity_poll_interval_ms` default** — Changed from `1000` to `500` to
  match TypeScript SDK.

### Tests

- 96 new remittance tests (52 BRC-29, 36 manager, 7 module, 6 trait) plus
  29 wire format and 13 type/state transition tests.
- Full end-to-end narrative test (invoice → settlement → receipt).
- Identity-before-invoicing integration test.
- Module-refuses-settlement termination flow test.
- Event listener subscribe/unsubscribe test.
- TS-originated JSON deserialization vectors for all 7 message types.
- Exhaustive 9x9 state transition matrix test.
- Total suite: 1,196 tests pass, 0 fail.

## [0.1.75] - 2026-03-19

### Fixed

- **`CertificateType::from_string` now decodes base64 and hex** -- Previously
  only accepted raw byte strings <=32 chars, rejecting base64-encoded types
  (44 chars) which caused certificate lookups to silently fall back to all-zeros.

### Added

- **`partial` field on `ListCertificatesArgs`** -- Optional `PartialCertificate`
  filter for exact certificate matching by type, serialNumber, certifier, and
  subject. Required by `proveCertificate` which calls `listCertificates` with
  a partial filter to find the unique matching certificate.

## [0.1.74] - 2026-03-19

### Fixed

- **`Peer::dispatch_message` is now public** -- Allows middleware to verify
  individual auth messages directly without draining the entire transport
  channel via `process_pending`, preventing request serialization bottlenecks.

- **`handle_general_message` uses non-blocking channel send** -- Changed
  `general_message_tx.send().await` to `try_send()` to prevent deadlock when
  the general message channel fills up (buffer=32) and nobody consumes from it.
  Previously, after 32 authenticated requests the Peer Mutex would deadlock.

## [0.1.73] - 2026-03-15

### Changed
- **`ProveCertificateArgs.certificate`** -- now uses `PartialCertificate` (all fields optional) instead of `Certificate`, matching TS SDK's `Partial<WalletCertificate>`
- **`ProveCertificateResult`** -- added optional `certificate` and `verifier` fields

## [0.1.72] - 2026-03-10

### Fixed
- **Auth payload deserialization overflow** -- `deserialize_request_payload` now correctly handles varint(-1) sentinel (two's complement `u64::MAX`) as "absent/empty" for query string, body, and header count fields. Previously caused `attempt to add with overflow` panic when parsing payloads serialized with the corrected varint(-1) encoding.

## [0.1.71] - 2026-03-10

### Fixed
- **`ProveCertificateArgs.certificate` type mismatch** -- added `.into()` conversion from `Certificate` to `PartialCertificate` in identity client, fixing compilation with `network` feature enabled

## [0.1.7] - 2026-03-10

### Fixed
- **BRC-100 compliance** -- merged PR #5 (sirdeggen): align wallet interface with TS SDK and BRC-100 spec
- **`verify_signature_sync` now properly handles `hash_to_directly_verify`** -- previously ignored the parameter and only used `data`
- **`verify_signature` accepts `Option<&[u8]>` for both `data` and `hash_to_directly_verify`** -- callers must provide at least one
- **`prove_certificate` serialization** -- updated to match TS SDK wire format
- **`list_actions` serialization** -- added missing fields
- **`create_signature` / `verify_signature` serialization** -- aligned with BRC-100 spec

## [0.1.6] - 2026-03-09

### Added
- **`PushDrop::decode()`** -- decodes a PushDrop script back into its component fields and locking key, with 4 unit tests
- **`Transaction::from_beef()`** -- constructs a Transaction from BEEF binary data, resolving source transactions from the BEEF structure
- **`Beef::into_transaction()`** -- extracts the subject transaction from a BEEF container as a fully-resolved Transaction
- **`Beef::sort_txs()`** -- topologically sorts BEEF transactions so dependencies appear before dependents, with 4 unit tests
- **`SerialNumber::from_string()`** -- parses a serial number from its string representation, with 5 unit tests
- **`BeefParty::new()` iterator API** -- accepts any `IntoIterator<Item = Beef>` instead of requiring a pre-built `Vec`, with 3 unit tests

### Changed
- **`BooleanDefaultTrue` / `BooleanDefaultFalse` converted from type aliases to newtypes** -- now proper structs with `Default` (returning `true`/`false` respectively), `Deref<Target = bool>`, `From<bool>`, and serde support. Enables correct default semantics in wallet option types.
- **`InternalizeOutput` converted from struct to enum** -- now `InternalizeOutput::Change` and `InternalizeOutput::NoChange` variants matching TypeScript SDK semantics
- **`ProtoWallet` inherent methods renamed with `_sync` suffix** -- `get_public_key` -> `get_public_key_sync`, `encrypt` -> `encrypt_sync`, etc. (9 methods total). Eliminates name collision between inherent methods and `WalletInterface` trait methods, enabling correct trait dispatch.
- **`WalletInterface` generic bounds relaxed with `?Sized`** -- added to certificate operations, identity client, contacts manager, and registry client generics, enabling `dyn WalletInterface` usage in more contexts
- **`Default` derives added to `CreateActionOptions` and `SignActionOptions`** -- enables `..Default::default()` builder pattern
- **`WalletError` now implements `From<String>`** -- enables `?` operator with string error sources

## [0.1.5] - 2026-03-09

### Added
- **`CachedKeyDeriver::root_key()` accessor** -- exposes a `&PrivateKey` reference to the root key, eliminating the need to store root key material separately for BRC-29 key derivation
- **`KeyDeriver::root_key()` accessor** -- same root key accessor on the underlying deriver
- **`Transaction::sign_all_inputs()` bulk signing** -- signs all unsigned inputs in one call by resolving source satoshis and locking scripts from each input's `source_transaction`, reducing the verbose per-input signing loop

### Changed
- **`CachedKeyDeriver` now uses interior mutability** -- internal cache changed from `HashMap` to `RwLock<HashMap>`, so all `derive_*` methods now take `&self` instead of `&mut self`. This allows `Arc<CachedKeyDeriver>` to be shared directly without wrapping in `Arc<Mutex<CachedKeyDeriver>>`

## [0.1.4] - 2026-03-09

### Added
- **BEEF merge and atomic serialization methods** matching TypeScript SDK:
  - `Beef::merge_beef()` -- merge another Beef (bumps deduplicated by block height + root, transactions by txid)
  - `Beef::merge_raw_tx()` -- merge a raw serialized transaction with optional bump index
  - `Beef::to_binary_atomic()` -- serialize as Atomic BEEF (BRC-95) targeting a specific txid
  - `Beef::merge_beef_from_binary()` -- convenience method to merge from raw bytes
  - `Beef::merge_bump()` -- merge a MerklePath with deduplication and transaction bump assignment
  - `Beef::find_txid()` -- look up a BeefTx by txid
- 9 new unit tests for BEEF merge and atomic serialization

### Fixed
- Removed stale "Stub for Task 1" comment from beef.rs module documentation

## [0.1.3] - 2026-03-08

### Fixed
- **Critical: prevent unsigned overflow panic in `truncate_to_n`** -- use `saturating_sub` for `msg.byte_length() * 8 - n_bit_length` in ECDSA signature truncation. SHA-256 hashes with leading zero bytes (byte_length < 32) would cause a subtract-with-overflow panic. Matches TypeScript SDK behavior where negative delta harmlessly skips the shift.

## [0.1.2] - 2026-03-08

### Added
- Certificate exchange support in AuthFetch and Peer -- enables authenticated certificate acquisition and proving over HTTP transport

### Fixed
- Normalize `content-type` header in AuthFetch request serialization to prevent case-sensitivity mismatches
- Use `std::sync::Mutex` instead of `tokio::sync::Mutex` for `subscribe()` in HTTP transport, fixing potential deadlocks in sync contexts
- Add `process_pending` call in AuthFetch to flush queued messages before sending requests

## [0.1.1] - 2026-03-08

### Changed
- **WalletInterface and WalletWire traits migrated to `#[async_trait]`** for object safety -- `dyn WalletInterface` and `dyn WalletWire` now compile and work with `Box`, `Arc`, and trait objects (Phase 10)
- All 10 `impl WalletInterface` / `impl WalletWire` blocks annotated with `#[async_trait::async_trait]`
- 4 internal macros (`stub_method!`, `impl_json_method!`, `impl_wire_method!`, `impl_validated_method!`) desugared to produce async-trait compatible `Pin<Box<dyn Future>>` signatures

### Added
- `async-trait` as a required dependency
- Dispatch overhead benchmark (`benches/dispatch_bench.rs`) comparing RPITIT vs async-trait (~10ns delta, negligible)
- Technical report: `docs/wallet-interface-object-safety.md` with Send audit, benchmark data, and cross-SDK comparison

### Fixed
- Production hardening: removed all `unwrap()`/`panic!()` from library code (Phase 9)
- Clippy clean with zero warnings
- Visibility audit: only public API items are `pub`

## [0.1.0] - 2026-03-07

### Added
- Pure Rust cryptographic primitives: BigNumber, SHA-256, SHA-512, RIPEMD-160, HMAC, AES-CBC, AES-GCM, ECDSA, Schnorr
- secp256k1 elliptic curve with Jacobian coordinates, wNAF multiplication, Shamir's trick
- PrivateKey/PublicKey with WIF, DER, and address derivation
- Script engine with full opcode support, stack machine interpreter, and script templates (P2PKH, R-Puzzle, RPuzzle)
- Transaction builder with BEEF serialization, Merkle path validation, and fee models
- BIP-32 HD key derivation and BIP-39 mnemonic support
- BRC-42/43 key derivation, BRC-77 signed messages, BRC-78 encrypted messages
- WalletInterface trait (BRC-100) with 28 wallet operations
- Wallet substrates: ProtoWallet, WalletWireProcessor, WalletWireTransceiver, WalletClient, HttpWalletJson
- Auth module: Peer (BRC-103 handshake), SessionManager, transport layer (HTTP, WebSocket)
- Certificate system: CertificateManager, MasterCertificate, CompoundMerkleTree
- Services: IdentityClient, ContactsManager, Storage (UHRP), KVStore, OverlayTools
- Benchmark infrastructure with Criterion (primitives, crypto, script, transactions, BEEF)
- Performance optimizations: Montgomery CIOS, Karatsuba multiplication, cached neg tables
- 12 offline examples covering keys, signing, encryption, transactions, certificates, and wallet operations
- Comprehensive rustdoc on all public API items
