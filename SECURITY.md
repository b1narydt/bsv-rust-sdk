# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `bsv-sdk`, please **do not** open a public GitHub issue.

Instead, report it privately via GitHub Security Advisories on this repository or contact the maintainers directly with:

- A clear description of the vulnerability and affected component(s)
- Minimal reproduction steps or proof-of-concept test vector
- Any suggested remediation or mitigation

We aim to acknowledge reports within 48 hours and provide a coordinated disclosure timeline once a fix is verified.

## Threat Model & Security Guarantees

`bsv-sdk` is designed to operate in adversarial, untrusted-input environments including high-throughput BSV relays, overlay nodes, payment gateways, and client wallets.

### Memory Safety & Secret Hygiene
- **`#![forbid(unsafe_code)]`**: The entire crate contains zero `unsafe` blocks.
- **Zeroization on Drop**: Secret-bearing types — including `PrivateKey`, `SymmetricKey`, `BigNumber`, `ExtendedKey`, `Mnemonic`, `MasterCertificate`, `KeyDeriver` shared-secret caches, and `CachedKeyDeriver` entries — overwrite secret buffers on drop/eviction using `zeroize`.
- **Redacted Formatting & Errors**: Secret types implement redacted `Debug` (and avoid leaking secrets in `Display` or error messages).

### Cryptographic Primitives
- **Constant-Time Verification**: MAC/tag/key equality checks use `subtle::ConstantTimeEq` (`primitives::utils::constant_time_eq`). AES-GCM GHASH multiplication is branchless and enforces NIST SP 800-38D plaintext length bounds; AES-CBC PKCS#7 unpadding validates padding in constant time.
- **Strict Curve & Scalar Validation**: Private key parsing (`from_hex`, `from_bytes`, `from_wif`, BIP-32 `ExtendedKey::from_string`) enforces scalar range `1 <= k < n` and strict WIF/BIP-32 structural invariants. ECDSA verification validates public keys on curve and rejects malformed/zero/out-of-range scalars.
- **Nonce Safety**: Deterministic-IV AES-GCM helpers (`encrypt_with_iv`, `encrypt_with_iv_sync`) are hidden from public docs (`#[doc(hidden)]`) and reserved strictly for cross-implementation conformance test vectors. Production callers must always use `encrypt` / `encrypt_sync`, which draw fresh random IVs from the OS CSPRNG (`getrandom`).

### SPV, Merkle Proofs & Consensus Verification
- **Fail-Closed Verification**: `Transaction::verify` propagates `ChainTracker::current_height()` errors rather than bypassing locktime finality or coinbase maturity checks, and validates both block-height (`< 500_000_000`) and Unix-timestamp (`>= 500_000_000`) locktimes.
- **Bounded Merkle Trees**: `MerklePath` enforces `MAX_MERKLE_TREE_HEIGHT = 63`, uses checked arithmetic against shift/addition overflow, and memoizes root computation to prevent exponential recursion DoS.

### BRC-103/104 Authentication & Network Hardening (`--features network`)
- **Strict Canonical Base64 & Replay Protection**: Nonce and certificate codecs enforce strict canonical RFC 4648 base64; `Peer::handle_initial_request` validates nonces prior to replay tracking or session allocation and rolls back pending responder sessions on signing/send failure.
- **Hardened HTTP/WebSocket Defaults**: All internal HTTP clients enforce `reqwest::redirect::Policy::none()` (preventing credential/auth-header leaks across redirects), explicit connect (10s) and request timeouts, and streaming byte-bounded body/error-preview readers. `WebSocketTransport` enforces connect timeouts and explicit message/frame size caps.
- **Dial-Time SSRF Protection**: Overlay (`LookupResolver`, `TopicBroadcaster`, `AdminTokenTemplate`) and storage (`StorageDownloader`, `StorageUploader`) clients normalize trailing-dot FQDNs, reject non-root overlay paths, block all IANA non-globally-reachable IPv4/IPv6 ranges (including IPv4-mapped, IPv4-compatible, NAT64, 6to4, Teredo, CGNAT, benchmarking, and reserved ranges), and attach a dial-time `PublicIpOnlyResolver` to defeat DNS rebinding.
- **Bounded Caches**: `AuthFetch`, `HostReputationTracker`, `GlobalKvStore::KeyLocks`, `CachedKeyDeriver`, and `RemittanceManager` enforce bounded capacities and task cleanup for long-lived services.
