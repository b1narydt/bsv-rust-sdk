# Conformance divergences

This ledger records every selected official vector that the Rust SDK does not
satisfy under the TypeScript dispatcher's exact assertion semantics. The
runners pin each finding by vector ID and fail if a finding appears, disappears,
or changes unexpectedly.

The upstream TypeScript evidence is from
`conformance/runner/reports/report.json` at the SHA in [`SOURCE`](SOURCE).
Every vector below is recorded there with `pass: true`. The disputed operations
were also replayed against the installed `@bsv/sdk@2.4.1` reference; those
results are included below. Therefore these are Rust findings, not corpus
defects.

`TYPE_SHAPE` is reserved for a legal reference input or output the Rust public
API cannot represent. All other verdicts are `RUST_DEFECT`.

| Vector | Rust evidence | TypeScript 2.4.1 evidence | Verdict |
|---|---|---|---|

## Governed skips (not divergences)

Each Rust runner pins its governed skips in `GOVERNED_SKIPS` and mirrors them in
[`RUST_RUNNERS.json`](RUST_RUNNERS.json) so no vector can silently drop out:

- `sdk.crypto.ecies.17` (`skip: true` upstream): the TypeScript dispatcher's
  decrypt-only shape does not check throws; wrong-key rejection is covered by
  `sdk.crypto.ecies.16`.
- `messaging.brc31.authrite-signature.{1..4}` (`skip: true` upstream): deprecated
  pre-RFC6979 Authrite signatures superseded by vectors `.5`, `.6`, `.8`, `.9`.
- `script-023`, `script-027` (`skip: true` upstream): omit explicit
  `verifyFlags` while testing pre-Genesis flag-specific semantics (covered by
  the `node-script` vectors with `flags_csv`).
- `node.tx-invalid.shared.{0031,0034,0037,0039,0040}` (`parity_class: "intended"`
  with upstream `skip_reason`): require full-transaction consensus checks
  (duplicate outpoints, coinbase scriptSig bounds, non-coinbase null prevout)
  outside standalone script evaluation.
- Express middleware (`auth.brc31-handshake.{3..10,14,16}`) and AuthSocket
  server-middleware (`messaging.authsocket.{1..3,5..7,9,10}`) vectors owned by
  separate server packages outside `bsv-sdk`.

