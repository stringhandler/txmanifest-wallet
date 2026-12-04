# Manifest format changelog

Changes to the txmanifest **format**: the fields a `txmanifest.json` may contain, what they
mean, and the rules a valid manifest follows. This is for manifest authors and for
anyone implementing the format in a wallet. Changes to the `tx-manifest-wallet` CLI are in
the [app changelog](../CHANGELOG.md).

A manifest declares the format it's written against in `manifest_version`. While the major
version is `0`, a different minor version is a different, incompatible format. A patch
version only adds things, so a newer reader accepts an older patch's manifests (a `0.4.1`
reader reads `0.4.0`). Not the reverse: an older reader rejects fields it doesn't know,
rather than ignoring them. The format's
history before `0.2.0` was not recorded.

From `0.4.0` the format is a **core** plus **extensions**. This file records changes to
the core. An extension changes without `manifest_version` moving, so each records its
own history at the end of its specification in [`extensions/`](../extensions/README.md).

The JSON Schema of the core is
[`schema/txmanifest.schema.json`](../schema/txmanifest.schema.json). The schema of the
core and every extension together, which is the one to validate a manifest against, is
[`schema/txmanifest.full.schema.json`](../schema/txmanifest.full.schema.json).

## [0.4.0] - unreleased

Not compatible with `0.3`: a `0.3` manifest is refused. `tx-manifest-wallet migrate`
rewrites one in place. Every change below is a fixed rewrite, and the full table is in
[decision 0004](decisions/0004-first-extensions.md).

### Changed

- **The format is a core plus extensions**
  ([decision 0002](decisions/0002-extensions.md)). The core is a transaction in one coin
  with visible amounts. Everything else belongs to an extension, listed in `requires`:
  [`liquid`](../extensions/liquid/README.md),
  [`issuance`](../extensions/issuance/README.md),
  [`embed`](../extensions/embed/README.md), [`nostr`](../extensions/nostr/README.md),
  [`simplicity`](../extensions/simplicity/README.md),
  [`simplicityhl`](../extensions/simplicityhl/README.md) and
  [`sof`](../extensions/sof/README.md).
- **Every field an extension adds is prefixed with its name**: `asset` is
  `liquid.asset`, `script` is `simplicityhl.script`. A key with no prefix is a core
  field, and one the core doesn't define is an error.
- **`requires` lists extensions.** A manifest uses an extension if any key, or any param
  `type`, starts with its prefix, and every extension in use must be listed by name.
  Listing one doesn't list another: a manifest with `issuance.` and `liquid.` fields
  lists both. Listing an extension nothing uses is allowed; it was a warning.
- **`simplicity` in `requires` becomes `simplicityhl`**
  ([decision 0005](decisions/0005-simplicity-forms.md)). `simplicity` now means only
  that a wallet can derive and spend a Simplicity covenant; `simplicityhl` means it
  compiles one from SimplicityHL source.
- **A Liquid manifest lists `liquid`** if it names an asset, blinds an output, declares
  the fee as an output, or has a param of a `liquid.` type. `chain` stays, and must
  agree: `"chain": "bitcoin"` with `liquid` listed is an error.
- **`allow_change` is a boolean.** `true` lets a surplus in the coin come back as
  undeclared change. `"allow_change": "any"` is now `true` with
  `"liquid.allow_change_assets": "any"`.
- **A compute spec names its form with a key**, not with `type`:
  `{ "expr": "a + b" }`, `{ "wallet": "key" }`, `{ "script_hash": "{params.addr}" }`,
  `{ "hook": {} }`, `{ "simplicityhl.tapleaf": { ... } }`,
  `{ "simplicityhl.simf_fn": { ... } }`. The `lang` spelling of `type` is gone.
- **An expression in a string is written in braces**
  ([decision 0006](decisions/0006-expressions.md)): `"params.dest"` is
  `"{params.dest}"`, and `"inputs.a.amount_sat - fee"` is
  `"{inputs.a.amount_sat - fee}"`. A string with no brace is literal text in every
  field, whatever it looks like, and a brace anywhere but around a whole expression is
  an error. The rule is in [`expressions.md`](expressions.md#where-expressions-appear).
  A SimplicityHL witness's `value` is a template, as an `intent` is:
  `"Right({instance.DEBT})"`.
- **`description` is `$description`**
  ([decision 0003](decisions/0003-annotations-and-manifest-id.md)).
- **The manifest id is computed differently**, so every manifest's id changes:
  - every key starting with `$`, at any depth, is left out, where three named keys were;
  - the canonical form is RFC 8785: keys sorted by UTF-16 code units and numbers written
    as ECMAScript writes them. An integer beyond ±(2^53 − 1) is refused, not rounded;
  - the id's domain tag is `txmanifest/id/v2`.

### Added

- **Annotations.** A key starting with `$` is not part of the manifest id, needs no
  entry in `requires`, and is removed before a wallet builds or displays anything.
  `$comment` and `$schema` were already this; now any tool or extension may add its own
  under its id, such as `$acme::registry.icon`.
- **Proprietary extensions can add fields.** An extension written `namespace::name` adds
  fields prefixed with that id, `acme::memo.text`, wherever an extension's field may go.
- **Everything that was to be `0.3.1`** and belongs to the core: `lock_time` on actions.
  Program pinning is part of `simplicityhl`; `rangeproof_embed` is the `embed` and
  `nostr` extensions.

### Removed

- `asset`, `confidential`, `blinding`, `issuance`, `script`, `witnesses`, `programs`,
  `simplicity_hl`, the `fee` destination type, and the `tapleaf` and `simf_fn` compute
  types, as core fields. Each is an extension's field now.
- `type` inside a script. The key `simplicityhl.script` says what it is.
- `kind` inside an issuance. The key says which: `issuance.new` or `issuance.reissue`.

## [0.3.1] - never released

Its additions ship in `0.4.0`. Program pinning and `lock_time` are as described here,
under their `0.4.0` names. `rangeproof_embed` and the `embed` and `nostr` capabilities,
which were also to be in `0.3.1`, never shipped as core fields: they are the
[`embed`](../extensions/embed/README.md) and [`nostr`](../extensions/nostr/README.md)
extensions.

Additive, with one tightened rule (below): a `0.3.0` manifest is a valid `0.3.1` manifest
unless it uses a Simplicity program without declaring `simplicity`.

### Added

- **Program pinning** ([decision 0001](decisions/0001-program-pinning.md)). A manifest can
  pin each Simplicity program by a content hash and a compiler-version requirement, so its
  manifest id covers the programs it runs:
  - `source_hash` beside a `utxo_types` script's `source`, and `simf_hash` beside a
    `tapleaf` / `simf_fn` compute's `simf`. Hashes are self-describing,
    `"sha256:<lowercase hex>"`, over the file's exact bytes.
  - A top-level `programs` table of `{ source, hash, simplicity_hl_version, description }`.
    A script or compute names an entry with `"program": "<name>"` instead of giving
    `source` / `simf`.
  - `simplicity_hl_version` on a reference or a `programs` entry, and
    `simplicity_hl.version` for the whole manifest: semver requirements in the syntax of
    SimplicityHL's `simc` directive (`"0.7.1"` means `^0.7.1`). Priority: the reference or
    entry, then the manifest-wide value, then the file's own `simc` directive. The manifest
    can narrow the directive but not widen it.
- **Pinned and unpinned manifests.** A program is pinned when it has a hash and a
  compiler-version requirement; a manifest is pinned when all its programs are. Wallets
  must refuse unpinned manifests and programs that don't match their hash. Tools may
  accept them for development.
- **`lock_time` on actions**: `{"height": <expr>}` or `{"time": <expr>}` sets the
  transaction's `nLockTime`, which the `check_lock_height` and `check_lock_time` jets read.
  A height must be below 500,000,000 and a time (unix seconds) at least that, since
  consensus tells them apart by size. A lock time is ignored when every input is final,
  so each input that gives no `sequence` gets `0xfffffffe`. Without `lock_time`,
  `nLockTime` is zero.

### Rules

- A `tapleaf` / `simf_fn` compute gives exactly one of `simf` and `program`; a
  `utxo_types` script gives at most one of `source` and `program`.
- Every reference to one file must agree on its hash and compiler requirement. A
  reference that gives neither inherits them from the others.
- A `program` must name an entry in `programs`.

### Changed

- `"requires": ["simplicity"]` is required by any use of a Simplicity program, not only by
  covenant `utxo_types`: also a `tapleaf` or `simf_fn` compute, or a `programs` entry.
  Each of these needs a compiler, and `requires` is how a wallet without one knows to
  refuse the manifest before trying it. A manifest that relied on the narrower rule was
  already unrunnable by such a wallet; it now fails validation instead.

## [0.3.0] - 2026-10-06

### Breaking

- `manifest_version` must be `"0.3.0"`.
- A manifest with covenant `utxo_types` must declare `"requires": ["simplicity"]`.
- `chain` accepts only `elements`, `bitcoin`, `liquid` or `btc`; `cross-chain` is refused.

### Added

- `"chain": "bitcoin"` (or `"btc"`): manifests for Bitcoin mainnet, testnet, signet and
  regtest. Fields that only make sense on Elements (non-policy assets, issuance, blinded
  outputs) are invalid on a Bitcoin manifest.
- `requires`: the capabilities a wallet must support to run the manifest, including
  namespaced capabilities (`ns::name`) defined by third parties.

## [0.2.0] - 2026-08-20

### Breaking

- `manifest_version` must be `"0.2.0"`, and readers enforce it.
- `utxo_type.confidential` is removed; set `confidential` on each output instead.

### Added

- `blinding` (`asset_bf` / `value_bf`) on outputs and inputs, to pin or declare blinding
  factors.
- `confidential: true` on covenant outputs, and confidential covenant inputs.
- `allow_change` on actions: `none`, `lbtc_only` or `any`.
- `params` on `utxo_type`, and `args` at each place it's used.
- `script_hash` param compute: `sha256(scriptPubKey)` of an address.
- `simplicity_hl.unstable_features`, for SimplicityHL `imports` and `enums`.

### Changed

- A reissuance uses the spent token's asset blinding factor as its
  `issuance_blinding_nonce`.
- Pinning an output's `asset_bf` to the factor an input of the same asset already carries
  is invalid.
