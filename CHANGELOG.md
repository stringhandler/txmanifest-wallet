# Changelog

User-facing changes to the `tx-manifest-wallet` CLI. Changes to the manifest format
itself are in the [format changelog](docs/format-changelog.md).
Follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/). No changelog was kept before 0.2.0.

## [Unreleased]

### Breaking

- `run` refuses an *unpinned* manifest: one where a Simplicity program has no content hash, no compiler-version requirement, or doesn't match its hash. Add the hashes with `tx-manifest-wallet pin` and set a compiler version (see the [format changelog](docs/format-changelog.md)), or pass `--allow-unpinned` (or `--debug`) while developing, which turns each of these into a warning.

### Added

- Release binaries for macOS (Apple Silicon).
- Supports manifest format [`0.3.1`](docs/format-changelog.md), which adds program pinning and an action-level `lock_time`. `0.3.0` manifests still load.
- `pin` command: writes every program's current hash into a manifest without reformatting it; `pin --check` fails if any is missing or stale.
- `validate --strict`: unpinned programs are errors rather than warnings.
- `run --debug`: development mode. For now the same as `--allow-unpinned`; it may enable more development-only behaviour later.
- `rangeproof_embed` on a confidential output (Liquid): carry a message inside the output's value rangeproof, as plain text, raw bytes, or a nostr event signed at build time by a wallet key (`"wallet"` or a NIP-06 path, `m/44h/1237h/<account>h/0/0`). About 3125 bytes fit, the transaction's size and fee don't change, and only the holder of the output's blinding key can read it. A manifest that uses it declares `"requires": ["embed"]`, plus `"nostr"` for an event. The preview shows the whole message before broadcast, and for an event its kind, tags and signing key. Only text notes (kind 1) and long-form articles (kind 30023) are signed.
- `read-messages` command: reads embedded messages back out of the wallet's own confidential outputs, and renders one as a nostr event when it is one.

### Changed

- `validate` errors when a manifest uses a Simplicity program in a `tapleaf` or `simf_fn` compute, or a `programs` entry, without declaring `"requires": ["simplicity"]`. Previously only covenant `utxo_types` triggered this. Add `"simplicity"` to `requires` if `validate` now reports it.
- `validate` also checks each program file: that it exists, matches its hash, meets its compiler requirement, and declares the witnesses the manifest supplies.
- On Liquid, `run` refuses to finalize a Simplicity input whose program may cost more than its witness's budget, and says how many bytes short it is. Previously the transaction was built (or exported with `--export-pset`) and the node rejected it with `Program's execution cost could exceed budget`.

### Fixed

- `run --export-pset` writes the transaction hex for a spend of a Simplicity covenant. It failed with `Cannot satisfy Tr descriptor at index 0` and wrote only the PSET, so a headless run (`run_headless`) of such an action returned no transaction.
- A headless run (`run_headless`) never prompts for a template field its instance lacks. It failed with `prompt error for '<FIELD>': IO error: not a terminal`, even when the action didn't read the field. The field now takes its default or is left unset, and only an action that reads it fails.

## [0.3.0] - 2026-10-06

### Breaking

- `manifest_version` must be `"0.3.0"`.
- A manifest with covenant `utxo_types` must declare `"requires": ["simplicity"]`.
- `chain` accepts only `elements`, `bitcoin`, `liquid` or `btc`; `cross-chain` is refused.

### Added

- Bitcoin support: `"chain": "bitcoin"` manifests run on Bitcoin mainnet, testnet, signet and regtest.
- Simplicity covenants on Bitcoin can be locked and spent — see `examples/bitcoin_covenant`.
- The Simplicity signet works out of the box via its public Esplora (`examples/bitcoin_covenant/config.json`).
- `requires` manifest field, including namespaced capabilities (`ns::name`).
- `capabilities` command: what a wallet needs to run a manifest; `--supports` makes it a CI check.
- Config keys: `bitcoin_backend` (`esplora`/`rpc`), `bitcoin_rpc_url`, `bitcoin_rpc_cookie`, `bitcoin_rpc_auth`, `simplicity_activated`, `extra_capabilities`, `bitcoin_checkpoint`.
- `--config <file>` flag and `TX_MANIFEST_DATA_DIR` environment variable.
- A `config.json` next to the wallet file is used automatically.
- Bitcoin runs show the transaction (outputs, fee, net effect) and ask before broadcasting.
- `contrib/regtest`: a Simplicity-enabled regtest node with `faucet.sh` and `mine.sh`.

### Changed

- The wallet's network decides the chain; a config or `--network` naming a different network is an error.
- A config file that fails to parse is an error rather than silently ignored.
- Failed builds and broadcasts exit non-zero.
- `sync`, `get-balance`, `info` and `config` handle Bitcoin wallets; `prepare` and `split` refuse them.
- Simplicity covenants are refused on Bitcoin mainnet, and elsewhere only run where the node or a checkpoint confirms Simplicity is active.
- RPC credentials are only sent to localhost or over https, and `bitcoin_rpc_cookie` must be a Bitcoin Core cookie file.
- `validate` checks `requires` against what a manifest uses, and its fields against its `chain`.

### Known issues

- `examples/deadcat` and `examples/deadcat_v2` fail `validate`.
- Bitcoin covenants whose programs need cost padding fail to spend.
- Bitcoin covenants using `check_lock_height` (absolute timelocks) cannot be spent.
- On Bitcoin, sizing an output with `fee` while change is allowed fails to build.

## [0.2.2] - 2026-09-09

- Re-tag of 0.2.1; no changes (the binaries report 0.2.1).

## [0.2.1] - 2026-09-09

- `validate` errors on an action with nowhere for an L-BTC surplus to go: no `"change"` output, `allow_change: "none"`, and no output sized with `fee`.

## [0.2.0] - 2026-08-20

### Breaking

- `manifest_version` must be `"0.2.0"`, and is now enforced when a manifest is loaded.
- `utxo_type.confidential` is removed; set `confidential` on each output instead.

### Added

- `blinding` (`asset_bf` / `value_bf`) on outputs and inputs, to pin or declare blinding factors.
- `confidential: true` on covenant outputs, and confidential covenant inputs.
- `allow_change` on actions: `none`, `lbtc_only` or `any`.
- `params` on `utxo_type` and `args` at each use site.
- `script_hash` param compute, deriving `sha256(scriptPubKey)` from an address.
- Pinned outpoints read their amount and asset from the chain.
- `simplicity_hl.unstable_features`, for SimplicityHL `imports` and `enums`.

### Changed

- A reissuance uses the spent token's asset blinding factor as its `issuance_blinding_nonce`.
- Pinning an output's `asset_bf` to the factor an input of the same asset already carries is refused.
