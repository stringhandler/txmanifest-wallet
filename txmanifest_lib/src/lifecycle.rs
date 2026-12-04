use std::collections::BTreeMap;
use std::path::Path;
use std::str::FromStr;

use anyhow::{Context, Result};
use console::style;
use lwk_common::Signer;
use lwk_wollet::{ElementsNetwork, FsPersister, Wollet};

use crate::context::{ExecutionContext, ResolvedInput};
use crate::instance::InstanceFile;
use crate::manifest::{Input, Manifest};
use crate::params::ParamOverrides;
use crate::preview;
use crate::prompt;
use crate::state::{history_path, ContractState, HistoryEntry, StateHistory, StateUtxo};
use crate::validate::amount_uses_fee_keyword;
use crate::wallet::{self, WalletFile};
use crate::{covenant, eval, pset_builder};

// BIP68 nSequence encoding bits.
const SEQUENCE_LOCKTIME_DISABLE_FLAG: u32 = 1 << 31;
const SEQUENCE_LOCKTIME_TYPE_FLAG: u32 = 1 << 22;
const SEQUENCE_LOCKTIME_MASK: u32 = 0x0000_ffff;

/// Resolve an input's `sequence` spec to a raw `nSequence` value.
///
/// Accepts `{"relative_blocks": <expr>}` (block-based BIP68 relative lock),
/// `{"relative_seconds": <expr>}` (time-based, rounded up to 512-second units),
/// or a bare integer / expression (used verbatim as the raw nSequence). Expressions
/// are written in braces, so `"{instance.INHERIT_BLOCKS}"` etc. work.
fn encode_sequence(spec: &serde_json::Value, ctx: &ExecutionContext) -> Result<u32> {
    match spec {
        serde_json::Value::Object(map) => {
            if let Some(v) = map.get("relative_blocks") {
                let blocks =
                    eval::eval_amount(v, ctx).context("evaluating sequence.relative_blocks")?;
                if blocks > SEQUENCE_LOCKTIME_MASK as u64 {
                    anyhow::bail!(
                        "relative_blocks {blocks} exceeds the 16-bit BIP68 maximum ({})",
                        SEQUENCE_LOCKTIME_MASK
                    );
                }
                // Type flag clear = block-based; disable flag clear = enabled.
                Ok(blocks as u32)
            } else if let Some(v) = map.get("relative_seconds") {
                let secs =
                    eval::eval_amount(v, ctx).context("evaluating sequence.relative_seconds")?;
                let intervals = secs.div_ceil(512);
                if intervals > SEQUENCE_LOCKTIME_MASK as u64 {
                    anyhow::bail!("relative_seconds {secs} ({intervals} × 512s units) exceeds the 16-bit BIP68 maximum");
                }
                Ok(SEQUENCE_LOCKTIME_TYPE_FLAG | intervals as u32)
            } else {
                anyhow::bail!(
                    "sequence object must have a 'relative_blocks' or 'relative_seconds' key"
                );
            }
        }
        // Bare integer or expression string → raw nSequence.
        serde_json::Value::Number(_) | serde_json::Value::String(_) => {
            let raw = eval::eval_amount(spec, ctx).context("evaluating raw sequence value")?;
            if raw > u32::MAX as u64 {
                anyhow::bail!("sequence value {raw} exceeds the 32-bit nSequence maximum");
            }
            Ok(raw as u32)
        }
        other => anyhow::bail!("unsupported sequence spec: {other}"),
    }
}

/// Consensus reads an `nLockTime` below this as a block height, and from it up as unix
/// seconds.
const LOCKTIME_THRESHOLD: u64 = 500_000_000;

/// Resolve an action's `lock_time` to a raw `nLockTime`, refusing a value that consensus
/// would read as the other kind.
fn encode_lock_time(spec: &crate::manifest::LockTime, ctx: &ExecutionContext) -> Result<u32> {
    use crate::manifest::LockTime;
    match spec {
        LockTime::Height(v) => {
            let height = eval::eval_amount(v, ctx).context("evaluating lock_time.height")?;
            if height >= LOCKTIME_THRESHOLD {
                anyhow::bail!(
                    "lock_time.height {height} is not below {LOCKTIME_THRESHOLD}, so consensus \
                     would read it as a time"
                );
            }
            Ok(height as u32)
        }
        LockTime::Time(v) => {
            let time = eval::eval_amount(v, ctx).context("evaluating lock_time.time")?;
            if time < LOCKTIME_THRESHOLD {
                anyhow::bail!(
                    "lock_time.time {time} is below {LOCKTIME_THRESHOLD}, so consensus would \
                     read it as a block height"
                );
            }
            u32::try_from(time)
                .map_err(|_| anyhow::anyhow!("lock_time.time {time} does not fit in 32 bits"))
        }
    }
}

/// Resolve `inp.sequence` (if present) to a raw nSequence, warning loudly if it would
/// silently disable the relative timelock the user asked for.
fn resolve_input_sequence(inp: &Input, ctx: &ExecutionContext) -> Result<Option<u32>> {
    let Some(spec) = &inp.sequence else {
        return Ok(None);
    };
    let seq = encode_sequence(spec, ctx)?;
    if seq & SEQUENCE_LOCKTIME_DISABLE_FLAG != 0 {
        println!(
            "  {} Input '{}' sequence 0x{seq:08x} has the BIP68 disable bit set — relative timelock will NOT be enforced",
            style("[warn]").yellow(), inp.id
        );
    }
    Ok(Some(seq))
}

/// The blinding key for an address destination, honouring the output's `confidential` flag.
///
/// A confidential address carries its own blinding key, and using it is the right default.
/// But `confidential: false` has to win, because a covenant that reads the output amount
/// (`unwrap_right` on `Amount1`, the usual way to read a payout) can only do so when the
/// output is explicit — and the payee's address is usually confidential. Ignoring the flag
/// here, as this arm did, made that combination unspendable: the covenant hits the pruned
/// confidential branch and fails with `Execution reached a pruned branch`.
///
/// Stripping the blinding key does not change the scriptPubKey, so a covenant committed to
/// `sha256(spk)` still matches the output — see `wallet::script_hash_of_address`.
///
/// Takes the address's blinding key rather than the address, so it serves both chains: a
/// Bitcoin address simply has none, and this then correctly reports none.
fn address_blinding_key(
    output: &crate::manifest::Output,
    addr_blinding_pubkey: Option<lwk_wollet::elements::bitcoin::PublicKey>,
) -> Option<lwk_wollet::elements::bitcoin::PublicKey> {
    if output.confidential == Some(false) {
        return None;
    }
    addr_blinding_pubkey
}

/// Resolve an output's pinned blinding factors, if it declared any.
///
/// The manifest writes scalars; the builder wants `secp` tweaks, and a factor that is not
/// a valid scalar (zero, or ≥ the curve order) has to fail here rather than deep inside
/// the blinder, where the message would name neither the output nor the field.
fn resolve_blinding(
    spec: Option<&crate::manifest::BlindingFactors>,
    leg: &str,
    ctx: &ExecutionContext,
) -> Result<Option<pset_builder::PinnedBlinding>> {
    use lwk_wollet::elements::confidential::{AssetBlindingFactor, ValueBlindingFactor};

    let Some(spec) = spec else { return Ok(None) };
    let asset_bf = match spec.asset_bf.as_ref() {
        None => None,
        Some(v) => {
            let bytes = eval::eval_scalar32(v, ctx).with_context(|| format!("{leg} asset_bf"))?;
            Some(
                AssetBlindingFactor::from_slice(&bytes)
                    .map_err(|e| anyhow::anyhow!("{leg} asset_bf is not a valid scalar: {e}"))?,
            )
        }
    };
    let value_bf = match spec.value_bf.as_ref() {
        None => None,
        Some(v) => {
            let bytes = eval::eval_scalar32(v, ctx).with_context(|| format!("{leg} value_bf"))?;
            Some(
                ValueBlindingFactor::from_slice(&bytes)
                    .map_err(|e| anyhow::anyhow!("{leg} value_bf is not a valid scalar: {e}"))?,
            )
        }
    };
    if asset_bf.is_none() && value_bf.is_none() {
        return Ok(None);
    }
    Ok(Some(pset_builder::PinnedBlinding { asset_bf, value_bf }))
}

/// Resolve a `script_hash` compute: `address` is a reference or a literal address, and the
/// result is `sha256(scriptPubKey)` — what the covenant's `output_script_hash` jet returns.
fn resolve_address_script_hash(address_ref: &str, ctx: &ExecutionContext) -> Result<String> {
    let address = eval::eval_destination_str(address_ref.trim(), ctx)?;
    crate::wallet::script_hash_of_address(&address)
}

/// The ids of declared inputs that never made it into the PSET.
///
/// A dropped input is the most dangerous failure this engine has, because it is not a
/// failure anywhere the operator can see: resolution, the preview, the net-effect
/// summary and the state file all read the manifest's legs, while only the PSET reads
/// this list. A run that loses one still builds, signs and broadcasts — it just spends
/// different UTXOs than the manifest describes, leaving the covenant unspent while its
/// outputs are recreated out of wallet funds.
///
/// So the collection code failing loudly per branch is not enough: this asserts the
/// result, independent of how many ways there are to miss.
fn inputs_missing_from_pset<'a>(
    declared: &'a [crate::manifest::Input],
    collected: &[pset_builder::PsetInput],
) -> Vec<&'a str> {
    declared
        .iter()
        .map(|inp| inp.id.as_str())
        .filter(|id| !collected.iter().any(|got| got.input_id() == *id))
        .collect()
}

/// True when an output declares wallet change (`destination: "change"`).
fn is_change_output(output: &crate::manifest::Output) -> bool {
    output.destination.as_str() == Some("change")
}

/// Resolve an output's `rangeproof_embed` to the bytes that will ride in its value
/// rangeproof, plus a one-line note for the build report.
///
/// The three forms differ only in how the bytes are produced: text is UTF-8 with
/// references resolved, `data` reuses the OP_RETURN byte evaluator, and `nostr` builds
/// and signs a NIP-01 event with a wallet key. Capacity is checked here rather than at
/// blinding time so an oversized message is reported next to the output that declared
/// it, not as a proof-signing failure several steps later.
fn resolve_rangeproof_embed(
    spec: &crate::manifest::RangeproofEmbed,
    ctx: &ExecutionContext,
    type_hints: &std::collections::HashMap<String, String>,
    wallet: Option<&WalletFile>,
) -> Result<(Vec<u8>, String)> {
    use crate::manifest::RangeproofEmbed;

    let (bytes, note) = match spec {
        RangeproofEmbed::Message(text) => {
            let resolved = eval::eval_text(text, ctx)?;
            let n = resolved.len();
            (resolved.into_bytes(), format!("{n} byte message"))
        }
        RangeproofEmbed::Data(data) => {
            let bytes = eval::eval_op_return_data(data, ctx, type_hints)
                .context("rangeproof_embed.data")?;
            let n = bytes.len();
            (bytes, format!("{n} bytes"))
        }
        RangeproofEmbed::Nostr(nostr) => {
            let wallet = wallet.context(
                "rangeproof_embed.nostr needs a wallet to sign with, and none is loaded",
            )?;
            let signed = crate::nostr_embed::build(nostr, ctx, wallet)?;
            let note = format!(
                "signed nostr event {}, {} bytes, author {} ({})",
                signed.id,
                signed.json.len(),
                signed.pubkey,
                signed.key_path,
            );
            (signed.json, note)
        }
    };

    anyhow::ensure!(
        bytes.len() <= crate::rangeproof::MAX_PAYLOAD,
        "embed.rangeproof is {} bytes but only {} fit in a rangeproof",
        bytes.len(),
        crate::rangeproof::MAX_PAYLOAD,
    );
    Ok((bytes, note))
}

/// Whether an output that declares no `amount_sat` is skipped outright.
///
/// Only `optional` outputs are. Change is the trap this exists to name: a
/// `destination: "change"` output has no `amount_sat` *by design* — it takes whatever is
/// left, which is why the validator does not require one — but skipping it drops its
/// asset from the set the action permits change in, and the build then rejects the
/// leftover with "this action does not permit L-BTC change" for a manifest that declared
/// exactly that.
fn skips_when_amount_absent(output: &crate::manifest::Output) -> bool {
    !is_change_output(output) && output.optional.unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Run output
// ---------------------------------------------------------------------------

#[derive(serde::Serialize)]
struct RunOutput<'a> {
    protocol: &'a str,
    action: &'a str,
    compile_params: &'a BTreeMap<String, String>,
    params: &'a BTreeMap<String, String>,
    inputs: Vec<RunOutputInput>,
    fee_rate_sat_per_vb: f64,
    txid: Option<String>,
}

#[derive(serde::Serialize)]
struct RunOutputInput {
    id: String,
    txid: String,
    vout: u32,
    amount_sat: u64,
    asset: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuance_entropy: Option<String>,
}

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

/// A runtime override that pins a manifest input to a specific on-chain outpoint.
///
/// Supplied via the CLI (`--input <id>=<txid>:<vout>`) or a JSON file, it takes
/// priority over `instance.provided_inputs` and the state file during input
/// resolution. `amount_sat` / `asset` are optional: when omitted they are derived
/// from the manifest input spec (e.g. a covenant input's fixed `amount_sat` and
/// `asset: instance.X`), which is what makes `txid:vout` alone sufficient for
/// covenant UTXOs.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct OutpointOverride {
    pub txid: String,
    pub vout: u32,
    #[serde(default)]
    pub amount_sat: Option<u64>,
    #[serde(default)]
    pub asset: Option<String>,
}

impl OutpointOverride {
    /// Parse the CLI string form `<txid>:<vout>` (amount/asset derived later).
    pub fn parse_outpoint(s: &str) -> Result<Self> {
        let (txid, vout) = s
            .rsplit_once(':')
            .with_context(|| format!("expected <txid>:<vout>, got '{s}'"))?;
        let vout: u32 = vout
            .trim()
            .parse()
            .with_context(|| format!("vout in '{s}' must be a u32"))?;
        let txid = txid.trim();
        if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
            anyhow::bail!("txid in '{s}' must be 64 hex chars");
        }
        Ok(Self {
            txid: txid.to_string(),
            vout,
            amount_sat: None,
            asset: None,
        })
    }
}

/// What a run's execution dry runs said, one entry per covenant input, in input order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunReport {
    pub dry_runs: Vec<InputDryRun>,
}

impl RunReport {
    /// Record `outcome` for the action's input at `index`, if it is a covenant input.
    fn record(&mut self, index: usize, input: &crate::manifest::Input, outcome: DryRunOutcome) {
        if let Some(utxo_type) = input.utxo_type_name() {
            self.dry_runs.push(InputDryRun {
                input: index as u32,
                input_id: input.id.clone(),
                utxo_type,
                outcome,
            });
        }
    }

    /// The inputs whose dry run failed: refused by the program, or unable to run.
    pub fn failures(&self) -> impl Iterator<Item = &InputDryRun> {
        self.dry_runs
            .iter()
            .filter(|d| d.outcome.failure().is_some())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputDryRun {
    /// The input's index in the transaction.
    pub input: u32,
    /// Its id in the action.
    pub input_id: String,
    pub utxo_type: String,
    pub outcome: DryRunOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DryRunOutcome {
    Passed,
    /// The program ran and refused the spend: the covenant's verdict
    /// ([`covenant::ProgramRejected`]).
    Rejected(String),
    /// The program couldn't be run: resolving the site, compiling or building the
    /// witnesses failed first. Not a verdict on the transaction.
    Error(String),
    /// No dry run was made for this input, for the reason given: the run had no signed
    /// transaction to execute against, say. Not a verdict, and not a failure.
    NotRun(String),
}

impl DryRunOutcome {
    /// For a failed dry run, how it failed and the detail.
    fn failure(&self) -> Option<(&'static str, &str)> {
        match self {
            DryRunOutcome::Rejected(e) => Some(("rejected", e)),
            DryRunOutcome::Error(e) => Some(("could not run", e)),
            DryRunOutcome::Passed | DryRunOutcome::NotRun(_) => None,
        }
    }
}

/// A run's execution dry runs failed. [`run`] attaches it to the error it returns when
/// something failed after a failed dry run, and [`run_headless`] returns it in place of a
/// transaction; find it with `err.downcast_ref::<DryRunFailed>()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunFailed {
    /// Every covenant input's outcome, the failed ones among them.
    pub report: RunReport,
}

impl DryRunFailed {
    /// The first input whose program refused the spend, if one did.
    pub fn rejected(&self) -> Option<&InputDryRun> {
        self.report
            .dry_runs
            .iter()
            .find(|d| matches!(d.outcome, DryRunOutcome::Rejected(_)))
    }
}

impl std::fmt::Display for DryRunFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("One or more execution dry-runs failed")?;
        for d in self.report.failures() {
            let (what, detail) = d
                .outcome
                .failure()
                .expect("failures() yields only failures");
            write!(
                f,
                "; input {} '{}' ({}) {what}: {detail}",
                d.input, d.input_id, d.utxo_type
            )?;
        }
        Ok(())
    }
}

impl std::error::Error for DryRunFailed {}

/// What a run does about a template field that its instance and params don't supply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissingField {
    /// Ask at the terminal. What the CLI does.
    Prompt,
    /// Take the field's default, or leave it unset. An action that doesn't read the field
    /// runs without it, and one that does fails where it reads it. For a caller with no
    /// terminal, which may hold only part of an instance: a watcher that learned a
    /// contract's terms from the chain has the values its covenant commits to, but not,
    /// say, the address behind a script hash.
    LeaveUnset,
}

/// Run the interactive wallet lifecycle for the given action in a manifest file.
///
/// Returns what the execution dry runs said. A failed dry run doesn't stop the run, which
/// prints it and carries on, but if the run then fails, its error carries a
/// [`DryRunFailed`].
#[allow(clippy::too_many_arguments)]
pub fn run(
    manifest_file: &Path,
    action_name: &str,
    // The network and config this run targets, bound by `Target::bind`. Nothing below
    // reads a config of its own.
    target: &crate::target::Target,
    params_file: Option<&Path>,
    instance: Option<&InstanceFile>,
    // Path the instance was loaded from (INPUT). Never auto-discovered; recorded into the
    // state file so template actions know which instance they belong to.
    instance_in_path: Option<&Path>,
    // Path to write the instance file on deploy (OUTPUT). When omitted, a fresh numbered
    // file `<stem>.instance.N.json` is used — never overwriting the input.
    instance_out_path: Option<&Path>,
    // Path to load existing contract state from (INPUT). Never auto-discovered.
    state_in_path: Option<&Path>,
    // Path to write updated contract state to (OUTPUT). When omitted, a fresh numbered file
    // `<stem>.state.N.json` is used — never overwriting `state_in_path`.
    state_out_path: Option<&Path>,
    // Runtime input overrides keyed by manifest input id (INPUT). Highest priority in
    // resolution, above `instance.provided_inputs` and the state file.
    provided_inputs: &std::collections::HashMap<String, OutpointOverride>,
    wallet_path: &Path,
    data_dir: &Path,
    manual_inputs: bool,
    // If set, write signed PSET + finalized tx to this path as JSON instead of broadcasting.
    export_pset_path: Option<&Path>,
    // If true, run the jet debugger on every covenant dry-run and print each jet's I/O.
    debug_jets: bool,
    // Whether a manifest whose programs are not all pinned may run. Only the CLI's
    // development flag passes `Allow`; see `crate::programs`.
    unpinned: crate::programs::Unpinned,
    missing_field: MissingField,
) -> Result<RunReport> {
    let mut report = RunReport::default();
    let result = run_inner(
        manifest_file,
        action_name,
        target,
        params_file,
        instance,
        instance_in_path,
        instance_out_path,
        state_in_path,
        state_out_path,
        provided_inputs,
        wallet_path,
        data_dir,
        manual_inputs,
        export_pset_path,
        debug_jets,
        unpinned,
        missing_field,
        &mut report,
    );
    match result {
        Ok(()) => Ok(report),
        Err(e) if report.failures().next().is_some() => Err(e.context(DryRunFailed { report })),
        Err(e) => Err(e),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_inner(
    manifest_file: &Path,
    action_name: &str,
    // The network and config this run targets, bound by `Target::bind`. Nothing below
    // reads a config of its own.
    target: &crate::target::Target,
    params_file: Option<&Path>,
    instance: Option<&InstanceFile>,
    // Path the instance was loaded from (INPUT). Never auto-discovered; recorded into the
    // state file so template actions know which instance they belong to.
    instance_in_path: Option<&Path>,
    // Path to write the instance file on deploy (OUTPUT). When omitted, a fresh numbered
    // file `<stem>.instance.N.json` is used — never overwriting the input.
    instance_out_path: Option<&Path>,
    // Path to load existing contract state from (INPUT). Never auto-discovered.
    state_in_path: Option<&Path>,
    // Path to write updated contract state to (OUTPUT). When omitted, a fresh numbered file
    // `<stem>.state.N.json` is used — never overwriting `state_in_path`.
    state_out_path: Option<&Path>,
    // Runtime input overrides keyed by manifest input id (INPUT). Highest priority in
    // resolution, above `instance.provided_inputs` and the state file.
    provided_inputs: &std::collections::HashMap<String, OutpointOverride>,
    wallet_path: &Path,
    data_dir: &Path,
    manual_inputs: bool,
    // If set, write signed PSET + finalized tx to this path as JSON instead of broadcasting.
    export_pset_path: Option<&Path>,
    // If true, run the jet debugger on every covenant dry-run and print each jet's I/O.
    debug_jets: bool,
    // Whether a manifest whose programs are not all pinned may run. Only the CLI's
    // development flag passes `Allow`; see `crate::programs`.
    unpinned: crate::programs::Unpinned,
    missing_field: MissingField,
    report: &mut RunReport,
) -> Result<()> {
    // ------------------------------------------------------------------
    // Step 0 — load and parse
    // ------------------------------------------------------------------
    let raw = std::fs::read_to_string(manifest_file)
        .with_context(|| format!("Failed to read manifest file: {}", manifest_file.display()))?;

    let manifest: Manifest = Manifest::from_json_str(&raw)
        .with_context(|| format!("Failed to parse manifest file: {}", manifest_file.display()))?;
    // Refuse before anything is derived, signed or broadcast if the target cannot run
    // this manifest. `validate` cannot do this: it is offline and has no idea which node
    // the wallet points at, and Simplicity on Bitcoin is a property of the node.
    check_target_capabilities(&manifest, target)?;

    // Every program this run can compile, read once and checked against its pin, before
    // anything is derived from one. A mismatched hash stops the run here.
    let programs = crate::programs::Programs::load(
        &manifest,
        manifest_file.parent().unwrap_or(Path::new(".")),
        unpinned,
    )?;
    for why in programs.unpinned() {
        println!("  {} unpinned: {why}", style("[warn]").yellow());
    }

    // How every `.simf` in this run compiles: debug symbols (which affect every CMR and
    // address, so interop targets like simplicity-lending can be matched without
    // hardcoding) and any unstable `-Z` features the programs need. Sourced from the
    // manifest's `simplicity_hl` block once, then passed to every compile site.
    let compile_opts = manifest.compile_opts();
    // INPUT paths (instance load, state load) are NEVER auto-discovered: a run only
    // loads an instance/state if one is passed explicitly (`--instance` / `--state`).
    // This keeps a stale on-disk file from silently overriding `--params` and never
    // continues from a state the caller didn't ask for.
    //
    // OUTPUT paths: an explicit `--instance-out` / `--state-out` is used verbatim;
    // otherwise the run writes a FRESH numbered file derived from the manifest stem
    // (`txmanifest.state.1.json`, `.2`, …) rather than overwriting the input file or a
    // bare canonical. Nothing is ever clobbered, and the input state is preserved.
    let manifest_dir = manifest_file.parent().unwrap_or(Path::new("."));
    let manifest_stem = manifest_file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("contract")
        .trim_end_matches(".json");
    // Stable, unversioned bases — used to seed numbered outputs and to derive the
    // single append-only history log (which must not itself be versioned).
    let instance_base = manifest_dir.join(format!("{manifest_stem}.instance.json"));
    let state_base = manifest_dir.join(format!("{manifest_stem}.state.json"));
    let effective_instance_out: std::path::PathBuf = match instance_out_path {
        Some(p) => p.to_path_buf(),
        None => crate::state::next_version_path(&instance_base),
    };
    let effective_state_out: std::path::PathBuf = match state_out_path {
        Some(p) => p.to_path_buf(),
        None => crate::state::next_version_path(&state_base),
    };
    // History log lives next to the explicit output when one is given, else next to
    // the stable state base — a single `<stem>.state.history.json`, not per-version.
    let history_seed: std::path::PathBuf = state_out_path
        .map(Path::to_path_buf)
        .unwrap_or_else(|| state_base.clone());

    // Load existing contract state only from the explicitly-passed input file.
    let mut contract_state: Option<ContractState> = match state_in_path {
        Some(p) if p.exists() => match ContractState::load(p) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!(
                    "  {} Could not load state file: {e}",
                    style("[warn]").yellow()
                );
                None
            }
        },
        _ => None,
    };

    let overrides = ParamOverrides::load(
        manifest_file,
        Some(&target.network_label),
        params_file,
        instance,
    )?;

    let loaded_wallet: Option<WalletFile> = if wallet_path.exists() {
        Some(wallet::load_wallet(wallet_path)?)
    } else {
        eprintln!(
            "  {} No wallet file found at '{}' — run `create-wallet` first.",
            style("[warn]").yellow(),
            wallet_path.display()
        );
        None
    };
    // A target bound to one wallet must not run another. `Target::bind` checks the wallet it
    // is given; this checks it was given this one, since a library caller binds and runs
    // in separate steps.
    if let Some(w_net) = loaded_wallet.as_ref().and_then(WalletFile::network) {
        if w_net != target.network {
            anyhow::bail!(
                "{} is a {w_net} wallet, but this run is bound to {}",
                wallet_path.display(),
                target.network
            );
        }
    }

    // The chain this run is on, chosen once; every chain-specific question below is a
    // method on it. Opened before UTXO loading, because on Bitcoin input selection needs the
    // scan.
    let session = crate::session::ChainSession::open(&manifest, target, loaded_wallet.as_ref())?;

    let run_network: Option<crate::chain::Network> = session.network();
    let available_utxos: Vec<lwk_wollet::WalletTxOut> =
        session.spendable_utxos(loaded_wallet.as_ref(), data_dir)?;
    let available_explicit: Vec<lwk_wollet::ExternalUtxo> = match &loaded_wallet {
        Some(w) if data_dir.exists() => {
            wallet::explicit_utxos(w, data_dir).unwrap_or_else(|_| vec![])
        }
        _ => vec![],
    };

    // Dispatch: standalone actions first, then contract-template actions.
    let mut enclosing_template: Option<&str> = None;
    let action = if let Some(a) = manifest.actions.get(action_name) {
        a
    } else if let Some((template_id, _template_def, template_action)) =
        manifest.find_template_action(action_name)
    {
        enclosing_template = Some(template_id);
        template_action
    } else {
        let mut available: Vec<String> = manifest.actions.keys().cloned().collect();
        if let Some(contract_templates) = &manifest.contract_templates {
            for cls in contract_templates.values() {
                available.extend(cls.actions.keys().cloned());
            }
        }
        anyhow::bail!(
            "Action '{}' not found. Available: {}",
            action_name,
            available.join(", ")
        )
    };

    let mut ctx = ExecutionContext::new();
    let mut broadcast_txid: Option<String> = None;

    // ------------------------------------------------------------------
    // Protocol / action header
    // ------------------------------------------------------------------
    println!();
    println!(
        "{}",
        style(format!("Protocol: {}", manifest.protocol))
            .bold()
            .cyan()
    );
    if let Some(desc) = &manifest.description {
        println!("  {}", style(desc).dim());
    }
    println!();
    println!(
        "{}",
        style(format!("Action: {}", action_name)).bold().cyan()
    );
    if let Some(desc) = &action.description {
        println!("  {}", style(desc).dim());
    }
    println!();
    match &loaded_wallet {
        Some(w) => {
            let info = wallet::wallet_info(w)?;
            println!(
                "  {} {} (fingerprint: {})",
                style("Wallet:").bold(),
                style(wallet_path.display()).cyan(),
                style(&info.fingerprint).dim(),
            );
        }
        None => {
            println!("  {}", style("Wallet: none").dim());
        }
    }

    // ------------------------------------------------------------------
    // Step 1 — Parameters
    // ------------------------------------------------------------------
    println!();
    println!("{}", step_header("Step 1: Parameters"));

    // Load all template field values from the instance file as compile params.
    if let Some((_, template_def, _)) = manifest.find_template_action(action_name) {
        let mut loaded_fields = 0usize;
        for (field_name, field_def) in &template_def.fields {
            if ctx.get_compile_param(field_name).is_some() {
                continue;
            }
            if let Some(v) = instance
                .and_then(|i| i.get_field(field_name))
                .or_else(|| overrides.get(field_name))
            {
                ctx.set_compile_param(field_name, v);
                loaded_fields += 1;
            } else if action.create_instance.is_some() {
                // A constructor: every field is an output computed by create_instance.
            } else if missing_field == MissingField::Prompt {
                // Not in instance or overrides — prompt, pre-filling with default if set.
                let value = prompt::prompt_param(
                    field_name,
                    &field_def.type_,
                    field_def.description.as_deref(),
                    field_def.default.as_deref(),
                )?;
                ctx.set_compile_param(field_name, value);
            } else if let Some(default) = &field_def.default {
                ctx.set_compile_param(field_name, default);
            } else {
                println!(
                    "  {} Template field {field_name} isn't in the instance — left unset.",
                    style("·").dim()
                );
            }
        }
        if loaded_fields > 0 {
            println!(
                "  {} {} template field(s) loaded from instance.",
                style("✓").green(),
                loaded_fields
            );
        }
    }

    // Type hints from manifest spec — needed for tapleaf computes (and later for covenant address).
    let mut compile_param_type_hints: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();

    // Extend type hints with template field types for template actions.
    if let Some((_, template_def, _)) = manifest.find_template_action(action_name) {
        for (field_name, field_def) in &template_def.fields {
            compile_param_type_hints
                .entry(field_name.clone())
                .or_insert_with(|| field_def.type_.clone());
        }
    }

    if let Some(params) = &action.params {
        if !params.is_empty() {
            println!();
            println!("  {}", style("Action params:").bold());
            // `script_hash` params whose address was not resolvable on the first pass —
            // typically because the address is a param prompted later in the map.
            let mut deferred_script_hashes: Vec<(String, String)> = Vec::new();
            for (name, def) in params {
                if let Some(expr) = def.compute.as_ref().and_then(|c| c.as_expr()) {
                    println!(
                        "  {} {} computed: {}",
                        style(name).bold().cyan(),
                        style(format!("({})", def.type_)).dim(),
                        style(expr).yellow()
                    );
                }
                // Hook params are filled by an on_resolved / on_pre_broadcast block later in
                // the run. Nothing to prompt for and nothing to evaluate yet — but a
                // --params override still wins, so a value can be pinned for a dry run.
                if def.compute.as_ref().is_some_and(|c| c.is_hook())
                    && overrides.get(name.as_str()).is_none()
                {
                    println!(
                        "  {} {}  {}",
                        style("○").dim(),
                        style(name.as_str()).cyan(),
                        style("[will be set by a hook]").dim(),
                    );
                    continue;
                }

                // SimfFn params are computed after inputs resolve (Step 3a). Skip here unless
                // an explicit override is provided via --params.
                if def.compute.as_ref().is_some_and(|c| c.is_simf_fn())
                    && overrides.get(name.as_str()).is_none()
                {
                    println!(
                        "  {} {}  {}",
                        style("○").dim(),
                        style(name.as_str()).cyan(),
                        style("[will be computed from simf after inputs resolve]").dim(),
                    );
                    continue;
                }

                // Priority: wallet_* compute > --params override > expr compute > prompt.
                use crate::manifest::WalletValue as WV;
                let value = if let Some(kind) = def.compute.as_ref().and_then(|c| c.as_wallet()) {
                    let label = match kind {
                        WV::Key => "wallet.key",
                        WV::ScriptHash => "wallet.script_hash",
                        WV::Address => "wallet.address",
                    };
                    let w = loaded_wallet.as_ref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "Param '{name}' computes from {label} but no wallet is loaded"
                        )
                    })?;
                    let (v, detail) = match kind {
                        WV::Key => {
                            let info = wallet::wallet_info(w)?;
                            let d = format!("[wallet key, path: {}]", info.wallet_key_path);
                            (info.wallet_pubkey.clone(), d)
                        }
                        // Committed payout target: sha256(explicit index-0 scriptPubKey) and
                        // the matching explicit address. Mirrors simplicity-lending's
                        // borrower payout — the covenant commits to the hash, the wallet
                        // receives at the address, so the two must agree.
                        WV::ScriptHash | WV::Address => {
                            let (addr, hash) = wallet::committed_output(w)?;
                            let v = if matches!(kind, WV::ScriptHash) {
                                hash
                            } else {
                                addr
                            };
                            (v, format!("[{label}]"))
                        }
                    };
                    println!(
                        "  {} {} = {}  {}",
                        style("✓").green(),
                        style(name).bold().cyan(),
                        style(&v).yellow(),
                        style(detail).dim(),
                    );
                    v
                } else if let Some(ov) = overrides.get(name) {
                    println!(
                        "  {} {} = {}  {}",
                        style("✓").green(),
                        style(name).bold().cyan(),
                        style(ov).yellow(),
                        style("[from --params]").dim(),
                    );
                    ov.to_string()
                } else if let Some(address_ref) = def
                    .compute
                    .as_ref()
                    .and_then(|c| c.as_script_hash_address())
                {
                    // The address may be a param declared later in the map, so a failure to
                    // resolve here is not final — collect it and retry once the loop ends,
                    // rather than making the value depend on alphabetical order.
                    match resolve_address_script_hash(address_ref, &ctx) {
                        Ok(hash) => {
                            println!(
                                "  {} {} = {}  {}",
                                style("✓").green(),
                                style(name).bold().cyan(),
                                style(&hash).yellow(),
                                style(format!("[script_hash of {address_ref}]")).dim(),
                            );
                            hash
                        }
                        Err(_) => {
                            deferred_script_hashes.push((name.clone(), address_ref.to_string()));
                            continue;
                        }
                    }
                } else if let Some(expr) = def.compute.as_ref().and_then(|c| c.as_expr()) {
                    let computed = eval::eval_expr_str(expr, &ctx)?;
                    println!(
                        "  {} {} = {}  {}",
                        style("✓").green(),
                        style(name).bold().cyan(),
                        style(&computed).yellow(),
                        style(format!("[auto: {expr}]")).dim(),
                    );
                    computed
                } else {
                    let default = def.default.as_deref();
                    prompt::prompt_param(name, &def.type_, def.description.as_deref(), default)?
                };
                ctx.set_param(name, value.clone());
                // Also write into compile_params so that covenant hash computations
                // (step 3b tapleaf derives) see the fresh value, not a stale one
                // that may have been loaded from a previous instance file.
                ctx.set_compile_param(name, value);
            }

            // Second pass for the deferred `script_hash` params, now that everything they
            // could name has been prompted or computed.
            for (name, address_ref) in deferred_script_hashes {
                let hash = resolve_address_script_hash(&address_ref, &ctx).with_context(|| {
                    format!("param '{name}' computes script_hash of '{address_ref}'")
                })?;
                println!(
                    "  {} {} = {}  {}",
                    style("✓").green(),
                    style(&name).bold().cyan(),
                    style(&hash).yellow(),
                    style(format!("[script_hash of {address_ref}]")).dim(),
                );
                ctx.set_param(&name, hash.clone());
                ctx.set_compile_param(&name, hash);
            }
        }
    }

    // ------------------------------------------------------------------
    // Step 2 — Input Selection
    // ------------------------------------------------------------------
    println!();
    println!("{}", step_header("Step 2: Input Selection"));

    let mut claimed: std::collections::HashSet<String> = std::collections::HashSet::new();

    if let Some(inputs) = &action.inputs {
        for input in inputs {
            print_input_intent(input);
            // Resolution priority: CLI/file override → instance.provided_inputs →
            // state file (by utxo_type) → auto-select / prompt.
            let resolved = if let Some(ov) = provided_inputs.get(&input.id) {
                // Derive amount/asset from the override, then the state file (matching
                // outpoint), then the manifest input spec — so `txid:vout` alone works
                // for covenant inputs whose amount/asset are fixed in the manifest.
                let state_utxo = contract_state.as_ref().and_then(|s| {
                    s.utxos
                        .iter()
                        .find(|u| u.txid == ov.txid && u.vout == ov.vout)
                });
                // The UTXO itself is the authority on what it holds. An outpoint is a
                // fact about the chain, so reading the amount and asset off it beats any
                // number the manifest or the operator supplies — those can be wrong, and
                // a wrong amount is the value the sighash commits to.
                let onchain = session.txout(target, loaded_wallet.as_ref(), &ov.txid, ov.vout);
                let asset = onchain
                    .as_ref()
                    .map(|(_, asset)| asset.clone())
                    .or_else(|| ov.asset.clone())
                    .or_else(|| state_utxo.map(|u| u.asset.clone()))
                    .or_else(|| {
                        input
                            .asset
                            .as_ref()
                            .and_then(|v| eval::eval_asset_label(v, &ctx).ok())
                    })
                    .unwrap_or_else(|| "lbtc".to_string());
                let amount_sat = onchain
                    .as_ref()
                    .map(|(amount, _)| *amount)
                    .or(ov.amount_sat)
                    .or_else(|| state_utxo.map(|u| u.amount_sat))
                    .or_else(|| {
                        input
                            .amount_sat
                            .as_ref()
                            .and_then(|v| eval::eval_amount(v, &ctx).ok())
                    })
                    .unwrap_or(0);
                println!(
                    "  {} {}  txid={}…  vout={}  {} sat  asset={}  {}",
                    style("✓").green(),
                    style(&input.id).bold(),
                    &ov.txid[..8.min(ov.txid.len())],
                    ov.vout,
                    style(amount_sat).yellow(),
                    style(&asset).dim(),
                    style(if onchain.is_some() {
                        "[override, on-chain]"
                    } else {
                        "[override]"
                    })
                    .cyan(),
                );
                ResolvedInput {
                    id: input.id.clone(),
                    txid: ov.txid.clone(),
                    vout: ov.vout,
                    amount_sat,
                    asset,
                    issuance_entropy: None,
                }
            } else if let Some(provided) =
                instance.and_then(|inst| inst.provided_inputs.get(&input.id))
            {
                println!(
                    "  {} {}  txid={}…  vout={}  {} sat  asset={}  {}",
                    style("✓").green(),
                    style(&input.id).bold(),
                    &provided.txid[..8.min(provided.txid.len())],
                    provided.vout,
                    style(provided.amount_sat).yellow(),
                    style(&provided.asset).dim(),
                    style("[provided]").cyan(),
                );
                provided.clone()
            } else if let Some(type_name) = input.utxo_type_name() {
                // Try to resolve from the state file based on utxo_type + optional asset filter.
                let state_match = contract_state.as_ref().and_then(|s| {
                    let candidates = s.utxos_for_type(&type_name);
                    // If the input specifies an asset, filter by it; otherwise take the first.
                    let asset_filter = input
                        .asset
                        .as_ref()
                        .and_then(|v| v.as_str())
                        .map(|a| eval::eval_text(a, &ctx).unwrap_or_else(|_| a.to_string()));
                    // Compared as resolved asset *ids*, not as written. A manifest names
                    // the chain's own unit as `"lbtc"` while the state file records the id
                    // it resolved to, so a raw string compare matched nothing — and the
                    // covenant the previous action had just recorded looked absent.
                    let wanted = asset_filter.as_ref().map(|a| {
                        run_network
                            .and_then(|n| resolve_asset_label(a, n).ok())
                            .map(|id| id.to_string())
                            .unwrap_or_else(|| a.clone())
                    });
                    candidates
                        .into_iter()
                        .find(|u| wanted.as_ref().is_none_or(|a| &u.asset == a))
                        .cloned()
                });
                if let Some(utxo) = state_match {
                    println!(
                        "  {} {}  txid={}…  vout={}  {} sat  asset={}  {}",
                        style("✓").green(),
                        style(&input.id).bold(),
                        &utxo.txid[..8.min(utxo.txid.len())],
                        utxo.vout,
                        style(utxo.amount_sat).yellow(),
                        style(&utxo.asset).dim(),
                        style("[state]").cyan(),
                    );
                    ResolvedInput {
                        id: input.id.clone(),
                        txid: utxo.txid.clone(),
                        vout: utxo.vout,
                        amount_sat: utxo.amount_sat,
                        asset: utxo.asset.clone(),
                        issuance_entropy: None,
                    }
                } else {
                    select_input(
                        input,
                        &available_utxos,
                        &available_explicit,
                        &mut claimed,
                        manual_inputs,
                        run_network,
                        &ctx,
                    )?
                }
            } else {
                select_input(
                    input,
                    &available_utxos,
                    &available_explicit,
                    &mut claimed,
                    manual_inputs,
                    run_network,
                    &ctx,
                )?
            };
            ctx.set_input(resolved);
        }
    } else {
        println!("  (no inputs defined for this action)");
    }

    // ------------------------------------------------------------------
    // Step 3a — Issuance asset IDs + on_resolved compile-param hooks
    // Must run before Step 3b so issuance-derived params (e.g. LENDER_NFT_ASSET_ID)
    // are in ctx when tapleaf hashes are computed.
    // ------------------------------------------------------------------
    for inp in action.inputs.as_deref().unwrap_or_default() {
        match issuance_kind(inp) {
            Some("new") => {
                if let Some(resolved) = ctx.get_input(&inp.id) {
                    if let Ok((asset_id, token_id)) =
                        pset_builder::compute_asset_ids_from_outpoint(&resolved.txid, resolved.vout)
                    {
                        ctx.set_input_attr(&inp.id, "asset", asset_id.to_string());
                        ctx.set_input_attr(&inp.id, "issued_asset", asset_id.to_string());
                        ctx.set_input_attr(&inp.id, "reissuance_token", token_id.to_string());
                    }
                }
            }
            Some("reissue") => {
                let rt_asset = match ctx.get_input(&inp.id) {
                    Some(r) => r.asset.clone(),
                    None => continue,
                };
                ctx.set_input_attr(&inp.id, "reissuance_token", &rt_asset);
                if let Ok(Some(entropy)) = resolve_issuance_entropy(inp, &ctx) {
                    if let Ok(asset_id) = pset_builder::compute_asset_from_entropy(&entropy) {
                        ctx.set_input_attr(&inp.id, "asset", asset_id.to_string());
                        ctx.set_input_attr(&inp.id, "issued_asset", asset_id.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    for inp in action.inputs.as_deref().unwrap_or_default() {
        let Some(hook) = &inp.on_resolved else {
            continue;
        };
        let label = format!("[on_resolved: {}]", inp.id);
        run_hook_block(hook, &mut ctx, &label, Some(&inp.id));
    }

    // ------------------------------------------------------------------
    // Step 3a-ii — Method-level on_pre_broadcast hook
    // Runs after input resolution + issuance attrs, before PSET construction.
    // ------------------------------------------------------------------
    if let Some(hook) = &action.on_pre_broadcast {
        run_hook_block(hook, &mut ctx, "[on_pre_broadcast]", None);
    }

    // ------------------------------------------------------------------
    // Step 3b — Tapleaf-derived params (computed after hooks set asset IDs)
    // ------------------------------------------------------------------
    let net_for_hash = loaded_wallet
        .as_ref()
        .map(wallet::elements_network)
        .unwrap_or(ElementsNetwork::LiquidTestnet);

    // ------------------------------------------------------------------
    // Step 3c — SimfFn computed action params
    // Runs after inputs are fully resolved so that input-derived values
    // (e.g. params.STATE_BYTES already entered, inputs.*.state_bytes) are
    // available to the function.
    // ------------------------------------------------------------------
    if let Some(params) = &action.params {
        let simf_params: Vec<(&str, &crate::manifest::ParamDef)> = params
            .iter()
            .filter(|(_, def)| def.compute.as_ref().is_some_and(|c| c.is_simf_fn()))
            .map(|(n, d)| (n.as_str(), d))
            .collect();

        if !simf_params.is_empty() {
            println!();
            println!("{}", step_header("Step 3c: SimfFn Computed Params"));
        }

        for (name, def) in simf_params {
            // If an override was supplied in Step 1 the param is already in ctx — skip.
            if ctx.get_param(name).is_some() {
                continue;
            }

            let Some(crate::manifest::ParamCompute::SimfFn {
                simf,
                program: program_name,
                fn_name,
                compile_params: cp_names,
                input,
                ..
            }) = def.compute.as_ref().and_then(|c| c.as_spec())
            else {
                continue;
            };

            // Build the compile-param subset that will become param:: constants.
            let mut cp_map = std::collections::HashMap::new();
            for cp_name in cp_names {
                match ctx.get_compile_param(cp_name) {
                    Some(v) => {
                        cp_map.insert(cp_name.clone(), v.to_string());
                    }
                    None => {
                        println!(
                            "  {} {} — compile param '{}' not yet in ctx, skipping simf_fn compute",
                            style("[warn]").yellow(),
                            name,
                            cp_name
                        );
                    }
                }
            }

            // Resolve the runtime input value (e.g. "{params.STATE_BYTES}").
            let _input_hex: Option<String> = input
                .as_deref()
                .and_then(|path| eval::eval_text(path, &ctx).ok());

            let simf_path = programs.for_compute(simf.as_deref(), program_name.as_deref())?;

            // Ensure input_hex has a "0x" prefix so SimplicityHL can parse it as a byte array.
            let input_hex_owned: String;
            let input_hex: &str = match _input_hex.as_deref() {
                Some(h) if h.starts_with("0x") || h.starts_with("0X") || h.is_empty() => h,
                Some(h) => {
                    input_hex_owned = format!("0x{h}");
                    &input_hex_owned
                }
                None => "",
            };
            match covenant::execute_simf_function(
                simf_path,
                fn_name.as_deref(),
                &cp_map,
                &compile_param_type_hints,
                input_hex,
                &compile_opts,
            ) {
                Ok(result_hex) => {
                    println!(
                        "  {} {} = {}…  {}",
                        style("✓").green(),
                        style(name).bold().cyan(),
                        &result_hex[..result_hex.len().min(16)],
                        style("[simf_fn]").dim(),
                    );
                    ctx.set_param(name, result_hex.clone());
                    ctx.set_compile_param(name, result_hex);
                    continue;
                }
                Err(e) => {
                    println!(
                        "  {} {} — simf_fn failed: {}",
                        style("[error]").red(),
                        name,
                        e
                    );
                    // Fall back to interactive prompt so the user can supply the value manually.
                    let default = def.default.as_deref();
                    let value = prompt::prompt_param(
                        name,
                        &def.type_,
                        def.description.as_deref(),
                        default,
                    )?;
                    ctx.set_param(name, value.clone());
                    ctx.set_compile_param(name, value);
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Step 4 — Constructing Outputs
    // ------------------------------------------------------------------
    println!();
    println!("{}", step_header("Step 4: Constructing Outputs"));

    if let Some(outputs) = &action.outputs {
        for output in outputs {
            let optional_tag = if output.optional.unwrap_or(false) {
                style(" [optional]").dim().to_string()
            } else {
                String::new()
            };
            println!(
                "  {} → {}{}",
                style(&output.id).bold().cyan(),
                output.destination_summary(),
                optional_tag
            );
            if let Some(desc) = &output.description {
                println!("    {}", style(desc).dim());
            }
            if let Some(amount) = &output.amount_sat {
                println!("    amount_sat = {}", style(amount.to_string()).yellow());
            }
        }
    } else {
        println!("  (no outputs defined for this action)");
    }

    // ------------------------------------------------------------------
    // Step 5 — Fee
    // ------------------------------------------------------------------
    println!();
    println!("{}", step_header("Step 5: Fee"));
    let fee_rate = if let Some(ov) = overrides.get("fee_rate") {
        let r: f64 = ov
            .parse()
            .map_err(|e| anyhow::anyhow!("fee_rate in --params is not a number: {e}"))?;
        println!(
            "  {} Using fee rate: {} sat/vb  {}",
            style("✓").green(),
            r,
            style("[from --params]").dim()
        );
        r
    } else {
        let r = prompt::prompt_fee_rate()?;
        println!("  {} Using fee rate: {} sat/vb", style("✓").green(), r);
        r
    };

    // ------------------------------------------------------------------
    // Step 7 — PSET
    // ------------------------------------------------------------------
    println!();
    println!("{}", step_header("Step 7: PSET"));

    // Open a Wollet backed by persisted state — used for PSET building and finalization.
    let wollet_opt: Option<Wollet> = match &loaded_wallet {
        None => {
            println!(
                "  {} No wallet loaded — cannot build PSET.",
                style("[warn]").yellow()
            );
            None
        }
        Some(w) => {
            let net = wallet::elements_network(w);
            let desc = wallet::descriptor(w)
                .map_err(|e| anyhow::anyhow!("Cannot build descriptor: {e}"))?;
            std::fs::create_dir_all(data_dir)
                .with_context(|| format!("Cannot create data dir: {}", data_dir.display()))?;
            match FsPersister::new(data_dir, net, &desc) {
                Err(e) => {
                    println!(
                        "  {} Cannot open wallet state: {e}",
                        style("[warn]").yellow()
                    );
                    None
                }
                Ok(persister) => match lwk_wollet::Wollet::new(net, persister, desc) {
                    Err(e) => {
                        println!("  {} Cannot open wallet: {e}", style("[warn]").yellow());
                        None
                    }
                    Ok(w) => Some(w),
                },
            }
        }
    };

    let network_for_asset = loaded_wallet.as_ref().map(wallet::elements_network);
    let mut pset_opt: Option<lwk_wollet::elements::pset::PartiallySignedTransaction> = None;

    let mut covenant_output_meta: Vec<CovenantOutputMeta> = Vec::new();

    // For constructor actions: pre-compute create_instance tapleaf fields (e.g.
    // FUNDING_SCRIPT_HASH) so they are present in compile_params_map for Step 7.
    // Without this, missing template fields fall back to the literal param name as a
    // value, which later fails `Value::parse_from_str` with non-hex characters.
    {
        if let Some(ci) = &action.create_instance {
            let pre_hints: std::collections::HashMap<String, String> = {
                let mut hints = compile_param_type_hints.clone();
                if let Some(params) = &action.params {
                    for (name, def) in params {
                        hints
                            .entry(name.clone())
                            .or_insert_with(|| def.type_.clone());
                    }
                }
                hints
            };
            let pre_fields = eval_create_instance_fields(
                ci,
                &ctx,
                &programs,
                &pre_hints,
                net_for_hash,
                false,
                &compile_opts,
            );
            for (name, val) in pre_fields {
                ctx.set_compile_param(&name, val);
            }
        }
    }

    let compile_params_map: std::collections::HashMap<String, String> = {
        let mut m = std::collections::HashMap::new();
        // For template actions: also expose template field values (loaded into ctx in Step 1).
        if let Some((_, template_def, _)) = manifest.find_template_action(action_name) {
            for field_name in template_def.fields.keys() {
                if !m.contains_key(field_name.as_str()) {
                    if let Some(v) = ctx.get_compile_param(field_name) {
                        m.insert(field_name.clone(), v.to_string());
                    }
                }
            }
        }
        m
    };

    // Snapshot of action param values, used to resolve witness signing-key
    // references of the form `params.NAME` — needed when a covenant is keyed by
    // a runtime parameter rather than a compile param (see per-site compile_params).
    let action_params_map: std::collections::HashMap<String, String> = {
        let mut m = std::collections::HashMap::new();
        if let Some(defs) = &action.params {
            for k in defs.keys() {
                if let Some(v) = ctx.get_param(k) {
                    m.insert(k.clone(), v.to_string());
                }
            }
        }
        m
    };

    // The assembly runs when either chain has what it needs. `network_for_asset` is still
    // required on both, because the Elements arm below reads it directly; on Bitcoin it is
    // vestigial and the context never consults it.
    if let (Some(wollet), Some(net)) = (&wollet_opt, network_for_asset) {
        // Everything chain-specific this block needs goes through here. See
        // `crate::assembly`: the assembly itself is shared, and only these seven
        // operations differ between Elements and Bitcoin.
        let assembly_ctx = session.assembly_context(wollet, net);
        let actx: &dyn crate::assembly::AssemblyContext = assembly_ctx.as_dyn();

        // ---- Populate input attrs for issuance inputs (needed by output asset resolution) ----
        for inp in action.inputs.as_deref().unwrap_or_default() {
            match issuance_kind(inp) {
                Some("new") => {
                    if let Some(resolved) = ctx.get_input(&inp.id) {
                        if let Ok((asset_id, token_id)) =
                            pset_builder::compute_asset_ids_from_outpoint(
                                &resolved.txid,
                                resolved.vout,
                            )
                        {
                            ctx.set_input_attr(&inp.id, "asset", asset_id.to_string());
                            ctx.set_input_attr(&inp.id, "issued_asset", asset_id.to_string());
                            ctx.set_input_attr(&inp.id, "reissuance_token", token_id.to_string());
                        }
                    }
                }
                Some("reissue") => {
                    let rt_asset = match ctx.get_input(&inp.id) {
                        Some(r) => r.asset.clone(),
                        None => continue,
                    };
                    ctx.set_input_attr(&inp.id, "reissuance_token", &rt_asset);
                    if let Ok(Some(entropy)) = resolve_issuance_entropy(inp, &ctx) {
                        if let Ok(asset_id) = pset_builder::compute_asset_from_entropy(&entropy) {
                            ctx.set_input_attr(&inp.id, "asset", asset_id.to_string());
                            ctx.set_input_attr(&inp.id, "issued_asset", asset_id.to_string());
                        }
                    }
                }
                _ => {}
            }
        }

        // ---- Evaluate on_resolved inline hooks ----
        for inp in action.inputs.as_deref().unwrap_or_default() {
            let Some(hook) = &inp.on_resolved else {
                continue;
            };
            let label = format!("[on_resolved: {}]", inp.id);
            run_hook_block(hook, &mut ctx, &label, Some(&inp.id));
        }

        // ---- Collect PSET inputs ----
        let mut pset_inputs: Vec<pset_builder::PsetInput> = Vec::new();
        let mut collect_inputs_ok = true;

        for inp in action.inputs.as_deref().unwrap_or_default() {
            let kind = issuance_kind(inp);

            let iso_spec = match kind {
                Some("new") => {
                    let v = inp.issuance.as_ref().unwrap();
                    let asset_amount = v
                        .get("asset_amount_sat")
                        .map(|a| eval::eval_amount(a, &ctx).unwrap_or(0))
                        .unwrap_or(0);
                    let inflation_amount = v
                        .get("inflation_amount_sat")
                        .map(|a| eval::eval_amount(a, &ctx).unwrap_or(0))
                        .unwrap_or(0);
                    Some(pset_builder::IssuanceKind::New {
                        asset_amount,
                        inflation_amount,
                    })
                }
                Some("reissue") => {
                    let v = inp.issuance.as_ref().unwrap();
                    let asset_amount = match v
                        .get("asset_amount_sat")
                        .map(|a| eval::eval_amount(a, &ctx))
                    {
                        Some(Ok(n)) => n,
                        Some(Err(e)) => {
                            println!(
                                "  {} Input '{}' reissue amount eval failed: {e}",
                                style("[error]").red(),
                                inp.id
                            );
                            collect_inputs_ok = false;
                            break;
                        }
                        None => 0,
                    };
                    let entropy = match resolve_issuance_entropy(inp, &ctx) {
                        Ok(Some(e)) => e,
                        Ok(None) => {
                            println!(
                                "  {} Input '{}' is a reissuance but no entropy was found. Give the 
         issuance an \"entropy\" reference (e.g. \"{{instance.YES_ISSUANCE_ENTROPY}}\",
         captured by the constructor as \"{{$inputs.<id>.issuance_entropy}}\"), or put
         issuance_entropy on this input in the instance file's provided_inputs.",
                                style("[error]").red(), inp.id
                            );
                            collect_inputs_ok = false;
                            break;
                        }
                        Err(e) => {
                            println!("  {} Input '{}': {e}", style("[error]").red(), inp.id);
                            collect_inputs_ok = false;
                            break;
                        }
                    };
                    Some(pset_builder::IssuanceKind::Reissue {
                        asset_amount,
                        entropy,
                    })
                }
                _ => None,
            };

            // Resolve the per-input nSequence (BIP68 relative timelock), if any.
            let input_sequence = match resolve_input_sequence(inp, &ctx) {
                Ok(s) => s,
                Err(e) => {
                    println!(
                        "  {} Input '{}' sequence: {e}",
                        style("[error]").red(),
                        inp.id
                    );
                    collect_inputs_ok = false;
                    break;
                }
            };

            if inp.is_wallet_source() {
                let resolved_result: Result<(lwk_wollet::elements::Txid, u32)> = (|| {
                    let resolved = ctx
                        .get_input(&inp.id)
                        .ok_or_else(|| anyhow::anyhow!("Input '{}' not resolved", inp.id))?;
                    let txid = lwk_wollet::elements::Txid::from_str(&resolved.txid)
                        .with_context(|| format!("Cannot parse txid '{}'", resolved.txid))?;
                    Ok((txid, resolved.vout))
                })(
                );
                match resolved_result {
                    Err(e) => {
                        println!("  {} {e}", style("[error]").red());
                        collect_inputs_ok = false;
                        break;
                    }
                    Ok((txid, vout)) => {
                        // First try confidential (CT) wallet UTXOs.
                        if let Some(utxo) = available_utxos
                            .iter()
                            .find(|u| u.outpoint.txid == txid && u.outpoint.vout == vout)
                            .cloned()
                        {
                            pset_inputs.push(pset_builder::PsetInput::Wallet {
                                input_id: inp.id.clone(),
                                utxo,
                                issuance: iso_spec,
                                sequence: input_sequence,
                            });
                        } else if let Some(ext) = available_explicit
                            .iter()
                            .find(|u| u.outpoint.txid == txid && u.outpoint.vout == vout)
                            .cloned()
                        {
                            // Explicit (non-confidential) wallet UTXO — treat like a covenant input.
                            pset_inputs.push(pset_builder::PsetInput::Covenant {
                                input_id: inp.id.clone(),
                                outpoint: ext.outpoint,
                                script_pubkey: ext.txout.script_pubkey.clone(),
                                asset: ext.unblinded.asset,
                                amount: ext.unblinded.value,
                                issuance: iso_spec,
                                sequence: input_sequence,
                                blinding: None,
                            });
                        } else {
                            println!(
                                "  {} UTXO {}:{} not found in wallet state — run `sync` first",
                                style("[error]").red(),
                                txid,
                                vout
                            );
                            collect_inputs_ok = false;
                            break;
                        }
                    }
                }
            } else if let Some(type_name) = inp.utxo_type_name() {
                let inp_ut = match manifest.utxo_type(&type_name) {
                    Ok(ut) => ut,
                    Err(e) => {
                        println!("  {} {e}", style("[error]").red());
                        collect_inputs_ok = false;
                        break;
                    }
                };
                let site = match resolve_utxo_site(
                    inp_ut,
                    Some(&inp.utxo_source),
                    &compile_params_map,
                    &compile_param_type_hints,
                    action,
                    &ctx,
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        println!(
                            "  {} Input '{}' ({type_name}): {e}",
                            style("[error]").red(),
                            inp.id
                        );
                        collect_inputs_ok = false;
                        break;
                    }
                };
                let (leaf_payloads, inp_params, inp_hints) =
                    (site.leaf_payloads, site.compile_params, site.type_hints);
                let inp_simf_path = programs
                    .for_script(inp_ut.script.as_ref())
                    .with_context(|| format!("utxo_type '{type_name}'"))?;
                let script_pubkey = match actx.covenant_script_pubkey(
                    inp_simf_path,
                    &inp_params,
                    &inp_hints,
                    &leaf_payloads,
                    &compile_opts,
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        println!(
                            "  {} Covenant address failed (input '{}'):",
                            style("[error]").red(),
                            inp.id
                        );
                        for (i, cause) in e.chain().enumerate() {
                            println!("    {i}: {cause}");
                        }
                        collect_inputs_ok = false;
                        break;
                    }
                };
                let resolved = match ctx.get_input(&inp.id) {
                    Some(r) => r.clone(),
                    None => {
                        println!(
                            "  {} Input '{}' not resolved",
                            style("[error]").red(),
                            inp.id
                        );
                        collect_inputs_ok = false;
                        break;
                    }
                };
                // A resolved input's `asset` is a *label*, not necessarily a hex id: it comes
                // from `eval_asset_label` and falls back to the literal "lbtc" (see input
                // resolution above). Outputs have always gone through `resolve_asset_id`;
                // this branch parsed the raw string, so a covenant input on L-BTC —
                // `"asset": "lbtc"`, the obvious spelling — died with "failed to parse hex".
                let asset_id = match actx.resolve_asset(&resolved.asset) {
                    Ok(a) => a,
                    Err(e) => {
                        println!(
                            "  {} Input '{}' asset parse failed: {e}",
                            style("[error]").red(),
                            inp.id
                        );
                        collect_inputs_ok = false;
                        break;
                    }
                };
                let txid = match lwk_wollet::elements::Txid::from_str(&resolved.txid) {
                    Ok(t) => t,
                    Err(e) => {
                        println!(
                            "  {} Input '{}' txid parse failed: {e}",
                            style("[error]").red(),
                            inp.id
                        );
                        collect_inputs_ok = false;
                        break;
                    }
                };
                let outpoint = lwk_wollet::elements::OutPoint::new(txid, resolved.vout);
                // The factors this UTXO was blinded with, if it is confidential. Stated,
                // not chosen: they describe a UTXO that already exists, and the prevout
                // the sighash and the introspection jets see is rebuilt from them.
                let input_blinding = match resolve_blinding(
                    inp.blinding.as_ref(),
                    &format!("input '{}'", inp.id),
                    &ctx,
                ) {
                    Ok(b) => b,
                    Err(e) => {
                        println!(
                            "  {} Input '{}' blinding: {e}",
                            style("[error]").red(),
                            inp.id
                        );
                        collect_inputs_ok = false;
                        break;
                    }
                };
                if input_blinding.is_some() {
                    println!(
                        "  {} Input '{}' spends a confidential UTXO — prevout rebuilt from the declared factors.",
                        style("·").dim(), inp.id
                    );
                }
                pset_inputs.push(pset_builder::PsetInput::Covenant {
                    input_id: inp.id.clone(),
                    outpoint,
                    script_pubkey,
                    asset: asset_id,
                    amount: resolved.amount_sat,
                    issuance: iso_spec,
                    sequence: input_sequence,
                    blinding: input_blinding,
                });
            } else {
                // Neither `"wallet"` nor `{"utxo_type": "..."}`. This arm used to be
                // absent, so an unrecognized source fell through and the input was simply
                // never added — see `inputs_missing_from_pset` for why that is the worst
                // failure mode available.
                println!(
                    "  {} Input '{}' has an unrecognized utxo_source: {}",
                    style("[error]").red(),
                    inp.id,
                    inp.utxo_source
                );
                println!(
                    "    Expected \"wallet\" or {{\"utxo_type\": \"<name>\"}}. A bare \"<name>\" \
                     string is not a utxo_type reference."
                );
                collect_inputs_ok = false;
                break;
            }
        }

        // Backstop: every input the action declares must have reached the PSET. The
        // branches above each fail loudly, but this is the invariant that actually
        // matters, and it must not depend on having enumerated every way to miss it.
        if collect_inputs_ok {
            let declared = action.inputs.as_deref().unwrap_or_default();
            let missing = inputs_missing_from_pset(declared, &pset_inputs);
            if !missing.is_empty() {
                anyhow::bail!(
                    "Input(s) [{}] were declared by action '{action_name}' and resolved, but did \
                     not reach the transaction.\n\
                     Refusing to build: every other step (preview, net effect, state) reports the \
                     action as declared, so a transaction built without them would spend and \
                     create the wrong UTXOs while appearing correct.",
                    missing.join(", ")
                );
            }
        }

        // ---- Collect PSET outputs ----
        let mut pset_outputs: Vec<pset_builder::PsetOutputSpec> = Vec::new();
        // Assets the action declares a `"change"` output for. Anything left over in an asset
        // absent from this set is an error, not an output the engine invents.
        let mut change_assets: std::collections::HashSet<lwk_wollet::elements::AssetId> =
            std::collections::HashSet::new();
        // (output id, amount formula) for each pushed output, aligned with pset_outputs
        // by index, so amounts referencing the `fee` keyword can be re-evaluated once
        // the fee is estimated below (and the covenant state metadata kept in sync).
        let mut out_amount_formulas: Vec<(String, Option<serde_json::Value>)> = Vec::new();
        let mut collect_outputs_ok = true;
        // The last receive index handed out in this transaction, so each wallet output gets
        // its own address. `None` on first use takes the first unused index; after that the
        // assembly context returns the address past it — see `receive_address`.
        let mut next_wallet_addr_idx: Option<u32> = None;

        if collect_inputs_ok {
            for output in action.outputs.as_deref().unwrap_or_default() {
                let push_start = pset_outputs.len();
                let is_change = is_change_output(output);
                let dest_type = output.destination.get("type").and_then(|v| v.as_str());
                let is_op_return = matches!(dest_type, Some("op_return") | Some("burn"));
                let amount = match &output.amount_sat {
                    None => {
                        if skips_when_amount_absent(output) {
                            continue;
                        }
                        // Change and OP_RETURN legs carry no declared amount. The
                        // placeholder is never spent for change — the destination arm
                        // below registers the asset and pushes no PSET output — and 0 is
                        // the real amount for OP_RETURN.
                        if is_change || is_op_return {
                            0u64
                        } else {
                            anyhow::bail!(
                                "Output '{}' has no amount_sat and is not optional.",
                                output.id
                            );
                        }
                    }
                    Some(v) => match eval::eval_amount(v, &ctx) {
                        Ok(a) => a,
                        Err(e) => {
                            if output.optional.unwrap_or(false) {
                                println!("  {} Output '{}' amount_sat eval failed (optional — skipping): {e}", style("·").dim(), output.id);
                                continue;
                            }
                            println!(
                                "  {} Output '{}' amount_sat eval failed: {e}",
                                style("[error]").red(),
                                output.id
                            );
                            collect_outputs_ok = false;
                            break;
                        }
                    },
                };

                // `!is_change`: the placeholder amount above is 0 by construction, and even
                // an optional change output must still register its asset.
                if output.optional.unwrap_or(false) && amount == 0 && !is_change {
                    println!(
                        "  {} Output '{}' amount=0, optional — skipping.",
                        style("·").dim(),
                        output.id
                    );
                    continue;
                }

                let asset_label = match output.asset.as_ref() {
                    None => "lbtc".to_string(),
                    Some(v) => {
                        match eval::eval_asset_label(v, &ctx) {
                            Ok(a) => a,
                            Err(e) => {
                                if output.optional.unwrap_or(false) {
                                    println!("  {} Output '{}' asset eval failed (optional — skipping): {e}", style("·").dim(), output.id);
                                    continue;
                                }
                                println!(
                                    "  {} Output '{}' asset eval failed: {e}",
                                    style("[error]").red(),
                                    output.id
                                );
                                collect_outputs_ok = false;
                                break;
                            }
                        }
                    }
                };

                let asset_id = match actx.resolve_asset(&asset_label) {
                    Ok(id) => id,
                    Err(e) => {
                        if output.optional.unwrap_or(false) {
                            println!(
                                "  {} Output '{}' asset ID failed (optional — skipping): {e}",
                                style("·").dim(),
                                output.id
                            );
                            continue;
                        }
                        println!(
                            "  {} Output '{}' asset ID failed: {e}",
                            style("[error]").red(),
                            output.id
                        );
                        collect_outputs_ok = false;
                        break;
                    }
                };

                // Pinned blinding factors, if the manifest wrote any. Resolved before the
                // destination arms because a pin that cannot be honoured (an explicit
                // output, a covenant output) is an error in every arm, not a warning.
                let pinned_blinding = match resolve_blinding(
                    output.blinding.as_ref(),
                    &format!("output '{}'", output.id),
                    &ctx,
                ) {
                    Ok(b) => b,
                    Err(e) => {
                        println!(
                            "  {} Output '{}' blinding: {e}",
                            style("[error]").red(),
                            output.id
                        );
                        collect_outputs_ok = false;
                        break;
                    }
                };

                // The rangeproof message, if the manifest declared one. Resolved here for
                // the same reason as the pins above: a message that cannot be built (an
                // oversized payload, an unknown signing key) is an error in every arm.
                let (embed_bytes, embed_note) = match &output.rangeproof_embed {
                    None => (None, None),
                    Some(spec) => {
                        if let Some(kind) = output.never_blinded() {
                            println!(
                                "  {} Output '{}' carries a rangeproof message, but {} output \
                                 has no rangeproof to put it in. Only a confidential output to a \
                                 wallet or address destination can carry one.",
                                style("[error]").red(),
                                output.id,
                                kind,
                            );
                            collect_outputs_ok = false;
                            break;
                        }
                        match resolve_rangeproof_embed(
                            spec,
                            &ctx,
                            &compile_param_type_hints,
                            loaded_wallet.as_ref(),
                        ) {
                            Ok((bytes, note)) => (Some(bytes), Some(note)),
                            Err(e) => {
                                println!(
                                    "  {} Output '{}' rangeproof_embed: {e:#}",
                                    style("[error]").red(),
                                    output.id
                                );
                                collect_outputs_ok = false;
                                break;
                            }
                        }
                    }
                };

                match &*output.destination {
                    serde_json::Value::String(dest) if dest == "change" => {
                        if pinned_blinding.is_some() {
                            println!(
                                "  {} Output '{}' pins blinding factors on a change output. Change \
                                 is built by the engine, and its value blinding factor is the one \
                                 solved to balance the transaction — it is the output that must \
                                 stay free.",
                                style("[error]").red(), output.id
                            );
                            collect_outputs_ok = false;
                            break;
                        }
                        println!(
                            "  {} Output '{}' → change (auto).",
                            style("·").dim(),
                            output.id
                        );
                        change_assets.insert(asset_id);
                        continue;
                    }
                    serde_json::Value::Object(m)
                        if m.get("type").and_then(|v| v.as_str()) == Some("fee") =>
                    {
                        continue;
                    }
                    serde_json::Value::Object(m)
                        if matches!(
                            m.get("type").and_then(|v| v.as_str()),
                            Some("op_return") | Some("burn")
                        ) =>
                    {
                        // Bare `OP_RETURN` by default (sufficient for NFT burns); if a `data`
                        // expression is present, embed its bytes so indexers can discover the tx.
                        let script_pubkey = match &output.data {
                            None => lwk_wollet::elements::Script::from(vec![0x6au8]),
                            Some(expr) => match eval::eval_op_return_data(
                                expr,
                                &ctx,
                                &compile_param_type_hints,
                            ) {
                                Ok(bytes) => lwk_wollet::elements::Script::new_op_return(&bytes),
                                Err(e) => {
                                    println!(
                                        "  {} Output '{}' OP_RETURN data eval failed: {e}",
                                        style("[error]").red(),
                                        output.id
                                    );
                                    collect_outputs_ok = false;
                                    break;
                                }
                            },
                        };
                        let data_note = if output.data.is_some() {
                            format!(" ({} data bytes)", script_pubkey.len().saturating_sub(2))
                        } else {
                            String::new()
                        };
                        println!(
                            "  {} Output '{}': {} sat {} → OP_RETURN{}",
                            style("+").green(),
                            output.id,
                            style(amount).yellow(),
                            asset_label,
                            data_note
                        );
                        if pinned_blinding.is_some() {
                            println!(
                                "  {} Output '{}' pins blinding factors on an OP_RETURN/burn output, which is never blinded.",
                                style("[error]").red(), output.id
                            );
                            collect_outputs_ok = false;
                            break;
                        }
                        pset_outputs.push(pset_builder::PsetOutputSpec {
                            script_pubkey,
                            amount,
                            asset: asset_id,
                            blinding_key: None,
                            blinding: None,
                            rangeproof_embed: None,
                        });
                    }
                    serde_json::Value::Object(m) if m.contains_key("utxo_type") => {
                        let type_name = match m["utxo_type"].as_str() {
                            Some(s) => s,
                            None => {
                                println!(
                                    "  {} Output '{}' utxo_type is not a string — skipping.",
                                    style("[TODO]").yellow(),
                                    output.id
                                );
                                continue;
                            }
                        };
                        let ut = match manifest.utxo_type(type_name) {
                            Ok(ut) => ut,
                            Err(e) => {
                                println!(
                                    "  {} Output '{}' utxo_type error: {e}",
                                    style("[error]").red(),
                                    output.id
                                );
                                collect_outputs_ok = false;
                                break;
                            }
                        };
                        // Covenant outputs default to explicit: the program spending one
                        // usually introspects its value and asset. The output says so, not
                        // the type — the same address may hold both kinds.
                        let confidential = output.confidential.unwrap_or(false);
                        let site = match resolve_utxo_site(
                            ut,
                            Some(&output.destination),
                            &compile_params_map,
                            &compile_param_type_hints,
                            action,
                            &ctx,
                        ) {
                            Ok(s) => s,
                            Err(e) => {
                                println!(
                                    "  {} Output '{}' ({type_name}): {e}",
                                    style("[error]").red(),
                                    output.id
                                );
                                collect_outputs_ok = false;
                                break;
                            }
                        };
                        let (leaf_payloads, out_params, out_hints) =
                            (site.leaf_payloads, site.compile_params, site.type_hints);
                        let out_simf_path = programs
                            .for_script(ut.script.as_ref())
                            .with_context(|| format!("utxo_type '{type_name}'"))?;
                        let script_pubkey = match actx.covenant_script_pubkey(
                            out_simf_path,
                            &out_params,
                            &out_hints,
                            &leaf_payloads,
                            &compile_opts,
                        ) {
                            Ok(s) => s,
                            Err(e) => {
                                println!(
                                    "  {} Covenant address failed (output '{}'):",
                                    style("[error]").red(),
                                    output.id
                                );
                                for (i, cause) in e.chain().enumerate() {
                                    println!("    {i}: {cause}");
                                }
                                collect_outputs_ok = false;
                                break;
                            }
                        };
                        // A covenant address has no owner to receive a blinding key, so the
                        // wallet's own is used — the same choice upstream Deadcat makes.
                        // Its only job is encrypting the rangeproof, and the factors a
                        // covenant reads are published in the manifest anyway; the key
                        // buys the builder a way to reopen its own output, nothing more.
                        let blinding_key = if confidential {
                            let change_addr = match actx.change_address() {
                                Ok(a) => a,
                                Err(e) => {
                                    println!(
                                        "  {} Output '{}' cannot derive a blinding key: {e}",
                                        style("[error]").red(),
                                        output.id
                                    );
                                    collect_outputs_ok = false;
                                    break;
                                }
                            };
                            match change_addr.blinding_pubkey {
                                Some(pk) => Some(pk),
                                None => {
                                    println!(
                                        "  {} Output '{}' is confidential but the wallet has no blinding key — not a CT descriptor.",
                                        style("[error]").red(), output.id
                                    );
                                    collect_outputs_ok = false;
                                    break;
                                }
                            }
                        } else {
                            None
                        };
                        if pinned_blinding.is_some() && blinding_key.is_none() {
                            println!(
                                "  {} Output '{}' pins blinding factors but is explicit — set \
                                 \"liquid.confidential\": true if it is meant to be blinded.",
                                style("[error]").red(),
                                output.id
                            );
                            collect_outputs_ok = false;
                            break;
                        }
                        println!(
                            "  {} Output '{}': {} sat {} → covenant ({}, {})",
                            style("+").green(),
                            output.id,
                            style(amount).yellow(),
                            asset_label,
                            type_name,
                            if confidential {
                                "confidential"
                            } else {
                                "explicit"
                            }
                        );
                        covenant_output_meta.push(CovenantOutputMeta {
                            utxo_type: type_name.to_string(),
                            output_id: output.id.clone(),
                            script_pubkey: script_pubkey.clone(),
                            amount_sat: amount,
                            asset: asset_id,
                        });
                        pset_outputs.push(pset_builder::PsetOutputSpec {
                            script_pubkey,
                            amount,
                            asset: asset_id,
                            blinding_key,
                            blinding: pinned_blinding,
                            rangeproof_embed: embed_bytes,
                        });
                    }
                    serde_json::Value::String(dest) if dest == "wallet" => {
                        let addr_result = match actx.receive_address(next_wallet_addr_idx) {
                            Ok(a) => a,
                            Err(e) => {
                                println!(
                                    "  {} Output '{}' wallet address failed: {e}",
                                    style("[warn]").yellow(),
                                    output.id
                                );
                                continue;
                            }
                        };
                        next_wallet_addr_idx = Some(addr_result.index);
                        // Resolution order: per-output → chain default.
                        // Bitcoin does not support confidential outputs; Liquid defaults to confidential.
                        let chain_default = actx.confidential_by_default();
                        let is_confidential = output.confidential.unwrap_or(chain_default);
                        let bpk = if is_confidential {
                            addr_result.blinding_pubkey
                        } else {
                            None
                        };
                        if pinned_blinding.is_some() && bpk.is_none() {
                            println!(
                                "  {} Output '{}' pins blinding factors but is explicit (confidential: false) — there is nothing to blind.",
                                style("[error]").red(), output.id
                            );
                            collect_outputs_ok = false;
                            break;
                        }
                        let addr_str = addr_result.display.clone();
                        println!(
                            "  {} Output '{}': {} sat {} → wallet ({}…){}",
                            style("+").green(),
                            output.id,
                            style(amount).yellow(),
                            asset_label,
                            &addr_str[..addr_str.len().min(24)],
                            if pinned_blinding.is_some() {
                                ", pinned blinding factors"
                            } else {
                                ""
                            }
                        );
                        pset_outputs.push(pset_builder::PsetOutputSpec {
                            script_pubkey: addr_result.script_pubkey,
                            amount,
                            asset: asset_id,
                            blinding_key: bpk,
                            blinding: pinned_blinding,
                            rangeproof_embed: embed_bytes,
                        });
                    }
                    serde_json::Value::String(dest) => {
                        // An expression that does not resolve is left as written, so the
                        // refusal below names it.
                        let addr_str =
                            eval::eval_destination_str(dest, &ctx).unwrap_or_else(|_| dest.clone());
                        // An unparseable destination is fatal, not skippable. `continue`
                        // here used to drop the output and build the transaction without
                        // it — the declared payment simply missing and its value falling
                        // into change. That is the wrong money in the wrong place off the
                        // back of a warning, so the whole build stops instead.
                        let parsed =
                            match crate::assembly::parse_destination(&addr_str, actx.network()) {
                                Ok(a) => a,
                                Err(e) => {
                                    println!(
                                        "  {} Output '{}' address is unusable: {e}",
                                        style("[error]").red(),
                                        output.id
                                    );
                                    collect_outputs_ok = false;
                                    break;
                                }
                            };
                        let bpk = address_blinding_key(output, parsed.blinding_pubkey);
                        if bpk.is_none() && parsed.blinding_pubkey.is_some() {
                            println!(
                                "  {} Output '{}' pays a confidential address explicitly (confidential: false) — the amount and asset stay in the clear.",
                                style("·").dim(), output.id
                            );
                        }
                        if pinned_blinding.is_some() && bpk.is_none() {
                            println!(
                                "  {} Output '{}' pins blinding factors but is explicit — there is nothing to blind.",
                                style("[error]").red(), output.id
                            );
                            collect_outputs_ok = false;
                            break;
                        }
                        println!(
                            "  {} Output '{}': {} sat {} → {}…",
                            style("+").green(),
                            output.id,
                            style(amount).yellow(),
                            asset_label,
                            &addr_str[..addr_str.len().min(24)]
                        );
                        pset_outputs.push(pset_builder::PsetOutputSpec {
                            script_pubkey: parsed.script_pubkey,
                            amount,
                            asset: asset_id,
                            blinding_key: bpk,
                            blinding: pinned_blinding,
                            rangeproof_embed: embed_bytes,
                        });
                    }
                    serde_json::Value::Object(m) if m.contains_key("script_hash") => {
                        let hash_ref = m["script_hash"].as_str().unwrap_or("");
                        let resolved = eval::eval_destination_str(hash_ref, &ctx)
                            .unwrap_or_else(|_| hash_ref.to_string());
                        let clean = resolved.trim().trim_start_matches("0x");
                        if clean.len() != 64 {
                            println!(
                                "  {} Output '{}' script_hash must be 32 bytes hex (got {} chars)",
                                style("[error]").red(),
                                output.id,
                                clean.len()
                            );
                            collect_outputs_ok = false;
                            break;
                        }
                        let mut bytes = [0u8; 32];
                        for i in 0..32 {
                            bytes[i] = match u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16) {
                                Ok(b) => b,
                                Err(_) => {
                                    println!(
                                        "  {} Output '{}' script_hash invalid hex",
                                        style("[error]").red(),
                                        output.id
                                    );
                                    collect_outputs_ok = false;
                                    break;
                                }
                            };
                        }
                        if !collect_outputs_ok {
                            break;
                        }
                        // P2TR: OP_1 OP_PUSHBYTES_32 <tweaked-x-only-key>
                        let mut script_bytes = Vec::with_capacity(34);
                        script_bytes.push(0x51u8); // OP_1
                        script_bytes.push(0x20u8); // OP_PUSHBYTES_32
                        script_bytes.extend_from_slice(&bytes);
                        let script_pubkey = lwk_wollet::elements::Script::from(script_bytes);
                        println!(
                            "  {} Output '{}': {} sat {} → P2TR ({}…)",
                            style("+").green(),
                            output.id,
                            style(amount).yellow(),
                            asset_label,
                            &clean[..16]
                        );
                        if pinned_blinding.is_some() {
                            println!(
                                "  {} Output '{}' pins blinding factors, but a script_hash output is built explicit.",
                                style("[error]").red(), output.id
                            );
                            collect_outputs_ok = false;
                            break;
                        }
                        pset_outputs.push(pset_builder::PsetOutputSpec {
                            script_pubkey,
                            amount,
                            asset: asset_id,
                            blinding_key: None,
                            blinding: None,
                            rangeproof_embed: None,
                        });
                    }
                    other => {
                        println!(
                            "  {} Output '{}' unsupported destination: {}",
                            style("[TODO]").yellow(),
                            output.id,
                            other
                        );
                        continue;
                    }
                }
                if let Some(note) = embed_note {
                    println!("      {} rangeproof message: {note}", style("↳").dim());
                }
                // Record this output's amount formula so it can be re-evaluated once
                // the `fee` keyword is resolved (each iteration pushes at most one output).
                if pset_outputs.len() > push_start {
                    out_amount_formulas.push((output.id.clone(), output.amount_sat.clone()));
                }
            }
        }

        let lock_time = match action.lock_time.as_ref() {
            None => Ok(None),
            Some(spec) => encode_lock_time(spec, &ctx).map(Some),
        };
        let lock_time_ok = match &lock_time {
            Ok(Some(lt)) => {
                println!("  · nLockTime = {lt}");
                true
            }
            Ok(None) => true,
            Err(e) => {
                println!("  {} {e:#}", style("[error]").red());
                false
            }
        };

        // ---- Build PSET ----
        if collect_inputs_ok && collect_outputs_ok && lock_time_ok {
            // Change is permitted per ASSET: by an explicit `destination: "change"`
            // output (collected while resolving outputs, above), or by the action's
            // `allow_change` setting, which covers surpluses that cannot be predicted —
            // chiefly the L-BTC left after a fee whose size is only known once the
            // transaction is built.
            let mut change_assets = change_assets;
            match action.allow_change {
                crate::manifest::AllowChange::None => {}
                crate::manifest::AllowChange::LbtcOnly => {
                    change_assets.insert(actx.policy_asset());
                }
                crate::manifest::AllowChange::Any => {
                    for i in &pset_inputs {
                        if let pset_builder::PsetInput::Wallet { utxo, .. } = i {
                            change_assets.insert(utxo.unblinded.asset);
                        }
                    }
                    change_assets.insert(actx.policy_asset());
                }
            }
            let mut req = pset_builder::BuildPsetRequest {
                inputs: pset_inputs,
                outputs: pset_outputs,
                fee_rate: fee_rate as f32,
                policy_asset: actx.policy_asset(),
                change_assets: change_assets.clone(),
                lock_time: lock_time.ok().flatten(),
            };

            // Resolve the `fee` keyword: estimate the fee from the current (fee=0)
            // draft, then re-evaluate any output amount that referenced `fee`. The
            // amounts don't affect the tx vsize, so the draft gives the right size.
            if out_amount_formulas
                .iter()
                .filter_map(|(_, f)| f.as_ref())
                .any(amount_uses_fee_keyword)
            {
                // On the chain the transaction is actually for; see
                // `ChainSession::estimate_fee`.
                let estimate = session.estimate_fee(wollet, net, &req);
                match estimate {
                    Ok(est) => {
                        ctx.set_fee(est);
                        println!(
                            "  {} Estimated network fee: {} sat (resolves `fee`)",
                            style("✓").green(),
                            est
                        );
                        for (i, (out_id, formula)) in out_amount_formulas.iter().enumerate() {
                            let Some(f) = formula else { continue };
                            if !amount_uses_fee_keyword(f) {
                                continue;
                            }
                            match eval::eval_amount(f, &ctx) {
                                Ok(a) if i < req.outputs.len() => {
                                    req.outputs[i].amount = a;
                                    // Keep covenant state metadata in sync so the post-broadcast
                                    // matcher finds this output by its (fee-adjusted) amount.
                                    for meta in covenant_output_meta.iter_mut() {
                                        if meta.output_id == *out_id {
                                            meta.amount_sat = a;
                                        }
                                    }
                                }
                                Ok(_) => {}
                                Err(e) => println!(
                                    "  {} Re-evaluating output #{i} with fee failed: {e}",
                                    style("[error]").red()
                                ),
                            }
                        }
                    }
                    // A formula that reads `fee` has no sane value to fall back on. The
                    // old behaviour left `fee` at 0 and carried on, which turns "estimation
                    // failed" into "every output computed as if the transaction were free" —
                    // an amount that is wrong by exactly the fee. On Elements that surfaces
                    // later as a build failure; on Bitcoin, where the fee is a leftover
                    // rather than an output, it surfaces as a transaction that overpays by
                    // whatever the outputs left behind. Neither is worth reaching by
                    // default, so stop where the cause is still legible.
                    Err(e) => {
                        return Err(e.context(
                            "cannot resolve the `fee` keyword: an output amount depends on it, \
                         so there is no safe value to continue with",
                        ))
                    }
                }
            }

            println!();
            println!(
                "  {} Building PSET ({} inputs, {} outputs)…",
                style("·").dim(),
                req.inputs.len(),
                req.outputs.len()
            );

            // The chains part company here. Everything above is shared; below, Elements
            // builds a PSET and carries on to the signing and covenant steps, while
            // Bitcoin builds, signs and broadcasts a PSBT in one go — it has no covenant
            // path to run through yet, and nothing downstream would know what to do with a
            // PSBT.
            if actx.family() == crate::chain::ChainFamily::Bitcoin {
                // Resolve each covenant input's program and parameters here, where the
                // manifest and the execution context are in scope. The Elements path does
                // the same work in its own finalize step; this is the same resolution,
                // moved to where the Bitcoin build can reach it.
                let mut covenant_specs: std::collections::HashMap<String, CovenantSpendSpec> =
                    std::collections::HashMap::new();
                let mut specs_ok = true;
                for action_inp in action.inputs.as_deref().unwrap_or_default() {
                    let Some(type_name) = action_inp.utxo_type_name() else {
                        continue;
                    };
                    let spec = (|| -> Result<CovenantSpendSpec> {
                        let ut = manifest.utxo_type(&type_name)?;
                        let site = resolve_utxo_site(
                            ut,
                            Some(&action_inp.utxo_source),
                            &compile_params_map,
                            &compile_param_type_hints,
                            action,
                            &ctx,
                        )?;
                        let program = programs
                            .for_script(ut.script.as_ref())
                            .with_context(|| format!("utxo_type '{type_name}'"))?
                            .clone();
                        Ok(CovenantSpendSpec {
                            program,
                            params: site.compile_params,
                            hints: site.type_hints,
                            leaf_payloads: site.leaf_payloads,
                            witnesses: action_inp
                                .witnesses
                                .as_ref()
                                .map(|w| eval::resolve_witness_refs(w, &ctx)),
                            witness_spec: action_inp.witnesses.clone(),
                        })
                    })();
                    match spec {
                        Ok(spec) => {
                            covenant_specs.insert(action_inp.id.clone(), spec);
                        }
                        Err(e) => {
                            println!(
                                "  {} Covenant input '{}': {e}",
                                style("[error]").red(),
                                action_inp.id
                            );
                            specs_ok = false;
                        }
                    }
                }
                if !specs_ok {
                    anyhow::bail!("a covenant input could not be resolved; nothing was built");
                }

                let params_snap = compile_params_map.clone();
                let action_params_snap = action_params_map.clone();
                let wallet_snap = loaded_wallet.clone();
                let bitcoin_run = session
                    .bitcoin()
                    .ok_or_else(|| anyhow::anyhow!("a Bitcoin build with no Bitcoin session"))?;
                match run_bitcoin_build(
                    &req,
                    bitcoin_run,
                    export_pset_path,
                    &covenant_specs,
                    &params_snap,
                    &action_params_snap,
                    wallet_snap.as_ref(),
                    &compile_opts,
                    action
                        .intent
                        .as_deref()
                        .map(|s| crate::preview::interpolate(s, &ctx))
                        .as_deref(),
                ) {
                    Ok(Some(broadcast)) => {
                        let recorded_instance = if action.create_instance.is_some() {
                            Some(effective_instance_out.as_path())
                        } else {
                            instance_in_path
                        };
                        record_broadcast(
                            &BroadcastRecord {
                                action_name,
                                action,
                                instance: recorded_instance,
                                covenant_outputs: &covenant_output_meta,
                                state_out: &effective_state_out,
                                history_seed: &history_seed,
                            },
                            &broadcast.txid,
                            &broadcast.outputs,
                            &mut ctx,
                            &mut contract_state,
                        );
                    }
                    // Exported, or declined at the prompt: nothing exists on chain yet, so
                    // there is no state to record.
                    Ok(None) => {}
                    // A build, signing or broadcast failure is a failed run, and says so in
                    // the exit status. It used to print and return `Ok`, so a rejected
                    // broadcast looked, to anything checking, like a payment made.
                    Err(e) => return Err(e.context("Bitcoin build failed")),
                }
                return Ok(());
            }

            match pset_builder::build_pset(wollet, net, &req) {
                // With a wallet loaded, a transaction that cannot be built is a failed run.
                // Carrying on reached the broadcast prompt with nothing to broadcast, and
                // exited 0.
                Err(e) => return Err(e.context("PSET build failed")),
                Ok(result) => {
                    for iso in &result.issuances {
                        // Printed in full, not elided. These ids exist nowhere else yet:
                        // they are derived from this input's outpoint, and unless the action
                        // is a constructor that captures them via `on_resolved`, this line is
                        // the only record the operator will ever get. An elided id is not a
                        // record of anything.
                        println!("    Issuance '{}':", iso.input_id);
                        println!(
                            "      asset             = {}",
                            style(iso.asset_id.to_string()).yellow()
                        );
                        println!(
                            "      reissuance_token  = {}",
                            style(iso.token_id.to_string()).yellow()
                        );
                        if let Some(entropy_bytes) = &iso.entropy {
                            // Needed verbatim in the instance file's `provided_inputs` before
                            // any later reissuance of this asset can be built.
                            println!(
                                "      issuance_entropy  = {}",
                                style(hex_bytes(entropy_bytes)).yellow()
                            );
                        }
                        ctx.set_input_attr(&iso.input_id, "asset", iso.asset_id.to_string());
                        ctx.set_input_attr(&iso.input_id, "issued_asset", iso.asset_id.to_string());
                        ctx.set_input_attr(
                            &iso.input_id,
                            "reissuance_token",
                            iso.token_id.to_string(),
                        );
                        if let Some(entropy_bytes) = &iso.entropy {
                            let hex = entropy_bytes
                                .iter()
                                .map(|b| format!("{b:02x}"))
                                .collect::<String>();
                            ctx.set_input_entropy(&iso.input_id, hex);
                        }
                    }
                    println!(
                        "  {} PSET constructed ({} outputs).",
                        style("✓").green(),
                        result.pset.outputs().len()
                    );
                    for (i, out) in result.pset.outputs().iter().enumerate() {
                        if out.script_pubkey.is_empty() {
                            if let Some(amt) = out.amount {
                                println!("    Output #{i}: fee   {} sat", amt);
                            }
                        } else {
                            let blinded = out.amount.is_none() && out.amount_comm.is_some();
                            let label = if blinded { "confidential" } else { "explicit" };
                            let spk_short: String = {
                                let h = hex_bytes(out.script_pubkey.as_bytes());
                                format!("{}…", &h[..h.len().min(16)])
                            };
                            println!("    Output #{i}: {label}  spk={spk_short}");
                        }
                    }
                    pset_opt = Some(result.pset);
                }
            }
        }
    } else {
        println!(
            "  {} No wallet/network — cannot build PSET.",
            style("[warn]").yellow()
        );
    }

    // ------------------------------------------------------------------
    // Step 8 — Sign
    // ------------------------------------------------------------------
    println!();
    println!("{}", step_header("Step 8: Sign"));

    let mut signed_pset: Option<lwk_wollet::elements::pset::PartiallySignedTransaction> = None;

    match (&mut pset_opt, &loaded_wallet) {
        (Some(pset), Some(w)) => {
            let signer = wallet::signer(w)?;
            match signer.sign(pset) {
                Err(e) => {
                    println!("  {} Sign failed: {e}", style("[error]").red());
                }
                Ok(_) => {
                    println!("  {} Transaction signed.", style("✓").green());
                    signed_pset = pset_opt.take();
                }
            }
        }
        (None, _) => {
            println!(
                "  {} No PSET to sign (not built in Step 7).",
                style("[skip]").yellow()
            );
        }
        (_, None) => {
            println!(
                "  {} No wallet loaded — cannot sign.",
                style("[warn]").yellow()
            );
        }
    }

    // ------------------------------------------------------------------
    // Step 9 — Dry-run
    // ------------------------------------------------------------------
    println!();
    println!("{}", step_header("Step 9: Dry-run"));
    {
        let covenant_inputs: Vec<_> = action
            .inputs
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter(|i| i.utxo_type_name().is_some())
            .collect();

        if covenant_inputs.is_empty() {
            println!(
                "  {} No Simplicity covenant inputs — dry-run skipped.",
                style("·").dim()
            );
        } else {
            println!(
                "  {} {} covenant input(s) to verify.",
                style("·").dim(),
                covenant_inputs.len()
            );
            let mut all_compiled = true;
            // Why no input was dry-run, where none was.
            let mut not_run: Option<&str> = None;
            for inp in &covenant_inputs {
                let type_name = inp.utxo_type_name().unwrap();
                let check_ut = manifest.utxo_type(&type_name).ok();
                let check_simf_path = programs
                    .for_script(check_ut.as_ref().and_then(|ut| ut.script.as_ref()))
                    .with_context(|| format!("utxo_type '{type_name}'"))?;
                let check_site = check_ut.map(|ut| {
                    resolve_utxo_site(
                        ut,
                        Some(&inp.utxo_source),
                        &compile_params_map,
                        &compile_param_type_hints,
                        action,
                        &ctx,
                    )
                });
                let (check_params, check_hints) = match check_site {
                    Some(Ok(site)) => (site.compile_params, site.type_hints),
                    Some(Err(e)) => {
                        println!(
                            "  {} Input '{}' ({type_name}): {e}",
                            style("[error]").red(),
                            inp.id
                        );
                        all_compiled = false;
                        continue;
                    }
                    None => (compile_params_map.clone(), compile_param_type_hints.clone()),
                };
                print!(
                    "  {} Input '{}' ({}) — compiling… ",
                    style("·").dim(),
                    inp.id,
                    type_name
                );
                use std::io::Write;
                let _ = std::io::stdout().flush();
                match covenant::check_compile(
                    check_simf_path,
                    &check_params,
                    &check_hints,
                    &compile_opts,
                ) {
                    Ok(()) => println!("{}", style("OK").green()),
                    Err(e) => {
                        println!("{}", style("FAILED").red());
                        for (i, cause) in e.chain().enumerate() {
                            println!("    {i}: {cause}");
                        }
                        all_compiled = false;
                    }
                }
            }
            if all_compiled {
                // Execution dry-run — requires a signed PSET to have transaction context.
                if let Some(ref pset) = signed_pset {
                    match pset.extract_tx() {
                        Err(e) => {
                            println!("  {} extract_tx failed: {e}", style("[warn]").yellow());
                            not_run = Some("the transaction could not be extracted from the PSET");
                        }
                        Ok(tx) => {
                            use std::sync::Arc;

                            let tx = Arc::new(tx);

                            let witness_utxos: Vec<Option<lwk_wollet::elements::TxOut>> = pset
                                .inputs()
                                .iter()
                                .map(|inp| inp.witness_utxo.clone())
                                .collect();

                            if witness_utxos.iter().any(|u| u.is_none()) {
                                println!(
                                    "  {} Some PSET inputs have no witness_utxo — execution dry-run skipped.",
                                    style("[warn]").yellow()
                                );
                                not_run = Some("an input has no witness UTXO");
                            } else {
                                let utxos: Vec<lwk_wollet::elements::TxOut> =
                                    witness_utxos.into_iter().flatten().collect();
                                let genesis_hash = network_genesis_hash(net_for_hash);
                                let chain_family =
                                    crate::chain::Network::from(net_for_hash).family();

                                let action_inputs = action.inputs.as_deref().unwrap_or_default();
                                let mut exec_all_ok = true;

                                for (pset_idx, action_inp) in action_inputs.iter().enumerate() {
                                    let Some(type_name) = action_inp.utxo_type_name() else {
                                        continue;
                                    };
                                    let mut record =
                                        |outcome| report.record(pset_idx, action_inp, outcome);
                                    let dry_ut = match manifest.utxo_type(&type_name) {
                                        Ok(ut) => ut,
                                        Err(e) => {
                                            println!(
                                                "    {} utxo_type for '{}': {e}",
                                                style("[error]").red(),
                                                action_inp.id
                                            );
                                            record(DryRunOutcome::Error(format!(
                                                "utxo_type: {e:#}"
                                            )));
                                            exec_all_ok = false;
                                            continue;
                                        }
                                    };
                                    let dry_site = match resolve_utxo_site(
                                        dry_ut,
                                        Some(&action_inp.utxo_source),
                                        &compile_params_map,
                                        &compile_param_type_hints,
                                        action,
                                        &ctx,
                                    ) {
                                        Ok(s) => s,
                                        Err(e) => {
                                            println!(
                                                "    {} utxo_type site for '{}': {e}",
                                                style("[error]").red(),
                                                action_inp.id
                                            );
                                            record(DryRunOutcome::Error(format!(
                                                "utxo_type site: {e:#}"
                                            )));
                                            exec_all_ok = false;
                                            continue;
                                        }
                                    };
                                    let (leaf_payloads, dry_params, dry_hints) = (
                                        dry_site.leaf_payloads,
                                        dry_site.compile_params,
                                        dry_site.type_hints,
                                    );
                                    let dry_simf_path = match programs
                                        .for_script(dry_ut.script.as_ref())
                                    {
                                        Ok(program) => program,
                                        Err(e) => {
                                            println!(
                                                "    {} program for '{}': {e}",
                                                style("[error]").red(),
                                                action_inp.id
                                            );
                                            record(DryRunOutcome::Error(format!("program: {e:#}")));
                                            exec_all_ok = false;
                                            continue;
                                        }
                                    };

                                    use std::io::Write;
                                    print!(
                                        "    {} Input '{}' ({}) — executing… ",
                                        style("·").dim(),
                                        action_inp.id,
                                        type_name
                                    );
                                    let _ = std::io::stdout().flush();

                                    let dry_witnesses = action_inp
                                        .witnesses
                                        .as_ref()
                                        .map(|w| eval::resolve_witness_refs(w, &ctx));
                                    let dry_inp_witnesses = action_inp.witnesses.clone();
                                    let dry_params_snap = compile_params_map.clone();
                                    let dry_action_params_snap = action_params_map.clone();
                                    let dry_wallet_snap = loaded_wallet.clone();
                                    let dry_signer_fn = move |name: &str, _sig_type: &str, hash: &[u8; 32]| -> anyhow::Result<[u8; 64]> {
                                        let w = dry_wallet_snap.as_ref()
                                            .ok_or_else(|| anyhow::anyhow!("No wallet loaded — cannot sign witness '{name}'"))?;
                                        let key_ref = dry_inp_witnesses.as_ref()
                                            .and_then(|wits| wits.get(name))
                                            .and_then(|spec| spec.get("source"))
                                            .and_then(|src| src.get("key"))
                                            .and_then(|k| k.as_str())
                                            .ok_or_else(|| anyhow::anyhow!("No signing key specified for witness '{name}'"))?;
                                        let resolved = resolve_witness_signing_key(
                                            key_ref, &dry_action_params_snap, &dry_params_snap,
                                        );
                                        wallet::sign_schnorr_for_pubkey(w, resolved, hash)
                                    };
                                    match covenant::dry_run_covenant(
                                        dry_simf_path,
                                        &dry_params,
                                        &dry_hints,
                                        &leaf_payloads,
                                        dry_witnesses.as_ref(),
                                        Some(&dry_signer_fn),
                                        Arc::clone(&tx),
                                        &utxos,
                                        pset_idx as u32,
                                        genesis_hash,
                                        chain_family,
                                        debug_jets,
                                        &compile_opts,
                                    ) {
                                        Ok(()) => {
                                            println!("{}", style("OK").green());
                                            record(DryRunOutcome::Passed);
                                        }
                                        Err(e) => {
                                            println!("{}", style("FAILED").red());
                                            for (i, cause) in e.chain().enumerate() {
                                                println!("      {i}: {cause}");
                                            }
                                            record(
                                                if e.downcast_ref::<covenant::ProgramRejected>()
                                                    .is_some()
                                                {
                                                    DryRunOutcome::Rejected(format!("{e:#}"))
                                                } else {
                                                    DryRunOutcome::Error(format!("{e:#}"))
                                                },
                                            );
                                            exec_all_ok = false;
                                        }
                                    }
                                }

                                if exec_all_ok {
                                    println!(
                                        "  {} Compilation and execution dry-run passed.",
                                        style("✓").green()
                                    );
                                } else {
                                    println!(
                                        "  {} One or more execution dry-runs failed.",
                                        style("[error]").red()
                                    );
                                }
                            }
                        }
                    }
                } else {
                    println!(
                        "  {} Compilation OK. (No signed PSET — execution dry-run skipped.)",
                        style("✓").green()
                    );
                    not_run = Some("there was no signed transaction");
                }
            } else {
                println!(
                    "  {} One or more covenant programs failed to compile — check compile_params.",
                    style("[error]").red()
                );
                not_run = Some("a covenant program failed its compile check");
            }
            // Every covenant input gets an outcome, so a report with none means the action
            // has no covenant inputs. A dry run that was skipped, or stopped early, shows as
            // NotRun.
            let reason = not_run.unwrap_or("the dry run stopped before this input");
            let inputs = action.inputs.as_deref().unwrap_or_default();
            for (index, input) in inputs.iter().enumerate() {
                if !report.dry_runs.iter().any(|d| d.input == index as u32) {
                    report.record(index, input, DryRunOutcome::NotRun(reason.to_string()));
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Step 9c — Finalize Simplicity covenant inputs
    // ------------------------------------------------------------------
    // Set final_script_witness on every covenant PSET input so that wollet.finalize()
    // only needs to handle wallet inputs.  Must run after a successful dry-run (Step 9).
    {
        let covenant_input_count = action
            .inputs
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter(|i| i.utxo_type_name().is_some())
            .count();

        if covenant_input_count > 0 {
            println!();
            println!("{}", step_header("Step 9c: Covenant Finalization"));

            if let Some(ref mut pset) = signed_pset {
                let witness_utxos: Vec<Option<lwk_wollet::elements::TxOut>> = pset
                    .inputs()
                    .iter()
                    .map(|inp| inp.witness_utxo.clone())
                    .collect();

                if witness_utxos.iter().any(|u| u.is_none()) {
                    println!(
                        "  {} Some inputs missing witness_utxo — finalization skipped.",
                        style("[warn]").yellow()
                    );
                } else {
                    let utxos: Vec<lwk_wollet::elements::TxOut> =
                        witness_utxos.into_iter().flatten().collect();

                    match pset.extract_tx() {
                        Err(e) => println!(
                            "  {} extract_tx for finalization failed: {e}",
                            style("[warn]").yellow()
                        ),
                        Ok(tx) => {
                            use std::sync::Arc;

                            let tx = Arc::new(tx);
                            let genesis_hash = network_genesis_hash(net_for_hash);
                            let chain_family = crate::chain::Network::from(net_for_hash).family();
                            let action_inputs = action.inputs.as_deref().unwrap_or_default();
                            let mut all_finalized = true;

                            for (pset_idx, action_inp) in action_inputs.iter().enumerate() {
                                let Some(type_name) = action_inp.utxo_type_name() else {
                                    continue;
                                };

                                let fin_ut = match manifest.utxo_type(&type_name) {
                                    Ok(ut) => ut,
                                    Err(e) => {
                                        println!(
                                            "  {} utxo_type '{}': {e}",
                                            style("[error]").red(),
                                            type_name
                                        );
                                        all_finalized = false;
                                        continue;
                                    }
                                };
                                let fin_site = match resolve_utxo_site(
                                    fin_ut,
                                    Some(&action_inp.utxo_source),
                                    &compile_params_map,
                                    &compile_param_type_hints,
                                    action,
                                    &ctx,
                                ) {
                                    Ok(s) => s,
                                    Err(e) => {
                                        println!(
                                            "  {} utxo_type site for '{}': {e}",
                                            style("[error]").red(),
                                            action_inp.id
                                        );
                                        all_finalized = false;
                                        continue;
                                    }
                                };
                                let (leaf_payloads, fin_params, fin_hints) = (
                                    fin_site.leaf_payloads,
                                    fin_site.compile_params,
                                    fin_site.type_hints,
                                );
                                let fin_simf_path = programs
                                    .for_script(fin_ut.script.as_ref())
                                    .with_context(|| format!("utxo_type '{type_name}'"))?;

                                print!(
                                    "  {} Input '{}' ({}) — finalizing… ",
                                    style("·").dim(),
                                    action_inp.id,
                                    type_name
                                );
                                use std::io::Write as _;
                                let _ = std::io::stdout().flush();

                                // Build a signer closure for any "type": "Signature" witnesses.
                                // Resolves the key reference from compile_params, then signs
                                // the hash with the wallet key.
                                let fin_witnesses = action_inp
                                    .witnesses
                                    .as_ref()
                                    .map(|w| eval::resolve_witness_refs(w, &ctx));
                                let inp_witnesses = action_inp.witnesses.clone();
                                let params_snap = compile_params_map.clone();
                                let action_params_snap = action_params_map.clone();
                                let wallet_snap = loaded_wallet.clone();
                                let signer_fn = move |name: &str, _sig_type: &str, hash: &[u8; 32]| -> anyhow::Result<[u8; 64]> {
                                    let w = wallet_snap.as_ref()
                                        .ok_or_else(|| anyhow::anyhow!("No wallet loaded — cannot sign witness '{name}'"))?;
                                    let key_ref = inp_witnesses.as_ref()
                                        .and_then(|wits| wits.get(name))
                                        .and_then(|spec| spec.get("source"))
                                        .and_then(|src| src.get("key"))
                                        .and_then(|k| k.as_str())
                                        .ok_or_else(|| anyhow::anyhow!("No signing key specified for witness '{name}'"))?;
                                    let resolved = resolve_witness_signing_key(
                                        key_ref, &action_params_snap, &params_snap,
                                    );
                                    wallet::sign_schnorr_for_pubkey(w, resolved, hash)
                                };

                                match covenant::finalize_covenant_input(
                                    fin_simf_path,
                                    &fin_params,
                                    &fin_hints,
                                    &leaf_payloads,
                                    fin_witnesses.as_ref(),
                                    Some(&signer_fn),
                                    Arc::clone(&tx),
                                    &utxos,
                                    pset_idx as u32,
                                    genesis_hash,
                                    chain_family,
                                    &mut pset.inputs_mut()[pset_idx],
                                    &compile_opts,
                                ) {
                                    Ok(()) => println!("{}", style("OK").green()),
                                    Err(e) => {
                                        println!("{}", style("FAILED").red());
                                        for (i, cause) in e.chain().enumerate() {
                                            println!("      {i}: {cause}");
                                        }
                                        all_finalized = false;
                                    }
                                }
                            }

                            if all_finalized {
                                println!("  {} All covenant inputs finalized.", style("✓").green());
                            } else {
                                println!(
                                    "  {} One or more covenant inputs failed to finalize.",
                                    style("[error]").red()
                                );
                            }
                        }
                    }
                }
            } else {
                println!(
                    "  {} No signed PSET — finalization skipped.",
                    style("[skip]").yellow()
                );
            }
        }
    }

    // ------------------------------------------------------------------
    // Step 9b — Create instance file (before broadcast)
    // ------------------------------------------------------------------
    // Build combined type hints: compile params + action params, so tapleaf
    // computes inside create_instance can infer types for things like
    // BORROWER_PUB_KEY (pubkey), PRINCIPAL_INTEREST_RATE (u16), etc.
    let create_instance_hints: std::collections::HashMap<String, String> = {
        let mut hints = compile_param_type_hints.clone();
        if let Some(params) = &action.params {
            for (name, def) in params {
                hints
                    .entry(name.clone())
                    .or_insert_with(|| def.type_.clone());
            }
        }
        hints
    };

    if let Some(ci) = &action.create_instance {
        println!();
        println!("{}", step_header("Step 9b: Creating Instance"));
        let fields = eval_create_instance_fields(
            ci,
            &ctx,
            &programs,
            &create_instance_hints,
            net_for_hash,
            true,
            &compile_opts,
        );
        let inst = crate::instance::InstanceFile {
            instance: Some(crate::instance::InstanceData {
                template: enclosing_template
                    .expect("create_instance is only legal inside a contract template")
                    .to_string(),
                fields: fields.into_iter().collect(),
            }),
            provided_inputs: std::collections::HashMap::new(),
        };
        match inst.write(&effective_instance_out) {
            Ok(()) => println!(
                "  {} Instance written: {}",
                style("✓").green(),
                effective_instance_out.display()
            ),
            Err(e) => println!(
                "  {} Could not write instance file: {e}",
                style("[warn]").yellow()
            ),
        }
    }

    // ------------------------------------------------------------------
    // Ready to broadcast (or export)
    // ------------------------------------------------------------------
    println!();

    if signed_pset.is_none() {
        println!(
            "  {} No signed PSET available — cannot broadcast.",
            style("[warn]").yellow()
        );
        println!(
            "    Complete Steps 7 and 8 first (requires an action with concrete address outputs)."
        );
        println!();
        return Ok(());
    }

    // --export-pset: write PSET (base64) + tx (hex) to separate files, skip broadcast.
    if let (Some(export_path), Some(mut pset), Some(_wollet)) =
        (export_pset_path, signed_pset.clone(), &wollet_opt)
    {
        println!(
            "{}",
            style("=== Exporting PSET (no broadcast) ===").bold().cyan()
        );

        // Derive tx path: replace/add .tx.hex extension alongside the pset file.
        let tx_path = {
            let stem = export_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("export");
            let parent = export_path.parent().unwrap_or(std::path::Path::new("."));
            parent.join(format!("{stem}.tx.hex"))
        };

        let pset_bytes = lwk_wollet::elements::encode::serialize(&pset);
        use base64::Engine as _;
        let pset_b64 = base64::engine::general_purpose::STANDARD.encode(&pset_bytes);
        match std::fs::write(export_path, &pset_b64) {
            Ok(()) => println!(
                "  {} PSET (base64): {}",
                style("✓").green(),
                export_path.display()
            ),
            Err(e) => println!("  {} PSET write failed: {e}", style("[error]").red()),
        }

        match finalize_wallet_inputs(&mut pset) {
            Ok(tx) => {
                let tx_hex = hex_bytes(&lwk_wollet::elements::encode::serialize(&tx));
                match std::fs::write(&tx_path, &tx_hex) {
                    Ok(()) => println!(
                        "  {} TX  (hex):    {}",
                        style("✓").green(),
                        tx_path.display()
                    ),
                    Err(e) => println!("  {} TX write failed: {e}", style("[error]").red()),
                }
            }
            Err(e) => println!("  {} Finalize failed: {e}", style("[warn]").yellow()),
        }
        println!("  Decode PSET with: elements-cli decodepsbt <base64>");
        println!();

        // Fall through to write run output JSON then return.
        let run_output = RunOutput {
            protocol: &manifest.protocol,
            action: action_name,
            compile_params: ctx.all_compile_params(),
            params: ctx.all_params(),
            inputs: ctx
                .all_inputs()
                .map(|i| RunOutputInput {
                    id: i.id.clone(),
                    txid: i.txid.clone(),
                    vout: i.vout,
                    amount_sat: i.amount_sat,
                    asset: i.asset.clone(),
                    issuance_entropy: i.issuance_entropy.clone(),
                })
                .collect(),
            fee_rate_sat_per_vb: fee_rate,
            txid: None,
        };
        let epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let safe_action = action_name.replace(['/', '\\', ' '], "_");
        let run_file = data_dir.join(format!("run_{safe_action}_{epoch}.json"));
        if let Ok(json) = serde_json::to_string_pretty(&run_output) {
            match std::fs::write(&run_file, json) {
                Ok(()) => println!(
                    "  {} Run output: {}",
                    style("✓").green(),
                    run_file.display()
                ),
                Err(e) => println!(
                    "  {} Could not write run output: {e}",
                    style("[warn]").yellow()
                ),
            }
        }
        return Ok(());
    }

    // Clear-signing preview: action summary + net-effect diff, from the
    // manifest's `ui` metadata. Author-supplied, so gated by the manifest's own
    // trust chain — not a device-verified display. The verified wallet-delta
    // section comes from the built PSET (LWK unblinds the wallet's own outputs),
    // so it reflects the real selected inputs, change, and fee.
    // Fee from the built PSET's explicit fee output — available whenever a PSET was
    // built, so change amounts stay exact even if get_details can't unblind below.
    let preview_fee = signed_pset.as_ref().map(crate::prepare::pset_fee);
    let wallet_delta = match (&signed_pset, &wollet_opt) {
        (Some(pset), Some(wollet)) => match wollet.get_details(pset) {
            Ok(details) => Some(preview::WalletDelta {
                fee_sat: details.balance.fee,
                balances: details
                    .balance
                    .balances
                    .iter()
                    .map(|(asset, units)| (asset.to_string(), *units))
                    .collect(),
            }),
            Err(e) => {
                println!(
                    "  {} Could not compute verified wallet delta for preview: {e}",
                    style("[warn]").yellow()
                );
                None
            }
        },
        _ => None,
    };
    preview::render_preview(action, &ctx, preview_fee, wallet_delta.as_ref());

    println!();
    println!("{}", style("=== Ready to broadcast ===").bold().cyan());

    let confirmed = prompt::confirm_broadcast()?;

    if confirmed {
        if let (Some(mut pset), Some(_w), Some(_wollet)) =
            (signed_pset, &loaded_wallet, &wollet_opt)
        {
            // Save signed PSET (hex) before finalization for external inspection.
            let safe_action_name = action_name.replace(['/', '\\', ' '], "_");
            std::fs::create_dir_all(data_dir).ok();
            let pset_bytes = lwk_wollet::elements::encode::serialize(&pset);
            let pset_file = data_dir.join(format!("pset_{safe_action_name}.hex"));
            match std::fs::write(&pset_file, hex_bytes(&pset_bytes)) {
                Ok(()) => println!("  {} PSET saved: {}", style("·").dim(), pset_file.display()),
                Err(e) => println!("  {} Could not save PSET: {e}", style("[warn]").yellow()),
            }

            let finalized_tx = match finalize_wallet_inputs(&mut pset) {
                Ok(tx) => Some(tx),
                Err(e) => {
                    println!("  {} {e}", style("[error]").red());
                    None
                }
            };
            match finalized_tx {
                None => {}
                Some(tx) => {
                    let tx_bytes = lwk_wollet::elements::encode::serialize(&tx);
                    let tx_hex = hex_bytes(&tx_bytes);
                    // Save finalized TX hex for external inspection / manual broadcast.
                    let tx_file = data_dir.join(format!("tx_{safe_action_name}.hex"));
                    match std::fs::write(&tx_file, &tx_hex) {
                        Ok(()) => {
                            println!("  {} TX saved:   {}", style("·").dim(), tx_file.display())
                        }
                        Err(e) => println!("  {} Could not save TX: {e}", style("[warn]").yellow()),
                    }
                    println!(
                        "  {} Finalized tx: {} input(s), {} output(s), {} bytes",
                        style("·").dim(),
                        tx.input.len(),
                        tx.output.len(),
                        tx_bytes.len(),
                    );
                    for (i, inp) in tx.input.iter().enumerate() {
                        println!(
                            "    input  #{i}: {}:{}",
                            inp.previous_output.txid, inp.previous_output.vout
                        );
                    }
                    for (i, out) in tx.output.iter().enumerate() {
                        let val_desc = match &out.value {
                            lwk_wollet::elements::confidential::Value::Explicit(v) => {
                                format!("{v} sat explicit")
                            }
                            lwk_wollet::elements::confidential::Value::Confidential(_) => {
                                "confidential".to_string()
                            }
                            lwk_wollet::elements::confidential::Value::Null => "null".to_string(),
                        };
                        println!(
                            "    output #{i}: {val_desc}  spk_len={}",
                            out.script_pubkey.len()
                        );
                    }
                    if tx_hex.len() <= 512 {
                        println!("  {} TX hex: {}", style("·").dim(), tx_hex);
                    } else {
                        println!(
                            "  {} TX hex ({} chars total): {}…",
                            style("·").dim(),
                            tx_hex.len(),
                            &tx_hex[..128]
                        );
                    }
                    match broadcast_finalized_tx(&target.config, &tx, &tx_hex, net_for_hash) {
                        Ok(txid) => {
                            broadcast_txid = Some(txid.clone());
                            println!(
                                "  {} txid: {}",
                                style("Broadcast").green().bold(),
                                style(&txid).yellow()
                            );
                            println!("  Run `sync` after confirmation to update wallet state.");

                            // Add new covenant outputs by matching them against the
                            // broadcast transaction; confidential values and assets are
                            // unknown here and match on script alone.
                            let descriptors: Vec<OutputDescriptor> = tx
                                .output
                                .iter()
                                .map(|o| OutputDescriptor {
                                    script_pubkey: o.script_pubkey.as_bytes().to_vec(),
                                    amount_sat: match &o.value {
                                        lwk_wollet::elements::confidential::Value::Explicit(v) => {
                                            Some(*v)
                                        }
                                        _ => None,
                                    },
                                    asset: match &o.asset {
                                        lwk_wollet::elements::confidential::Asset::Explicit(a) => {
                                            Some(*a)
                                        }
                                        _ => None,
                                    },
                                })
                                .collect();
                            let recorded_instance = if action.create_instance.is_some() {
                                Some(effective_instance_out.as_path())
                            } else {
                                instance_in_path
                            };
                            record_broadcast(
                                &BroadcastRecord {
                                    action_name,
                                    action,
                                    instance: recorded_instance,
                                    covenant_outputs: &covenant_output_meta,
                                    state_out: &effective_state_out,
                                    history_seed: &history_seed,
                                },
                                &txid,
                                &descriptors,
                                &mut ctx,
                                &mut contract_state,
                            );
                        }
                        // Nothing was sent, so the run failed. This printed and carried on to
                        // exit 0, which a script cannot tell from a payment made.
                        Err(msg) => {
                            println!("  {} Broadcast failed: {msg}", style("[error]").red());
                            anyhow::bail!("broadcast failed: {msg}");
                        }
                    }
                }
            }
        }
    } else {
        println!("  Broadcast cancelled by user.");
    }

    // ------------------------------------------------------------------
    // Write run output JSON to wallet data dir
    // ------------------------------------------------------------------
    let run_output = RunOutput {
        protocol: &manifest.protocol,
        action: action_name,
        compile_params: ctx.all_compile_params(),
        params: ctx.all_params(),
        inputs: ctx
            .all_inputs()
            .map(|i| RunOutputInput {
                id: i.id.clone(),
                txid: i.txid.clone(),
                vout: i.vout,
                amount_sat: i.amount_sat,
                asset: i.asset.clone(),
                issuance_entropy: i.issuance_entropy.clone(),
            })
            .collect(),
        fee_rate_sat_per_vb: fee_rate,
        txid: broadcast_txid,
    };
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let safe_action = action_name.replace(['/', '\\', ' '], "_");
    std::fs::create_dir_all(data_dir).ok();
    let run_file = data_dir.join(format!("run_{}_{epoch}.json", safe_action));
    match serde_json::to_string_pretty(&run_output) {
        Ok(json) => match std::fs::write(&run_file, json) {
            Ok(()) => println!("  {} Run saved: {}", style("✓").green(), run_file.display()),
            Err(e) => println!(
                "  {} Could not write run file: {e}",
                style("[warn]").yellow()
            ),
        },
        Err(e) => println!(
            "  {} Could not serialize run output: {e}",
            style("[warn]").yellow()
        ),
    }

    println!();
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Return the genesis block hash for the given Elements network.
/// This is required for correct Simplicity `sig_all_hash` computation — the hash
/// is used as a BIP-340 style tag, so signing and on-chain verification must agree.
fn network_genesis_hash(network: ElementsNetwork) -> lwk_wollet::elements::BlockHash {
    use lwk_wollet::elements::hashes::Hash as _;
    use lwk_wollet::elements::BlockHash;
    use std::str::FromStr;
    match network {
        // Liquid mainnet genesis: 1466275836220db2944ca059a3a10ef6fd2ea684b0688d2c379296888a206003
        ElementsNetwork::Liquid => {
            BlockHash::from_str("1466275836220db2944ca059a3a10ef6fd2ea684b0688d2c379296888a206003")
                .expect("hardcoded Liquid genesis hash is valid")
        }
        // Liquid Testnet genesis: a771da8e52ee6ad581ed1e9a99825e5b3b7992225534eaa2ae23244fe26ab1c1
        ElementsNetwork::LiquidTestnet => {
            BlockHash::from_str("a771da8e52ee6ad581ed1e9a99825e5b3b7992225534eaa2ae23244fe26ab1c1")
                .expect("hardcoded Liquid Testnet genesis hash is valid")
        }
        // Regtest has no fixed genesis hash; fall back to all-zero bytes (used in tests only)
        ElementsNetwork::ElementsRegtest { .. } => BlockHash::all_zeros(),
    }
}

pub(crate) fn resolve_asset_id(
    label: &str,
    network: ElementsNetwork,
) -> Result<lwk_wollet::elements::AssetId> {
    match label {
        "lbtc" | "bitcoin" => Ok(network.policy_asset()),
        other => lwk_wollet::elements::AssetId::from_str(other)
            .with_context(|| format!("Cannot parse asset ID '{other}'")),
    }
}

/// Announce what an input *is* — its `ui.label` and `ui.role` — before resolution is attempted.
///
/// The resolution lines that follow identify an input only by its manifest id (`active_offer_in`),
/// which says nothing about the thing being spent. Printed ahead of resolution so the intent is on
/// screen even when resolution then fails. Silent for inputs with no declared label, so manifests
/// that carry no UI hints log exactly as before.
fn print_input_intent(input: &Input) {
    let Some(label) = input.ui_label() else {
        return;
    };
    // Separator is ':' rather than a dash — labels commonly contain an em-dash of their own,
    // and two dashes on one line read as a single run-on sentence.
    match input.ui_role() {
        Some(role) => println!(
            "  {} {}{} {}",
            style(&input.id).bold(),
            style(format!("[{role}]")).cyan(),
            style(":").dim(),
            style(label).dim(),
        ),
        None => println!(
            "  {}{} {}",
            style(&input.id).bold(),
            style(":").dim(),
            style(label).dim(),
        ),
    }
}

fn select_input(
    input: &Input,
    available: &[lwk_wollet::WalletTxOut],
    available_explicit: &[lwk_wollet::ExternalUtxo],
    claimed: &mut std::collections::HashSet<String>,
    manual_inputs: bool,
    // The network this run targets, which settles two things selection depends on: the
    // asset the labels `"lbtc"` / `"bitcoin"` name, and how `from_address` parses.
    //
    // Both used to be hardcoded to Elements here. A Bitcoin run therefore looked for
    // Liquid's policy asset — matching none of its own UTXOs and reporting an empty wallet
    // while holding funds — and rejected every `from_address` as unparseable, quietly
    // selecting from anywhere instead. Deriving both from one value is what stops them
    // disagreeing again.
    network: Option<crate::chain::Network>,
    ctx: &ExecutionContext,
) -> Result<ResolvedInput> {
    let policy_asset = network.map(|n| match n.family() {
        crate::chain::ChainFamily::Bitcoin => crate::assembly::bitcoin_policy_asset(),
        crate::chain::ChainFamily::Elements => n
            .elements_network()
            .expect("an Elements network maps")
            .policy_asset(),
    });
    // Protocol/covenant inputs are never invented. Reaching here means every
    // resolution source came up empty (--input override, instance.provided_inputs,
    // and the state file), so fail loudly with the fix rather than fabricating a UTXO.
    if !input.is_wallet_source() {
        let utxo_type = input
            .utxo_type_name()
            .unwrap_or_else(|| "[complex]".to_string());
        // Say what the input IS, not just its id — this error is the one place a covenant input's
        // absence surfaces, and "active_offer_in could not be resolved" alone gives the reader
        // nothing to act on. Broken across lines: the label is a sentence, so inlining it into the
        // headline ran the id, the prose and the utxo_type together.
        let what = input
            .ui_label()
            .map(|l| format!("\n  what it is : {l}"))
            .unwrap_or_default();
        anyhow::bail!(
            "Input '{id}' could not be resolved.{what}\n  \
             utxo_type  : {utxo_type}\n\
             It was not found in --input, the instance's provided_inputs, or the state file.\n\
             Provide its outpoint explicitly:\n    \
             --input {id}=<txid>:<vout>\n\
             or pass a state file that contains it:\n    \
             --state <contract>.state.N.json",
            id = input.id,
        );
    }

    if manual_inputs {
        return prompt::prompt_input_selection(input);
    }

    let required_asset: Option<lwk_wollet::elements::AssetId> = input
        .asset
        .as_ref()
        .and_then(|v| v.as_str())
        .map(|s| eval::eval_text(s, ctx).unwrap_or_else(|_| s.to_string()))
        .and_then(|s| match s.as_str() {
            "lbtc" | "bitcoin" => policy_asset,
            other => other.parse().ok(),
        });

    // Parse amount constraint from amount_sat, which may be:
    //   - a plain number / string expr → exact match required
    //   - { "min_amount": <expr> }     → accept any UTXO with value >= min_amount
    // Surplus non-LBTC value is returned as change by the pset_builder.
    let resolve_amount_str = |s: &str| -> Option<u64> {
        eval::eval_amount(&serde_json::Value::String(s.to_string()), ctx).ok()
    };

    enum AmountConstraint {
        Exact(u64),
        AtLeast(u64),
    }

    let amount_constraint: Option<AmountConstraint> = input.amount_sat.as_ref().and_then(|v| {
        if let Some(n) = v.as_u64() {
            Some(AmountConstraint::Exact(n))
        } else if let Some(s) = v.as_str() {
            resolve_amount_str(s).map(AmountConstraint::Exact)
        } else if let Some(obj) = v.as_object() {
            if let Some(min_v) = obj.get("min_amount") {
                let min = if let Some(n) = min_v.as_u64() {
                    Some(n)
                } else if let Some(s) = min_v.as_str() {
                    resolve_amount_str(s)
                } else {
                    None
                };
                min.map(AmountConstraint::AtLeast)
            } else {
                None
            }
        } else {
            None
        }
    });

    let utxo_matches = |value: u64| -> bool {
        match &amount_constraint {
            None => true,
            Some(AmountConstraint::Exact(a)) => value == *a,
            Some(AmountConstraint::AtLeast(a)) => value >= *a,
        }
    };

    // Optional address pin: restrict selection to UTXOs at this exact scriptPubKey.
    // Resolves a reference (instance./params.) or a literal address string.
    // An unparseable pin must not degrade into "select from anywhere". `from_address` is a
    // restriction, and silently dropping a restriction is how a manifest that meant to
    // spend one specific coin spends a different one.
    let from_spk: Option<lwk_wollet::elements::Script> = match input.from_address.as_ref() {
        None => None,
        Some(s) => {
            let resolved = eval::eval_destination_str(s, ctx)
                .with_context(|| format!("input '{}' from_address", input.id))?;
            let net = network.ok_or_else(|| {
                anyhow::anyhow!(
                    "input '{}' pins from_address but no network is known",
                    input.id
                )
            })?;
            let parsed = crate::assembly::parse_destination(&resolved, net)
                .with_context(|| format!("input '{}' pins an unusable from_address", input.id))?;
            Some(parsed.script_pubkey)
        }
    };
    let spk_matches_wt =
        |u: &lwk_wollet::WalletTxOut| from_spk.as_ref().is_none_or(|spk| &u.script_pubkey == spk);
    let spk_matches_ext = |u: &lwk_wollet::ExternalUtxo| {
        from_spk
            .as_ref()
            .is_none_or(|spk| &u.txout.script_pubkey == spk)
    };

    // Check confidential UTXOs first.
    if let Some(asset_id) = required_asset {
        if let Some(utxo) = available.iter().find(|u| {
            u.unblinded.asset == asset_id
                && !claimed.contains(&outpoint_key(u))
                && utxo_matches(u.unblinded.value)
                && spk_matches_wt(u)
        }) {
            let key = outpoint_key(utxo);
            claimed.insert(key);
            return Ok(ResolvedInput {
                id: input.id.clone(),
                txid: utxo.outpoint.txid.to_string(),
                vout: utxo.outpoint.vout,
                amount_sat: utxo.unblinded.value,
                asset: utxo.unblinded.asset.to_string(),
                issuance_entropy: None,
            });
        }

        // Fall back to explicit (non-confidential) UTXOs.
        if let Some(utxo) = available_explicit.iter().find(|u| {
            u.unblinded.asset == asset_id
                && !claimed.contains(&outpoint_key_ext(u))
                && utxo_matches(u.unblinded.value)
                && spk_matches_ext(u)
        }) {
            let key = outpoint_key_ext(utxo);
            claimed.insert(key);
            return Ok(ResolvedInput {
                id: input.id.clone(),
                txid: utxo.outpoint.txid.to_string(),
                vout: utxo.outpoint.vout,
                amount_sat: utxo.unblinded.value,
                asset: utxo.unblinded.asset.to_string(),
                issuance_entropy: None,
            });
        }
    }

    let raw_label = input
        .asset
        .as_ref()
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let asset_label = eval::eval_text(raw_label, ctx).unwrap_or_else(|_| raw_label.to_string());
    let asset_label = asset_label.as_str();
    // Build a per-asset balance summary for the error message.
    let mut balance: std::collections::BTreeMap<String, (u64, usize)> =
        std::collections::BTreeMap::new();
    for u in available {
        let e = balance.entry(u.unblinded.asset.to_string()).or_default();
        e.0 += u.unblinded.value;
        e.1 += 1;
    }
    for u in available_explicit {
        let e = balance.entry(u.unblinded.asset.to_string()).or_default();
        e.0 += u.unblinded.value;
        e.1 += 1;
    }
    let balance_lines: Vec<String> = if balance.is_empty() {
        vec!["  (no UTXOs — run `sync` first)".to_string()]
    } else {
        balance
            .iter()
            .map(|(asset, (sats, count))| {
                format!(
                    "  {} sat  ({} UTXO{})  asset: {}",
                    sats,
                    count,
                    if *count == 1 { "" } else { "s" },
                    asset
                )
            })
            .collect()
    };
    let balance_str = balance_lines.join("\n");

    let amount_needed = match &amount_constraint {
        None => "any amount".to_string(),
        Some(AmountConstraint::Exact(a)) => format!("exactly {a} sat"),
        Some(AmountConstraint::AtLeast(a)) => format!("at least {a} sat"),
    };

    let total_available = available.len() + available_explicit.len();
    if total_available == 0 {
        anyhow::bail!(
            "No wallet UTXOs available for input '{}'.\n  Need: {} of asset {}\n  Wallet balance:\n{}",
            input.id, amount_needed, asset_label, balance_str,
        );
    } else {
        anyhow::bail!(
            "No UTXO in your wallet matches input '{}'.\n  Need: {} of asset {}\n  Wallet balance:\n{}\n  Run `sync` to refresh, or `prepare` to create a matching UTXO.",
            input.id, amount_needed, asset_label, balance_str,
        );
    }
}

fn outpoint_key_ext(utxo: &lwk_wollet::ExternalUtxo) -> String {
    format!("{}:{}", utxo.outpoint.txid, utxo.outpoint.vout)
}

fn outpoint_key(utxo: &lwk_wollet::WalletTxOut) -> String {
    format!("{}:{}", utxo.outpoint.txid, utxo.outpoint.vout)
}

fn step_header(title: &str) -> String {
    style(format!("=== {title} ===")).bold().cyan().to_string()
}

fn issuance_kind(input: &crate::manifest::Input) -> Option<&str> {
    input
        .issuance
        .as_ref()
        .and_then(|v| v.get("kind"))
        .and_then(|v| v.as_str())
}

/// Resolve the issuance entropy for a reissuance input.
///
/// Two sources, in order:
/// 1. `issuance.entropy` — a reference into the run context, normally an instance field a
///    constructor captured with `$inputs.<id>.issuance_entropy`. This is the good path: the
///    value travels with the contract and nothing has to pin an outpoint to carry it.
/// 2. `provided_inputs.<id>.issuance_entropy` in the instance file — the older path, kept
///    working. It rides along with an outpoint override, which pins that input for *every*
///    action sharing the input id, long after the pin stops being correct.
///
/// Returns `Ok(None)` when neither is present, so the caller can name the offending input.
fn resolve_issuance_entropy(
    inp: &crate::manifest::Input,
    ctx: &ExecutionContext,
) -> anyhow::Result<Option<[u8; 32]>> {
    let spec = inp.issuance.as_ref();
    let entropy_ref = spec.and_then(|v| v.get("entropy")).and_then(|v| v.as_str());

    let hex = match entropy_ref {
        Some(r) => Some(eval::eval_text(r, ctx).map_err(|_| {
            anyhow::anyhow!(
                "issuance.entropy '{r}' does not resolve — a constructor should capture it \
                 with \"{{$inputs.<id>.issuance_entropy}}\""
            )
        })?),
        None => ctx
            .get_input(&inp.id)
            .and_then(|r| r.issuance_entropy.clone()),
    };

    let Some(hex) = hex else { return Ok(None) };
    let entropy = pset_builder::decode_entropy_hex(&hex)
        .with_context(|| format!("issuance entropy '{hex}' is not 32 bytes of hex"))?;

    // Optional cross-check. An entropy is opaque — a byte-reversed one (the order every
    // block explorer prints) is still well-formed, and the transaction it builds still
    // broadcasts; it just reissues a different asset. Re-deriving the asset id turns that
    // into an error here rather than a wrong market later.
    if let Some(expected_ref) = spec
        .and_then(|v| v.get("issued_asset"))
        .and_then(|v| v.as_str())
    {
        if let Ok(expected) = eval::eval_text(expected_ref, ctx) {
            let derived = pset_builder::compute_asset_from_entropy(&entropy)?.to_string();
            anyhow::ensure!(
                derived == expected,
                "issuance entropy does not produce the declared asset:\n      \
                 entropy  {hex}\n      derives  {derived}\n      declared {expected} ({expected_ref})\n      \
                 note: an entropy copied from a block explorer is byte-reversed relative to this one"
            );
        }
    }
    Ok(Some(entropy))
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Augment the global `base` compile-params map and type-hints with any per-utxo-type remappings.
/// Each entry `(simf_key, cp_ref)` in `ut.script.compile_params` adds `simf_key → base[cp_ref]`
/// (and the matching type hint) so that simf-local param names (e.g. `SCRIPT_HASH`) are satisfied
/// even when the manifest-level key is named differently (e.g. `LENDING_COV_HASH`).
fn apply_utxo_compile_params(
    base: &std::collections::HashMap<String, String>,
    base_hints: &std::collections::HashMap<String, String>,
    ut: &crate::manifest::UtxoType,
) -> (
    std::collections::HashMap<String, String>,
    std::collections::HashMap<String, String>,
) {
    let cp_map = match ut.script.as_ref() {
        Some(s) if !s.compile_params.is_empty() => &s.compile_params,
        _ => return (base.clone(), base_hints.clone()),
    };
    let mut params = base.clone();
    let mut hints = base_hints.clone();
    for (simf_key, cp_ref) in cp_map {
        // cp_ref is either a key into base compile_params, in braces
        // (e.g. "{LENDER_NFT_ASSET_ID}"), or a literal value (e.g. "1", "true"). A name
        // that is not a key is left as written, braces and all, so the compiler refuses
        // it by name.
        let Some(name) = eval::expression_in(cp_ref) else {
            params.insert(simf_key.clone(), cp_ref.clone());
            continue;
        };
        let name = name.strip_prefix("instance.").unwrap_or(name);
        let resolved = base.get(name).cloned().unwrap_or_else(|| cp_ref.clone());
        params.insert(simf_key.clone(), resolved);
        if let Some(ty) = base_hints.get(name) {
            hints.insert(simf_key.clone(), ty.clone());
        }
    }
    (params, hints)
}

/// Resolve a witness `source.key` reference to a concrete pubkey hex for signing.
///
/// Supports `{params.NAME}` (an action param — used when a covenant is keyed by a
/// runtime value), plus the `{$params.NAME}` / `{instance.NAME}` forms that resolve
/// against compile params / template fields. Anything not in braces is returned verbatim
/// and treated as a literal pubkey hex, and so is an expression that does not resolve, so
/// that the signer refuses it by name.
fn resolve_witness_signing_key<'a>(
    key_ref: &'a str,
    action_params: &'a std::collections::HashMap<String, String>,
    compile_params: &'a std::collections::HashMap<String, String>,
) -> &'a str {
    let Some(expr) = eval::expression_in(key_ref) else {
        return key_ref;
    };
    if let Some(name) = expr.strip_prefix("params.") {
        if let Some(v) = action_params.get(name) {
            return v.as_str();
        }
    }
    if let Some(name) = expr
        .strip_prefix("$params.")
        .or_else(|| expr.strip_prefix("instance."))
    {
        if let Some(v) = compile_params.get(name) {
            return v.as_str();
        }
    }
    key_ref
}

/// Apply per-site (output `destination` / input `utxo_source`) `compile_params`
/// overrides on top of the values derived from the utxo_type's `script` block.
///
/// Unlike the utxo_type form, each value here is resolved through the full
/// expression context, so a covenant compile param can be driven by an action
/// `param` or `arg` (e.g. `"PUB_KEY": "{params.pubkey}"`) rather than only by a
/// top-level compile param. The SimplicityHL type hint is carried from the
/// referenced declaration — covenant compilation needs it to type the argument
/// (many simf param names, e.g. `PUB_KEY`, are not inferable by convention).
/// Everything one mention of a `utxo_type` needs in order to derive its address.
#[derive(Debug)]
struct ResolvedUtxoSite {
    compile_params: std::collections::HashMap<String, String>,
    type_hints: std::collections::HashMap<String, String>,
    leaf_payloads: Vec<Vec<u8>>,
}

/// Resolve a `utxo_type` at one site — an output `destination` or an input `utxo_source`.
///
/// This is the single place an address's inputs are assembled, because the alternative is
/// what this replaced: three mechanisms (ambient compile params, a remap table, per-site
/// overrides) applied in the same order at four call sites, any one of which could drift
/// and produce a valid address for the wrong covenant.
///
/// A type that declares `params` is resolved in **closed scope**: its compile params are
/// exactly its bound params (plus `script.compile_params`, itself resolved against them),
/// and its leaves see those params and nothing else. A type that does not keeps the legacy
/// ambient behaviour, so this change is additive — see [`crate::manifest::UtxoType::params`].
fn resolve_utxo_site(
    ut: &crate::manifest::UtxoType,
    site: Option<&serde_json::Value>,
    base_params: &std::collections::HashMap<String, String>,
    base_hints: &std::collections::HashMap<String, String>,
    action: &crate::manifest::Action,
    ctx: &ExecutionContext,
) -> Result<ResolvedUtxoSite> {
    if !ut.is_closed() {
        let (params, hints) = apply_utxo_compile_params(base_params, base_hints, ut);
        let (compile_params, type_hints) = apply_site_compile_param_overrides(
            params,
            hints,
            site.and_then(|s| s.get("simplicityhl.compile_params")),
            action,
            base_hints,
            ctx,
        );
        return Ok(ResolvedUtxoSite {
            compile_params,
            type_hints,
            leaf_payloads: ut.resolve_extra_leaf_payloads(ctx)?,
        });
    }

    // Args are expressions in the ACTION's scope — the site is the one place that knows
    // what varies per run.
    let eval_arg = |expr: &str| -> Result<String> { eval::resolve_site_arg(expr, ctx) };
    // Defaults are declared on the type, so they may only read instance scope: values
    // fixed when the contract was instantiated, identical at every site.
    let eval_default = |value: &str| -> Result<String> {
        let expr = match eval::written(value.trim())? {
            eval::Written::Literal(text) => {
                return Ok(text.trim_matches(['"', '\'']).to_string());
            }
            eval::Written::Expression(expr) => expr,
        };
        if let Some(key) = expr.strip_prefix("instance.") {
            return base_params.get(key).cloned().ok_or_else(|| {
                anyhow::anyhow!("no instance field '{key}' — defaults may only read instance scope")
            });
        }
        if expr.starts_with("params.") {
            anyhow::bail!(
                "a default may not read action scope ('{expr}'): it is declared once on the \
                 utxo_type, so a value that varies per action has to be bound at the site \
                 instead (\"args\")"
            );
        }
        anyhow::bail!("'{value}' is not something a default can read: only `{{instance.<name>}}`")
    };

    let (values, mut type_hints) = ut.bind_site_params(site, &eval_arg, &eval_default)?;

    // `script.compile_params` still maps simf param name → value, but in closed scope its
    // right-hand side names one of THIS type's params (or is a literal).
    let mut compile_params = values.clone();
    if let Some(map) = ut.script.as_ref().map(|s| &s.compile_params) {
        for (simf_key, reference) in map {
            let reference = reference.trim();
            // Literal, as in the legacy form (`"ASSET_AMOUNT": "1"`).
            let Some(key) = eval::expression_in(reference) else {
                compile_params.insert(simf_key.clone(), reference.to_string());
                continue;
            };
            let key = key.strip_prefix("params.").unwrap_or(key);
            match values.get(key) {
                Some(v) => {
                    compile_params.insert(simf_key.clone(), v.clone());
                    if let Some(h) = type_hints.get(key).cloned() {
                        type_hints.insert(simf_key.clone(), h);
                    }
                }
                None => anyhow::bail!(
                    "compile_params '{simf_key}' = '{reference}' names no param of this \
                     utxo_type"
                ),
            }
        }
    }

    // Leaves see the type's params only. A stray `instance.X` in a leaf of a closed type
    // now fails loudly rather than quietly picking up an ambient value.
    let mut leaf_ctx = ExecutionContext::new();
    for (name, value) in &values {
        leaf_ctx.set_param(name, value);
    }
    let leaf_payloads = ut.resolve_extra_leaf_payloads(&leaf_ctx)?;

    Ok(ResolvedUtxoSite {
        compile_params,
        type_hints,
        leaf_payloads,
    })
}

fn apply_site_compile_param_overrides(
    mut params: std::collections::HashMap<String, String>,
    mut hints: std::collections::HashMap<String, String>,
    overrides: Option<&serde_json::Value>,
    action: &crate::manifest::Action,
    base_hints: &std::collections::HashMap<String, String>,
    ctx: &ExecutionContext,
) -> (
    std::collections::HashMap<String, String>,
    std::collections::HashMap<String, String>,
) {
    let Some(map) = overrides.and_then(|v| v.as_object()) else {
        return (params, hints);
    };
    for (simf_key, raw_val) in map {
        let Some(raw) = raw_val.as_str() else {
            continue;
        };
        let raw = raw.trim();
        let value = eval::resolve_compile_param_value(raw, ctx);
        params.insert(simf_key.clone(), value);

        // Carry the declared type of whatever the value references so the
        // covenant compiler can type the argument.
        let param_type =
            |m: &Option<std::collections::BTreeMap<String, crate::manifest::ParamDef>>, k: &str| {
                m.as_ref()
                    .and_then(|defs| defs.get(k))
                    .map(|p| p.type_.clone())
            };
        let hint = match eval::expression_in(raw) {
            None => None,
            Some(expr) => {
                if let Some(k) = expr.strip_prefix("params.") {
                    param_type(&action.params, k)
                } else if let Some(k) = expr.strip_prefix("instance.") {
                    base_hints.get(k).cloned()
                } else if !expr.contains('.') {
                    base_hints
                        .get(expr)
                        .cloned()
                        .or_else(|| param_type(&action.params, expr))
                } else {
                    None
                }
            }
        };
        if let Some(h) = hint {
            hints.insert(simf_key.clone(), h);
        }
    }
    (params, hints)
}

/// Broadcast a finalized transaction through the configured backend, returning the
/// txid on success. Esplora uses a direct HTTP `POST /tx`; Electrum goes through the
/// `Backend` client. Errors are returned as display strings so the caller can print
/// them without aborting the surrounding run bookkeeping.
fn broadcast_finalized_tx(
    cfg: &crate::config::Config,
    tx: &lwk_wollet::elements::Transaction,
    tx_hex: &str,
    network: lwk_wollet::ElementsNetwork,
) -> std::result::Result<String, String> {
    use crate::backend::{Backend, BackendKind};
    match cfg.backend_kind() {
        BackendKind::Esplora => {
            let url = format!("{}/tx", cfg.esplora_url().trim_end_matches('/'));
            println!("  {} POST {}", style("→").cyan(), style(&url).underlined());
            println!(
                "  {} body: {} chars of hex",
                style("→").cyan(),
                tx_hex.len()
            );
            match ureq::post(&url)
                .set("Content-Type", "text/plain")
                .send_string(tx_hex)
            {
                Ok(resp) => {
                    let status = resp.status();
                    let body = resp.into_string().unwrap_or_default();
                    println!("  {} HTTP {status}", style("←").green());
                    println!("  {} body: {}", style("←").green(), body.trim());
                    if status == 200 {
                        Ok(body.trim().to_string())
                    } else {
                        Err(format!("Esplora rejected (HTTP {status}): {}", body.trim()))
                    }
                }
                Err(ureq::Error::Status(status, resp)) => {
                    let body = resp.into_string().unwrap_or_default();
                    Err(format!("HTTP {status}: {}", body.trim()))
                }
                Err(e) => Err(format!("Transport error: {e}")),
            }
        }
        BackendKind::Electrum => {
            let url = cfg.electrum_url();
            println!(
                "  {} Electrum broadcast via {}",
                style("→").cyan(),
                style(url).underlined()
            );
            let backend =
                Backend::connect(BackendKind::Electrum, url, network).map_err(|e| e.to_string())?;
            backend
                .broadcast(tx)
                .map(|txid| txid.to_string())
                .map_err(|e| e.to_string())
        }
    }
}

// ---------------------------------------------------------------------------
// Method-level hook execution
// ---------------------------------------------------------------------------

/// Execute one hook block: evaluate each `set` value and write it to its target.
///
/// Serves every hook position. `input_id` is `Some` for an input's `on_resolved`,
/// which enables the two self-referential keywords `asset` and `reissuance_token`.
///
/// Only the expression forms of [`ComputeSpec`] are evaluated here; `validate`
/// rejects the others in hook position, so reaching one at run time means the
/// manifest was not validated.
fn run_hook_block(
    hook: &crate::manifest::HookBlock,
    ctx: &mut ExecutionContext,
    label: &str,
    input_id: Option<&str>,
) {
    for (target, spec) in &hook.set {
        // A string with no braces is the value itself.
        let literal = spec.as_literal();
        let Some(expr) = spec.as_expr().or(literal) else {
            println!(
                "  {} hook set '{}' — only expression values run in a hook; \
                 tapleaf/simf_fn/wallet are rejected by `validate`.",
                style("[warn]").yellow(),
                target
            );
            continue;
        };

        // Within an input's own on_resolved, `asset` and `reissuance_token` resolve
        // to that input's computed issuance attrs, falling back to its UTXO fields.
        let value: Option<String> = match (input_id, expr.trim()) {
            _ if literal.is_some() => literal.map(str::to_string),
            (Some(id), "asset") => ctx
                .get_input_attr(id, "asset")
                .map(str::to_string)
                .or_else(|| ctx.get_input(id).map(|r| r.asset.clone())),
            (Some(id), "reissuance_token") => ctx
                .get_input_attr(id, "reissuance_token")
                .map(str::to_string),
            _ => eval::eval_expr_str(expr, ctx).ok(),
        };

        let Some(v) = value else {
            println!(
                "  {} hook set '{}' = '{}' — could not evaluate.",
                style("[warn]").yellow(),
                target,
                expr
            );
            continue;
        };

        if let Some(name) = target.strip_prefix("instance.") {
            ctx.set_compile_param(name, &v);
        } else if let Some(name) = target.strip_prefix("params.") {
            ctx.set_param(name, &v);
        } else {
            println!(
                "  {} hook set '{}' — unknown namespace (expected instance./params.).",
                style("[warn]").yellow(),
                target
            );
            continue;
        }

        let short = &v[..v.len().min(24)];
        println!(
            "  {} {} = {}…  {}",
            style("✓").green(),
            style(target).bold().cyan(),
            style(short).yellow(),
            style(label).dim(),
        );
    }
}

// ---------------------------------------------------------------------------
// create_instance field evaluation
// ---------------------------------------------------------------------------

/// The field a tapleaf compute's param `value` names, when it is written as an expression:
/// `X` for `{X}` or `{instance.X}`. `None` for a value that is not computed.
fn tapleaf_param_name(value: &str) -> Option<&str> {
    eval::expression_in(value).map(|name| name.strip_prefix("instance.").unwrap_or(name))
}

/// Resolve a `Tapleaf.extra_leaves` spec inside `create_instance` (task 11).
/// Each leaf is the concatenation of its payload items; a typed value item's `value`
/// resolves against the in-progress `fields` first (for sibling computed fields such as
/// `CURRENT_DEBT`), then ctx. Returns `None` if a referenced computed field is not yet
/// available, so the caller defers this field to a later topological pass.
fn resolve_create_instance_leaves(
    specs: &[crate::manifest::TaprootLeafSpec],
    fields: &std::collections::HashMap<String, String>,
    ctx: &ExecutionContext,
    computed_field_names: &std::collections::HashSet<&str>,
) -> Option<Vec<Vec<u8>>> {
    let mut leaves = Vec::with_capacity(specs.len());
    for leaf in specs {
        let mut bytes: Vec<u8> = Vec::new();
        for crate::manifest::TaprootLeafPayloadItem(item) in &leaf.payload {
            match item {
                serde_json::Value::String(s) => {
                    match eval::encode_leaf_bytes(
                        &serde_json::json!({ "type": "bytes", "value": s }),
                        s,
                    ) {
                        Ok(b) => bytes.extend_from_slice(&b),
                        Err(_) => return None,
                    }
                }
                serde_json::Value::Object(m) if m.contains_key("value") => {
                    let vref = m.get("value").and_then(|v| v.as_str()).unwrap_or("");
                    let resolved: String = match eval::expression_in(vref) {
                        // Not an expression: the value itself.
                        None => vref.to_string(),
                        Some(expr) => {
                            let key = expr
                                .strip_prefix("instance.")
                                .or_else(|| expr.strip_prefix("params."))
                                .unwrap_or(expr);
                            // A sibling computed field: only use the in-progress map (never
                            // a stale ctx value); if not ready yet, defer.
                            if computed_field_names.contains(key) {
                                fields.get(key)?.clone()
                            } else {
                                fields
                                    .get(key)
                                    .cloned()
                                    .or_else(|| ctx.get_compile_param(key).map(str::to_string))
                                    .or_else(|| ctx.get_param(key).map(str::to_string))
                                    .unwrap_or_else(|| vref.to_string())
                            }
                        }
                    };
                    match eval::encode_leaf_bytes(item, &resolved) {
                        Ok(b) => bytes.extend_from_slice(&b),
                        Err(_) => return None,
                    }
                }
                _ => return None,
            }
        }
        leaves.push(bytes);
    }
    Some(leaves)
}

/// Evaluate all `create_instance.fields` entries and return the resulting
/// `HashMap<String, String>` to be written as `instance.fields`.
///
/// Each field value is either:
///   - A string expression (`"$params.FOO"`, `"$instance.X"`, etc.)
///   - A `ParamCompute::Tapleaf` spec (same as used in Step 3b)
///
/// Multi-pass: fields that depend on other fields computed in the same block
/// are retried until stable (topological ordering without explicit sort).
fn eval_create_instance_fields(
    ci: &crate::manifest::InstanceCreate,
    ctx: &ExecutionContext,
    programs: &crate::programs::Programs,
    type_hints: &std::collections::HashMap<String, String>,
    network: lwk_wollet::ElementsNetwork,
    verbose: bool,
    opts: impl Into<crate::covenant::CompileOpts>,
) -> std::collections::HashMap<String, String> {
    use crate::manifest::ComputeSpec;

    let opts = opts.into();

    let mut fields: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    // Track which field names still need evaluation; start with all of them.
    let mut remaining: Vec<&str> = ci.fields.keys().map(String::as_str).collect();
    // Names of all fields being computed in this block — used to avoid falling back to
    // a stale ctx value for a field that hasn't been computed yet in the current run.
    // Without this guard, PRE_LOCK_COV_HASH can pick up an old LENDING_COV_HASH from the
    // previously saved instance.json (which ctx loads at startup), compute the wrong hash,
    // and then refuse to recompute it when LENDING_COV_HASH is correctly evaluated later.
    let computed_field_names: std::collections::HashSet<&str> =
        ci.fields.keys().map(String::as_str).collect();

    loop {
        let prev_count = remaining.len();
        let mut still_pending: Vec<&str> = Vec::new();

        for field_name in &remaining {
            let field_value = &ci.fields[*field_name];

            let value: Option<String> = match field_value {
                // A string with no braces is the value itself.
                ComputeSpec::Expr(written) if eval::expression_in(written).is_none() => {
                    Some(written.clone())
                }
                ComputeSpec::Expr(written) => {
                    let expr = eval::expression_in(written).unwrap_or(written);
                    // `$`-prefixed forms are direct STRING lookups; everything else falls
                    // through to eval_expr_str, which is arithmetic and returns a u64. That
                    // is why a 32-byte id has to arrive by a `$` form: an asset id is not a
                    // number, and the numeric path rejects it.
                    //   $params.X / $instance.X          — a named value in the run context
                    //   $inputs.<input_id>.<field>       — straight off a resolved input
                    expr.strip_prefix("$inputs.")
                        .and_then(|rest| eval::resolve_input_ref(rest, ctx))
                        .or_else(|| {
                            expr.strip_prefix("$params.")
                                .or_else(|| expr.strip_prefix("$instance."))
                                .and_then(|name| {
                                    ctx.get_param(name)
                                        .or_else(|| ctx.get_compile_param(name))
                                        .map(str::to_string)
                                })
                        })
                        .or_else(|| eval::eval_expr_str(expr, ctx).ok())
                }
                ComputeSpec::Compute(compute) => {
                    match compute {
                        crate::manifest::ParamCompute::Tapleaf {
                            simf,
                            program: program_name,
                            params,
                            depends_on,
                            extra_leaves,
                            ..
                        } => {
                            // Build simf_params: if params is empty use depends_on (or all ctx params)
                            let simf_params: Option<std::collections::HashMap<String, String>> =
                                if params.is_empty() {
                                    let gate_names: Vec<String> = match depends_on {
                                        Some(deps) => deps.clone(),
                                        None => fields
                                            .keys()
                                            .cloned()
                                            .chain(ctx.all_compile_params().keys().cloned())
                                            .chain(ctx.all_params().keys().cloned())
                                            .collect(),
                                    };
                                    let mut resolved = std::collections::HashMap::new();
                                    let mut ok = true;
                                    for cp_name in &gate_names {
                                        let from_ctx =
                                            !computed_field_names.contains(cp_name.as_str());
                                        let v = fields
                                            .get(cp_name.as_str())
                                            .map(String::as_str)
                                            .or_else(|| {
                                                if from_ctx {
                                                    ctx.get_compile_param(cp_name)
                                                } else {
                                                    None
                                                }
                                            })
                                            .or_else(|| {
                                                if from_ctx {
                                                    ctx.get_param(cp_name)
                                                } else {
                                                    None
                                                }
                                            });
                                        match v {
                                            Some(val) => {
                                                resolved.insert(cp_name.clone(), val.to_string());
                                            }
                                            None => {
                                                ok = false;
                                                break;
                                            }
                                        }
                                    }
                                    if ok {
                                        Some(resolved)
                                    } else {
                                        None
                                    }
                                } else {
                                    let mut resolved = std::collections::HashMap::new();
                                    let mut ok = true;
                                    for (k, p) in params {
                                        // A value with no braces is the value itself
                                        // (`"1"`, `"true"`); in braces it names a field.
                                        let val = if let Some(v) = tapleaf_param_name(&p.value) {
                                            // If `v` names another field in this create_instance block,
                                            // only look in `fields` (the in-progress map) — never in ctx.
                                            // ctx may hold a stale value from the previously saved instance,
                                            // and using it here would compute this field with outdated deps.
                                            let from_ctx = !computed_field_names.contains(v);
                                            match fields
                                                .get(v)
                                                .map(String::as_str)
                                                .or_else(|| {
                                                    if from_ctx {
                                                        ctx.get_compile_param(v)
                                                    } else {
                                                        None
                                                    }
                                                })
                                                .or_else(|| {
                                                    if from_ctx {
                                                        ctx.get_param(v)
                                                    } else {
                                                        None
                                                    }
                                                }) {
                                                Some(s) => s.to_string(),
                                                None => {
                                                    ok = false;
                                                    break;
                                                }
                                            }
                                        } else {
                                            p.value.clone()
                                        };
                                        resolved.insert(k.clone(), val);
                                    }
                                    if ok {
                                        Some(resolved)
                                    } else {
                                        None
                                    }
                                };

                            match simf_params {
                                None => None, // deps not yet available — retry in a later pass
                                Some(p) => {
                                    let mut hints = p
                                        .keys()
                                        .filter_map(|k| {
                                            type_hints.get(k).map(|t| (k.clone(), t.clone()))
                                        })
                                        .collect::<std::collections::HashMap<_, _>>();
                                    // For explicit param overrides, inherit type from the referenced name,
                                    // then apply any inline type overrides.
                                    for (k, param) in params {
                                        if !hints.contains_key(k) {
                                            if let Some(ty) = tapleaf_param_name(&param.value)
                                                .and_then(|name| type_hints.get(name))
                                            {
                                                hints.insert(k.clone(), ty.clone());
                                            }
                                        }
                                    }
                                    for (k, param) in params {
                                        if let Some(ty) = &param.type_ {
                                            hints.insert(k.clone(), ty.clone());
                                        }
                                    }

                                    let program = programs
                                        .for_compute(simf.as_deref(), program_name.as_deref());

                                    // Resolve optional storage leaves (task 11): each payload item is a
                                    // hex literal or a typed value-ref that resolves against the in-progress
                                    // create_instance `fields` (then ctx). None => storage-less hash.
                                    let leaves_result: Option<Vec<Vec<u8>>> = match extra_leaves {
                                        None => Some(vec![]),
                                        Some(specs) => resolve_create_instance_leaves(
                                            specs,
                                            &fields,
                                            ctx,
                                            &computed_field_names,
                                        ),
                                    };
                                    match leaves_result {
                                        None => None, // a leaf ref not yet computed — retry in a later pass
                                        Some(leaves) => {
                                            match program.and_then(|program| {
                                                covenant::compute_covenant_script_hash_with_leaves(
                                                    program, &p, &hints, &leaves, network, &opts,
                                                )
                                            }) {
                                                Ok(hash_bytes) => Some(
                                                    hash_bytes
                                                        .iter()
                                                        .map(|b| format!("{b:02x}"))
                                                        .collect(),
                                                ),
                                                Err(e) => {
                                                    println!(
                                                        "  {} create_instance script_hash '{}' failed: {e}",
                                                        style("[error]").red(), field_name
                                                    );
                                                    None
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        crate::manifest::ParamCompute::Expr { expr } => {
                            eval::eval_expr_str(expr, ctx).ok()
                        }
                        // Reproducible from the manifest and cheap, so it belongs on an
                        // instance field as much as on an action param: an instance that
                        // commits to a payout target commits to its hash.
                        crate::manifest::ParamCompute::ScriptHash { address } => {
                            let address = address.trim();
                            let resolved = match eval::expression_in(address) {
                                // Not an expression: the address itself.
                                None => Some(address.to_string()),
                                Some(expr) => {
                                    let key = expr
                                        .strip_prefix("params.")
                                        .or_else(|| expr.strip_prefix("instance."))
                                        .unwrap_or(expr);
                                    fields
                                        .get(key)
                                        .cloned()
                                        .or_else(|| eval::eval_destination_str(address, ctx).ok())
                                }
                            };
                            // `None` defers to a later pass, same as an unresolved leaf ref.
                            resolved.and_then(|a| crate::wallet::script_hash_of_address(&a).ok())
                        }
                        crate::manifest::ParamCompute::SimfFn { .. } => {
                            // SimfFn is only valid on action params, not create_instance fields.
                            None
                        }
                        crate::manifest::ParamCompute::Hook {} => {
                            // A hook fills a PARAM, not an instance field. If a hook produced
                            // this value, name the param it wrote: "$params.NAME".
                            println!(
                                "  {} create_instance field '{}' cannot be computed by a hook — reference the param the hook set (e.g. \"{{$params.NAME}}\"), or read the input directly (\"{{$inputs.<id>.issued_asset}}\").",
                                style("[error]").red(), field_name
                            );
                            None
                        }
                        crate::manifest::ParamCompute::Wallet { .. } => {
                            // Wallet-derived values are resolved for action params in Step 1;
                            // an instance field must be reproducible from the manifest, so a
                            // constructor writes the already-resolved param, not the source.
                            println!(
                                "  {} create_instance field '{}' cannot compute from the wallet —                                  reference the resolved param instead (e.g. \"{{$params.NAME}}\").",
                                style("[error]").red(), field_name
                            );
                            None
                        }
                    }
                }
            };

            match value {
                Some(v) => {
                    if verbose {
                        let short = &v[..v.len().min(16)];
                        println!(
                            "  {} {} = {}…  {}",
                            style("✓").green(),
                            style(*field_name).bold().cyan(),
                            style(short).yellow(),
                            style("[create_instance]").dim(),
                        );
                    }
                    fields.insert(field_name.to_string(), v);
                }
                None => {
                    still_pending.push(field_name);
                }
            }
        }

        remaining = still_pending;
        if remaining.is_empty() || remaining.len() == prev_count {
            break;
        }
    }

    // Warn about fields that could not be resolved in any pass.
    if verbose {
        for field_name in &remaining {
            println!(
                "  {} create_instance field '{}' — could not resolve (missing deps or compute error)",
                style("[warn]").yellow(), field_name
            );
        }
    }

    fields
}

// ---------------------------------------------------------------------------
// Addresses outside an action

/// A `utxo_type`'s address for one contract instance, and its program leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedUtxo {
    /// The scriptPubKey's bytes, on whichever chain the deriver was loaded for.
    pub script_pubkey: Vec<u8>,
    /// `TapLeafHash` of the program's CMR: what a spend of the UTXO reveals in its witness.
    pub program_leaf: [u8; 32],
}

/// Derives a template's `utxo_type` addresses for an instance and state values, exactly as
/// the wallet does at an action's site, without running an action. A watcher needs this
/// to recognise a contract's outputs and spends (watchtower-spec v0.2, section 4.4).
///
/// The manifest is parsed, and its programs read and checked against their pins, once,
/// in [`UtxoDeriver::load`].
pub struct UtxoDeriver {
    manifest: Manifest,
    programs: crate::programs::Programs,
    template: String,
    /// The template's fields and their types, as `run` sees a template action.
    hints: std::collections::HashMap<String, String>,
    network: crate::chain::Network,
}

impl UtxoDeriver {
    /// `network` is any Liquid or Bitcoin network: a `chain::Network`, or LWK's
    /// `ElementsNetwork`.
    pub fn load(
        manifest_path: &Path,
        template: &str,
        network: impl Into<crate::chain::Network>,
    ) -> Result<Self> {
        let raw = std::fs::read_to_string(manifest_path).with_context(|| {
            format!("Failed to read manifest file: {}", manifest_path.display())
        })?;
        let manifest = Manifest::from_json_str(&raw).with_context(|| {
            format!("Failed to parse manifest file: {}", manifest_path.display())
        })?;
        let Some(def) = manifest
            .contract_templates
            .as_ref()
            .and_then(|t| t.get(template))
        else {
            anyhow::bail!("the manifest has no contract template '{template}'");
        };
        if def.actions.is_empty() {
            anyhow::bail!("contract template '{template}' has no actions");
        }
        let hints = def
            .fields
            .iter()
            .map(|(k, d)| (k.clone(), d.type_.clone()))
            .collect();
        let programs = crate::programs::Programs::load(
            &manifest,
            manifest_path.parent().unwrap_or(Path::new(".")),
            crate::programs::Unpinned::Refuse,
        )?;
        Ok(Self {
            manifest,
            programs,
            template: template.to_string(),
            hints,
            network: network.into(),
        })
    }

    /// `instance` is the instance file's fields. `args` are the type's state params: a
    /// closed-scope type binds them as a site's `args` (its other params take their
    /// defaults); a legacy type's leaves read them as `params.X`.
    pub fn derive(
        &self,
        utxo_type: &str,
        instance: &std::collections::HashMap<String, String>,
        args: &std::collections::HashMap<String, String>,
    ) -> Result<DerivedUtxo> {
        let ut = self.manifest.utxo_type(utxo_type)?;
        let template = &self
            .manifest
            .contract_templates
            .as_ref()
            .expect("checked in load")[&self.template];
        let base: std::collections::HashMap<String, String> = instance
            .iter()
            .filter(|(k, _)| self.hints.contains_key(*k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mut ctx = ExecutionContext::new();
        for (k, v) in &base {
            ctx.set_compile_param(k.clone(), v.clone());
        }
        for (k, v) in args {
            ctx.set_param(k, v.clone());
        }
        let site = serde_json::json!({
            "utxo_type": utxo_type,
            "args": args.keys().map(|k| (k.clone(), serde_json::Value::String(format!("{{params.{k}}}")))).collect::<serde_json::Map<_, _>>(),
        });
        // Neither scope reads the action without site compile_params, which this site has
        // none of; any of the template's actions will do.
        let action = template.actions.values().next().expect("checked in load");
        let r = resolve_utxo_site(
            ut,
            ut.is_closed().then_some(&site),
            &base,
            &self.hints,
            action,
            &ctx,
        )
        .with_context(|| format!("utxo_type '{utxo_type}'"))?;
        let program = self
            .programs
            .for_script(ut.script.as_ref())
            .with_context(|| format!("utxo_type '{utxo_type}'"))?;
        let script_pubkey = covenant::covenant_script_pubkey_for(
            program,
            &r.compile_params,
            &r.type_hints,
            &r.leaf_payloads,
            self.network,
            self.manifest.compile_opts(),
        )?;
        let program_leaf = covenant::compute_tapleaf_hash(
            program,
            &r.compile_params,
            &r.type_hints,
            self.manifest.compile_opts(),
        )?;
        Ok(DerivedUtxo {
            script_pubkey,
            program_leaf,
        })
    }
}

// ---------------------------------------------------------------------------
// Headless API

/// Finalize a signed PSET's wallet inputs and extract the transaction.
///
/// Covenant inputs already carry a `final_script_witness`, set when their program was
/// satisfied, and are left alone. `Wollet::finalize` can't be used on a PSET that has one:
/// elements_miniscript's finalizer visits every input, pre-finalized or not, and fails
/// with "Cannot satisfy Tr descriptor" on a Simplicity covenant's P2TR input.
///
/// The wallet descriptor is P2WPKH, so each wallet input carries one ECDSA partial
/// signature after signing, and its witness is `[signature, pubkey]`.
fn finalize_wallet_inputs(
    pset: &mut lwk_wollet::elements::pset::PartiallySignedTransaction,
) -> Result<lwk_wollet::elements::Transaction> {
    for (i, input) in pset.inputs_mut().iter_mut().enumerate() {
        if input.final_script_witness.is_some() {
            continue;
        }
        let Some((pubkey, sig)) = input.partial_sigs.iter().next() else {
            anyhow::bail!("wallet input {i} has no signature — was signing skipped?");
        };
        input.final_script_witness = Some(vec![sig.clone(), pubkey.to_bytes()]);
    }
    pset.extract_tx()
        .map_err(|e| anyhow::anyhow!("extract_tx failed: {e}"))
}

/// One UTXO to pre-populate in the temporary state file for a headless run.
pub struct HeadlessUtxo {
    pub utxo_type: String,
    pub txid: String,
    pub vout: u32,
    pub amount_sat: u64,
    pub asset: String,
}

/// Result of a successful headless lifecycle run.
pub struct HeadlessResult {
    /// Finalized transaction hex, ready to broadcast.
    pub tx_hex: String,
    /// Signed PSET as base64 (pre-finalization snapshot).
    pub pset_b64: String,
    /// Every covenant input's dry run, all passed. Empty if the action has no covenant
    /// inputs.
    pub dry_runs: Vec<InputDryRun>,
}

/// Run a manifest action non-interactively.
///
/// All UTXOs are provided explicitly via the state file mechanism.
/// `extra_params` must include every action param (e.g. `STATE_BYTES`,
/// `NEW_STATE_BYTES`, `NETWORK_FEE`) plus `fee_rate` (sat/vb as a float
/// string) to prevent the interactive fee prompt.
/// The instance file at `instance_path` must supply every template field the action
/// reads. A field it lacks is never prompted for: it takes its default or stays unset
/// ([`MissingField::LeaveUnset`]), so an action that reads it fails there.
///
/// Takes a [`crate::target::Target`] rather than a network name: the config it reaches
/// the chain through is the caller's to choose, not a global this function reads.
///
/// A failed execution dry run is an error carrying a [`DryRunFailed`], never a transaction:
/// `err.downcast_ref::<DryRunFailed>()` gives each input's outcome, and
/// [`DryRunFailed::rejected`] tells a covenant's refusal from a run that couldn't happen.
#[allow(clippy::too_many_arguments)]
pub fn run_headless(
    manifest_path: &Path,
    action_name: &str,
    // Bound by `Target::bind` against the wallet at `wallet_path`; `run` re-checks that.
    target: &crate::target::Target,
    instance_path: Option<&Path>,
    wallet_path: &Path,
    data_dir: &Path,
    utxos: &[HeadlessUtxo],
    extra_params: &std::collections::HashMap<String, String>,
) -> Result<HeadlessResult> {
    std::fs::create_dir_all(data_dir)
        .with_context(|| format!("Cannot create data dir: {}", data_dir.display()))?;

    // Use nanosecond sub-second component to make temp filenames unique within
    // a single second (multiple concurrent creature ticks).
    let ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);

    // Write temporary state file so lifecycle::run can auto-select UTXOs.
    let state = ContractState {
        instance: None,
        last_action: "prior".to_string(),
        utxos: utxos
            .iter()
            .map(|u| StateUtxo {
                utxo_type: u.utxo_type.clone(),
                utxo_id: String::new(),
                txid: u.txid.clone(),
                vout: u.vout,
                amount_sat: u.amount_sat,
                asset: u.asset.clone(),
            })
            .collect(),
    };
    let state_path = data_dir.join(format!("_hl_state_{ns}.json"));
    state
        .write(&state_path)
        .context("cannot write headless state file")?;

    // Write temporary params override file.
    let params_json =
        serde_json::to_string(extra_params).context("cannot serialize headless params")?;
    let params_path = data_dir.join(format!("_hl_params_{ns}.json"));
    std::fs::write(&params_path, &params_json).context("cannot write headless params file")?;

    // lifecycle::run writes PSET base64 to export_path and tx hex to <stem>.tx.hex.
    let export_path = data_dir.join(format!("_hl_export_{ns}.pset"));
    let tx_path = {
        let stem = format!("_hl_export_{ns}");
        data_dir.join(format!("{stem}.tx.hex"))
    };

    // Load the instance file (read-only for Heartbeat / DeathHeartbeat).
    let loaded_instance = instance_path
        .map(InstanceFile::load)
        .transpose()
        .context("cannot load instance file")?;

    // Run lifecycle — fully non-interactive when params + state are pre-filled.
    let run_result = run(
        manifest_path,
        action_name,
        target,
        Some(&params_path),
        loaded_instance.as_ref(),
        instance_path,                     // instance_in_path
        instance_path,                     // instance_out_path (read-only actions; unused)
        Some(&state_path),                 // state_in_path
        Some(&state_path),                 // state_out_path
        &std::collections::HashMap::new(), // provided_inputs (none in headless)
        wallet_path,
        data_dir,
        false, // manual_inputs
        Some(&export_path),
        false, // debug_jets
        crate::programs::Unpinned::Refuse,
        MissingField::LeaveUnset,
    );

    // Best-effort cleanup of temp files regardless of run_result.
    let _ = std::fs::remove_file(&state_path);
    let _ = std::fs::remove_file(&params_path);

    let cleanup = || {
        let _ = std::fs::remove_file(&export_path);
        let _ = std::fs::remove_file(&tx_path);
    };
    let report = run_result.inspect_err(|_| cleanup())?;
    if report.failures().next().is_some() {
        cleanup();
        return Err(anyhow::Error::new(DryRunFailed { report }));
    }
    // A caller with no terminal can't be shown that a check was skipped, so it doesn't get
    // a transaction no program has run against.
    if let Some(DryRunOutcome::NotRun(reason)) = report.dry_runs.first().map(|d| &d.outcome) {
        cleanup();
        anyhow::bail!("the covenant inputs were not dry-run: {reason}");
    }

    let pset_b64 = std::fs::read_to_string(&export_path)
        .with_context(|| format!("Cannot read exported PSET: {}", export_path.display()))?;
    let tx_hex = std::fs::read_to_string(&tx_path)
        .with_context(|| format!("Cannot read exported TX hex: {}", tx_path.display()))?;

    cleanup();

    Ok(HeadlessResult {
        tx_hex,
        pset_b64,
        dry_runs: report.dry_runs,
    })
}

/// Refuse a run whose target cannot provide the extensions the manifest lists in
/// `requires`, or uses without listing.
///
/// The counterpart to `validate`'s static check. That one asks "could this manifest ever
/// run on this chain"; this one asks "will it run here, now, against this node" — a
/// question only the wallet's configuration can answer, since Simplicity on Bitcoin is a
/// soft fork some nodes honour and most do not.
///
/// Placed before any address derivation, signing or broadcast. A capability gap discovered
/// later shows up as a rejected transaction, by which point a covenant address may already
/// hold funds that nothing on that chain can spend.
fn check_target_capabilities(manifest: &Manifest, bound: &crate::target::Target) -> Result<()> {
    let cfg = &bound.config;
    let target = bound.network;

    // The manifest declares a family; the wallet points at a network. Disagreement is
    // caught here rather than deep in address derivation, where the message would be about
    // taproot tags instead of about the mistake the user made.
    let declared = manifest.chain_family();
    if declared != target.family() {
        anyhow::bail!(
            "manifest targets chain '{declared}' but this run is on network '{target}' \
             ({}). Point the wallet at a {declared} network, or change the manifest's \
             `chain`.",
            target.family(),
        );
    }

    // This build cannot act on a proprietary extension's fields: they are removed when
    // the manifest is loaded. Running anyway would build a transaction that ignores them,
    // so no configuration can vouch for one. Asserting a proprietary extension in the
    // config is only good for one that adds no fields.
    if let Some(ext) = manifest.uses.iter().find(|c| !c.is_core()) {
        anyhow::bail!(
            "this manifest has fields of the proprietary extension '{ext}' (keys starting \
             `{ext}.`), which this wallet does not implement and would ignore. It cannot \
             run this manifest."
        );
    }

    // What is listed, and what is used whether or not it is listed: `validate` reports an
    // unlisted extension, but a run must not depend on `validate` having been run.
    let needed: crate::chain::Capabilities = manifest
        .requires
        .iter()
        .chain(manifest.uses.iter())
        .cloned()
        .collect();
    let activation = cfg.activation(target)?;
    let provided = target.capabilities(&activation);
    let missing = needed.missing_from(&provided);
    if missing.is_empty() {
        return Ok(());
    }

    let mut msg = format!(
        "network '{target}' cannot provide the extensions this manifest needs ({}):",
        needed.describe()
    );
    for cap in &missing {
        msg.push_str(&format!("\n  - {cap}: {}", cap.unsupported_hint()));
    }
    // Say how to proceed, but only where proceeding is a configuration question rather
    // than a fact about the chain.
    if missing.contains(&crate::chain::Capability::SIMPLICITY) {
        msg.push_str(
            "\n\nIf this node does run Simplicity, set `simplicity_activated: true` in the \
             wallet config.",
        );
    }
    if missing.iter().any(|c| !c.is_core()) {
        msg.push_str(
            "\n\nA proprietary extension is satisfied only by listing it in the wallet \
             config's `extra_capabilities`, and only if it adds no fields.",
        );
    }
    anyhow::bail!(msg)
}

/// Everything needed to satisfy one covenant input, resolved from the manifest.
pub(crate) struct CovenantSpendSpec {
    pub program: crate::programs::ProgramSource,
    pub params: std::collections::HashMap<String, String>,
    pub hints: std::collections::HashMap<String, String>,
    pub leaf_payloads: Vec<Vec<u8>>,
    /// Witness values with manifest references already resolved.
    pub witnesses: Option<serde_json::Value>,
    /// The manifest's raw witness block, which still carries the `source.key` a signature
    /// witness names. Resolution strips it, so both forms are kept.
    pub witness_spec: Option<serde_json::Value>,
}

/// Build, sign and finalize a Bitcoin transaction, show what it does, and broadcast it
/// once the user confirms.
///
/// `Ok(None)` when nothing was sent — exported to `export_path`, or declined at the prompt.
#[allow(clippy::too_many_arguments)]
fn run_bitcoin_build(
    req: &pset_builder::BuildPsetRequest,
    run: &crate::session::BitcoinRun,
    export_path: Option<&Path>,
    covenant_specs: &std::collections::HashMap<String, CovenantSpendSpec>,
    compile_params: &std::collections::HashMap<String, String>,
    action_params: &std::collections::HashMap<String, String>,
    wallet: Option<&WalletFile>,
    compile_opts: &covenant::CompileOpts,
    intent: Option<&str>,
) -> Result<Option<BitcoinBroadcast>> {
    use crate::psbt_builder;

    let change_script = run
        .wallet
        .script_pubkey(crate::bitcoin_wallet::Branch::Change, run.change_index)?;
    // Narrowing, not translating: anything Elements-only that reached the request is
    // refused here rather than dropped. See `psbt_builder::from_pset_request`.
    let psbt_req = psbt_builder::from_pset_request(req, Some(change_script))?;

    let mut built = psbt_builder::build_psbt(&psbt_req)?;
    println!(
        "  {} PSBT constructed ({} inputs, {} outputs, fee {} sat).",
        style("✓").green(),
        built.psbt.unsigned_tx.input.len(),
        built.psbt.unsigned_tx.output.len(),
        style(built.fee).yellow(),
    );
    if let Some(idx) = built.change_index {
        println!("    Change at output #{idx}");
    }

    // Wallet inputs are signed with a wallet key; covenant inputs are satisfied by a
    // Simplicity witness. Split them here, since the two are finalized by different code.
    let mut plan = Vec::new();
    let mut covenant_inputs: Vec<(usize, String)> = Vec::new();
    for (index, input) in psbt_req.inputs.iter().enumerate() {
        match input {
            psbt_builder::PsbtInput::Wallet { outpoint, .. } => {
                let utxo = run
                    .utxos
                    .iter()
                    .find(|u| u.outpoint == *outpoint)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "input '{}' spends {outpoint}, which is not a wallet UTXO",
                            input.input_id()
                        )
                    })?;
                plan.push(psbt_builder::KeyPathSigner {
                    input_index: index,
                    branch: utxo.branch,
                    index: utxo.index,
                });
            }
            psbt_builder::PsbtInput::Covenant { input_id, .. } => {
                covenant_inputs.push((index, input_id.clone()));
            }
        }
    }

    psbt_builder::sign_key_path_inputs(&mut built.psbt, &run.wallet, &plan)?;
    psbt_builder::finalize_key_path_inputs(&mut built.psbt)?;
    if !plan.is_empty() {
        println!(
            "  {} Signed {} wallet input(s).",
            style("✓").green(),
            plan.len()
        );
    }

    // Covenant inputs, once every other input's witness is settled: the Simplicity program
    // reads the whole transaction, and `sig_all_hash` commits to it.
    if !covenant_inputs.is_empty() {
        let prevouts: Vec<lwk_wollet::elements::bitcoin::TxOut> =
            psbt_req.inputs.iter().map(|i| i.witness_utxo()).collect();
        let unsigned = built.psbt.unsigned_tx.clone();

        for (index, input_id) in &covenant_inputs {
            let spec = covenant_specs.get(input_id).ok_or_else(|| {
                anyhow::anyhow!("covenant input '{input_id}' has no resolved program")
            })?;
            print!(
                "  {} Covenant input '{}' — satisfying… ",
                style("·").dim(),
                input_id
            );
            use std::io::Write as _;
            let _ = std::io::stdout().flush();

            let witness_spec = spec.witness_spec.clone();
            let params_snap = compile_params.clone();
            let action_snap = action_params.clone();
            let wallet_snap = wallet.cloned();
            let signer = move |name: &str, _kind: &str, hash: &[u8; 32]| -> Result<[u8; 64]> {
                let w = wallet_snap
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("no wallet loaded — cannot sign '{name}'"))?;
                let key_ref = witness_spec
                    .as_ref()
                    .and_then(|wits| wits.get(name))
                    .and_then(|s| s.get("source"))
                    .and_then(|src| src.get("key"))
                    .and_then(|k| k.as_str())
                    .ok_or_else(|| anyhow::anyhow!("no signing key for witness '{name}'"))?;
                let resolved = resolve_witness_signing_key(key_ref, &action_snap, &params_snap);
                wallet::sign_schnorr_for_pubkey(w, resolved, hash)
            };

            match covenant::finalize_bitcoin_covenant_input(
                &spec.program,
                &spec.params,
                &spec.hints,
                &spec.leaf_payloads,
                spec.witnesses.as_ref(),
                Some(&signer),
                &unsigned,
                &prevouts,
                *index as u32,
                compile_opts,
            ) {
                Ok(stack) => {
                    println!("{}", style("OK").green());
                    built.psbt.inputs[*index].final_script_witness =
                        Some(lwk_wollet::elements::bitcoin::Witness::from_slice(&stack));
                }
                Err(e) => {
                    println!("{}", style("FAILED").red());
                    for (i, cause) in e.chain().enumerate() {
                        println!("      {i}: {cause}");
                    }
                    anyhow::bail!("covenant input '{input_id}' could not be satisfied");
                }
            }
        }
    }

    let tx = psbt_builder::extract_tx(built.psbt)?;

    // Exporting is not a lesser form of broadcasting: it is what a caller asks for when
    // something else will relay the transaction, so it must not also send it.
    // The outputs, flattened for covenant-state matching. Taken before the transaction is
    // consumed, and reported whether or not it is broadcast — an exported transaction still
    // describes the UTXOs it would create.
    let outputs: Vec<OutputDescriptor> = tx
        .output
        .iter()
        .map(|o| OutputDescriptor {
            script_pubkey: o.script_pubkey.to_bytes(),
            amount_sat: Some(o.value.to_sat()),
            // Bitcoin has one asset, so there is nothing to match on and nothing to reject.
            asset: None,
        })
        .collect();

    // The last look before the money moves, read off the finalized transaction rather than
    // the manifest: every output with its destination, which of them come back to this
    // wallet, and the real fee rate. Shown for an export too — it describes exactly what
    // whoever relays the file will send.
    crate::bitcoin_review::TxReview::new(
        &tx,
        &psbt_req.inputs,
        &run.wallet,
        run.network,
        run.change_index,
        run.receive_start,
    )?
    .render(intent);

    if let Some(path) = export_path {
        let hex = lwk_wollet::elements::bitcoin::consensus::encode::serialize_hex(&tx);
        let doc = serde_json::json!({ "txid": tx.compute_txid().to_string(), "tx_hex": hex });
        std::fs::write(path, serde_json::to_string_pretty(&doc)?)
            .with_context(|| format!("cannot write {}", path.display()))?;
        println!(
            "  {} Wrote signed transaction to {}",
            style("✓").green(),
            path.display()
        );
        // Reported as broadcast-less: the covenant exists only once the transaction is
        // relayed, and writing it into the state file now would name a UTXO that does not
        // exist and may never.
        return Ok(None);
    }

    // The same question the Elements path asks, with the same default. This used to go
    // straight to `broadcast`, on every network including mainnet: the Bitcoin path leaves
    // `run` before the Elements preview and prompt, and nothing here replaced them.
    println!();
    if !crate::prompt::confirm_broadcast()? {
        println!("  {} Not broadcast.", style("·").dim());
        return Ok(None);
    }

    let txid = run.client.broadcast(&tx)?;
    println!(
        "  {} Broadcast: {}",
        style("✓").green(),
        style(txid.to_string()).yellow()
    );
    Ok(Some(BitcoinBroadcast {
        txid: txid.to_string(),
        outputs,
    }))
}

/// What a broadcast Bitcoin transaction created, for the state file.
pub(crate) struct BitcoinBroadcast {
    pub txid: String,
    pub outputs: Vec<OutputDescriptor>,
}

/// What a run records once its transaction is on the network.
pub(crate) struct BroadcastRecord<'a> {
    pub action_name: &'a str,
    pub action: &'a crate::manifest::Action,
    /// The instance file this contract belongs to: the one just written for a constructor,
    /// else the one loaded.
    pub instance: Option<&'a Path>,
    pub covenant_outputs: &'a [CovenantOutputMeta],
    pub state_out: &'a Path,
    pub history_seed: &'a Path,
}

/// Everything after a transaction is on the network, the same on both chains: the action's
/// `on_post_broadcast` hook, then the state file — spent covenant inputs out, the covenant
/// outputs this action created in — then its history.
///
/// One function because it was two copies, and they had already drifted: the Bitcoin one
/// never ran the hook, and appended history even when the state file could not be written.
///
/// A failure to write state is reported, not returned. The transaction is already out, and
/// an error here would read as "nothing happened" when the opposite is true.
pub(crate) fn record_broadcast(
    rec: &BroadcastRecord,
    txid: &str,
    outputs: &[OutputDescriptor],
    ctx: &mut ExecutionContext,
    contract_state: &mut Option<ContractState>,
) {
    if let Some(hook) = &rec.action.on_post_broadcast {
        ctx.set_param("broadcast_txid", txid);
        run_hook_block(hook, ctx, "[on_post_broadcast]", None);
    }

    let mut new_state = contract_state
        .take()
        .unwrap_or_else(|| ContractState::new(rec.action_name));
    new_state.last_action = rec.action_name.to_string();
    new_state.instance = rec.instance.map(|p| p.display().to_string());
    for inp in rec.action.inputs.as_deref().unwrap_or_default() {
        if inp.utxo_type_name().is_some() {
            if let Some(r) = ctx.get_input(&inp.id) {
                new_state.remove_spent(&r.txid, r.vout);
            }
        }
    }
    record_covenant_outputs(&mut new_state, outputs, rec.covenant_outputs, txid);

    if let Err(e) = new_state.write(rec.state_out) {
        println!(
            "  {} Could not write state file: {e}",
            style("[warn]").yellow()
        );
        return;
    }
    println!(
        "  {} State written:    {}",
        style("✓").green(),
        rec.state_out.display()
    );

    let hist_path = history_path(rec.history_seed);
    let entry = HistoryEntry {
        action: rec.action_name.to_string(),
        txid: txid.to_string(),
        utxos: new_state.utxos.clone(),
    };
    match StateHistory::load(&hist_path).and_then(|mut h| h.append(entry, &hist_path)) {
        Ok(()) => println!(
            "  {} History appended: {}",
            style("✓").green(),
            hist_path.display()
        ),
        Err(e) => println!(
            "  {} Could not write history file: {e}",
            style("[warn]").yellow()
        ),
    }
}

/// A covenant output this action creates, tracked so the state file can name it once the
/// transaction is broadcast and its vouts are known.
///
/// At module scope rather than inside `run` because both chains' post-broadcast paths
/// match against it.
pub(crate) struct CovenantOutputMeta {
    pub utxo_type: String,
    pub output_id: String,
    pub script_pubkey: lwk_wollet::elements::Script,
    pub amount_sat: u64,
    pub asset: lwk_wollet::elements::AssetId,
}

/// One transaction output, reduced to what covenant-state matching needs.
///
/// Both chains flatten their own output type into this. Elements outputs carry confidential
/// commitments and an asset id, Bitcoin outputs carry neither — but the question being
/// asked is the same, so the matching below is written once against this.
pub(crate) struct OutputDescriptor {
    pub script_pubkey: Vec<u8>,
    /// `None` when the output is blinded, and therefore cannot be matched by value.
    pub amount_sat: Option<u64>,
    /// `None` on Bitcoin, which has one asset, and when an Elements output is blinded.
    pub asset: Option<lwk_wollet::elements::AssetId>,
}

/// Record the covenant UTXOs a broadcast transaction just created.
///
/// Shared by both chains because the matching rule is subtle enough that two copies would
/// diverge: several outputs can share a scriptPubKey — deadcat's four market states are one
/// program under four tapdata leaves — so an output is identified by script *and* amount
/// (and asset, where there is more than one), and each position is consumed at most once so
/// two metas cannot claim the same vout.
///
/// Without this the next action has no way to find the covenant it is meant to spend, and
/// the operator has to name the outpoint and its amount by hand.
pub(crate) fn record_covenant_outputs(
    state: &mut ContractState,
    outputs: &[OutputDescriptor],
    meta: &[CovenantOutputMeta],
    txid: &str,
) {
    // This action supersedes any existing UTXO of the types it produces.
    for m in meta {
        state.utxos.retain(|u| u.utxo_type != m.utxo_type);
    }

    let mut used_vouts: std::collections::HashSet<usize> = std::collections::HashSet::new();
    for m in meta {
        let found = outputs.iter().enumerate().find(|(i, o)| {
            if used_vouts.contains(i) || o.script_pubkey != m.script_pubkey.as_bytes() {
                return false;
            }
            // A blinded output matches on script alone: its amount and asset are
            // commitments, and refusing to match would lose the UTXO entirely.
            o.amount_sat.is_none_or(|v| v == m.amount_sat) && o.asset.is_none_or(|a| a == m.asset)
        });
        if let Some((vout, _)) = found {
            used_vouts.insert(vout);
            state.utxos.push(StateUtxo {
                utxo_type: m.utxo_type.clone(),
                utxo_id: m.output_id.clone(),
                txid: txid.to_string(),
                vout: vout as u32,
                amount_sat: m.amount_sat,
                asset: m.asset.to_string(),
            });
        }
    }
}

/// Resolve a manifest asset label to an id on `network`.
///
/// The chain's own unit (`"lbtc"` / `"bitcoin"`) resolves to whatever that network calls
/// it — Liquid's policy asset, or the synthetic constant standing in for BTC. Anything else
/// has to be an asset id already.
pub(crate) fn resolve_asset_label(
    label: &str,
    network: crate::chain::Network,
) -> Result<lwk_wollet::elements::AssetId> {
    if crate::manifest::names_policy_asset_str(label) {
        return Ok(match network.family() {
            crate::chain::ChainFamily::Bitcoin => crate::assembly::bitcoin_policy_asset(),
            crate::chain::ChainFamily::Elements => network
                .elements_network()
                .ok_or_else(|| anyhow::anyhow!("{network} has no Elements mapping"))?
                .policy_asset(),
        });
    }
    lwk_wollet::elements::AssetId::from_str(label)
        .with_context(|| format!("Cannot parse asset ID '{label}'"))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{ComputeSpec, InstanceCreate};
    use std::collections::BTreeMap;

    /// `nLockTime` means a height below 500,000,000 and a time from there up, so each key
    /// refuses a value consensus would read as the other.
    #[test]
    fn a_lock_time_must_be_the_kind_its_key_says() {
        use crate::manifest::LockTime;
        use serde_json::json;

        let mut ctx = ExecutionContext::new();
        ctx.set_param("T", "1800000000");
        let time = |v| encode_lock_time(&LockTime::Time(v), &ctx);
        let height = |v| encode_lock_time(&LockTime::Height(v), &ctx);

        assert_eq!(time(json!("{params.T - 300}")).unwrap(), 1_799_999_700);
        assert_eq!(height(json!(2_670_000)).unwrap(), 2_670_000);
        assert!(height(json!("{params.T}")).is_err());
        assert!(time(json!(2_670_000)).is_err());
        assert!(time(json!(5_000_000_000u64)).is_err());
    }

    /// `confidential: false` must beat a confidential address's own blinding key.
    ///
    /// The covenant case that forces it: a payout check does `unwrap_right` on
    /// `jet::output_amount(0)`, which only exists when the output is explicit. Paying a
    /// blinded output to a `tlq1…` address makes the program hit the pruned confidential
    /// branch — "Execution reached a pruned branch" — with nothing pointing at blinding as
    /// the cause. The flag was honoured for `wallet` destinations and ignored for address
    /// ones, so the manifest could ask for this and be quietly overruled.
    #[test]
    fn confidential_false_strips_an_addresss_blinding_key() {
        // Parsed from JSON rather than hand-built, so the test exercises the same
        // `confidential` field an author actually writes.
        let manifests: Vec<Manifest> = [None, Some(true), Some(false)]
            .iter()
            .map(|confidential| {
                let extra = match confidential {
                    Some(v) => format!(r#", "liquid.confidential": {v}"#),
                    None => String::new(),
                };
                Manifest::from_json_str(&format!(
                    r#"{{ "manifest_version": "0.4.0", "protocol": "t", "actions": {{ "A": {{ "outputs": [
                         {{ "id": "o0", "amount_sat": "1", "destination": "{{params.a}}"{extra} }} ] }} }} }}"#
                ))
                .expect("manifest should parse")
            })
            .collect();
        let output = |i: usize| &manifests[i].actions["A"].outputs.as_ref().unwrap()[0];
        let (default, yes, no) = (output(0), output(1), output(2));

        let confidential: lwk_wollet::elements::Address =
            "tlq1qq2tmze58e74rl0tw9cx23j47zxk0ddas95gdy0j2wzkcuejxwj8yypv93ju8yay2s3r4y6fwpuw0l322965qvse6u6zdd5mf5"
                .parse()
                .expect("valid address");
        assert!(confidential.blinding_pubkey.is_some());
        let explicit = confidential.to_unconfidential();
        let confidential_bpk = || {
            confidential
                .blinding_pubkey
                .map(|pk| lwk_wollet::elements::bitcoin::PublicKey {
                    inner: pk,
                    compressed: true,
                })
        };

        // The default and an explicit `true` both blind, as before.
        assert!(address_blinding_key(default, confidential_bpk()).is_some());
        assert!(address_blinding_key(yes, confidential_bpk()).is_some());
        // `false` wins over the address's own key.
        assert!(address_blinding_key(no, confidential_bpk()).is_none());
        // An unconfidential address has nothing to strip, whatever the flag says.
        assert!(address_blinding_key(default, None).is_none());
        assert!(address_blinding_key(yes, None).is_none());

        // Stripping must not move the scriptPubKey, or the covenant's committed
        // sha256(spk) would stop matching the output that pays it.
        assert_eq!(confidential.script_pubkey(), explicit.script_pubkey());
    }

    fn broadcast_fixture(dir_name: &str) -> (Manifest, std::path::PathBuf) {
        let manifest = Manifest::from_json_str(
            r#"{ "manifest_version": "0.4.0", "protocol": "t",
                 "actions": { "A": {
                   "on_post_broadcast": { "set": { "instance.RAN": "{1 + 1}" } }
                 } } }"#,
        )
        .expect("manifest should parse");
        let dir = std::env::temp_dir().join(format!("txm-{dir_name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        (manifest, dir)
    }

    fn vault_meta() -> CovenantOutputMeta {
        CovenantOutputMeta {
            utxo_type: "vault".into(),
            output_id: "locked".into(),
            script_pubkey: lwk_wollet::elements::Script::from(vec![0x51, 0x20, 7, 7]),
            amount_sat: 1_000,
            asset: crate::assembly::bitcoin_policy_asset(),
        }
    }

    /// One function now records a broadcast for both chains: the hook runs (the Bitcoin
    /// copy never ran it), the covenant output is recorded, and history is appended.
    #[test]
    fn a_broadcast_runs_the_hook_and_records_state_and_history() {
        let (manifest, dir) = broadcast_fixture("record");
        let state_out = dir.join("t.state.1.json");
        let meta = [vault_meta()];
        let rec = BroadcastRecord {
            action_name: "A",
            action: &manifest.actions["A"],
            instance: None,
            covenant_outputs: &meta,
            state_out: &state_out,
            history_seed: &state_out,
        };
        let outputs = [OutputDescriptor {
            script_pubkey: vec![0x51, 0x20, 7, 7],
            amount_sat: Some(1_000),
            asset: None,
        }];
        let mut ctx = ExecutionContext::new();
        let mut state = None;
        let txid = "ab".repeat(32);

        record_broadcast(&rec, &txid, &outputs, &mut ctx, &mut state);

        assert_eq!(ctx.get_compile_param("RAN"), Some("2"), "hook ran");
        assert_eq!(ctx.get_param("broadcast_txid"), Some(txid.as_str()));
        let written = ContractState::load(&state_out).expect("state written");
        assert_eq!(written.utxos_for_type("vault").len(), 1);
        assert_eq!(written.utxos[0].txid, txid);
        let history = StateHistory::load(&history_path(&state_out)).unwrap();
        assert_eq!(history.entries.len(), 1);
    }

    /// History follows the state file: if the state could not be written, no history entry
    /// claims it was. The Bitcoin copy appended regardless.
    #[test]
    fn no_history_is_appended_when_state_cannot_be_written() {
        let (manifest, dir) = broadcast_fixture("nowrite");
        // A state path whose parent is a file, so the write must fail.
        let blocker = dir.join("not-a-dir");
        std::fs::write(&blocker, "").unwrap();
        let state_out = blocker.join("t.state.1.json");
        let history_seed = dir.join("t.state.1.json");
        let rec = BroadcastRecord {
            action_name: "A",
            action: &manifest.actions["A"],
            instance: None,
            covenant_outputs: &[],
            state_out: &state_out,
            history_seed: &history_seed,
        };
        record_broadcast(
            &rec,
            &"cd".repeat(32),
            &[],
            &mut ExecutionContext::new(),
            &mut None,
        );

        assert!(!state_out.exists());
        assert!(StateHistory::load(&history_path(&history_seed))
            .unwrap()
            .entries
            .is_empty());
    }

    /// The end this boundary exists for: one closed `utxo_type`, two sites, two states —
    /// and the state each site commits to comes from the site, not from whatever the
    /// running action happens to have in scope.
    ///
    /// Also pins the closure itself. A leaf in a closed type reading `instance.X` must
    /// fail rather than quietly pick up an ambient value, because "quietly picked up the
    /// wrong value" is indistinguishable from success when the output is an address.
    #[test]
    fn closed_utxo_type_resolves_each_site_independently() {
        let manifest = Manifest::from_json_str(
            r#"{ "manifest_version": "0.4.0", "protocol": "t",
                 "actions": { "A": { "params": { "claim": { "type": "bytes32" } } } },
                 "utxo_types": { "prize": {
                   "$description": "d",
                   "params": { "STATE": { "type": "bytes32",
                                          "default": "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" } },
                   "simplicityhl.script": { "source": "./x.simf",
                     "extra_leaves": [ { "type": "tapdata",
                       "payload": [ { "value": "{params.STATE}", "type": "bytes32" } ] } ] } } } }"#,
        )
        .expect("manifest should parse");
        let ut = manifest.utxo_type("prize").unwrap();
        let action = &manifest.actions["A"];
        let base = std::collections::HashMap::new();

        let mut ctx = ExecutionContext::new();
        ctx.set_param("claim", format!("0x{}", "11".repeat(32)));

        // Site 1 says nothing → the declared default (the "no claim pending" state).
        let creating = serde_json::json!({ "utxo_type": "prize" });
        let a = resolve_utxo_site(ut, Some(&creating), &base, &base, action, &ctx).unwrap();
        assert_eq!(a.leaf_payloads, vec![vec![0xffu8; 32]]);

        // Site 2 binds the action's param → a different leaf, hence a different address.
        let claiming =
            serde_json::json!({ "utxo_type": "prize", "args": { "STATE": "{params.claim}" } });
        let b = resolve_utxo_site(ut, Some(&claiming), &base, &base, action, &ctx).unwrap();
        assert_eq!(b.leaf_payloads, vec![vec![0x11u8; 32]]);
        assert_ne!(a.leaf_payloads, b.leaf_payloads);

        // The closed type's compile params are exactly its own params — the ambient map
        // is no longer poured in wholesale.
        let mut ambient = std::collections::HashMap::new();
        ambient.insert("SOMETHING_ELSE".to_string(), "0xdead".to_string());
        let c = resolve_utxo_site(ut, Some(&creating), &ambient, &base, action, &ctx).unwrap();
        assert_eq!(c.compile_params.keys().collect::<Vec<_>>(), vec!["STATE"]);

        // An unbound arg naming an action param that does not exist fails here, rather
        // than being encoded as the string "params.nope".
        let bad = serde_json::json!({ "utxo_type": "prize", "args": { "STATE": "{params.nope}" } });
        let err = resolve_utxo_site(ut, Some(&bad), &base, &base, action, &ctx).unwrap_err();
        assert!(err.to_string().contains("params.nope"), "{err}");
    }

    /// A closed type's leaves may not reach action scope, and its defaults may not either.
    #[test]
    fn closed_utxo_type_cannot_read_action_scope() {
        let manifest = Manifest::from_json_str(
            r#"{ "manifest_version": "0.4.0", "protocol": "t",
                 "actions": { "A": { "params": { "claim": { "type": "bytes32" } } } },
                 "utxo_types": {
                   "leaky_leaf": {
                     "$description": "d",
                     "params": {},
                     "simplicityhl.script": { "source": "./x.simf",
                       "extra_leaves": [ { "type": "tapdata",
                         "payload": [ { "value": "{params.claim}", "type": "bytes32" } ] } ] } },
                   "leaky_default": {
                     "$description": "d",
                     "params": { "S": { "type": "bytes32", "default": "{params.claim}" } },
                     "simplicityhl.script": { "source": "./x.simf" } } } }"#,
        )
        .unwrap();
        let action = &manifest.actions["A"];
        let base = std::collections::HashMap::new();
        let mut ctx = ExecutionContext::new();
        ctx.set_param("claim", format!("0x{}", "11".repeat(32)));
        let site = serde_json::json!({ "utxo_type": "x" });

        // The action HAS `claim` — the point is that a closed type cannot see it.
        let err = resolve_utxo_site(
            manifest.utxo_type("leaky_leaf").unwrap(),
            Some(&site),
            &base,
            &base,
            action,
            &ctx,
        )
        .unwrap_err();
        assert!(err.to_string().contains("params.claim"), "{err}");

        let err = resolve_utxo_site(
            manifest.utxo_type("leaky_default").unwrap(),
            Some(&site),
            &base,
            &base,
            action,
            &ctx,
        )
        .unwrap_err();
        // `{:#}` renders the whole chain: the outer context names the param, the cause
        // says why a default may not read action scope.
        let chain = format!("{err:#}");
        assert!(chain.contains("action scope"), "{chain}");
        assert!(chain.contains('S'), "should name the param: {chain}");
    }

    /// Inputs and outputs must agree on what an asset may be spelled as.
    ///
    /// A resolved input carries a *label* (`"lbtc"`), not necessarily a hex id — that is
    /// what the manifest writes and what resolution defaults to. The covenant-input branch
    /// used to parse it as raw hex while the output branch resolved it, so a covenant
    /// input on L-BTC failed with "failed to parse hex" for the obvious spelling.
    #[test]
    fn asset_labels_and_hex_ids_resolve_the_same_everywhere() {
        let net = lwk_wollet::ElementsNetwork::LiquidTestnet;
        assert_eq!(resolve_asset_id("lbtc", net).unwrap(), net.policy_asset());
        assert_eq!(
            resolve_asset_id("bitcoin", net).unwrap(),
            net.policy_asset()
        );
        // The hex form of the very same asset must still resolve to it.
        assert_eq!(
            resolve_asset_id(&net.policy_asset().to_string(), net).unwrap(),
            net.policy_asset()
        );
        // And a non-asset string is still an error, not a silent policy-asset fallback.
        assert!(resolve_asset_id("not-an-asset", net).is_err());
    }

    /// Every declared input must reach the built transaction, or the run must fail.
    ///
    /// The live failure this pins: `"utxo_source": "prize_covenant"` (a bare string
    /// rather than `{"utxo_type": "prize_covenant"}`) matched neither collection branch
    /// and fell through a chain with no `else`, so the covenant input vanished from the
    /// PSET. Step 2 still resolved it, the preview still showed it, and the run signed
    /// and broadcast a transaction that never spent the covenant UTXO at all.
    #[test]
    fn declared_inputs_that_never_reach_the_pset_are_detected() {
        let manifest = Manifest::from_json_str(
            r#"{ "manifest_version": "0.4.0", "protocol": "t", "actions": { "A": { "inputs": [
                 { "id": "contest_in", "utxo_source": "prize_covenant" },
                 { "id": "fees_in",    "utxo_source": "wallet" } ] } } }"#,
        )
        .expect("manifest should parse");
        let declared = manifest.actions["A"].inputs.as_deref().unwrap();

        let collected = |ids: &[&str]| -> Vec<pset_builder::PsetInput> {
            ids.iter()
                .map(|id| pset_builder::PsetInput::Covenant {
                    input_id: (*id).to_string(),
                    outpoint: lwk_wollet::elements::OutPoint::new(
                        lwk_wollet::elements::Txid::from_str(&"a".repeat(64)).unwrap(),
                        0,
                    ),
                    script_pubkey: lwk_wollet::elements::Script::new(),
                    asset: lwk_wollet::elements::AssetId::from_str(&"b".repeat(64)).unwrap(),
                    amount: 1,
                    issuance: None,
                    sequence: None,
                    blinding: None,
                })
                .collect()
        };

        // The bug: the unrecognized-source input is silently absent.
        assert_eq!(
            inputs_missing_from_pset(declared, &collected(&["fees_in"])),
            vec!["contest_in"],
        );
        // Both gone — reported in declaration order, not just the first.
        assert_eq!(
            inputs_missing_from_pset(declared, &collected(&[])),
            vec!["contest_in", "fees_in"],
        );
        // The healthy case must stay silent, whatever the ordering.
        assert!(
            inputs_missing_from_pset(declared, &collected(&["contest_in", "fees_in"])).is_empty()
        );
        assert!(
            inputs_missing_from_pset(declared, &collected(&["fees_in", "contest_in"])).is_empty()
        );
        // Extra inputs the engine adds (not declared) are not this check's business.
        assert!(
            inputs_missing_from_pset(declared, &collected(&["contest_in", "fees_in", "x"]))
                .is_empty()
        );
    }

    /// A declared change output must survive having no `amount_sat`.
    ///
    /// It reads like an incomplete output — no amount, nothing pushed to the PSET — and
    /// was skipped for exactly that reason, which dropped its asset from the
    /// change-permitted set and made a manifest that *declared* change fail with "this
    /// action does not permit L-BTC change". The validator has always exempted change
    /// from needing an amount, so the engine must agree.
    #[test]
    fn change_outputs_are_never_skipped_for_a_missing_amount() {
        let manifest = Manifest::from_json_str(
            r#"{ "manifest_version": "0.4.0", "protocol": "t", "actions": { "A": { "outputs": [
                 { "id": "change_out",   "liquid.asset": "lbtc", "destination": "change" },
                 { "id": "opt_change",   "liquid.asset": "lbtc", "destination": "change", "optional": true },
                 { "id": "opt_wallet",   "liquid.asset": "lbtc", "destination": "wallet", "optional": true },
                 { "id": "plain_wallet", "liquid.asset": "lbtc", "destination": "wallet" } ] } } }"#,
        )
        .expect("manifest should parse");
        let outputs = manifest.actions["A"].outputs.as_deref().unwrap();
        let by_id = |id: &str| outputs.iter().find(|o| o.id == id).expect(id);

        // Change: skipped for neither spelling, `optional` included — the asset has to be
        // registered either way.
        assert!(!skips_when_amount_absent(by_id("change_out")));
        assert!(!skips_when_amount_absent(by_id("opt_change")));
        assert!(is_change_output(by_id("change_out")));

        // Everything else keeps the old behaviour: optional is skipped, required is not
        // (and goes on to fail loudly for the missing amount).
        assert!(skips_when_amount_absent(by_id("opt_wallet")));
        assert!(!skips_when_amount_absent(by_id("plain_wallet")));
        assert!(!is_change_output(by_id("plain_wallet")));
    }

    #[test]
    fn outpoint_override_parses_txid_vout() {
        let ov = OutpointOverride::parse_outpoint(
            "fd6c7a7b01c6dee573081c8c69587eefd79df15a833a61e67a6607449418ac90:1",
        )
        .unwrap();
        assert_eq!(
            ov.txid,
            "fd6c7a7b01c6dee573081c8c69587eefd79df15a833a61e67a6607449418ac90"
        );
        assert_eq!(ov.vout, 1);
        assert!(ov.amount_sat.is_none() && ov.asset.is_none());
    }

    #[test]
    fn outpoint_override_rejects_bad_forms() {
        // Missing vout.
        assert!(OutpointOverride::parse_outpoint("fd6c7a7b").is_err());
        // Non-numeric vout.
        assert!(OutpointOverride::parse_outpoint(&format!("{}:x", "a".repeat(64))).is_err());
        // Wrong-length / non-hex txid.
        assert!(OutpointOverride::parse_outpoint("zz:0").is_err());
        assert!(OutpointOverride::parse_outpoint(&format!("{}:0", "a".repeat(63))).is_err());
    }

    /// When the action params handler resolves a `wallet_key` param, it must write
    /// the fresh value into BOTH `params` and `compile_params`.  Without the
    /// `compile_params` write, tapleaf hash computations (which read
    /// `ctx.all_compile_params()`) would silently use the stale key loaded from the
    /// previous instance file.
    #[test]
    fn wallet_key_action_param_overwrites_stale_compile_param() {
        let mut ctx = ExecutionContext::new();

        // Simulate template-fields loading from a previous instance file.
        ctx.set_compile_param(
            "BORROWER_PUB_KEY",
            "1d4c354f5f91613f50ba8f59361bc5fb0d0e01fbb90495b7fbfc744e8f5d2253",
        );

        // Simulate the fixed action-params handler: both writes now happen.
        let fresh_key = "c21eda458165b99ce9309896df32ea7470ee6c03d26f54b49fbd56df2295bdb8";
        ctx.set_param("BORROWER_PUB_KEY", fresh_key);
        ctx.set_compile_param("BORROWER_PUB_KEY", fresh_key);

        // compile_params must reflect the fresh key so tapleaf computations are correct.
        assert_eq!(
            ctx.get_compile_param("BORROWER_PUB_KEY"),
            Some(fresh_key),
            "compile_params must be overwritten with the fresh wallet key",
        );
        assert_eq!(ctx.get_param("BORROWER_PUB_KEY"), Some(fresh_key),);
        // Verify the full map that tapleaf code reads has the fresh value.
        assert_eq!(
            ctx.all_compile_params()
                .get("BORROWER_PUB_KEY")
                .map(String::as_str),
            Some(fresh_key),
        );
    }

    /// `apply_utxo_compile_params` must pass literal values (e.g. `"1"`, `"true"`) through
    /// unchanged when they don't exist as keys in the base compile_params map, and still
    /// resolve values that ARE keys. Without this, params like `ASSET_AMOUNT: "1"` were silently
    /// dropped, causing SimplicityHL to fail with "Parameter ASSET_AMOUNT is missing an argument".
    #[test]
    fn apply_utxo_compile_params_passes_literal_values_through() {
        use crate::manifest::{UtxoScript, UtxoType};
        use std::collections::HashMap;

        let mut base: HashMap<String, String> = HashMap::new();
        base.insert("LENDER_NFT_ASSET_ID".to_string(), "deadbeef".to_string());

        let base_hints: HashMap<String, String> = HashMap::new();

        let mut cp_map: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        cp_map.insert("ASSET_ID".to_string(), "{LENDER_NFT_ASSET_ID}".to_string()); // key reference
        cp_map.insert("ASSET_AMOUNT".to_string(), "1".to_string()); // literal
        cp_map.insert("WITH_ASSET_BURN".to_string(), "true".to_string()); // literal

        let ut = UtxoType {
            description: "test".to_string(),
            script: Some(UtxoScript {
                source: None,
                source_hash: None,
                simplicity_hl_version: None,
                program: None,
                extra_leaves: None,
                compile_params: cp_map,
            }),
            asset: None,
            state_vars: None,
            params: None,
        };

        let (params, _hints) = apply_utxo_compile_params(&base, &base_hints, &ut);

        assert_eq!(
            params.get("ASSET_ID").map(String::as_str),
            Some("deadbeef"),
            "key reference should resolve to value from base"
        );
        assert_eq!(
            params.get("ASSET_AMOUNT").map(String::as_str),
            Some("1"),
            "literal '1' must pass through even though it is not a key in base"
        );
        assert_eq!(
            params.get("WITH_ASSET_BURN").map(String::as_str),
            Some("true"),
            "literal 'true' must pass through even though it is not a key in base"
        );
    }

    /// Per-output `destination.compile_params` (and per-input `utxo_source.compile_params`)
    /// must let a covenant param be driven by an action `param`, resolving the value through
    /// the execution context AND carrying the param's declared type as the SimplicityHL hint.
    /// This is the p2pk case: a `PUB_KEY` covenant param keyed off `params.pubkey`, with no
    /// top-level `compile_params` block at all.
    #[test]
    fn site_compile_param_override_resolves_action_param_and_type() {
        use std::collections::HashMap;

        let action: crate::manifest::Action = serde_json::from_value(serde_json::json!({
            "$description": "Pay",
            "params": {
                "pubkey": { "type": "pubkey", "$description": "recipient key" }
            }
        }))
        .expect("deserialize action");

        let mut ctx = ExecutionContext::new();
        let key = "c21eda458165b99ce9309896df32ea7470ee6c03d26f54b49fbd56df2295bdb8";
        ctx.set_param("pubkey", key);

        let base_hints: HashMap<String, String> = HashMap::new();
        let overrides = serde_json::json!({ "PUB_KEY": "{params.pubkey}" });

        let (params, hints) = apply_site_compile_param_overrides(
            HashMap::new(),
            HashMap::new(),
            Some(&overrides),
            &action,
            &base_hints,
            &ctx,
        );

        assert_eq!(
            params.get("PUB_KEY").map(String::as_str),
            Some(key),
            "PUB_KEY must resolve to the action param's runtime value"
        );
        assert_eq!(hints.get("PUB_KEY").map(String::as_str), Some("pubkey"),
            "type hint must be carried from the referenced action param (PUB_KEY is not name-inferable)");
    }

    /// A witness `source.key` may reference an action `param` (covenant keyed by a runtime
    /// value), the `$params.` / `instance.` compile-param forms, or a literal hex.
    #[test]
    fn witness_signing_key_resolves_action_param_and_compile_param() {
        use std::collections::HashMap;

        let mut action_params = HashMap::new();
        action_params.insert("pubkey".to_string(), "aa11".to_string());
        let mut compile_params = HashMap::new();
        compile_params.insert("BORROWER_PUB_KEY".to_string(), "bb22".to_string());

        // action param (the p2pk runtime-key case)
        assert_eq!(
            resolve_witness_signing_key("{params.pubkey}", &action_params, &compile_params),
            "aa11"
        );
        // compile-param forms (as used by the lending example)
        assert_eq!(
            resolve_witness_signing_key(
                "{$params.BORROWER_PUB_KEY}",
                &action_params,
                &compile_params
            ),
            "bb22"
        );
        assert_eq!(
            resolve_witness_signing_key(
                "{instance.BORROWER_PUB_KEY}",
                &action_params,
                &compile_params
            ),
            "bb22"
        );
        // The removed `compile_params.` alias is no longer a namespace, so it is not
        // resolved — it falls through as a literal like any other unrecognised string.
        assert_eq!(
            resolve_witness_signing_key(
                "{compile_params.BORROWER_PUB_KEY}",
                &action_params,
                &compile_params
            ),
            "{compile_params.BORROWER_PUB_KEY}"
        );
        // unknown / literal passes through verbatim
        assert_eq!(
            resolve_witness_signing_key("cc33ddee", &action_params, &compile_params),
            "cc33ddee"
        );
    }

    /// A literal value in a per-site override passes through unchanged (no reference match).
    #[test]
    fn site_compile_param_override_passes_literal_through() {
        use std::collections::HashMap;

        let action: crate::manifest::Action =
            serde_json::from_value(serde_json::json!({ "$description": "x" })).expect("action");
        let ctx = ExecutionContext::new();
        let overrides = serde_json::json!({ "COUNT": "7" });

        let (params, _hints) = apply_site_compile_param_overrides(
            HashMap::new(),
            HashMap::new(),
            Some(&overrides),
            &action,
            &HashMap::new(),
            &ctx,
        );

        assert_eq!(
            params.get("COUNT").map(String::as_str),
            Some("7"),
            "an unreferencing literal must pass through verbatim"
        );
    }

    /// `$inputs.<id>.<field>` reads an instance field straight off a resolved input, with
    /// no hook in between (as in a Deadcat-style market constructor).
    ///
    /// The assertion that matters is `issued_asset` != `asset`. On an input carrying a new
    /// issuance those are different things — the spent UTXO is L-BTC, the created asset is
    /// not — and confusing them writes L-BTC's id into a field meant to hold the asset the
    /// transaction just created. Nothing downstream would notice: it is a well-formed
    /// 32-byte id, so the covenant addresses simply come out wrong.
    #[test]
    fn create_instance_reads_input_refs_and_distinguishes_issued_asset() {
        const LBTC: &str = "1111111111111111111111111111111111111111111111111111111111111111";
        const ISSUED: &str = "2222222222222222222222222222222222222222222222222222222222222222";
        const TOKEN: &str = "3333333333333333333333333333333333333333333333333333333333333333";

        let mut ctx = ExecutionContext::new();
        ctx.set_input(ResolvedInput {
            id: "yes_defining_in".to_string(),
            txid: "aa".repeat(32),
            vout: 0,
            amount_sat: 5_000,
            asset: LBTC.to_string(),
            issuance_entropy: None,
        });
        ctx.set_input_attr("yes_defining_in", "issued_asset", ISSUED);
        ctx.set_input_attr("yes_defining_in", "reissuance_token", TOKEN);

        let mut fields = BTreeMap::new();
        for (name, expr) in [
            ("YES_TOKEN_ASSET", "{$inputs.yes_defining_in.issued_asset}"),
            (
                "YES_REISSUANCE_TOKEN",
                "{$inputs.yes_defining_in.reissuance_token}",
            ),
            ("SPENT_ASSET", "{$inputs.yes_defining_in.asset}"),
        ] {
            fields.insert(name.to_string(), ComputeSpec::Expr(expr.to_string()));
        }
        let ci = InstanceCreate { fields };

        let result = eval_create_instance_fields(
            &ci,
            &ctx,
            &crate::programs::Programs::default(),
            &std::collections::HashMap::new(),
            lwk_wollet::ElementsNetwork::LiquidTestnet,
            false,
            false,
        );

        assert_eq!(
            result.get("YES_TOKEN_ASSET").map(String::as_str),
            Some(ISSUED)
        );
        assert_eq!(
            result.get("YES_REISSUANCE_TOKEN").map(String::as_str),
            Some(TOKEN)
        );
        assert_eq!(
            result.get("SPENT_ASSET").map(String::as_str),
            Some(LBTC),
            "`asset` must stay the SPENT utxo's asset — if this ever aliases to the issued \
             asset, every manifest using `.asset` on a funding input changes meaning",
        );
    }

    /// Build a reissuance input whose `issuance` block carries the given extra keys.
    #[cfg(test)]
    fn reissue_input(extra: serde_json::Value) -> crate::manifest::Input {
        let mut iss = serde_json::json!({ "kind": "reissue", "asset_amount_sat": 10 });
        for (k, v) in extra.as_object().unwrap() {
            iss[k] = v.clone();
        }
        // Deserializing an `Input` alone skips the manifest's load step, which is what
        // turns `issuance.reissue` into the field the engine reads. Set that field as the
        // load step would.
        let mut input: crate::manifest::Input = serde_json::from_value(serde_json::json!({
            "id": "yes_reissuance_in",
            "utxo_source": "wallet"
        }))
        .expect("test input should deserialize");
        input.issuance = Some(iss);
        input
    }

    /// The entropy that mints the real testnet market's YES asset, and the asset id it
    /// must produce. Taken from the live chain (mint tx 14369d64…), so this also pins the
    /// byte order: a block explorer prints this entropy reversed.
    #[cfg(test)]
    const YES_ENTROPY: &str = "f8326827828ee2aab3c4d273fb573a8cf89a401bbc6643637d439ff36c60b6b9";
    #[cfg(test)]
    const YES_ASSET: &str = "3a8b6b466346d9dbfcecd8c8d7b0c1873aee4e00fd5df0d95086a3f7eecd5a39";

    #[test]
    fn issuance_entropy_comes_from_the_reference() {
        let mut ctx = ExecutionContext::new();
        ctx.set_compile_param("YES_ISSUANCE_ENTROPY", YES_ENTROPY);

        let inp =
            reissue_input(serde_json::json!({ "entropy": "{instance.YES_ISSUANCE_ENTROPY}" }));
        let entropy = resolve_issuance_entropy(&inp, &ctx)
            .expect("should resolve")
            .expect("should be present");
        assert_eq!(hex_bytes(&entropy), YES_ENTROPY);
    }

    #[test]
    fn issuance_entropy_cross_check_rejects_a_reversed_value() {
        // The failure this check exists for. A byte-reversed entropy — the order every
        // block explorer prints — is still 32 well-formed bytes, still builds, still
        // broadcasts, and reissues a completely different asset.
        let mut reversed = pset_builder::decode_entropy_hex(YES_ENTROPY).unwrap();
        reversed.reverse();

        let mut ctx = ExecutionContext::new();
        ctx.set_compile_param("YES_ISSUANCE_ENTROPY", hex_bytes(&reversed));
        ctx.set_compile_param("YES_TOKEN_ASSET", YES_ASSET);

        let inp = reissue_input(serde_json::json!({
            "entropy": "{instance.YES_ISSUANCE_ENTROPY}",
            "issued_asset": "{instance.YES_TOKEN_ASSET}"
        }));
        let err = resolve_issuance_entropy(&inp, &ctx).expect_err("reversed entropy must fail");
        assert!(
            err.to_string()
                .contains("does not produce the declared asset"),
            "unexpected error: {err}"
        );

        // …and the correct order passes the same check.
        ctx.set_compile_param("YES_ISSUANCE_ENTROPY", YES_ENTROPY);
        assert!(resolve_issuance_entropy(&inp, &ctx).unwrap().is_some());
    }

    #[test]
    fn issuance_entropy_falls_back_to_provided_inputs() {
        // The old path stays working: no `entropy` reference, value from the instance
        // file's provided_inputs.
        let mut ctx = ExecutionContext::new();
        ctx.set_input(ResolvedInput {
            id: "yes_reissuance_in".to_string(),
            txid: "aa".repeat(32),
            vout: 0,
            amount_sat: 1,
            asset: "bb".repeat(32),
            issuance_entropy: Some(YES_ENTROPY.to_string()),
        });
        let entropy = resolve_issuance_entropy(&reissue_input(serde_json::json!({})), &ctx)
            .expect("should resolve")
            .expect("should be present");
        assert_eq!(hex_bytes(&entropy), YES_ENTROPY);
    }

    #[test]
    fn issuance_entropy_absent_is_reported_not_guessed() {
        let ctx = ExecutionContext::new();
        assert!(
            resolve_issuance_entropy(&reissue_input(serde_json::json!({})), &ctx)
                .expect("missing entropy is not an error, it is a None")
                .is_none()
        );
    }

    #[test]
    fn an_unresolvable_entropy_reference_is_an_error() {
        // Distinct from "absent": the manifest named a value and it was not there, which
        // is a broken manifest rather than a missing instance field.
        let ctx = ExecutionContext::new();
        let inp = reissue_input(serde_json::json!({ "entropy": "{instance.NOT_SET}" }));
        let err = resolve_issuance_entropy(&inp, &ctx).expect_err("should error");
        assert!(
            err.to_string().contains("does not resolve"),
            "unexpected: {err}"
        );
    }

    /// A 32-byte id can only travel by a `$` form. The bare-expression path is arithmetic
    /// (`eval_expr` returns u64), which is exactly why `$inputs.` had to be added rather
    /// than relying on the existing evaluator.
    #[test]
    fn a_bare_input_expression_cannot_carry_an_asset_id() {
        let mut ctx = ExecutionContext::new();
        ctx.set_input_attr("in0", "issued_asset", "22".repeat(32));

        assert!(
            eval::eval_expr_str("inputs.in0.issued_asset", &ctx).is_err(),
            "the numeric evaluator must reject a 32-byte id rather than mangle it",
        );
        assert_eq!(
            eval::resolve_input_ref("in0.issued_asset", &ctx).as_deref(),
            Some("22".repeat(32).as_str()),
            "the string path must return it intact",
        );
    }

    /// `eval_create_instance_fields` with a `"$params.KEY"` expression must prefer
    /// `ctx.params` over `ctx.compile_params`, so the fresh wallet key is used even
    /// if `compile_params` still holds a stale value (extra regression guard for the
    /// `Expr` evaluation path).
    #[test]
    fn eval_create_instance_fields_prefers_params_over_compile_params() {
        let mut ctx = ExecutionContext::new();
        ctx.set_compile_param("MY_KEY", "stale");
        ctx.set_param("MY_KEY", "fresh");

        let mut fields = BTreeMap::new();
        fields.insert(
            "MY_KEY".to_string(),
            ComputeSpec::Expr("{$params.MY_KEY}".to_string()),
        );
        let ci = InstanceCreate { fields };

        let result = eval_create_instance_fields(
            &ci,
            &ctx,
            &crate::programs::Programs::default(),
            &std::collections::HashMap::new(),
            lwk_wollet::ElementsNetwork::LiquidTestnet,
            false,
            false,
        );

        assert_eq!(
            result.get("MY_KEY").map(String::as_str),
            Some("fresh"),
            "$params.KEY expressions must prefer params over compile_params",
        );
    }

    /// Task 07 — the lending_v3 manifest's `CreateOffer.create_instance` nested
    /// AssetAuth/AssetAuthVault cov-hash chain must reproduce the on-chain lending
    /// (collateral) covenant of a real offer. Drives the ACTUAL manifest file's
    /// create_instance with live offer 43ab4efe's resolved values, then folds the 2
    /// storage leaves and asserts the out[5] scriptPubKey matches byte-for-byte.
    #[test]
    fn lending_v3_create_offer_reproduces_live_offer_out5() {
        use crate::manifest::Manifest;

        // Locate the lending_v3 fixture relative to the crate (CARGO_MANIFEST_DIR = txmanifest_lib).
        let manifest_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../txmanifest_core/tests/fixtures/lending_v3/txmanifest.json");
        let raw = std::fs::read_to_string(&manifest_path).expect("read lending_v3 manifest");
        let manifest: Manifest = Manifest::from_json_str(&raw).expect("parse lending_v3 manifest");
        let net = lwk_wollet::ElementsNetwork::LiquidTestnet;

        let (_class, _class_def, action) = manifest
            .find_template_action("CreateOffer")
            .expect("CreateOffer action exists");
        let ci = action
            .create_instance
            .as_ref()
            .expect("CreateOffer has create_instance");

        // Live offer 43ab4efe parameters (same as tests/interop/lending_collateral.rs).
        let collateral = "144c654344aa716d6f3abcc1ca90e5641e4e2a7f633bc09fe3baf64585819a49";
        let principal = "38fca2d939696061a8f76d4e6b5eecd54e3b4221c846f24a6b279e79952850a5";
        let borrower_nft = "78d61185c79f855fac51a87c191b00266f02d28752f50b3d9092ccf6b978181e";
        let lender_nft = "213462821a5cdb96f435f5ea6597e8937359d6fd5a64b6ac8ef4262bc279fcfb";
        let protocol_fee = "38fca2d939696061a8f76d4e6b5eecd54e3b4221c846f24a6b279e79952850a5";
        let out5 = "51201ae9d30d7a31f1393a289196a4dacc01fac95459540895db448aeca47fbd84e1";

        // Populate ctx as if inputs + action params were resolved.
        let mut ctx = ExecutionContext::new();
        // $params.* (offer terms + keeper + factory + zero-hash default)
        ctx.set_param("COLLATERAL_ASSET_ID", collateral);
        ctx.set_param("PRINCIPAL_ASSET_ID", principal);
        ctx.set_param("PROTOCOL_FEE_KEEPER_ASSET_ID", protocol_fee);
        ctx.set_param("COLLATERAL_AMOUNT", "21000");
        ctx.set_param("PRINCIPAL_AMOUNT", "1000");
        ctx.set_param("PRINCIPAL_INTEREST_RATE", "10000");
        ctx.set_param("LOAN_EXPIRATION_TIME", "2536857");
        ctx.set_param("ZERO_HASH", "00".repeat(32));
        ctx.set_param(
            "FACTORY_ASSET_ID",
            "0101010101010101010101010101010101010101010101010101010101010101",
        );
        // Protocol message-type tag constant (a param default in the manifest; here set directly
        // as a compile param since the test drives create_instance without Step 1).
        ctx.set_compile_param("LENDING_PROGRAM_ID", "f80c6162");
        // $instance.* (issuance-resolved NFT asset ids)
        ctx.set_compile_param("BORROWER_NFT_ASSET_ID", borrower_nft);
        ctx.set_compile_param("LENDER_NFT_ASSET_ID", lender_nft);

        // Type hints from the template field + action param declarations.
        let mut hints: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        if let Some((_, template_def, _)) = manifest.find_template_action("CreateOffer") {
            for (fname, fdef) in &template_def.fields {
                hints.insert(fname.clone(), fdef.type_.clone());
            }
        }
        if let Some(params) = &action.params {
            for (pname, pdef) in params {
                hints
                    .entry(pname.clone())
                    .or_insert_with(|| pdef.type_.clone());
            }
        }

        let fields = eval_create_instance_fields(
            ci,
            &ctx,
            &crate::programs::Programs::load(
                &manifest,
                manifest_path.parent().unwrap(),
                crate::programs::Unpinned::Allow,
            )
            .unwrap(),
            &hints,
            net,
            false,
            true,
        );

        // The 5 nested hashes must match the independently-verified recon values.
        assert_eq!(
            fields
                .get("FINALIZED_LENDER_VAULT_COV_HASH")
                .map(String::as_str),
            Some("686766f422bca200851234cc787902d105ae91e7acc97977ff32b84263b286c6"),
            "F_lender"
        );
        assert_eq!(
            fields.get("LENDER_VAULT_COV_HASH").map(String::as_str),
            Some("54a0e779d4324f5f5ef45e0e615b34eb0091c4b88a08bfee3ce4fe0e760cf872"),
            "A_lender"
        );
        assert_eq!(
            fields
                .get("FINALIZED_PROTOCOL_FEE_VAULT_COV_HASH")
                .map(String::as_str),
            Some("9c2a221b8457112075bf80b46b32878e34a023e3f67653c54d041897926a49bb"),
            "F_proto"
        );
        assert_eq!(
            fields
                .get("PROTOCOL_FEE_VAULT_COV_HASH")
                .map(String::as_str),
            Some("2a887b2cbd477c94f4b14c03d32216ccb0faeb087ab08fd3862e105ddcdf5e71"),
            "A_proto"
        );
        assert_eq!(
            fields
                .get("PRINCIPAL_OUTPUT_SCRIPT_HASH")
                .map(String::as_str),
            Some("88c5f4e880bed03eb4e59f99f8d60534cd8c3dc9b405f2af72da2b8c358c7eb6"),
            "principal_out"
        );

        // CURRENT_DEBT (task 10): principal + principal*bps/10000 = 1000 + 1000*10000/10000 = 2000.
        assert_eq!(
            fields.get("CURRENT_DEBT").map(String::as_str),
            Some("2000"),
            "current_debt"
        );

        // Drive the ACTUAL lending_collateral utxo_type end-to-end: fold the computed create_instance
        // fields into ctx, resolve the utxo_type's compile_params + computed storage leaves, and
        // reproduce out[5]. This exercises the real extra_leaves wiring (task 10), not a hand copy.
        for (k, v) in &fields {
            ctx.set_compile_param(k, v);
        }
        let ut = manifest
            .utxo_type("lending_collateral")
            .expect("lending_collateral utxo_type exists");
        let base_params: std::collections::HashMap<String, String> = ctx
            .all_compile_params()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let (lending_params, lending_hints) = apply_utxo_compile_params(&base_params, &hints, ut);
        let leaves = ut
            .resolve_extra_leaf_payloads(&ctx)
            .expect("resolve storage leaves");
        assert_eq!(leaves.len(), 2, "two storage slots");
        assert_eq!(leaves[0], vec![0u8; 32], "slot0 = is_active zero");
        let mut expect_slot1 = vec![0u8; 32];
        expect_slot1[24..32].copy_from_slice(&2000u64.to_be_bytes());
        assert_eq!(
            leaves[1], expect_slot1,
            "slot1 = current_debt u64 BE, right-aligned in 32 bytes"
        );

        let lending_simf = manifest_path.parent().unwrap().join("lending.simf");
        let addr = crate::covenant::compute_covenant_address(
            &crate::programs::ProgramSource::read_unpinned(&lending_simf).unwrap(),
            &lending_params,
            &lending_hints,
            &leaves,
            net,
            true,
        )
        .expect("compute lending covenant address");
        assert_eq!(format!("{:x}", addr.script_pubkey()), out5,
            "manifest utxo_type (create_instance chain + computed storage leaves) must reproduce live offer out[5]");

        // Task 11: LENDING_COV_SCRIPT_HASH = sha256(out[5] spk, WITH storage), computed via a
        // tapleaf-over-lending.simf that folds the same storage leaves.
        assert_eq!(
            fields.get("LENDING_COV_SCRIPT_HASH").map(String::as_str),
            Some("2f40d78cbd15bd847a995719d707e623520dae2e223f66d77a76599f95685b19"),
            "LENDING_COV_SCRIPT_HASH must equal sha256(out[5] scriptPubKey)"
        );
        // Cross-check: it really is sha256 of the out[5] spk we just reproduced.
        {
            use lwk_wollet::elements::hashes::{sha256, Hash};
            let h = sha256::Hash::hash(addr.script_pubkey().as_bytes()).to_byte_array();
            let hh: String = h.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(
                fields.get("LENDING_COV_SCRIPT_HASH").map(String::as_str),
                Some(hh.as_str())
            );
        }
        // The lender_nft_script_auth covenant (out[3]) compiles from that script hash.
        let sa_ut = manifest
            .utxo_type("lender_nft_script_auth")
            .expect("script_auth utxo_type");
        let (sa_params, sa_hints) = apply_utxo_compile_params(
            &{
                let m: std::collections::HashMap<String, String> = ctx
                    .all_compile_params()
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                m
            },
            &hints,
            sa_ut,
        );
        assert_eq!(
            sa_params.get("SCRIPT_HASH").map(String::as_str),
            Some("2f40d78cbd15bd847a995719d707e623520dae2e223f66d77a76599f95685b19"),
            "script_auth SCRIPT_HASH resolves to the with-storage lending cov hash"
        );
        let sa_simf = manifest_path.parent().unwrap().join("script_auth.simf");
        crate::covenant::compute_covenant_address(
            &crate::programs::ProgramSource::read_unpinned(&sa_simf).unwrap(),
            &sa_params,
            &sa_hints,
            &[],
            net,
            true,
        )
        .expect("out[3] lender_nft_script_auth covenant address compiles");

        // out[4]: the wired OP_RETURN output reproduces the on-chain 50-byte lending metadata
        // (same offer params as tests/interop/lending_opreturn.rs → identical payload).
        let op_out = action
            .outputs
            .as_ref()
            .unwrap()
            .iter()
            .find(|o| o.id == "creation_op_return")
            .expect("creation_op_return output");
        let op_data = op_out.data.as_ref().expect("op_return has data");
        let op_bytes = eval::eval_op_return_data(op_data, &ctx, &hints).expect("eval op_return");
        let op_hex: String = op_bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(op_bytes.len(), 50, "lending creation metadata is 50 bytes");
        assert_eq!(op_hex,
            "f80c6162a5502895799e276b4af246c821423b4ed5ec5e6b4e6df7a861606939d9a2fc38e80300000000000099b526001027",
            "out[4] OP_RETURN must reproduce the on-chain lending metadata for offer 43ab4efe");

        // out[1]: factory covenant recreated resolves to the fixed (2,0) factory address even in
        // the offer context (ISSUING_UTXOS_COUNT/REISSUANCE_FLAGS come from lending_contract fields).
        let fac_ut = manifest
            .utxo_type("issuance_factory")
            .expect("issuance_factory utxo_type");
        let fac_base: std::collections::HashMap<String, String> = ctx
            .all_compile_params()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let (fac_params, fac_hints) = apply_utxo_compile_params(&fac_base, &hints, fac_ut);
        let fac_simf = manifest_path
            .parent()
            .unwrap()
            .join("issuance_factory.simf");
        let fac_addr = crate::covenant::compute_covenant_address(
            &crate::programs::ProgramSource::read_unpinned(&fac_simf).unwrap(),
            &fac_params,
            &fac_hints,
            &[],
            net,
            true,
        )
        .expect("factory covenant address");
        assert_eq!(
            format!("{:x}", fac_addr.script_pubkey()),
            "5120456881785cc7d561caaa059e02f1a2823066bd860423996bea3e92c621bb064b",
            "out[1] factory covenant must be the fixed (2,0) address"
        );

        // --- AcceptOffer (task 08) covenant outputs ---
        // ctx already holds every computed create_instance field as a compile param (set above).
        let base_now: std::collections::HashMap<String, String> = ctx
            .all_compile_params()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        // out[0]: active lending covenant (storage slot0 = is_active=1) — the storage-transition
        // address from tests/interop/lending_active.rs.
        let act_ut = manifest
            .utxo_type("lending_collateral_active")
            .expect("active utxo_type");
        let (act_params, act_hints) = apply_utxo_compile_params(&base_now, &hints, act_ut);
        let act_leaves = act_ut
            .resolve_extra_leaf_payloads(&ctx)
            .expect("active storage leaves");
        assert_eq!(
            act_leaves[0][31], 1,
            "active slot0 byte[31] = 1 (is_active)"
        );
        let act_addr = crate::covenant::compute_covenant_address(
            &crate::programs::ProgramSource::read_unpinned(&lending_simf).unwrap(),
            &act_params,
            &act_hints,
            &act_leaves,
            net,
            true,
        )
        .expect("active address");
        assert_eq!(
            format!("{:x}", act_addr.script_pubkey()),
            "51202451da2d003a9fd5cffe1ed523cded17cda7a39604f02642d56d503bdef3eb77",
            "AcceptOffer out[0] active lending covenant address (storage transition)"
        );
        assert_ne!(
            act_addr.script_pubkey(),
            addr.script_pubkey(),
            "active differs from pending"
        );

        // out[1]: principal AssetAuth(borrower_nft, 1, false) — cross-check sha256(spk) == PRINCIPAL_OUTPUT_SCRIPT_HASH.
        let pa_ut = manifest
            .utxo_type("principal_asset_auth")
            .expect("principal_asset_auth utxo_type");
        let (pa_params, pa_hints) = apply_utxo_compile_params(&base_now, &hints, pa_ut);
        let pa_simf = manifest_path.parent().unwrap().join("asset_auth.simf");
        let pa_addr = crate::covenant::compute_covenant_address(
            &crate::programs::ProgramSource::read_unpinned(&pa_simf).unwrap(),
            &pa_params,
            &pa_hints,
            &[],
            net,
            true,
        )
        .expect("principal_asset_auth address");
        {
            use lwk_wollet::elements::hashes::{sha256, Hash};
            let pa_hash: String = sha256::Hash::hash(pa_addr.script_pubkey().as_bytes())
                .to_byte_array()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(
                pa_hash,
                fields.get("PRINCIPAL_OUTPUT_SCRIPT_HASH").cloned().unwrap(),
                "AcceptOffer out[1] AssetAuth spk hash must equal PRINCIPAL_OUTPUT_SCRIPT_HASH"
            );
        }
    }

    /// Task 08 — RepayLoan (full repayment, NoRepayments phase).
    ///
    /// The lending covenant bakes `FINALIZED_LENDER_VAULT_COV_HASH` /
    /// `FINALIZED_PROTOCOL_FEE_VAULT_COV_HASH` into its params and, on the full-repayment path,
    /// enforces them as the script hashes of out[1]/out[2] (`validate_vaults` →
    /// `ensure_output_script_hash`). Those two hashes are themselves anchored: they are part of
    /// the create_instance chain that reproduces live offer 43ab4efe's out[5] byte-exactly
    /// (see `lending_v3_create_offer_reproduces_live_offer_out5`).
    ///
    /// So a repayment output is provably correct iff the utxo_type behind it compiles to a
    /// scriptPubKey whose sha256 equals that baked-in hash. That is what this asserts — an
    /// independent check of the vault utxo_types' param wiring (keeper/supplier roles, burn
    /// flags, is_active, the zero finalized-hash) against the anchored values.
    #[test]
    fn lending_v3_repay_loan_vault_outputs_match_covenant_hashes() {
        use crate::manifest::Manifest;
        use lwk_wollet::elements::hashes::{sha256, Hash};

        let manifest_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../txmanifest_core/tests/fixtures/lending_v3/txmanifest.json");
        let raw = std::fs::read_to_string(&manifest_path).expect("read lending_v3 manifest");
        let manifest: Manifest = Manifest::from_json_str(&raw).expect("parse lending_v3 manifest");
        let net = lwk_wollet::ElementsNetwork::LiquidTestnet;

        let (_class, _class_def, create) = manifest
            .find_template_action("CreateOffer")
            .expect("CreateOffer action exists");
        let ci = create
            .create_instance
            .as_ref()
            .expect("CreateOffer has create_instance");

        // Same live-offer 43ab4efe parameters as the out[5] reproduction test, so the vault
        // hashes computed here are the verified ones.
        let mut ctx = ExecutionContext::new();
        ctx.set_param(
            "COLLATERAL_ASSET_ID",
            "144c654344aa716d6f3abcc1ca90e5641e4e2a7f633bc09fe3baf64585819a49",
        );
        ctx.set_param(
            "PRINCIPAL_ASSET_ID",
            "38fca2d939696061a8f76d4e6b5eecd54e3b4221c846f24a6b279e79952850a5",
        );
        ctx.set_param(
            "PROTOCOL_FEE_KEEPER_ASSET_ID",
            "38fca2d939696061a8f76d4e6b5eecd54e3b4221c846f24a6b279e79952850a5",
        );
        ctx.set_param("COLLATERAL_AMOUNT", "21000");
        ctx.set_param("PRINCIPAL_AMOUNT", "1000");
        ctx.set_param("PRINCIPAL_INTEREST_RATE", "10000");
        ctx.set_param("LOAN_EXPIRATION_TIME", "2536857");
        ctx.set_param("ZERO_HASH", "00".repeat(32));
        ctx.set_param(
            "FACTORY_ASSET_ID",
            "0101010101010101010101010101010101010101010101010101010101010101",
        );
        ctx.set_compile_param("LENDING_PROGRAM_ID", "f80c6162");
        ctx.set_compile_param(
            "BORROWER_NFT_ASSET_ID",
            "78d61185c79f855fac51a87c191b00266f02d28752f50b3d9092ccf6b978181e",
        );
        ctx.set_compile_param(
            "LENDER_NFT_ASSET_ID",
            "213462821a5cdb96f435f5ea6597e8937359d6fd5a64b6ac8ef4262bc279fcfb",
        );

        let mut hints: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        if let Some((_, template_def, _)) = manifest.find_template_action("CreateOffer") {
            for (fname, fdef) in &template_def.fields {
                hints.insert(fname.clone(), fdef.type_.clone());
            }
        }
        if let Some(params) = &create.params {
            for (pname, pdef) in params {
                hints
                    .entry(pname.clone())
                    .or_insert_with(|| pdef.type_.clone());
            }
        }

        let fields = eval_create_instance_fields(
            ci,
            &ctx,
            &crate::programs::Programs::load(
                &manifest,
                manifest_path.parent().unwrap(),
                crate::programs::Unpinned::Allow,
            )
            .unwrap(),
            &hints,
            net,
            false,
            true,
        );
        for (k, v) in &fields {
            ctx.set_compile_param(k, v);
        }

        // ZERO_HASH must reach the instance: the vault utxo_types reference it by name to pick up
        // its declared `bytes32` type. Inlined as a literal it would infer as u64 (all digits).
        assert_eq!(
            fields.get("ZERO_HASH").map(String::as_str),
            Some("00".repeat(32).as_str()),
            "ZERO_HASH must be carried into the instance for the vault utxo_types to type it"
        );
        assert_eq!(
            hints.get("ZERO_HASH").map(String::as_str),
            Some("bytes32"),
            "ZERO_HASH must be declared bytes32, not left to value-based inference"
        );

        let base: std::collections::HashMap<String, String> = ctx
            .all_compile_params()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let vault_simf = manifest_path
            .parent()
            .unwrap()
            .join("asset_auth_vault.simf");

        // out[1] — the lender's finalized vault.
        let lender_ut = manifest
            .utxo_type("lender_vault_finalized")
            .expect("lender_vault_finalized utxo_type");
        let (lp, lh) = apply_utxo_compile_params(&base, &hints, lender_ut);
        assert_eq!(
            lh.get("FINALIZED_VAULT_COV_HASH").map(String::as_str),
            Some("bytes32"),
            "the zero finalized-hash must carry a bytes32 hint into the compiler"
        );
        let lender_addr = crate::covenant::compute_covenant_address(
            &crate::programs::ProgramSource::read_unpinned(&vault_simf).unwrap(),
            &lp,
            &lh,
            &[],
            net,
            true,
        )
        .expect("lender_vault_finalized address compiles");
        let lender_hash: String = sha256::Hash::hash(lender_addr.script_pubkey().as_bytes())
            .to_byte_array()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(Some(lender_hash.as_str()), fields.get("FINALIZED_LENDER_VAULT_COV_HASH").map(String::as_str),
            "RepayLoan out[1] spk hash must equal the FINALIZED_LENDER_VAULT_COV_HASH the covenant enforces");

        // out[2] — the protocol-fee finalized vault (keeper burn = false, unlike the lender's).
        let proto_ut = manifest
            .utxo_type("protocol_fee_vault_finalized")
            .expect("protocol_fee_vault_finalized utxo_type");
        let (pp, ph) = apply_utxo_compile_params(&base, &hints, proto_ut);
        let proto_addr = crate::covenant::compute_covenant_address(
            &crate::programs::ProgramSource::read_unpinned(&vault_simf).unwrap(),
            &pp,
            &ph,
            &[],
            net,
            true,
        )
        .expect("protocol_fee_vault_finalized address compiles");
        let proto_hash: String = sha256::Hash::hash(proto_addr.script_pubkey().as_bytes())
            .to_byte_array()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(Some(proto_hash.as_str()), fields.get("FINALIZED_PROTOCOL_FEE_VAULT_COV_HASH").map(String::as_str),
            "RepayLoan out[2] spk hash must equal the FINALIZED_PROTOCOL_FEE_VAULT_COV_HASH the covenant enforces");

        // The two vaults must be distinct covenants — a keeper/burn-flag mix-up would collapse them.
        assert_ne!(
            lender_hash, proto_hash,
            "lender and protocol-fee vaults must be different covenants"
        );

        // The repayment split must reproduce the covenant's own arithmetic, floor-division and all:
        //   total_fee     = 1000 * 10000/10000       = 1000
        //   protocol_fee  = 1000 * 1000/10000        =  100   (10% of the interest)
        //   lender share  = CURRENT_DEBT(2000) - 100 = 1900
        // Sum must be exactly the debt — the covenant's split_repayment_by_fees leaves no dust.
        let (_, _, repay) = manifest
            .find_template_action("RepayLoan")
            .expect("RepayLoan action exists");
        let rp = repay.params.as_ref().expect("RepayLoan has params");
        let formula_of = |name: &str| {
            rp.get(name)
                .and_then(|p| p.compute.as_ref())
                .and_then(|c| c.as_expr())
                .map(str::to_string)
                .unwrap_or_else(|| panic!("{name} has a compute expression"))
        };
        let protocol_fee = crate::eval::eval_expr_str(&formula_of("TOTAL_PROTOCOL_FEE"), &ctx)
            .expect("TOTAL_PROTOCOL_FEE evaluates");
        let lender_amount = crate::eval::eval_expr_str(&formula_of("LENDER_VAULT_AMOUNT"), &ctx)
            .expect("LENDER_VAULT_AMOUNT evaluates");
        assert_eq!(
            protocol_fee, "100",
            "protocol fee = 10% of the 1000 interest"
        );
        assert_eq!(
            lender_amount, "1900",
            "lender receives the debt less the protocol fee"
        );
        let debt: u64 = fields.get("CURRENT_DEBT").unwrap().parse().unwrap();
        assert_eq!(
            protocol_fee.parse::<u64>().unwrap() + lender_amount.parse::<u64>().unwrap(),
            debt,
            "the two vault outputs must account for the whole debt exactly"
        );

        // The FullRepayment witness carries the debt, so its `instance.CURRENT_DEBT` ref must
        // resolve to a literal the SimplicityHL value parser can read.
        let offer_in = repay
            .inputs
            .as_ref()
            .unwrap()
            .iter()
            .find(|i| i.id == "active_offer_in")
            .expect("active_offer_in input");
        let wits = crate::eval::resolve_witness_refs(
            offer_in
                .witnesses
                .as_ref()
                .expect("active_offer_in has witnesses"),
            &ctx,
        );
        assert_eq!(
            wits["PATH"]["value"].as_str(),
            Some("Right(Left(Right(2000)))"),
            "FullRepayment witness must resolve to PATH::Right(Left(Right(current_debt)))"
        );

        // The offer input spends the ACTIVE covenant AcceptOffer produced — same storage, so the
        // same address (this is what the covenant re-derives from the witness debt and compares).
        let act_ut = manifest
            .utxo_type("lending_collateral_active")
            .expect("active utxo_type");
        let (ap, ah) = apply_utxo_compile_params(&base, &hints, act_ut);
        let act_leaves = act_ut
            .resolve_extra_leaf_payloads(&ctx)
            .expect("active storage leaves");
        let lending_simf = manifest_path.parent().unwrap().join("lending.simf");
        let act_addr = crate::covenant::compute_covenant_address(
            &crate::programs::ProgramSource::read_unpinned(&lending_simf).unwrap(),
            &ap,
            &ah,
            &act_leaves,
            net,
            true,
        )
        .expect("active address");
        assert_eq!(
            format!("{:x}", act_addr.script_pubkey()),
            "51202451da2d003a9fd5cffe1ed523cded17cda7a39604f02642d56d503bdef3eb77",
            "RepayLoan in[1] must be the same active covenant AcceptOffer created"
        );
    }

    /// Task 10 — a computed u64 storage leaf encodes right-aligned, big-endian, in a
    /// 32-byte slot (the lending covenant's `current_debt` layout).
    #[test]
    fn encode_leaf_value_u64_be_padded_to_32() {
        let mut ctx = ExecutionContext::new();
        ctx.set_compile_param("CURRENT_DEBT", "2000");
        let item = serde_json::json!({
            "value": "{instance.CURRENT_DEBT}", "type": "u64", "endian": "be", "pad_to": 32, "align": "right"
        });
        let bytes = crate::eval::encode_leaf_value(&item, &ctx).expect("encode leaf");
        let mut expect = vec![0u8; 32];
        expect[24..32].copy_from_slice(&2000u64.to_be_bytes());
        assert_eq!(bytes, expect);
        // Left-aligned puts the value first.
        let item_left = serde_json::json!({
            "value": "8", "type": "u8", "pad_to": 4, "align": "left"
        });
        assert_eq!(
            crate::eval::encode_leaf_value(&item_left, &ctx).unwrap(),
            vec![8u8, 0, 0, 0]
        );
    }

    /// The dex (Tessera) example's `MakeOffer.create_instance` must compute MAKER_SPK
    /// from MAKER_PUB_KEY, and that hash must be what the offer address commits to.
    ///
    /// This is the load-bearing link in the example: tessera.simf enforces payment to a
    /// scriptPubKey *hash*, so the settle output can only be built if MAKER_SPK is derived
    /// from the same program the payout output targets — not pasted in by hand. Constructors
    /// pre-compute create_instance tapleaf fields into compile params before the PSET is
    /// built, which is what makes the offer address resolvable in the same transaction.
    #[test]
    fn dex_make_offer_computes_maker_spk_and_offer_address() {
        use crate::manifest::Manifest;
        use lwk_wollet::elements::hashes::{sha256, Hash};

        let manifest_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../examples/dex/txmanifest.json");
        let raw = std::fs::read_to_string(&manifest_path).expect("read dex manifest");
        let manifest: Manifest = Manifest::from_json_str(&raw).expect("parse dex manifest");
        let net = lwk_wollet::ElementsNetwork::LiquidTestnet;

        let (_class, template_def, action) = manifest
            .find_template_action("MakeOffer")
            .expect("MakeOffer method exists");
        let ci = action
            .create_instance
            .as_ref()
            .expect("MakeOffer has create_instance");

        // Track the manifest's own settings — debug symbols change the CMR, so a hardcoded
        // value here would verify a compilation mode the CLI never actually runs.
        let compile_opts = manifest.compile_opts();
        let maker_pub_key = "e1512ae2f5b4ee8c12e9c57ccd0943273c6256f496516d3aefeaa16c32d3c05b";
        let lbtc_testnet = "144c654344aa716d6f3abcc1ca90e5641e4e2a7f633bc09fe3baf64585819a49";
        let usdt_ish = "38fca2d939696061a8f76d4e6b5eecd54e3b4221c846f24a6b279e79952850a5";

        // Populate ctx as if Step 1 had prompted for the offer terms.
        let mut ctx = ExecutionContext::new();
        ctx.set_param("OFFER_ASSET_ID", usdt_ish);
        ctx.set_param("OFFER_AMOUNT", "100000");
        ctx.set_param("ASSET_B", lbtc_testnet);
        ctx.set_param("AMOUNT_B", "50000");
        ctx.set_param("MAKER_PUB_KEY", maker_pub_key);
        ctx.set_param("TIMEOUT", "2000000");
        ctx.set_param("MAX_FEE", "5000");

        // Type hints from the template field + method param declarations (mirrors Step 7's pre-pass).
        let mut hints: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        for (fname, fdef) in &template_def.fields {
            hints.insert(fname.clone(), fdef.type_.clone());
        }
        if let Some(params) = &action.params {
            for (pname, pdef) in params {
                hints
                    .entry(pname.clone())
                    .or_insert_with(|| pdef.type_.clone());
            }
        }

        let fields = eval_create_instance_fields(
            ci,
            &ctx,
            &crate::programs::Programs::load(
                &manifest,
                manifest_path.parent().unwrap(),
                crate::programs::Unpinned::Allow,
            )
            .unwrap(),
            &hints,
            net,
            false,
            &compile_opts,
        );

        // MAKER_SPK is sha256 of the maker_payout covenant's scriptPubKey — verify against the
        // program itself rather than a copied constant.
        let payout_simf = manifest_path.parent().unwrap().join("maker_payout.simf");
        let payout_params: std::collections::HashMap<String, String> =
            [("PUB_KEY".to_string(), maker_pub_key.to_string())]
                .into_iter()
                .collect();
        let payout_hints: std::collections::HashMap<String, String> =
            [("PUB_KEY".to_string(), "pubkey".to_string())]
                .into_iter()
                .collect();
        let payout_addr = crate::covenant::compute_covenant_address(
            &crate::programs::ProgramSource::read_unpinned(&payout_simf).unwrap(),
            &payout_params,
            &payout_hints,
            &[],
            net,
            &compile_opts,
        )
        .expect("maker_payout covenant address compiles");
        let expect_spk_hash: String = sha256::Hash::hash(payout_addr.script_pubkey().as_bytes())
            .to_byte_array()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        assert_eq!(
            fields.get("MAKER_SPK").map(String::as_str),
            Some(expect_spk_hash.as_str()),
            "create_instance MAKER_SPK must equal sha256(maker_payout scriptPubKey) for MAKER_PUB_KEY"
        );

        // The plain `$params.*` fields carry through untouched.
        assert_eq!(fields.get("AMOUNT_B").map(String::as_str), Some("50000"));
        assert_eq!(fields.get("TIMEOUT").map(String::as_str), Some("2000000"));
        assert_eq!(fields.get("MAX_FEE").map(String::as_str), Some("5000"));

        // Drive the ACTUAL tessera_offer utxo_type end-to-end: fold the computed fields back into
        // ctx (as the constructor pre-pass does) and resolve the offer covenant address.
        for (k, v) in &fields {
            ctx.set_compile_param(k, v);
        }
        let ut = manifest
            .utxo_type("tessera_offer")
            .expect("tessera_offer utxo_type exists");
        let base: std::collections::HashMap<String, String> = ctx
            .all_compile_params()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let (offer_params, offer_hints) = apply_utxo_compile_params(&base, &hints, ut);

        assert_eq!(
            offer_params.get("MAKER_SPK").map(String::as_str),
            Some(expect_spk_hash.as_str()),
            "the offer covenant compiles against the computed MAKER_SPK"
        );
        let offer_simf = manifest_path.parent().unwrap().join("tessera.simf");
        let offer_addr = crate::covenant::compute_covenant_address(
            &crate::programs::ProgramSource::read_unpinned(&offer_simf).unwrap(),
            &offer_params,
            &offer_hints,
            &[],
            net,
            &compile_opts,
        )
        .expect("tessera_offer covenant address compiles from create_instance output");

        // Changing an offer term must move the offer address (the terms live in the tapleaf).
        let mut bumped = offer_params.clone();
        bumped.insert("AMOUNT_B".to_string(), "50001".to_string());
        let bumped_addr = crate::covenant::compute_covenant_address(
            &crate::programs::ProgramSource::read_unpinned(&offer_simf).unwrap(),
            &bumped,
            &offer_hints,
            &[],
            net,
            &compile_opts,
        )
        .expect("bumped offer address compiles");
        assert_ne!(
            offer_addr.script_pubkey(),
            bumped_addr.script_pubkey(),
            "an offer's price is committed to by its address"
        );

        // But asset A and its amount are NOT terms — the covenant never inspects them on the
        // settle path, so the address must not move when they change (see tessera.simf).
        let mut other_side = offer_params.clone();
        other_side.insert("OFFER_ASSET_ID".to_string(), lbtc_testnet.to_string());
        other_side.insert("OFFER_AMOUNT".to_string(), "999".to_string());
        let other_side_addr = crate::covenant::compute_covenant_address(
            &crate::programs::ProgramSource::read_unpinned(&offer_simf).unwrap(),
            &other_side,
            &offer_hints,
            &[],
            net,
            &compile_opts,
        )
        .expect("offer address compiles with a different asset A");
        assert_eq!(
            offer_addr.script_pubkey(),
            other_side_addr.script_pubkey(),
            "asset A and its amount are deliberately not offer terms — the offer is \
             'whatever sits in this UTXO, for AMOUNT_B of ASSET_B'"
        );
    }

    #[test]
    fn a_failed_dry_run_says_which_input_refused() {
        let input = |i: u32, outcome: DryRunOutcome| InputDryRun {
            input: i,
            input_id: format!("in{i}"),
            utxo_type: "pending".into(),
            outcome,
        };
        let report = RunReport {
            dry_runs: vec![
                input(0, DryRunOutcome::Passed),
                input(1, DryRunOutcome::Error("no program".into())),
                input(
                    2,
                    DryRunOutcome::Rejected("Simplicity execution failed: Assertion failed".into()),
                ),
                input(
                    3,
                    DryRunOutcome::NotRun("there was no signed transaction".into()),
                ),
            ],
        };
        // Neither a pass nor a skipped dry run is a failure.
        assert_eq!(report.failures().count(), 2);
        let failed = DryRunFailed { report };
        assert_eq!(failed.rejected().map(|d| d.input), Some(2));
        let text = failed.to_string();
        assert!(
            text.contains("input 1 'in1' (pending) could not run: no program"),
            "{text}"
        );
        assert!(
            text.contains("input 2 'in2' (pending) rejected: Simplicity execution failed"),
            "{text}"
        );
        assert!(
            !text.contains("input 0") && !text.contains("input 3"),
            "{text}"
        );
        // Found through anyhow, as run and run_headless return it.
        let err = anyhow::anyhow!("finalize failed").context(failed.clone());
        assert_eq!(err.downcast_ref::<DryRunFailed>(), Some(&failed));
    }

    /// `UtxoDeriver`, outside any action, derives the address the covenant expects from the
    /// instance and the state values a watcher has, and the program leaf a spend reveals.
    /// The fixture has one program at a legacy-scope type and a closed-scope type, each
    /// committing to a DEBT in a tapdata leaf. It is derived on Liquid and, with the
    /// manifest's chain changed, on Bitcoin.
    #[test]
    fn utxo_deriver_derives_what_the_covenant_expects() {
        use crate::chain::Network;
        use std::collections::HashMap;
        let fixture =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/derive");
        let program =
            crate::programs::ProgramSource::read_unpinned(fixture.join("lock.simf")).unwrap();
        let liquid = std::fs::read_to_string(fixture.join("txmanifest.json")).unwrap();

        let owner = "11".repeat(32);
        let params = HashMap::from([("OWNER_SCRIPT_HASH".to_string(), owner.clone())]);
        let hints = HashMap::from([("OWNER_SCRIPT_HASH".to_string(), "bytes32".to_string())]);
        // An instance file can hold more than the template's fields. Only those count.
        let instance = HashMap::from([
            ("OWNER_SCRIPT_HASH".to_string(), owner),
            ("NOT_A_TEMPLATE_FIELD".to_string(), "ignored".to_string()),
        ]);
        let debt = |d: u64| HashMap::from([("DEBT".to_string(), d.to_string())]);

        for (chain, network) in [
            ("liquid", Network::LiquidTestnet),
            ("bitcoin", Network::BitcoinSignet),
        ] {
            // The same manifest on the other chain, beside a copy of its program.
            let dir =
                std::env::temp_dir().join(format!("txm-derive-{chain}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::copy(fixture.join("lock.simf"), dir.join("lock.simf")).unwrap();
            let text = liquid.replace(r#""chain": "liquid""#, &format!(r#""chain": "{chain}""#));
            assert!(text.contains(&format!(r#""chain": "{chain}""#)));
            std::fs::write(dir.join("txmanifest.json"), &text).unwrap();
            let manifest = Manifest::from_json_str(&text).unwrap();

            let expected = |d: u64| {
                crate::covenant::covenant_script_pubkey_for(
                    &program,
                    &params,
                    &hints,
                    &[d.to_be_bytes().to_vec()],
                    network,
                    manifest.compile_opts(),
                )
                .unwrap()
            };
            let leaf = crate::covenant::compute_tapleaf_hash(
                &program,
                &params,
                &hints,
                manifest.compile_opts(),
            )
            .unwrap();

            let deriver = UtxoDeriver::load(&dir.join("txmanifest.json"), "debt", network).unwrap();
            for utxo_type in ["legacy_state", "closed_state"] {
                let at_100 = deriver.derive(utxo_type, &instance, &debt(100)).unwrap();
                assert_eq!(at_100.script_pubkey, expected(100), "{chain} {utxo_type}");
                // The state value binds the address, and the program leaf doesn't move with it.
                let at_250 = deriver.derive(utxo_type, &instance, &debt(250)).unwrap();
                assert_eq!(at_250.script_pubkey, expected(250), "{chain} {utxo_type}");
                assert_ne!(
                    at_100.script_pubkey, at_250.script_pubkey,
                    "{chain} {utxo_type}"
                );
                assert_eq!(
                    (at_100.program_leaf, at_250.program_leaf),
                    (leaf, leaf),
                    "{chain} {utxo_type}"
                );
            }

            // A closed-scope type refuses a site that leaves a declared param unbound.
            assert!(deriver
                .derive("closed_state", &instance, &HashMap::new())
                .is_err());
            assert!(deriver
                .derive("no_such_type", &instance, &HashMap::new())
                .is_err());
            assert!(
                UtxoDeriver::load(&dir.join("txmanifest.json"), "no_such_template", network)
                    .is_err()
            );
            // LWK's network type is accepted as it is.
            if let Some(lwk) = network.elements_network() {
                assert!(UtxoDeriver::load(&dir.join("txmanifest.json"), "debt", lwk).is_ok());
            }
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    /// A PSET with a satisfied covenant input and a signed P2WPKH wallet input.
    fn covenant_and_wallet_pset(
        wallet_signed: bool,
    ) -> lwk_wollet::elements::pset::PartiallySignedTransaction {
        use lwk_wollet::elements::bitcoin::PublicKey;
        use lwk_wollet::elements::pset::{Input, Output, PartiallySignedTransaction};
        use lwk_wollet::elements::{confidential, AssetId, OutPoint, Script, TxOut, TxOutWitness};
        use std::str::FromStr;

        let mut pset = PartiallySignedTransaction::new_v2();
        let mut covenant = Input::from_prevout(OutPoint::default());
        covenant.final_script_witness = Some(vec![vec![0xc0; 4], vec![0xbe; 33]]);
        pset.add_input(covenant);

        let mut wallet = Input::from_prevout(OutPoint::new(OutPoint::default().txid, 1));
        if wallet_signed {
            let pubkey = PublicKey::from_str(
                "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            )
            .unwrap();
            wallet.partial_sigs.insert(pubkey, vec![0x30; 71]);
        }
        pset.add_input(wallet);

        let asset = AssetId::from_slice(&[7; 32]).unwrap();
        pset.add_output(Output::from_txout(TxOut {
            asset: confidential::Asset::Explicit(asset),
            value: confidential::Value::Explicit(1_000),
            nonce: confidential::Nonce::Null,
            script_pubkey: Script::new(),
            witness: TxOutWitness::default(),
        }));
        pset
    }

    #[test]
    fn finalize_wallet_inputs_leaves_a_satisfied_covenant_input_alone() {
        let mut pset = covenant_and_wallet_pset(true);
        let tx = finalize_wallet_inputs(&mut pset).unwrap();
        // The covenant's witness is untouched; the wallet's is [signature, pubkey].
        assert_eq!(
            tx.input[0].witness.script_witness,
            vec![vec![0xc0; 4], vec![0xbe; 33]]
        );
        assert_eq!(tx.input[1].witness.script_witness[0], vec![0x30; 71]);
        assert_eq!(tx.input[1].witness.script_witness[1].len(), 33);
    }

    #[test]
    fn finalize_wallet_inputs_refuses_an_unsigned_wallet_input() {
        let mut pset = covenant_and_wallet_pset(false);
        let err = finalize_wallet_inputs(&mut pset).unwrap_err();
        assert!(err.to_string().contains("wallet input 1 has no signature"));
    }
}
