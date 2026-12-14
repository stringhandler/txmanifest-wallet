//! Static schema/sanity checks for a parsed manifest file.
//!
//! This module performs *structural* validation only — it does not touch the
//! network, the wallet, or the filesystem, and it does not compile any
//! SimplicityHL. It catches the obvious mistakes that would otherwise only
//! surface part-way through `run`: references to UTXO types that don't
//! exist, outputs with no amount, duplicate ids, malformed destinations, and so
//! on.
//!
//! Future work (compiling `.simf` leaves, checking formula references resolve,
//! verifying `canonical_cmr` values) can be layered on top of the same
//! [`Report`] type.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::manifest::{Action, Manifest};

/// Severity of a single validation finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// A definite problem: the file will not run correctly as written.
    Error,
    /// A likely mistake or smell, but not necessarily fatal.
    Warning,
}

/// One finding produced by [`validate`].
#[derive(Debug, Clone)]
pub struct Issue {
    pub severity: Severity,
    /// Dot-path to the offending element, e.g. `actions.Pay.outputs.p2pk_out`.
    pub location: String,
    pub message: String,
    /// A program is not pinned. A warning while developing; [`Report::strict`] makes it an
    /// error, as publishing and wallets require.
    pub unpinned: bool,
}

/// The result of validating a manifest file.
#[derive(Debug, Default)]
pub struct Report {
    pub issues: Vec<Issue>,
}

impl Report {
    fn error(&mut self, location: impl Into<String>, message: impl Into<String>) {
        self.issues.push(Issue {
            severity: Severity::Error,
            location: location.into(),
            message: message.into(),
            unpinned: false,
        });
    }

    fn warn(&mut self, location: impl Into<String>, message: impl Into<String>) {
        self.issues.push(Issue {
            severity: Severity::Warning,
            location: location.into(),
            message: message.into(),
            unpinned: false,
        });
    }

    fn unpinned(&mut self, location: impl Into<String>, message: impl Into<String>) {
        self.issues.push(Issue {
            severity: Severity::Warning,
            location: location.into(),
            message: message.into(),
            unpinned: true,
        });
    }

    /// The same findings, with every unpinned program an error: the bar for publishing a
    /// manifest or handing it to a wallet.
    pub fn strict(mut self) -> Self {
        for issue in &mut self.issues {
            if issue.unpinned {
                issue.severity = Severity::Error;
            }
        }
        self
    }

    /// Append another report's findings, e.g. [`validate_programs`] after [`validate`].
    pub fn extend(&mut self, other: Report) {
        self.issues.extend(other.issues);
    }

    /// Number of error-severity issues.
    pub fn errors(&self) -> usize {
        self.issues
            .iter()
            .filter(|i| i.severity == Severity::Error)
            .count()
    }

    /// Number of warning-severity issues.
    pub fn warnings(&self) -> usize {
        self.issues
            .iter()
            .filter(|i| i.severity == Severity::Warning)
            .count()
    }

    /// True when there are no errors (warnings are allowed).
    pub fn is_ok(&self) -> bool {
        self.errors() == 0
    }
}

/// Declared manifest types visible to one action's `ui.action` references: the
/// enclosing contract template's fields (`instance.X`) plus the action's own
/// params (`params.X`). Keyed by bare name, which is how a token is looked up.
fn param_types(
    action: &Action,
    template: Option<&crate::manifest::ContractTemplate>,
) -> std::collections::BTreeMap<String, String> {
    let mut types = std::collections::BTreeMap::new();
    if let Some(template) = template {
        for (name, def) in &template.fields {
            types.insert(name.clone(), def.type_.clone());
        }
    }
    for (name, def) in action.params.iter().flatten() {
        types.insert(name.clone(), def.type_.clone());
    }
    types
}

/// Check one hook block's `set` values.
///
/// `set` is `ComputeSpec`-valued so that every "name → how to produce a value" map in
/// the format reads alike, but only the expression forms actually run in a hook: a
/// hook fires at a fixed point in the flow, with no `.simf` path, network or wallet
/// threaded through it. Rejecting the rest here — rather than at run time — keeps a
/// manifest from parsing cleanly and then silently skipping an assignment.
fn check_hook(report: &mut Report, loc: &str, hook: &crate::manifest::HookBlock, action: &Action) {
    use crate::manifest::ParamCompute;
    for (target, spec) in &hook.set {
        let tloc = format!("{loc}.set.{target}");

        // A `params.X` target must name a param this action declares. Undeclared, the
        // write lands in a slot nothing reads and the failure surfaces far away — as a
        // covenant address that is merely wrong. The declaration also carries the `type`
        // that decides whether the value is byte-reversed on its way into a program.
        if let Some(name) = target.strip_prefix("params.") {
            let declared = action.params.iter().flatten().any(|(n, _)| n == name);
            if !declared {
                report.error(
                    &tloc,
                    format!(
                        "sets 'params.{name}', but this action declares no param '{name}' — \
                         add it with {{\"type\": …, \"compute\": {{\"type\": \"hook\"}}}}"
                    ),
                );
            }
        }
        let Some(compute) = spec.as_spec() else {
            continue;
        }; // bare expression: fine
        match compute {
            ParamCompute::Expr { .. } => {}
            ParamCompute::Wallet { .. } => report.error(
                tloc,
                "a hook cannot take a value from the wallet: the value would differ per user, and an `instance.*` field feeds covenant addresses that must be reproducible from the manifest alone",
            ),
            ParamCompute::Hook {} => report.error(
                tloc,
                "`{\"type\": \"hook\"}` declares that a hook SUPPLIES a param; it is not a value a hook can set. Put it on the param declaration and give the hook a real expression",
            ),
            ParamCompute::Tapleaf { .. }
            | ParamCompute::SimfFn { .. }
            | ParamCompute::ScriptHash { .. } => report.error(
                tloc,
                "only expression values run in a hook; compute a tapleaf, simf_fn or script_hash as an action param or a create_instance field instead",
            ),
        }
    }
}

/// Run all structural checks against a parsed manifest file.
/// An action as `validate` walks it: dot-path location, bare name, the action, its
/// param types, and whether it is a contract-template method.
type ActionSite<'a> = (
    String,
    String,
    &'a Action,
    std::collections::BTreeMap<String, String>,
    bool,
);

pub fn validate(manifest: &Manifest) -> Report {
    let mut report = Report::default();

    let no_types = std::collections::BTreeMap::new();
    let utxo_types: &std::collections::BTreeMap<String, crate::manifest::UtxoType> =
        manifest.utxo_types.as_ref().unwrap_or(&no_types);

    // Collect every action, whether top-level or a class method, tagged with a
    // dot-path location and its bare name (for lifecycle cross-checks).
    let mut actions: Vec<ActionSite> = Vec::new();
    for (name, action) in &manifest.actions {
        actions.push((
            format!("actions.{name}"),
            name.clone(),
            action,
            param_types(action, None),
            false,
        ));
    }
    if let Some(contract_templates) = &manifest.contract_templates {
        for (cname, cdef) in contract_templates {
            for (aname, method) in &cdef.actions {
                actions.push((
                    format!("contract_templates.{cname}.actions.{aname}"),
                    aname.clone(),
                    method,
                    param_types(method, Some(cdef)),
                    true,
                ));
            }
            for (fname, fdef) in &cdef.fields {
                let floc = format!("contract_templates.{cname}.fields.{fname}");
                if let Some(desc) = &fdef.description {
                    if desc.trim().is_empty() {
                        report.warn(&floc, "description is present but empty");
                    }
                }
                if let Some(dv) = &fdef.default {
                    if dv.trim().is_empty() {
                        report.warn(floc, "default is present but empty");
                    }
                }
            }
        }
    }

    // --- Top-level sanity -------------------------------------------------
    if manifest.protocol.trim().is_empty() {
        report.warn("protocol", "protocol identifier is empty");
    }
    check_capabilities(&mut report, manifest);
    if actions.is_empty() {
        report.warn("actions", "no actions or class methods are defined");
    }

    // Track which UTXO types get referenced so we can flag dead ones.
    let mut referenced: BTreeSet<String> = BTreeSet::new();

    for (loc, _bare, action, field_types, in_template) in &actions {
        check_action(
            &mut report,
            utxo_types,
            &mut referenced,
            loc,
            action,
            *in_template,
        );
        check_ui(&mut report, loc, action, field_types);
    }

    // --- Unreferenced UTXO types -----------------------------------------
    for name in utxo_types.keys() {
        if !referenced.contains(name.as_str()) {
            report.warn(
                format!("utxo_types.{name}"),
                "declared but never referenced by any action",
            );
        }
    }

    check_program_refs(&mut report, manifest);

    report
}

/// Program references and their pins, as far as they can be judged without reading the
/// files: names that resolve, references that agree, hashes and versions that parse, and a
/// hash on every program. Whether the hashes *match* is [`validate_programs`]' job.
fn check_program_refs(report: &mut Report, manifest: &Manifest) {
    let (pins, issues) = crate::programs::resolve(manifest);
    for issue in issues {
        report.error(issue.location, issue.message);
    }
    for pin in pins.values() {
        if pin.hash.is_none() {
            report.unpinned(
                pin.locations.first().cloned().unwrap_or_default(),
                format!(
                    "unpinned: {} has no hash; run `tx-manifest-wallet pin` to add it",
                    pin.source
                ),
            );
        }
    }
}

/// Cross-check every covenant input's `witnesses` map against the witness list its `.simf`
/// program actually declares.
///
/// Kept out of [`validate`], which promises not to touch the filesystem or the SimplicityHL
/// compiler. This one does both: it runs each program's front end (parse + type-check, no
/// compile params — see [`crate::covenant::program_witness_types`]) and compares names.
///
/// The check is the whole point of requiring witnesses to be declared. The runtime already
/// rejects a mismatch, but only for the one input it is finalizing, at the end of a `run`
/// that has already selected coins and built a PSET. Here every action is checked at once,
/// offline, against nothing but the manifest and its `.simf` files.
///
/// `base_dir` is the directory holding the manifest file; `script.source` paths are relative
/// to it.
pub fn validate_programs(manifest: &Manifest, base_dir: &std::path::Path) -> Report {
    validate_programs_with(manifest, |source| {
        let path = base_dir.join(source);
        match std::fs::read(&path) {
            Ok(bytes) => Ok((path, bytes)),
            Err(e) => Err(format!("cannot read {}: {e}", path.display())),
        }
    })
}

/// [`validate_programs`] for a caller with no filesystem, such as a web page: `files` holds
/// each program's bytes under the path the manifest gives it (`./a.simf` and `a.simf` are
/// the same file). A program `files` lacks is reported as an error, as an unreadable file is.
pub fn validate_programs_in_memory(
    manifest: &Manifest,
    files: &std::collections::BTreeMap<String, Vec<u8>>,
) -> Report {
    let files: std::collections::BTreeMap<String, &Vec<u8>> = files
        .iter()
        .map(|(k, v)| (crate::programs::normalise(k), v))
        .collect();
    validate_programs_with(manifest, |source| {
        match files.get(&crate::programs::normalise(source)) {
            Some(bytes) => Ok((std::path::PathBuf::from(source), bytes.to_vec())),
            None => Err(format!("{source} was not supplied with the manifest")),
        }
    })
}

/// The checks behind [`validate_programs`] and [`validate_programs_in_memory`]. `read`
/// fetches one program by the path the manifest gives it, returning its bytes and the path
/// to report it by, or why it could not be read.
fn validate_programs_with(
    manifest: &Manifest,
    read: impl Fn(&str) -> Result<(std::path::PathBuf, Vec<u8>), String>,
) -> Report {
    let mut report = Report::default();

    // Each program file against its pin. A file that is missing or fails its pin is not
    // used for the witness checks below, so it is reported once, here.
    let (pins, _) = crate::programs::resolve(manifest);
    let mut sources: std::collections::BTreeMap<String, crate::programs::ProgramSource> =
        std::collections::BTreeMap::new();
    for (key, pin) in &pins {
        let location = pin.locations.first().cloned().unwrap_or_default();
        let (path, bytes) = match read(&pin.source) {
            Ok(read) => read,
            Err(e) => {
                report.error(location, e);
                continue;
            }
        };
        match crate::programs::check(pin, &bytes) {
            Ok(checked) => {
                // A stale hash is an error even while developing: it is the message that
                // says to re-run `pin`, and `--allow-unpinned` exists only on `run`.
                if let Some(mismatch) = checked.mismatch {
                    report.error(location.clone(), mismatch);
                }
                let text = checked.text;
                let has_directive = matches!(
                    simplicityhl::version::SimcDirective::requirement_of(&text),
                    Ok(Some(_))
                );
                if pin.version.is_none() && !has_directive {
                    report.unpinned(
                        location,
                        format!(
                            "unpinned: {} has no compiler-version requirement; set \
                             \"simplicity_hl_version\", \"simplicity_hl.version\", or a simc \
                             directive in the file",
                            pin.source
                        ),
                    );
                }
                sources.insert(key.clone(), crate::programs::ProgramSource::new(path, text));
            }
            Err(e) => report.error(location, format!("{e:#}")),
        }
    }

    let no_types = std::collections::BTreeMap::new();
    let utxo_types = manifest.utxo_types.as_ref().unwrap_or(&no_types);
    let opts = manifest.compile_opts();

    // Witness list per utxo_type. Several types routinely share one `.simf` (deadcat's four
    // market states are one program under four tapdata leaves), so parse per source path and
    // let the types share the result.
    let mut by_source: std::collections::BTreeMap<
        std::path::PathBuf,
        Result<std::collections::BTreeMap<String, String>, String>,
    > = std::collections::BTreeMap::new();
    let mut by_type: std::collections::BTreeMap<&str, &std::collections::BTreeMap<String, String>> =
        std::collections::BTreeMap::new();
    let mut type_paths: Vec<(&str, std::path::PathBuf)> = Vec::new();

    for (name, ut) in utxo_types {
        let Some(script) = &ut.script else { continue };
        if script.type_ != "simplicity" {
            continue;
        }
        let source = match (&script.program, &script.source) {
            (Some(program), _) => manifest
                .programs
                .as_ref()
                .and_then(|t| t.get(program))
                .map(|def| &def.source),
            (None, Some(source)) => Some(source),
            (None, None) => {
                report.error(
                    format!("utxo_types.{name}.script"),
                    "a simplicity script needs a \"source\" path to its .simf file, or a \
                     \"program\" naming one",
                );
                continue;
            }
        };
        // An unknown program name is reported by `validate`; an unreadable or mismatched
        // file, above.
        let Some(program) = source.and_then(|src| sources.get(&crate::programs::normalise(src)))
        else {
            continue;
        };
        by_source
            .entry(program.path().to_path_buf())
            .or_insert_with(|| {
                crate::covenant::program_witness_types(program, &opts).map_err(|e| format!("{e:#}"))
            });
        type_paths.push((name.as_str(), program.path().to_path_buf()));
    }
    for (name, path) in type_paths {
        match &by_source[&path] {
            Ok(types) => {
                by_type.insert(name, types);
            }
            Err(e) => report.error(
                format!("utxo_types.{name}.script"),
                format!("cannot read witnesses from '{}': {e}", path.display()),
            ),
        }
    }

    let mut actions: Vec<(String, &Action)> = manifest
        .actions
        .iter()
        .map(|(name, action)| (format!("actions.{name}"), action))
        .collect();
    if let Some(templates) = &manifest.contract_templates {
        for (cname, cdef) in templates {
            for (aname, method) in &cdef.actions {
                actions.push((
                    format!("contract_templates.{cname}.actions.{aname}"),
                    method,
                ));
            }
        }
    }

    for (loc, action) in actions {
        for input in action.inputs.iter().flatten() {
            let Some(type_name) = input.utxo_type_name() else {
                continue;
            };
            let Some(program) = by_type.get(type_name.as_str()) else {
                continue;
            };
            check_witnesses_against_program(
                &mut report,
                &format!("{loc}.inputs.{}.witnesses", input.id),
                &type_name,
                program,
                &input.witnesses,
            );
        }
    }

    report
}

/// Compare one input's declared witnesses against the program's witness list.
///
/// Two directions, both of which used to be silent: a name the program declares and the
/// manifest omits was zero-filled, and a name the manifest declares and the program does not
/// have was dropped. The first turns a forgotten value into a covenant that fails on chain;
/// the second turns a typo into the first.
fn check_witnesses_against_program(
    report: &mut Report,
    loc: &str,
    type_name: &str,
    program: &std::collections::BTreeMap<String, String>,
    witnesses: &Option<Value>,
) {
    let empty = serde_json::Map::new();
    let declared = witnesses
        .as_ref()
        .and_then(Value::as_object)
        .unwrap_or(&empty);

    // `taproot_leaf` selects which leaf to spend; the program never reads it.
    let is_leaf_selector =
        |def: &Value| def.get("type").and_then(Value::as_str) == Some("taproot_leaf");

    let missing: Vec<&str> = program
        .keys()
        .filter(|name| !declared.contains_key(name.as_str()))
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        report.error(
            loc.to_string(),
            format!(
                "does not declare [{}], which '{}' declares as witnesses; give each a value, \
                 or \"{}\" if this path never reads it",
                missing
                    .iter()
                    .map(|n| format!("{n}: {}", program[*n]))
                    .collect::<Vec<_>>()
                    .join(", "),
                type_name,
                crate::covenant::UNUSED_WITNESS,
            ),
        );
    }

    for (name, def) in declared {
        if is_leaf_selector(def) || program.contains_key(name) {
            continue;
        }
        report.error(
            format!("{loc}.{name}"),
            format!(
                "'{name}' is not a witness of utxo_type '{type_name}'; it declares [{}]",
                program.keys().cloned().collect::<Vec<_>>().join(", ")
            ),
        );
    }
}

fn check_action(
    report: &mut Report,
    utxo_types: &std::collections::BTreeMap<String, crate::manifest::UtxoType>,
    referenced: &mut BTreeSet<String>,
    loc: &str,
    action: &Action,
    in_template: bool,
) {
    // --- Inputs ----------------------------------------------------------
    if let Some(inputs) = &action.inputs {
        let mut input_ids: BTreeSet<&str> = BTreeSet::new();
        for input in inputs {
            if !input_ids.insert(input.id.as_str()) {
                report.error(
                    format!("{loc}.inputs"),
                    format!("duplicate input id '{}'", input.id),
                );
            }
            let iloc = format!("{loc}.inputs.{}", input.id);
            match &input.utxo_source {
                Value::String(s) if s == "wallet" => {}
                Value::Object(m) if m.contains_key("utxo_type") => match m["utxo_type"].as_str() {
                    Some(name) => {
                        referenced.insert(name.to_string());
                        if !utxo_types.contains_key(name) {
                            report.error(&iloc, format!("references unknown utxo_type '{name}'"));
                        }
                        check_utxo_site(report, utxo_types, &iloc, name, &input.utxo_source);
                    }
                    None => report.error(&iloc, "utxo_source.utxo_type is not a string"),
                },
                Value::Object(m) if m.contains_key("if") => {} // conditional — not checked
                // An error, not a warning: the engine refuses to build with one of these
                // (it cannot tell where the UTXO comes from), so a warning would
                // understate a manifest that simply does not run.
                other => report.error(
                    &iloc,
                    format!(
                        "unrecognized utxo_source: {other} — expected \"wallet\" or \
                         {{\"utxo_type\": \"<name>\"}}; a bare \"<name>\" string is not a \
                         utxo_type reference"
                    ),
                ),
            }
            check_witnesses(report, &format!("{iloc}.witnesses"), &input.witnesses);
            check_issuance(report, &format!("{iloc}.issuance"), &input.issuance);
        }
    }

    // --- Outputs ---------------------------------------------------------
    if let Some(outputs) = &action.outputs {
        let mut output_ids: BTreeSet<&str> = BTreeSet::new();
        for output in outputs {
            if !output_ids.insert(output.id.as_str()) {
                report.error(
                    format!("{loc}.outputs"),
                    format!("duplicate output id '{}'", output.id),
                );
            }
            let oloc = format!("{loc}.outputs.{}", output.id);
            let requires_amount =
                check_destination(report, utxo_types, referenced, &oloc, &output.destination.0);
            let optional = output.optional.unwrap_or(false);
            if requires_amount && output.amount_sat.is_none() && !optional {
                report.error(
                    oloc.clone(),
                    "missing amount_sat (required for this destination)",
                );
            }
            if let Some(embed) = &output.rangeproof_embed {
                check_rangeproof_embed(report, &oloc, output, embed);
            }
        }
    }

    // --- Change and fee balance -------------------------------------------
    // Only for an action that actually builds a transaction. One with no inputs or no
    // outputs fails earlier, for a different reason, and would only collect a second
    // error saying the same thing twice.
    if action.inputs.iter().flatten().next().is_some()
        && action.outputs.iter().flatten().next().is_some()
        && !lbtc_surplus_has_a_home(action)
    {
        report.error(
            loc,
            "nowhere for an L-BTC surplus to go: no output declares \"destination\": \
             \"change\", \"allow_change\" is \"none\", and no amount_sat is sized with the \
             `fee` keyword. The inputs would then have to equal the outputs plus a fee that \
             is only known once the transaction is built, so the build stops rather than \
             handing the difference to a miner. Set \"allow_change\": \"lbtc_only\" (what a \
             wallet-funded action usually wants), declare a change output, or size an output \
             with `fee`.",
        );
    }

    // --- Hooks ------------------------------------------------------------
    for (field, hook) in [
        ("on_pre_broadcast", &action.on_pre_broadcast),
        ("on_post_broadcast", &action.on_post_broadcast),
    ] {
        if let Some(hook) = hook {
            check_hook(report, &format!("{loc}.{field}"), hook, action);
        }
    }
    for input in action.inputs.iter().flatten() {
        if let Some(hook) = &input.on_resolved {
            check_hook(
                report,
                &format!("{loc}.inputs.{}.on_resolved", input.id),
                hook,
                action,
            );
        }
    }

    // The converse of the check inside `check_hook`: a param that declares
    // `compute: {"type": "hook"}` is promising that some hook fills it. If none does, the
    // param is simply never set — and because it is also never prompted, the run reaches
    // PSET build with a hole in it rather than asking the user for anything.
    let hook_targets: BTreeSet<&str> = [&action.on_pre_broadcast, &action.on_post_broadcast]
        .into_iter()
        .flatten()
        .chain(
            action
                .inputs
                .iter()
                .flatten()
                .filter_map(|i| i.on_resolved.as_ref()),
        )
        .flat_map(|h| h.set.keys())
        .filter_map(|t| t.strip_prefix("params."))
        .collect();
    for (name, def) in action.params.iter().flatten() {
        if def.compute.as_ref().is_some_and(|c| c.is_hook())
            && !hook_targets.contains(name.as_str())
        {
            report.error(
                format!("{loc}.params.{name}"),
                "declares compute {\"type\": \"hook\"} but no hook in this action sets \
                 'params.{name}' — it would never be given a value, and it is not prompted for either"
                    .replace("{name}", name),
            );
        }
    }

    // --- Constructors -----------------------------------------------------
    // An action carrying `create_instance` is a constructor, and it constructs an
    // instance of the template it is declared in. A standalone action has no
    // enclosing template, so there is nothing for it to construct.
    if action.create_instance.is_some() && !in_template {
        report.error(
            format!("{loc}.create_instance"),
            "create_instance is only legal on an action inside a contract template;              the instance created is always of that template",
        );
    }
}

/// Whether an L-BTC surplus this action produces would have somewhere to go.
///
/// Three spellings give it a home, and the builder accepts no others: an output with
/// `"destination": "change"`, an `allow_change` setting that covers the policy asset, or an
/// `amount_sat` that references the reserved `fee` keyword — which sizes an output to
/// consume the inputs exactly, as a recursive covenant does.
///
/// With none of the three, the action builds only when its inputs happen to equal its
/// outputs plus a fee nobody knows until the transaction is sized. Worth catching here
/// because the failure otherwise arrives after coin selection and covenant compilation —
/// and because before `allow_change` existed, that same manifest quietly paid the
/// difference to a miner.
///
/// Deliberately lenient in one place: any declared change output counts, whatever asset it
/// names. An `asset` is usually a reference (`instance.COLLATERAL_ASSET_ID`) that resolves
/// only against a network, so refusing to guess is what keeps this from erroring on a
/// manifest that works. An action that declares change for a token but not for L-BTC still
/// gets caught — by the builder, where the assets are known.
fn lbtc_surplus_has_a_home(action: &Action) -> bool {
    if action.allow_change != crate::manifest::AllowChange::None {
        return true;
    }
    action.outputs.iter().flatten().any(|output| {
        output.destination.as_str() == Some("change")
            || output
                .amount_sat
                .as_ref()
                .is_some_and(amount_uses_fee_keyword)
    })
}

// ---------------------------------------------------------------------------
// Clear-signing UI budget
// ---------------------------------------------------------------------------

/// Maximum length of a per-leg `ui.label`.
///
/// A net-effect row renders as `± <amount> <symbol>  <label>`. On an 80-column
/// terminal the amount and symbol claim roughly the first 20 columns, so 64 leaves
/// the label a full line with margin. Labels do not interpolate, so this is a plain
/// character count.
pub const MAX_UI_LABEL: usize = 64;

/// Maximum **worst-case rendered** length of an `ui.action` summary.
///
/// `ui.action` is a template, so its authored length is not what a signer reads.
/// The budget is computed by substituting each `{token}` with the widest value it
/// could resolve to — see [`UI_TOKEN_AMOUNT_WIDTH`] and [`UI_TOKEN_SYMBOL_WIDTH`].
pub const MAX_UI_ACTION_RENDERED: usize = 160;

/// Widest rendering of a bare `{ref}` that resolves to a number.
///
/// `u64::MAX` is 18446744073709551615 — 20 digits. `format_amount` may insert a
/// decimal point for a non-zero precision (`184467440737.09551615`), so the worst
/// case is 21 characters. This is the "max number of 0s" bound.
pub const UI_TOKEN_AMOUNT_WIDTH: usize = 21;

/// Widest rendering of a `{ref:symbol}` token.
///
/// A known asset renders its ticker (`tL-BTC`); an unknown one renders an elided
/// id (`38fca2…50a5`, 11 chars). 12 leaves room for a wallet's own registry to
/// substitute a slightly longer friendly tag without blowing the budget.
pub const UI_TOKEN_SYMBOL_WIDTH: usize = 12;

/// Width of an untagged 32-byte value rendered in full: 64 hex characters.
///
/// This is why [`check_ui_action`] requires `:symbol` on asset-typed references —
/// a bare `{instance.SOME_ASSET_ID}` puts all 64 characters on the signer's screen
/// and defeats any budget.
pub const UI_RAW_HASH_WIDTH: usize = 64;

/// Manifest types that are 32-byte values and must never be rendered raw.
const HASHED_TYPES: &[&str] = &["liquid.asset_id", "bytes32", "pubkey", "u256"];

/// Split a `ui.action` template into its literal text and its `{token}` list.
fn split_template(template: &str) -> (String, Vec<String>) {
    let mut literal = String::new();
    let mut tokens = Vec::new();
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        literal.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            literal.push_str(&rest[open..]);
            return (literal, tokens);
        };
        tokens.push(after[..close].to_string());
        rest = &after[close + 1..];
    }
    literal.push_str(rest);
    (literal, tokens)
}

/// Check one action's `ui` metadata: label lengths, the rendered-width budget, and
/// that every asset-typed reference is tagged `:symbol`.
///
/// `field_types` maps a reference name (template field or action param) to its
/// declared manifest type, so `{instance.X}` can be classified.
fn check_ui(
    report: &mut Report,
    loc: &str,
    action: &Action,
    field_types: &std::collections::BTreeMap<String, String>,
) {
    // -- per-leg labels ---------------------------------------------------
    let mut check_label = |leg_loc: String, label: Option<&str>| {
        if let Some(label) = label {
            let len = label.chars().count();
            if len > MAX_UI_LABEL {
                report.error(
                    leg_loc,
                    format!(
                        "ui.label is {len} chars, over the {MAX_UI_LABEL}-char budget \
                         (it shares a line with the amount and asset symbol)"
                    ),
                );
            }
        }
    };
    for input in action.inputs.iter().flatten() {
        check_label(format!("{loc}.inputs.{}", input.id), input.ui_label());
    }
    for output in action.outputs.iter().flatten() {
        check_label(format!("{loc}.outputs.{}", output.id), output.ui_label());
    }

    // -- action summary ---------------------------------------------------
    let Some(template) = action.intent.as_deref() else {
        return;
    };
    let uloc = format!("{loc}.intent");
    let (literal, tokens) = split_template(template);

    let mut worst = literal.chars().count();
    for token in &tokens {
        let (reference, modifier) = match token.split_once(':') {
            Some((r, m)) => (r.trim(), Some(m.trim())),
            None => (token.trim(), None),
        };
        // `instance.X` / `params.X` → X; a bare name stays as-is.
        let key = reference.rsplit('.').next().unwrap_or(reference);
        let declared = field_types.get(key).map(String::as_str);
        let is_hashed = declared.is_some_and(|t| HASHED_TYPES.contains(&t));

        match modifier {
            Some("symbol") => worst += UI_TOKEN_SYMBOL_WIDTH,
            Some(other) => {
                report.warn(
                    &uloc,
                    format!("unknown token modifier ':{other}' in '{{{token}}}'"),
                );
                worst += UI_TOKEN_AMOUNT_WIDTH;
            }
            None if is_hashed => {
                // The whole point of the tag: a wallet substitutes a friendly name
                // for the id. Rendered raw this is 64 characters of hex.
                report.error(
                    &uloc,
                    format!(
                        "'{{{token}}}' is a {} and must be tagged '{{{reference}:symbol}}' — \
                         rendered raw it is {UI_RAW_HASH_WIDTH} hex characters, and a wallet \
                         cannot substitute a friendly asset name",
                        declared.unwrap_or("32-byte value"),
                    ),
                );
                worst += UI_RAW_HASH_WIDTH;
            }
            None => worst += UI_TOKEN_AMOUNT_WIDTH,
        }
    }

    if worst > MAX_UI_ACTION_RENDERED {
        report.error(
            &uloc,
            format!(
                "worst-case rendered length is {worst} chars, over the \
                 {MAX_UI_ACTION_RENDERED}-char budget ({} literal + {} token(s) at up to \
                 {UI_TOKEN_AMOUNT_WIDTH} chars each)",
                literal.chars().count(),
                tokens.len(),
            ),
        );
    }
}

/// Witness `type` values the runtime knows how to consume. Anything else is
/// silently ignored by covenant satisfaction, so flag it here.
///
/// - `simplicityhl` — a concrete witness value (`build_witness_values_from_types`)
/// - `Signature`    — a computed BIP340 signature (`inject_computed_signatures`)
/// - `taproot_leaf` — selects the spend leaf (e.g. `SPEND_PATH`)
const KNOWN_WITNESS_TYPES: &[&str] = &["simplicityhl", "Signature", "taproot_leaf"];

/// Validate an input's (or action's) `witnesses` map.
///
/// Shape only — whether each entry is something the runtime can consume. Whether the *set*
/// of entries matches the program's witness list is [`validate_programs`], which needs the
/// `.simf` files to answer.
///
/// The runtime feeds a witness to the BitMachine when its definition is an object carrying a
/// recognized `type`, or the bare string `"unused"`. Anything else — `"FOO": 1`, an object
/// with no `type` — is rejected at run time, but only for the input being finalized and only
/// once a `run` has got that far, so it is worth catching here.
/// Validate an input's `issuance` block.
///
/// `entropy` gets the attention: without it a reissuance can only get its entropy from an
/// outpoint pin in the instance file, and that pin applies to every action sharing the
/// input id — so it keeps resolving to a UTXO that was spent several actions ago.
fn check_issuance(report: &mut Report, loc: &str, issuance: &Option<Value>) {
    let Some(issuance) = issuance else { return };
    let Some(map) = issuance.as_object() else {
        report.error(loc.to_string(), "issuance must be an object");
        return;
    };

    let kind = map.get("kind").and_then(Value::as_str);
    match kind {
        Some("new") | Some("reissue") => {}
        Some(other) => report.error(
            loc.to_string(),
            format!("unknown issuance kind '{other}' (expected \"new\" or \"reissue\")"),
        ),
        None => report.error(
            loc.to_string(),
            "issuance is missing a string \"kind\" (\"new\" or \"reissue\") and will be ignored at run time",
        ),
    }

    for key in ["entropy", "issued_asset"] {
        let Some(v) = map.get(key) else { continue };
        if !v.is_string() {
            report.error(
                format!("{loc}.{key}"),
                format!("{key} must be a reference string, e.g. \"instance.YES_ISSUANCE_ENTROPY\""),
            );
        }
        // A new issuance DERIVES its entropy from the outpoint being spent; naming one
        // would read as pinning a value that is in fact ignored.
        if kind == Some("new") {
            report.error(
                format!("{loc}.{key}"),
                format!(
                    "'{key}' applies to a reissuance; a new issuance derives its entropy from \
                     the outpoint it spends"
                ),
            );
        }
    }

    if kind == Some("reissue") && !map.contains_key("entropy") {
        report.warn(
            loc.to_string(),
            "no \"entropy\" reference — this reissuance can only run if the instance file \
             carries issuance_entropy under provided_inputs, which also pins the outpoint \
             for every action sharing this input id",
        );
    }
}

fn check_witnesses(report: &mut Report, loc: &str, witnesses: &Option<Value>) {
    let Some(witnesses) = witnesses else { return };
    let Some(map) = witnesses.as_object() else {
        report.error(
            loc.to_string(),
            "witnesses must be an object (name → definition)",
        );
        return;
    };
    for (name, def) in map {
        let wloc = format!("{loc}.{name}");
        // The one legal scalar: `"NAME": "unused"` declares a witness this path never reads.
        if def.as_str() == Some(crate::covenant::UNUSED_WITNESS) {
            continue;
        }
        let Some(obj) = def.as_object() else {
            report.error(
                wloc,
                format!(
                    "witness '{name}' must be an object like \
                     {{\"type\": \"simplicityhl\", \"simplicity_type\": \"u32\", \"value\": \"1\"}}, \
                     or the bare string \"{}\" if this path never reads it",
                    crate::covenant::UNUSED_WITNESS
                ),
            );
            continue;
        };
        match obj.get("type").and_then(Value::as_str) {
            None => report.error(
                wloc,
                format!(
                    "witness '{name}' is missing a string \"type\" and will be ignored at run time"
                ),
            ),
            Some("simplicityhl") => {
                let value_ok = obj
                    .get("value")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty());
                if !value_ok {
                    report.error(
                        wloc,
                        format!(
                            "simplicityhl witness '{name}' is missing a non-empty string \"value\""
                        ),
                    );
                }
            }
            Some("Signature") => {
                if obj.get("sig_type").and_then(Value::as_str).is_none() {
                    report.error(
                        wloc,
                        format!("Signature witness '{name}' is missing a string \"sig_type\""),
                    );
                }
            }
            Some("taproot_leaf") => {}
            Some(other) => report.warn(
                wloc,
                format!(
                    "witness '{name}' has unrecognized type '{other}' (expected one of: {})",
                    KNOWN_WITNESS_TYPES.join(", ")
                ),
            ),
        }
    }
}

/// Check one site's `args` against the `utxo_type` it names.
///
/// This is the check the whole params/args boundary exists to make possible. Before it, a
/// site supplied nothing and the derivation quietly read whatever the running action
/// happened to have in scope, so a missing value was not an error — it was a different
/// covenant address, which looks exactly like a correct one.
fn check_utxo_site(
    report: &mut Report,
    utxo_types: &std::collections::BTreeMap<String, crate::manifest::UtxoType>,
    loc: &str,
    type_name: &str,
    site: &Value,
) {
    let Some(ut) = utxo_types.get(type_name) else {
        return;
    };
    let args = site
        .get(crate::manifest::SITE_ARGS_KEY)
        .and_then(Value::as_object);

    let Some(declared) = ut.params.as_ref() else {
        // `args` against a type with no interface binds nothing at all. Silently ignoring
        // it would leave the author believing they had set something.
        if args.is_some() {
            report.error(
                loc.to_string(),
                format!("'args' has nothing to bind: utxo_type '{type_name}' declares no `params`"),
            );
        }
        return;
    };

    if let Some(args) = args {
        for name in args.keys() {
            if !declared.contains_key(name) {
                report.error(
                    loc.to_string(),
                    format!(
                        "binds '{name}', which utxo_type '{type_name}' does not declare;                          declared: [{}]",
                        declared.keys().cloned().collect::<Vec<_>>().join(", ")
                    ),
                );
            }
        }
        for (name, value) in args {
            if !value.is_string() {
                report.error(
                    loc.to_string(),
                    format!("arg '{name}' must be a string expression, got {value}"),
                );
            }
        }
    }

    let missing: Vec<&str> = declared
        .iter()
        .filter(|(name, def)| {
            def.default.is_none() && !args.is_some_and(|a| a.contains_key(name.as_str()))
        })
        .map(|(name, _)| name.as_str())
        .collect();
    if !missing.is_empty() {
        report.error(
            loc.to_string(),
            format!(
                "does not bind [{}] of utxo_type '{type_name}', and they have no default —                  the address cannot be derived here",
                missing.join(", ")
            ),
        );
    }
}

/// Static checks on an output's `rangeproof_embed`.
///
/// A rangeproof message only exists on a confidential output, and the destinations the
/// engine never blinds cannot carry one at all. Catching that here means the author
/// hears about it from `validate`, not from a build that got as far as blinding.
fn check_rangeproof_embed(
    report: &mut Report,
    loc: &str,
    output: &crate::manifest::Output,
    embed: &crate::manifest::RangeproofEmbed,
) {
    use crate::manifest::RangeproofEmbed;

    let loc = format!("{loc}.rangeproof_embed");

    if let Some(kind) = output.never_blinded() {
        report.error(
            loc.clone(),
            format!("{kind} output is never blinded, so it has no rangeproof to carry a message"),
        );
    } else if output.confidential == Some(false) {
        report.error(
            loc.clone(),
            "output sets \"confidential\": false, so it has no rangeproof to carry a message",
        );
    }

    match embed {
        // Only a literal can be measured here; a reference is whatever it resolves to at
        // build time, and the engine checks the resolved length before blinding.
        RangeproofEmbed::Message(text) if !crate::eval::is_reference(text) => {
            if text.len() > crate::rangeproof::MAX_PAYLOAD {
                report.error(
                    loc,
                    format!(
                        "message is {} bytes; a rangeproof holds {}",
                        text.len(),
                        crate::rangeproof::MAX_PAYLOAD
                    ),
                );
            }
        }
        RangeproofEmbed::Nostr(nostr) => {
            use crate::manifest::NostrEmbed;

            if NostrEmbed::kind_name(nostr.kind()).is_none() {
                report.error(
                    format!("{loc}.nostr.kind"),
                    format!(
                        "kind {} may not be signed from a manifest; allowed: {}",
                        nostr.kind(),
                        NostrEmbed::KINDS
                            .iter()
                            .map(|(k, name)| format!("{k} ({name})"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                );
            }
            if let Some(spec) = &nostr.sign_with {
                if spec.trim() != "wallet"
                    && NostrEmbed::nip06_account(spec).is_none()
                    && !crate::eval::is_reference(spec)
                {
                    report.error(
                        format!("{loc}.nostr.sign_with"),
                        format!(
                            "unknown signing key '{spec}'; expected \"wallet\", a NIP-06 path \
                             (m/44h/1237h/<account>h/0/0), or a reference resolving to one"
                        ),
                    );
                }
            }
            // The event wraps its content in an id, a pubkey and a signature.
            let room = crate::rangeproof::MAX_PAYLOAD - crate::rangeproof::NOSTR_ENVELOPE_MIN;
            if nostr.content.len() > room && !crate::eval::is_reference(&nostr.content) {
                report.error(
                    format!("{loc}.nostr.content"),
                    format!(
                        "content is {} bytes; at most {room} fit once the event's id, pubkey \
                         and signature are added",
                        nostr.content.len(),
                    ),
                );
            }
        }
        _ => {}
    }
}

/// Validate an output `destination` and return whether it requires an explicit
/// `amount_sat` (covenant, wallet, address, and script_hash destinations do;
/// change, op_return/burn, fee, and conditional destinations do not).
fn check_destination(
    report: &mut Report,
    utxo_types: &std::collections::BTreeMap<String, crate::manifest::UtxoType>,
    referenced: &mut BTreeSet<String>,
    oloc: &str,
    destination: &Value,
) -> bool {
    match destination {
        // "change" auto-computes its amount; any other string is treated as a
        // wallet keyword or an address/param expression and needs an amount.
        Value::String(s) => s != "change",
        Value::Object(m) => {
            if let Some(name) = m.get("utxo_type").and_then(Value::as_str) {
                referenced.insert(name.to_string());
                if !utxo_types.contains_key(name) {
                    report.error(
                        oloc.to_string(),
                        format!("destination references unknown utxo_type '{name}'"),
                    );
                }
                check_utxo_site(report, utxo_types, oloc, name, destination);
                true
            } else if m.contains_key("script_hash") {
                true
            } else if let Some(t) = m.get("type").and_then(Value::as_str) {
                match t {
                    "op_return" | "burn" | "fee" => false,
                    other => {
                        report.error(
                            oloc.to_string(),
                            format!("unknown destination type '{other}'"),
                        );
                        false
                    }
                }
            } else if m.contains_key("if") {
                false // conditional — not checked
            } else {
                report.error(
                    oloc.to_string(),
                    format!("unrecognized destination: {destination}"),
                );
                false
            }
        }
        other => {
            report.error(
                oloc.to_string(),
                format!("destination must be a string or object, got {other}"),
            );
            false
        }
    }
}

/// Cross-check `requires` against what the manifest uses, and the manifest against its chain.
///
/// Two independent checks, because they fail for different reasons and need different
/// fixes:
///
/// 1. **`requires` vs. contents** — a covenant manifest that does not declare
///    `simplicity`. An error: `requires` is what a target gets checked against before a
///    build, so a gap here means the check passes and the broadcast fails. The reverse —
///    declaring what nothing uses — is a warning only, because inference reads field
///    presence rather than semantics and must not block a run on its own guess.
/// 2. **Contents vs. `chain`** — an issuance input on a Bitcoin manifest. An error, and
///    not expressible through `requires` at all: `chain: "bitcoin"` already says there is
///    no issuance, so there is nothing an author could add to `requires` to make it work.
///    The fix is to change the manifest or change the chain.
///
/// Namespaced capabilities are checked in neither direction. This crate cannot know what
/// `custom::my-feature` means, so it will not claim the manifest needs it, and will not
/// claim it does not.
fn check_capabilities(report: &mut Report, manifest: &Manifest) {
    let family = manifest.chain_family();
    let declared = &manifest.requires;
    let inferred = manifest.inferred_capabilities();

    for used in inferred.iter() {
        if !declared.contains(used) {
            report.error(
                "requires",
                format!(
                    "manifest uses '{used}' but does not declare it; add \"{used}\" to `requires`"
                ),
            );
        }
    }

    for extra in declared.iter() {
        // Only core capabilities can be judged unused — a namespaced one is satisfied by
        // machinery this crate has never seen, so silence is the only honest answer.
        if !extra.is_core() || inferred.contains(extra) {
            continue;
        }
        report.warn(
            "requires",
            format!("declares '{extra}' but nothing in this manifest appears to use it"),
        );
    }

    for m in manifest.chain_mismatches() {
        report.error(
            m.location.clone(),
            format!("uses {} but chain '{family}' has no {}", m.uses, m.missing),
        );
    }
}

/// Whether an output `amount_sat` formula references the reserved `fee` keyword
/// (as a whole token, so `fee_rate` or `coffee` don't match).
///
/// Shared by this module's surplus check, which reads it as one of the three ways an action can
/// give an L-BTC surplus a home. One definition, so the check and the transaction builder in `lifecycle` cannot
/// disagree about what counts as sizing an output by the fee.
pub fn amount_uses_fee_keyword(v: &serde_json::Value) -> bool {
    let s = match v {
        serde_json::Value::String(s) => s.as_str(),
        serde_json::Value::Object(m) => m.get("value").and_then(|x| x.as_str()).unwrap_or(""),
        _ => "",
    };
    s.split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|tok| tok == "fee")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::Manifest;

    /// Build a minimal manifest with the given `chain`/`requires` and one covenant type.
    fn caps_manifest(chain: &str, requires: &str, extra_out: &str) -> Manifest {
        Manifest::from_json_str(&format!(
            r#"{{ "manifest_version": "0.3.0", "protocol": "t",
                  "chain": "{chain}", "requires": {requires},
                  "utxo_types": {{ "v": {{ "description": "d",
                    "script": {{ "type": "simplicity", "source": "./x.simf" }} }} }},
                  "actions": {{ "A": {{ "outputs": [ {{ "id": "o0", "amount_sat": "1",
                    "destination": {{ "utxo_type": "v" }}{extra_out} }} ] }} }} }}"#
        ))
        .expect("manifest should parse")
    }

    fn messages(report: &Report) -> String {
        report
            .issues
            .iter()
            .map(|i| i.message.clone())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn a_covenant_manifest_must_declare_simplicity() {
        let report = validate(&caps_manifest("elements", r#"[]"#, ""));
        assert!(!report.is_ok(), "undeclared capability must be an error");
        assert!(
            messages(&report).contains("uses 'simplicity' but does not declare it"),
            "{}",
            messages(&report)
        );

        let report = validate(&caps_manifest("elements", r#"["simplicity"]"#, ""));
        assert!(report.is_ok(), "{:?}", report.issues);
    }

    /// The compiler is needed for a computed tapleaf hash as much as for a covenant output,
    /// so a manifest with no covenant `utxo_types` still requires `simplicity` when it
    /// computes one. Otherwise a wallet without a compiler would accept the manifest and
    /// fail partway through a run.
    #[test]
    fn a_computed_program_reference_requires_simplicity() {
        for compute in [
            r#"{ "type": "tapleaf", "simf": "./x.simf" }"#,
            r#"{ "type": "simf_fn", "simf": "./x.simf" }"#,
            r#"{ "type": "tapleaf", "program": "x" }"#,
        ] {
            let manifest = |requires: &str| {
                Manifest::from_json_str(&format!(
                    r#"{{ "manifest_version": "0.3.1", "protocol": "t", "chain": "elements",
                          "requires": {requires},
                          "programs": {{ "x": {{ "source": "./x.simf" }} }},
                          "actions": {{ "A": {{ "params": {{ "H": {{ "type": "u256",
                            "compute": {compute} }} }} }} }} }}"#
                ))
                .expect("manifest should parse")
            };
            let report = validate(&manifest("[]"));
            assert!(
                messages(&report).contains("uses 'simplicity' but does not declare it"),
                "{compute}: {}",
                messages(&report)
            );
            let report = validate(&manifest(r#"["simplicity"]"#));
            assert!(
                !messages(&report).contains("does not declare it"),
                "{compute}: {}",
                messages(&report)
            );
        }
    }

    /// Simplicity is legal to *declare* on Bitcoin — it is a specified soft fork, and
    /// whether a given node honours it is settled by the target, not by `validate`.
    #[test]
    fn declaring_simplicity_on_bitcoin_is_not_a_static_error() {
        let report = validate(&caps_manifest("bitcoin", r#"["simplicity"]"#, ""));
        assert!(report.is_ok(), "{:?}", report.issues);
    }

    /// The check that replaced the `multi-asset` capability. It reads `chain` directly, so
    /// there is nothing the author could add to `requires` to satisfy it — and the finding
    /// points at the field, not at the manifest.
    #[test]
    fn a_non_policy_asset_on_bitcoin_is_flagged_at_the_field() {
        let report = validate(&caps_manifest(
            "bitcoin",
            r#"["simplicity"]"#,
            r#", "asset": "38fca2d939696061a8f76d4e6b5eecd54e3b4221c846f24a6b279e79952850a5""#,
        ));
        assert!(!report.is_ok());
        let issue = report
            .issues
            .iter()
            .find(|i| i.message.contains("native assets"))
            .expect("asset mismatch must be reported");
        assert_eq!(issue.location, "actions.A.outputs.o0.asset");
        assert!(
            issue
                .message
                .contains("chain 'bitcoin' has no native assets"),
            "{}",
            issue.message
        );
        // Nothing suggests adding a capability, because no capability would help.
        assert!(
            !messages(&report).contains("to `requires`"),
            "{}",
            messages(&report)
        );
    }

    /// Naming the policy asset is single-asset behaviour and stays clean on Bitcoin — this
    /// is how the portable examples in this repo are written.
    #[test]
    fn naming_the_policy_asset_is_fine_on_bitcoin() {
        let report = validate(&caps_manifest(
            "bitcoin",
            r#"["simplicity"]"#,
            r#", "asset": "lbtc""#,
        ));
        assert!(report.is_ok(), "{:?}", report.issues);
    }

    #[test]
    fn issuance_and_blinding_on_bitcoin_are_flagged() {
        let m = Manifest::from_json_str(
            r#"{ "manifest_version": "0.3.0", "protocol": "t", "chain": "bitcoin",
                 "requires": [],
                 "actions": { "A": { "inputs": [ { "id": "i0", "utxo_source": "wallet",
                   "issuance": { "kind": "new", "asset_amount_sat": "1",
                                 "inflation_amount_sat": "0" } } ],
                   "outputs": [ { "id": "o0", "amount_sat": "1", "destination": "wallet",
                                  "confidential": true } ] } } }"#,
        )
        .expect("manifest should parse");
        let report = validate(&m);
        let msg = messages(&report);
        assert!(msg.contains("has no asset issuance"), "{msg}");
        assert!(msg.contains("has no confidential amounts"), "{msg}");
        // ...and all of it is clean on Elements, with no `requires` entries needed.
        let elements = Manifest::from_json_str(
            r#"{ "manifest_version": "0.3.0", "protocol": "t", "chain": "liquid",
                 "actions": { "A": { "inputs": [ { "id": "i0", "utxo_source": "wallet",
                   "issuance": { "kind": "new", "asset_amount_sat": "1",
                                 "inflation_amount_sat": "0" } } ],
                   "outputs": [ { "id": "o0", "amount_sat": "1", "destination": "wallet",
                                  "confidential": true } ] } } }"#,
        )
        .expect("manifest should parse");
        assert!(
            elements.chain_mismatches().is_empty(),
            "{:?}",
            elements.chain_mismatches()
        );
    }

    #[test]
    fn declaring_more_than_you_use_is_only_a_warning() {
        // No covenant types, but `simplicity` declared.
        let m = Manifest::from_json_str(
            r#"{ "manifest_version": "0.3.0", "protocol": "t", "chain": "bitcoin",
                 "requires": ["simplicity"],
                 "actions": { "Pay": { "outputs": [ { "id": "o0", "amount_sat": "1000",
                   "destination": "wallet" } ] } } }"#,
        )
        .expect("manifest should parse");
        let report = validate(&m);
        assert!(
            report.is_ok(),
            "overdeclaring must not block a run: {:?}",
            report.issues
        );
        assert!(
            messages(&report).contains("declares 'simplicity' but nothing"),
            "{}",
            messages(&report)
        );
    }

    /// A namespaced capability is judged in neither direction: never inferred, never
    /// reported unused. This crate does not know what it means, and guessing either way
    /// would be worse than silence.
    #[test]
    fn a_namespaced_capability_is_carried_without_judgement() {
        let report = validate(&caps_manifest(
            "elements",
            r#"["simplicity", "custom::my-feature"]"#,
            "",
        ));
        assert!(report.is_ok(), "{:?}", report.issues);
        assert!(
            !messages(&report).contains("custom::my-feature"),
            "an unknown-but-valid namespace must not be second-guessed: {}",
            messages(&report)
        );
    }

    /// A manifest that declares nothing and uses nothing is portable to stock Bitcoin —
    /// the case that motivates `requires` having a meaningful empty value.
    #[test]
    fn a_plain_manifest_validates_on_bitcoin() {
        let m = Manifest::from_json_str(
            r#"{ "manifest_version": "0.3.0", "protocol": "t", "chain": "bitcoin",
                 "requires": [],
                 "actions": { "Pay": { "outputs": [ { "id": "o0", "amount_sat": "1000",
                   "destination": "wallet", "asset": "lbtc" } ] } } }"#,
        )
        .expect("manifest should parse");
        let report = validate(&m);
        assert!(
            report.is_ok() && !messages(&report).contains("requires"),
            "a plain payment manifest must raise no capability findings: {}",
            messages(&report)
        );
    }

    /// Every site that names a closed `utxo_type` must bind what that type requires —
    /// statically, before a run derives an address from a value nobody supplied.
    #[test]
    fn sites_must_bind_a_closed_utxo_types_required_params() {
        let validate_site = |dest: &str| {
            let manifest = Manifest::from_json_str(&format!(
                r#"{{ "manifest_version": "0.3.0", "protocol": "t",
                      "requires": ["simplicity"],
                      "actions": {{ "A": {{
                        "params": {{ "claim": {{ "type": "bytes32" }} }},
                        "outputs": [ {{ "id": "o0", "amount_sat": "1", "destination": {dest} }} ] }} }},
                      "utxo_types": {{ "vault": {{
                        "description": "d",
                        "params": {{ "STATE": {{ "type": "bytes32", "default": "0xff" }},
                                     "DEBT":  {{ "type": "u64" }} }},
                        "script": {{ "type": "simplicity", "source": "./x.simf" }} }} }} }}"#
            ))
            .expect("manifest should parse");
            validate(&manifest)
        };

        // `DEBT` has no default and is not bound.
        let report = validate_site(r#"{ "utxo_type": "vault" }"#);
        let msg = report
            .issues
            .iter()
            .map(|i| i.message.clone())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!report.is_ok(), "unbound required param must be an error");
        assert!(msg.contains("DEBT"), "{msg}");
        assert!(!msg.contains("STATE"), "STATE has a default: {msg}");

        // Bound → clean. `STATE` still takes its default.
        let report =
            validate_site(r#"{ "utxo_type": "vault", "args": { "DEBT": "params.claim" } }"#);
        assert!(report.is_ok(), "{:?}", report.issues);

        // A misspelled binding is an error, not a silent no-op.
        let report =
            validate_site(r#"{ "utxo_type": "vault", "args": { "DEBT": "1", "STAT": "0x00" } }"#);
        let msg = report
            .issues
            .iter()
            .map(|i| i.message.clone())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(msg.contains("STAT"), "{msg}");

        // `args` against a type with no interface binds nothing — say so.
        let manifest = Manifest::from_json_str(
            r#"{ "manifest_version": "0.3.0", "protocol": "t",
                 "actions": { "A": { "outputs": [ { "id": "o0", "amount_sat": "1",
                   "destination": { "utxo_type": "plain", "args": { "X": "1" } } } ] } },
                 "utxo_types": { "plain": { "description": "d",
                   "script": { "type": "simplicity", "source": "./x.simf" } } } }"#,
        )
        .unwrap();
        let report = validate(&manifest);
        let msg = report
            .issues
            .iter()
            .map(|i| i.message.clone())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(msg.contains("declares no `params`"), "{msg}");
    }

    /// A rangeproof message only exists on a confidential output. Every destination the
    /// engine never blinds must be told so here, not several steps into a build.
    #[test]
    fn a_rangeproof_embed_needs_something_to_embed_into() {
        let validate_output = |output: &str| {
            let manifest = Manifest::from_json_str(&format!(
                r#"{{ "manifest_version": "0.3.1", "protocol": "t",
                      "requires": ["embed"],
                      "actions": {{ "A": {{ "outputs": [ {output} ] }} }} }}"#
            ))
            .expect("manifest should parse");
            let report = validate(&manifest);
            report
                .issues
                .iter()
                .map(|i| i.message.clone())
                .collect::<Vec<_>>()
                .join("\n")
        };

        for (output, expect) in [
            (
                r#"{"id":"o","destination":"change","asset":"lbtc","rangeproof_embed":"x"}"#,
                "a change output is never blinded",
            ),
            (
                r#"{"id":"o","destination":{"type":"op_return"},"asset":"lbtc","rangeproof_embed":"x"}"#,
                "an OP_RETURN output is never blinded",
            ),
            (
                r#"{"id":"o","destination":{"type":"burn"},"asset":"lbtc","rangeproof_embed":"x"}"#,
                "a burn output is never blinded",
            ),
            (
                r#"{"id":"o","destination":{"type":"fee"},"asset":"lbtc","rangeproof_embed":"x"}"#,
                "the fee output is never blinded",
            ),
            (
                r#"{"id":"o","destination":{"script_hash":"params.h"},"amount_sat":"1","rangeproof_embed":"x"}"#,
                "a script_hash output is never blinded",
            ),
            (
                r#"{"id":"o","destination":"wallet","amount_sat":"1","confidential":false,"rangeproof_embed":"x"}"#,
                "\"confidential\": false",
            ),
        ] {
            let msg = validate_output(output);
            assert!(
                msg.contains(expect),
                "expected '{expect}' for {output}, got: {msg}"
            );
        }

        // The one that should be clean: a confidential wallet output.
        let msg = validate_output(
            r#"{"id":"o","destination":"wallet","amount_sat":"1","rangeproof_embed":"x"}"#,
        );
        assert!(
            msg.is_empty(),
            "a confidential wallet output may carry a message: {msg}"
        );
    }

    /// Capacity and key names are checkable without a wallet when they are literals —
    /// and must not be second-guessed when they are references, whose value is only
    /// known at build time.
    #[test]
    fn a_rangeproof_embed_is_measured_only_when_it_is_a_literal() {
        let validate_embed = |embed: &str| {
            // An embed needs its capabilities declared; that rule has its own test.
            let requires = if embed.contains("nostr") {
                r#"["embed", "nostr"]"#
            } else {
                r#"["embed"]"#
            };
            let manifest = Manifest::from_json_str(&format!(
                r#"{{ "manifest_version": "0.3.1", "protocol": "t", "requires": {requires},
                      "actions": {{ "A": {{ "outputs": [ {{ "id": "o",
                        "destination": "wallet", "amount_sat": "1",
                        "rangeproof_embed": {embed} }} ] }} }} }}"#
            ))
            .expect("manifest should parse");
            let report = validate(&manifest);
            report
                .issues
                .iter()
                .map(|i| i.message.clone())
                .collect::<Vec<_>>()
                .join("\n")
        };

        let too_long = "x".repeat(crate::rangeproof::MAX_PAYLOAD + 1);
        assert!(validate_embed(&format!("\"{too_long}\"")).contains("a rangeproof holds 3125"));
        assert!(validate_embed(&format!(
            "\"{}\"",
            "x".repeat(crate::rangeproof::MAX_PAYLOAD)
        ))
        .is_empty());

        // A reference could resolve to anything; the engine checks the resolved length.
        assert!(validate_embed(r#""params.body""#).is_empty());
        assert!(
            validate_embed(r#"{"nostr":{"content":"hi","sign_with":"params.author"}}"#).is_empty()
        );

        for key in ["wallet", "m/44h/1237h/0h/0/0", "M/44'/1237'/7'/0/0"] {
            assert!(
                validate_embed(&format!(
                    r#"{{"nostr":{{"content":"hi","sign_with":"{key}"}}}}"#
                ))
                .is_empty(),
                "'{key}' is a valid signing key"
            );
        }
        // Anything else is refused, above all a path to one of the wallet's own keys.
        for key in [
            "treasurer",
            "oracle",
            "m/84h/1776h/0h/0/0",
            "m/44h/1237h/0h/0/1",
        ] {
            assert!(
                validate_embed(&format!(
                    r#"{{"nostr":{{"content":"hi","sign_with":"{key}"}}}}"#
                ))
                .contains(&format!("unknown signing key '{key}'")),
                "'{key}' must be refused"
            );
        }

        // A kind that edits a profile, a contact list or other events is not signable.
        assert!(
            validate_embed(r#"{"nostr":{"content":"hi","kind":30023}}"#).is_empty(),
            "a long-form article is allowed"
        );
        for kind in [0, 3, 5] {
            assert!(
                validate_embed(&format!(r#"{{"nostr":{{"content":"hi","kind":{kind}}}}}"#))
                    .contains(&format!("kind {kind} may not be signed")),
                "kind {kind} must be refused"
            );
        }

        // Content is measured against what is left once the event is wrapped around it.
        let room = crate::rangeproof::MAX_PAYLOAD - crate::rangeproof::NOSTR_ENVELOPE_MIN;
        let fits = format!(r#"{{"nostr":{{"content":"{}"}}}}"#, "x".repeat(room));
        let over = format!(r#"{{"nostr":{{"content":"{}"}}}}"#, "x".repeat(room + 1));
        assert!(validate_embed(&fits).is_empty());
        assert!(validate_embed(&over).contains("at most 2792 fit"));
    }

    /// Writing a rangeproof's message, and signing a nostr event to put there, are things a
    /// wallet may not do, so a manifest that asks for either says so in `requires`.
    #[test]
    fn a_rangeproof_embed_needs_its_capabilities() {
        let issues = |requires: &str, embed: &str| {
            let manifest = Manifest::from_json_str(&format!(
                r#"{{ "manifest_version": "0.3.1", "protocol": "t", "requires": {requires},
                      "actions": {{ "A": {{ "outputs": [ {{ "id": "o",
                        "destination": "wallet", "amount_sat": "1",
                        "rangeproof_embed": {embed} }} ] }} }} }}"#
            ))
            .expect("manifest should parse");
            messages(&validate(&manifest))
        };
        let embed = r#"["embed"]"#;
        let both = r#"["embed", "nostr"]"#;
        let nostr = r#"{"nostr":{"content":"hi"}}"#;

        assert!(issues("[]", r#""hello""#).contains("uses 'embed' but does not declare it"));
        assert!(issues(embed, r#""hello""#).is_empty());

        // The nostr form needs both: one to carry the event, one to sign it.
        assert!(issues(embed, nostr).contains("uses 'nostr' but does not declare it"));
        assert!(issues(r#"["nostr"]"#, nostr).contains("uses 'embed' but does not declare it"));
        assert!(issues(both, nostr).is_empty());
        assert!(issues(both, r#""hello""#).contains("declares 'nostr' but nothing"));
    }

    /// Bitcoin has no rangeproofs. A message there would be dropped without a word, so it
    /// is a chain mismatch.
    #[test]
    fn a_rangeproof_embed_is_refused_on_bitcoin() {
        let manifest = Manifest::from_json_str(
            r#"{ "manifest_version": "0.3.1", "protocol": "t", "chain": "bitcoin",
                 "actions": { "A": { "outputs": [ { "id": "o", "destination": "wallet",
                   "amount_sat": "1", "rangeproof_embed": "hello" } ] } } }"#,
        )
        .expect("manifest should parse");
        let mismatches = manifest.chain_mismatches();
        assert_eq!(mismatches.len(), 1, "{mismatches:?}");
        assert!(mismatches[0]
            .location
            .ends_with("outputs.o.rangeproof_embed"));
    }

    /// Build a manifest with a single action whose one wallet input carries the
    /// given `witnesses` JSON, then validate it.
    fn validate_with_input_witnesses(witnesses: Value) -> Report {
        let manifest: Manifest = serde_json::from_value(serde_json::json!({
            "manifest_version": "0.3.0",
            "protocol": "test",
            "actions": {
                "A": {
                    "inputs": [
                        { "id": "in0", "utxo_source": "wallet", "witnesses": witnesses }
                    ]
                }
            }
        }))
        .expect("test manifest should deserialize");
        validate(&manifest)
    }

    fn has_error_at(report: &Report, loc: &str) -> bool {
        report
            .issues
            .iter()
            .any(|i| i.severity == Severity::Error && i.location == loc)
    }

    #[test]
    fn bare_integer_witness_is_flagged() {
        // Regression: `"INPUT_ASSET_INDEX": 1` used to be silently zero-filled at
        // run time, producing a covenant failure with no static warning.
        let report = validate_with_input_witnesses(serde_json::json!({
            "INPUT_ASSET_INDEX": 1
        }));
        assert!(
            has_error_at(&report, "actions.A.inputs.in0.witnesses.INPUT_ASSET_INDEX"),
            "expected an error for the bare-integer witness, got: {:?}",
            report.issues
        );
    }

    #[test]
    fn well_formed_witnesses_pass() {
        let report = validate_with_input_witnesses(serde_json::json!({
            "INPUT_ASSET_INDEX": { "type": "simplicityhl", "simplicity_type": "u32", "value": "1" },
            "SIGNATURE": { "type": "Signature", "sig_type": "sig_hash_all" },
            "SPEND_PATH": { "type": "taproot_leaf", "source": { "type": "formula", "expr": "leaf" } }
        }));
        assert_eq!(report.errors(), 0, "unexpected errors: {:?}", report.issues);
    }

    #[test]
    fn unused_is_the_one_legal_bare_scalar() {
        let report = validate_with_input_witnesses(serde_json::json!({
            "ORACLE_SIGNATURE": "unused"
        }));
        assert_eq!(report.errors(), 0, "unexpected errors: {:?}", report.issues);
    }

    #[test]
    fn a_misspelled_unused_is_still_a_bare_scalar() {
        let report = validate_with_input_witnesses(serde_json::json!({
            "ORACLE_SIGNATURE": "unusued"
        }));
        assert!(has_error_at(
            &report,
            "actions.A.inputs.in0.witnesses.ORACLE_SIGNATURE"
        ));
    }

    /// The witness list a program declares, in the shape `validate_programs` reads it
    /// off a compiled `.simf`.
    fn program(entries: &[(&str, &str)]) -> std::collections::BTreeMap<String, String> {
        entries
            .iter()
            .map(|(n, t)| ((*n).to_string(), (*t).to_string()))
            .collect()
    }

    fn cross_check(program_witnesses: &[(&str, &str)], declared: Value) -> Report {
        let mut report = Report::default();
        check_witnesses_against_program(
            &mut report,
            "loc",
            "vault",
            &program(program_witnesses),
            &Some(declared),
        );
        report
    }

    #[test]
    fn a_witness_the_program_declares_must_appear() {
        let report = cross_check(
            &[("PATH", "Either<(), ()>"), ("SIGNATURE", "[u8; 64]")],
            serde_json::json!({
                "PATH": { "type": "simplicityhl", "value": "Left(())" }
            }),
        );
        assert!(has_error_at(&report, "loc"), "got: {:?}", report.issues);
        assert!(
            report.issues[0].message.contains("SIGNATURE"),
            "the message should name the missing witness: {}",
            report.issues[0].message
        );
    }

    #[test]
    fn unused_satisfies_the_cross_check() {
        let report = cross_check(
            &[("PATH", "Either<(), ()>"), ("SIGNATURE", "[u8; 64]")],
            serde_json::json!({
                "PATH": { "type": "simplicityhl", "value": "Left(())" },
                "SIGNATURE": "unused"
            }),
        );
        assert_eq!(report.errors(), 0, "unexpected errors: {:?}", report.issues);
    }

    #[test]
    fn a_witness_the_program_does_not_have_is_flagged() {
        // The half that used to be silent in the other direction: `witness_types.get()`
        // returned None and the entry was dropped, so a typo read as an omission.
        let report = cross_check(
            &[("PATH", "Either<(), ()>")],
            serde_json::json!({
                "PATH": { "type": "simplicityhl", "value": "Left(())" },
                "PTAH": { "type": "simplicityhl", "value": "Left(())" }
            }),
        );
        assert!(
            has_error_at(&report, "loc.PTAH"),
            "got: {:?}",
            report.issues
        );
    }

    #[test]
    fn taproot_leaf_is_not_matched_against_the_program() {
        // `SPEND_PATH` picks which tap leaf to spend. It lives in the same map but the
        // program never reads it, so it is exempt from both directions of the check.
        let report = cross_check(
            &[("PATH", "Either<(), ()>")],
            serde_json::json!({
                "PATH": { "type": "simplicityhl", "value": "Left(())" },
                "SPEND_PATH": { "type": "taproot_leaf", "source": { "type": "formula", "expr": "leaf" } }
            }),
        );
        assert_eq!(report.errors(), 0, "unexpected errors: {:?}", report.issues);
    }

    #[test]
    fn an_input_with_no_witnesses_at_all_is_flagged() {
        let mut report = Report::default();
        check_witnesses_against_program(
            &mut report,
            "loc",
            "vault",
            &program(&[("PATH", "Either<(), ()>")]),
            &None,
        );
        assert!(has_error_at(&report, "loc"), "got: {:?}", report.issues);
    }

    #[test]
    fn simplicityhl_without_value_is_flagged() {
        let report = validate_with_input_witnesses(serde_json::json!({
            "FOO": { "type": "simplicityhl", "simplicity_type": "u32" }
        }));
        assert!(has_error_at(&report, "actions.A.inputs.in0.witnesses.FOO"));
    }

    #[test]
    fn missing_type_is_flagged() {
        let report = validate_with_input_witnesses(serde_json::json!({
            "FOO": { "value": "1" }
        }));
        assert!(has_error_at(&report, "actions.A.inputs.in0.witnesses.FOO"));
    }

    #[test]
    fn unknown_type_is_a_warning_not_error() {
        let report = validate_with_input_witnesses(serde_json::json!({
            "FOO": { "type": "mystery" }
        }));
        assert_eq!(report.errors(), 0, "unexpected errors: {:?}", report.issues);
        assert!(report.warnings() >= 1);
    }

    // -- clear-signing UI budget ------------------------------------------

    /// Build a one-method contract template whose method carries the given `ui`,
    /// with `PRINCIPAL_ASSET_ID` (an asset) and `AMOUNT` (a u64) declared as fields.
    fn validate_with_ui(intent: Option<&str>, legs: Value) -> Report {
        let manifest: Manifest = Manifest::from_json_str(
            &serde_json::json!({
                "manifest_version": "0.3.0",
                "protocol": "test",
                "contract_templates": { "T": {
                    "fields": {
                        "PRINCIPAL_ASSET_ID": { "type": "liquid.asset_id" },
                        "AMOUNT": { "type": "u64" }
                    },
                    "actions": { "M": { "intent": intent, "outputs": legs } }
                }}
            })
            .to_string(),
        )
        .expect("test manifest should parse");
        validate(&manifest)
    }

    fn errors_at(report: &Report, loc: &str) -> Vec<String> {
        report
            .issues
            .iter()
            .filter(|i| i.severity == Severity::Error && i.location == loc)
            .map(|i| i.message.clone())
            .collect()
    }

    #[test]
    fn over_long_ui_label_is_an_error() {
        let long = "x".repeat(MAX_UI_LABEL + 1);
        let report = validate_with_ui(
            None,
            serde_json::json!([
                { "id": "o0", "destination": "change", "ui": { "label": long } }
            ]),
        );
        let errs = errors_at(&report, "contract_templates.T.actions.M.outputs.o0");
        assert!(
            errs.iter().any(|m| m.contains("over the")),
            "expected a label-length error, got: {:?}",
            report.issues
        );
    }

    #[test]
    fn label_at_the_budget_is_accepted() {
        let exact = "x".repeat(MAX_UI_LABEL);
        let report = validate_with_ui(
            None,
            serde_json::json!([
                { "id": "o0", "destination": "change", "ui": { "label": exact } }
            ]),
        );
        assert_eq!(report.errors(), 0, "unexpected errors: {:?}", report.issues);
    }

    #[test]
    fn untagged_asset_reference_is_an_error() {
        // The whole point of `:symbol`: a bare asset ref renders 64 hex characters
        // and gives a wallet nothing to substitute a friendly name for.
        let report = validate_with_ui(
            Some("send {instance.PRINCIPAL_ASSET_ID}"),
            serde_json::json!([]),
        );
        let errs = errors_at(&report, "contract_templates.T.actions.M.intent");
        assert!(
            errs.iter().any(|m| m.contains(":symbol")),
            "expected an untagged-asset error, got: {:?}",
            report.issues
        );
    }

    #[test]
    fn tagged_asset_reference_is_accepted() {
        let report = validate_with_ui(
            Some("send {instance.AMOUNT} {instance.PRINCIPAL_ASSET_ID:symbol}"),
            serde_json::json!([]),
        );
        assert_eq!(report.errors(), 0, "unexpected errors: {:?}", report.issues);
    }

    #[test]
    fn action_budget_counts_worst_case_not_template_length() {
        // Short template, but each bare numeric token can render 21 chars, so the
        // worst case is what must be measured.
        let tokens = "{instance.AMOUNT} ".repeat(8);
        let report = validate_with_ui(Some(tokens.as_str()), serde_json::json!([]));
        let errs = errors_at(&report, "contract_templates.T.actions.M.intent");
        assert!(
            errs.iter().any(|m| m.contains("worst-case rendered")),
            "expected a worst-case budget error, got: {:?}",
            report.issues
        );
    }

    #[test]
    fn create_instance_outside_a_template_is_an_error() {
        // A standalone action has no enclosing template, so there is nothing for it
        // to construct — and the old `create_instance.template` let it name any.
        let manifest: Manifest = Manifest::from_json_str(
            r#"{ "manifest_version": "0.3.0", "protocol": "t",
                 "actions": { "A": { "create_instance": { "fields": {} } } } }"#,
        )
        .expect("test manifest should parse");
        let report = validate(&manifest);
        assert!(
            errors_at(&report, "actions.A.create_instance")
                .iter()
                .any(|m| m.contains("inside a contract template")),
            "expected a placement error, got: {:?}",
            report.issues
        );
    }

    #[test]
    fn create_instance_inside_a_template_is_accepted() {
        let manifest: Manifest = Manifest::from_json_str(
            r#"{ "manifest_version": "0.3.0", "protocol": "t",
                 "contract_templates": { "T": { "fields": {},
                   "actions": { "A": { "create_instance": { "fields": {} } } } } } }"#,
        )
        .expect("test manifest should parse");
        assert_eq!(validate(&manifest).errors(), 0);
    }

    // -- hooks -------------------------------------------------------------

    /// Build a manifest whose single action carries `on_pre_broadcast.set`.
    ///
    /// `B` is declared as a hook param so these fixtures exercise the *value* rules
    /// without tripping the separate target-must-be-declared rule.
    fn validate_with_hook(set: Value) -> Report {
        validate_with_hook_and_params(
            set,
            serde_json::json!({ "B": { "type": "u64", "compute": { "type": "hook" } } }),
        )
    }

    fn validate_with_hook_and_params(set: Value, params: Value) -> Report {
        let manifest: Manifest = Manifest::from_json_str(
            &serde_json::json!({
                "manifest_version": "0.3.0",
                "protocol": "test",
                "actions": { "A": { "params": params, "on_pre_broadcast": { "set": set } } }
            })
            .to_string(),
        )
        .expect("test manifest should parse");
        validate(&manifest)
    }

    #[test]
    fn hook_accepts_expression_values_in_both_spellings() {
        // The bare string is what every existing hook already writes; the structured
        // form must mean the same thing.
        let report = validate_with_hook(serde_json::json!({
            "instance.A": "params.X * 2",
            "params.B": { "type": "expr", "expr": "params.X + 1" }
        }));
        assert_eq!(report.errors(), 0, "unexpected errors: {:?}", report.issues);
    }

    #[test]
    fn hook_target_must_name_a_declared_param() {
        // The typo hole this rule exists to close: before it, `params.TYPO` was accepted,
        // filled a slot nobody read, and surfaced later as a wrong covenant address.
        let report = validate_with_hook_and_params(
            serde_json::json!({ "params.TYPO": "params.X + 1" }),
            serde_json::json!({ "REAL": { "type": "u64", "compute": { "type": "hook" } } }),
        );
        assert!(
            errors_at(&report, "actions.A.on_pre_broadcast.set.params.TYPO")
                .iter()
                .any(|m| m.contains("declares no param")),
            "expected an undeclared-target error, got: {:?}",
            report.issues
        );
    }

    #[test]
    fn hook_param_with_no_hook_setting_it_is_an_error() {
        // The converse: declared as hook-supplied, but nothing supplies it. Since a hook
        // param is never prompted either, this reaches PSET build with a hole in it.
        let report = validate_with_hook_and_params(
            serde_json::json!({ "instance.A": "1 + 1" }),
            serde_json::json!({ "ORPHAN": { "type": "u64", "compute": { "type": "hook" } } }),
        );
        assert!(
            errors_at(&report, "actions.A.params.ORPHAN")
                .iter()
                .any(|m| m.contains("no hook in this action sets")),
            "expected an orphaned-hook-param error, got: {:?}",
            report.issues
        );
    }

    #[test]
    fn a_declared_hook_param_that_is_set_passes() {
        let report = validate_with_hook_and_params(
            serde_json::json!({ "params.FILLED": "params.X + 1" }),
            serde_json::json!({ "FILLED": { "type": "u64", "compute": { "type": "hook" } } }),
        );
        assert_eq!(report.errors(), 0, "unexpected errors: {:?}", report.issues);
    }

    #[test]
    fn hook_compute_is_not_a_value_a_hook_can_set() {
        // `{"type": "hook"}` declares where a value comes FROM; it is meaningless as the
        // value itself, and would otherwise be silently skipped at run time.
        let report = validate_with_hook_and_params(
            serde_json::json!({ "params.B": { "type": "hook" } }),
            serde_json::json!({ "B": { "type": "u64", "compute": { "type": "hook" } } }),
        );
        assert!(
            errors_at(&report, "actions.A.on_pre_broadcast.set.params.B")
                .iter()
                .any(|m| m.contains("declares that a hook SUPPLIES")),
            "expected a hook-as-value rejection, got: {:?}",
            report.issues
        );
    }

    #[test]
    fn hook_rejects_wallet_values() {
        // A wallet value differs per user; an instance field feeds covenant addresses.
        let report = validate_with_hook(serde_json::json!({
            "instance.KEY": { "type": "wallet", "wallet": "key" }
        }));
        assert!(
            errors_at(&report, "actions.A.on_pre_broadcast.set.instance.KEY")
                .iter()
                .any(|m| m.contains("wallet")),
            "expected a wallet rejection, got: {:?}",
            report.issues
        );
    }

    #[test]
    fn hook_rejects_tapleaf_and_simf_fn() {
        for spec in [
            serde_json::json!({ "type": "tapleaf", "simf": "./a.simf" }),
            serde_json::json!({ "type": "simf_fn", "simf": "./a.simf" }),
        ] {
            let report = validate_with_hook(serde_json::json!({ "instance.H": spec }));
            assert!(
                !errors_at(&report, "actions.A.on_pre_broadcast.set.instance.H").is_empty(),
                "expected a rejection, got: {:?}",
                report.issues
            );
        }
    }

    #[test]
    fn on_resolved_hooks_are_checked_too() {
        // The input hook and the action hook are one type now, so one rule covers both.
        let manifest: Manifest = Manifest::from_json_str(
            r#"{ "manifest_version": "0.3.0", "protocol": "t", "actions": { "A": { "inputs": [
                 { "id": "in0", "utxo_source": "wallet", "on_resolved": { "set": {
                   "instance.K": { "type": "wallet", "wallet": "key" } } } } ] } } }"#,
        )
        .expect("test manifest should parse");
        let report = validate(&manifest);
        assert!(
            !errors_at(&report, "actions.A.inputs.in0.on_resolved.set.instance.K").is_empty(),
            "expected the input hook to be checked, got: {:?}",
            report.issues
        );
    }

    // -----------------------------------------------------------------------
    // Change / fee balance
    // -----------------------------------------------------------------------

    /// One action named `Fund`, whose body is spliced in verbatim.
    fn report_for_action(body: &str) -> Report {
        let manifest = Manifest::from_json_str(&format!(
            r#"{{ "manifest_version": "0.3.0", "protocol": "t",
                  "actions": {{ "Fund": {{ {body} }} }} }}"#
        ))
        .expect("manifest should parse");
        validate(&manifest)
    }

    /// Only the surplus finding. The fixtures are minimal and trip other checks — an
    /// asset reference with no template to resolve it, say — which are not what is
    /// under test here.
    fn surplus_errors(report: &Report) -> Vec<String> {
        report
            .issues
            .iter()
            .filter(|i| {
                i.severity == Severity::Error && i.message.contains("nowhere for an L-BTC surplus")
            })
            .map(|i| i.message.clone())
            .collect()
    }

    const WALLET_INPUT: &str = r#""inputs": [ { "id": "in0", "utxo_source": "wallet" } ],"#;

    /// The mistake this check exists for: an action funded from a wallet UTXO, with
    /// fixed-amount outputs and nothing that says where the rest goes. The builder
    /// refuses it, but only after coin selection and covenant compilation — and before
    /// `allow_change` existed it handed the difference to a miner without a word. Here it
    /// is caught by a command that touches no wallet and no network.
    #[test]
    fn an_action_with_nowhere_to_put_a_surplus_is_an_error() {
        let report = report_for_action(&format!(
            r#"{WALLET_INPUT}
               "outputs": [ {{ "id": "o0", "destination": "wallet", "amount_sat": "10000" }} ]"#
        ));
        let found = surplus_errors(&report);
        assert_eq!(found.len(), 1, "{:?}", report.issues);
        assert!(found[0].contains("allow_change"), "{}", found[0]);
        assert!(found[0].contains("change output"), "{}", found[0]);
    }

    /// The three spellings that give a surplus a home. None may trip the check.
    #[test]
    fn allow_change_a_change_output_and_fee_sizing_each_satisfy_the_check() {
        let fixed_out = r#"{ "id": "o0", "destination": "wallet", "amount_sat": "10000" }"#;
        for body in [
            // `allow_change`, in both spellings that cover the policy asset.
            format!(r#""allow_change": "lbtc_only", {WALLET_INPUT} "outputs": [ {fixed_out} ]"#),
            format!(r#""allow_change": "any", {WALLET_INPUT} "outputs": [ {fixed_out} ]"#),
            // A declared change output. Its asset is a reference that resolves only
            // against a network, and it counts anyway — see `lbtc_surplus_has_a_home`.
            format!(
                r#"{WALLET_INPUT} "outputs": [ {fixed_out},
                   {{ "id": "chg", "destination": "change", "asset": "instance.COLLATERAL_ASSET_ID" }} ]"#
            ),
            // An output sized by the fee consumes the inputs exactly, which is how a
            // covenant that pins the fee's output index balances without change.
            format!(
                r#"{WALLET_INPUT} "outputs": [ {{ "id": "o0", "destination": "wallet",
                   "amount_sat": "inputs.in0.amount - fee" }} ]"#
            ),
        ] {
            let report = report_for_action(&body);
            assert!(
                surplus_errors(&report).is_empty(),
                "{body}\ngot: {:?}",
                report.issues
            );
        }
    }

    /// `fee_rate` is not the `fee` keyword — the builder matches whole tokens, and a
    /// check that read it more loosely would bless a manifest the build then refuses.
    #[test]
    fn a_fee_rate_reference_is_not_sizing_by_the_fee() {
        let report = report_for_action(&format!(
            r#"{WALLET_INPUT}
               "outputs": [ {{ "id": "o0", "destination": "wallet",
                              "amount_sat": "10000 * params.fee_rate" }} ]"#
        ));
        assert_eq!(surplus_errors(&report).len(), 1, "{:?}", report.issues);
    }

    /// An action missing its inputs or its outputs builds no transaction at all, and
    /// already fails for that reason. A second error saying the same thing twice from a
    /// different angle helps nobody.
    #[test]
    fn an_action_that_builds_no_transaction_is_left_alone() {
        let outputs_only = report_for_action(
            r#""outputs": [ { "id": "o0", "destination": "wallet", "amount_sat": "10000" } ]"#,
        );
        assert!(
            surplus_errors(&outputs_only).is_empty(),
            "{:?}",
            outputs_only.issues
        );

        let inputs_only =
            report_for_action(r#""inputs": [ { "id": "in0", "utxo_source": "wallet" } ]"#);
        assert!(
            surplus_errors(&inputs_only).is_empty(),
            "{:?}",
            inputs_only.issues
        );
    }
}
