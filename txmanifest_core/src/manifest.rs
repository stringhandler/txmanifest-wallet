#![allow(dead_code)]

use std::collections::BTreeMap;
use std::str::FromStr;

use anyhow::Context as _;
use schemars::JsonSchema;
use serde::Deserialize;
use simplicityhl::{UnstableFeature, UnstableFeatures};

use crate::chain::{Capabilities, Capability, ChainFamily};

// ---------------------------------------------------------------------------
// Top-level file
// ---------------------------------------------------------------------------

/// The manifest format version this build implements, as specified by ELIP-205.
///
/// This is the version of the *file format*, not of this crate. The two move
/// independently: a release that changes no format field leaves this alone, and a
/// format change lands here whether or not the crate version moved with it.
pub const FORMAT_VERSION: &str = "0.4.0";

/// Split a version string into `(major, minor)`, ignoring the patch and any
/// pre-release or build metadata.
fn parse_major_minor(version: &str) -> Option<(u64, u64)> {
    let core = version.trim().split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor))
}

/// Reject a manifest whose declared format version this build cannot read.
///
/// Semver, with the qualification semver itself places on initial development: a
/// differing major is incompatible, and **while the major is `0` a differing minor
/// is incompatible too**, because `0.y` puts the breaking changes in `y`. The patch
/// is ignored either way — that is what makes it a patch.
///
/// This has to be a hard error rather than a warning, because reading a file under
/// the wrong version's rules does not fail on its own. `0.1.0` declared
/// confidentiality per `utxo_type` and `0.2.0` declares it per output; a `0.1.0`
/// manifest that happens to use no removed field still parses clean here and then
/// builds a transaction with the wrong outputs blinded.
pub fn check_format_version(declared: &str) -> Result<(), String> {
    let (want_major, want_minor) =
        parse_major_minor(FORMAT_VERSION).expect("FORMAT_VERSION is a semver version");

    let Some((major, minor)) = parse_major_minor(declared) else {
        return Err(format!(
            "manifest_version \"{declared}\" is not a semver version; \
             this build implements {FORMAT_VERSION}"
        ));
    };

    // Above 0.x the minor is additive, so an older minor still reads. At 0.x it is not.
    let readable = major == want_major && (major != 0 || minor == want_minor);
    if readable {
        return Ok(());
    }

    Err(format!(
        "manifest_version \"{declared}\" is a different format from the {FORMAT_VERSION} this \
         build implements. While the major version is 0 the minor version carries the breaking \
         changes, so 0.1 and 0.2 are different formats rather than two revisions of one."
    ))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Version of the manifest **format** this file is written against, as
    /// specified by ELIP-205 — not the version of any tool that reads it.
    /// Checked against [`FORMAT_VERSION`] at parse time; see
    /// [`check_format_version`] for the compatibility rule.
    pub manifest_version: String,
    pub protocol: String,
    #[serde(rename = "$description")]
    pub description: Option<String>,
    /// Which ledger this protocol is written for: `"elements"` (or its alias `"liquid"`)
    /// or `"bitcoin"`. Defaults to [`ChainFamily::DEFAULT`] when absent.
    ///
    /// Declares the *family*, not the network — a protocol that works on Liquid works on
    /// Liquid testnet, and pinning one here would be wrong. The wallet's config picks the
    /// concrete [`crate::chain::Network`].
    pub chain: Option<ChainFamily>,
    /// The extensions this manifest needs, e.g. `["liquid"]` or
    /// `["simplicityhl", "acme::memo"]`.
    ///
    /// Every entry is must-understand: a wallet that does not implement one refuses the
    /// manifest.
    ///
    /// A manifest uses an extension if any key, or any param `type`, starts with the
    /// extension's prefix (`liquid.asset`), and each one it uses is listed here by name.
    /// Listing one never lists another: a manifest with `issuance.` and `liquid.` fields
    /// lists both. `validate` reports one that is used and not listed, because that
    /// passes a target check and then fails in the build. Listing what nothing uses is
    /// allowed.
    ///
    /// The empty default is the honest one and the useful one. A manifest that lists
    /// nothing describes a transaction in one coin with visible amounts — which is
    /// exactly the manifest that can target Bitcoin today, with no Simplicity activation.
    #[serde(default)]
    pub requires: Capabilities,
    /// The extensions this manifest's keys use: every prefixed key and every prefixed
    /// param `type`. Read off the document by [`Manifest::from_json_str`], not written in it.
    #[serde(skip)]
    #[schemars(skip)]
    pub uses: Capabilities,
    /// Strings written like a name (`params.x`) but without braces, as `(location, text)`.
    /// Each is literal text, which is rarely what its author meant, so `validate` warns
    /// about them. Read off the document by [`Manifest::from_json_str`].
    #[serde(skip)]
    #[schemars(skip)]
    pub unbraced: Vec<(String, String)>,
    /// SimplicityHL toolchain settings for this manifest's `.simf` programs.
    #[serde(rename = "simplicityhl.compiler")]
    pub simplicity_hl: Option<SimplicityHl>,
    /// Named Simplicity programs, each pinned by hash and optionally by compiler version.
    ///
    /// One of two ways to reference a program: a `utxo_type` script or a computed param
    /// names an entry here with `"program"`, instead of giving a `source` / `simf` path
    /// directly. Both forms may be mixed; see [`crate::programs`].
    #[serde(rename = "simplicityhl.programs")]
    pub programs: Option<BTreeMap<String, ProgramDef>>,
    pub utxo_types: Option<BTreeMap<String, UtxoType>>,
    /// Standalone actions that require no template instance (e.g. Prepare).
    #[serde(default)]
    pub actions: BTreeMap<String, Action>,
    /// Contract template definitions. Each template has typed fields and actions.
    /// An action carrying a `create_instance` block is a constructor for its template.
    pub contract_templates: Option<BTreeMap<String, ContractTemplate>>,
}

/// SimplicityHL toolchain settings — how the `.simf` programs are compiled, as
/// distinct from what the protocol does.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SimplicityHl {
    /// Whether covenant `.simf` programs are compiled with debug symbols included.
    ///
    /// This changes the program's CMR **and therefore every covenant address**, because
    /// `assert!`/`panic!` embed source info into `fail`-node commitments. Set it to match
    /// the toolchain of any protocol this manifest must interoperate with — e.g. `true`
    /// for simplicity-lending / `smplx-sdk`, which compiles with debug symbols on.
    ///
    /// Defaults to `false` (production; debug symbols are a transitional feature).
    #[serde(default)]
    pub debug_symbols: bool,

    /// Unstable SimplicityHL compiler features this manifest's programs are allowed to
    /// use — the manifest form of `simc -Z <name>`, one entry per feature:
    ///
    /// ```json
    /// "simplicity_hl": { "unstable_features": ["enums"] }
    /// ```
    ///
    /// The compiler rejects gated syntax unless the feature is enabled, so a program
    /// using `enum` fails to compile until `"enums"` is listed here. Enabling a feature
    /// the programs don't use is harmless: this only lifts a restriction, it never
    /// changes generated code, and therefore never changes a CMR or covenant address.
    ///
    /// Manifest-wide rather than per-`utxo_type`, mirroring `simc`'s own per-invocation
    /// `-Z` flag — the whole point of a gate is that a reader can see, in one place,
    /// which unstable syntax this protocol depends on.
    ///
    /// Defaults to empty: nothing unstable is enabled.
    #[serde(default)]
    pub unstable_features: Vec<UnstableFeatureName>,

    /// The SimplicityHL versions every program in this manifest is written for, as a
    /// semver requirement (`"0.7.1"` means `^0.7.1`, as in Cargo and in SimplicityHL's own
    /// `simc "<range>";` directive).
    ///
    /// A per-program `simplicity_hl_version` overrides this, and this overrides a
    /// program's own `simc` directive. It can only *narrow* that directive, never widen
    /// it: the compiler still refuses a source whose directive it does not satisfy.
    /// What this adds is a requirement a wallet can check from the manifest alone, and
    /// one that covers sources which cannot be edited to carry a directive — a byte-exact
    /// copy of another protocol's program, say, where any added line would move every
    /// debug-symbol position and with it the program's address.
    pub version: Option<String>,
}

/// One entry of [`SimplicityHl::unstable_features`], parsed straight into the compiler's
/// own [`UnstableFeature`] so the manifest and the toolchain cannot disagree about which
/// names exist.
///
/// Both directions of drift are therefore load-time errors, which is the intent: a
/// misspelling (`"enum"`), and a feature that has since *stabilized* upstream — the
/// variant is deleted on stabilization, and the stale `-Z` name it leaves behind in a
/// manifest is no longer meaningful.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnstableFeatureName(pub UnstableFeature);

impl<'de> Deserialize<'de> for UnstableFeatureName {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        UnstableFeature::from_str(&raw).map(Self).map_err(|_| {
            serde::de::Error::custom(format!(
                "unknown SimplicityHL unstable feature '{raw}'; known features: {}",
                known_unstable_feature_names().join(", ")
            ))
        })
    }
}

impl JsonSchema for UnstableFeatureName {
    fn schema_name() -> String {
        "UnstableFeatureName".to_string()
    }

    fn json_schema(_gen: &mut schemars::gen::SchemaGenerator) -> schemars::schema::Schema {
        // Enumerated from the compiler's own list rather than hand-copied, so the
        // published schema tracks the toolchain the same way the parser does.
        schemars::schema::SchemaObject {
            instance_type: Some(schemars::schema::InstanceType::String.into()),
            enum_values: Some(
                UnstableFeature::ALL
                    .iter()
                    .map(|feature| serde_json::Value::String(feature.to_string()))
                    .collect(),
            ),
            metadata: Some(Box::new(schemars::schema::Metadata {
                description: Some(unstable_feature_descriptions()),
                ..Default::default()
            })),
            ..Default::default()
        }
        .into()
    }
}

/// Every `-Z` name the linked compiler accepts, for error messages.
fn known_unstable_feature_names() -> Vec<String> {
    UnstableFeature::ALL
        .iter()
        .map(UnstableFeature::to_string)
        .collect()
}

/// `name — what it enables` for each feature, as the schema's description.
fn unstable_feature_descriptions() -> String {
    let mut out = String::from("Unstable SimplicityHL compiler feature (`simc -Z <name>`).");
    for feature in UnstableFeature::ALL {
        out.push_str(&format!("\n- {feature} — {}", feature.description()));
    }
    out
}

/// The marker that makes a key an annotation: `$comment`, `$schema`, `$description`,
/// `$acme::registry.icon`.
///
/// An annotation is left out of the manifest id, needs no entry in `requires`, and is
/// removed before anything that builds or displays a transaction sees the manifest, so it
/// cannot change one. See `docs/decisions/0003-annotations-and-manifest-id.md`.
pub const ANNOTATION_MARKER: char = '$';

/// The one annotation the model keeps: developer prose, shown by tools that list or
/// document a manifest and never on a confirmation screen. It is kept only where the
/// format defines it; anywhere else it is an unknown key like any other.
pub const DESCRIPTION_KEY: &str = "$description";

/// Whether `key` is an annotation.
pub fn is_annotation(key: &str) -> bool {
    key.starts_with(ANNOTATION_MARKER)
}

/// Remove what the model never reads, and note which extensions the manifest uses.
///
/// - Every annotation goes, at any depth, except [`DESCRIPTION_KEY`].
/// - Every field of a proprietary extension (`acme::memo.text`) goes too. This build
///   cannot act on one, so the extension must be in `requires`, where a target that does
///   not provide it refuses the manifest.
///
/// `uses` collects the extension of every prefixed key and of every prefixed param
/// `type`, which is the whole definition of a manifest using an extension.
fn strip_and_scan(value: &mut serde_json::Value, uses: &mut Capabilities) {
    match value {
        serde_json::Value::Object(map) => {
            map.retain(|key, _| key == DESCRIPTION_KEY || !is_annotation(key));
            let mut proprietary = Vec::new();
            for (key, nested) in map.iter() {
                match Capability::of_key(key) {
                    Some(ext) => {
                        if !ext.is_core() {
                            proprietary.push(key.clone());
                        }
                        uses.insert(ext);
                    }
                    None => {
                        if key == "type" {
                            if let Some(ext) = nested.as_str().and_then(Capability::of_key) {
                                uses.insert(ext);
                            }
                        }
                    }
                }
            }
            for key in proprietary {
                map.remove(&key);
            }
            for nested in map.values_mut() {
                strip_and_scan(nested, uses);
            }
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(|v| strip_and_scan(v, uses)),
        _ => {}
    }
}

/// What the braces in a string mean, which depends only on where the string is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Braces {
    /// A value: in braces it is one expression, and otherwise it has no brace.
    Value,
    /// Text with expressions set into it: an action's `intent`, and a SimplicityHL
    /// witness's `value`. Each `{...}` is an expression where it stands.
    Template,
    /// An expression already: `{ "expr": ... }` says so with its key and takes no braces.
    Expression,
    /// Words for a person, which the wallet shows and never evaluates: `ui`, and the
    /// description of anything.
    Prose,
}

/// Hold every string in a manifest to the rule for braces (`docs/expressions.md`, "Where
/// expressions appear"), and collect the strings that look as if their braces were
/// forgotten.
///
/// The rule is about the text, so it is checked on the text: no field's type is needed
/// to know whether its string is computed.
fn check_braces(
    value: &serde_json::Value,
    path: &mut Vec<String>,
    braces: Braces,
    unbraced: &mut Vec<(String, String)>,
) -> Result<(), String> {
    match value {
        serde_json::Value::Object(map) => {
            for (key, nested) in map {
                let within = match (braces, key.as_str()) {
                    (Braces::Prose, _) => Braces::Prose,
                    (_, "ui") => Braces::Prose,
                    (_, key) if is_annotation(key) => Braces::Prose,
                    (_, "intent") => Braces::Template,
                    (_, "expr") => Braces::Expression,
                    // A witness's `value` is SimplicityHL text; everything else about a
                    // witness, such as the key that signs, is an ordinary value.
                    (_, "value") if path.iter().any(|p| p == "simplicityhl.witnesses") => {
                        Braces::Template
                    }
                    _ => Braces::Value,
                };
                path.push(key.clone());
                check_braces(nested, path, within, unbraced)?;
                path.pop();
            }
            Ok(())
        }
        serde_json::Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                path.push(i.to_string());
                check_braces(item, path, braces, unbraced)?;
                path.pop();
            }
            Ok(())
        }
        serde_json::Value::String(text) => {
            let at = || path.join(".");
            match braces {
                Braces::Prose => {}
                Braces::Value => {
                    crate::eval::written(text).map_err(|e| format!("{}: {e}", at()))?;
                    let rooted = text.strip_prefix('$').unwrap_or(text);
                    if ["params.", "instance.", "inputs."]
                        .iter()
                        .any(|root| rooted.starts_with(root))
                    {
                        unbraced.push((at(), text.clone()));
                    }
                }
                Braces::Expression => {
                    if text.contains(['{', '}']) {
                        return Err(format!(
                            "{}: '{text}' is given as an expression already, so it takes no \
                             braces",
                            at()
                        ));
                    }
                }
                Braces::Template => {
                    for part in crate::eval::template_parts(text) {
                        match part {
                            crate::eval::TemplatePart::Text(t) if t.contains(['{', '}']) => {
                                return Err(format!(
                                    "{}: '{text}' has a brace with no partner. Each \
                                     expression in it is written `{{...}}`",
                                    at()
                                ));
                            }
                            crate::eval::TemplatePart::Expression(e) if e.trim().is_empty() => {
                                return Err(format!(
                                    "{}: '{text}' has braces with nothing in them",
                                    at()
                                ));
                            }
                            _ => {}
                        }
                    }
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

impl Manifest {
    /// Parse a manifest from JSON text. **This is the canonical entry point** —
    /// prefer it over `serde_json::from_str` so every caller gets the same
    /// treatment.
    ///
    /// What happens here that a bare `from_str` does not do:
    /// 1. `manifest_version` is checked first, so a manifest in another format is refused
    ///    for that reason and not for the first field that moved.
    /// 2. Annotations (`$comment`, `$schema`, any other `$` key) are removed at any depth,
    ///    and so are the fields of proprietary extensions.
    /// 3. The extensions the manifest uses are read off its keys ([`Manifest::uses`]).
    ///    Every string is held to the rule for braces, which decides whether it is an
    ///    expression.
    /// 4. Everything else is parsed with `deny_unknown_fields`, so a key the
    ///    model does not know is a hard error rather than a silent no-op. A
    ///    misspelled `create_instance` used to parse fine and then simply never
    ///    fire; now it fails loudly at load time.
    pub fn from_json_str(raw: &str) -> Result<Self, serde_json::Error> {
        use serde::de::Error as _;

        let mut value: serde_json::Value = serde_json::from_str(raw)?;
        // Checked before anything else is judged, and here rather than in `validate` so
        // that no caller can reach a parsed Manifest without it having happened.
        if let Some(declared) = value.get("manifest_version").and_then(|v| v.as_str()) {
            check_format_version(declared).map_err(serde_json::Error::custom)?;
        }
        let mut uses = Capabilities::none();
        strip_and_scan(&mut value, &mut uses);
        // Which strings are expressions is settled by their braces alone, so a misplaced
        // brace is refused here, before any field is read as one thing or the other.
        let mut unbraced = Vec::new();
        check_braces(&value, &mut Vec::new(), Braces::Value, &mut unbraced)
            .map_err(serde_json::Error::custom)?;
        // An extension this build does not implement is refused by name, before its
        // fields are met as unknown keys.
        let listed: Capabilities = match value.get("requires") {
            Some(r) => serde_json::from_value(r.clone())?,
            None => Capabilities::none(),
        };
        for ext in listed.iter().chain(uses.iter()) {
            if *ext == Capability::SOF {
                return Err(serde_json::Error::custom(
                    "this manifest uses the `sof` extension, which this build does not \
                     implement",
                ));
            }
        }
        let mut manifest: Self = serde_json::from_value(value)?;
        check_format_version(&manifest.manifest_version).map_err(serde_json::Error::custom)?;
        manifest.uses = uses;
        manifest.unbraced = unbraced;
        manifest.finalize().map_err(serde_json::Error::custom)?;
        Ok(manifest)
    }

    /// Fill the fields the engine reads from the ones the format writes.
    ///
    /// A few things are spelled in a manifest as two prefixed keys where the engine wants
    /// one value: an action's change policy, and an input's issuance. They are combined
    /// here, once, so that nothing downstream has to know both spellings.
    fn finalize(&mut self) -> Result<(), String> {
        let mut actions: Vec<(String, &mut Action)> = self
            .actions
            .iter_mut()
            .map(|(n, a)| (format!("actions.{n}"), a))
            .collect();
        for (cname, cdef) in self.contract_templates.iter_mut().flatten() {
            for (aname, action) in cdef.actions.iter_mut() {
                actions.push((
                    format!("contract_templates.{cname}.actions.{aname}"),
                    action,
                ));
            }
        }
        for (loc, action) in actions {
            action.allow_change = match (action.allow_change_coin, action.allow_change_assets) {
                (false, None) => AllowChange::None,
                (true, None) => AllowChange::LbtcOnly,
                (true, Some(AllowChangeAssets::Any)) => AllowChange::Any,
                (false, Some(_)) => {
                    return Err(format!(
                        "{loc}: \"liquid.allow_change_assets\" needs \"allow_change\": true; \
                         it widens which assets may come back as change, and does not turn \
                         change on"
                    ))
                }
            };
            for input in action.inputs.iter_mut().flatten() {
                let at = format!("{loc}.inputs.{}", input.id);
                let tagged = |kind: &str, body: &serde_json::Value| {
                    let Some(obj) = body.as_object() else {
                        return Err(format!("{at}.issuance.{kind} must be an object"));
                    };
                    if obj.contains_key("kind") {
                        return Err(format!(
                            "{at}.issuance.{kind} has a \"kind\"; the key already says which \
                             kind of issuance this is"
                        ));
                    }
                    let mut obj = obj.clone();
                    obj.insert("kind".into(), kind.into());
                    Ok(serde_json::Value::Object(obj))
                };
                input.issuance = match (&input.issuance_new, &input.issuance_reissue) {
                    (None, None) => None,
                    (Some(body), None) => Some(tagged("new", body)?),
                    (None, Some(body)) => Some(tagged("reissue", body)?),
                    (Some(_), Some(_)) => {
                        return Err(format!(
                            "{at} has both \"issuance.new\" and \"issuance.reissue\"; an input \
                             carries one issuance"
                        ))
                    }
                };
                if let Some(site) = input.utxo_source.as_object() {
                    if site.contains_key("compile_params") {
                        return Err(format!(
                            "{at}.utxo_source: \"compile_params\" is written \
                             \"simplicityhl.compile_params\""
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Find an action by name across all contract templates.
    /// Returns `(template_id, template_def, action)` for the first match.
    pub fn find_template_action(&self, name: &str) -> Option<(&str, &ContractTemplate, &Action)> {
        let contract_templates = self.contract_templates.as_ref()?;
        for (template_id, template_def) in contract_templates {
            if let Some(action) = template_def.actions.get(name) {
                return Some((template_id.as_str(), template_def, action));
            }
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Compile params
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ParamDef {
    #[serde(rename = "type")]
    pub type_: String,
    #[serde(rename = "$description")]
    pub description: Option<String>,
    /// Default value shown as a pre-fill in the prompt.
    pub default: Option<String>,
    /// How this param's value is derived. When present the user is never prompted.
    ///
    /// Either an expression in braces — `"{instance.PRINCIPAL_AMOUNT * 2}"` — or a
    /// structured spec for the cases an expression cannot express (`tapleaf`,
    /// `simf_fn`). The bare form is what `formula` used to be; they were two ways to
    /// say "this value is computed, do not ask", so they are now one.
    pub compute: Option<ComputeSpec>,
}

impl ComputeSpec {
    /// The expression, if this is one, without its braces.
    ///
    /// `"{a + b}"` and `{ "expr": "a + b" }` mean the same thing, so
    /// both are reported here — callers evaluating an expression need not care which
    /// spelling the author used.
    pub fn as_expr(&self) -> Option<&str> {
        match self {
            ComputeSpec::Expr(written) => crate::eval::expression_in(written),
            ComputeSpec::Compute(ParamCompute::Expr { expr }) => Some(expr.as_str()),
            ComputeSpec::Compute(_) => None,
        }
    }

    /// The value itself, if this is a string that is not an expression: `"2"`.
    pub fn as_literal(&self) -> Option<&str> {
        match self {
            ComputeSpec::Expr(written) if crate::eval::expression_in(written).is_none() => {
                Some(written.as_str())
            }
            _ => None,
        }
    }

    /// The structured form, if this is not a bare expression.
    pub fn as_spec(&self) -> Option<&ParamCompute> {
        match self {
            ComputeSpec::Compute(c) => Some(c),
            ComputeSpec::Expr(_) => None,
        }
    }

    /// Which wallet-derived value this resolves to, if it is one.
    pub fn as_wallet(&self) -> Option<WalletValue> {
        match self.as_spec() {
            Some(ParamCompute::Wallet { wallet }) => Some(*wallet),
            _ => None,
        }
    }

    /// The address whose script hash this param computes, if it is a `script_hash` spec.
    pub fn as_script_hash_address(&self) -> Option<&str> {
        match self.as_spec() {
            Some(ParamCompute::ScriptHash { address }) => Some(address.as_str()),
            _ => None,
        }
    }

    /// True when this is a `simf_fn` spec, which resolves only after inputs do.
    pub fn is_simf_fn(&self) -> bool {
        matches!(self.as_spec(), Some(ParamCompute::SimfFn { .. }))
    }

    /// True when a hook supplies this value later in the run, so the user is never
    /// prompted and there is nothing to evaluate up front.
    pub fn is_hook(&self) -> bool {
        matches!(self.as_spec(), Some(ParamCompute::Hook {}))
    }
}

/// Auto-computation spec for a derived compile param or action param.
///
/// Dispatched by `type`, the same discriminator every other tagged object in the
/// format uses (`script.type`, `destination.type`, a witness's `type`). Note this is
/// the *method* of computation; the value's data type is `ParamDef::type_`, one level
/// up. The legacy key `lang` is still accepted as an alias for the discriminator:
/// - `"expr"`: arithmetic expression over other compile params (`pow(base, exp)` supported)
/// - `"tapleaf"`: compile a `.simf` file and return its Simplicity tapleaf hash (32 bytes hex)
/// - `"simf_fn"`: call a named function in a `.simf` file and use its return value
/// - `"wallet"`: take the value from the executing wallet rather than the manifest,
///   with `wallet` selecting which ([`WalletValue`])
///
/// The `wallet` variant differs from the others in kind: `expr`, `tapleaf` and
/// `simf_fn` are reproducible by anyone holding the manifest, whereas a `wallet_*`
/// value depends on who is running the action. They live here anyway because from an
/// author's point of view they answer the same question — where does this value come
/// from, if not the user? — and having two fields for that (the old `source`) meant
/// two things to check and a name that collided with `script.source`, a file path.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, tag = "type", rename_all = "snake_case")]
pub enum ParamCompute {
    Expr {
        expr: String,
    },
    Tapleaf {
        /// Path to the `.simf` file, relative to the manifest. Give this or `program`.
        simf: Option<String>,
        /// The content hash of `simf`, as in [`ProgramDef::hash`].
        simf_hash: Option<String>,
        /// The SimplicityHL versions `simf` is written for.
        simplicity_hl_version: Option<String>,
        /// The name of an entry in [`Manifest::programs`]. Give this or `simf`.
        program: Option<String>,
        /// Explicit param map for the simf. Each entry combines the value (a compile-param
        /// reference or string literal) with an optional manifest type hint.
        /// Omit entirely to pass ALL current compile params (auto-populate mode).
        #[serde(default)]
        params: std::collections::HashMap<String, TapleafParam>,
        /// Subset of compile-param names this simf actually consumes (auto-populate only).
        /// When set, the tapleaf is computed as soon as exactly these params are resolved,
        /// instead of waiting for ALL compile params. Use this to break apparent circular
        /// dependencies when the simf does not use every manifest-level compile param.
        #[serde(default)]
        depends_on: Option<Vec<String>>,
        /// Optional taproot storage leaves to fold into the tap tree BEFORE hashing the
        /// scriptPubKey. When present, the computed value is `sha256(spk WITH these leaves)`
        /// instead of the storage-less script hash — used to key a `script_auth` covenant to
        /// a covenant-with-storage (e.g. the pending lending offer's own script hash, offer
        /// out[3]). Leaf payload item value-refs resolve against the in-progress
        /// create_instance fields (then ctx), so they may reference sibling computed fields
        /// such as `CURRENT_DEBT`.
        #[serde(default)]
        extra_leaves: Option<Vec<TaprootLeafSpec>>,
    },
    /// `sha256(scriptPubKey)` of an address — the exact value the Simplicity
    /// `output_script_hash` / `input_script_hash` jets return for a UTXO paying it.
    ///
    /// An address and its script hash are two views of one destination: the covenant
    /// commits to the hash, the transaction pays to the address, and if they ever
    /// disagree the spend fails on-chain. Deriving one from the other is the only way to
    /// keep that true — a manifest that asks for both separately is asking to be given
    /// two values that must match and cannot be checked.
    ///
    /// Blinding is irrelevant here: a confidential address has the same scriptPubKey as
    /// its unconfidential form, so both hash alike (`script_hash_of_address` pins this).
    ScriptHash {
        /// An address, or an expression that gives one (`"{params.payout_address}"`).
        address: String,
    },
    /// A value a **hook** supplies later in this run — declared here, set by an
    /// `on_resolved` / `on_pre_broadcast` block targeting `params.<name>`.
    ///
    /// This exists so a hook cannot invent an identifier. Without it, `"set": {
    /// "params.YES_TOKN_ASSET": "{asset}" }` is accepted, fills a slot nobody reads, and
    /// surfaces as a wrong covenant address much later; with it, `validate` rejects the
    /// typo and the declaration carries the `type` that byte-order handling depends on.
    ///
    /// It lives under `compute` rather than as a separate `deferred: true` flag because
    /// `compute` already means exactly "this value is derived, do not prompt for it" —
    /// the only thing that differs here is *who* derives it. A second flag would need its
    /// own prompt-suppression path and would have to define what it means alongside a
    /// `compute` that is also present.
    Hook {},
    /// A value taken from the executing wallet rather than the manifest.
    ///
    /// Grouped under one tag rather than spread across three so that "is this
    /// wallet-derived?" is a single check on `compute` before dispatching on
    /// `wallet` — and so adding a new wallet-derived value does not grow the
    /// top-level variant list.
    Wallet {
        wallet: WalletValue,
    },
    /// Call a named function in a `.simf` file after inputs are resolved.
    /// The function is compiled with `compile_params` as param:: constants.
    /// Its runtime input is read from `input` (an expression, e.g. `"{params.STATE_BYTES}"`).
    /// The return value is stored as the param value.
    SimfFn {
        /// Path to the `.simf` file, relative to the manifest. Give this or `program`.
        simf: Option<String>,
        /// The content hash of `simf`, as in [`ProgramDef::hash`].
        simf_hash: Option<String>,
        /// The SimplicityHL versions `simf` is written for.
        simplicity_hl_version: Option<String>,
        /// The name of an entry in [`Manifest::programs`]. Give this or `simf`.
        program: Option<String>,
        /// Name of the function to call. If omitted the file must define exactly one function.
        #[serde(rename = "fn", default)]
        fn_name: Option<String>,
        /// Compile-time param names from ctx to pass as `param::` constants to the function.
        #[serde(default)]
        compile_params: Vec<String>,
        /// The runtime input value, as an expression, e.g. `"{params.STATE_BYTES}"`.
        /// Omit for zero-argument functions.
        input: Option<String>,
    },
}

/// Which wallet-derived value a [`ParamCompute::Wallet`] spec resolves to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum WalletValue {
    /// The wallet's x-only BIP340 pubkey. The wallet chooses the derivation path.
    Key,
    /// `sha256(scriptPubKey)` of the wallet's index-0 explicit output — the committed
    /// payout target a covenant checks repayment against.
    ScriptHash,
    /// The explicit address matching [`WalletValue::ScriptHash`]. The two are a pair:
    /// the covenant commits to the hash, the wallet receives at the address, so they
    /// must be derived together.
    Address,
}

/// The keys a structured compute spec may be written with, each naming one alternative,
/// paired with the variant tag [`ParamCompute`] knows it by.
///
/// An alternative is a key and not a `type` value so that one an extension adds is a
/// prefixed field like any other (`docs/decisions/0002-extensions.md`, point 7).
pub const COMPUTE_FORMS: [(&str, &str); 6] = [
    ("expr", "expr"),
    ("wallet", "wallet"),
    ("script_hash", "script_hash"),
    ("hook", "hook"),
    ("simplicityhl.tapleaf", "tapleaf"),
    ("simplicityhl.simf_fn", "simf_fn"),
];

/// Read a compute spec object, `{ "<form>": <body> }`, into [`ParamCompute`].
///
/// The three one-value forms carry that value directly (`{"expr": "a + b"}`,
/// `{"wallet": "key"}`, `{"script_hash": "params.addr"}`), `hook` carries an empty
/// object, and the two program forms carry an object of their fields.
fn normalize_compute_value<E: serde::de::Error>(
    value: serde_json::Value,
) -> Result<ParamCompute, E> {
    let forms = || {
        COMPUTE_FORMS
            .iter()
            .map(|(key, _)| format!("\"{key}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let serde_json::Value::Object(obj) = value else {
        return Err(E::custom("a compute spec object is expected"));
    };
    if obj.contains_key("type") || obj.contains_key("lang") {
        return Err(E::custom(format!(
            "a compute spec names its form with a key, not with \"type\": \
             {{\"simplicityhl.tapleaf\": {{...}}}}, {{\"expr\": \"...\"}}. The forms are {}",
            forms()
        )));
    }
    let mut entries = obj.into_iter();
    let (Some((key, body)), None) = (entries.next(), entries.next()) else {
        return Err(E::custom(format!(
            "a compute spec holds exactly one form; the forms are {}",
            forms()
        )));
    };
    let Some((_, tag)) = COMPUTE_FORMS.iter().find(|(k, _)| *k == key) else {
        return Err(E::custom(format!(
            "unknown compute form \"{key}\"; the forms are {}",
            forms()
        )));
    };
    let mut tagged = match (*tag, body) {
        ("expr", body) => serde_json::json!({ "expr": body }),
        ("wallet", body) => serde_json::json!({ "wallet": body }),
        ("script_hash", body) => serde_json::json!({ "address": body }),
        (_, serde_json::Value::Object(fields)) => serde_json::Value::Object(fields),
        (_, other) => {
            return Err(E::custom(format!(
                "\"{key}\" holds an object, got {}",
                json_type_name(&other)
            )))
        }
    };
    let fields = tagged.as_object_mut().expect("built as an object above");
    if fields.contains_key("type") {
        return Err(E::custom(format!("\"{key}\" has no \"type\" field")));
    }
    // `simf` and `program` are both optional to serde, so that either form of program
    // reference parses; exactly one is required, and checking it here keeps that a
    // parse error naming the field rather than a failure much later in a run.
    if matches!(*tag, "tapleaf" | "simf_fn") {
        // `null` counts as absent: serde reads it as `None`, so a `"simf": null` that
        // passed here would leave the compute naming no program at all.
        let given = |name: &str| fields.get(name).is_some_and(|v| !v.is_null());
        match (given("simf"), given("program")) {
            (true, true) => {
                return Err(E::custom(format!(
                    "a {key} compute gives both \"simf\" and \"program\"; give one"
                )))
            }
            (false, false) => {
                return Err(E::custom(format!(
                    "a {key} compute needs \"simf\" (a path to a .simf file) or \
                     \"program\" (the name of an entry in \"simplicityhl.programs\")"
                )))
            }
            _ => {}
        }
    }
    fields.insert("type".into(), (*tag).into());
    ParamCompute::deserialize(tagged).map_err(|e| E::custom(format!("{key}: {e}")))
}

/// The JSON type of a value, for error messages that say what was actually found.
fn json_type_name(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "a boolean",
        serde_json::Value::Number(_) => "a number",
        serde_json::Value::String(_) => "a string",
        serde_json::Value::Array(_) => "an array",
        serde_json::Value::Object(_) => "an object",
    }
}

/// A single entry in a `ParamCompute::Tapleaf` params map.
/// Combines the value reference (compile-param name or literal) with an optional type hint.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TapleafParam {
    /// Manifest type, e.g. `"liquid.asset_id"`, `"u64"`, `"bool"`.
    /// When absent, the type is inferred from the compile-param of the same name.
    #[serde(rename = "type")]
    pub type_: Option<String>,
    /// A compile-param name reference OR a string literal like `"1"`, `"true"`.
    pub value: String,
}

// ---------------------------------------------------------------------------
// Action
// ---------------------------------------------------------------------------

/// The value of an action's `liquid.allow_change_assets`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AllowChangeAssets {
    /// A surplus in any asset may come back as undeclared change.
    Any,
}

/// Which assets an action lets the engine return a surplus in, via a change output the
/// manifest did not declare. See [`Action::allow_change`].
///
/// Spelled as an enum rather than a boolean because the useful middle case — "return
/// leftover L-BTC, but never move a protocol asset I did not account for" — is the one
/// most funding actions want, and a boolean cannot say it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum AllowChange {
    /// No undeclared change. A surplus in any asset fails the build.
    #[default]
    None,
    /// Only the policy asset (L-BTC) may be returned.
    LbtcOnly,
    /// Any asset may be returned.
    Any,
}

impl AllowChange {
    /// Whether a surplus in `asset` may be returned to the wallet.
    pub fn permits(
        &self,
        asset: &lwk_wollet::elements::AssetId,
        policy_asset: &lwk_wollet::elements::AssetId,
    ) -> bool {
        match self {
            AllowChange::None => false,
            AllowChange::LbtcOnly => asset == policy_asset,
            AllowChange::Any => true,
        }
    }
}

/// An action's absolute timelock, `{"height": <expr>}` or `{"time": <expr>}`.
///
/// Both set the same `nLockTime` field, which consensus reads as a height below
/// 500,000,000 and as unix seconds from there up, so the two are separate keys rather than
/// one number whose meaning depends on its size. A lock time is ignored when every input
/// is final, so the engine gives each input that sets no `sequence` of its own
/// `0xfffffffe`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LockTime {
    /// The transaction can be mined in a block at least this high. Below 500,000,000.
    Height(serde_json::Value),
    /// The transaction can be mined once the chain's median time past is beyond this
    /// unix time, in seconds. At least 500,000,000. On a chain with one-minute blocks,
    /// median time past runs about six minutes behind the clock.
    Time(serde_json::Value),
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Action {
    #[serde(rename = "$description")]
    pub description: Option<String>,
    /// Whether the engine may append a change output this action did not declare.
    ///
    /// **Every output a transaction carries must be written in the manifest. The network
    /// fee is the single exception, because it has no manifest spelling.** A change output
    /// is not an exception: its address and amount are chosen by the engine, so silently
    /// adding one moves value to a destination the manifest never named, in an amount
    /// nobody wrote down. That is how an oversized collateral input once turned 88,735
    /// satoshis into a miner's fee without a word of warning.
    ///
    /// So the default is [`AllowChange::None`]: a surplus in any asset — including L-BTC —
    /// is an error, and the action must size its inputs to what it spends. Relax it only
    /// where the surplus genuinely cannot be predicted:
    ///
    /// - `false` (default) — no change may be added; any surplus is an error.
    /// - `true` — the engine may return a surplus in the chain's coin (on Liquid, the
    ///   policy asset) to the wallet. Use this for ordinary funding actions, where the
    ///   fee is only known after the size is. A surplus in any other asset is still an
    ///   error, unless `liquid.allow_change_assets` says otherwise.
    ///
    /// This governs *undeclared* change. An output with `"destination": "change"` is
    /// declared, and permits change for its own asset regardless of this setting.
    #[serde(default, rename = "allow_change")]
    pub allow_change_coin: bool,
    /// `"any"` — with `allow_change` true, the engine may also return a surplus in any
    /// other asset. From the `liquid` extension.
    #[serde(rename = "liquid.allow_change_assets")]
    pub allow_change_assets: Option<AllowChangeAssets>,
    /// The two fields above as the one policy the engine reads. Filled at load.
    #[serde(skip)]
    #[schemars(skip)]
    pub allow_change: AllowChange,
    /// Runtime action parameters (Spec §5). Prompted, or set by hooks.
    pub params: Option<BTreeMap<String, ParamDef>>,
    /// The transaction's `nLockTime`: the earliest block height, or time, at which it can
    /// be mined. This is what the `check_lock_height` / `check_lock_time` Simplicity jets
    /// read. See [`LockTime`].
    ///
    /// Omitted → zero, no absolute timelock.
    pub lock_time: Option<LockTime>,
    pub inputs: Option<Vec<Input>>,
    pub outputs: Option<Vec<Output>>,
    /// Method-level hook: runs after inputs are resolved, before PSET is built.
    pub on_pre_broadcast: Option<HookBlock>,
    /// Method-level hook: runs after broadcast (captures txids, asset IDs).
    pub on_post_broadcast: Option<HookBlock>,
    /// Constructor-only: defines the new instance written to the instance file.
    pub create_instance: Option<InstanceCreate>,
    /// One-line statement of what this action does, shown as the first clear-signing
    /// screen. A template: each `{expression}` or `{expression:symbol}` in it is replaced
    /// by its value (see `preview::interpolate`), the braces meaning what they mean in a
    /// value. Asset-typed names must carry `:symbol` so a wallet can substitute a friendly
    /// name, and every name must be one the action has (both enforced by
    /// `validate::check_ui`).
    ///
    /// Named for the `intent` field in Ethereum's ERC-7730 clear-signing metadata,
    /// which plays the same role. Author-supplied, so only as trustworthy as the
    /// manifest's own signature chain — never a substitute for what a hardware device
    /// verifies. It IS covered by the registry hash (see `crate::canonical`).
    pub intent: Option<String>,
}

// ---------------------------------------------------------------------------
// Clear-signing UI metadata
// ---------------------------------------------------------------------------

/// Per-input / per-output UI hint. Accepts either a bare label string
/// (`"collateral locked"`) or a detailed object for finer control.
///
/// Hand-deserialized rather than `#[serde(untagged)]`: an untagged enum reports only
/// `data did not match any variant of untagged enum UiSpec`, swallowing the real
/// reason. Dispatching on the JSON shape lets `UiDetail`'s own error through, so a
/// misspelled key names itself.
#[derive(Debug, JsonSchema)]
#[serde(untagged)]
pub enum UiSpec {
    /// Shorthand for `{ "label": "..." }`.
    Label(String),
    Detail(UiDetail),
}

impl<'de> Deserialize<'de> for UiSpec {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error as _;
        match serde_json::Value::deserialize(deserializer)? {
            serde_json::Value::String(s) => Ok(UiSpec::Label(s)),
            value @ serde_json::Value::Object(_) => UiDetail::deserialize(value)
                .map(UiSpec::Detail)
                .map_err(D::Error::custom),
            other => Err(D::Error::custom(format!(
                "`ui` must be a label string or an object like \
                 {{\"label\": \"...\", \"role\": \"...\"}}, got {}",
                json_type_name(&other)
            ))),
        }
    }
}

#[derive(Debug, Deserialize, Default, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UiDetail {
    /// Human-readable one-line description of this leg — the **only** signer-facing
    /// text for it (`description` is not a fallback; see `preview::input_label`).
    ///
    /// Capped at [`crate::validate::MAX_UI_LABEL`] characters so it fits one net-effect
    /// row alongside the amount and asset symbol. The cap reaches the schema as a
    /// `maxLength` — injected by `crate::schema` from that constant rather than written
    /// here as a literal, so the two cannot drift — and an editor flags an over-long
    /// label while typing rather than at validate time.
    pub label: Option<String>,
    /// Optional semantic tag (e.g. "collateral", "auth_nft").
    pub role: Option<String>,
    /// Override the net-effect account/bucket heading (else derived from source/destination).
    pub group: Option<String>,
    /// Suppress this leg from the net-effect diff (e.g. pure protocol data).
    #[serde(default)]
    pub hide: bool,
}

impl UiSpec {
    /// The display label, if any.
    pub fn label(&self) -> Option<&str> {
        match self {
            UiSpec::Label(s) => Some(s.as_str()),
            UiSpec::Detail(d) => d.label.as_deref(),
        }
    }

    /// An explicit bucket-heading override, if the detailed form set one.
    pub fn group(&self) -> Option<&str> {
        match self {
            UiSpec::Detail(d) => d.group.as_deref(),
            UiSpec::Label(_) => None,
        }
    }

    /// The semantic role tag (e.g. "collateral", "auth_nft"), if the detailed form set one.
    /// The bare-label form carries no role.
    pub fn role(&self) -> Option<&str> {
        match self {
            UiSpec::Detail(d) => d.role.as_deref(),
            UiSpec::Label(_) => None,
        }
    }

    /// Whether this leg should be omitted from the net-effect diff.
    pub fn hidden(&self) -> bool {
        matches!(self, UiSpec::Detail(d) if d.hide)
    }
}

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub id: String,
    #[serde(rename = "$description")]
    pub description: Option<String>,
    /// "wallet" or {"utxo_type": "..."} or conditional object
    pub utxo_source: serde_json::Value,
    #[serde(rename = "liquid.asset")]
    pub asset: Option<serde_json::Value>,
    /// When `true`, the transaction proceeds even if this UTXO is not found. Spec §6.
    ///
    /// ⚠️ **Parsed but NOT enforced** — the engine has no optional-input path, so a
    /// missing UTXO fails resolution regardless. `examples/dex` marks its `fee_input`
    /// optional and does not get that behaviour.
    pub optional: Option<bool>,
    /// Required transaction input index: `0`-based absolute, or negative to count from
    /// the end (`-1` = last). Spec §6.
    ///
    /// ⚠️ **Parsed but NOT enforced.** Nothing in the engine reads this field; inputs
    /// land in declaration order and that ordering happens to satisfy the covenants.
    /// Manifests assert an index here 106 times and none of it is checked, so a
    /// reordering that breaks a covenant's introspection would surface only as an
    /// on-chain failure. See `validate.rs` for where a static check belongs.
    pub required_index: Option<i64>,
    /// For `utxo_source: "wallet"` inputs: constrain coin selection to UTXOs whose
    /// scriptPubKey equals this address's. An expression (`"{instance.X}"` /
    /// `"{params.X}"`) or a literal address string. Use this to pin an input to a committed address — e.g. so a
    /// covenant's collateral is spent from the exact address whose hash it commits to.
    pub from_address: Option<String>,
    pub amount_sat: Option<serde_json::Value>,
    /// An Elements asset issuance carried by this input.
    ///
    /// - `{"kind": "new", "asset_amount_sat": <expr>, "inflation_amount_sat": <expr>}` —
    ///   mint a brand-new asset, whose id is derived from this input's outpoint. Either
    ///   amount may be `0` (reissuance tokens only, or a fixed supply with no reissuance
    ///   rights).
    /// - `{"kind": "reissue", "asset_amount_sat": <expr>, "entropy": <ref>}` — mint more of
    ///   an existing asset by spending its reissuance token.
    ///
    /// A reissuance needs the **issuance entropy** of the original mint —
    /// `fast_merkle_root([sha256d(defining outpoint), contract_hash])`, the value the asset
    /// id itself is derived from. It cannot be recovered from anything on chain: the
    /// reissuance token UTXO carries no trace of the outpoint that created it. So a
    /// constructor has to capture it at the one moment it exists, and hand it back later:
    ///
    /// ```json
    /// // in the minting action's create_instance:
    /// "YES_ISSUANCE_ENTROPY": "$inputs.yes_defining_in.issuance_entropy"
    /// // in the reissuing action's input:
    /// "issuance": { "kind": "reissue", "asset_amount_sat": "params.PAIRS",
    ///               "entropy": "instance.YES_ISSUANCE_ENTROPY",
    ///               "issued_asset": "instance.YES_TOKEN_ASSET" }
    /// ```
    ///
    /// `issued_asset` is optional and is a **check**, not an input: the engine re-derives
    /// the asset id from the entropy and refuses to build if the two disagree. An entropy
    /// is opaque, and the byte order block explorers print is the reverse of the one used
    /// here — without the check a transposed value still builds a broadcastable transaction
    /// that reissues the wrong asset.
    ///
    /// Failing that, the entropy may come from `provided_inputs.<input_id>.issuance_entropy`
    /// in the instance file. That works, but it travels with an outpoint override which
    /// pins the input for *every* action sharing its id — long after the pin is correct.
    ///
    /// Written in a manifest as one of two keys, `issuance.new` or `issuance.reissue`,
    /// each holding the body without `kind`. This field is the two combined, with `kind`
    /// restored, and is what the engine reads. Filled at load.
    #[serde(skip)]
    #[schemars(skip)]
    pub issuance: Option<serde_json::Value>,
    /// A new asset issuance: `{ asset_amount_sat, inflation_amount_sat }`. From the
    /// `issuance` extension.
    #[serde(rename = "issuance.new")]
    #[schemars(with = "Option<IssuanceNewBody>")]
    pub issuance_new: Option<serde_json::Value>,
    /// A reissuance: `{ asset_amount_sat, entropy, issued_asset }`. From the `issuance`
    /// extension.
    #[serde(rename = "issuance.reissue")]
    #[schemars(with = "Option<IssuanceReissueBody>")]
    pub issuance_reissue: Option<serde_json::Value>,
    /// Per-input `nSequence`. Drives BIP68 relative timelocks (the `check_lock_distance`
    /// / `check_lock_duration` Simplicity jets). Accepts:
    ///   - `{"relative_blocks": <expr>}`  — block-based relative lock (≤ 65535 blocks)
    ///   - `{"relative_seconds": <expr>}` — time-based relative lock, rounded up to 512s units
    ///   - a bare integer / expression    — raw nSequence value
    ///
    /// Omitted → the input stays at `Sequence::MAX` (relative locktime disabled).
    pub sequence: Option<serde_json::Value>,
    /// Simplicity witnesses for this input: map of witness name → definition.
    ///
    /// Must name **every** witness the input's program declares, and nothing else.
    /// A definition is either an object carrying a `type` — `simplicityhl` (a concrete
    /// value), `Signature` (a BIP340 signature the engine computes), `taproot_leaf` (a leaf
    /// selector, which is not a program witness and so is exempt from both halves of that
    /// rule) — or the bare string `"unused"` for a witness this spending path does not
    /// depend on, which supplies the zero its pruned branch wants.
    ///
    /// Nothing is inferred from an omission. Anything left out is an error, at
    /// `validate` time against the `.simf` and again at run time against the compiled
    /// program.
    #[serde(rename = "simplicityhl.witnesses")]
    pub witnesses: Option<serde_json::Value>,
    /// Inline hook evaluated after this input's UTXO is resolved and its
    /// issuance attrs (asset, reissuance_token) are computed.
    pub on_resolved: Option<HookBlock>,
    /// The blinding factors of the covenant UTXO this input spends, when it is
    /// confidential. Both halves are required. See [`BlindingFactors`].
    #[serde(rename = "liquid.blinding")]
    pub blinding: Option<BlindingFactors>,
    /// Clear-signing UI hint for this input (net-effect debit line).
    pub ui: Option<UiSpec>,
}

impl Input {
    /// This input's short human-readable label, if it declares one.
    ///
    /// Deliberately does NOT fall back to `description`: descriptions are multi-sentence
    /// prose meant for readers of the manifest, so they would wreck a one-line terminal
    /// display. Callers that want a guaranteed-present string (the net-effect preview)
    /// apply their own `description` → `id` fallback.
    pub fn ui_label(&self) -> Option<&str> {
        self.ui.as_ref().and_then(|u| u.label())
    }

    /// This input's semantic role tag (e.g. "collateral", "covenant"), if declared.
    pub fn ui_role(&self) -> Option<&str> {
        self.ui.as_ref().and_then(|u| u.role())
    }

    /// Returns true when this is a wallet-sourced input.
    pub fn is_wallet_source(&self) -> bool {
        matches!(&self.utxo_source, serde_json::Value::String(s) if s == "wallet")
    }

    /// Returns the utxo_type name if this input comes from a protocol UTXO.
    pub fn utxo_type_name(&self) -> Option<String> {
        match &self.utxo_source {
            serde_json::Value::Object(map) => map
                .get("utxo_type")
                .and_then(|v| v.as_str())
                .map(String::from),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Outputs
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Output {
    pub id: String,
    #[serde(rename = "$description")]
    pub description: Option<String>,
    /// Where this output's value goes. See [`OutputDestination`] for the accepted forms.
    pub destination: OutputDestination,
    pub amount_sat: Option<serde_json::Value>,
    #[serde(rename = "liquid.asset")]
    pub asset: Option<serde_json::Value>,
    pub optional: Option<bool>,
    /// Required transaction output index; same semantics and same caveat as
    /// [`Input::required_index`] (Spec §7) — parsed, never enforced.
    pub required_index: Option<i64>,
    pub condition: Option<String>,
    /// OP_RETURN payload, for `destination: {"type":"op_return"}` outputs. Either a
    /// `concat(ref, …)` string, or an object `{"parts": [ … ]}` of typed fields (for exact
    /// binary layouts — LE integers, `program_id`, asset-internal bytes). Evaluated to raw
    /// bytes and embedded after `OP_RETURN`. Omit for a bare data-less OP_RETURN (NFT burns).
    pub data: Option<serde_json::Value>,
    /// Whether this output is blinded. The only place confidentiality is declared: a
    /// `utxo_type` describes an address, and two outputs paying the same covenant address
    /// need not agree — deadcat_v3's state-1 address holds blinded reissuance tokens
    /// beside an explicit collateral UTXO, because the program introspects one as a
    /// Pedersen commitment and the other as a plain amount.
    ///
    /// Defaults to `true` for wallet and address destinations on Liquid, and to `false`
    /// for covenant (`utxo_type`) destinations, where a Simplicity program usually has to
    /// read the value and asset. `true` on a covenant output is not supported yet and is
    /// an error rather than a silent downgrade — the address it produces would be right
    /// and the UTXO at it unspendable by the paths that expect a commitment.
    #[serde(rename = "liquid.confidential")]
    pub confidential: Option<bool>,
    /// Pin this confidential output's blinding factors instead of letting the builder
    /// pick them. See [`BlindingFactors`].
    #[serde(rename = "liquid.blinding")]
    pub blinding: Option<BlindingFactors>,
    /// A message to carry inside this output's value rangeproof, readable only by the
    /// holder of the output's blinding key. See [`RangeproofEmbed`].
    #[serde(rename = "embed.rangeproof")]
    pub rangeproof_embed: Option<RangeproofEmbed>,
    /// Clear-signing UI hint for this output (net-effect credit line).
    pub ui: Option<UiSpec>,
}

/// What an `issuance.new` holds. The engine reads the body as JSON; this type exists
/// so that the schema names its fields.
#[derive(JsonSchema)]
#[allow(dead_code)]
struct IssuanceNewBody {
    /// How much of the new asset to create. An expression; may be `0`.
    asset_amount_sat: Option<serde_json::Value>,
    /// How many reissuance tokens to create. An expression; `0` fixes the supply.
    inflation_amount_sat: Option<serde_json::Value>,
}

/// What an `issuance.reissue` holds. As [`IssuanceNewBody`], for the schema.
#[derive(JsonSchema)]
#[allow(dead_code)]
struct IssuanceReissueBody {
    /// How much more of the asset to create. An expression.
    asset_amount_sat: Option<serde_json::Value>,
    /// The entropy of the original issuance, or a reference resolving to it.
    entropy: Option<serde_json::Value>,
    /// The asset this reissues, as a check: the build is refused if the entropy does not
    /// derive it.
    issued_asset: Option<serde_json::Value>,
}

/// The blinding factors of one confidential output or input.
///
/// A wallet normally draws both factors at random, which is right when nothing but the
/// receiver ever reads them. It is wrong when a *covenant* reads them: a program that
/// checks its own outputs' commitments (deadcat_v3 requires each recreated reissuance
/// token to advance both factors by exactly one) can only be satisfied by factors the
/// spender chose deliberately. Elements' `blind_last` offers no way to say which, so the
/// engine runs its own blinding pass whenever this field appears.
///
/// Each factor is a 32-byte scalar written as a small decimal (`"1"`), a `0x`-prefixed
/// hex string of up to 64 chars, or an expression (`"{params.X}"`, `"{instance.X}"`)
/// giving either — which is how a factor an operator reads off an explorer or a side file
/// reaches the build.
///
/// **On an output** it pins what the builder would otherwise choose. Omitting one leaves
/// it random; omitting both makes the field a no-op. One confidential output must keep a
/// free `value_bf`: the transaction's blinding factors have to sum to zero and the
/// builder solves the last free one to make that true, so pinning every one of them
/// leaves the transaction unbalanceable. In practice that free output is the change.
///
/// **On a covenant input** it is not a choice but a statement of fact — the factors the
/// UTXO being spent was created with. They are what lets the engine rebuild the
/// confidential prevout the sighash and the introspection jets need, and (for a
/// reissuance) the `assetBlindingNonce` Elements demands. Both halves are required, and a
/// wrong value is caught before signing: the rebuilt commitments simply will not be the
/// ones on chain.
///
/// The factors are public to anyone who reads them here, so this trades the output's
/// confidentiality for reissuability: it hides nothing, it only keeps the commitment
/// well-formed. Elements has no explicit reissuance token
/// (`confidential_validation.cpp` rebuilds the spent token's generator from the blinding
/// nonce and byte-compares it), so a token that must stay reissuable must stay blinded,
/// with a factor its next spender can reproduce.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BlindingFactors {
    /// Asset blinding factor (`abf`). Also the value Elements requires as the
    /// `assetBlindingNonce` of any later reissuance spending this output.
    pub asset_bf: Option<serde_json::Value>,
    /// Value blinding factor (`vbf`).
    pub value_bf: Option<serde_json::Value>,
}

/// Where an [`Output`]'s value goes, in any of these forms:
///
/// | form | meaning |
/// |---|---|
/// | `"change"` | wallet change; the amount is whatever is left, so `amount_sat` is omitted |
/// | `"wallet"` | a fresh receive address from this wallet |
/// | any other string | an address, or an expression in braces that gives one: `"{params.X}"`, `"{instance.X}"` |
/// | `{"utxo_type": "<name>"}` | the covenant address for that `utxo_type`; may carry per-site `compile_params` |
/// | `{"script_hash": "<ref>"}` | P2TR built from a 32-byte script hash |
/// | `{"type": "op_return"\|"burn"}` | data-carrying / burn output; bytes come from the output's own `data` field |
/// | `{"type": "fee"}` | the explicit fee leg — declares intent, produces no PSET output |
/// | `{"if": …}` | conditional — **parsed but NOT implemented**; the engine skips such an output |
///
/// Kept as a raw [`serde_json::Value`] (the arms read their own keys), but the shape is
/// checked at load: an object matching none of these used to reach the build and be
/// skipped with a `[TODO]` line, which silently drops a declared output.
#[derive(Debug, Clone)]
pub struct OutputDestination(pub serde_json::Value);

impl std::ops::Deref for OutputDestination {
    type Target = serde_json::Value;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Destination `type` values the engine implements. Kept next to the parser so the schema,
/// the parser and `validate` cannot drift apart.
const DESTINATION_TYPES: [&str; 2] = ["op_return", "burn"];

/// The destination key that declares the fee as the output it is on an Elements chain.
/// From the `liquid` extension, so it is a prefixed key and not a `type` value.
pub const FEE_DESTINATION_KEY: &str = "liquid.fee";

impl<'de> Deserialize<'de> for OutputDestination {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        match &value {
            serde_json::Value::String(_) => Ok(Self(value)),
            serde_json::Value::Object(map) => {
                if map.contains_key("compile_params") {
                    return Err(serde::de::Error::custom(
                        "a destination's \"compile_params\" is written \
                         \"simplicityhl.compile_params\"",
                    ));
                }
                if let Some(body) = map.get(FEE_DESTINATION_KEY) {
                    // The engine reads the fee leg as `{"type": "fee"}`; the key form is
                    // how a manifest writes it.
                    let empty = body.as_object().is_some_and(|o| o.is_empty());
                    if map.len() != 1 || !empty {
                        return Err(serde::de::Error::custom(format!(
                            "a fee destination is written {{\"{FEE_DESTINATION_KEY}\": {{}}}}, \
                             alone and holding an empty object; got {value}"
                        )));
                    }
                    return Ok(Self(serde_json::json!({ "type": "fee" })));
                }
                if let Some(ty) = map.get("type").and_then(|v| v.as_str()) {
                    if ty == "fee" {
                        return Err(serde::de::Error::custom(format!(
                            "the fee destination is written {{\"{FEE_DESTINATION_KEY}\": {{}}}}"
                        )));
                    }
                    if !DESTINATION_TYPES.contains(&ty) {
                        return Err(serde::de::Error::custom(format!(
                            "unknown destination type '{ty}'; expected one of: {}",
                            DESTINATION_TYPES.join(", ")
                        )));
                    }
                    Ok(Self(value))
                } else if map.contains_key("utxo_type")
                    || map.contains_key("script_hash")
                    || map.contains_key("if")
                {
                    Ok(Self(value))
                } else {
                    Err(serde::de::Error::custom(format!(
                        "unrecognized destination object {value}; expected \
                         {{\"utxo_type\": ...}}, {{\"script_hash\": ...}}, \
                         {{\"type\": \"op_return\"|\"burn\"}}, or {{\"liquid.fee\": {{}}}}"
                    )))
                }
            }
            other => Err(serde::de::Error::custom(format!(
                "destination must be a string or an object, got {other}"
            ))),
        }
    }
}

impl JsonSchema for OutputDestination {
    fn schema_name() -> String {
        "OutputDestination".to_string()
    }

    fn json_schema(_gen: &mut schemars::gen::SchemaGenerator) -> schemars::schema::Schema {
        subschema(serde_json::json!({
            "description":
                "Where this output's value goes. A string is `change` (wallet change, \
                 amount auto-computed), `wallet` (a fresh receive address), or an \
                 address / expression in braces (`{params.X}`) that gives one.",
            // `anyOf`, not `oneOf`: the string forms overlap by construction, and the
            // schema must never reject what the parser accepts.
            "anyOf": [
                {
                    "type": "string",
                    "description":
                        "`change`, `wallet`, a literal address, or an expression in \
                         braces that gives one: `{params.X}`, `{instance.X}`.",
                    "examples": ["change", "wallet", "{params.receive_address}"]
                },
                {
                    "type": "object",
                    "description": "The covenant address derived for a declared `utxo_type`.",
                    "required": ["utxo_type"],
                    "properties": {
                        "utxo_type": { "type": "string" },
                        "args": {
                            "type": "object",
                            "description":
                                "Binds the utxo_type's declared `params` for this site. Values \
                                 are read in the ACTION's scope (`{params.X}`, \
                                 `{instance.X}`, or a literal). Every param without a default has \
                                 to be bound here.",
                            "additionalProperties": { "type": "string" }
                        },
                        "simplicityhl.compile_params": {
                            "type": "object",
                            "description":
                                "Per-site compile-param overrides for this destination, \
                                 resolved against the action's params.",
                            "additionalProperties": { "type": "string" }
                        }
                    }
                },
                {
                    "type": "object",
                    "description": "P2TR output built from a 32-byte script hash.",
                    "required": ["script_hash"],
                    "properties": {
                        "script_hash": {
                            "type": "string",
                            "description": "32-byte hex, or a reference resolving to it."
                        }
                    }
                },
                {
                    "type": "object",
                    "description":
                        "`op_return` / `burn` embed the output's own `data` field (bare \
                         OP_RETURN when absent).",
                    "required": ["type"],
                    "properties": { "type": { "enum": DESTINATION_TYPES } }
                },
                {
                    "type": "object",
                    "description":
                        "The fee, declared as the output it is on an Elements chain. It \
                         produces no PSET output of its own.",
                    "required": [FEE_DESTINATION_KEY],
                    "additionalProperties": false,
                    "properties": {
                        FEE_DESTINATION_KEY: { "type": "object", "additionalProperties": false }
                    }
                },
                {
                    "type": "object",
                    "description":
                        "Conditional destination. Parsed but NOT implemented — the engine \
                         has no arm for it and skips the output entirely.",
                    "required": ["if"]
                }
            ]
        }))
    }
}

/// A message carried inside a confidential output's value rangeproof.
///
/// Elements uses only the first 64 bytes of a rangeproof's message field and leaves the
/// rest — about 3125 usable bytes — unused. Writing there costs nothing: the proof is
/// the same size either way, so the transaction's weight and fee do not change, and the
/// output is indistinguishable from an ordinary one to anyone not holding its blinding
/// key. See [`crate::rangeproof`] for the frame layout and the measured properties.
///
/// The field only means something on a **confidential** output; on an explicit one there
/// is no rangeproof to carry it, and the engine errors rather than dropping the message.
///
/// Three forms:
///
/// | form | meaning |
/// |---|---|
/// | `"some text"` or `{"message": "some text"}` | UTF-8 text; `params.X` / `instance.X` references are resolved first |
/// | `{"data": …}` | raw bytes, using the same evaluator as an OP_RETURN `data` field (a `concat(…)` expression or a typed `{"parts": […]}` layout) |
/// | `{"nostr": {…}}` | the unsigned fields of a nostr event, signed at build time with a wallet key — see [`NostrEmbed`] |
///
/// A payload of more than 3125 bytes is refused at build time rather than truncated.
#[derive(Debug, Clone)]
pub enum RangeproofEmbed {
    /// UTF-8 text, with references resolved.
    Message(String),
    /// Raw bytes, in the OP_RETURN `data` dialect.
    Data(serde_json::Value),
    /// A nostr event, signed by the wallet as it is built.
    Nostr(NostrEmbed),
}

/// The unsigned fields of a nostr event to embed, plus which wallet key signs it.
///
/// The engine fills in `pubkey`, `id` and `sig`, so what reaches the chain is a complete
/// NIP-01 event that a relay will accept: authorship survives the trip, and a bridge that
/// republishes it is only a transport — it cannot forge events on this author's behalf.
///
/// The signature is made by a key this wallet derives, so the manifest never carries a
/// secret. `sign_with` names it: `"wallet"` (the general signing key, the default, whose
/// x-only pubkey `tx-manifest-wallet info` prints) or a NIP-06 path,
/// `m/44h/1237h/<account>h/0/0`. No other path is accepted: a manifest must not be able
/// to publish, as a nostr identity, the key behind one of the wallet's own addresses.
///
/// Only the kinds in [`NostrEmbed::KINDS`] may be signed. An event is signed on a
/// manifest's say-so, and a kind that rewrites a profile, a contact list or deletes other
/// events is not something a payment screen can make legible.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NostrEmbed {
    /// Event kind: 1 (a text note, the default) or 30023 (a long-form article).
    pub kind: Option<u16>,
    /// Event content: text, or an expression in braces (`"{params.X}"`) that gives it.
    pub content: String,
    /// Event tags, each an array of strings whose first element is the tag name —
    /// `[["t", "liquid"], ["e", "<event id>"]]`. Every element is reference-resolved.
    pub tags: Option<Vec<Vec<String>>>,
    /// Unix seconds. Defaults to the moment the transaction is built. Pin it only when
    /// a reproducible event id matters, since it is part of what the id commits to.
    pub created_at: Option<serde_json::Value>,
    /// Which wallet key signs: `"wallet"` (default) or a NIP-06 path such as
    /// `"m/44h/1237h/0h/0/0"`. May be a reference resolving to one of those.
    pub sign_with: Option<String>,
}

impl NostrEmbed {
    /// The event kinds a manifest may have the wallet sign, with the name shown to the
    /// signer.
    pub const KINDS: [(u16, &'static str); 2] = [(1, "text note"), (30023, "long-form article")];

    /// The kind this event will be signed as.
    pub fn kind(&self) -> u16 {
        self.kind.unwrap_or(1)
    }

    /// The display name of an allowed kind, or `None` for one a wallet must refuse.
    pub fn kind_name(kind: u16) -> Option<&'static str> {
        Self::KINDS
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, name)| *name)
    }

    /// The account of a NIP-06 key path, `m/44h/1237h/<account>h/0/0`, or `None` if
    /// `path` is anything else. Hardened steps may be written `h` or `'`.
    pub fn nip06_account(path: &str) -> Option<u32> {
        let path = path.trim();
        let rest = path
            .strip_prefix("m/")
            .or_else(|| path.strip_prefix("M/"))?;
        let hardened = |s: &str| -> Option<u32> {
            let n = s.strip_suffix('h').or_else(|| s.strip_suffix('\''))?;
            // Digits only: `u32::from_str` would also take a leading `+`.
            (!n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                .then(|| n.parse::<u32>().ok())
                .flatten()
                .filter(|n| *n < 0x8000_0000)
        };
        match rest.split('/').collect::<Vec<_>>().as_slice() {
            [purpose, coin, account, "0", "0"]
                if hardened(purpose) == Some(44) && hardened(coin) == Some(1237) =>
            {
                hardened(account)
            }
            _ => None,
        }
    }
}

/// Object keys `embed.rangeproof` accepts. Kept next to the parser so the schema, the
/// parser and `validate` cannot drift apart.
const EMBED_FORMS: [&str; 3] = ["message", "data", "nostr.event"];

impl<'de> Deserialize<'de> for RangeproofEmbed {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        match value {
            serde_json::Value::String(s) => Ok(Self::Message(s)),
            serde_json::Value::Object(map) => {
                let present: Vec<&str> = EMBED_FORMS
                    .iter()
                    .copied()
                    .filter(|k| map.contains_key(*k))
                    .collect();
                match present.as_slice() {
                    [_] if map.len() > 1 => Err(serde::de::Error::custom(format!(
                        "embed.rangeproof has unknown key(s) alongside '{}'; expected exactly \
                         one of: {}",
                        present[0],
                        EMBED_FORMS.join(", ")
                    ))),
                    ["message"] => match &map["message"] {
                        serde_json::Value::String(s) => Ok(Self::Message(s.clone())),
                        other => Err(serde::de::Error::custom(format!(
                            "embed.rangeproof.message must be a string, got {other}"
                        ))),
                    },
                    ["data"] => Ok(Self::Data(map["data"].clone())),
                    ["nostr.event"] => serde_json::from_value(map["nostr.event"].clone())
                        .map(Self::Nostr)
                        .map_err(|e| serde::de::Error::custom(format!("nostr.event: {e}"))),
                    [] => Err(serde::de::Error::custom(format!(
                        "embed.rangeproof object must carry exactly one of: {}",
                        EMBED_FORMS.join(", ")
                    ))),
                    many => Err(serde::de::Error::custom(format!(
                        "embed.rangeproof carries {} at once ({}); they are alternative \
                         spellings of the same payload, so exactly one is expected",
                        many.len(),
                        many.join(" and ")
                    ))),
                }
            }
            other => Err(serde::de::Error::custom(format!(
                "embed.rangeproof must be a string or an object, got {other}"
            ))),
        }
    }
}

impl JsonSchema for RangeproofEmbed {
    fn schema_name() -> String {
        "RangeproofEmbed".to_string()
    }

    fn json_schema(gen: &mut schemars::gen::SchemaGenerator) -> schemars::schema::Schema {
        let nostr = gen.subschema_for::<NostrEmbed>();
        subschema(serde_json::json!({
            "description":
                "A message to carry inside this confidential output's value rangeproof \
                 (about 3125 bytes, at no cost in transaction size or fee, readable only \
                 by the holder of the output's blinding key). A string is UTF-8 text with \
                 references resolved; an object carries exactly one of `message`, `data` \
                 (OP_RETURN-style raw bytes) or `nostr.event` (event fields, signed at build \
                 time).",
            "oneOf": [
                { "type": "string" },
                {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": { "message": { "type": "string" } },
                    "required": ["message"]
                },
                {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": { "data": {} },
                    "required": ["data"]
                },
                {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": { "nostr.event": nostr },
                    "required": ["nostr.event"]
                }
            ]
        }))
    }
}

/// Deserialize a hand-written JSON Schema fragment into schemars' representation.
///
/// The alternative is assembling `SchemaObject`s field by field, which for a `anyOf` of
/// object shapes is several times the code and reads nothing like the schema it produces.
fn subschema(value: serde_json::Value) -> schemars::schema::Schema {
    serde_json::from_value(value).expect("hand-written subschema is a valid JSON Schema")
}

impl Output {
    /// Why this output can never be blinded, as a phrase to put before "output", or
    /// `None` when it can be.
    ///
    /// Read from the destination alone, so it is the same answer in `validate` and in a
    /// build. An output it passes may still turn out explicit — an unblinded address,
    /// `"confidential": false` — which only the builder can see.
    pub fn never_blinded(&self) -> Option<&'static str> {
        match &*self.destination {
            serde_json::Value::String(d) if d == "change" => Some("a change"),
            serde_json::Value::Object(m) => match m.get("type").and_then(|v| v.as_str()) {
                Some("op_return") => Some("an OP_RETURN"),
                Some("burn") => Some("a burn"),
                Some("fee") => Some("the fee"),
                _ if m.contains_key("script_hash") => Some("a script_hash"),
                _ => None,
            },
            _ => None,
        }
    }

    /// This output's short human-readable label, if it declares one.
    /// See [`Input::ui_label`] for why `description` is not a fallback here.
    pub fn ui_label(&self) -> Option<&str> {
        self.ui.as_ref().and_then(|u| u.label())
    }

    /// This output's semantic role tag (e.g. "change", "vault"), if declared.
    pub fn ui_role(&self) -> Option<&str> {
        self.ui.as_ref().and_then(|u| u.role())
    }

    /// Human-readable summary of the destination.
    pub fn destination_summary(&self) -> String {
        match &*self.destination {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Object(map) => {
                if let Some(ut) = map.get("utxo_type") {
                    format!("utxo_type:{}", json_value_display(ut))
                } else if let Some(t) = map.get("type") {
                    format!("type:{}", json_value_display(t))
                } else if map.contains_key("if") {
                    "[conditional destination]".to_string()
                } else {
                    serde_json::to_string(map).unwrap_or_else(|_| "[object]".to_string())
                }
            }
            other => other.to_string(),
        }
    }
}

fn json_value_display(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Object(_) => "[conditional]".to_string(),
        other => other.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Class / Instance model
// ---------------------------------------------------------------------------

/// A contract template: typed field declarations and named methods.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContractTemplate {
    #[serde(rename = "$description")]
    pub description: Option<String>,
    /// Field declarations — names and types only.  Values are set by constructors.
    #[serde(default)]
    pub fields: BTreeMap<String, FieldDef>,
    /// Actions callable on an instance of this template. Structurally identical to
    /// the top-level `actions` — the only difference is that these run against an
    /// instance, so their formulas may reference `instance.*`. An action carrying a
    /// `create_instance` block constructs a new instance of this template.
    #[serde(default)]
    pub actions: BTreeMap<String, Action>,
}

/// A field declaration inside a contract template.  Just a name and type; no compute here.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FieldDef {
    #[serde(rename = "type")]
    pub type_: String,
    #[serde(rename = "$description")]
    pub description: Option<String>,
    pub default: Option<String>,
}

/// A hook: a flat map of setter targets to the values they take.
///
/// One type serves every hook position — an action's `on_pre_broadcast` /
/// `on_post_broadcast` and an input's `on_resolved` — because they only ever
/// differed in when they run, never in shape.
///
/// Targets use dot-path notation:
///   `"instance.FOO"` — sets a contract-template field
///   `"params.FOO"`   — sets an action param
///
/// Values are [`ComputeSpec`], the same type `create_instance.fields` uses, so all
/// three "name → how to produce a value" maps in the format read alike. In hook
/// position only the expression forms are meaningful; `validate` rejects the rest
/// (see `validate::check_hook`).
///
/// Within an input's own `on_resolved`, two bare keywords are self-referential:
/// `"asset"` resolves to that input's computed issuance asset ID (or its UTXO asset
/// for non-issuance inputs), and `"reissuance_token"` to the computed reissuance
/// token asset ID.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HookBlock {
    pub set: BTreeMap<String, ComputeSpec>,
}

/// Describes the new instance written after broadcast.
///
/// An action carrying this block **is** a constructor — there is no separate flag.
/// The instance is always of the contract template the action is declared in, so the
/// template is not named here: `create_instance` is only legal inside
/// `contract_templates.<T>.actions.*`, and always creates a `<T>`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InstanceCreate {
    /// Maps field names to their initial values.
    /// Each value is a string, which is an expression when it is in braces
    /// (`"{$params.FOO}"`), or a compute spec (`{ "script_hash": ... }`).
    pub fields: BTreeMap<String, ComputeSpec>,
}

/// How a value is computed: either a plain expression string or a structured spec.
///
/// Used in two places, deliberately the same shape: `create_instance.fields` values
/// and [`ParamDef::compute`].
///
/// Hand-deserialized rather than `#[serde(untagged)]`, for the same reason as
/// [`UiSpec`]: untagged collapses every inner failure into `data did not match any
/// variant of untagged enum ComputeSpec`, which hides the one thing the author needs
/// to know. Dispatching on the JSON shape lets [`ParamCompute`]'s error — naming the
/// offending key or the unknown `type` — reach the surface.
#[derive(Debug)]
pub enum ComputeSpec {
    /// A string, as written: an expression in braces (`"{$params.COLLATERAL_ASSET_ID}"`,
    /// `"{instance.DEBT - 1}"`), or a value that is not computed (`"2"`). Read it through
    /// [`ComputeSpec::as_expr`] and [`ComputeSpec::as_literal`].
    Expr(String),
    /// Structured compute — `tapleaf`, `simf_fn`, or an explicit `expr`.
    Compute(ParamCompute),
}

impl<'de> Deserialize<'de> for ComputeSpec {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error as _;
        match serde_json::Value::deserialize(deserializer)? {
            serde_json::Value::String(s) => Ok(ComputeSpec::Expr(s)),
            value @ serde_json::Value::Object(_) => {
                normalize_compute_value(value).map(ComputeSpec::Compute)
            }
            other => Err(D::Error::custom(format!(
                "a compute spec must be an expression string or an object like \
                 {{\"simplicityhl.tapleaf\": {{...}}}}, got {}",
                json_type_name(&other)
            ))),
        }
    }
}

impl JsonSchema for ComputeSpec {
    fn schema_name() -> String {
        "ComputeSpec".to_string()
    }

    /// Built from [`ParamCompute`]'s derived schema, so a field added to a variant shows
    /// up here without a second place to write it. Each variant loses the `type` tag the
    /// model keys it by and is wrapped in the key a manifest writes.
    fn json_schema(gen: &mut schemars::gen::SchemaGenerator) -> schemars::schema::Schema {
        let derived = serde_json::to_value(<ParamCompute as JsonSchema>::json_schema(gen))
            .expect("a schema serializes");
        let variants = derived
            .get("oneOf")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let variant = |tag: &str| -> serde_json::Value {
            let mut found = variants
                .iter()
                .find(|v| {
                    v.pointer("/properties/type/enum/0")
                        .and_then(|t| t.as_str())
                        == Some(tag)
                })
                .cloned()
                .unwrap_or_else(|| panic!("ParamCompute has no `{tag}` variant"));
            if let Some(props) = found.get_mut("properties").and_then(|p| p.as_object_mut()) {
                props.remove("type");
            }
            if let Some(req) = found.get_mut("required").and_then(|r| r.as_array_mut()) {
                req.retain(|r| r.as_str() != Some("type"));
            }
            found
        };
        let mut alternatives = vec![serde_json::json!({
            "type": "string",
            "description": "An expression in braces: `{instance.DEBT - 1}`, `{params.amount_sat * 2}`. A string with no braces is the value itself."
        })];
        for (key, tag) in COMPUTE_FORMS {
            let inner = variant(tag);
            // The one-value forms carry their single field's schema directly.
            let body = match tag {
                "expr" => inner.pointer("/properties/expr").cloned(),
                "wallet" => inner.pointer("/properties/wallet").cloned(),
                "script_hash" => inner.pointer("/properties/address").cloned(),
                _ => None,
            }
            .unwrap_or_else(|| inner.clone());
            let mut alt = serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "required": [key],
                "properties": { key: body }
            });
            if let Some(d) = inner.get("description") {
                alt["description"] = d.clone();
            }
            alternatives.push(alt);
        }
        subschema(serde_json::json!({
            "description":
                "How a value is computed: an expression string, or an object holding \
                 exactly one form.",
            "anyOf": alternatives
        }))
    }
}

// ---------------------------------------------------------------------------
// UtxoType
// ---------------------------------------------------------------------------

/// One entry of [`Manifest::programs`]: a Simplicity program file and what pins it.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProgramDef {
    #[serde(rename = "$description")]
    pub description: Option<String>,
    /// Path to the `.simf` file, relative to the manifest.
    pub source: String,
    /// The file's content hash, self-describing: `"sha256:<lowercase hex>"`, over the
    /// file's exact bytes. Optional while developing; a manifest with an unhashed
    /// program is *unpinned*, which wallets refuse.
    pub hash: Option<String>,
    /// The SimplicityHL versions this program is written for, as a semver requirement.
    /// Overrides [`SimplicityHl::version`].
    pub simplicity_hl_version: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UtxoScript {
    /// Path to the `.simf` file, relative to the manifest. Give this or `program`.
    pub source: Option<String>,
    /// The content hash of `source`, as in [`ProgramDef::hash`].
    pub source_hash: Option<String>,
    /// The SimplicityHL versions `source` is written for, as in
    /// [`ProgramDef::simplicity_hl_version`].
    pub simplicity_hl_version: Option<String>,
    /// The name of an entry in [`Manifest::programs`]. Give this or `source`.
    pub program: Option<String>,
    pub extra_leaves: Option<Vec<TaprootLeafSpec>>,
    /// Per-utxo-type compile param remappings: simf_param_name → compile_param_reference.
    /// e.g. `{ "SCRIPT_HASH": "LENDING_COV_HASH" }` passes the value of LENDING_COV_HASH
    /// to the simf as SCRIPT_HASH.
    #[serde(default)]
    pub compile_params: std::collections::HashMap<String, String>,
}

/// Describes one additional taproot leaf appended to the Simplicity program leaf.
///
/// Each leaf's payload is hashed as `tapdata` — `SHA256(SHA256("TapData") ‖
/// SHA256("TapData") ‖ payload)`, which is the value a program computes with
/// `jet::tapdata_init()`, `sha_256_ctx_8_add_*` and `finalize` — then folded into the tap
/// tree with `TapBranch/elements` in declaration order, matching `jet::build_tapbranch`.
/// The payload's **width must match what the `.simf` hashes**:
/// `sha_256_ctx_8_add_32` wants exactly 32 bytes, `add_8` exactly 8. A mismatch yields a
/// perfectly valid address that the covenant then refuses to recognize as its own.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TaprootLeafSpec {
    /// How the payload is hashed. Only `tapdata` is implemented, and it was previously
    /// accepted as a free string — so any other spelling was silently hashed as tapdata
    /// anyway, producing an address whose derivation nobody had written down.
    #[serde(rename = "type")]
    pub type_: TaprootLeafKind,
    /// Ordered payload items, concatenated into this leaf's byte string.
    pub payload: Vec<TaprootLeafPayloadItem>,
}

/// The hashing scheme for a [`TaprootLeafSpec`]'s payload.
#[derive(Debug, Deserialize, JsonSchema)]
pub enum TaprootLeafKind {
    /// Elements taproot data leaf — the only scheme the engine implements.
    #[serde(rename = "tapdata")]
    Tapdata,
}

/// One item of a [`TaprootLeafSpec::payload`], in any of the three accepted forms:
///
/// - a **hex literal** — `"0xff…"`, taken as raw bytes;
/// - a **computed value** — `{"value": <ref>, "type": "u64", "endian": "be", "pad_to": 32}`,
///   where `<ref>` resolves as `params.X` / `instance.X` / `<input_id>.<field>` / a bare
///   param name, falling back to the literal string (see [`crate::eval::encode_leaf_value`]);
/// - a **state var reference** — `{"state_var": "name"}`, that var's `default_value` as a
///   single `u8`.
///
/// Kept as a raw [`serde_json::Value`] because the computed form's optional keys are read
/// by the encoder, but the *shape* is checked here: an item in none of these forms used to
/// parse happily and then fail mid-run, after prompting, with `Unsupported taproot payload
/// item`.
#[derive(Debug, Clone)]
pub struct TaprootLeafPayloadItem(pub serde_json::Value);

impl<'de> Deserialize<'de> for TaprootLeafPayloadItem {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        match &value {
            serde_json::Value::String(_) => Ok(Self(value)),
            serde_json::Value::Object(map)
                if map.contains_key("value") || map.contains_key("state_var") =>
            {
                Ok(Self(value))
            }
            other => Err(serde::de::Error::custom(format!(
                "taproot leaf payload item must be a hex literal (\"0x01\"), a computed \
                 value ({{\"value\": ..., \"type\": ...}}), or a state var reference \
                 ({{\"state_var\": \"name\"}}), got {other}"
            ))),
        }
    }
}

impl JsonSchema for TaprootLeafPayloadItem {
    fn schema_name() -> String {
        "TaprootLeafPayloadItem".to_string()
    }

    fn json_schema(_gen: &mut schemars::gen::SchemaGenerator) -> schemars::schema::Schema {
        subschema(serde_json::json!({
            "description":
                "One item of a taproot leaf payload. Items are concatenated, in order, \
                 into the bytes that get hashed as the leaf.",
            // `anyOf` rather than `oneOf`: an object carrying both `value` and `state_var`
            // is nonsense, but the parser takes it (`value` wins), and the schema must not
            // reject what the parser accepts.
            "anyOf": [
                {
                    "type": "string",
                    "description": "Hex literal taken as raw bytes, e.g. \"0x01\". Whole bytes only.",
                    "pattern": "^(?:0[xX])?(?:[0-9a-fA-F]{2})*$"
                },
                {
                    "type": "object",
                    "description":
                        "Computed value, resolved against the run's params/instance fields \
                         and encoded per `type` / `endian` / `pad_to`.",
                    "required": ["value"],
                    "properties": {
                        "value": {
                            "type": "string",
                            "description":
                                "An expression in braces (`{params.X}`, `{instance.X}`, \
                                 `{<input_id>.<field>}`, a param's name), or a literal."
                        },
                        "type": { "enum": crate::eval::LEAF_VALUE_TYPES },
                        "endian": {
                            "enum": ["be", "le"],
                            "description": "Byte order for the integer types. Defaults to little-endian."
                        },
                        "pad_to": {
                            "type": "integer",
                            "description":
                                "Pad the encoded value to this width in bytes — 32 for a slot \
                                 the program hashes with `sha_256_ctx_8_add_32`."
                        },
                        "align": {
                            "enum": ["left", "right"],
                            "description":
                                "Which end of the padded field the value occupies. Defaults to `right`."
                        }
                    }
                },
                {
                    "type": "object",
                    "description":
                        "Reference to a `state_vars` entry; its `default_value` is encoded as a \
                         single u8.",
                    "required": ["state_var"],
                    "properties": { "state_var": { "type": "string" } }
                }
            ]
        }))
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UtxoType {
    #[serde(rename = "$description", default)]
    pub description: String,
    #[serde(rename = "simplicityhl.script")]
    pub script: Option<UtxoScript>,
    #[serde(rename = "liquid.asset")]
    pub asset: Option<String>,
    pub state_vars: Option<serde_json::Value>,
    /// This type's parameter interface — everything the address derivation may read.
    ///
    /// Declaring it switches the type to a **closed scope**: `script.compile_params` and
    /// `extra_leaves` resolve `params.X` against *these* params and nothing else. A site
    /// binds them with `args` (`{"utxo_type": "t", "args": {"STATE": "{params.x}"}}`), whose
    /// values are expressions evaluated in the *action's* scope.
    ///
    /// Without it, the type keeps the legacy behaviour: leaves and compile params resolve
    /// against whatever is ambient at each mention. That is what makes one `utxo_type`
    /// derive two different addresses in two actions — `params.foo` means one thing where
    /// the action declares `foo` and something else where it does not — with no error,
    /// because an address is a hash and a wrong one looks exactly like a right one.
    pub params: Option<BTreeMap<String, UtxoParamDef>>,
}

/// One entry of a [`UtxoType::params`] interface.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UtxoParamDef {
    /// Manifest type, used as the compile-param type hint (`u64`, `bytes32`,
    /// `liquid.asset_id`, …) — the same vocabulary action params use.
    #[serde(rename = "type")]
    pub type_: String,
    #[serde(rename = "$description")]
    pub description: Option<String>,
    /// Value to use when a site binds no `args` entry for this param.
    ///
    /// Evaluated in **instance scope**: a literal, or `"{instance.X}"` naming a field fixed
    /// when the contract was instantiated. Action scope is deliberately unreachable —
    /// a value that varies per run is exactly what a site must bind explicitly.
    ///
    /// Without a default, every site must bind it, and `validate` says which ones don't.
    pub default: Option<String>,
}

/// The key a site uses to bind a [`UtxoType`]'s params.
pub const SITE_ARGS_KEY: &str = "args";

impl UtxoType {
    /// True when this type declares a parameter interface, and therefore resolves its
    /// address from that interface alone. See [`UtxoType::params`].
    pub fn is_closed(&self) -> bool {
        self.params.is_some()
    }

    /// Bind this type's declared params for one site.
    ///
    /// `site` is the `destination` / `utxo_source` object the type was named from; its
    /// `args` entries are expressions evaluated by `eval_arg` in the **action's** scope.
    /// A param with no binding falls back to its `default`, evaluated by `eval_default` in
    /// **instance** scope. A param with neither is an error naming the param — the failure
    /// that used to be a silently different address.
    ///
    /// Returns the param values and their declared types (the compile-param type hints).
    pub fn bind_site_params(
        &self,
        site: Option<&serde_json::Value>,
        eval_arg: &dyn Fn(&str) -> anyhow::Result<String>,
        eval_default: &dyn Fn(&str) -> anyhow::Result<String>,
    ) -> anyhow::Result<(
        std::collections::HashMap<String, String>,
        std::collections::HashMap<String, String>,
    )> {
        let declared = self
            .params
            .as_ref()
            .map(|p| p.iter().collect::<Vec<_>>())
            .unwrap_or_default();
        let args = site
            .and_then(|s| s.get(SITE_ARGS_KEY))
            .and_then(|a| a.as_object());

        // A bound name that matches no declared param is a typo that would otherwise do
        // nothing at all — the site would derive the default address and look fine.
        if let Some(args) = args {
            for name in args.keys() {
                if !self.params.as_ref().is_some_and(|p| p.contains_key(name)) {
                    anyhow::bail!(
                        "'{name}' is not a param of this utxo_type; declared: [{}]",
                        declared
                            .iter()
                            .map(|(n, _)| n.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
            }
        }

        let mut values = std::collections::HashMap::new();
        let mut hints = std::collections::HashMap::new();
        for (name, def) in declared {
            let raw = args.and_then(|a| a.get(name));
            let value = match (raw, &def.default) {
                (Some(expr), _) => {
                    let expr = expr.as_str().ok_or_else(|| {
                        anyhow::anyhow!("arg '{name}' must be a string expression")
                    })?;
                    eval_arg(expr).with_context(|| format!("arg '{name}' = '{expr}'"))?
                }
                (None, Some(default)) => eval_default(default)
                    .with_context(|| format!("default for param '{name}' = '{default}'"))?,
                (None, None) => anyhow::bail!(
                    "param '{name}' is not bound here and has no default — every site that \
                     names this utxo_type has to supply it (\"args\": {{\"{name}\": …}})"
                ),
            };
            values.insert(name.clone(), value);
            hints.insert(name.clone(), def.type_.clone());
        }
        Ok((values, hints))
    }

    /// Resolve `script.extra_leaves` to concrete byte vectors.
    ///
    /// Each payload item is one of:
    /// - a hex-literal string (`"0x01"`),
    /// - `{ "state_var": "name" }` → the state var's `default_value` as a single u8, or
    /// - a typed/computed value `{ "value": <ref>, "type": ..., "pad_to": ..., ... }`
    ///   resolved against `ctx` (see [`crate::eval::encode_leaf_value`]) — used for
    ///   dynamic slots such as the lending covenant's `current_debt` leaf.
    pub fn resolve_extra_leaf_payloads(
        &self,
        ctx: &crate::context::ExecutionContext,
    ) -> anyhow::Result<Vec<Vec<u8>>> {
        let extra_leaves = match self.script.as_ref().and_then(|s| s.extra_leaves.as_ref()) {
            Some(l) => l,
            None => return Ok(vec![]),
        };
        let mut result = Vec::new();
        for leaf in extra_leaves {
            let mut bytes: Vec<u8> = Vec::new();
            for TaprootLeafPayloadItem(item) in &leaf.payload {
                match item {
                    serde_json::Value::String(s) => {
                        let hex = s.trim_start_matches("0x").trim_start_matches("0X");
                        anyhow::ensure!(
                            hex.len() % 2 == 0,
                            "Odd-length hex in taproot leaf payload: '{s}'"
                        );
                        for i in (0..hex.len()).step_by(2) {
                            let byte = u8::from_str_radix(&hex[i..i + 2], 16).map_err(|_| {
                                anyhow::anyhow!(
                                    "Invalid hex byte '{}' in taproot payload",
                                    &hex[i..i + 2]
                                )
                            })?;
                            bytes.push(byte);
                        }
                    }
                    // Typed/computed value item, e.g. the dynamic `current_debt` slot:
                    // { "value": "instance.CURRENT_DEBT", "type": "u64", "pad_to": 32, "endian": "be" }.
                    serde_json::Value::Object(m) if m.contains_key("value") => {
                        bytes.extend_from_slice(&crate::eval::encode_leaf_value(item, ctx)?);
                    }
                    serde_json::Value::Object(m) => {
                        let var_name =
                            m.get("state_var").and_then(|v| v.as_str()).ok_or_else(|| {
                                anyhow::anyhow!(
                                    "Unsupported payload object: {}",
                                    serde_json::to_string(m).unwrap_or_default()
                                )
                            })?;
                        let val = self
                            .state_vars
                            .as_ref()
                            .and_then(|sv| sv.get(var_name))
                            .and_then(|v| v.get("default_value"))
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "state_var '{}' not found or missing default_value",
                                    var_name
                                )
                            })?;
                        let byte = val.parse::<u8>().map_err(|_| {
                            anyhow::anyhow!(
                                "state_var '{}' = '{}' is not a valid u8",
                                var_name,
                                val
                            )
                        })?;
                        bytes.push(byte);
                    }
                    other => anyhow::bail!("Unsupported taproot payload item: {other}"),
                }
            }
            result.push(bytes);
        }
        Ok(result)
    }
}

impl Manifest {
    /// The ledger family this manifest targets, defaulting when `chain` is absent.
    pub fn chain_family(&self) -> ChainFamily {
        self.chain.unwrap_or(ChainFamily::DEFAULT)
    }

    /// Every action in the file, top-level and contract-template alike, paired with a
    /// dot-path location.
    ///
    /// `validate` keeps its own walk because it needs each action's param types and
    /// whether it sits in a template; this one exists for callers that just want the
    /// actions. Any check that only needs the set should use this rather than open-coding
    /// the `actions` + `contract_templates` union a third time — a walk that forgets the
    /// template arm silently skips most of a real manifest.
    pub fn all_actions(&self) -> Vec<(String, &Action)> {
        let mut out: Vec<(String, &Action)> = self
            .actions
            .iter()
            .map(|(n, a)| (format!("actions.{n}"), a))
            .collect();
        for (cname, cdef) in self.contract_templates.iter().flatten() {
            for (aname, method) in &cdef.actions {
                out.push((
                    format!("contract_templates.{cname}.actions.{aname}"),
                    method,
                ));
            }
        }
        out
    }

    /// The extensions this manifest's *contents* use, ignoring what `requires` claims.
    ///
    /// A manifest uses an extension if any key, or any param `type`, starts with the
    /// extension's prefix. Nothing else counts, so this is read off the document's keys
    /// when it is parsed and needs no knowledge of what any extension does. Fields of a
    /// proprietary extension are counted the same way.
    pub fn inferred_capabilities(&self) -> Capabilities {
        self.uses.clone()
    }

    /// Places where this manifest uses something its declared [`Manifest::chain`] does not
    /// have.
    ///
    /// This is what replaced the `multi-asset` / `asset-issuance` / `confidential-amounts`
    /// capabilities. The check they powered was worth keeping; making an author *declare*
    /// them was not, because `chain: "bitcoin"` already says there are no native assets.
    /// So the rule now reads the chain directly, and there is nothing to keep in sync.
    ///
    /// Conservative in the same direction as before: presence of a field is taken as use
    /// of the feature, because whether an expression resolves to the policy asset is not
    /// knowable here. The exception is an `asset` naming the policy asset outright — see
    /// [`names_policy_asset_str`] — which is single-asset behaviour and how this repo's
    /// own portable examples are written.
    pub fn chain_mismatches(&self) -> Vec<ChainMismatch> {
        let family = self.chain_family();
        let mut out = Vec::new();

        let mut flag = |location: String, uses: &'static str, missing: &'static str| {
            out.push(ChainMismatch {
                location,
                uses,
                missing,
            });
        };

        if !family.has_native_assets() {
            for (name, t) in self.utxo_types.iter().flatten() {
                if t.asset
                    .as_deref()
                    .is_some_and(|a| !names_policy_asset_str(a))
                {
                    flag(
                        format!("utxo_types.{name}.liquid.asset"),
                        "a non-policy asset",
                        "native assets",
                    );
                }
            }
        }

        for (loc, action) in self.all_actions() {
            if !family.has_native_assets() && matches!(action.allow_change, AllowChange::Any) {
                flag(
                    format!("{loc}.allow_change"),
                    "change in any asset",
                    "native assets",
                );
            }
            for input in action.inputs.iter().flatten() {
                let at = |f: &str| format!("{loc}.inputs.{}.{f}", input.id);
                if !family.has_native_assets()
                    && input.asset.as_ref().is_some_and(names_non_policy_asset)
                {
                    flag(at("liquid.asset"), "a non-policy asset", "native assets");
                }
                if !family.has_asset_issuance() && input.issuance.is_some() {
                    let key = if input.issuance_new.is_some() {
                        "issuance.new"
                    } else {
                        "issuance.reissue"
                    };
                    flag(at(key), "an asset issuance", "asset issuance");
                }
                if !family.has_confidential_amounts() && input.blinding.is_some() {
                    flag(
                        at("liquid.blinding"),
                        "blinding factors",
                        "confidential amounts",
                    );
                }
            }
            for output in action.outputs.iter().flatten() {
                let at = |f: &str| format!("{loc}.outputs.{}.{f}", output.id);
                if !family.has_native_assets()
                    && output.asset.as_ref().is_some_and(names_non_policy_asset)
                {
                    flag(at("liquid.asset"), "a non-policy asset", "native assets");
                }
                if !family.has_confidential_amounts() {
                    if output.blinding.is_some() {
                        flag(
                            at("liquid.blinding"),
                            "blinding factors",
                            "confidential amounts",
                        );
                    }
                    if output.confidential == Some(true) {
                        flag(
                            at("liquid.confidential"),
                            "a blinded output",
                            "confidential amounts",
                        );
                    }
                    if output.rangeproof_embed.is_some() {
                        flag(
                            at("embed.rangeproof"),
                            "a rangeproof message",
                            "confidential amounts",
                        );
                    }
                }
            }
        }

        out
    }

    /// Can a wallet supporting `chain` and `capabilities` execute this manifest?
    ///
    /// The support check `requires` exists for. A third-party wallet answers "do I handle
    /// this file" by passing what it implements and reading the verdict, rather than
    /// reimplementing this crate's inference over the manifest body.
    ///
    /// Both halves are checked because both can disqualify a wallet, and for different
    /// reasons. A capability gap is about the wallet: it could be closed by implementing
    /// something. A chain mismatch is about the file: an Elements manifest is not going to
    /// become executable by a Bitcoin wallet.
    ///
    /// Note the contract this honours and the one it does not. If the verdict is
    /// [`Support::Yes`], a wallet implementing `capabilities` on `chain` has everything the
    /// *ledger* must provide. It does not certify that the wallet can construct every
    /// transaction shape the manifest asks for — OP_RETURN outputs, relative timelocks and
    /// the like are not in the capability vocabulary, so an implementor still reads the
    /// manifest body for those.
    pub fn supported_by(&self, chain: ChainFamily, capabilities: &Capabilities) -> Support {
        if self.chain_family() != chain {
            return Support::WrongChain {
                manifest: self.chain_family(),
                wallet: chain,
            };
        }
        let missing = self.requires.missing_from(capabilities);
        if missing.is_empty() {
            Support::Yes
        } else {
            Support::Missing(missing)
        }
    }

    /// Whether covenants should be compiled with SimplicityHL debug symbols included.
    /// Defaults to `false`; see [`SimplicityHl::debug_symbols`].
    pub fn include_debug_symbols(&self) -> bool {
        self.simplicity_hl.as_ref().is_some_and(|s| s.debug_symbols)
    }

    /// The unstable SimplicityHL features this manifest enables for its `.simf` programs.
    /// Empty by default; see [`SimplicityHl::unstable_features`].
    pub fn unstable_features(&self) -> UnstableFeatures {
        UnstableFeatures::new(
            self.simplicity_hl
                .iter()
                .flat_map(|hl| hl.unstable_features.iter().map(|name| name.0)),
        )
    }

    /// Everything the SimplicityHL compiler needs from this manifest, in the shape the
    /// [`crate::covenant`] helpers take. Build this once per run and pass it down —
    /// deriving it per call site is how the two settings drift apart.
    pub fn compile_opts(&self) -> crate::covenant::CompileOpts {
        crate::covenant::CompileOpts {
            debug_symbols: self.include_debug_symbols(),
            unstable_features: self.unstable_features(),
            family: self.chain_family(),
        }
    }

    /// Look up a named `utxo_type` entry.
    pub fn utxo_type(&self, name: &str) -> anyhow::Result<&UtxoType> {
        self.utxo_types
            .as_ref()
            .and_then(|m| m.get(name))
            .ok_or_else(|| anyhow::anyhow!("utxo_type '{}' not found in manifest file", name))
    }
}

#[cfg(test)]
mod tests {

    /// The support check `requires` exists for: a wallet passes what it implements and
    /// gets a verdict, without reimplementing this crate's inference over the body.
    #[test]
    fn supported_by_answers_a_wallets_question() {
        use crate::chain::{Capabilities, Capability, ChainFamily};

        let covenant = Manifest::from_json_str(
            r#"{ "manifest_version": "0.4.0", "protocol": "t", "chain": "bitcoin",
                 "requires": ["simplicityhl"],
                 "utxo_types": { "v": { "$description": "d",
                   "simplicityhl.script": { "source": "./x.simf" } } },
                 "actions": { "A": { "outputs": [ { "id": "o0", "amount_sat": "1",
                   "destination": { "utxo_type": "v" } } ] } } }"#,
        )
        .expect("manifest parses");

        let none = Capabilities::none();
        // Both sides are read as written: the manifest lists `simplicityhl`, so that is
        // what a wallet has to name. What `simplicityhl` is built on is not asked for.
        let simplicity = Capabilities::from_iter([Capability::SIMPLICITYHL]);

        assert_eq!(
            covenant.supported_by(ChainFamily::Bitcoin, &none),
            Support::Missing(vec![Capability::SIMPLICITYHL])
        );
        // Naming what it is built on does not name it.
        assert_eq!(
            covenant.supported_by(
                ChainFamily::Bitcoin,
                &Capabilities::from_iter([Capability::SIMPLICITY])
            ),
            Support::Missing(vec![Capability::SIMPLICITYHL])
        );
        assert!(covenant
            .supported_by(ChainFamily::Bitcoin, &simplicity)
            .is_supported());

        // The chain disqualifies a wallet on its own, and says so differently: a capability
        // gap is closable by implementing something, a wrong chain is not.
        assert_eq!(
            covenant.supported_by(ChainFamily::Elements, &simplicity),
            Support::WrongChain {
                manifest: ChainFamily::Bitcoin,
                wallet: ChainFamily::Elements
            }
        );
    }

    /// A manifest needing nothing is supported by a wallet implementing nothing — the case
    /// that makes an empty `requires` meaningful rather than degenerate.
    #[test]
    fn a_plain_manifest_is_supported_by_a_plain_wallet() {
        use crate::chain::{Capabilities, ChainFamily};
        let plain = Manifest::from_json_str(
            r#"{ "manifest_version": "0.4.0", "protocol": "t", "chain": "bitcoin",
                 "requires": [],
                 "actions": { "Pay": { "outputs": [ { "id": "o0", "amount_sat": "1000",
                   "destination": "wallet" } ] } } }"#,
        )
        .expect("manifest parses");
        assert!(plain
            .supported_by(ChainFamily::Bitcoin, &Capabilities::none())
            .is_supported());
    }
    use super::*;

    /// The version this build implements must read, and every other 0.x line must not.
    ///
    /// The patch is deliberately ignored and the minor deliberately is not: at 0.x the
    /// minor is where a breaking change lands, so 0.1 and 0.2 are separate formats.
    #[test]
    fn format_version_gate_is_minor_exact_at_zero_x() {
        assert!(check_format_version("0.4.0").is_ok());
        assert!(check_format_version("0.4.7").is_ok(), "patch must not gate");
        assert!(
            check_format_version("0.4.0-rc1").is_ok(),
            "pre-release must not gate"
        );

        // Both neighbours are refused, not just the older one: at 0.x the minor is where
        // breaking changes live, so a newer minor is as unreadable as an older one.
        for rejected in ["0.1.0", "0.2.0", "0.3.1", "0.5.0", "1.0.0", "1.4.0"] {
            assert!(
                check_format_version(rejected).is_err(),
                "{rejected} is a different format from {FORMAT_VERSION} and must be refused"
            );
        }
    }

    /// A version that is not a version is refused rather than treated as 0.0.
    #[test]
    fn format_version_rejects_non_semver() {
        for junk in ["", "latest", "v0.2.0", "0.x"] {
            assert!(
                check_format_version(junk).is_err(),
                "{junk:?} must not be read as a version"
            );
        }
    }

    /// The gate has to be unreachable-around: every caller goes through `from_json_str`,
    /// so a stale manifest must fail there and not merely warn somewhere later.
    #[test]
    fn parsing_refuses_a_manifest_from_an_older_format() {
        let err = Manifest::from_json_str(r#"{ "manifest_version": "0.1.0", "protocol": "t" }"#)
            .expect_err("a 0.1.0 manifest must not parse under 0.2.0");
        assert!(
            err.to_string().contains("0.1.0"),
            "the error should name the version that was refused, got: {err}"
        );

        Manifest::from_json_str(r#"{ "manifest_version": "0.4.0", "protocol": "t" }"#)
            .expect("the current format version must parse");
    }

    fn parse_field_value(json: &str) -> ComputeSpec {
        serde_json::from_str(json).expect("ComputeSpec should deserialize")
    }

    /// A minimal well-formed manifest, with `extra` splatted into the single input.
    fn manifest_json(extra: &str) -> String {
        format!(
            r#"{{
                "manifest_version": "0.4.0",
                "protocol": "test",
                "actions": {{ "A": {{ "inputs": [
                    {{ "id": "in0", "utxo_source": "wallet"{extra} }}
                ] }} }}
            }}"#
        )
    }

    /// A manifest with one output carrying `extra` inside it.
    fn output_manifest(extra: &str) -> String {
        format!(
            r#"{{
                "manifest_version": "0.4.0",
                "protocol": "test",
                "actions": {{ "A": {{ "outputs": [
                    {{ "id": "out0", "destination": "wallet", "amount_sat": 1000{extra} }}
                ] }} }}
            }}"#
        )
    }

    fn parse_embed(json: &str) -> RangeproofEmbed {
        let m = Manifest::from_json_str(&output_manifest(&format!(
            r#", "embed.rangeproof": {json}"#
        )))
        .expect("manifest with a rangeproof_embed should parse");
        m.actions["A"].outputs.as_ref().unwrap()[0]
            .rangeproof_embed
            .clone()
            .expect("the embed reaches the model")
    }

    #[test]
    fn rangeproof_embed_accepts_all_three_forms() {
        assert!(
            matches!(parse_embed(r#""a bare string""#), RangeproofEmbed::Message(m) if m == "a bare string")
        );
        assert!(
            matches!(parse_embed(r#"{"message": "spelled out"}"#), RangeproofEmbed::Message(m) if m == "spelled out")
        );
        assert!(matches!(
            parse_embed(r#"{"data": "concat(params.a, params.b)"}"#),
            RangeproofEmbed::Data(_)
        ));

        let RangeproofEmbed::Nostr(n) = parse_embed(
            r#"{"nostr.event": {"kind": 1, "content": "hi", "tags": [["t", "liquid"]], "sign_with": "wallet"}}"#,
        ) else {
            panic!("expected the nostr form");
        };
        assert_eq!(n.kind, Some(1));
        assert_eq!(n.content, "hi");
        assert_eq!(
            n.tags.unwrap(),
            vec![vec!["t".to_string(), "liquid".to_string()]]
        );
        assert_eq!(n.sign_with.as_deref(), Some("wallet"));
    }

    #[test]
    fn rangeproof_embed_defaults_the_optional_nostr_fields() {
        let RangeproofEmbed::Nostr(n) = parse_embed(r#"{"nostr.event": {"content": "minimal"}}"#)
        else {
            panic!("expected the nostr form");
        };
        assert_eq!(
            (n.kind, n.tags, n.created_at, n.sign_with),
            (None, None, None, None)
        );
    }

    /// The forms are alternative spellings of one payload, so more than one at a time is
    /// an author error rather than a merge — and a typo'd key must not be ignored.
    #[test]
    fn rangeproof_embed_rejects_ambiguous_and_misspelled_shapes() {
        for (json, expect) in [
            (r#"{"message": "a", "data": "b"}"#, "exactly one"),
            (r#"{}"#, "exactly one"),
            (r#"{"mesage": "typo"}"#, "exactly one"),
            (r#"{"message": 42}"#, "must be a string"),
            (r#"42"#, "must be a string or an object"),
            (r#"{"nostr.event": {"content": "hi", "kynd": 1}}"#, "kynd"),
            (r#"{"nostr.event": {"kind": 1}}"#, "content"),
        ] {
            let err = Manifest::from_json_str(&output_manifest(&format!(
                r#", "embed.rangeproof": {json}"#
            )))
            .expect_err(&format!("{json} must not parse"));
            assert!(
                err.to_string().contains(expect),
                "error for {json} should mention '{expect}', got: {err}"
            );
        }
    }

    #[test]
    fn baseline_manifest_parses() {
        Manifest::from_json_str(&manifest_json("")).expect("baseline manifest should parse");
    }

    #[test]
    fn misspelled_field_is_rejected() {
        // The whole point of `deny_unknown_fields`: `from_addres` (one 's') used to
        // parse fine and then silently never constrain coin selection.
        let err = Manifest::from_json_str(&manifest_json(r#", "from_addres": "abc""#))
            .expect_err("a misspelled field must not parse");
        assert!(
            err.to_string().contains("from_addres"),
            "error should name the offending key, got: {err}"
        );
    }

    /// Legacy keys that were deliberately dropped from the model. Each must now be a
    /// hard parse error — the point of removing them is that a file still carrying one
    /// gets told, rather than having it silently ignored as before.
    #[test]
    fn removed_legacy_fields_are_rejected() {
        // `deploy` — superseded by `create_instance`.
        let deploy = r#"{
            "manifest_version": "0.4.0", "protocol": "test",
            "actions": { "A": { "deploy": true } }
        }"#;
        // Top-level `compile_params` — superseded by the flat `params` map.
        let compile_params = r#"{
            "manifest_version": "0.4.0", "protocol": "test",
            "compile_params": { "user_provided": {}, "derived": {} }
        }"#;
        // `attestation_version` — never read by anything.
        let attestation = r#"{
            "manifest_version": "0.4.0", "protocol": "test",
            "attestation_version": "1"
        }"#;
        // `confidential_outputs` — a file-level default no manifest ever set, so it
        // only ever passed through to the chain default. Set it per output instead.
        let confidential = r#"{
            "manifest_version": "0.4.0", "protocol": "test",
            "confidential_outputs": true
        }"#;

        // `lifecycle` — a free-form state/transition block nothing enforced; removed
        // for now, so it must not silently reappear as an ignored key.
        let lifecycle = r#"{
            "manifest_version": "0.4.0", "protocol": "test",
            "lifecycle": { "states": ["a"], "transitions": {} }
        }"#;

        // Both folded into the `simplicity_hl` object.
        let hl_version = r#"{
            "manifest_version": "0.4.0", "protocol": "test",
            "simplicity_hl_version": "0.6.0"
        }"#;
        let debug_symbols = r#"{
            "manifest_version": "0.4.0", "protocol": "test",
            "compile_debug_symbols": true
        }"#;

        // `errors` — a code→description lookup table nothing ever read.
        let errors = r#"{
            "manifest_version": "0.4.0", "protocol": "test",
            "errors": { "1": "something went wrong" }
        }"#;
        // `validations` — deferred to a future addition. Of the 11 entries the
        // examples carried, only 3 were enforced (all `!=` asset-distinctness); the
        // rest printed [TODO] and passed.
        //
        // Those 3 were real protection, and nothing replaces them yet: `dex` can now
        // publish an offer swapping an asset for itself, and `lending` can open a loan
        // whose collateral and principal are the same asset. Restoring the block
        // as-is would also re-admit the 8 no-op rules, which is the
        // parses-but-never-fires pattern this pass exists to remove — so the
        // replacement needs a comparison evaluator and its own design. Until then
        // `eval::eval_inequality_validation` is retained but unreferenced; it is the
        // starting point for that work, and the thing to delete if the decision is
        // that covenant-level enforcement is sufficient.
        let validations = r#"{
            "manifest_version": "0.4.0", "protocol": "test",
            "actions": { "A": { "validations": [
                { "id": "v", "rule": { "type": "arithmetic", "expr": "1 != 2" } }
            ] } }
        }"#;

        // Top-level `params` — no example ever used it; template `fields` is the live
        // path. Action-level `params` is a different field and still exists.
        let params = r#"{
            "manifest_version": "0.4.0", "protocol": "test",
            "params": { "P": { "type": "u64" } }
        }"#;
        // Top-level `source` — never set by any manifest; the engine now always
        // falls back to "covenant.simf". Per-utxo_type `script.source` is unaffected.
        let _source = r#"{
            "manifest_version": "0.4.0", "protocol": "test",
            "source": "./covenant.simf"
        }"#;

        // `classes` — renamed to `contract_templates` to match tx_manifest_spec
        // (2026-07-06). `create_instance.class` became `template` in the same pass.
        let classes = r#"{
            "manifest_version": "0.4.0", "protocol": "test",
            "classes": { "C": { "fields": {}, "methods": {} } }
        }"#;

        // `hooks` — the legacy action-level block. Both members were unused by every
        // example: `on_input_resolved` is superseded by per-input `on_resolved` (and
        // executed hooks in alphabetical rather than declaration order), and
        // `on_validate` was never executed at all.
        let hooks = r#"{
            "manifest_version": "0.4.0", "protocol": "test",
            "actions": { "A": { "hooks": { "on_validate": "assert!(true)" } } }
        }"#;

        // `args` — never declared by any example, never referenced by one, and not an
        // action field in Spec.md §5. The `args.NAME` namespace went with it: the
        // whole parallel namespace (ctx storage, formula resolution, hook write
        // target) is gone, so `params` is now the only runtime value namespace.
        // NOTE: this puts the repo *ahead* of tx_manifest_spec, whose Hooks extension
        // still lists `args.NAME` as an assignment target.
        let args = r#"{
            "manifest_version": "0.4.0", "protocol": "test",
            "actions": { "A": { "args": { "SIG": { "type": "bytes32" } } } }
        }"#;

        // Action-level `ui` — flattened to a bare `intent` string (the wrapper held
        // exactly one field). Per-leg `ui` is a different field and still exists.
        let action_ui = r#"{
            "manifest_version": "0.4.0", "protocol": "test",
            "actions": { "A": { "ui": { "action": "do the thing" } } }
        }"#;

        // `methods` on a contract template — renamed to `actions`. They were always
        // the same type (`MethodDef` was a type alias for `Action`), and "methods" is
        // the OOP jargon `contract_templates` was chosen to avoid.
        let methods = r#"{
            "manifest_version": "0.4.0", "protocol": "test",
            "contract_templates": { "T": { "fields": {}, "methods": {} } }
        }"#;

        // `is_constructor` — an action carrying `create_instance` *is* a constructor;
        // the flag was a second way of saying the same thing, and could disagree.
        let is_constructor = r#"{
            "manifest_version": "0.4.0", "protocol": "test",
            "contract_templates": { "T": { "fields": {},
                "actions": { "A": { "is_constructor": true } } } }
        }"#;
        // `create_instance.template` — the instance is always of the enclosing
        // template, so naming it invited creating an instance of a different one.
        let ci_template = r#"{
            "manifest_version": "0.4.0", "protocol": "test",
            "contract_templates": { "T": { "fields": {},
                "actions": { "A": { "create_instance": { "template": "T", "fields": {} } } } } }
        }"#;

        // Action-level `witnesses` — witnesses satisfy a specific input's script, so
        // they belong on the input. No manifest ever set the action-level map, and
        // Spec.md §8 places witnesses on an input descriptor only.
        let action_witnesses = r#"{
            "manifest_version": "0.4.0", "protocol": "test",
            "actions": { "A": { "simplicityhl.witnesses": { "SIG": { "type": "Signature" } } } }
        }"#;

        // `derived` — a boolean saying "this is computed", alongside `compute`, which
        // says the same thing and also says how. Only the second is load-bearing.
        let derived = r#"{
            "manifest_version": "0.4.0", "protocol": "test",
            "actions": { "A": { "params": { "P": { "type": "u64", "derived": true } } } }
        }"#;
        // `formula` — merged into `compute`, whose bare-string form it now is.
        let formula = r#"{
            "manifest_version": "0.4.0", "protocol": "test",
            "actions": { "A": { "params": { "P": { "type": "u64", "formula": "1 + 1" } } } }
        }"#;

        // `utxo_type.confidential` — a per-*type* answer to a per-*output* question. A
        // utxo_type describes an address, and two outputs paying the same covenant
        // address need not agree: deadcat_v3's state-1 address holds blinded reissuance
        // tokens beside an explicit collateral UTXO. Every example set it `false`, and
        // the builder only ever consulted it to warn. `output.confidential` says it now.
        let utxo_type_confidential = r#"{
            "manifest_version": "0.4.0", "protocol": "test",
            "utxo_types": { "t": { "$description": "d", "liquid.confidential": true } }
        }"#;

        // `source` — folded into `compute` as its `wallet_*` variants. It answered the
        // same question ("where does this value come from, if not the user?") and its
        // name collided with `script.source`, which is a file path.
        let source = r#"{
            "manifest_version": "0.4.0", "protocol": "test",
            "actions": { "A": { "params": { "P": {
                "type": "pubkey", "source": { "type": "wallet_key" } } } } }
        }"#;

        for (name, json) in [
            ("source", source),
            ("derived", derived),
            ("formula", formula),
            ("witnesses", action_witnesses),
            ("is_constructor", is_constructor),
            ("template", ci_template),
            ("methods", methods),
            ("ui", action_ui),
            ("args", args),
            ("hooks", hooks),
            ("classes", classes),
            ("params", params),
            ("source", source),
            ("deploy", deploy),
            ("compile_params", compile_params),
            ("attestation_version", attestation),
            ("confidential_outputs", confidential),
            ("lifecycle", lifecycle),
            ("simplicity_hl_version", hl_version),
            ("compile_debug_symbols", debug_symbols),
            ("errors", errors),
            ("validations", validations),
            ("confidential", utxo_type_confidential),
        ] {
            let err =
                Manifest::from_json_str(json).expect_err("removed field '{name}' must not parse");
            assert!(
                err.to_string().contains(name),
                "error for '{name}' should name the key, got: {err}"
            );
        }
    }

    #[test]
    fn simplicity_hl_block_drives_debug_symbols() {
        // `debug_symbols` changes every covenant address, so pin both the plumbing
        // and the default rather than trusting the field is wired up.
        let with_debug = Manifest::from_json_str(
            r#"{ "manifest_version": "0.4.0", "protocol": "t",
                 "simplicityhl.compiler": { "debug_symbols": true } }"#,
        )
        .expect("simplicity_hl should parse");
        assert!(with_debug.include_debug_symbols());

        // An empty block defaults to false...
        let empty = Manifest::from_json_str(
            r#"{ "manifest_version": "0.4.0", "protocol": "t", "simplicityhl.compiler": {} }"#,
        )
        .expect("empty simplicity_hl should parse");
        assert!(!empty.include_debug_symbols());

        // The compiler requirement is spelled `version`; near-misses are rejected rather
        // than silently ignored, since an ignored requirement pins nothing.
        let versioned = Manifest::from_json_str(
            r#"{ "manifest_version": "0.4.0", "protocol": "t",
                 "simplicityhl.compiler": { "version": "0.7.1" } }"#,
        )
        .expect("simplicity_hl.version should parse");
        assert_eq!(
            versioned.simplicity_hl.unwrap().version.as_deref(),
            Some("0.7.1")
        );
        for key in ["min_version", "simc"] {
            let json = format!(
                r#"{{ "manifest_version": "0.4.0", "protocol": "t",
                      "simplicityhl.compiler": {{ "{key}": "0.6.0" }} }}"#
            );
            assert!(
                Manifest::from_json_str(&json).is_err(),
                "simplicity_hl.{key} must not be accepted"
            );
        }

        // ...as does an absent block entirely.
        let absent =
            Manifest::from_json_str(r#"{ "manifest_version": "0.4.0", "protocol": "t" }"#).unwrap();
        assert!(!absent.include_debug_symbols());
    }

    /// The destination forms the schema advertises are exactly the ones that parse, and
    /// nothing else does. Before this, `destination` was an untyped `Value`: a typo like
    /// `{"utxo_typ": …}` parsed happily and was then skipped at build time with a `[TODO]`
    /// line, silently dropping a declared output from the transaction.
    #[test]
    fn destination_accepts_exactly_the_documented_forms() {
        let parse = |dest: &str| {
            Manifest::from_json_str(&format!(
                r#"{{ "manifest_version": "0.4.0", "protocol": "t", "actions": {{ "A": {{ "outputs": [
                     {{ "id": "o0", "amount_sat": "1", "destination": {dest} }} ] }} }} }}"#
            ))
        };

        for ok in [
            r#""change""#,
            r#""wallet""#,
            r#""{params.receive_address}""#,
            r#""tex1p0000""#,
            r#"{ "utxo_type": "vault" }"#,
            r#"{ "utxo_type": "vault", "simplicityhl.compile_params": { "X": "{params.x}" } }"#,
            r#"{ "script_hash": "{instance.COV_HASH}" }"#,
            r#"{ "type": "op_return" }"#,
            r#"{ "type": "burn" }"#,
            r#"{ "liquid.fee": {} }"#,
            r#"{ "if": "{params.flag}" }"#,
        ] {
            assert!(parse(ok).is_ok(), "should parse: {ok}");
        }

        // A misspelled key is no longer an output that quietly disappears...
        let err = parse(r#"{ "utxo_typ": "vault" }"#).expect_err("typo must not parse");
        assert!(err.to_string().contains("utxo_type"), "{err}");

        // ...nor is a destination type the engine has no arm for.
        let err = parse(r#"{ "type": "p2pkh" }"#).expect_err("unknown type must not parse");
        assert!(err.to_string().contains("p2pkh"), "{err}");

        // The fee is `liquid`'s, so it is a prefixed key and not a `type` value, and
        // per-site compile params are `simplicityhl`'s. The old spellings name the new.
        let err = parse(r#"{ "type": "fee" }"#).expect_err("fee is not a type");
        assert!(err.to_string().contains("liquid.fee"), "{err}");
        let err = parse(r#"{ "liquid.fee": { "x": 1 } }"#).expect_err("fee holds nothing");
        assert!(err.to_string().contains("empty object"), "{err}");
        let err = parse(r#"{ "utxo_type": "vault", "compile_params": {} }"#)
            .expect_err("unprefixed compile_params");
        assert!(
            err.to_string().contains("simplicityhl.compile_params"),
            "{err}"
        );

        // Non-string, non-object destinations were never meaningful.
        assert!(parse("42").is_err());
        assert!(parse(r#"["change"]"#).is_err());
    }

    /// A closed `utxo_type` derives its address from its own params — and only those.
    ///
    /// This is the whole point of the boundary: the same type mentioned in two actions
    /// used to mean two different addresses, because a leaf reading `params.x` picked up
    /// whichever action happened to declare `x`. Now the site says what it means, and a
    /// site that says nothing gets the declared default, in every action alike.
    #[test]
    fn closed_utxo_type_binds_params_from_the_site_not_the_action() {
        let manifest = Manifest::from_json_str(
            r#"{ "manifest_version": "0.4.0", "protocol": "t", "utxo_types": { "vault": {
                 "$description": "d",
                 "params": {
                   "STATE": { "type": "bytes32", "default": "0xff" },
                   "OWNER": { "type": "bytes32", "default": "{instance.OWNER_KEY}" }
                 },
                 "simplicityhl.script": { "source": "./x.simf" } } } }"#,
        )
        .expect("manifest should parse");
        let ut = manifest.utxo_type("vault").unwrap();
        assert!(ut.is_closed());

        let arg = |expr: &str| Ok(format!("arg:{expr}"));
        let default = |expr: &str| Ok(format!("default:{expr}"));

        // No site args: every param takes its default.
        let (values, hints) = ut.bind_site_params(None, &arg, &default).unwrap();
        assert_eq!(values["STATE"], "default:0xff");
        assert_eq!(values["OWNER"], "default:{instance.OWNER_KEY}");
        assert_eq!(hints["STATE"], "bytes32");

        // A site binds one and inherits the other.
        let site =
            serde_json::json!({ "utxo_type": "vault", "args": { "STATE": "{params.claim}" } });
        let (values, _) = ut.bind_site_params(Some(&site), &arg, &default).unwrap();
        assert_eq!(values["STATE"], "arg:{params.claim}");
        assert_eq!(values["OWNER"], "default:{instance.OWNER_KEY}");

        // Binding a name the type does not declare is a typo that would otherwise be a
        // no-op — the site would silently derive the default address.
        let typo = serde_json::json!({ "utxo_type": "vault", "args": { "STAT": "0x00" } });
        let err = ut
            .bind_site_params(Some(&typo), &arg, &default)
            .unwrap_err();
        assert!(err.to_string().contains("STAT"), "{err}");
    }

    /// A param with no default must be bound at the site, and say so when it isn't.
    #[test]
    fn unbound_param_without_a_default_is_an_error_naming_it() {
        let manifest = Manifest::from_json_str(
            r#"{ "manifest_version": "0.4.0", "protocol": "t", "utxo_types": { "vault": {
                 "$description": "d",
                 "params": { "DEBT": { "type": "u64" } },
                 "simplicityhl.script": { "source": "./x.simf" } } } }"#,
        )
        .unwrap();
        let ut = manifest.utxo_type("vault").unwrap();
        let id = |expr: &str| Ok(expr.to_string());

        let err = ut.bind_site_params(None, &id, &id).unwrap_err();
        assert!(err.to_string().contains("DEBT"), "{err}");
        assert!(
            err.to_string().contains("args"),
            "should say how to fix it: {err}"
        );

        let site = serde_json::json!({ "utxo_type": "vault", "args": { "DEBT": "1000" } });
        let (values, _) = ut.bind_site_params(Some(&site), &id, &id).unwrap();
        assert_eq!(values["DEBT"], "1000");
    }

    /// Same contract for taproot leaf payload items.
    #[test]
    fn leaf_payload_items_accept_exactly_the_documented_forms() {
        let parse = |item: &str| {
            Manifest::from_json_str(&format!(
                r#"{{ "manifest_version": "0.4.0", "protocol": "t", "utxo_types": {{ "u": {{
                     "$description": "d",
                     "simplicityhl.script": {{ "source": "./x.simf",
                                  "extra_leaves": [ {{ "type": "tapdata", "payload": [{item}] }} ] }} }} }} }}"#
            ))
        };

        for ok in [
            r#""0x01""#,
            r#"{ "value": "{instance.CURRENT_DEBT}", "type": "u64", "endian": "be", "pad_to": 32 }"#,
            r#"{ "state_var": "state" }"#,
        ] {
            assert!(parse(ok).is_ok(), "should parse: {ok}");
        }

        // Used to parse, then fail mid-run with "Unsupported taproot payload item".
        assert!(parse("1").is_err());
        assert!(parse(r#"{ "val": "x" }"#).is_err());

        // `tapdata` is the only hashing scheme implemented; anything else was silently
        // hashed as tapdata anyway.
        let err = Manifest::from_json_str(
            r#"{ "manifest_version": "0.4.0", "protocol": "t", "utxo_types": { "u": {
                 "$description": "d",
                 "simplicityhl.script": { "source": "./x.simf",
                             "extra_leaves": [ { "type": "tapscript", "payload": ["0x01"] } ] } } } }"#,
        )
        .expect_err("unknown leaf kind must not parse");
        assert!(err.to_string().contains("tapdata"), "{err}");
    }

    #[test]
    fn unstable_features_reach_the_compiler_and_default_to_none() {
        // The point of the field is that the set handed to the compiler is exactly what
        // the manifest listed — an entry that silently doesn't arrive shows up much later
        // as an "unstable feature not enabled" compile error.
        let enabled = Manifest::from_json_str(
            r#"{ "manifest_version": "0.4.0", "protocol": "t",
                 "simplicityhl.compiler": { "unstable_features": ["enums"] } }"#,
        )
        .expect("unstable_features should parse");
        assert_eq!(
            enabled.unstable_features(),
            UnstableFeatures::new([UnstableFeature::Enums])
        );
        // Purely a gate: it must not drag debug symbols (which move every address) along.
        assert!(!enabled.include_debug_symbols());

        // Absent block, empty block and empty list all mean "nothing unstable".
        for json in [
            r#"{ "manifest_version": "0.4.0", "protocol": "t" }"#,
            r#"{ "manifest_version": "0.4.0", "protocol": "t", "simplicityhl.compiler": {} }"#,
            r#"{ "manifest_version": "0.4.0", "protocol": "t",
                 "simplicityhl.compiler": { "unstable_features": [] } }"#,
        ] {
            let m = Manifest::from_json_str(json).expect("should parse");
            assert_eq!(m.unstable_features(), UnstableFeatures::none(), "{json}");
        }

        // A name the compiler doesn't know is a load-time error, not a mystery compile
        // failure later — and the message says which names exist.
        let err = Manifest::from_json_str(
            r#"{ "manifest_version": "0.4.0", "protocol": "t",
                 "simplicityhl.compiler": { "unstable_features": ["enum"] } }"#,
        )
        .expect_err("a misspelled feature must not parse");
        let msg = err.to_string();
        assert!(msg.contains("enum"), "{msg}");
        assert!(
            msg.contains("enums"),
            "message should list known features: {msg}"
        );

        // Both settings travel together to the compile sites.
        let both = Manifest::from_json_str(
            r#"{ "manifest_version": "0.4.0", "protocol": "t",
                 "simplicityhl.compiler": { "debug_symbols": true, "unstable_features": ["enums", "enums"] } }"#,
        )
        .expect("both settings should parse");
        let opts = both.compile_opts();
        assert!(opts.debug_symbols);
        // Duplicates collapse rather than being passed through twice.
        assert_eq!(
            opts.unstable_features,
            UnstableFeatures::new([UnstableFeature::Enums])
        );
    }

    #[test]
    fn wallet_computes_are_recognised_and_are_not_expressions() {
        let m = Manifest::from_json_str(
            r#"{ "manifest_version": "0.4.0", "protocol": "t", "actions": { "A": { "params": {
                 "K": { "type": "pubkey",  "compute": { "wallet": "key" } },
                 "H": { "type": "bytes32", "compute": { "wallet": "script_hash" } },
                 "A": { "type": "string",  "compute": { "wallet": "address" } },
                 "E": { "type": "u64",     "compute": "{1 + 1}" } } } } }"#,
        )
        .expect("wallet computes should parse");
        let params = m.actions["A"].params.as_ref().unwrap();
        let spec = |n: &str| params[n].compute.as_ref().unwrap();

        use crate::manifest::WalletValue as WV;
        assert_eq!(spec("K").as_wallet(), Some(WV::Key));
        assert_eq!(spec("H").as_wallet(), Some(WV::ScriptHash));
        assert_eq!(spec("A").as_wallet(), Some(WV::Address));
        for n in ["K", "H", "A"] {
            // A wallet value is not reproducible from the manifest, so it must never
            // be mistaken for an expression the engine could evaluate itself.
            assert_eq!(
                spec(n).as_expr(),
                None,
                "{n} must not read as an expression"
            );
        }
        assert!(spec("E").as_wallet().is_none());
        assert_eq!(spec("E").as_expr(), Some("1 + 1"));
    }

    /// Whether a string is an expression is settled by its braces, so a brace anywhere
    /// but around a whole expression is refused when the manifest is read.
    #[test]
    fn a_misplaced_brace_is_refused_wherever_it_is() {
        let with_output = |fields: &str| {
            Manifest::from_json_str(&format!(
                r#"{{ "manifest_version": "0.4.0", "protocol": "t", "actions": {{ "A": {{
                     "params": {{ "dest": {{ "type": "string" }} }},
                     "outputs": [ {{ "id": "o", "amount_sat": "1", {fields} }} ] }} }} }}"#
            ))
            .map_err(|e| e.to_string())
        };
        assert!(with_output(r#""destination": "{params.dest}""#).is_ok());
        // No braces at all is text, whatever it looks like.
        assert!(with_output(r#""destination": "params.dest""#).is_ok());
        for (fields, why) in [
            (r#""destination": "{params.dest""#, "ends with `}`"),
            (
                r#""destination": "params.dest}""#,
                "only written around a whole expression",
            ),
            (
                r#""destination": "to {params.dest}""#,
                "only written around a whole expression",
            ),
            (r#""destination": "{params.dest}{params.dest}""#, "two ends"),
            (r#""destination": "{}""#, "no expression in its braces"),
            (
                r#""destination": "{ params.dest }""#,
                "no space next to its braces",
            ),
        ] {
            let err = with_output(fields).expect_err(fields);
            assert!(err.contains(why), "{fields}: {err}");
            assert!(err.contains("actions.A.outputs.0.destination"), "{err}");
        }

        // A template sets expressions into text, so each pair of braces is checked.
        let with_intent = |intent: &str| {
            Manifest::from_json_str(&format!(
                r#"{{ "manifest_version": "0.4.0", "protocol": "t",
                     "actions": {{ "A": {{ "intent": "{intent}" }} }} }}"#
            ))
            .map_err(|e| e.to_string())
        };
        assert!(with_intent("send {params.amount} to {params.dest}").is_ok());
        assert!(with_intent("send {params.amount")
            .unwrap_err()
            .contains("no partner"));
        assert!(with_intent("send params.amount}")
            .unwrap_err()
            .contains("no partner"));
        assert!(with_intent("send {} now")
            .unwrap_err()
            .contains("nothing in them"));

        // `expr` says it is an expression with its key, and words for a person are free.
        let with_param = |param: &str| {
            Manifest::from_json_str(&format!(
                r#"{{ "manifest_version": "0.4.0", "protocol": "t", "actions": {{ "A": {{
                     "params": {{ "P": {{ "type": "u64", {param} }} }} }} }} }}"#
            ))
            .map_err(|e| e.to_string())
        };
        assert!(with_param(r#""compute": { "expr": "1 + 1" }"#).is_ok());
        assert!(with_param(r#""compute": { "expr": "{1 + 1}" }"#)
            .unwrap_err()
            .contains("takes no braces"));
        assert!(with_param(r#""$description": "any {text} at all }""#).is_ok());
    }

    #[test]
    fn compute_accepts_both_spellings_equivalently() {
        // `"compute": "{a + b}"` is shorthand for `{ "expr": "a + b" }`.
        // Callers read through `as_expr()`, so neither spelling is privileged.
        let bare = Manifest::from_json_str(
            r#"{ "manifest_version": "0.4.0", "protocol": "t", "actions": { "A": {
                 "params": { "P": { "type": "u64", "compute": "{1 + 1}" } } } } }"#,
        )
        .expect("an expression in braces should parse");
        let spelled = Manifest::from_json_str(
            r#"{ "manifest_version": "0.4.0", "protocol": "t", "actions": { "A": {
                 "params": { "P": { "type": "u64",
                   "compute": { "expr": "1 + 1" } } } } } }"#,
        )
        .expect("structured expr should parse");

        let expr_of = |m: &Manifest| {
            m.actions["A"].params.as_ref().unwrap()["P"]
                .compute
                .as_ref()
                .unwrap()
                .as_expr()
                .map(str::to_string)
        };
        assert_eq!(expr_of(&bare), Some("1 + 1".to_string()));
        assert_eq!(expr_of(&bare), expr_of(&spelled));

        // A tapleaf spec is not an expression, and must not masquerade as one.
        let tapleaf = Manifest::from_json_str(
            r#"{ "manifest_version": "0.4.0", "protocol": "t", "actions": { "A": {
                 "params": { "P": { "type": "u64",
                   "compute": { "simplicityhl.tapleaf": { "simf": "./a.simf" } } } } } } }"#,
        )
        .expect("tapleaf spec should parse");
        assert_eq!(expr_of(&tapleaf), None);
    }

    #[test]
    fn sibling_compile_params_still_parse() {
        // Two *other* fields share the name and must be unaffected by the removal of
        // the top-level one: the per-utxo-type simf wiring, and the simf_fn list.
        let json = r#"{
            "manifest_version": "0.4.0",
            "protocol": "test",
            "actions": {
                "A": {
                    "params": {
                        "P": {
                            "type": "u64",
                            "compute": { "simplicityhl.simf_fn": { "simf": "./a.simf", "compile_params": ["X"] } }
                        }
                    }
                }
            },
            "utxo_types": {
                "t": {
                    "$description": "d",
                    "simplicityhl.script": {
                        "source": "./a.simf",
                        "compile_params": { "SCRIPT_HASH": "LENDING_COV_HASH" }
                    }
                }
            }
        }"#;
        let manifest = Manifest::from_json_str(json).expect("sibling compile_params should parse");
        let script = manifest.utxo_types.as_ref().unwrap()["t"]
            .script
            .as_ref()
            .unwrap();
        assert_eq!(script.compile_params["SCRIPT_HASH"], "LENDING_COV_HASH");
    }

    #[test]
    fn comment_key_is_allowed_at_any_depth() {
        // `$comment` is the one key authors may put in any object; it is stripped
        // before deserialization rather than modelled on every struct.
        let json = manifest_json(r#", "$comment": "why this input exists""#);
        let manifest = Manifest::from_json_str(&json).expect("$comment should be stripped");
        assert_eq!(manifest.actions["A"].inputs.as_ref().unwrap()[0].id, "in0");
    }

    #[test]
    fn comment_key_is_allowed_at_top_level() {
        let json = r#"{
            "$comment": "file-level note",
            "manifest_version": "0.4.0",
            "protocol": "test"
        }"#;
        Manifest::from_json_str(json).expect("top-level $comment should be stripped");
    }

    /// A bad `compute` spec must say what is wrong with it.
    ///
    /// Under `#[serde(untagged)]` every one of these collapsed to `data did not match
    /// any variant of untagged enum ComputeSpec`, which tells an author nothing — the
    /// opposite of what `deny_unknown_fields` is here to achieve.
    #[test]
    fn a_bad_compute_spec_names_the_problem() {
        let manifest_with = |compute: &str| {
            format!(
                r#"{{ "manifest_version": "0.4.0", "protocol": "t", "actions": {{ "A": {{
                     "params": {{ "P": {{ "type": "u64", "compute": {compute} }} }} }} }} }}"#
            )
        };
        // (compute spec, the substring the error must contain)
        for (compute, needle) in [
            // An unknown key inside an otherwise well-formed spec.
            (
                r#"{ "simplicityhl.tapleaf": { "simf": "./a.simf", "bogus": 1 } }"#,
                "bogus",
            ),
            // An unknown form.
            (r#"{ "no_such_kind": {} }"#, "no_such_kind"),
            // Two forms at once.
            (r#"{ "expr": "1", "hook": {} }"#, "exactly one form"),
            // The form is a key, not a `type` value; the old spelling says so.
            (r#"{ "type": "expr", "expr": "1 + 1" }"#, "with a key"),
            // A required field missing from a known variant.
            (r#"{ "simplicityhl.tapleaf": {} }"#, "simf"),
            // Not a string and not an object.
            ("42", "a number"),
        ] {
            let err = Manifest::from_json_str(&manifest_with(compute))
                .expect_err("a bad compute spec must not parse");
            assert!(
                err.to_string().contains(needle),
                "error for {compute} should mention '{needle}', got: {err}"
            );
            assert!(
                !err.to_string().contains("did not match any variant"),
                "error for {compute} should not be the untagged catch-all, got: {err}"
            );
        }
    }

    /// Same for `ui`, which has the same two-spellings shape.
    #[test]
    fn a_bad_ui_spec_names_the_problem() {
        let manifest_with = |ui: &str| {
            format!(
                r#"{{ "manifest_version": "0.4.0", "protocol": "t", "actions": {{ "A": {{
                     "outputs": [ {{ "id": "o0", "destination": "change", "ui": {ui} }} ] }} }} }}"#
            )
        };
        for (ui, needle) in [
            (r#"{ "label": "ok", "rol": "typo" }"#, "rol"),
            ("42", "a number"),
        ] {
            let err = Manifest::from_json_str(&manifest_with(ui))
                .expect_err("a bad ui spec must not parse");
            assert!(
                err.to_string().contains(needle),
                "error for {ui} should mention '{needle}', got: {err}"
            );
            assert!(
                !err.to_string().contains("did not match any variant"),
                "error for {ui} should not be the untagged catch-all, got: {err}"
            );
        }
    }

    #[test]
    fn both_ui_spellings_still_parse() {
        // The manual impl must not have narrowed what is accepted.
        let json = r#"{ "manifest_version": "0.4.0", "protocol": "t", "actions": { "A": {
             "outputs": [
               { "id": "o0", "destination": "change", "ui": "bare label" },
               { "id": "o1", "destination": "change",
                 "ui": { "label": "detailed", "role": "change", "hide": true } } ] } } }"#;
        let m = Manifest::from_json_str(json).expect("both ui spellings should parse");
        let outputs = m.actions["A"].outputs.as_ref().unwrap();
        assert_eq!(outputs[0].ui_label(), Some("bare label"));
        assert_eq!(outputs[0].ui_role(), None);
        assert_eq!(outputs[1].ui_label(), Some("detailed"));
        assert_eq!(outputs[1].ui_role(), Some("change"));
        assert!(outputs[1].ui.as_ref().unwrap().hidden());
    }

    #[test]
    fn type_key_dispatches_tapleaf() {
        let fv = parse_field_value(r#"{ "simplicityhl.tapleaf": { "simf": "./a.simf" } }"#);
        assert!(matches!(
            fv,
            ComputeSpec::Compute(ParamCompute::Tapleaf { .. })
        ));
    }

    #[test]
    fn the_one_value_forms_carry_their_value_directly() {
        assert!(matches!(
            parse_field_value(r#"{ "expr": "1 + 1" }"#),
            ComputeSpec::Compute(ParamCompute::Expr { .. })
        ));
        assert!(matches!(
            parse_field_value(r#"{ "script_hash": "{params.addr}" }"#),
            ComputeSpec::Compute(ParamCompute::ScriptHash { .. })
        ));
        assert!(matches!(
            parse_field_value(r#"{ "hook": {} }"#),
            ComputeSpec::Compute(ParamCompute::Hook {})
        ));
    }
}

/// The verdict from [`Manifest::supported_by`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Support {
    /// The wallet provides everything this manifest declares.
    Yes,
    /// Capabilities the manifest declares that the wallet did not.
    Missing(Vec<Capability>),
    /// The manifest is for a different ledger entirely.
    WrongChain {
        manifest: ChainFamily,
        wallet: ChainFamily,
    },
}

impl Support {
    pub fn is_supported(&self) -> bool {
        matches!(self, Support::Yes)
    }

    /// One line explaining the verdict, suitable for printing to a user.
    pub fn describe(&self) -> String {
        match self {
            Support::Yes => "supported".to_string(),
            Support::Missing(caps) => format!(
                "unsupported: missing {}",
                caps.iter()
                    .map(Capability::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Support::WrongChain { manifest, wallet } => {
                format!("unsupported: manifest targets {manifest}, wallet supports {wallet}")
            }
        }
    }
}

/// One place a manifest uses something its declared chain does not have.
///
/// Carries the dot-path so `validate` can point at the offending field rather than at the
/// manifest as a whole — an author porting a protocol needs the list of sites, not a
/// verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainMismatch {
    /// Dot-path to the offending field, e.g. `actions.Mint.inputs.i0.issuance`.
    pub location: String,
    /// What the manifest does there, as a noun phrase: "an asset issuance".
    pub uses: &'static str,
    /// What the chain would need to provide, as a noun phrase: "asset issuance".
    pub missing: &'static str,
}

/// Aliases and ids that denote the chain's own policy asset (L-BTC on Liquid, BTC on
/// Bitcoin) rather than a second asset.
///
/// Kept in sync with `preview::lookup_asset`, which resolves the same names for display.
/// The mainnet Liquid id is absent for the same reason it is absent there: this engine has
/// only ever hardcoded the testnet assets, and adding one chain's id but not the other's
/// would be worse than adding neither.
const POLICY_ASSET_ALIASES: [&str; 4] = [
    "lbtc",
    "l-btc",
    "bitcoin",
    // Liquid testnet L-BTC.
    "144c654344aa716d6f3abcc1ca90e5641e4e2a7f633bc09fe3baf64585819a49",
];

/// Whether an asset label names the policy asset.
///
/// Only a literal counts. A reference (`instance.COLLATERAL_ASSET`) names a value this
/// module cannot resolve, so it is treated as a second asset — the conservative direction,
/// since a manifest wrongly marked as needing `multi-asset` costs one line in `requires`
/// while one wrongly marked portable fails at build time.
pub fn names_policy_asset_str(label: &str) -> bool {
    let l = label.trim().to_ascii_lowercase();
    POLICY_ASSET_ALIASES.contains(&l.as_str())
}

/// [`names_policy_asset_str`] for the JSON-valued `asset` fields on inputs and outputs.
/// A non-string value (an object, a computed expression) is not a policy-asset literal.
fn names_non_policy_asset(value: &serde_json::Value) -> bool {
    match value.as_str() {
        Some(s) => !names_policy_asset_str(s),
        None => true,
    }
}
