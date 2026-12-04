//! The published JSON Schemas for `txmanifest.json`, derived from the model types.
//!
//! The schemas are **generated**, never hand-written: [`crate::manifest::Manifest`] is the
//! source of truth, and `tests/schema.rs` fails if a checked-in file drifts from what
//! the current types produce. That is the whole point — a hand-maintained schema and a
//! serde model diverge within weeks, and then downstream repos validate against a
//! fiction.
//!
//! There are three kinds, cut from one generated document by key prefix
//! (`docs/decisions/0002-extensions.md`, point 8):
//!
//! - [`core_schema`], at [`SCHEMA_PATH`]: the core alone. It accepts any key prefixed
//!   with a named extension's id without judging its value, and rejects any other key it
//!   does not define. This is what an implementation of the core is written against, and
//!   it does not change when an extension does.
//! - [`extension_schema`], at `extensions/<name>/schema.json`: the fields one extension
//!   adds, each under the name of the definition it is added to.
//! - [`full_schema`], at [`FULL_SCHEMA_PATH`]: the core and every named extension
//!   together. This is the one to validate a manifest against, and the one an editor
//!   should be pointed at.
//!
//! Regenerate all of them with:
//!
//! ```sh
//! cargo run -p txmanifest-core --example gen_schema
//! ```

use std::collections::BTreeSet;

use schemars::gen::SchemaSettings;
use serde_json::{json, Map, Value};

use crate::chain::{Capability, CoreCapability};
use crate::manifest::Manifest;

/// Where the core schema lives, relative to the workspace root.
pub const SCHEMA_PATH: &str = "schema/txmanifest.schema.json";

/// Where the schema of the core and every named extension lives.
pub const FULL_SCHEMA_PATH: &str = "schema/txmanifest.full.schema.json";

/// Stable URL of the core schema.
///
/// Must name a repository that actually resolves — this is the `$id` baked into the
/// published document and the URL downstream repos fetch. `tests/schema.rs` pins the
/// repo path for that reason.
pub const SCHEMA_ID: &str = "https://raw.githubusercontent.com/stringhandler/txmanifest-wallet/main/schema/txmanifest.schema.json";

/// Stable URL of the full schema: what authors put in their manifest's `$schema` key.
pub const FULL_SCHEMA_ID: &str = "https://raw.githubusercontent.com/stringhandler/txmanifest-wallet/main/schema/txmanifest.full.schema.json";

/// Where one extension's schema lives, relative to the workspace root.
pub fn extension_schema_path(ext: CoreCapability) -> String {
    format!("extensions/{}/schema.json", ext.as_str())
}

/// Stable URL of one extension's schema.
pub fn extension_schema_id(ext: CoreCapability) -> String {
    FULL_SCHEMA_ID.replace(FULL_SCHEMA_PATH, &extension_schema_path(ext))
}

/// A regex matching any key a proprietary extension adds: `acme::memo.text`.
const PROPRIETARY_KEY: &str = r"^[a-z0-9][a-z0-9_-]*::[a-z0-9][a-z0-9_-]*\.";

/// A regex matching any annotation: `$comment`, `$acme::registry.icon`.
const ANNOTATION_KEY: &str = r"^\$";

/// A regex matching any key a named extension adds: `liquid.asset`.
fn named_extension_key() -> String {
    let names: Vec<&str> = Capability::CORE.iter().map(|c| c.as_str()).collect();
    format!(r"^({})\.", names.join("|"))
}

/// The schema of the core and every named extension: what the model accepts.
///
/// Draft-07 rather than a later draft: it has the widest editor support, which is the
/// only reason this artifact exists.
pub fn full_schema() -> Value {
    let settings = SchemaSettings::draft07().with(|s| {
        // Named subschemas under `$defs`/`definitions` keep the output readable and
        // let the recursive Action/Input/Output types reference each other.
        s.inline_subschemas = false;
    });
    let schema = settings.into_generator().into_root_schema_for::<Manifest>();
    let mut value = serde_json::to_value(schema).expect("schema serializes");

    // Annotations and proprietary fields are legal in any object the model closes.
    admit_open_keys(&mut value, &[ANNOTATION_KEY, PROPRIETARY_KEY]);
    apply_ui_label_cap(&mut value);

    let root = value.as_object_mut().expect("root schema is an object");
    root.insert("$id".to_string(), json!(FULL_SCHEMA_ID));
    root.insert(
        "title".to_string(),
        json!("Transaction Manifest (txmanifest.json): the core and every named extension"),
    );
    if let Some(Value::Object(props)) = root.get_mut("properties") {
        props.entry("$schema".to_string()).or_insert_with(|| {
            json!({
                "type": "string",
                "description": "Editor hint pointing at this schema; ignored by the engine.",
            })
        });
    }
    value
}

/// The schema of the core alone.
///
/// Every part of the full schema that an extension owns is removed, and in its place
/// each object accepts any key with a named extension's prefix, whatever its value. So
/// this schema never changes when an extension does, and a manifest that uses an
/// extension still validates against it — the extension's own schema judges those keys.
pub fn core_schema() -> Value {
    let mut value = full_schema();
    strip_extensions(&mut value, None);
    let named = named_extension_key();
    admit_open_keys(&mut value, &[named.as_str()]);
    prune_definitions(&mut value);

    let root = value.as_object_mut().expect("root schema is an object");
    root.insert("$id".to_string(), json!(SCHEMA_ID));
    root.insert(
        "title".to_string(),
        json!("Transaction Manifest (txmanifest.json): the core"),
    );
    value
}

/// The schema of the fields one named extension adds.
///
/// `definitions` holds two kinds of entry, told apart by their `description`:
///
/// - **Additions**, named after the definition in the core (or in another extension)
///   that they are added to: `Output`, `Input`, `Manifest`. Each holds only what this
///   extension adds there — the `properties`, or the alternatives of an `anyOf` / `oneOf`.
/// - **Types** those additions use, complete: `BlindingFactors`, `NostrEmbed`.
pub fn extension_schema(ext: CoreCapability) -> Value {
    let full = full_schema();
    let this = Capability::Core(ext);
    let mut defs: Map<String, Value> = Map::new();

    // The root is the `Manifest` definition in all but name.
    let mut sources: Vec<(String, Value)> = vec![("Manifest".to_string(), {
        let mut root = full.clone();
        if let Some(obj) = root.as_object_mut() {
            for meta in ["$id", "$schema", "title", "definitions"] {
                obj.remove(meta);
            }
        }
        root
    })];
    for (name, def) in full["definitions"].as_object().into_iter().flatten() {
        sources.push((name.clone(), def.clone()));
    }

    let mut additions: Vec<(String, Value)> = Vec::new();
    for (name, def) in &sources {
        if let Some(mut only) = only_extension(def, &this) {
            only.as_object_mut()
                .expect("an addition is an object")
                .insert(
                    "description".to_string(),
                    json!(format!("What `{}` adds to `{name}`.", ext.as_str())),
                );
            additions.push((name.clone(), only));
        }
    }

    // The complete types those additions refer to, with other extensions' parts removed.
    let mut wanted: Vec<String> = additions.iter().flat_map(|(_, v)| refs_in(v)).collect();
    let mut seen = BTreeSet::new();
    while let Some(name) = wanted.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        let Some(def) = full["definitions"].get(&name) else {
            continue;
        };
        let mut def = def.clone();
        strip_extensions(&mut def, Some(&this));
        wanted.extend(refs_in(&def));
        defs.insert(name, def);
    }
    for (name, addition) in additions {
        // A type this extension both uses whole and adds to is already there in full.
        defs.entry(name).or_insert(addition);
    }

    let deps: Vec<&str> = ext.depends_on().iter().map(|d| d.as_str()).collect();
    json!({
        "$schema": "http://json-schema.org/draft-07/schema#",
        "$id": extension_schema_id(ext),
        "title": format!("txmanifest extension: {}", ext.as_str()),
        "description": format!(
            "The fields the `{}` extension adds to a manifest. Each entry of `definitions` \
             is either what the extension adds to the definition of that name, or a type \
             those additions use. To validate a whole manifest, use {FULL_SCHEMA_ID}.",
            ext.as_str()
        ),
        "x-depends-on": deps,
        "definitions": defs,
    })
}

/// A schema document as stored on disk: pretty-printed, trailing newline.
fn document(value: &Value) -> String {
    let mut out = serde_json::to_string_pretty(value).expect("schema serializes");
    out.push('\n');
    out
}

/// Exactly the bytes stored at [`SCHEMA_PATH`].
pub fn core_schema_string() -> String {
    document(&core_schema())
}

/// Exactly the bytes stored at [`FULL_SCHEMA_PATH`].
pub fn full_schema_string() -> String {
    document(&full_schema())
}

/// Exactly the bytes stored at [`extension_schema_path`].
pub fn extension_schema_string(ext: CoreCapability) -> String {
    document(&extension_schema(ext))
}

/// Every generated schema file: its path relative to the workspace root, and its bytes.
pub fn all_schema_files() -> Vec<(String, String)> {
    let mut files = vec![
        (SCHEMA_PATH.to_string(), core_schema_string()),
        (FULL_SCHEMA_PATH.to_string(), full_schema_string()),
    ];
    for ext in Capability::CORE {
        files.push((extension_schema_path(ext), extension_schema_string(ext)));
    }
    files
}

/// The named extension that owns `key`, if one does.
fn owner_of_key(key: &str) -> Option<Capability> {
    Capability::of_key(key).filter(Capability::is_core)
}

/// The extension that owns an `anyOf` / `oneOf` alternative: one that is an object
/// requiring exactly one key, which is an extension's.
fn owner_of_alternative(alt: &Value) -> Option<Capability> {
    match alt.get("required")?.as_array()?.as_slice() {
        [only] => owner_of_key(only.as_str()?),
        _ => None,
    }
}

/// Remove every part an extension owns, except those `keep` owns.
fn strip_extensions(value: &mut Value, keep: Option<&Capability>) {
    let kept = |owner: Option<Capability>| owner.is_none() || owner.as_ref() == keep;
    match value {
        Value::Object(map) => {
            if let Some(Value::Object(props)) = map.get_mut("properties") {
                props.retain(|key, _| kept(owner_of_key(key)));
            }
            for combinator in ["anyOf", "oneOf"] {
                if let Some(Value::Array(alts)) = map.get_mut(combinator) {
                    alts.retain(|alt| kept(owner_of_alternative(alt)));
                }
            }
            for nested in map.values_mut() {
                strip_extensions(nested, keep);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|v| strip_extensions(v, keep)),
        _ => {}
    }
}

/// What `ext` adds inside `node`, and nothing else: its properties and alternatives,
/// with just enough of the structure around them to say where they go.
fn only_extension(node: &Value, ext: &Capability) -> Option<Value> {
    let map = node.as_object()?;
    let mut out = Map::new();

    if let Some(Value::Object(props)) = map.get("properties") {
        let mut kept = Map::new();
        for (key, prop) in props {
            match owner_of_key(key) {
                Some(owner) if owner == *ext => {
                    let mut prop = prop.clone();
                    strip_extensions(&mut prop, Some(ext));
                    kept.insert(key.clone(), prop);
                }
                Some(_) => {}
                // A core property is kept only as the path to something of ours inside it.
                None => {
                    if let Some(inner) = only_extension(prop, ext) {
                        kept.insert(key.clone(), inner);
                    }
                }
            }
        }
        if !kept.is_empty() {
            out.insert("properties".to_string(), Value::Object(kept));
        }
    }
    for combinator in ["anyOf", "oneOf"] {
        if let Some(Value::Array(alts)) = map.get(combinator) {
            let mut kept = Vec::new();
            for alt in alts {
                match owner_of_alternative(alt) {
                    Some(owner) if owner == *ext => {
                        let mut alt = alt.clone();
                        strip_extensions(&mut alt, Some(ext));
                        kept.push(alt);
                    }
                    Some(_) => {}
                    None => {
                        if let Some(mut inner) = only_extension(alt, ext) {
                            // Say which alternative this is, by what it requires.
                            if let (Some(req), Some(obj)) =
                                (alt.get("required"), inner.as_object_mut())
                            {
                                obj.insert("required".to_string(), req.clone());
                            }
                            kept.push(inner);
                        }
                    }
                }
            }
            if !kept.is_empty() {
                out.insert(combinator.to_string(), Value::Array(kept));
            }
        }
    }
    for wrapper in ["items", "additionalProperties"] {
        if let Some(inner) = map.get(wrapper).and_then(|v| only_extension(v, ext)) {
            out.insert(wrapper.to_string(), inner);
        }
    }
    (!out.is_empty()).then_some(Value::Object(out))
}

/// The names of every definition `value` refers to.
fn refs_in(value: &Value) -> Vec<String> {
    let mut out = Vec::new();
    fn walk(value: &Value, out: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                if let Some(name) = map
                    .get("$ref")
                    .and_then(|r| r.as_str())
                    .and_then(|r| r.strip_prefix("#/definitions/"))
                {
                    out.push(name.to_string());
                }
                map.values().for_each(|v| walk(v, out));
            }
            Value::Array(items) => items.iter().for_each(|v| walk(v, out)),
            _ => {}
        }
    }
    walk(value, &mut out);
    out
}

/// Drop every definition the root no longer reaches.
fn prune_definitions(root: &mut Value) {
    let Some(defs) = root.get("definitions").and_then(|d| d.as_object()).cloned() else {
        return;
    };
    let mut body = root.clone();
    if let Some(obj) = body.as_object_mut() {
        obj.remove("definitions");
    }
    let mut wanted = refs_in(&body);
    let mut reached = BTreeSet::new();
    while let Some(name) = wanted.pop() {
        if reached.insert(name.clone()) {
            if let Some(def) = defs.get(&name) {
                wanted.extend(refs_in(def));
            }
        }
    }
    if let Some(Value::Object(defs)) = root.get_mut("definitions") {
        defs.retain(|name, _| reached.contains(name));
    }
}

/// Let every object the derive closed accept keys matching `patterns`, whatever they hold.
///
/// `deny_unknown_fields` becomes `additionalProperties: false`. The parser removes
/// annotations and proprietary fields before the model sees them, so the schema must
/// permit them, or the two disagree about what a valid file looks like.
fn admit_open_keys(value: &mut Value, patterns: &[&str]) {
    match value {
        Value::Object(map) => {
            let closed = map.get("additionalProperties") == Some(&Value::Bool(false));
            if closed {
                if let Some(Value::Object(props)) = map.get_mut("properties") {
                    add_comment_property(props);
                }
                let open = map
                    .entry("patternProperties".to_string())
                    .or_insert_with(|| json!({}));
                if let Some(open) = open.as_object_mut() {
                    for pattern in patterns {
                        open.entry((*pattern).to_string()).or_insert(json!({}));
                    }
                }
            }
            for (key, nested) in map.iter_mut() {
                // The patterns themselves are not schemas to descend into.
                if key != "patternProperties" {
                    admit_open_keys(nested, patterns);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|v| admit_open_keys(v, patterns)),
        _ => {}
    }
}

/// Apply the `ui.label` length cap to **both** spellings of a UI hint.
///
/// The cap is [`crate::validate::MAX_UI_LABEL`], injected here rather than written as a
/// `#[schemars(length(max = ...))]` literal on the model, so the schema and the checker
/// cannot drift.
///
/// The shorthand form matters as much as the detailed one: `"ui": "<65 chars>"` is
/// rejected by `validate` just like `{"label": "<65 chars>"}`. A `schemars` length
/// attribute on the newtype variant is silently ignored, which is exactly how the
/// shorthand shipped uncapped.
fn apply_ui_label_cap(root: &mut Value) {
    let cap = json!(crate::validate::MAX_UI_LABEL);
    let Some(Value::Object(defs)) = root.get_mut("definitions") else {
        return;
    };

    if let Some(label) = defs
        .get_mut("UiDetail")
        .and_then(|d| d.get_mut("properties"))
        .and_then(|p| p.get_mut("label"))
        .and_then(Value::as_object_mut)
    {
        label.insert("maxLength".to_string(), cap.clone());
    }

    // `UiSpec` renders as an `anyOf`; the bare-string branch is the shorthand.
    let string_branches = defs
        .get_mut("UiSpec")
        .and_then(|u| u.get_mut("anyOf"))
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
        .filter(|b| b.get("type") == Some(&json!("string")));
    for branch in string_branches {
        if let Some(obj) = branch.as_object_mut() {
            obj.insert("maxLength".to_string(), cap.clone());
        }
    }
}

/// Insert the `$comment` property declaration into one `properties` map.
fn add_comment_property(props: &mut Map<String, Value>) {
    props.entry("$comment".to_string()).or_insert_with(|| {
        json!({
            "type": "string",
            "description": "Documentation only; ignored by the engine.",
        })
    });
}
