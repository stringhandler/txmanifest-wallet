//! The published JSON Schema must stay in lockstep with the Rust model, and every
//! example manifest must satisfy it.
//!
//! These two tests are what make the schema trustworthy for downstream repos. Without
//! the first, the checked-in file quietly becomes a fiction the moment someone edits
//! `manifest.rs`. Without the second, the schema could be self-consistent and still
//! reject the manifests this engine actually runs.

use std::path::{Path, PathBuf};

use txmanifest_core::chain::Capability;
use txmanifest_core::schema::{
    all_schema_files, core_schema, extension_schema, full_schema as json_schema, FULL_SCHEMA_ID,
    SCHEMA_ID,
};
use txmanifest_core::validate::MAX_UI_LABEL;

/// Workspace root — one level up from this crate.
fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// Every `examples/*/txmanifest.json`, sorted for stable output.
fn example_manifests() -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(workspace_root().join("examples"))
        .expect("examples/ should exist")
        .filter_map(|entry| {
            let path = entry.ok()?.path().join("txmanifest.json");
            path.is_file().then_some(path)
        })
        .collect();
    found.sort();
    found
}

/// The core schema, the full one and every extension's, each against its checked-in file.
#[test]
fn checked_in_schemas_match_the_model() {
    for (rel, rendered) in all_schema_files() {
        let path = workspace_root().join(&rel);
        let on_disk = std::fs::read_to_string(&path).unwrap_or_else(|err| {
            panic!(
                "{} is missing ({err}).\n\nRegenerate it:\n  cargo run -p txmanifest-core --example gen_schema",
                path.display()
            )
        });
        // A Windows checkout can rewrite the file to CRLF (see .gitattributes); the model
        // always emits LF, so compare on normalized line endings rather than failing on
        // the checkout config.
        let on_disk = on_disk.replace("\r\n", "\n");

        assert!(
            on_disk == rendered,
            "\n{rel} is out of date with the Rust model in manifest.rs.\n\n\
             Regenerate it:\n  cargo run -p txmanifest-core --example gen_schema\n"
        );
    }
}

fn compile(schema: &serde_json::Value) -> jsonschema::JSONSchema {
    jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft7)
        .compile(schema)
        .expect("the generated schema should itself be a valid draft-07 schema")
}

/// The core schema knows no extension's fields, and still accepts a manifest that uses
/// them: it lets any key with a named extension's prefix through, whatever it holds.
#[test]
fn the_core_schema_holds_no_extension_and_admits_them_all() {
    let core = core_schema();
    let text = serde_json::to_string(&core["definitions"]).unwrap()
        + &serde_json::to_string(&core["properties"]).unwrap();
    for ext in Capability::CORE {
        // The only mention is the pattern that admits prefixed keys.
        let field = format!("\"{}.", ext.as_str());
        assert!(
            !text.contains(&field),
            "the core schema defines a `{}.` field",
            ext.as_str()
        );
    }
    for gone in [
        "UtxoScript",
        "RangeproofEmbed",
        "NostrEmbed",
        "BlindingFactors",
        "ProgramDef",
    ] {
        assert!(
            core["definitions"].get(gone).is_none(),
            "{gone} belongs to an extension and should not be in the core schema"
        );
    }

    let compiled = compile(&core);
    let uses_extensions = serde_json::json!({
        "manifest_version": "0.4.0", "protocol": "t", "requires": ["liquid"],
        "actions": { "A": { "outputs": [
            { "id": "o", "destination": "wallet", "amount_sat": "1",
              "liquid.asset": { "anything": ["at", "all"] }, "liquid.confidential": 7 }
        ] } }
    });
    assert!(
        compiled.is_valid(&uses_extensions),
        "the core schema leaves an extension's fields to the extension's schema"
    );
    // ...while a key that is nobody's is still a typo.
    let typo = serde_json::json!({
        "manifest_version": "0.4.0", "protocol": "t",
        "actions": { "A": { "outputs": [
            { "id": "o", "destination": "wallet", "asset": "lbtc" }
        ] } }
    });
    assert!(
        !compiled.is_valid(&typo),
        "an unprefixed unknown key must be rejected"
    );
    // The same wrong value the core let through is caught by the full schema.
    assert!(!compiled_schema().is_valid(&uses_extensions));
}

/// Every object key anywhere in `value`.
fn keys_in(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, nested) in map {
                out.push(key.clone());
                keys_in(nested, out);
            }
        }
        serde_json::Value::Array(items) => items.iter().for_each(|v| keys_in(v, out)),
        _ => {}
    }
}

/// Each extension's schema holds its own fields and no other extension's.
#[test]
fn an_extension_schema_holds_only_that_extension() {
    let expected: [(&str, &[&str]); 7] = [
        (
            "liquid",
            &[
                "liquid.asset",
                "liquid.confidential",
                "liquid.blinding",
                "liquid.allow_change_assets",
                "liquid.fee",
            ],
        ),
        ("issuance", &["issuance.new", "issuance.reissue"]),
        ("embed", &["embed.rangeproof"]),
        ("nostr", &["nostr.event"]),
        ("simplicity", &[]),
        (
            "simplicityhl",
            &[
                "simplicityhl.script",
                "simplicityhl.witnesses",
                "simplicityhl.programs",
                "simplicityhl.compiler",
                "simplicityhl.compile_params",
                "simplicityhl.tapleaf",
                "simplicityhl.simf_fn",
            ],
        ),
        ("sof", &[]),
    ];
    for ext in Capability::CORE {
        let schema = extension_schema(ext);
        let mut keys = Vec::new();
        keys_in(&schema["definitions"], &mut keys);
        let (_, fields) = expected
            .iter()
            .find(|(n, _)| *n == ext.as_str())
            .expect("listed");
        for field in *fields {
            assert!(
                keys.iter().any(|k| k == field),
                "{}: missing {field}",
                ext.as_str()
            );
        }
        for other in Capability::CORE.iter().filter(|o| **o != ext) {
            let prefix = format!("{}.", other.as_str());
            assert!(
                !keys.iter().any(|k| k.starts_with(&prefix)),
                "{}'s schema defines a `{prefix}` field",
                ext.as_str()
            );
        }
        compile(&schema);
    }
}

/// Compile the generated schema for validation.
fn compiled_schema() -> jsonschema::JSONSchema {
    compile(&json_schema())
}

#[test]
fn schema_rejects_an_unknown_field() {
    // Guards the `additionalProperties: false` that `deny_unknown_fields` produces.
    // If this ever passes, the schema has stopped catching typos in downstream repos
    // and is worse than useless — it would be actively reassuring about broken files.
    let bad = serde_json::json!({
        "manifest_version": "0.4.0",
        "protocol": "test",
        "actions": { "A": { "inputs": [
            { "id": "in0", "utxo_source": "wallet", "from_addres": "typo" }
        ] } }
    });
    assert!(
        compiled_schema().validate(&bad).is_err(),
        "schema must reject a misspelled field"
    );
}

#[test]
fn schema_accepts_the_authoring_keys() {
    // `$schema` at the root, `$comment` at depth — both stripped by the parser, so
    // both must validate or the schema and the engine disagree.
    let ok = serde_json::json!({
        "$schema": txmanifest_core::schema::SCHEMA_ID,
        "$comment": "file-level note",
        "manifest_version": "0.4.0",
        "protocol": "test",
        "actions": { "A": { "inputs": [
            { "id": "in0", "utxo_source": "wallet", "$comment": "why this input exists" }
        ] } }
    });
    let schema = compiled_schema();
    let result = schema.validate(&ok);
    if let Err(errors) = result {
        let joined: Vec<String> = errors
            .map(|e| format!("{e} at /{}", e.instance_path))
            .collect();
        panic!(
            "authoring keys should validate, got:\n{}",
            joined.join("\n")
        );
    }
}

/// `owner/repo` from a GitHub URL, however it is spelled.
///
/// `github.com/o/r` and `raw.githubusercontent.com/o/r/main/...` both reduce to
/// `o/r`, which is the part that has to agree.
fn github_owner_repo(url: &str) -> String {
    let path = url
        .trim_start_matches("https://")
        .split_once('/')
        .map(|(_host, rest)| rest)
        .unwrap_or(url);
    path.split('/').take(2).collect::<Vec<_>>().join("/")
}

#[test]
fn schema_id_points_at_this_repository() {
    // `SCHEMA_ID` is the `$id` baked into the published document and the URL
    // downstream repos fetch, so a wrong repo name ships a dead link that nothing
    // else notices — the examples use a relative path. Pin it to the crate's own
    // declared repository rather than to a second hard-coded string.
    let declared = env!("CARGO_PKG_REPOSITORY");
    assert_eq!(
        github_owner_repo(SCHEMA_ID),
        github_owner_repo(declared),
        "SCHEMA_ID ({SCHEMA_ID}) and Cargo.toml repository ({declared}) name different repos"
    );
    assert_eq!(
        github_owner_repo(FULL_SCHEMA_ID),
        github_owner_repo(declared)
    );
    assert_eq!(
        core_schema().get("$id").and_then(serde_json::Value::as_str),
        Some(SCHEMA_ID),
        "the core schema's $id should be SCHEMA_ID"
    );
    assert_eq!(
        json_schema().get("$id").and_then(serde_json::Value::as_str),
        Some(FULL_SCHEMA_ID),
        "the full schema's $id should be FULL_SCHEMA_ID"
    );
}

#[test]
fn both_spellings_of_ui_carry_the_label_cap() {
    // `validate` rejects an over-long label in either form, so the schema must too.
    // A `#[schemars(length(...))]` on the shorthand's newtype variant is silently
    // ignored, which is how the bare-string form once shipped uncapped.
    let schema = json_schema();
    let defs = &schema["definitions"];
    let cap = serde_json::json!(MAX_UI_LABEL);

    assert_eq!(
        defs["UiDetail"]["properties"]["label"]["maxLength"], cap,
        "UiDetail.label must carry the cap"
    );
    let shorthand = defs["UiSpec"]["anyOf"]
        .as_array()
        .expect("UiSpec is an anyOf")
        .iter()
        .find(|b| b["type"] == serde_json::json!("string"))
        .expect("UiSpec has a bare-string branch");
    assert_eq!(
        shorthand["maxLength"], cap,
        "the `ui: \"<label>\"` shorthand must carry the cap too"
    );

    // And the cap must actually bite, in both spellings.
    let compiled = compiled_schema();
    let long = "x".repeat(MAX_UI_LABEL + 1);
    for ui in [
        serde_json::json!(long),
        serde_json::json!({ "label": long }),
    ] {
        let bad = serde_json::json!({
            "manifest_version": "0.4.0",
            "protocol": "test",
            "actions": { "A": { "outputs": [
                { "id": "o0", "destination": "change", "ui": ui }
            ] } }
        });
        assert!(
            compiled.validate(&bad).is_err(),
            "schema must reject an over-long label"
        );
    }
}

#[test]
fn every_example_manifest_validates_against_the_schema() {
    let compiled = compiled_schema();
    let manifests = example_manifests();
    assert!(
        !manifests.is_empty(),
        "no example manifests were discovered"
    );

    let mut failures = Vec::new();
    for path in &manifests {
        let raw = std::fs::read_to_string(path).expect("read example manifest");
        let instance: serde_json::Value =
            serde_json::from_str(&raw).expect("example manifest should be valid JSON");

        let name = path
            .parent()
            .and_then(Path::file_name)
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();

        // Bound to a local declared *after* `instance` so the borrowing error
        // iterator is dropped before the value it borrows from.
        let result = compiled.validate(&instance);
        if let Err(errors) = result {
            for error in errors {
                failures.push(format!("  {name}: {error} at /{}", error.instance_path));
            }
        }
    }

    assert!(
        failures.is_empty(),
        "{} schema violation(s) across {} example manifests:\n{}",
        failures.len(),
        manifests.len(),
        failures.join("\n")
    );
}
