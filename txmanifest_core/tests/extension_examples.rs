//! Every extension's example manifests are checked against this implementation.
//!
//! `extensions/<name>/examples/valid/` holds manifests that must be accepted and
//! `examples/invalid/` holds manifests that must be rejected. A JSON Schema cannot state
//! most of an extension's rules — that a prefix needs an entry in `requires`, that a
//! rangeproof message needs a confidential output — so these files are what an
//! implementation of an extension is checked against, here and anywhere else.
//!
//! An invalid example says why in two annotations: `$comment`, for a person, and
//! `$txm::expect`, a piece of the message this implementation gives. Another
//! implementation is held to rejecting the file, not to the wording.

use std::path::{Path, PathBuf};

use txmanifest_core::manifest::Manifest;
use txmanifest_core::schema::full_schema;
use txmanifest_core::validate::{validate, Severity};

fn extensions_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("extensions")
}

/// `(extension, file)` for every example of one kind, sorted for stable output.
fn examples(kind: &str) -> Vec<(String, PathBuf)> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(extensions_dir()).expect("extensions/ should exist") {
        let ext_dir = entry.expect("readable entry").path();
        let dir = ext_dir.join("examples").join(kind);
        let Ok(files) = std::fs::read_dir(&dir) else {
            continue;
        };
        let ext = ext_dir.file_name().unwrap().to_string_lossy().to_string();
        for file in files {
            let path = file.expect("readable entry").path();
            if path.extension().is_some_and(|e| e == "json") {
                found.push((ext.clone(), path));
            }
        }
    }
    found.sort();
    found
}

/// Why this implementation rejects a manifest: its parse error, or its validation
/// errors. `None` when it accepts it.
fn rejection(raw: &str) -> Option<String> {
    let manifest = match Manifest::from_json_str(raw) {
        Ok(m) => m,
        Err(e) => return Some(e.to_string()),
    };
    let errors: Vec<String> = validate(&manifest)
        .issues
        .into_iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| format!("{}: {}", i.location, i.message))
        .collect();
    (!errors.is_empty()).then(|| errors.join("\n"))
}

fn name_of(path: &Path) -> String {
    path.strip_prefix(extensions_dir())
        .unwrap_or(path)
        .display()
        .to_string()
}

#[test]
fn every_valid_example_is_accepted() {
    let schema = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft7)
        .compile(&full_schema())
        .expect("the full schema compiles");
    let found = examples("valid");
    assert!(!found.is_empty(), "no valid examples were discovered");

    let mut failures = Vec::new();
    for (ext, path) in &found {
        let raw = std::fs::read_to_string(path).expect("read example");
        if let Some(why) = rejection(&raw) {
            failures.push(format!("{}: rejected:\n    {why}", name_of(path)));
            continue;
        }
        let value: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
        if let Err(errors) = schema.validate(&value) {
            for e in errors {
                failures.push(format!(
                    "{}: schema: {e} at /{}",
                    name_of(path),
                    e.instance_path
                ));
            }
        }
        // An example in an extension's folder shows that extension.
        let manifest = Manifest::from_json_str(&raw).expect("parsed above");
        let shows = manifest.requires.iter().any(|c| c.to_string() == *ext)
            || manifest.uses.iter().any(|c| c.to_string() == *ext)
            // The one exception: what a manifest looks like when it needs no extension.
            || manifest.requires.is_empty();
        if !shows {
            failures.push(format!("{}: neither lists nor uses `{ext}`", name_of(path)));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

#[test]
fn every_invalid_example_is_rejected_for_the_reason_it_gives() {
    let found = examples("invalid");
    assert!(!found.is_empty(), "no invalid examples were discovered");

    let mut failures = Vec::new();
    for (_, path) in &found {
        let raw = std::fs::read_to_string(path).expect("read example");
        let value: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
        let comment = value.get("$comment").and_then(|c| c.as_str());
        let expect = value.get("$txm::expect").and_then(|c| c.as_str());
        let (Some(_), Some(expect)) = (comment, expect) else {
            failures.push(format!(
                "{}: an invalid example needs a `$comment` and a `$txm::expect`",
                name_of(path)
            ));
            continue;
        };
        match rejection(&raw) {
            None => failures.push(format!("{}: accepted, but must be rejected", name_of(path))),
            Some(why) if !why.contains(expect) => failures.push(format!(
                "{}: rejected, but not for the reason it gives.\n    expected: {expect}\n    got: {why}",
                name_of(path)
            )),
            Some(_) => {}
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// Every named extension that adds fields has examples of both kinds.
#[test]
fn every_extension_with_fields_has_examples() {
    for ext in ["liquid", "issuance", "embed", "nostr", "simplicityhl"] {
        for kind in ["valid", "invalid"] {
            assert!(
                examples(kind).iter().any(|(e, _)| e == ext),
                "extensions/{ext}/examples/{kind}/ is empty"
            );
        }
    }
}
