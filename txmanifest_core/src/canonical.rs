//! Canonical form and registry identity for a manifest.
//!
//! A manifest is meant to be signed and published under a stable id. Hashing the
//! file bytes would make that id depend on things that carry no meaning — key
//! order, indentation, and prose — so a reformat or a typo fix in a description
//! would mint a new id and invalidate the signature.
//!
//! [`canonical_bytes`] therefore reduces a manifest to the subset that determines
//! what a transaction *does* and what a signer *reads*, and [`manifest_id`] hashes
//! that.
//!
//! # What is excluded, and why that is safe
//!
//! Annotations: every key starting with `$`, at any depth. `$description`,
//! `$comment`, `$schema`, and whatever a tool or an extension adds under its own id
//! (`$acme::registry.icon`). Nothing else is left out, so whether a key is hashed is
//! decided by the key alone — an implementation computes the same id for a manifest whose
//! extensions it has never heard of. See
//! `docs/decisions/0003-annotations-and-manifest-id.md`.
//!
//! It is safe because [`crate::manifest::Manifest::from_json_str`] removes annotations
//! before anything that builds or displays a transaction sees the manifest. The one it
//! keeps, `$description`, is developer documentation: `preview.rs` deliberately does
//! *not* fall back to it, so it never reaches a confirmation screen.
//!
//! Everything a signer reads — `ui.action`, `ui.label`, `ui.role` — **is** hashed.
//! Excluding it would let an attacker rewrite the confirmation screen while keeping
//! a valid signature, which is precisely the attack clear signing exists to stop.
//!
//! # The serialization
//!
//! [RFC 8785][jcs] (JCS): no whitespace, object keys sorted by their UTF-16 code units,
//! strings escaped minimally, and numbers written as ECMAScript writes them. An integer
//! that a double cannot hold exactly (beyond ±(2^53 − 1)) is refused rather than
//! rounded, since two manifests differing only in such a number would otherwise share an
//! id; manifests carry amounts as strings.
//!
//! Strings are not Unicode-normalised (JCS does not ask for it). Manifests carry ASCII
//! identifiers, so it does not bite today — but a registry accepting third-party files
//! should decide on it before treating an id as adversarially collision-resistant.
//!
//! [jcs]: https://www.rfc-editor.org/rfc/rfc8785

use anyhow::{bail, Context, Result};
use lwk_wollet::elements::hashes::{sha256, Hash as _, HashEngine as _};
use serde_json::{Map, Value};

use crate::manifest::is_annotation;

/// Domain separator for the manifest id, in the style of BIP-340 tagged hashes.
///
/// Tagging keeps a manifest id from ever colliding with a hash computed for another
/// purpose (a script hash, a tapleaf) over coincidentally identical bytes. The version
/// in it moves whenever the rule for what is hashed does: `v2` leaves out every `$` key
/// and writes numbers and key order as RFC 8785 says, where `v1` left out three named
/// keys and wrote numbers as the JSON library printed them.
pub const MANIFEST_ID_TAG: &str = "txmanifest/id/v2";

/// The largest integer a double holds exactly, 2^53 − 1.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// Reduce a parsed manifest to its hashed subset: annotations removed at any depth.
///
/// Array order is preserved — input and output ordering is consensus-relevant.
pub fn canonicalize(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map.iter().filter(|(k, _)| !is_annotation(k)) {
                out.insert(k.clone(), canonicalize(v));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize).collect()),
        other => other.clone(),
    }
}

/// A number as ECMAScript's `Number.prototype.toString` writes it, which is what
/// RFC 8785 specifies.
fn canonical_number(n: &serde_json::Number) -> Result<String> {
    if let Some(u) = n.as_u64() {
        if u > MAX_SAFE_INTEGER {
            bail!("the integer {u} is too large to hash exactly; write it as a string");
        }
        return Ok(u.to_string());
    }
    if let Some(i) = n.as_i64() {
        if i.unsigned_abs() > MAX_SAFE_INTEGER {
            bail!("the integer {i} is too large to hash exactly; write it as a string");
        }
        return Ok(i.to_string());
    }
    let f = n
        .as_f64()
        .context("a JSON number is an integer or a double")?;
    if !f.is_finite() {
        bail!("{n} is not a finite number");
    }
    if f == 0.0 {
        return Ok("0".to_string());
    }
    let (sign, f) = if f < 0.0 { ("-", -f) } else { ("", f) };
    // Rust's `{:e}` gives the shortest digits that round-trip, as `d.ddde<exp>`, which
    // are the digits ECMAScript uses; only the layout around them differs.
    let sci = format!("{f:e}");
    let (mantissa, exp) = sci
        .split_once('e')
        .context("scientific notation has an exponent")?;
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let k = digits.len() as i32;
    let n = exp.parse::<i32>().context("exponent is an integer")? + 1;
    let body = if k <= n && n <= 21 {
        format!("{digits}{}", "0".repeat((n - k) as usize))
    } else if 0 < n && n <= 21 {
        format!("{}.{}", &digits[..n as usize], &digits[n as usize..])
    } else if -6 < n && n <= 0 {
        format!("0.{}{digits}", "0".repeat((-n) as usize))
    } else {
        let e = n - 1;
        let exp = format!("e{}{}", if e < 0 { "-" } else { "+" }, e.abs());
        if k == 1 {
            format!("{digits}{exp}")
        } else {
            format!("{}.{}{exp}", &digits[..1], &digits[1..])
        }
    };
    Ok(format!("{sign}{body}"))
}

/// Append `value` to `out` as RFC 8785 writes it, leaving annotations out.
fn write_canonical(value: &Value, out: &mut Vec<u8>) -> Result<()> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::Number(n) => out.extend_from_slice(canonical_number(n)?.as_bytes()),
        // serde_json escapes exactly what RFC 8785 asks for: `"`, `\`, and the control
        // characters, as the two-character forms where they exist and `\u00xx` otherwise.
        Value::String(s) => serde_json::to_writer(&mut *out, s).context("a string serialises")?,
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> =
                map.iter().filter(|(k, _)| !is_annotation(k)).collect();
            // By UTF-16 code units, which differs from byte order for characters outside
            // the Basic Multilingual Plane.
            entries.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push(b'{');
            for (i, (key, item)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, key).context("a key serialises")?;
                out.push(b':');
                write_canonical(item, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

/// The exact bytes hashed by [`manifest_id`]: the manifest without its annotations, in
/// RFC 8785 form.
///
/// Exposed so a registry can store or re-verify the preimage rather than trusting a
/// bare digest, and so another implementation can diff its own canonical form.
pub fn canonical_bytes(raw: &str) -> Result<Vec<u8>> {
    let value: Value = serde_json::from_str(raw).context("manifest is not valid JSON")?;
    let mut out = Vec::new();
    write_canonical(&value, &mut out)?;
    Ok(out)
}

/// The manifest's registry id: a tagged SHA-256 over [`canonical_bytes`].
///
/// `sha256(sha256(tag) || sha256(tag) || canonical_bytes)`, per BIP-340's tagged
/// hash construction.
pub fn manifest_id(raw: &str) -> Result<[u8; 32]> {
    let bytes = canonical_bytes(raw)?;
    let tag = sha256::Hash::hash(MANIFEST_ID_TAG.as_bytes());
    let mut engine = sha256::HashEngine::default();
    engine.input(tag.as_byte_array());
    engine.input(tag.as_byte_array());
    engine.input(&bytes);
    Ok(sha256::Hash::from_engine(engine).to_byte_array())
}

/// [`manifest_id`] as lowercase hex — the form a registry key would take.
pub fn manifest_id_hex(raw: &str) -> Result<String> {
    Ok(manifest_id(raw)?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"{
        "manifest_version": "0.4.0",
        "protocol": "test",
        "$description": "the original prose",
        "actions": { "A": {
            "$description": "does a thing",
            "outputs": [
                { "id": "o0", "destination": "change",
                  "$description": "developer note",
                  "ui": { "label": "change back to you", "role": "change" } }
            ]
        }}
    }"#;

    #[test]
    fn editing_a_description_does_not_change_the_id() {
        // The whole point: prose churn must not mint a new registry entry.
        let edited = BASE
            .replace(
                "the original prose",
                "completely rewritten, much longer prose",
            )
            .replace("developer note", "a different note entirely");
        assert_eq!(manifest_id(BASE).unwrap(), manifest_id(&edited).unwrap());
    }

    #[test]
    fn reformatting_does_not_change_the_id() {
        // Key order and whitespace are not meaning.
        let value: Value = serde_json::from_str(BASE).unwrap();
        let reformatted = serde_json::to_string_pretty(&value).unwrap();
        let compact = serde_json::to_string(&value).unwrap();
        assert_eq!(
            manifest_id(BASE).unwrap(),
            manifest_id(&reformatted).unwrap()
        );
        assert_eq!(manifest_id(BASE).unwrap(), manifest_id(&compact).unwrap());
    }

    #[test]
    fn editing_signer_visible_text_does_change_the_id() {
        // `ui.label` is what the user reads before authorising. If this ever passes,
        // a manifest could be re-skinned without invalidating its signature.
        let attacked = BASE.replace("change back to you", "change back to you (safe)");
        assert_ne!(manifest_id(BASE).unwrap(), manifest_id(&attacked).unwrap());
    }

    #[test]
    fn changing_structure_changes_the_id() {
        let attacked = BASE.replace("\"destination\": \"change\"", "\"destination\": \"wallet\"");
        assert_ne!(manifest_id(BASE).unwrap(), manifest_id(&attacked).unwrap());
    }

    #[test]
    fn array_order_is_significant() {
        // Input/output ordering is consensus-relevant — covenants introspect by index.
        let two = r#"{"manifest_version":"0.4.0","protocol":"t","actions":{"A":{"outputs":[
            {"id":"a","destination":"change"},{"id":"b","destination":"change"}]}}}"#;
        let swapped = r#"{"manifest_version":"0.4.0","protocol":"t","actions":{"A":{"outputs":[
            {"id":"b","destination":"change"},{"id":"a","destination":"change"}]}}}"#;
        assert_ne!(manifest_id(two).unwrap(), manifest_id(swapped).unwrap());
    }

    #[test]
    fn canonical_bytes_carry_no_annotations() {
        let annotated = BASE.replace(
            "\"protocol\": \"test\",",
            "\"protocol\": \"test\", \"$schema\": \"https://example.invalid/s.json\",
             \"$comment\": \"a note\", \"$acme::registry.icon\": \"data:,\",",
        );
        let text = String::from_utf8(canonical_bytes(&annotated).unwrap()).unwrap();
        assert!(
            !text.contains('$'),
            "canonical form still has an annotation: {text}"
        );
        assert!(
            text.contains("change back to you"),
            "ui.label must be hashed"
        );
        // Annotations a tool adds do not move the id either.
        assert_eq!(manifest_id(BASE).unwrap(), manifest_id(&annotated).unwrap());
    }

    #[test]
    fn an_extension_field_is_hashed_whoever_defined_it() {
        // Whether a key is hashed is decided by the key alone, so a field of an extension
        // this crate has never heard of moves the id like any other.
        let with = BASE.replace(
            "\"id\": \"o0\",",
            "\"id\": \"o0\", \"acme::memo.text\": \"hello\",",
        );
        let edited = with.replace("hello", "goodbye");
        assert_ne!(manifest_id(BASE).unwrap(), manifest_id(&with).unwrap());
        assert_ne!(manifest_id(&with).unwrap(), manifest_id(&edited).unwrap());
    }

    #[test]
    fn an_unprefixed_description_is_hashed() {
        // Only the `$` marks an annotation. A key merely *named* description is a field.
        let a = r#"{"x":{"description":"one"}}"#;
        let b = r#"{"x":{"description":"two"}}"#;
        assert_ne!(manifest_id(a).unwrap(), manifest_id(b).unwrap());
    }

    #[test]
    fn numbers_are_written_as_rfc_8785_writes_them() {
        let canon = |json: &str| String::from_utf8(canonical_bytes(json).unwrap()).unwrap();
        // The RFC's own examples (section 3.2.2.3 and appendix B).
        for (input, want) in [
            ("0", "0"),
            ("-0", "0"),
            ("-0.0", "0"),
            ("1", "1"),
            ("1.0", "1"),
            ("-1", "-1"),
            ("1.5", "1.5"),
            ("4.50", "4.5"),
            ("2e-3", "0.002"),
            ("0.000001", "0.000001"),
            ("0.0000001", "1e-7"),
            ("1e21", "1e+21"),
            ("1E30", "1e+30"),
            ("100000000000000000000", "100000000000000000000"),
            ("9007199254740991", "9007199254740991"),
            ("333333333.33333329", "333333333.3333333"),
            ("5e-324", "5e-324"),
            ("1.7976931348623157e308", "1.7976931348623157e+308"),
        ] {
            assert_eq!(canon(&format!("[{input}]")), format!("[{want}]"), "{input}");
        }
        // Two spellings of one number hash alike.
        assert_eq!(
            manifest_id(r#"{"n":1.0}"#).unwrap(),
            manifest_id(r#"{"n":1}"#).unwrap()
        );
    }

    #[test]
    fn an_integer_a_double_cannot_hold_is_refused() {
        // Rounding it would give two different manifests one id.
        for big in [
            "9007199254740992",
            "-9007199254740992",
            "18446744073709551615",
        ] {
            let err = canonical_bytes(&format!("[{big}]")).unwrap_err();
            assert!(err.to_string().contains("as a string"), "{big}: {err}");
        }
    }

    #[test]
    fn keys_sort_by_utf16_code_units() {
        // U+10000 is a surrogate pair starting 0xD800, which sorts before U+FFFF in
        // UTF-16 and after it in UTF-8. The RFC's rule is the former.
        let text =
            String::from_utf8(canonical_bytes("{\"\u{ffff}\":1,\"\u{10000}\":2,\"a\":3}").unwrap())
                .unwrap();
        assert_eq!(text, "{\"a\":3,\"\u{10000}\":2,\"\u{ffff}\":1}");
    }

    #[test]
    fn id_is_tagged() {
        // A bare sha256 over the same preimage must not equal the tagged id.
        let bytes = canonical_bytes(BASE).unwrap();
        let untagged = sha256::Hash::hash(&bytes).to_byte_array();
        assert_ne!(manifest_id(BASE).unwrap(), untagged);
    }
}
