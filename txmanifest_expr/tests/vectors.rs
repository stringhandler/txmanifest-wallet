//! `vectors.json` is the contract every implementation of the expression profile is held
//! to. This runs it against this crate.

use txmanifest_expr::{evaluate, written, Scope, Value, Written};

struct JsonScope(serde_json::Value);

fn to_value(v: &serde_json::Value) -> Option<Value> {
    match v {
        serde_json::Value::Number(n) => n.as_u64().map(Value::Uint),
        serde_json::Value::String(s) => Some(Value::Text(s.clone())),
        serde_json::Value::Object(o) => o
            .get("uint")
            .and_then(|u| u.as_str())
            .and_then(|u| u.parse().ok())
            .map(Value::Uint),
        _ => None,
    }
}

impl Scope for JsonScope {
    fn param(&self, name: &str) -> Option<Value> {
        self.0["params"].get(name).and_then(to_value)
    }
    fn instance(&self, name: &str) -> Option<Value> {
        self.0["instance"].get(name).and_then(to_value)
    }
    fn input(&self, id: &str, field: &str) -> Option<Value> {
        self.0["inputs"].get(id)?.get(field).and_then(to_value)
    }
    fn fee(&self) -> Option<u64> {
        self.0["fee"].as_u64()
    }
}

#[test]
fn every_vector_gives_the_stated_result() {
    let doc: serde_json::Value =
        serde_json::from_str(include_str!("../vectors.json")).expect("vectors.json is JSON");
    let scope = JsonScope(doc["scope"].clone());
    let cases = doc["cases"].as_array().expect("cases");
    assert!(cases.len() > 100, "the vectors went missing");

    let mut failures = Vec::new();
    for case in cases {
        let expr = case["expr"].as_str().expect("expr");
        let got = evaluate(expr, &scope);
        let want_uint = case.get("uint").and_then(|v| v.as_str());
        let want_text = case.get("text").and_then(|v| v.as_str());
        let want_err = case.get("error").and_then(|v| v.as_str());
        let ok = match (&got, want_uint, want_text, want_err) {
            (Ok(Value::Uint(n)), Some(w), None, None) => n.to_string() == w,
            (Ok(Value::Text(t)), None, Some(w), None) => t == w,
            (Err(e), None, None, Some(w)) => e.kind() == w,
            _ => false,
        };
        if !ok {
            failures.push(format!("  {expr:?}: wanted {case}, got {got:?}"));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// `strings` holds strings as a manifest field holds them. One in braces is the
/// expression inside them, one with no brace is literal text, and any other is an error.
#[test]
fn every_string_is_read_as_stated() {
    let doc: serde_json::Value =
        serde_json::from_str(include_str!("../vectors.json")).expect("vectors.json is JSON");
    let scope = JsonScope(doc["scope"].clone());
    let strings = doc["strings"].as_array().expect("strings");
    assert!(strings.len() > 20, "the string vectors went missing");

    let mut failures = Vec::new();
    for case in strings {
        let string = case["string"].as_str().expect("string");
        // `None` is literal text; otherwise the result of the expression in the braces.
        let got = match written(string) {
            Ok(Written::Literal(text)) => {
                assert_eq!(text, string, "literal text is the string itself");
                None
            }
            Ok(Written::Expression(expr)) => Some(evaluate(expr, &scope)),
            Err(e) => Some(Err(e)),
        };
        let want_literal = case.get("literal").is_some();
        let want_uint = case.get("uint").and_then(|v| v.as_str());
        let want_text = case.get("text").and_then(|v| v.as_str());
        let want_err = case.get("error").and_then(|v| v.as_str());
        let ok = match (&got, want_literal, want_uint, want_text, want_err) {
            (None, true, None, None, None) => true,
            (Some(Ok(Value::Uint(n))), false, Some(w), None, None) => n.to_string() == w,
            (Some(Ok(Value::Text(t))), false, None, Some(w), None) => t == w,
            (Some(Err(e)), false, None, None, Some(w)) => e.kind() == w,
            _ => false,
        };
        if !ok {
            failures.push(format!("  {string:?}: wanted {case}, got {got:?}"));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// The four categories of evaluation error and the syntax category are all exercised.
#[test]
fn the_vectors_cover_every_kind_of_error() {
    let doc: serde_json::Value = serde_json::from_str(include_str!("../vectors.json")).unwrap();
    for kind in [
        "syntax",
        "unknown_reference",
        "not_an_integer",
        "overflow",
        "division_by_zero",
    ] {
        assert!(
            doc["cases"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["error"] == kind),
            "no vector for {kind}"
        );
    }
}
