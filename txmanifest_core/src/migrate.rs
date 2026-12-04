//! Rewrite a format `0.3` manifest as format `0.4.0`.
//!
//! `0.4.0` split the format into a core and extensions
//! (`docs/decisions/0004-first-extensions.md`). Every field an extension owns gained the
//! extension's prefix, `description` became the annotation `$description`, and a few
//! choices that were written as a `type` value became a key. All of it is a fixed
//! rewrite, so none of it needs doing by hand.
//!
//! The rewrite edits the manifest's *text*. Key order, layout and `$comment`s are the
//! author's, and a migration that reformatted the file would bury the real changes in a
//! diff nobody could review.

use std::collections::BTreeSet;

use anyhow::{anyhow, bail, Context, Result};

/// What [`migrate_text`] did: the new manifest text, and one line per kind of change.
#[derive(Debug)]
pub struct Migrated {
    pub text: String,
    pub changes: Vec<String>,
}

/// One JSON value and where it sits in the text.
#[derive(Debug)]
struct Node {
    start: usize,
    end: usize,
    kind: Kind,
}

#[derive(Debug)]
enum Kind {
    Object(Vec<Member>),
    Array(Vec<Node>),
    Scalar,
}

/// One `"key": value` of an object. The key's span includes its quotes.
#[derive(Debug)]
struct Member {
    key: String,
    key_start: usize,
    key_end: usize,
    value: Node,
}

impl Node {
    fn members(&self) -> &[Member] {
        match &self.kind {
            Kind::Object(m) => m,
            _ => &[],
        }
    }

    fn items(&self) -> &[Node] {
        match &self.kind {
            Kind::Array(items) => items,
            _ => &[],
        }
    }

    fn get(&self, key: &str) -> Option<&Member> {
        self.members().iter().find(|m| m.key == key)
    }

    fn is_object(&self) -> bool {
        matches!(self.kind, Kind::Object(_))
    }
}

/// A minimal JSON reader that keeps positions, which `serde_json` does not expose.
/// Validation is left to `serde_json`, which has parsed the same text by the time this
/// runs.
struct Reader<'a> {
    text: &'a str,
    i: usize,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.i).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn expect(&mut self, c: u8) -> Result<()> {
        self.ws();
        if self.peek() != Some(c) {
            bail!("expected '{}' at byte {}", c as char, self.i);
        }
        self.i += 1;
        Ok(())
    }

    /// Skip a string token, returning its span.
    fn string(&mut self) -> Result<(usize, usize)> {
        self.ws();
        let start = self.i;
        self.expect(b'"')?;
        loop {
            match self.peek() {
                Some(b'\\') => self.i += 2,
                Some(b'"') => {
                    self.i += 1;
                    return Ok((start, self.i));
                }
                Some(_) => self.i += 1,
                None => bail!("unterminated string at byte {start}"),
            }
        }
    }

    fn value(&mut self) -> Result<Node> {
        self.ws();
        let start = self.i;
        let kind = match self.peek() {
            Some(b'{') => {
                self.i += 1;
                let mut members = Vec::new();
                loop {
                    self.ws();
                    if self.peek() == Some(b'}') {
                        self.i += 1;
                        break;
                    }
                    if !members.is_empty() {
                        self.expect(b',')?;
                    }
                    let (key_start, key_end) = self.string()?;
                    let key = serde_json::from_str(&self.text[key_start..key_end])?;
                    self.expect(b':')?;
                    let value = self.value()?;
                    members.push(Member {
                        key,
                        key_start,
                        key_end,
                        value,
                    });
                }
                Kind::Object(members)
            }
            Some(b'[') => {
                self.i += 1;
                let mut items = Vec::new();
                loop {
                    self.ws();
                    if self.peek() == Some(b']') {
                        self.i += 1;
                        break;
                    }
                    if !items.is_empty() {
                        self.expect(b',')?;
                    }
                    items.push(self.value()?);
                }
                Kind::Array(items)
            }
            Some(b'"') => {
                self.string()?;
                Kind::Scalar
            }
            Some(_) => {
                while matches!(self.peek(), Some(c) if !matches!(c, b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r'))
                {
                    self.i += 1;
                }
                Kind::Scalar
            }
            None => bail!("unexpected end of text"),
        };
        Ok(Node {
            start,
            end: self.i,
            kind,
        })
    }
}

/// The rewrite in progress: the text, the edits to make to it, and what they amount to.
struct Rewrite<'a> {
    text: &'a str,
    /// `(start, end, replacement)`; an insertion has `start == end`.
    edits: Vec<(usize, usize, String)>,
    changes: BTreeSet<String>,
    /// The extensions the rewritten manifest uses, for `requires`.
    uses: BTreeSet<&'static str>,
    bitcoin: bool,
}

impl Rewrite<'_> {
    fn raw(&self, node: &Node) -> &str {
        &self.text[node.start..node.end]
    }

    /// The string a scalar node holds, if it holds one.
    fn str_of(&self, node: &Node) -> Option<String> {
        match node.kind {
            Kind::Scalar => serde_json::from_str::<String>(self.raw(node)).ok(),
            _ => None,
        }
    }

    fn note(&mut self, change: impl Into<String>) {
        self.changes.insert(change.into());
    }

    fn rename(&mut self, member: &Member, to: &str) {
        self.edits
            .push((member.key_start, member.key_end, format!("\"{to}\"")));
        self.note(format!("{} -> {to}", member.key));
    }

    /// Rename a member to an extension's field, noting that the manifest now uses it.
    fn rename_ext(&mut self, member: &Member, ext: &'static str, to: &str) {
        self.uses.insert(ext);
        self.rename(member, to);
    }

    fn replace(&mut self, node: &Node, with: String) {
        self.edits.push((node.start, node.end, with));
    }

    /// Remove member `idx` of `obj`, with the comma that separated it from its neighbour.
    fn delete(&mut self, obj: &Node, idx: usize) {
        let members = obj.members();
        let span = if idx + 1 < members.len() {
            (members[idx].key_start, members[idx + 1].key_start)
        } else if idx > 0 {
            (members[idx - 1].value.end, members[idx].value.end)
        } else {
            (members[idx].key_start, members[idx].value.end)
        };
        self.edits.push((span.0, span.1, String::new()));
    }

    /// `description` -> `$description`, wherever it holds a string. An entry *named*
    /// `description` in a map of params or fields holds an object and is left alone.
    fn descriptions(&mut self, node: &Node) {
        for member in node.members() {
            if member.key == "description" && matches!(member.value.kind, Kind::Scalar) {
                self.rename(member, "$description");
            }
            self.descriptions(&member.value);
        }
        for item in node.items() {
            self.descriptions(item);
        }
    }

    fn root(&mut self, root: &Node) -> Result<()> {
        for member in root.members() {
            match member.key.as_str() {
                "manifest_version" => {
                    self.replace(&member.value, "\"0.4.0\"".into());
                    self.note("manifest_version -> 0.4.0");
                }
                "programs" => self.rename_ext(member, "simplicityhl", "simplicityhl.programs"),
                "simplicity_hl" => self.rename_ext(member, "simplicityhl", "simplicityhl.compiler"),
                "utxo_types" => {
                    for entry in member.value.members() {
                        self.utxo_type(&entry.value)?;
                    }
                }
                "actions" => {
                    for entry in member.value.members() {
                        self.action(&entry.value)?;
                    }
                }
                "contract_templates" => {
                    for template in member.value.members() {
                        if let Some(actions) = template.value.get("actions") {
                            for entry in actions.value.members() {
                                self.action(&entry.value)?;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn utxo_type(&mut self, ut: &Node) -> Result<()> {
        for member in ut.members() {
            match member.key.as_str() {
                "asset" => self.asset(ut, member),
                "script" => {
                    self.rename_ext(member, "simplicityhl", "simplicityhl.script");
                    let script = &member.value;
                    if let Some(idx) = script.members().iter().position(|m| m.key == "type") {
                        let ty = self.str_of(&script.members()[idx].value);
                        if ty.as_deref() != Some("simplicity") {
                            bail!(
                                "a script of type {ty:?} cannot be migrated; only \
                                 \"simplicity\" scripts exist in format 0.3"
                            );
                        }
                        self.delete(script, idx);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// `asset` -> `liquid.asset`. A Bitcoin manifest named the one coin it has (`"lbtc"`)
    /// because the field was required reading; there the member is dropped.
    fn asset(&mut self, owner: &Node, member: &Member) {
        if self.bitcoin && self.str_of(&member.value).as_deref() == Some("lbtc") {
            let idx = owner
                .members()
                .iter()
                .position(|m| std::ptr::eq(m, member))
                .expect("member belongs to its owner");
            self.delete(owner, idx);
            self.note("asset: \"lbtc\" removed (a Bitcoin manifest has one coin)");
        } else {
            self.rename_ext(member, "liquid", "liquid.asset");
        }
    }

    fn action(&mut self, action: &Node) -> Result<()> {
        for member in action.members() {
            match member.key.as_str() {
                "allow_change" => {
                    let policy = self.str_of(&member.value);
                    let with = match policy.as_deref() {
                        Some("none") => "false".to_string(),
                        Some("lbtc_only") => "true".to_string(),
                        Some("any") => {
                            self.uses.insert("liquid");
                            self.note("allow_change: \"any\" -> liquid.allow_change_assets");
                            "true, \"liquid.allow_change_assets\": \"any\"".to_string()
                        }
                        other => bail!("unknown allow_change value {other:?}"),
                    };
                    self.replace(&member.value, with);
                    self.note("allow_change -> a boolean");
                }
                "params" => {
                    for param in member.value.members() {
                        if let Some(compute) = param.value.get("compute") {
                            self.compute(&compute.value)?;
                        }
                        self.param_type(&param.value);
                    }
                }
                "inputs" => {
                    for input in member.value.items() {
                        self.input(input)?;
                    }
                }
                "outputs" => {
                    for output in member.value.items() {
                        self.output(output)?;
                    }
                }
                "create_instance" => {
                    if let Some(fields) = member.value.get("fields") {
                        for field in fields.value.members() {
                            self.compute(&field.value)?;
                        }
                    }
                }
                "on_pre_broadcast" | "on_post_broadcast" => self.hook(&member.value)?,
                _ => {}
            }
        }
        Ok(())
    }

    /// A param of a `liquid.` type uses `liquid`; the type itself is unchanged.
    fn param_type(&mut self, param: &Node) {
        let ty = param.get("type").and_then(|t| self.str_of(&t.value));
        if ty.is_some_and(|t| t.starts_with("liquid.")) {
            self.uses.insert("liquid");
        }
    }

    fn hook(&mut self, hook: &Node) -> Result<()> {
        if let Some(set) = hook.get("set") {
            for entry in set.value.members() {
                self.compute(&entry.value)?;
            }
        }
        Ok(())
    }

    fn input(&mut self, input: &Node) -> Result<()> {
        for member in input.members() {
            match member.key.as_str() {
                "asset" => self.asset(input, member),
                "blinding" => self.rename_ext(member, "liquid", "liquid.blinding"),
                "witnesses" => self.rename_ext(member, "simplicityhl", "simplicityhl.witnesses"),
                "issuance" => {
                    let body = &member.value;
                    let idx = body
                        .members()
                        .iter()
                        .position(|m| m.key == "kind")
                        .ok_or_else(|| anyhow!("an issuance without a \"kind\""))?;
                    let to = match self.str_of(&body.members()[idx].value).as_deref() {
                        Some("new") => "issuance.new",
                        Some("reissue") => "issuance.reissue",
                        other => bail!("unknown issuance kind {other:?}"),
                    };
                    self.delete(body, idx);
                    self.rename_ext(member, "issuance", to);
                }
                "utxo_source" => self.site(&member.value),
                "on_resolved" => self.hook(&member.value)?,
                _ => {}
            }
        }
        Ok(())
    }

    fn output(&mut self, output: &Node) -> Result<()> {
        for (idx, member) in output.members().iter().enumerate() {
            match member.key.as_str() {
                "asset" => self.asset(output, member),
                "confidential" if self.bitcoin => {
                    // Only `false` was ever valid there, and it is the only thing a
                    // Bitcoin output can be.
                    self.delete(output, idx);
                    self.note("confidential removed (a Bitcoin output is never blinded)");
                }
                "confidential" => self.rename_ext(member, "liquid", "liquid.confidential"),
                "blinding" => self.rename_ext(member, "liquid", "liquid.blinding"),
                "rangeproof_embed" => {
                    self.rename_ext(member, "embed", "embed.rangeproof");
                    if let Some(nostr) = member.value.get("nostr") {
                        self.rename_ext(nostr, "nostr", "nostr.event");
                    }
                }
                "destination" => {
                    let dest = &member.value;
                    let ty = dest.get("type").and_then(|t| self.str_of(&t.value));
                    if ty.as_deref() == Some("fee") {
                        self.uses.insert("liquid");
                        self.replace(dest, "{ \"liquid.fee\": {} }".into());
                        self.note("destination { type: fee } -> { liquid.fee: {} }");
                    } else {
                        self.site(dest);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// A `destination` or `utxo_source` that names a `utxo_types` entry.
    fn site(&mut self, site: &Node) {
        if let Some(member) = site.get("compile_params") {
            self.rename_ext(member, "simplicityhl", "simplicityhl.compile_params");
        }
    }

    /// A compute spec: `{ "type": "<form>", ... }` becomes `{ "<form>": ... }`.
    fn compute(&mut self, spec: &Node) -> Result<()> {
        if !spec.is_object() {
            return Ok(()); // a bare expression string
        }
        let members = spec.members();
        // `lang` was an older spelling of `type`; `type` won when both were given.
        let tag_idx = members
            .iter()
            .position(|m| m.key == "type")
            .or_else(|| members.iter().position(|m| m.key == "lang"))
            .ok_or_else(|| anyhow!("a compute spec without a \"type\""))?;
        let form = self
            .str_of(&members[tag_idx].value)
            .ok_or_else(|| anyhow!("a compute spec's \"type\" is not a string"))?;
        let field = |name: &str| -> Result<&Node> {
            spec.get(name)
                .map(|m| &m.value)
                .ok_or_else(|| anyhow!("a {form} compute without \"{name}\""))
        };
        match form.as_str() {
            "expr" => {
                let body = self.raw(field("expr")?).to_string();
                self.replace(spec, format!("{{ \"expr\": {body} }}"));
            }
            "wallet" => {
                let body = self.raw(field("wallet")?).to_string();
                self.replace(spec, format!("{{ \"wallet\": {body} }}"));
            }
            "script_hash" => {
                let body = self.raw(field("address")?).to_string();
                self.replace(spec, format!("{{ \"script_hash\": {body} }}"));
            }
            "hook" => self.replace(spec, "{ \"hook\": {} }".into()),
            "tapleaf" | "simf_fn" => {
                self.uses.insert("simplicityhl");
                // Drop the tag (and a `lang` beside a `type`), then wrap what is left.
                for (idx, m) in members.iter().enumerate() {
                    if idx == tag_idx || m.key == "lang" || m.key == "type" {
                        self.delete(spec, idx);
                    }
                }
                self.edits.push((
                    spec.start + 1,
                    spec.start + 1,
                    format!(" \"simplicityhl.{form}\": {{"),
                ));
                self.edits.push((spec.end - 1, spec.end - 1, "} ".into()));
            }
            other => bail!("unknown compute type \"{other}\""),
        }
        self.note("compute { type: <form>, ... } -> { <form>: ... }");
        Ok(())
    }

    /// Rewrite `requires` for the extensions the manifest now uses.
    fn requires(&mut self, root: &Node) -> Result<()> {
        let mut listed: Vec<String> = Vec::new();
        let member = root.get("requires");
        if let Some(member) = member {
            for item in member.value.items() {
                let name = self
                    .str_of(item)
                    .ok_or_else(|| anyhow!("a `requires` entry is not a string"))?;
                // What `simplicity` meant in 0.3 is `simplicityhl` now.
                listed.push(if name == "simplicity" {
                    "simplicityhl".to_string()
                } else {
                    name
                });
            }
        }
        for ext in &self.uses {
            if !listed.iter().any(|l| l == ext) {
                listed.push((*ext).to_string());
            }
        }
        // Each extension is listed by name. One that is built on another does not list
        // it, so nothing is left out for being implied.
        let mut seen = BTreeSet::new();
        let kept: Vec<String> = listed
            .into_iter()
            .filter(|e| seen.insert(e.clone()))
            .collect();
        let array = format!(
            "[{}]",
            kept.iter()
                .map(|e| format!("\"{e}\""))
                .collect::<Vec<_>>()
                .join(", ")
        );
        match member {
            Some(member) => {
                if self.raw(&member.value) != array {
                    self.replace(&member.value, array.clone());
                    self.note(format!("requires -> {array}"));
                }
            }
            None if kept.is_empty() => {}
            None => {
                // After `protocol`, which every manifest has, on a line of its own.
                let after = root
                    .get("protocol")
                    .or_else(|| root.members().first())
                    .ok_or_else(|| anyhow!("an empty manifest"))?;
                let end = after.value.end;
                let line_start = self.text[..after.key_start]
                    .rfind('\n')
                    .map_or(0, |i| i + 1);
                let indent = &self.text[line_start..after.key_start];
                let field = format!("\"requires\": {array}");
                let with = if indent.trim().is_empty() && line_start > 0 {
                    format!(",\n{indent}{field}")
                } else {
                    format!(", {field}")
                };
                self.edits.push((end, end, with));
                self.note(format!("requires -> {array}"));
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Braces
// ---------------------------------------------------------------------------

/// What a field holds. In format `0.3` this decided which of its strings were computed,
/// because nothing in the string itself said so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Holds {
    /// An integer. Every string that was not digits was an expression.
    Integer,
    /// Text: an address, an asset, a key. A string was computed when it was written as a
    /// name the action could resolve.
    Text,
    /// A value for a program's parameter. A name was tried first and a literal second,
    /// so a word here was a name even where this manifest does not declare it: it may
    /// be a field of an instance file.
    Argument,
    /// Bytes. Every string that was not hex was an expression.
    Bytes,
    /// A 32-byte scalar: digits, hex, or an expression.
    Scalar,
    /// A value given where a compute spec may stand. Every string was an expression,
    /// and digits evaluated to themselves.
    Computed,
}

/// Puts every expression in braces: `"params.dest"` becomes `"{params.dest}"`.
///
/// Format `0.4.0` computes a string only when it is written in braces
/// (`docs/expressions.md`). Format `0.3` decided by the field and by what the string
/// looked like, so this pass has to know both: where a value may be computed, and which
/// strings there the `0.3` engine would have computed.
///
/// It works on a manifest whose keys are already those of `0.4.0`, and leaves what is
/// between the braces exactly as it was written.
struct Braces<'a> {
    text: &'a str,
    /// Insertions, as `(position, text)`.
    edits: Vec<(usize, &'static str)>,
    /// Every name a bare word could have referred to: the params of every action and
    /// `utxo_types` entry, and the fields of every contract template.
    names: BTreeSet<String>,
    /// The ids of the inputs of the action being walked.
    inputs: BTreeSet<String>,
    count: usize,
}

fn is_identifier(text: &str) -> bool {
    let mut chars = text.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_hex(text: &str) -> bool {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    digits.chars().all(|c| c.is_ascii_hexdigit())
}

fn is_digits(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|c| c.is_ascii_digit())
}

impl Braces<'_> {
    fn str_of(&self, node: &Node) -> Option<String> {
        match node.kind {
            Kind::Scalar => serde_json::from_str::<String>(&self.text[node.start..node.end]).ok(),
            _ => None,
        }
    }

    /// Whether the `0.3` engine resolved `text` as a name: `params.x`, `instance.x`,
    /// `inputs.<id>.<field>`, their `$` spellings, `<input id>.<field>`, or a bare word
    /// that names a param or a field.
    fn is_name(&self, text: &str) -> bool {
        let rooted = text.strip_prefix('$').unwrap_or(text);
        if ["params.", "instance.", "inputs.", "compile_params."]
            .iter()
            .any(|root| rooted.starts_with(root))
        {
            return true;
        }
        match text.split_once('.') {
            Some((input, field)) => self.inputs.contains(input) && is_identifier(field),
            None => self.names.contains(text),
        }
    }

    fn computed(&self, text: &str, holds: Holds) -> bool {
        // Already in braces, or not something braces can go around.
        if text.is_empty() || text.contains(['{', '}']) {
            return false;
        }
        match holds {
            Holds::Integer | Holds::Computed => !is_digits(text),
            Holds::Text => self.is_name(text),
            Holds::Argument => {
                self.is_name(text)
                    || (is_identifier(text) && !is_hex(text) && !matches!(text, "true" | "false"))
            }
            Holds::Bytes => !is_hex(text),
            Holds::Scalar => !is_digits(text) && !is_hex(text),
        }
    }

    /// Put the string at `node` in braces, if `0.3` computed it.
    fn value(&mut self, node: &Node, holds: Holds) {
        let Some(text) = self.str_of(node) else {
            return;
        };
        if self.computed(&text, holds) {
            self.edits.push((node.start + 1, "{"));
            self.edits.push((node.end - 1, "}"));
            self.count += 1;
        }
    }

    fn member(&mut self, owner: &Node, key: &str, holds: Holds) {
        if let Some(member) = owner.get(key) {
            self.value(&member.value, holds);
        }
    }

    /// Every string directly inside the object at `owner[key]`.
    fn members_of(&mut self, owner: &Node, key: &str, holds: Holds) {
        if let Some(map) = owner.get(key) {
            for entry in map.value.members() {
                self.value(&entry.value, holds);
            }
        }
    }

    /// A witness value is SimplicityHL text with names set into it, so each name gets
    /// braces of its own where it stands: `Right(instance.DEBT)` becomes
    /// `Right({instance.DEBT})`.
    fn template(&mut self, node: &Node) {
        let Some(text) = self.str_of(node) else {
            return;
        };
        if text.contains(['{', '}', '\\']) {
            return;
        }
        // No escapes, so the text is the raw string without its quotes.
        let base = node.start + 1;
        let bytes = text.as_bytes();
        let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
        let mut i = 0;
        while i < bytes.len() {
            if !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' || bytes[i] == b'$') {
                i += 1;
                continue;
            }
            let start = i;
            i += 1;
            while i < bytes.len()
                && (word(bytes[i])
                    || (bytes[i] == b'.' && bytes.get(i + 1).is_some_and(|c| word(*c))))
            {
                i += 1;
            }
            let token = &text[start..i];
            if token == "fee" || self.is_name(token) {
                self.edits.push((base + start, "{"));
                self.edits.push((base + i, "}"));
                self.count += 1;
            }
        }
    }

    fn root(&mut self, root: &Node) {
        // Names first: a bare word is a name only if something declares it.
        let mut actions: Vec<&Node> = Vec::new();
        if let Some(m) = root.get("actions") {
            actions.extend(m.value.members().iter().map(|a| &a.value));
        }
        for template in root
            .get("contract_templates")
            .iter()
            .flat_map(|m| m.value.members())
        {
            if let Some(fields) = template.value.get("fields") {
                self.names
                    .extend(fields.value.members().iter().map(|f| f.key.clone()));
            }
            if let Some(m) = template.value.get("actions") {
                actions.extend(m.value.members().iter().map(|a| &a.value));
            }
        }
        let utxo_types: Vec<&Node> = root
            .get("utxo_types")
            .iter()
            .flat_map(|m| m.value.members())
            .map(|entry| &entry.value)
            .collect();
        for owner in actions.iter().chain(&utxo_types) {
            if let Some(params) = owner.get("params") {
                self.names
                    .extend(params.value.members().iter().map(|p| p.key.clone()));
            }
        }

        for ut in utxo_types {
            self.utxo_type(ut);
        }
        for template in root
            .get("contract_templates")
            .iter()
            .flat_map(|m| m.value.members())
        {
            for field in template
                .value
                .get("fields")
                .iter()
                .flat_map(|m| m.value.members())
            {
                self.member(&field.value, "default", Holds::Text);
            }
        }
        for action in actions {
            self.action(action);
        }
    }

    fn utxo_type(&mut self, ut: &Node) {
        self.member(ut, "liquid.asset", Holds::Text);
        for param in ut.get("params").iter().flat_map(|m| m.value.members()) {
            self.member(&param.value, "default", Holds::Text);
        }
        if let Some(script) = ut.get("simplicityhl.script") {
            self.members_of(&script.value, "compile_params", Holds::Argument);
            self.leaves(&script.value);
        }
    }

    /// `extra_leaves[].payload[]`: a string there is hex; an object carries a `value`.
    fn leaves(&mut self, owner: &Node) {
        for leaf in owner
            .get("extra_leaves")
            .iter()
            .flat_map(|m| m.value.items())
        {
            for item in leaf.get("payload").iter().flat_map(|m| m.value.items()) {
                self.member(item, "value", Holds::Argument);
            }
        }
    }

    fn action(&mut self, action: &Node) {
        self.inputs = action
            .get("inputs")
            .iter()
            .flat_map(|m| m.value.items())
            .filter_map(|input| input.get("id").and_then(|id| self.str_of(&id.value)))
            .collect();

        for param in action.get("params").iter().flat_map(|m| m.value.members()) {
            self.member(&param.value, "default", Holds::Text);
            if let Some(compute) = param.value.get("compute") {
                self.compute(&compute.value);
            }
        }
        for input in action.get("inputs").iter().flat_map(|m| m.value.items()) {
            self.input(input);
        }
        for output in action.get("outputs").iter().flat_map(|m| m.value.items()) {
            self.output(output);
        }
        if let Some(lock_time) = action.get("lock_time") {
            self.member(&lock_time.value, "height", Holds::Integer);
            self.member(&lock_time.value, "time", Holds::Integer);
        }
        if let Some(fields) = action
            .get("create_instance")
            .and_then(|c| c.value.get("fields"))
        {
            for field in fields.value.members() {
                self.compute(&field.value);
            }
        }
        for hook in ["on_pre_broadcast", "on_post_broadcast"] {
            if let Some(hook) = action.get(hook) {
                self.hook(&hook.value);
            }
        }
        self.inputs.clear();
    }

    fn hook(&mut self, hook: &Node) {
        for entry in hook.get("set").iter().flat_map(|m| m.value.members()) {
            self.compute(&entry.value);
        }
    }

    /// A compute spec. As a string it is an expression. `{ "expr": ... }` says so with
    /// its key and takes no braces.
    fn compute(&mut self, spec: &Node) {
        if !spec.is_object() {
            return self.value(spec, Holds::Computed);
        }
        self.member(spec, "script_hash", Holds::Text);
        for form in ["simplicityhl.tapleaf", "simplicityhl.simf_fn"] {
            let Some(body) = spec.get(form) else { continue };
            self.member(&body.value, "input", Holds::Text);
            self.leaves(&body.value);
            // A tapleaf's `params` holds values; a simf_fn's `compile_params` lists names.
            for param in body
                .value
                .get("params")
                .iter()
                .flat_map(|m| m.value.members())
            {
                self.member(&param.value, "value", Holds::Argument);
            }
        }
    }

    fn amount(&mut self, owner: &Node) {
        let Some(amount) = owner.get("amount_sat") else {
            return;
        };
        self.value(&amount.value, Holds::Integer);
        self.member(&amount.value, "min_amount", Holds::Integer);
        self.member(&amount.value, "value", Holds::Integer);
    }

    fn blinding(&mut self, owner: &Node) {
        if let Some(blinding) = owner.get("liquid.blinding") {
            self.member(&blinding.value, "asset_bf", Holds::Scalar);
            self.member(&blinding.value, "value_bf", Holds::Scalar);
        }
    }

    /// A `destination` or `utxo_source` that names a `utxo_types` entry.
    fn site(&mut self, site: &Node) {
        self.members_of(site, "args", Holds::Argument);
        self.members_of(site, "simplicityhl.compile_params", Holds::Argument);
    }

    /// An OP_RETURN `data`, which a rangeproof message's `data` is written like.
    fn data(&mut self, data: &Node) {
        self.value(data, Holds::Bytes);
        for part in data.get("parts").iter().flat_map(|m| m.value.items()) {
            self.member(part, "value", Holds::Text);
        }
    }

    fn input(&mut self, input: &Node) {
        self.amount(input);
        self.member(input, "liquid.asset", Holds::Text);
        self.member(input, "from_address", Holds::Text);
        self.blinding(input);
        if let Some(sequence) = input.get("sequence") {
            self.value(&sequence.value, Holds::Integer);
            self.member(&sequence.value, "relative_blocks", Holds::Integer);
            self.member(&sequence.value, "relative_seconds", Holds::Integer);
        }
        for key in ["issuance.new", "issuance.reissue"] {
            for entry in input.get(key).iter().flat_map(|m| m.value.members()) {
                let holds = if entry.key.ends_with("_sat") {
                    Holds::Integer
                } else {
                    Holds::Text
                };
                self.value(&entry.value, holds);
            }
        }
        if let Some(source) = input.get("utxo_source") {
            self.site(&source.value);
        }
        for witness in input
            .get("simplicityhl.witnesses")
            .iter()
            .flat_map(|m| m.value.members())
        {
            if let Some(source) = witness.value.get("source") {
                self.member(&source.value, "key", Holds::Text);
            }
            if let Some(value) = witness.value.get("value") {
                self.template(&value.value);
            }
        }
        if let Some(hook) = input.get("on_resolved") {
            self.hook(&hook.value);
        }
    }

    fn output(&mut self, output: &Node) {
        self.amount(output);
        self.member(output, "liquid.asset", Holds::Text);
        self.blinding(output);
        if let Some(destination) = output.get("destination") {
            // `"wallet"` and `"change"` are words of the format, and stay as they are
            // even where a param shares the name.
            let word = self.str_of(&destination.value);
            if !matches!(word.as_deref(), Some("wallet" | "change")) {
                self.value(&destination.value, Holds::Text);
            }
            self.member(&destination.value, "script_hash", Holds::Text);
            self.site(&destination.value);
        }
        if let Some(data) = output.get("data") {
            self.data(&data.value);
        }
        if let Some(embed) = output.get("embed.rangeproof") {
            self.member(&embed.value, "message", Holds::Text);
            if let Some(data) = embed.value.get("data") {
                self.data(&data.value);
            }
            if let Some(event) = embed.value.get("nostr.event") {
                self.member(&event.value, "content", Holds::Text);
                self.member(&event.value, "sign_with", Holds::Text);
                self.member(&event.value, "created_at", Holds::Integer);
                for tag in event.value.get("tags").iter().flat_map(|m| m.value.items()) {
                    for item in tag.items() {
                        self.value(item, Holds::Text);
                    }
                }
            }
        }
    }
}

/// Put every expression in a format `0.4.0` manifest in braces, returning the new text
/// and how many strings changed. See [`Braces`].
///
/// A string that is already in braces is left alone, so this can be run again.
pub fn add_braces(text: &str) -> Result<(String, usize)> {
    serde_json::from_str::<serde_json::Value>(text).context("manifest is not valid JSON")?;
    let mut reader = Reader { text, i: 0 };
    let root = reader.value()?;
    let mut braces = Braces {
        text,
        edits: Vec::new(),
        names: BTreeSet::new(),
        inputs: BTreeSet::new(),
        count: 0,
    };
    braces.root(&root);
    // Back to front, so earlier positions stay valid.
    braces.edits.sort_by_key(|edit| std::cmp::Reverse(edit.0));
    let mut out = text.to_string();
    for (at, with) in braces.edits {
        out.insert_str(at, with);
    }
    Ok((out, braces.count))
}

/// Rewrite a format `0.3` manifest's text as format `0.4.0`, leaving everything the
/// rewrite does not touch exactly as it was.
///
/// The result is parsed before it is returned, so a migration that leaves an invalid
/// manifest is an error here and not a surprise later.
pub fn migrate_text(text: &str) -> Result<Migrated> {
    let value: serde_json::Value =
        serde_json::from_str(text).context("manifest is not valid JSON")?;
    let version = value
        .get("manifest_version")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("manifest has no manifest_version"))?;
    if version.starts_with("0.4.") {
        bail!("this manifest is already format {version}");
    }
    if !version.starts_with("0.3.") {
        bail!("only format 0.3 manifests can be migrated; this one is {version}");
    }
    // Elements was the default before `chain` existed, and still is.
    let bitcoin = value.get("chain").and_then(|c| c.as_str()) == Some("bitcoin");

    let mut reader = Reader { text, i: 0 };
    let root = reader.value()?;
    if !root.is_object() {
        bail!("a manifest is a JSON object");
    }

    let mut rw = Rewrite {
        text,
        edits: Vec::new(),
        changes: BTreeSet::new(),
        uses: BTreeSet::new(),
        bitcoin,
    };
    rw.descriptions(&root);
    rw.root(&root)?;
    rw.requires(&root)?;

    // A rewrite of a whole value supersedes any edit made inside it.
    let mut edits = rw.edits;
    let covered: Vec<(usize, usize)> = edits
        .iter()
        .filter(|(s, e, _)| e > s)
        .map(|(s, e, _)| (*s, *e))
        .collect();
    edits.retain(|(s, e, _)| {
        !covered
            .iter()
            .any(|(cs, ce)| (cs, ce) != (s, e) && cs <= s && e <= ce && (ce - cs) > (e - s))
    });
    // Applied back to front so earlier positions stay valid. Where two edits start at one
    // position, the insertion goes in after the replacement that follows it.
    edits.sort_by(|a, b| b.0.cmp(&a.0).then((b.1 - b.0).cmp(&(a.1 - a.0))));
    let mut out = text.to_string();
    for (s, e, with) in edits {
        out.replace_range(s..e, &with);
    }

    // With its keys renamed, the manifest's expressions are put in braces.
    let (out, braced) = add_braces(&out)?;
    let mut changes: Vec<String> = rw.changes.into_iter().collect();
    if braced > 0 {
        changes.push(format!(
            "{braced} expression(s) put in braces: \"params.x\" -> \"{{params.x}}\""
        ));
    }

    crate::manifest::Manifest::from_json_str(&out)
        .map_err(|e| anyhow!("migrating left a manifest that does not parse: {e}"))?;
    Ok(Migrated { text: out, changes })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn migrated(text: &str) -> String {
        migrate_text(text).expect("migrates").text
    }

    // The inputs here are format 0.3 on purpose. They are assembled from these pieces so
    // that a search-and-replace over this crate's 0.4 test manifests cannot rewrite them.
    const V03: &str = "0.3.1";

    fn old(body: &str) -> String {
        format!(r#"{{ "manifest_version": "{V03}", "protocol": "p",{body} }}"#)
    }

    #[test]
    fn a_liquid_manifest_gets_its_prefixes_and_keeps_its_layout() {
        let old = [
            "{",
            "  \"manifest_version\": \"0.3.1\",",
            "  \"protocol\": \"send\",",
            "  \"description\": \"Send a token.\",",
            "  \"actions\": {",
            "    \"Send\": {",
            "      \"$comment\": \"kept as written\",",
            "      \"allow_change\": \"lbtc_only\",",
            "      \"params\": {",
            "        \"token\": { \"type\": \"liquid.asset_id\", \"description\": \"Which asset.\" }",
            "      },",
            "      \"inputs\": [",
            "        { \"id\": \"funding\", \"utxo_source\": \"wallet\", \"asset\": \"params.token\" }",
            "      ],",
            "      \"outputs\": [",
            "        { \"id\": \"pay\", \"destination\": \"wallet\", \"asset\": \"params.token\",",
            "          \"amount_sat\": \"1\", \"confidential\": false },",
            "        { \"id\": \"fee\", \"destination\": { \"type\": \"fee\" }, \"asset\": \"lbtc\" }",
            "      ]",
            "    }",
            "  }",
            "}",
        ]
        .join("\n");
        let new = [
            "{",
            "  \"manifest_version\": \"0.4.0\",",
            "  \"protocol\": \"send\",",
            "  \"requires\": [\"liquid\"],",
            "  \"$description\": \"Send a token.\",",
            "  \"actions\": {",
            "    \"Send\": {",
            "      \"$comment\": \"kept as written\",",
            "      \"allow_change\": true,",
            "      \"params\": {",
            "        \"token\": { \"type\": \"liquid.asset_id\", \"$description\": \"Which asset.\" }",
            "      },",
            "      \"inputs\": [",
            "        { \"id\": \"funding\", \"utxo_source\": \"wallet\", \"liquid.asset\": \"{params.token}\" }",
            "      ],",
            "      \"outputs\": [",
            "        { \"id\": \"pay\", \"destination\": \"wallet\", \"liquid.asset\": \"{params.token}\",",
            "          \"amount_sat\": \"1\", \"liquid.confidential\": false },",
            "        { \"id\": \"fee\", \"destination\": { \"liquid.fee\": {} }, \"liquid.asset\": \"lbtc\" }",
            "      ]",
            "    }",
            "  }",
            "}",
        ]
        .join("\n");
        assert_eq!(migrated(&old), new);
    }

    #[test]
    fn a_bitcoin_manifest_loses_its_lbtc() {
        let lbtc = "lbtc";
        let old = old(&format!(
            r#" "chain": "bitcoin", "requires": [],
  "actions": {{ "Pay": {{ "allow_change": "{lbtc}_only",
    "inputs": [ {{ "id": "in", "utxo_source": "wallet", "{a}": "{lbtc}" }} ],
    "outputs": [ {{ "id": "out", "amount_sat": "1", "{a}": "{lbtc}", "destination": "wallet" }} ] }} }}"#,
            a = "asset"
        ));
        let new = migrated(&old);
        assert!(!new.contains("lbtc"), "{new}");
        assert!(!new.contains("liquid"), "{new}");
        assert!(new.contains(r#""requires": []"#), "{new}");
        assert!(new.contains(r#""allow_change": true"#), "{new}");
    }

    #[test]
    fn simplicity_fields_move_to_simplicityhl() {
        let old = old(&format!(
            r#" "requires": ["{simp}"],
  "{programs}": {{ "leaf": {{ "source": "./leaf.simf" }} }},
  "{hl}": {{ "version": "0.7.1" }},
  "utxo_types": {{ "vault": {{ "{d}": "d",
    "{script}": {{ "type": "{simp}", "source": "./p2pk.simf" }} }} }},
  "actions": {{ "Spend": {{
    "params": {{
      "H": {{ "type": "bytes32", "compute": {{ "type": "tapleaf", "program": "leaf" }} }},
      "K": {{ "type": "pubkey", "compute": {{ "type": "wallet", "wallet": "key" }} }},
      "E": {{ "type": "u64", "compute": {{ "type": "expr", "expr": "1 + 1" }} }},
      "S": {{ "type": "bytes32", "compute": {{ "lang": "script_hash", "address": "params.a" }} }}
    }},
    "inputs": [ {{ "id": "in",
      "utxo_source": {{ "utxo_type": "vault", "compile_params": {{ "X": "params.H" }} }},
      "{witnesses}": {{ "SIG": "unused" }} }} ] }} }}"#,
            simp = "simplicity",
            programs = "programs",
            hl = "simplicity_hl",
            d = "description",
            script = "script",
            witnesses = "witnesses",
        ));
        let new = migrated(&old);
        for want in [
            r#""requires": ["simplicityhl"]"#,
            r#""simplicityhl.programs": {"#,
            r#""simplicityhl.compiler": {"#,
            r#""simplicityhl.script": { "source": "./p2pk.simf" }"#,
            r#""compute": { "simplicityhl.tapleaf": { "program": "leaf" } }"#,
            r#""compute": { "wallet": "key" }"#,
            r#""compute": { "expr": "1 + 1" }"#,
            r#""compute": { "script_hash": "{params.a}" }"#,
            r#""simplicityhl.compile_params": { "X": "{params.H}" }"#,
            r#""simplicityhl.witnesses": { "SIG": "unused" }"#,
            r#""$description": "d""#,
        ] {
            assert!(new.contains(want), "missing {want} in:\n{new}");
        }
    }

    #[test]
    fn issuance_and_embeds_are_rewritten_and_each_extension_is_listed() {
        let old = old(&format!(
            r#" "requires": ["embed", "{nostr}"],
  "actions": {{ "A": {{ "allow_change": "{any}",
    "inputs": [ {{ "id": "in", "utxo_source": "wallet",
      "{issuance}": {{ "kind": "new", "asset_amount_sat": "1", "inflation_amount_sat": "0" }} }} ],
    "outputs": [ {{ "id": "o", "destination": "wallet", "amount_sat": "1",
      "{embed}": {{ "{nostr}": {{ "content": "hi" }} }} }} ] }} }}"#,
            nostr = "nostr",
            any = "any",
            issuance = "issuance",
            embed = "rangeproof_embed",
        ));
        let new = migrated(&old);
        for want in [
            // What was listed stays, and each extension the fields use is added by name:
            // `nostr` does not stand for `embed`, nor `issuance` for `liquid`.
            r#""requires": ["embed", "nostr", "issuance", "liquid"]"#,
            r#""allow_change": true, "liquid.allow_change_assets": "any""#,
            r#""issuance.new": { "asset_amount_sat": "1", "inflation_amount_sat": "0" }"#,
            r#""embed.rangeproof": { "nostr.event": { "content": "hi" } }"#,
        ] {
            assert!(new.contains(want), "missing {want} in:\n{new}");
        }
    }

    /// Format 0.3 computed a string according to its field and what it looked like.
    /// Format 0.4.0 computes one only when it is in braces, so each of those strings gets
    /// them, as it was written, and nothing else does.
    #[test]
    fn every_expression_is_put_in_braces_and_nothing_else_is() {
        let old = old(r#" "requires": ["simplicity"],
  "utxo_types": { "vault": { "params": { "KEY": { "type": "pubkey" } },
    "script": { "type": "simplicity", "source": "./v.simf",
                "compile_params": { "PUB_KEY": "KEY", "COUNT": "1", "FLAG": "true",
                                    "OWNER": "OWNER_KEY", "TAG": "beef" } } } },
  "actions": { "Spend": {
    "intent": "Send {params.amount} to {params.dest}",
    "params": { "dest": { "type": "string" },
                "key": { "type": "pubkey" },
                "amount": { "type": "u64", "default": "1000" },
                "twice": { "type": "u64", "compute": "amount * 2" },
                "thrice": { "type": "u64", "compute": { "type": "expr", "expr": "amount * 3" } } },
    "inputs": [ { "id": "vault_in", "asset": "lbtc",
      "utxo_source": { "utxo_type": "vault", "args": { "KEY": "params.key" } },
      "amount_sat": { "min_amount": "amount" },
      "sequence": { "relative_blocks": "144" },
      "witnesses": { "PATH": { "type": "simplicityhl", "value": "Left((params.amount, 7))" },
                     "SIG": { "type": "Signature", "sig_type": "sig_hash_all",
                              "source": { "key": "params.key" } } } } ],
    "outputs": [
      { "id": "pay", "asset": "vault_in.asset", "destination": "dest",
        "amount_sat": "vault_in.amount_sat - fee" },
      { "id": "note", "asset": "lbtc", "destination": { "type": "op_return" }, "amount_sat": 0,
        "data": { "parts": [ { "type": "bytes", "value": "0xbeef" },
                             { "type": "u64", "value": "$params.amount" } ] } },
      { "id": "rest", "asset": "lbtc", "destination": "wallet", "amount_sat": "1000" } ] } }"#);
        let new = migrated(&old);
        for want in [
            // A bare word that names a param, and words that are values. A program's
            // argument may also name a field that only an instance file has.
            r#""compile_params": { "PUB_KEY": "{KEY}", "COUNT": "1", "FLAG": "true","#,
            r#""OWNER": "{OWNER_KEY}", "TAG": "beef" }"#,
            // A template already says where its expressions are.
            r#""intent": "Send {params.amount} to {params.dest}""#,
            r#""default": "1000""#,
            r#""compute": "{amount * 2}""#,
            // The key says it, so no braces.
            r#""compute": { "expr": "amount * 3" }"#,
            r#""liquid.asset": "lbtc""#,
            r#""args": { "KEY": "{params.key}" }"#,
            r#""amount_sat": { "min_amount": "{amount}" }"#,
            r#""sequence": { "relative_blocks": "144" }"#,
            // A witness value is a template: the name gets braces where it stands.
            r#""value": "Left(({params.amount}, 7))""#,
            r#""source": { "key": "{params.key}" }"#,
            // An input's field, written without `inputs.`.
            r#""liquid.asset": "{vault_in.asset}", "destination": "{dest}""#,
            r#""amount_sat": "{vault_in.amount_sat - fee}""#,
            r#"{ "type": "bytes", "value": "0xbeef" }"#,
            r#"{ "type": "u64", "value": "{$params.amount}" }"#,
            r#""destination": "wallet", "amount_sat": "1000""#,
        ] {
            assert!(new.contains(want), "missing {want} in:\n{new}");
        }
        // Run again on its own output, the pass finds nothing to do.
        assert_eq!(add_braces(&new).unwrap(), (new.clone(), 0));
    }

    #[test]
    fn a_param_named_description_is_not_an_annotation() {
        let old = old(&format!(
            r#" "actions": {{ "A": {{ "params": {{ "{d}": {{ "type": "string" }} }} }} }}"#,
            d = "description"
        ));
        let new = migrated(&old);
        assert!(
            new.contains(r#""description": { "type": "string" }"#),
            "{new}"
        );
    }

    #[test]
    fn only_a_0_3_manifest_is_migrated() {
        let done = r#"{ "manifest_version": "0.4.0", "protocol": "p" }"#;
        assert!(migrate_text(done)
            .unwrap_err()
            .to_string()
            .contains("already"));
        let older = format!(
            r#"{{ "manifest_version": "{}", "protocol": "p" }}"#,
            "0.2.0"
        );
        assert!(migrate_text(&older)
            .unwrap_err()
            .to_string()
            .contains("0.3"));
    }
}
