//! Expressions in transaction manifests.
//!
//! A manifest computes some of its values: `inputs.funding.amount_sat - fee`. The language
//! those are written in is specified in `docs/expressions.md`. It is a small **profile of
//! CEL** (the Common Expression Language): every expression this crate accepts is a valid
//! CEL expression, and gives the same result in a full CEL implementation.
//!
//! The profile is deliberately tiny, because a wallet in any language has to implement it
//! and get the same answer:
//!
//! - one numeric type, the unsigned 64-bit integer, with literals written `10000u`;
//! - `+ - * /` and parentheses, with the usual precedence, evaluated left to right;
//! - names: `params.<name>`, `instance.<name>`, `inputs.<id>.<field>` and `fee`;
//! - nothing else. No signed numbers, no decimals, no strings, no functions.
//!
//! A manifest writes an expression as a string in braces, `"{params.amount - fee}"`, and
//! a string with no brace in it is literal text. [`written`] reads a string that way.
//!
//! Every way an evaluation can fail is an error, never a wrapped or rounded value:
//! a result outside `0..=u64::MAX` at any step, division by zero, a name that does not
//! resolve, and arithmetic on a value that is not an integer.
//!
//! ```
//! use txmanifest_expr::{evaluate, Scope, Value};
//!
//! struct Run;
//! impl Scope for Run {
//!     fn param(&self, name: &str) -> Option<Value> {
//!         (name == "amount").then_some(Value::Uint(150_000))
//!     }
//!     fn instance(&self, _: &str) -> Option<Value> { None }
//!     fn input(&self, _: &str, _: &str) -> Option<Value> { None }
//!     fn fee(&self) -> Option<u64> { Some(300) }
//! }
//!
//! assert_eq!(evaluate("params.amount - fee", &Run), Ok(Value::Uint(149_700)));
//! assert_eq!(evaluate("params.amount * 3u / 2u", &Run), Ok(Value::Uint(225_000)));
//! assert!(evaluate("fee - params.amount", &Run).is_err());
//! ```
//!
//! This crate has no dependencies, so it builds anywhere Rust does, including
//! `wasm32-unknown-unknown`. `vectors.json` beside it holds the test cases every
//! implementation of the profile is held to.

use std::fmt;

/// What an expression evaluates to.
///
/// Arithmetic is on [`Value::Uint`] only. A [`Value::Text`] can only be the whole result:
/// an expression that is a single name, such as `params.dest`, gives whatever that name
/// holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// An unsigned 64-bit integer. CEL's `uint`.
    Uint(u64),
    /// Anything else a name can hold: an address, an asset id, a key. CEL's `string`.
    Text(String),
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Uint(n) => write!(f, "{n}"),
            Value::Text(s) => f.write_str(s),
        }
    }
}

/// What the names in an expression resolve to.
///
/// Each method returns `None` for a name that has no value, which makes the expression
/// that mentions it an error. There is no default and no fallback to the name's own text.
pub trait Scope {
    /// `params.<name>`: a parameter of the action being run.
    fn param(&self, name: &str) -> Option<Value>;
    /// `instance.<name>`: a field of the contract instance the action runs against.
    fn instance(&self, name: &str) -> Option<Value>;
    /// `inputs.<id>.<field>`: a property of one of the action's resolved inputs.
    fn input(&self, id: &str, field: &str) -> Option<Value>;
    /// `fee`: the transaction's fee, in the chain's smallest unit.
    fn fee(&self) -> Option<u64>;
}

/// A name an expression reads.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reference {
    /// `fee`
    Fee,
    /// `params.<name>`
    Param(String),
    /// `instance.<name>`
    Instance(String),
    /// `inputs.<id>.<field>`
    Input { id: String, field: String },
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Reference::Fee => f.write_str("fee"),
            Reference::Param(n) => write!(f, "params.{n}"),
            Reference::Instance(n) => write!(f, "instance.{n}"),
            Reference::Input { id, field } => write!(f, "inputs.{id}.{field}"),
        }
    }
}

/// One of the four operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Add,
    Sub,
    Mul,
    Div,
}

impl Op {
    fn symbol(self) -> char {
        match self {
            Op::Add => '+',
            Op::Sub => '-',
            Op::Mul => '*',
            Op::Div => '/',
        }
    }
}

/// A parsed expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    /// An integer literal, `10000u`.
    Uint(u64),
    /// A name.
    Ref(Reference),
    /// `left <op> right`.
    Binary(Box<Expr>, Op, Box<Expr>),
}

/// Why an expression was refused. The variants are the categories `vectors.json` names,
/// so that implementations in other languages can be held to the same outcome without
/// being held to this crate's wording.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The text is not an expression in the profile. `at` is a byte offset.
    Syntax { at: usize, message: String },
    /// A name with no value.
    UnknownReference(Reference),
    /// Arithmetic on a value that is not an unsigned integer.
    NotAnInteger { reference: Reference, value: String },
    /// A step's result is outside `0..=u64::MAX`.
    Overflow { left: u64, op: Op, right: u64 },
    /// Division by zero.
    DivisionByZero,
}

impl Error {
    /// The category of this error, as `vectors.json` writes it.
    pub fn kind(&self) -> &'static str {
        match self {
            Error::Syntax { .. } => "syntax",
            Error::UnknownReference(_) => "unknown_reference",
            Error::NotAnInteger { .. } => "not_an_integer",
            Error::Overflow { .. } => "overflow",
            Error::DivisionByZero => "division_by_zero",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Syntax { at, message } => write!(f, "at byte {at}: {message}"),
            Error::UnknownReference(r) => write!(f, "'{r}' does not resolve to a value"),
            Error::NotAnInteger { reference, value } => write!(
                f,
                "'{reference}' is '{value}', which is not an unsigned integer, so it cannot \
                 be used in arithmetic"
            ),
            Error::Overflow { left, op, right } => write!(
                f,
                "{left} {} {right} is outside the range of an unsigned 64-bit integer",
                op.symbol()
            ),
            Error::DivisionByZero => f.write_str("division by zero"),
        }
    }
}

impl std::error::Error for Error {}

/// Names CEL does not allow after a dot. A parameter called `in` cannot be referenced, so
/// the profile refuses it where it would appear.
const KEYWORDS: [&str; 4] = ["false", "in", "null", "true"];

struct Parser<'a> {
    src: &'a str,
    at: usize,
}

impl<'a> Parser<'a> {
    fn err<T>(&self, message: impl Into<String>) -> Result<T, Error> {
        Err(Error::Syntax {
            at: self.at,
            message: message.into(),
        })
    }

    fn peek(&self) -> Option<u8> {
        self.src.as_bytes().get(self.at).copied()
    }

    /// Spaces only. CEL also allows tabs, newlines and comments between tokens; the
    /// profile does not, so that there is one way to write an expression.
    fn spaces(&mut self) {
        while self.peek() == Some(b' ') {
            self.at += 1;
        }
    }

    /// `expression = term *( ("+" / "-") term )`, left to right.
    fn expression(&mut self) -> Result<Expr, Error> {
        let mut left = self.term()?;
        loop {
            self.spaces();
            let op = match self.peek() {
                Some(b'+') => Op::Add,
                Some(b'-') => Op::Sub,
                _ => return Ok(left),
            };
            self.at += 1;
            self.spaces();
            let right = self.term()?;
            left = Expr::Binary(Box::new(left), op, Box::new(right));
        }
    }

    /// `term = factor *( ("*" / "/") factor )`, left to right.
    fn term(&mut self) -> Result<Expr, Error> {
        let mut left = self.factor()?;
        loop {
            self.spaces();
            let op = match self.peek() {
                Some(b'*') => Op::Mul,
                Some(b'/') => Op::Div,
                _ => return Ok(left),
            };
            self.at += 1;
            self.spaces();
            let right = self.factor()?;
            left = Expr::Binary(Box::new(left), op, Box::new(right));
        }
    }

    /// `factor = uint / reference / "(" expression ")"`.
    fn factor(&mut self) -> Result<Expr, Error> {
        match self.peek() {
            Some(b'(') => {
                self.at += 1;
                self.spaces();
                let inner = self.expression()?;
                self.spaces();
                if self.peek() != Some(b')') {
                    return self.err("expected ')'");
                }
                self.at += 1;
                Ok(inner)
            }
            Some(c) if c.is_ascii_digit() => self.uint(),
            Some(c) if c.is_ascii_alphabetic() || c == b'_' => self.reference().map(Expr::Ref),
            Some(b'-') => self.err(
                "there are no negative numbers: every value is an unsigned integer, and '-' \
                 only subtracts",
            ),
            Some(_) => self.err("expected a number, a name or '('"),
            None => self.err("expected a number, a name or '(', but the expression ends"),
        }
    }

    /// `uint = ( "0" / ( %x31-39 *DIGIT ) ) "u"`.
    fn uint(&mut self) -> Result<Expr, Error> {
        let start = self.at;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.at += 1;
        }
        let digits = &self.src[start..self.at];
        if digits.len() > 1 && digits.starts_with('0') {
            self.at = start;
            return self.err("a number has no leading zeros");
        }
        if self.peek() != Some(b'u') {
            return self.err(format!(
                "a number is written with a 'u' after it, as in {digits}u: every value is \
                 an unsigned integer"
            ));
        }
        let Ok(value) = digits.parse::<u64>() else {
            self.at = start;
            return self.err(format!(
                "{digits} is too large for an unsigned 64-bit integer"
            ));
        };
        self.at += 1;
        // `10u5`, `10ux`: the suffix ends the number.
        if self
            .peek()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            return self.err("unexpected character after a number");
        }
        Ok(Expr::Uint(value))
    }

    /// `name = ( ALPHA / "_" ) *( ALPHA / DIGIT / "_" )`.
    fn name(&mut self) -> Result<&'a str, Error> {
        let start = self.at;
        match self.peek() {
            Some(c) if c.is_ascii_alphabetic() || c == b'_' => self.at += 1,
            _ => return self.err("expected a name"),
        }
        while self
            .peek()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            self.at += 1;
        }
        Ok(&self.src[start..self.at])
    }

    /// A name after a dot. CEL's keywords cannot appear there.
    fn selector(&mut self) -> Result<&'a str, Error> {
        if self.peek() != Some(b'.') {
            return self.err("expected '.'");
        }
        self.at += 1;
        let start = self.at;
        let name = self.name()?;
        if KEYWORDS.contains(&name) {
            self.at = start;
            return self.err(format!("'{name}' is a reserved word and cannot be a name"));
        }
        Ok(name)
    }

    /// `reference = "fee" / ( "params" / "instance" ) "." name / "inputs" "." name "." name`.
    fn reference(&mut self) -> Result<Reference, Error> {
        let start = self.at;
        let root = self.name()?;
        let reference = match root {
            "fee" => Reference::Fee,
            "params" => Reference::Param(self.selector()?.to_string()),
            "instance" => Reference::Instance(self.selector()?.to_string()),
            "inputs" => {
                let id = self.selector()?.to_string();
                let field = self.selector()?.to_string();
                Reference::Input { id, field }
            }
            other => {
                self.at = start;
                return self.err(format!(
                    "'{other}' is not a name an expression can read; a name is fee, \
                     params.<name>, instance.<name> or inputs.<id>.<field>"
                ));
            }
        };
        if self.peek() == Some(b'.') {
            return self.err(format!("'{reference}' has no further parts"));
        }
        Ok(reference)
    }
}

/// Parse an expression.
///
/// Leading and trailing spaces are not part of an expression and are refused, so that an
/// expression has one spelling.
pub fn parse(src: &str) -> Result<Expr, Error> {
    let mut parser = Parser { src, at: 0 };
    if src.is_empty() {
        return parser.err("an expression is expected");
    }
    if !src.is_ascii() {
        let at = src.bytes().position(|b| !b.is_ascii()).unwrap_or(0);
        return Err(Error::Syntax {
            at,
            message: "an expression is ASCII".into(),
        });
    }
    if src.starts_with(' ') {
        return parser.err("an expression does not start with a space");
    }
    let expr = parser.expression()?;
    match parser.peek() {
        None if src.ends_with(' ') => {
            parser.at = src.trim_end_matches(' ').len();
            parser.err("an expression does not end with a space")
        }
        None => Ok(expr),
        Some(_) => parser.err("unexpected character"),
    }
}

impl Expr {
    /// Evaluate against `scope`.
    ///
    /// Both sides of an operator are evaluated, left then right, before the operator is
    /// applied. Any error ends the evaluation: there is nothing in the profile that
    /// absorbs one.
    pub fn eval(&self, scope: &dyn Scope) -> Result<Value, Error> {
        match self {
            Expr::Uint(n) => Ok(Value::Uint(*n)),
            Expr::Ref(reference) => lookup(reference, scope),
            Expr::Binary(left, op, right) => {
                let l = left.eval_uint(scope)?;
                let r = right.eval_uint(scope)?;
                let overflow = || Error::Overflow {
                    left: l,
                    op: *op,
                    right: r,
                };
                let result = match op {
                    Op::Add => l.checked_add(r).ok_or_else(overflow)?,
                    Op::Sub => l.checked_sub(r).ok_or_else(overflow)?,
                    Op::Mul => l.checked_mul(r).ok_or_else(overflow)?,
                    Op::Div => l.checked_div(r).ok_or(Error::DivisionByZero)?,
                };
                Ok(Value::Uint(result))
            }
        }
    }

    /// Evaluate an operand of arithmetic, which must be an integer.
    fn eval_uint(&self, scope: &dyn Scope) -> Result<u64, Error> {
        match self.eval(scope)? {
            Value::Uint(n) => Ok(n),
            Value::Text(value) => match self {
                Expr::Ref(reference) => Err(Error::NotAnInteger {
                    reference: reference.clone(),
                    value,
                }),
                // Only a name can produce text, so nothing else reaches here.
                _ => unreachable!("only a reference evaluates to text"),
            },
        }
    }

    /// Every name the expression reads, in the order they are written, with repeats.
    pub fn references(&self) -> Vec<&Reference> {
        let mut out = Vec::new();
        self.collect(&mut out);
        out
    }

    fn collect<'a>(&'a self, out: &mut Vec<&'a Reference>) {
        match self {
            Expr::Uint(_) => {}
            Expr::Ref(r) => out.push(r),
            Expr::Binary(l, _, r) => {
                l.collect(out);
                r.collect(out);
            }
        }
    }
}

fn lookup(reference: &Reference, scope: &dyn Scope) -> Result<Value, Error> {
    match reference {
        Reference::Fee => scope.fee().map(Value::Uint),
        Reference::Param(name) => scope.param(name),
        Reference::Instance(name) => scope.instance(name),
        Reference::Input { id, field } => scope.input(id, field),
    }
    .ok_or_else(|| Error::UnknownReference(reference.clone()))
}

/// Parse and evaluate an expression.
pub fn evaluate(src: &str, scope: &dyn Scope) -> Result<Value, Error> {
    parse(src)?.eval(scope)
}

/// Parse and evaluate an expression that must give an integer, such as an amount.
pub fn evaluate_uint(src: &str, scope: &dyn Scope) -> Result<u64, Error> {
    parse(src)?.eval_uint(scope)
}

/// How a string is written in a manifest field that may be computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written<'a> {
    /// `{X}`: the expression `X`, which is still to be parsed.
    Expression(&'a str),
    /// A string with no brace in it: the text itself, never evaluated.
    Literal(&'a str),
}

/// Read a string from a manifest field that may be computed.
///
/// A string that starts with `{` and ends with `}` is the expression between them, and
/// a string with no brace in it is literal text. That is the whole rule, and it is the
/// same for every field, so which strings a manifest computes can be read off its text.
///
/// A brace anywhere else is an error. `{params.dest` and `to {params.dest}` are what a
/// lost brace and a mistaken template look like, and neither is taken as text. Text that
/// needs a brace is written `{ "literal": ... }`.
///
/// ```
/// use txmanifest_expr::{written, Written};
///
/// assert_eq!(written("{params.dest}"), Ok(Written::Expression("params.dest")));
/// assert_eq!(written("params.dest"), Ok(Written::Literal("params.dest")));
/// assert!(written("{params.dest").is_err());
/// ```
pub fn written(text: &str) -> Result<Written<'_>, Error> {
    let is_brace = |c: char| c == '{' || c == '}';
    let Some(first) = text.find(is_brace) else {
        return Ok(Written::Literal(text));
    };
    let err = |at: usize, message: &str| {
        Err(Error::Syntax {
            at,
            message: message.into(),
        })
    };
    if !text.starts_with('{') {
        return err(
            first,
            "a brace is only written around a whole expression, as in `{params.x}`",
        );
    }
    let Some(inner) = text[1..].strip_suffix('}') else {
        return err(text.len(), "an expression in braces ends with `}`");
    };
    match inner.find(is_brace) {
        Some(at) => err(
            at + 1,
            "a brace is only written at the two ends of an expression",
        ),
        None => Ok(Written::Expression(inner)),
    }
}
