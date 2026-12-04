# Expressions

- **Status:** draft. The reference wallet does not evaluate this profile yet; see
  [decision 0006](decisions/0006-expressions.md).
- **Part of:** the core. Every wallet implements this.

A manifest computes some of its values:

```json
{ "id": "swept", "destination": "params.dest",
  "amount_sat": "inputs.funding.amount_sat - fee" }
```

This document specifies the language those are written in. **A wallet cannot run a
manifest without it**: nearly every amount, destination and asset in a real manifest is
an expression, and a wallet that reads one as plain text will build the wrong
transaction or none.

The language is a small **profile of [CEL](https://github.com/google/cel-spec)**, the
Common Expression Language. Every expression the profile accepts is a valid CEL
expression and gives the same result in a full CEL implementation. The profile is tiny on
purpose: two wallets must get the same answer, and everything left out is something they
could have done differently.

## What a wallet must implement

1. The grammar below, and nothing outside it.
2. Arithmetic on unsigned 64-bit integers, where anything out of range is an error.
3. The four kinds of name.
4. The rule for which strings in a manifest are expressions ("Where expressions appear").

[`txmanifest_expr/vectors.json`](../txmanifest_expr/vectors.json) holds 119 cases, each an
expression and the result it must give. An implementation that gives the stated result for
every case implements the profile. The reference implementation is the
[`txmanifest-expr`](../txmanifest_expr) crate, which has no dependencies and builds for
WebAssembly.

## Grammar

In ABNF ([RFC 5234](https://www.rfc-editor.org/rfc/rfc5234), with the case-sensitive
strings of [RFC 7405](https://www.rfc-editor.org/rfc/rfc7405)):

```abnf
expression = term   *( *SP ( "+" / "-" ) *SP term )
term       = factor *( *SP ( "*" / "/" ) *SP factor )
factor     = uint / reference / "(" *SP expression *SP ")"

uint       = ( "0" / ( %x31-39 *DIGIT ) ) %x75        ; 0u, 10000u
reference  = %s"fee"
           / ( %s"params" / %s"instance" ) "." name
           / %s"inputs" "." name "." name
name       = ( ALPHA / "_" ) *( ALPHA / DIGIT / "_" )  ; not false, in, null or true
```

- **A number ends in `u`.** `10000u`, never `10000`. In CEL a number without the suffix
  is a signed integer, which the profile does not have.
- **No leading zeros**, no hexadecimal, no digit separators, no decimal point, no exponent.
  A number larger than 18446744073709551615 is not a number.
- **Only the space character separates tokens**, and it is optional. An expression has no
  leading or trailing space. There are no tabs, line breaks or comments.
- **`-` only subtracts.** There is no unary minus and no unary plus.
- **Names are case-sensitive.** A name is ASCII letters, digits and `_`, and does not
  start with a digit. `false`, `in`, `null` and `true` are CEL keywords and cannot be a
  name, so a parameter called `in` cannot be read.

Everything else in CEL is outside the profile and is a syntax error: `%`, comparisons,
`&&`, `||`, `!`, `?:`, strings, bytes, lists, maps, indexing, functions, macros,
conversions, signed integers and doubles.

## Values

There are two kinds of value.

- **An unsigned integer**, from 0 to 18446744073709551615. CEL's `uint`. All arithmetic
  is on these.
- **Text**: an address, an asset id, a key. CEL's `string`. A name may hold text, and an
  expression that is a single name gives whatever that name holds. Text cannot be an
  operand.

## Evaluation

- **Precedence.** `*` and `/` bind tighter than `+` and `-`. Parentheses group.
- **Order.** Operators of the same precedence apply left to right: `a - b - c` is
  `(a - b) - c`, and `a * b / c` is `(a * b) / c`.
- **Division discards the remainder.** `7u / 2u` is `3u`. Because of this the order
  matters: `7u * 3u / 2u` is `10u` and `7u / 2u * 3u` is `9u`.
- **Operands are evaluated left, then right,** before the operator is applied.

Every one of the following is an error. Nothing wraps, saturates or rounds, and no
operator absorbs an error, so the first error ends the evaluation.

| Error | When |
|---|---|
| `overflow` | The result of any single `+`, `-` or `*` is below 0 or above 18446744073709551615. This is judged at each step: `3u - 5u + 10u` is an error although the total would be `8u`. Reorder it as `3u + 10u - 5u`. |
| `division_by_zero` | The right side of `/` is `0u`. |
| `unknown_reference` | A name has no value. |
| `not_an_integer` | A side of an operator is text. |
| `syntax` | The string is not in the grammar. |

## Names

| Name | Value |
|---|---|
| `fee` | The transaction's fee, in the chain's smallest unit. It is known only once the transaction is sized, so a wallet evaluates anything that reads it again after sizing. |
| `params.<name>` | A parameter of the action being run. |
| `instance.<name>` | A field of the contract instance the action runs against. |
| `inputs.<id>.<field>` | A property of one of the action's inputs, once it has been resolved to a UTXO. The core defines `amount_sat`. An extension may define more. |

A parameter or field whose manifest `type` is an unsigned integer (`u8` to `u64`) is an
integer. Every other type is text.

## Where expressions appear

A value in a manifest that may be computed is written in one of four forms.

| Form | Meaning |
|---|---|
| `"inputs.funding.amount_sat - fee"` | An expression, written directly |
| `{ "expr": "inputs.funding.amount_sat - fee" }` | An expression, stated |
| `{ "literal": "params.x is not a name" }` | Text that is never evaluated |
| `{ "<extension>.<form>": ... }` | Another language, from an extension. A wallet without that extension refuses the manifest |

Which strings are expressions depends on what the field holds:

- **A field that holds an integer**, such as `amount_sat`: a JSON number is that integer,
  a string of digits (`"1000"`) is that integer, and any other string is an expression
  that must give an integer.
- **A field that holds text**, such as `destination` or `liquid.asset`: a string is
  literal text, unless it is `fee` or starts with `params.`, `instance.` or `inputs.`. In
  that case it is an expression, and it must parse and its name must resolve. A typo in a
  name is therefore an error and never a literal.

The second rule is why `{ "literal": ... }` exists: it is the only way to write text that
begins like a name.

The JSON Schema marks every such field with the type `Value`, so that a field holding an
expression is never described as a plain string.

## Building on a CEL library

A wallet may evaluate the profile with an existing CEL implementation. It must then do
three things the library will not do for it:

1. **Refuse everything outside the grammar** before evaluating. A full CEL parser accepts
   far more than the profile, and a wallet that evaluates more than the profile accepts
   manifests that other wallets refuse.
2. **Bind integers as `uint`**, not `int`. CEL never mixes the two: `1 + 1u` fails.
3. **Require both sides of an operator to be integers.** CEL's `+` also joins two strings,
   so `params.dest + params.dest` is valid CEL and an error in the profile.

The vectors were checked against a CEL implementation (`cel-interpreter` 0.10): every case
the profile gives a value for gives the same value there, and every case that fails at
evaluation fails there too, with the one exception in point 3.

Two behaviours the CEL language definition does not state are fixed by the profile:
division by zero is an error, and unsigned subtraction below zero is an error. The second
follows from CEL's rule that arithmetic outside a type's range is an error.

## What is not here

- **More operations.** Powers, remainders, comparisons and joining bytes are not in the
  core. If they are needed they arrive as an extension, as more of CEL, behind a prefixed
  form.
- **Byte layouts.** An OP_RETURN `data` field lays out bytes with `{ "parts": [...] }`,
  which is structured and needs no expression.
