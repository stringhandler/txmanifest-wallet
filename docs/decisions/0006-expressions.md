# 0006: Expressions are a small profile of CEL, in the core

- **Status:** accepted. The engine reads the braces of point 8, but has not been switched
  to the profile inside them.
- **Date:** 2026-12-14
- **Revised:** 2026-12-15. Points 7 and 8: an expression in a string is written in braces.

## Context

A manifest computes most of its values: `{inputs.funding.amount_sat - fee}`. The language
for this was called SWEL and was never specified. Three things followed from that.

- **An implementer could miss it.** The schema typed every such field as a string, there
  was no document to read, and nothing tested it from outside.
- **A Rust library was the standard.** The engine pasted values into the expression's
  text and handed the result to the `evalexpr` crate. Arithmetic was signed 64-bit, every
  function and operator that crate has was accidentally part of the format, and a value
  pasted in as text could change the structure of the expression around it.
- **Whether a string was computed was guessed from its shape**, and in places an
  unresolved name silently became a literal.

Across this repository's examples and fixtures, computed values are 209 single names, 44
integer literals and 10 arithmetic expressions. The arithmetic uses `+`, `-`, `*` and `/`
and nothing else.

## Decision

1. **Expressions are part of the core**, and are specified in
   [`docs/expressions.md`](../expressions.md). No wallet can lack them, since core fields
   are written in them, so they are not an extension.

2. **The language is a profile of CEL.** Every expression it accepts is valid CEL and
   gives the same result in a full CEL implementation. A wallet may write the evaluator
   from the profile or build on a CEL library. No existing language fitted as it stands:
   CEL is far larger than a wallet should have to match, JSONLogic computes in doubles,
   and JSONPath and its relatives have no arithmetic.

3. **The profile is as small as the manifests allow.** Unsigned 64-bit integers written
   `10000u`, the operators `+ - * /`, parentheses, and four kinds of name. Anything that
   two implementations could do differently is left out: signed numbers, decimals,
   strings, functions.

4. **Unsigned only.** With no negative numbers, the question of how division rounds a
   negative operand, which CEL does not answer, cannot arise. The cost is the `u` suffix
   CEL requires on an unsigned literal.

5. **Anything out of range is an error, at every step.** No wrapping, no wider
   intermediate values. It can refuse an expression whose final answer would have fit,
   and it fails loudly when it does; the author reorders the expression.

6. **A name has one spelling.** `fee`, `params.<name>`, `instance.<name>`,
   `inputs.<id>.<field>`. The bare forms (`amount`, `funding.amount_sat`), the `$`
   sigil and the `compile_params.` alias are gone.

7. **A computed value has four forms**: a string in braces, `{ "expr": ... }`,
   `{ "literal": ... }`, and `{ "<extension>.<form>": ... }`. `"{X}"` is short for
   `{ "expr": "X" }`. The last form is how another expression language would arrive. It
   is a prefixed key, so by [decision 0002](0002-extensions.md) a manifest using it lists
   the extension and a wallet without it refuses the manifest.

8. **A string is an expression only in braces.** `"{params.dest}"` is an expression and
   `"params.dest"` is text, in every field.
   - The braces go around the whole string. A brace anywhere else is an error, and text
     that needs one is written `{ "literal": ... }`.
   - A wallet never decides by what a string looks like, or by what its field holds. A
     tool can find every expression in a manifest without knowing its fields.
   - An action's `intent` already wrote its names this way. It is a template: text with
     expressions set into it, each in its own braces. An extension may say a field of
     its own is one.

   The first draft of this decision had no braces. In a field holding an integer, any
   string that was not digits was an expression; in a field holding text, a string was
   one if it began with a name's root. A misspelt root (`param.dest`) was then silently
   text, which is the fault this decision set out to remove, and the same name was
   written two ways, bare in a value and in braces in an `intent`.

9. **Conformance is by test vectors.**
   [`txmanifest_expr/vectors.json`](../../txmanifest_expr/vectors.json) gives an
   expression and its required result for each case, with errors named by category.

10. **The reference implementation is its own crate**, `txmanifest-expr`, with no
    dependencies, so that a wallet in Rust or through WebAssembly can use it directly.

11. **More operations are an extension, as more of CEL.** `pow()` and `concat()` leave
    the core. Nothing in this repository uses them. The name SWEL is retired.

## Consequences

- **Every expression gains braces.** `"params.dest"` becomes `"{params.dest}"`. The
  reference wallet requires them and `migrate` adds them. This rides on format `0.4.0`,
  which is unreleased.
- **Every manifest with arithmetic or a bare name is rewritten again** when the engine
  is switched. `10000` becomes `10000u`, `funding.amount_sat` becomes
  `inputs.funding.amount_sat`, `$params.X` becomes `params.X`. Each is a fixed rewrite
  that `migrate` will make.
- **A name written without braces is text.** Nothing refuses `"params.dest"` as a
  destination until it fails to be an address. The reference wallet's `validate` warns
  about one.
- **Text with a brace in it needs `{ "literal": ... }`.** That is the only way to write
  it.
- **`amount * rate / 10000u` fails where `amount * rate` exceeds 64 bits**, even when
  the result would fit. An author who needs the range divides first.
- **The schema gains a `Value` type**, so a field that holds an expression is never
  described as a plain string.
- **`amount_sat`'s `{ "value": ..., "description": ... }` form goes.** It becomes
  `{ "expr": ... }` with a `$description` beside it.
- **`evalexpr` leaves the dependency tree** once the engine is switched.

## Left open

1. **Whether an extension's input fields are prefixed**: `inputs.<id>.issuance_entropy`
   or `inputs.<id>.issuance.entropy`. The grammar allows exactly two names after
   `inputs`, so a prefixed field would need it to allow three.
2. **How a parameter's `type` maps to integer or text** for types an extension adds.
