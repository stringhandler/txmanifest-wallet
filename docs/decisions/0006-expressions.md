# 0006: Expressions are a small profile of CEL, in the core

- **Status:** accepted. The engine has not been switched to it yet.
- **Date:** 2026-12-14

## Context

A manifest computes most of its values: `inputs.funding.amount_sat - fee`. The language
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

7. **A computed value has four forms**: a string, `{ "expr": ... }`,
   `{ "literal": ... }`, and `{ "<extension>.<form>": ... }`. The last is how another
   expression language would arrive. It is a prefixed key, so by
   [decision 0002](0002-extensions.md) a manifest using it lists the extension and a
   wallet without it refuses the manifest.

8. **A string is an expression by a fixed rule**, not by guessing. In a field that holds
   an integer, every string that is not digits is one. In a field that holds text, a
   string is one only if it starts with a name's root, and then it must resolve.

9. **Conformance is by test vectors.**
   [`txmanifest_expr/vectors.json`](../../txmanifest_expr/vectors.json) gives an
   expression and its required result for each case, with errors named by category.

10. **The reference implementation is its own crate**, `txmanifest-expr`, with no
    dependencies, so that a wallet in Rust or through WebAssembly can use it directly.

11. **More operations are an extension, as more of CEL.** `pow()` and `concat()` leave
    the core. Nothing in this repository uses them. The name SWEL is retired.

## Consequences

- **Every manifest with arithmetic or a bare name is rewritten.** `10000` becomes
  `10000u`, `funding.amount_sat` becomes `inputs.funding.amount_sat`, `$params.X`
  becomes `params.X`. This rides on format `0.4.0`, which is unreleased. Each is a fixed
  rewrite that `migrate` will make.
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
