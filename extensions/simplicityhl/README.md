# `simplicityhl`

- **Status:** draft
- **Depends on:** [`simplicity`](../simplicity/README.md)

## Summary

Lets a manifest name a Simplicity program by its SimplicityHL source (a `.simf` file),
which the wallet compiles. A manifest can lock funds with such a program and spend them
again, and can compute values from one.

A wallet needs a SimplicityHL compiler to implement this. One that links compiled objects
and carries no compiler implements [`sof`](../sof/README.md) instead.

## Fields

| Where | Field | Meaning |
|---|---|---|
| a `utxo_types` entry | `simplicityhl.script` | The program that locks this type's outputs: `source` or `program`, `source_hash`, `simplicity_hl_version`, `compile_params`, `extra_leaves` |
| a `destination` or `utxo_source` naming a `utxo_types` entry | `simplicityhl.compile_params` | Values for the program's parameters at this one place |
| an input | `simplicityhl.witnesses` | The values that satisfy the program of the output being spent, one per witness the program declares |
| a param's `compute` | `simplicityhl.tapleaf` | Compile a program and use its tapleaf hash as the param's value |
| a param's `compute` | `simplicityhl.simf_fn` | Call a function in a program and use its return value |
| the manifest | `simplicityhl.programs` | A table of named programs, each `{ source, hash, simplicity_hl_version }`, which a script or compute names with `"program"` |
| the manifest | `simplicityhl.compiler` | Compiler settings for every program: `version`, `debug_symbols`, `unstable_features` |

```json
{
  "manifest_version": "0.4.0",
  "protocol": "p2pk",
  "requires": ["simplicityhl"],
  "utxo_types": {
    "vault": {
      "$description": "Coins locked to one key.",
      "simplicityhl.script": { "source": "./p2pk.simf",
                               "source_hash": "sha256:658bf994..." }
    }
  },
  "actions": {
    "Unlock": {
      "inputs": [
        { "id": "vault_in", "utxo_source": { "utxo_type": "vault" },
          "simplicityhl.witnesses": {
            "SIGNATURE": { "type": "Signature", "sig_type": "sig_hash_all",
                           "source": { "key": "{params.PUB_KEY}" } }
          } }
      ]
    }
  }
}
```

A `utxo_types` entry, and a `destination` or `utxo_source` naming one, are core. The
entry describes a covenant only when it names a program.

## Rules

- A `simplicityhl.script` gives at most one of `source` and `program`. A
  `simplicityhl.tapleaf` or `simplicityhl.simf_fn` compute gives exactly one of `simf`
  and `program`. A `program` names an entry in `simplicityhl.programs`.
- A `utxo_types` entry names its program one way. `simplicityhl.script` may not sit
  beside `sof.object`.
- A `compute` holds one alternative.
- Programs are pinned by content hash and compiler-version requirement, as
  [decision 0001](../../docs/decisions/0001-program-pinning.md) sets out. Every reference
  to one file agrees on both. A wallet refuses an unpinned manifest.
- `simplicityhl.witnesses` names every witness the input's program declares and nothing
  else. A witness the spending path doesn't use is given as `"unused"`.
- A witness's `value` is a [template](../../docs/expressions.md#templates). It is
  SimplicityHL text, and each `{...}` in it is an expression, replaced where it stands
  by its value: `"Right({instance.DEBT})"`.
- `simplicityhl.compiler.debug_symbols` changes every program's commitment and so every
  covenant address. It must match the toolchain of any protocol the manifest
  interoperates with.
- A program's parameters are compiled in as constants. The same source linked from a
  compiled object has a different commitment, so a different address.

## What the wallet must show

- Everything [`simplicity`](../simplicity/README.md) requires.
- That the manifest is unpinned, if a development tool is running one.

The pinned hash is what lets a user check they are running the program someone else
reviewed.

## What a wallet without it does

It refuses the manifest. It has no compiler, so it can't derive a covenant address or a
tapleaf hash from source. That includes the computes: working out a tapleaf hash compiles
the program just as deriving an address does.

## On chain

Nothing beyond [`simplicity`](../simplicity/README.md).

- **Language:** SimplicityHL. Compiler-version requirements use the syntax of its `simc`
  directive.

## Not yet decided

- **Whether this should depend on `sof`**, compiling a source to an object and linking
  it. See [decision 0005](../../docs/decisions/0005-simplicity-forms.md), "Left open".
- **`params` on a `utxo_types` entry and `args` where one is named.** They bind the values
  a program is built with, so they mean nothing without a program. They are in the core
  for now.

## History

- **2026-12-15:** a witness's `value` is stated to be a template. A name in one is
  written in braces, where it was found by its shape.
- **2026-12-04:** first draft. Takes over what the `simplicity` capability covered in
  format `0.3`: `script` (without its `type`), `witnesses`, `programs`, `simplicity_hl`
  (as `simplicityhl.compiler`), per-site `compile_params`, and the `tapleaf` and
  `simf_fn` computes.
