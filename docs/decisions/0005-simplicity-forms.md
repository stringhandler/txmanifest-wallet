# 0005: One extension for Simplicity itself, and one for each way of naming a program

- **Status:** accepted
- **Date:** 2026-12-04

## Context

A manifest can name a Simplicity program in three ways, and they ask very different
things of a wallet:

| | SimplicityHL source | SOF object | Raw Simplicity |
|---|---|---|---|
| A wallet needs | a compiler | a linker and a value encoder | only the Simplicity runtime |
| Parameters | yes, compiled in as constants | yes, linked in by name | none: one program, one address |
| Witnesses | named, typed in the manifest | named, typed by the object | bits, with no names or types |
| Identity | source hash and compiler version ([decision 0001](0001-program-pinning.md)) | object id and file hash | the program's commitment, which needs no pin |
| Readable on a signing screen | yes | yes, once objects carry declarations | no |
| Depends on | a language that is still changing | a draft format | consensus rules, already fixed |

Until now one capability, `simplicity`, meant "compiles SimplicityHL", which is the form
the reference wallet implements. A wallet that could link objects but carried no
compiler had no way to say so.

The form is also part of the contract. The same source gives a different commitment, and
so a different address, when its parameters are compiled in than when they are linked
into its object. The three forms are not three spellings of one thing.

An extension can become `final` only when what it depends on is stable
([decision 0002](0002-extensions.md), point 9). That differs per form, which is a second
reason to keep them apart.

## Decision

1. **`simplicity` is what a Simplicity covenant is on chain,** and nothing about how the
   program is written: the taproot leaf, the witness stack, padding, which jets apply on
   which chain, and what a wallet must check before it trusts a Bitcoin node to run
   Simplicity. It adds no fields yet. The other two depend on it.

2. **`simplicityhl` names a program by its SimplicityHL source.** It carries everything
   the old `simplicity` capability did, including program pinning and the `simf_fn`
   compute, which has no equivalent in the other forms.

3. **`sof` names a program by a compiled SOF object.** It is specified as a draft and not
   implemented by the reference wallet, because the object format is itself a draft.

4. **A `utxo_types` entry names its program one way.** It has at most one of
   `simplicityhl.script` and `sof.object`. The key says which form it is, so the `type`
   that `script` used to carry is gone.

5. **`simplicityhl` is a form a wallet may run, not only a development form.** A manifest
   that must derive the same addresses as another implementation compiling SimplicityHL
   directly has no other way to do it.

## Consequences

- **A wallet with no compiler can say what it does**: `simplicity` and `sof`, without
  `simplicityhl`.
- **Existing covenant manifests list `simplicityhl`** where they listed `simplicity`.
- **Moving a manifest from source to objects makes a new contract.** Instances created
  under one form are spent under it.
- **`simplicity` can become `final` before the other two.**

## Left open

1. **A raw form.** `simplicity` could add a field that names a program by its encoded
   bytes, with witnesses as bits. It would be final today and would suit a fixed program
   from another toolchain. It has no parameters and nothing a signing screen can show,
   and a raw program with parameter values added is an object without the names.
2. **Whether `simplicityhl` should depend on `sof`.** Compiling a source to an object and
   then linking it gives one address path for development and for the compiled manifest.
   Today's form compiles parameters in, so for now it depends only on `simplicity`.
3. **`simf_fn` without a compiler.** It needs an object that returns a value, which SOF
   doesn't have yet.
