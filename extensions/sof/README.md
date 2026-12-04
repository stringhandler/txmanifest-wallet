# `sof`

- **Status:** draft. Not implemented by any wallet, and the object format it relies on
  is itself a draft.
- **Depends on:** [`simplicity`](../simplicity/README.md)

## Summary

Lets a manifest name a Simplicity program by a compiled Simplicity Object Format (SOF)
object. An object is a compiled program body together with the names and types of its
parameters and witnesses. A wallet links it with parameter values, derives the address,
fills the witnesses and prunes. It needs no compiler.

The object is a file beside the manifest, or is written into the manifest itself. Inline,
a manifest is one file and its id alone identifies its programs. A file suits an object
that several manifests share.

This is the form meant for published manifests.
[`simplicityhl`](../simplicityhl/README.md) remains for writing and debugging contracts,
and for manifests that must match another implementation compiling SimplicityHL directly.

## Fields

| Where | Field | Meaning |
|---|---|---|
| a `utxo_types` entry | `sof.object` | The program that locks this type's outputs. It gives the object as a file, `{ object, object_hash }`, or inline, `{ inline }`. Either way it carries `object_id` and may carry `extra_leaves` |
| an input | `sof.witnesses` | The values that satisfy the program of the output being spent, by witness name |

```json
{
  "requires": ["sof"],
  "utxo_types": {
    "vault": {
      "sof.object": { "object": "./p2pk.sof.json",
                      "object_id": "...",
                      "object_hash": "sha256:..." }
    },
    "escrow": {
      "sof.object": { "inline": { "...": "the object, as its file would hold it" },
                      "object_id": "..." }
    }
  }
}
```

## Rules

- `sof.object` gives the object exactly one way: `object`, the path of a file beside the
  manifest, or `inline`, the object itself as a JSON value.
- `object_id` names the contract: it commits to the program body and the parameter
  types, which are what fix an address. It is given in both forms, and loading an object
  whose id differs is an error.
- `object_hash` goes with `object`, and covers the whole file as a content hash of its
  exact bytes. The id doesn't cover parameter and witness names or type declarations,
  which are what a wallet displays, so the file is pinned as well. Loading an object
  whose hash differs is an error.
- An inline object has no `object_hash`. It is part of the manifest, so the manifest id
  covers it, names and declarations included.
- An inline object is read as the rest of the manifest is: a key in it that starts with
  `$` is an annotation, and is removed before the object is used. Nothing in it is a
  value, so its strings are never expressions, whatever they hold.
- The two forms are one contract. An object has the same `object_id`, and so the same
  address, inline or from a file. Only the manifest id differs.
- A `utxo_types` entry names its program one way. `sof.object` may not sit beside
  `simplicityhl.script`.
- A witness value is written in SimplicityHL's value syntax and checked against the type
  the object gives that witness. The manifest doesn't repeat the type.
- Parameters are linked in as input to the program body. The same source compiled with
  its parameters as constants has a different commitment, so a different address.

## What the wallet must show

- Everything [`simplicity`](../simplicity/README.md) requires.
- Parameter, witness and variant names only from an object whose file hash matched, or
  from an inline one.

## What a wallet without it does

It refuses the manifest. It has no linker, so it can't derive a covenant address from an
object.

## On chain

Nothing beyond [`simplicity`](../simplicity/README.md). The object format is the SOF
working draft in rust-simplicity; an instance can also be written as a `sof(...)`
descriptor.

## Not yet decided

Most of it. The object format has to settle first, and has gaps this extension needs
closed:

- a jet set for Bitcoin;
- leaves beside the program, which today's `extra_leaves` supplies;
- type declarations in the object, so a wallet can encode and show enum values;
- an object that returns a value, for what `simplicityhl.simf_fn` does today;
- how parameters are bound where a `utxo_types` entry is named;
- whether an inline object should be the object's bytes and not a JSON value. A manifest
  treats every key starting with `$` as an annotation, which would lose a part of any
  object format that uses such keys.

## History

- **2026-12-15:** an object may be written inline, as `{ "inline": ... }`.
- **2026-12-04:** first draft, as a placeholder for the form.
