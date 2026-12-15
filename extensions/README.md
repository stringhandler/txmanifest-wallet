# Extensions

An extension is an optional part of the txmanifest format. A manifest lists the extensions
it uses in `requires`, and a wallet that doesn't implement one of them refuses the
manifest. The design is in decisions
[0002](../docs/decisions/0002-extensions.md),
[0003](../docs/decisions/0003-annotations-and-manifest-id.md),
[0004](../docs/decisions/0004-first-extensions.md) and
[0005](../docs/decisions/0005-simplicity-forms.md).

A wallet states what it implements as the core format version plus a list of extensions:
"core `0.4`, `liquid`, `simplicityhl`".

## The rules in brief

- **Every field an extension adds starts with the extension's id and a dot**:
  `liquid.asset`, `simplicityhl.script`. A key with no prefix is a core field.
- **A manifest uses an extension if any key, or any param `type`, starts with its
  prefix.** Every extension in use must be in `requires`, by name.
- **Listing an extension lists that one only.** A manifest with `issuance.` and
  `liquid.` fields lists `["issuance", "liquid"]`. What an extension depends on is what
  a wallet implementing it must also implement. It is never read into `requires`, so a
  wallet can check a manifest without knowing which extension depends on which.
- **An extension adds and never overwrites.** A core field means the same thing whatever
  extensions are listed.
- **An extension doesn't add values to a core enum.** A choice between alternatives is
  written as a key, so an extension's alternative is a prefixed field:
  `"destination": { "liquid.fee": {} }`. Param types are the exception:
  `"type": "liquid.asset_id"`.
- **Every extension field is in the manifest id.** A key starting with `$` is an
  annotation instead: it is left out of the id, needs no entry in `requires`, and a wallet
  removes it before building or displaying anything. `$description`,
  `$acme::registry.icon`.

## Named extensions

Each has a folder here and is written bare in `requires`.

| Name | What it adds | Depends on | Status |
|---|---|---|---|
| [`liquid`](liquid/README.md) | Assets, blinded amounts and an explicit fee output | none | draft |
| [`issuance`](issuance/README.md) | Creating an asset, and creating more of one | `liquid` | draft |
| [`embed`](embed/README.md) | A message inside a confidential output's rangeproof | `liquid` | draft |
| [`nostr`](nostr/README.md) | A nostr event, signed by the wallet, as that message | `embed` | draft |
| [`simplicity`](simplicity/README.md) | What a Simplicity covenant is on chain. No fields yet | none | draft |
| [`simplicityhl`](simplicityhl/README.md) | Covenants and computed values from SimplicityHL source | `simplicity` | draft |
| [`sof`](sof/README.md) | Covenants from compiled SOF objects | `simplicity` | draft, not implemented |

A manifest with an empty `requires` uses none of these. It describes a transaction in one
coin with visible amounts.

## Proprietary extensions

Anyone may define an extension under a namespace of their own, written
`namespace::name`, without asking this repository. Its fields are prefixed the same way:

```json
{
  "manifest_version": "0.4.0",
  "protocol": "memo-pay",
  "requires": ["acme::memo"],
  "actions": {
    "Send": {
      "outputs": [
        { "id": "payment", "destination": "{params.dest}", "amount_sat": "{params.amount}",
          "acme::memo.text": "{params.note}" }
      ]
    }
  }
}
```

Claimed namespaces are listed in [`namespaces.md`](namespaces.md).

A proprietary extension should publish the same things a named one does, wherever its
owner likes.

The reference wallet doesn't implement any proprietary extension. It refuses to run a
manifest that carries a proprietary extension's fields, because it would otherwise build
the transaction and ignore them.

## What an extension's folder holds

- **`README.md`**, the specification, with these sections in this order:
  1. **Header**: status (`draft` or `final`) and the extensions it depends on.
  2. **Summary**: what the extension lets a manifest do.
  3. **Fields**: what it adds to the manifest and where.
  4. **Rules**: what makes a manifest using it valid.
  5. **What the wallet must show**: what the user sees before signing.
  6. **What a wallet without it does**. Always: refuse the manifest. Stated anyway, with
     the reason it matters for this extension.
  7. **On chain**: anything the extension writes that another wallet would have to read,
     and the chain-level documents it relies on.
  8. **Not yet decided**, if anything is.
  9. **History**: each change to the specification, newest first. The format's changelog
     doesn't record these, because an extension changes without `manifest_version` moving.
- **`schema.json`**, the JSON Schema of the fields it adds. Each entry of its
  `definitions` is either what the extension adds to the definition of that name
  (`Output`, `Input`, `Manifest`), or a type those additions use. It is cut from the
  schema generated from this repository's types, and a test fails if it drifts.

Two schemas sit outside these folders:

- [`schema/txmanifest.schema.json`](../schema/txmanifest.schema.json), the core alone.
  It accepts any key with a named extension's prefix without judging its value.
- [`schema/txmanifest.full.schema.json`](../schema/txmanifest.full.schema.json), the core
  and every named extension together. Validate a whole manifest against this one.
- **`examples/valid/`** and **`examples/invalid/`**: manifests that must be accepted and
  manifests that must be rejected. A schema can't state most of the rules, so these are
  what an implementation is checked against. This repository's tests run them. Each one
  says what it shows in its `$comment`. An invalid one also carries `$txm::expect`, a
  piece of the message this implementation gives; another implementation is held to
  rejecting the file, not to that wording.

A `final` specification is never changed. A breaking change is a new extension with a
new name.

## Adding a named extension

Copy the shape of an existing folder, add a row to the table above, and link any new
terms from the [glossary](../docs/glossary.md).
