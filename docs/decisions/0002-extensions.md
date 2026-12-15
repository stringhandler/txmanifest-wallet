# 0002: Optional features are extensions, each with its own specification

- **Status:** accepted
- **Date:** 2026-12-04
- **Revised:** 2026-12-15. Point 10: each extension is listed by name, and listing one
  no longer lists what it depends on.

## Context

A manifest lists in `requires` the features a wallet must have to run it. The format
defined three such features itself (`simplicity`, `embed`, `nostr`) and let third parties
name their own as `namespace::name`.

Four things were wrong with this:

- **Every optional feature was part of the one format.** Adding `rangeproof_embed` meant a
  new format version, which every reader has to follow whether or not it will ever write
  a rangeproof message. A wallet couldn't say which parts of the format it implements,
  because the format had no parts.
- **Outside implementers read the JSON Schema as the standard**, and there was one schema
  for everything. A change to any optional feature was a change to the document they all
  implement from.
- **The format's own features were of different kinds.** `simplicity` is something the
  chain does. `embed` and `nostr` are things a wallet does. They were added to the same
  closed list because there was nowhere else to put them.
- **A third-party name couldn't carry anything.** `acme::memo` in `requires` was a flag. A
  reader rejects fields it doesn't know, so a third party had no place in the manifest to
  put the data its feature needs.

## Decision

1. **The format splits into a core and extensions.** The core is what every wallet must
   implement to build a plain transaction on a supported chain: `params`, `actions`,
   inputs, outputs, `utxo_types`, `lock_time`, OP_RETURN `data`. Anything a reasonable
   wallet could lack is an extension. The core defines no `requires` entries of its own.

   The core depends on no one chain's features. It describes a transaction in one coin
   with visible amounts and a fee that is whatever the outputs leave over, which every
   supported chain can build.

2. **`requires` lists extensions, and every one is must-understand.** A wallet that
   doesn't implement a listed extension refuses the manifest. It reads `manifest_version`
   and `requires` before judging anything else, so the refusal names the missing
   extension instead of an unknown field.

3. **Two kinds of extension id.**
   - **Named**, written bare: `liquid`. Specified in this repository (point 8). The set
     is closed, so an unknown bare name is an error, which catches typos.
   - **Proprietary**, written `namespace::name`: `acme::memo`. Specified by whoever owns
     the namespace, with no permission needed from this repository. Both halves are
     lowercase, start with an alphanumeric, and otherwise contain only alphanumerics,
     `_` and `-`.

4. **Every field an extension adds is prefixed with the extension's id and a dot.**
   `liquid.asset`, `simplicityhl.script`, `acme::memo.text`. This holds for named and
   proprietary extensions alike. Keys are flat: an extension's fields sit beside the core
   fields of the object they extend, not inside an object of their own.

   ```json
   {
     "requires": ["liquid", "acme::memo"],
     "actions": {
       "Send": {
         "outputs": [
           { "id": "payment", "destination": "{params.dest}", "amount_sat": "{params.amount}",
             "liquid.asset": "{params.token}",
             "acme::memo.text": "{params.note}" }
         ]
       }
     }
   }
   ```

   - A key with no prefix is a core field. One the core doesn't define is an error.
   - A prefixed key may appear on the manifest itself, a `params` entry, a `utxo_types`
     entry, an action, an input, an output, and inside a `destination`, a `utxo_source`
     or a `compute`.
   - Fields inside an object an extension owns are not prefixed: `source` inside
     `simplicityhl.script`. A field that a second extension adds inside that object is
     prefixed with the second extension's id: `nostr.event` inside `embed.rangeproof`.

5. **A manifest uses an extension if any key, or any param `type`, starts with its
   prefix.** Nothing else counts as use, so the check is the same for every extension and
   needs no knowledge of what the extension does.
   - Using an extension that `requires` doesn't list by name (point 10) is an error. A
     reader therefore never meets an extension's field without first having been told to
     refuse.
   - Listing an extension that nothing uses is allowed. An extension may change how a
     wallet behaves without adding a field.

6. **An extension adds. It never overwrites.** It may not change what a core field means,
   or what another extension's field means. Anything that reads only the core must still
   be able to trust the core fields it reads.
   - Where an extension widens what an action may do, its field governs something the
     core field doesn't. The core's `allow_change` is about the coin;
     `liquid.allow_change_assets` is about every other asset. The two can't contradict
     each other.
   - Where an extension needs behaviour that conflicts with a core field, its
     specification says the two may not both be set. A conflict is then an error, never
     a silent override.

7. **An extension doesn't add values to a core enum.** A schema can only narrow an enum
   when schemas are combined, so an extended enum can't be described by a core schema
   plus an extension schema.
   - A choice between alternatives is written as a key, not as a `type` value, so that an
     extension's alternative is a prefixed field like any other:
     `"compute": { "simplicityhl.tapleaf": { ... } }`,
     `"destination": { "liquid.fee": {} }`. Destinations already work this way for
     `utxo_type` and `script_hash`.
   - Param types are the one open vocabulary. A type an extension adds is a prefixed
     value: `"type": "liquid.asset_id"`.

8. **Each named extension has a folder**, `extensions/<name>/`, holding everything that
   belongs to it, so a change to one extension touches one directory:
   - `README.md`, the specification. It states the extension's status, what it depends
     on, the fields it adds and the rules they follow, **what a wallet must show the user
     before signing**, the chain-level documents it relies on, and its history.
   - `schema.json`, the JSON Schema of the fields it adds.
   - `examples/valid/` and `examples/invalid/`: manifests that must be accepted and
     manifests that must be rejected, each with the reason. A schema can't state most
     rules (that a prefix needs an entry in `requires`, that a rangeproof message needs a
     confidential output), so these are what an implementation is checked against.

   `schema/txmanifest.schema.json` describes the core alone. It accepts any prefixed key
   without judging its value, and rejects any other key it doesn't define. A combined
   schema of the core and every named extension is published beside it for editors.

   A proprietary extension should publish the same things, wherever its owner likes.

9. **A final extension never changes.** Statuses are `draft` and `final`. A breaking
   change to a final extension is a new extension with a new name. There are no
   extension version numbers and nothing to negotiate. A `draft` extension can be
   revised, and records each revision in its specification's history, because the
   format's changelog no longer sees it.

10. **Each extension is listed by name.** Listing an extension lists that one and no
    other. A manifest with `issuance.` and `liquid.` fields lists both, and
    `"requires": ["issuance"]` alone is an error there.
    - A wallet's check is one comparison: every prefix it finds in the manifest is in
      `requires`, and it implements everything in `requires`. It needs no table of which
      extension depends on which.
    - An extension's specification still says what it depends on. That tells a wallet
      what else it must implement. It is never read into `requires`.
    - An extension with no fields of its own, as `simplicity` is today, is never
      demanded by this rule.

    The first draft of this decision implied dependencies: `["nostr"]` stood for `embed`
    and `liquid` as well. A wallet then needed every extension's dependencies to check a
    manifest, including the ones it was about to refuse, and a wallet with the table
    wrong would accept or refuse the wrong manifests.

11. **Namespaces are claimed, not granted.** `extensions/namespaces.md` lists claimed
    namespaces with a contact and a link, added by pull request. Listing is optional and
    exists only to avoid collisions. Two namespaces are reserved:
    - `x`, for experiments and private use. It is never listed and never published.
    - `txm`, for this repository.

    A proprietary extension that becomes a named one gets a new bare name. The old id
    stays a separate extension; the two are not aliases.

12. **Chain-level conventions are specified separately from manifest fields.** How a
    message sits inside a rangeproof is useful to any Liquid wallet, including one that
    has never heard of txmanifest, so it belongs in an ELIP. The extension specification
    covers only the manifest side and cites it.

## Consequences

- **An extension can change without the rest of the format moving.** Nobody implementing
  the core or another extension has to follow.
- **A wallet can state what it implements**: "core `0.4`, `liquid`, `simplicityhl`". That
  is the conformance statement other implementers need.
- **Manifests get longer.** A Liquid output carries `liquid.asset` where it carried
  `asset`. That is the price of a core schema that doesn't change when an extension does.
- **The split is in the documents, not the code.** The extensions stay compiled into this
  implementation. Nothing here asks for a plugin interface.
- **The per-extension schemas are cut from one generated schema by key prefix.** The
  schema is still generated from the Rust types, and a test still fails if a checked-in
  file drifts from them.
- **The reference wallet can't run a proprietary extension by itself.** It refuses a
  manifest that lists one unless the operator asserts it in the wallet's configuration,
  and that assertion is only safe for an extension that adds no fields. See below.
- **Post-quantum signing is the test.** It should fit as an extension with no change to
  the core. If it doesn't, this design is wrong somewhere.

The extensions this introduces, and the format version that carries the change, are in
[decision 0004](0004-first-extensions.md). What stays out of the manifest id is in
[decision 0003](0003-annotations-and-manifest-id.md).

## Left open

1. **How a library user implements a proprietary extension.** The core can parse a
   proprietary field and hand it over as raw JSON, but a field that changes the
   transaction needs a hook in the build. Options: no hook, so proprietary extensions can
   only add data that the embedding wallet reads around the build; or a small set of
   hooks (validate, preview, amend an output).
2. **Whether values an extension adds to the reference language get a prefix.**
   `issuance` lets a manifest read `inputs.<id>.issuance_entropy`. A dot already
   separates the parts of a reference, so `inputs.<id>.issuance.entropy` reads naturally
   but is no longer one name.
3. **Whether the reference wallet shows proprietary fields before signing.** It could
   list each extension in use and print its fields raw. That is honest but not readable.
4. **Whether a `draft` named extension may be used on mainnet.** A draft can still
   change, so a manifest written against it can change meaning.
5. **Where the core is specified.** The code says the format is specified by ELIP-205. A
   core that depends on no one chain doesn't obviously belong in an ELIP, though
   `liquid`, `issuance` and `embed` do.
