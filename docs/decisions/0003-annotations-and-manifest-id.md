# 0003: Annotations start with `$` and stay out of the manifest id

- **Status:** accepted
- **Date:** 2026-12-04

## Context

A manifest is signed and published under its manifest id, a hash of its canonical form.
Three keys were left out of that hash: `description`, `$comment` and `$schema`. Everything
else was in it.

[Decision 0002](0002-extensions.md) lets anyone add fields to a manifest. That raises two
questions the old rule didn't answer:

- **Is an extension's field in the id?** A registry, an explorer or a core-only wallet has
  to compute the same id for a manifest that uses extensions it has never heard of. So the
  answer can't depend on reading the extension's specification.
- **What about a field that shouldn't be signed?** Tooling data, translations and a
  publisher's own signature all have reasons to sit in the file without being part of
  what the signature covers.

The old list also held a trap: an extension that named a meaningful field `description`
would have had it dropped from the id without anyone deciding that.

## Decision

1. **A key starting with `$` is an annotation, and annotations are not in the manifest
   id.** Every other key is in it. Whether a key is hashed is decided by the key alone.

   | | Core or extension field | Annotation |
   |---|---|---|
   | Written | `amount_sat`, `liquid.asset`, `acme::memo.text` | `$description`, `$acme::registry.icon` |
   | In the manifest id | always | never |
   | Needs an entry in `requires` | an extension field does | no |
   | A wallet that doesn't know it | refuses the manifest | ignores it |
   | May affect the transaction or the signing screen | yes | never |

2. **A wallet removes every annotation before building or displaying a transaction.**
   Every `$` key goes, at any depth, before anything that builds a transaction or a
   confirmation screen sees the manifest. An annotation therefore can't change a
   transaction, whatever its author intended. The safety doesn't rest on a promise from
   whoever defined it.

3. **Nothing from an annotation is shown on a confirmation screen unless it is
   authenticated some other way.** A publisher's signature carried as an annotation is
   checked against the id. A name carried as one is not shown as the protocol's name.
   Tools that list or document a manifest, away from signing, may show annotations.

4. **`description` becomes `$description`.** It was the only one of the three unhashed
   keys without the marker. No unprefixed key is left out of the id any more.

5. **An annotation that an extension or a tool defines carries its id after the `$`:**
   `$acme::registry.icon`. Bare names after the `$` belong to this format:
   `$description`, `$comment`, `$schema`. `$comment` may sit in any object.
   `$description` may sit where the format defines one, and is an unknown key elsewhere.

6. **An extension can't opt a field out of the id.** If something affects the transaction
   or what the user reads, it is a field and it is hashed. If it doesn't, it is an
   annotation. There is no third kind.

7. **The canonical form normalises numbers** as RFC 8785 specifies. Two implementations
   must hash the same bytes for a value neither of them understands, and numbers were
   being written back however the JSON library printed them.

8. **The id's domain tag moves from `txmanifest/id/v1` to `txmanifest/id/v2`.** These
   rules change the bytes that are hashed for some manifests, so an id computed under one
   rule must never be compared with one computed under the other.

## Consequences

- **Anyone can annotate a manifest without permission and without breaking a wallet.**
  Ignoring an annotation is correct by construction. That is the loose half of the
  design, beside the must-understand extensions of decision 0002.
- **Every manifest's descriptions are renamed**, and its id changes. This rides on format
  `0.4.0` ([decision 0004](0004-first-extensions.md)).
- **A `description` key is now an error** wherever the format doesn't define one, like
  any other unknown key.
- **Strings are still not Unicode-normalised.** Manifests carry ASCII identifiers, so it
  doesn't bite today. A registry accepting third-party files should close it before
  treating an id as collision-resistant against an adversary.
