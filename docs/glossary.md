# Glossary

Terms as this repo uses them. Where a term is defined in more detail, the entry links there.

**Action.** One operation a manifest defines: its parameters, the inputs it spends, the
outputs it creates. Declared under `actions`, or under a contract template.

**Annotation.** A key starting with `$`, such as `$description`. It is left out of the
manifest id, and a wallet removes it before building or displaying a transaction. See
[decision 0003](decisions/0003-annotations-and-manifest-id.md).

**Compiler-version requirement.** The SimplicityHL versions a program is written for, as a
semver requirement in the syntax of SimplicityHL's `simc` directive: `"0.7.1"` means
`^0.7.1`. See [decision 0001](decisions/0001-program-pinning.md).

**Content hash.** A self-describing hash of a file's exact bytes: `"sha256:<lowercase
hex>"`. See [decision 0001](decisions/0001-program-pinning.md).

**Core.** The part of the format every wallet implements: a transaction in one coin with
visible amounts, and the [expressions](expressions.md) its values are written in. Its
fields have no prefix. See
[decision 0002](decisions/0002-extensions.md).

**Contract template.** A reusable contract definition under `contract_templates`: typed
fields plus the actions that operate on one instance of it.

**Extension.** An optional part of the format, listed in a manifest's `requires`
(`"liquid"`, `"simplicityhl"`). A wallet that doesn't implement a listed extension refuses
the manifest. Its fields are prefixed with its id (`liquid.asset`). Third parties define
their own under a namespace (`acme::memo`). Each named extension is specified in
[`extensions/`](../extensions/README.md).

**Instance.** One deployed contract made from a template: the values its fields were given
when it was created.

**Manifest.** A `txmanifest.json` file describing a protocol's transactions. The format is
defined by [`schema/txmanifest.schema.json`](../schema/txmanifest.schema.json).

**Manifest id.** The hash identifying a manifest, computed from its canonical form. It is
derived from the manifest file alone; programs are covered through their content hashes.
Annotations are not part of it.

**Pin / pinned / unpinned.** A program is *pinned* when the manifest gives it a content
hash and it has a compiler-version requirement (from the manifest or its own `simc`
directive). A manifest is pinned when all its programs are. Unpinned manifests are for
development only: wallets refuse them. `tx-manifest-wallet pin` writes the hashes. See
[decision 0001](decisions/0001-program-pinning.md).

**Program.** A Simplicity program, written in SimplicityHL (a `.simf` file), that a
covenant or a computed parameter uses.

**Program reference.** A place in a manifest that names a program: the `source` or
`program` of a `simplicityhl.script`, or the `simf` or `program` of a
`simplicityhl.tapleaf` / `simplicityhl.simf_fn` compute.

**Programs table.** The optional top-level `simplicityhl.programs` object of named
programs, each with its `source`, `hash` and `simplicity_hl_version`, which program
references can name.

**State.** The on-chain UTXOs a contract instance currently holds, as recorded after each
broadcast.

**Expression.** A value a manifest computes, written as a string in braces:
`"{inputs.funding.amount_sat - fee}"`. A string with no brace is literal text. The
language is a small profile of CEL over unsigned 64-bit integers, part of the core,
specified in [`expressions.md`](expressions.md). It replaces what was called SWEL. The
engine reads the braces, but has not been switched to the profile inside them; see
[decision 0006](decisions/0006-expressions.md).

**Template.** Text with expressions set into it, each in its own braces: an action's
`intent`, and a SimplicityHL witness's `value`. See
[`expressions.md`](expressions.md#templates).

**UTXO type.** A kind of output a manifest's actions create or spend, under `utxo_types`;
for a covenant, the program that locks it.
