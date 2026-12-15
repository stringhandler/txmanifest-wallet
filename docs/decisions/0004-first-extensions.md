# 0004: The first extensions, and format `0.4.0`

- **Status:** accepted
- **Date:** 2026-12-04
- **Revised:** 2026-12-15. Point 5: `requires` gains each extension by name
  ([decision 0002](0002-extensions.md), point 10).

## Context

[Decision 0002](0002-extensions.md) splits the format into a core and extensions.
[Decision 0003](0003-annotations-and-manifest-id.md) settles what is in the manifest id.
This record says which extensions exist to begin with, and what an existing manifest has
to change.

Until now a manifest said which ledger it was for with `chain`, and everything Liquid has
that Bitcoin lacks (assets, blinding, issuance, an explicit fee output) followed from
that. Bitcoin manifests still wrote `"asset": "lbtc"` and `"allow_change": "lbtc_only"`,
because the core's vocabulary was Liquid's.

## Decision

1. **Seven extensions to begin with.**

   | Name | Adds | Depends on |
   |---|---|---|
   | [`liquid`](../../extensions/liquid/README.md) | `liquid.asset`, `liquid.confidential`, `liquid.blinding`, `liquid.allow_change_assets`, the `liquid.fee` destination, the `liquid.asset_id` param type | none |
   | [`issuance`](../../extensions/issuance/README.md) | `issuance.new`, `issuance.reissue` | `liquid` |
   | [`embed`](../../extensions/embed/README.md) | `embed.rangeproof` | `liquid` |
   | [`nostr`](../../extensions/nostr/README.md) | `nostr.event` inside `embed.rangeproof` | `embed` |
   | [`simplicity`](../../extensions/simplicity/README.md) | nothing yet: what a Simplicity covenant is on chain | none |
   | [`simplicityhl`](../../extensions/simplicityhl/README.md) | `simplicityhl.script`, `simplicityhl.witnesses`, `simplicityhl.programs`, `simplicityhl.compiler`, `simplicityhl.compile_params`, the `simplicityhl.tapleaf` and `simplicityhl.simf_fn` computes | `simplicity` |
   | [`sof`](../../extensions/sof/README.md) | `sof.object`, `sof.witnesses` | `simplicity` |

   The three Simplicity extensions are explained in
   [decision 0005](0005-simplicity-forms.md). All seven are `draft`.

2. **`liquid` is an extension a manifest lists.** A manifest that needs assets, blinding
   or an explicit fee output lists `liquid`, and a Bitcoin wallet refuses it as it
   refuses any extension it lacks. `issuance` is separate because a wallet can hold and
   send assets without being able to issue them.

3. **`chain` stays for now.**
   - It keeps its meaning and its default.
   - It and `requires` must agree: `"chain": "bitcoin"` with `liquid` in `requires` is
     an error.
   - A manifest with an empty `requires` uses no extension, whatever its `chain`.
   - The network (mainnet, testnet, a signet) stays in the wallet's configuration.

   `chain` is a candidate for removal. Once `liquid` is listed, `chain` mostly repeats
   it, and the format dropped `multi-asset`, `asset-issuance` and `confidential-amounts`
   as capabilities for exactly that reason: a second statement of the same fact can
   disagree with the first. What `chain` still says that `requires` doesn't is which
   chain a Simplicity program is written for.

4. **The core's `allow_change` is a boolean.** `true` lets a surplus in the coin come
   back as change the manifest didn't declare. `liquid.allow_change_assets` says the same
   for other assets.

5. **This is manifest format `0.4.0`.** It is not compatible with `0.3`, and a `0.3`
   manifest is refused. The renames:

   | `0.3` | `0.4.0` |
   |---|---|
   | `description` | `$description` |
   | `asset` | `liquid.asset`, and absent from a manifest that doesn't list `liquid` |
   | `confidential`, `blinding` | `liquid.confidential`, `liquid.blinding` |
   | `"destination": { "type": "fee" }` | `"destination": { "liquid.fee": {} }` |
   | `"allow_change": "none"` | `"allow_change": false`, or left out |
   | `"allow_change": "lbtc_only"` | `"allow_change": true` |
   | `"allow_change": "any"` | `"allow_change": true, "liquid.allow_change_assets": "any"` |
   | `"type": "liquid.asset_id"` on a param | unchanged |
   | `issuance` with `"kind": "new"` / `"reissue"` | `issuance.new` / `issuance.reissue`, without `kind` |
   | `script` on a `utxo_types` entry | `simplicityhl.script`, without `type` |
   | `witnesses` on an input | `simplicityhl.witnesses` |
   | `programs`, `simplicity_hl` | `simplicityhl.programs`, `simplicityhl.compiler` |
   | `compile_params` beside `utxo_type` in a `destination` or `utxo_source` | `simplicityhl.compile_params` |
   | `"compute": { "type": "tapleaf", ... }` | `"compute": { "simplicityhl.tapleaf": { ... } }` |
   | `"compute": { "type": "simf_fn", ... }` | `"compute": { "simplicityhl.simf_fn": { ... } }` |
   | `"compute": { "type": "expr", "expr": "..." }` | `"compute": { "expr": "..." }` |
   | `"compute": { "type": "wallet", "wallet": "..." }` | `"compute": { "wallet": "..." }` |
   | `rangeproof_embed` | `embed.rangeproof` |
   | `rangeproof_embed.nostr` | `nostr.event` inside `embed.rangeproof` |
   | `"requires": ["simplicity"]` | `"requires": ["simplicityhl"]` |
   | an expression, `"params.dest"` | the same in braces, `"{params.dest}"` ([decision 0006](0006-expressions.md)) |

   A manifest also gains in `requires` each extension whose fields it now has, by name:
   `"liquid"` for one that names an asset, blinds an output or declares the fee, and
   `"issuance"` for one that issues.

6. **`tx-manifest-wallet migrate` rewrites a `0.3` manifest as `0.4.0`.** Every rename
   above is a fixed rewrite, so none of it needs doing by hand.

7. **`embed` and `nostr` never ship in the core.** They were in format `0.3.1`, which was
   never released, and are extensions from their first release.

## Consequences

- **Every existing manifest is rewritten, and its manifest id changes.**
- **A Bitcoin manifest no longer mentions L-BTC.** Its outputs have no `liquid.asset`,
  and its `allow_change` is `true`.
- **After `0.4.0`, a new optional feature doesn't change `manifest_version`.**
- **The reference wallet implements `liquid`, `issuance`, `embed`, `nostr`, `simplicity`
  and `simplicityhl`.** It doesn't implement `sof`, which depends on a format that is
  itself a draft.

## Left open

1. **Whether `chain` can be removed.** The obstacle is Simplicity. A program is written
   against one chain's jets, and its address depends on the chain, and today `chain` is
   what says which. An SOF object records its own jet set, which would settle it for
   that form.
2. **Whether `burn` is core.** It is an OP_RETURN output that carries value, which
   Bitcoin can also build, so it stays in the core for now.
3. **`params` on a `utxo_types` entry, and `args` where one is named.** They bind the
   values a program is built with, so they mean nothing without a program. They stay in
   the core for now, because all three Simplicity forms would use them.
