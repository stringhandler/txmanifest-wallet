# `issuance`

- **Status:** draft
- **Depends on:** `liquid`

## Summary

Lets an action create a new asset, or create more of an existing one. It is separate
from `liquid` because a wallet can hold and send assets without being able to issue them.

## Fields

One of two fields on an input:

| Field | Value | Meaning |
|---|---|---|
| `issuance.new` | `{ asset_amount_sat, inflation_amount_sat }` | Create a new asset, whose id is derived from this input's outpoint. `inflation_amount_sat` is how many reissuance tokens to create |
| `issuance.reissue` | `{ asset_amount_sat, entropy, issued_asset }` | Create more of an existing asset by spending its reissuance token |

```json
{ "id": "token_in", "utxo_source": "wallet",
  "issuance.reissue": { "asset_amount_sat": "{params.amount}",
                        "entropy": "{instance.ISSUANCE_ENTROPY}",
                        "issued_asset": "{instance.TOKEN_ASSET}" } }
```

It also adds values a manifest can read from an input that carries an issuance:

- `inputs.<id>.issuance_entropy`, the entropy of a new issuance;
- in that input's `on_resolved` hook, `asset` and `reissuance_token`, the ids of the new
  asset and of its reissuance token.

## Rules

- A manifest that issues lists `issuance`. One that also has a `liquid.` field, as any
  that names the new asset does, lists `liquid` as well: `["issuance", "liquid"]`.
- An input has at most one of `issuance.new` and `issuance.reissue`.
- In a new issuance either amount may be `0`: reissuance tokens only, or a fixed supply
  that can never be added to.
- A reissuance needs the entropy of the original issuance. It can't be recovered from
  the chain, because a reissuance token carries no trace of the outpoint that created
  it. A manifest captures it when the asset is first issued and stores it on the
  instance.
- `issued_asset` is optional and is a check. The wallet derives the asset id from the
  entropy and refuses to build if the two differ. Without it, an entropy written in the
  wrong byte order still builds a valid transaction that reissues a different asset.
- A reissuance token that must stay usable must stay blinded, with factors its next
  spender can reproduce. See `liquid.blinding` in [`liquid`](../liquid/README.md).

## What the wallet must show

- That the action creates an asset, or creates more of one, and how much.
- For a new issuance, how many reissuance tokens it creates and where they go. Whoever
  holds them can create more of the asset.
- For a reissuance, the id of the asset being added to.

## What a wallet without it does

It refuses the manifest. Dropping the issuance would leave an ordinary spend of the
input, with outputs in an asset that was never created.

## On chain

An Elements asset issuance on the input: the asset id and the reissuance token id are
derived from the issuance entropy, which is derived from the input's outpoint and a
contract hash.

## Not yet decided

Whether the values this extension adds to references are prefixed too. See
[decision 0002](../../docs/decisions/0002-extensions.md), "Left open".

## History

- **2026-12-15:** a manifest lists `liquid` by name where it has `liquid.` fields.
  Listing `issuance` stood for it.
- **2026-12-04:** first draft. Takes over `issuance` from format `0.3`, as two fields in
  place of one with a `kind`.
