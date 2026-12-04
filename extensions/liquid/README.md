# `liquid`

- **Status:** draft
- **Depends on:** none

## Summary

Lets a manifest use what Liquid, and any other Elements chain, has beyond a plain
transaction: more than one asset, blinded amounts, and a fee that is an output of its own.

A manifest that doesn't list `liquid` describes a transaction in one coin with visible
amounts. On Liquid that coin is the policy asset, L-BTC. A manifest that lists `liquid`
runs only on an Elements chain, and its `chain` must not say otherwise.

## Fields

| Where | Field | Meaning |
|---|---|---|
| an input, an output, a `utxo_types` entry | `liquid.asset` | Which asset: `"lbtc"` for the policy asset, an asset id, or a reference resolving to one |
| an output | `liquid.confidential` | Whether the output is blinded |
| an output, a covenant input | `liquid.blinding` | `{ asset_bf, value_bf }`, the blinding factors, when a program has to know them |
| an output's `destination` | `liquid.fee` | The fee, as the output it is on an Elements chain. Written `{ "liquid.fee": {} }` |
| an action | `liquid.allow_change_assets` | `"any"`: let the wallet return a surplus in any asset through a change output the manifest didn't declare |
| a param's `type` | `liquid.asset_id` | A param holding an asset id |

```json
{
  "manifest_version": "0.4.0",
  "protocol": "token-send",
  "requires": ["liquid"],
  "actions": {
    "Send": {
      "params": {
        "dest":  { "type": "string" },
        "token": { "type": "liquid.asset_id" }
      },
      "inputs": [
        { "id": "funding", "utxo_source": "wallet",
          "amount_sat": { "min_amount": "1000" },
          "liquid.asset": "{params.token}" }
      ],
      "outputs": [
        { "id": "payment", "destination": "{params.dest}", "amount_sat": "1000",
          "liquid.asset": "{params.token}", "liquid.confidential": true }
      ]
    }
  }
}
```

## Rules

- An input or output without `liquid.asset` is in the policy asset.
- `liquid.confidential` defaults to `true` for a wallet or address destination and to
  `false` for a covenant destination, where a program usually has to read the amount and
  the asset. `true` on a covenant output is an error.
- A change, OP_RETURN, burn, `liquid.fee` or `script_hash` output is never blinded.
- `liquid.blinding` on an output sets the factors the wallet would otherwise pick at
  random. Leaving one out leaves it random. One confidential output in the transaction
  must keep a free `value_bf`, because the factors have to sum to zero.
- `liquid.blinding` on a covenant input states the factors the output being spent was
  created with. Both are required.
- A factor written in a manifest is public. `liquid.blinding` keeps a commitment
  well-formed for a program that checks it; it doesn't keep the amount private.
- The core's `allow_change` says whether a surplus in the policy asset may come back as
  undeclared change. `liquid.allow_change_assets` says the same for every other asset,
  and needs `allow_change` to be `true`. Neither changes what the other means.
- A `liquid.fee` destination holds an empty object and sits alone in its `destination`.

## What the wallet must show

- The asset of every amount, by a name the user can recognise where the wallet has one
  and by id where it doesn't. Two amounts in different assets are never added together.
- Which outputs are blinded and which are not, where the manifest sets
  `liquid.confidential`.
- The fee.

## What a wallet without it does

It refuses the manifest. A wallet for a chain with one coin has no way to pay in another
asset or to blind an amount, and ignoring `liquid.asset` would send the wrong thing.

A wallet that implements `liquid` still refuses if the chain it is pointed at isn't an
Elements chain.

## On chain

Elements transactions: asset ids and amounts as explicit values or as commitments, with
a surjection proof and a rangeproof on each blinded output, and the fee as an output in
the policy asset with an empty script.

## Not yet decided

- **Whether `burn` is core.** It is an OP_RETURN output that carries value, which Bitcoin
  can also build, so it is in the core for now.
- **Whether `chain` goes.** See
  [decision 0004](../../docs/decisions/0004-first-extensions.md).

## History

- **2026-12-04:** first draft. Takes over `asset`, `confidential`, `blinding`, the `fee`
  destination and `"allow_change": "any"` from format `0.3`.
