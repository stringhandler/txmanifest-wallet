# `simplicity`

- **Status:** draft
- **Depends on:** none. Runs on Liquid, and on Bitcoin where the node has Simplicity active.

## Summary

What a Simplicity covenant is on chain, and what a wallet must be able to do with one:
derive its address from a program, and spend it by supplying the program and its
witness.

It says nothing about how the program is written. That is the job of the extensions that
depend on this one: [`simplicityhl`](../simplicityhl/README.md) names a program by its
SimplicityHL source, and [`sof`](../sof/README.md) by a compiled object. See
[decision 0005](../../docs/decisions/0005-simplicity-forms.md).

## Fields

None yet, so no manifest has to list `simplicity`. A manifest lists the extension whose
fields name its program: [`simplicityhl`](../simplicityhl/README.md) or
[`sof`](../sof/README.md).

## Rules

- A covenant's address is a taproot output whose script tree holds one Simplicity leaf,
  and any further leaves the manifest declares beside it.
- A wallet prunes the program against the transaction it is spending in, and checks the
  program's cost against the budget the witness gives it, before it signs.

## What the wallet must show

For each input and output that belongs to a covenant, the `utxo_types` entry it belongs
to, apart from the wallet's own funds.

A wallet is not expected to explain what a program does.

## What a wallet without it does

It refuses the manifest. It can't derive a covenant address, and it would otherwise fail
partway through an action.

Implementing the extension is not enough on Bitcoin. The node must also run Simplicity,
which is a matter of the wallet's configuration and of the chain it is pointed at:

- On Liquid, Simplicity is live and nothing needs configuring.
- On Bitcoin, Simplicity is a proposed soft fork. A wallet must be told that its node has
  it, and must check that claim against the chain before deriving a covenant address. On
  a chain without the soft fork a Simplicity leaf is an unknown leaf version, which
  consensus accepts from anyone, so a wrong claim costs the coins instead of a rejected
  broadcast.

## On chain

- **The leaf.** Leaf version `0xbe`, holding the program's commitment (its CMR). Leaf
  hashes are tagged for the chain they are on, so the same program has different
  addresses on Liquid and on Bitcoin.
- **The spend.** The witness stack is the witness, the program, the CMR and the control
  block.
- **Padding,** where a program's cost exceeds what its witness pays for:
  - on Bitcoin, one extra stack item, zero-filled and as small as will do, placed first;
  - on Liquid, the annex isn't relayed, so the program pads through a witness of its own.
- **Liquid:** Simplicity as activated on Elements.
- **Bitcoin:** BINANA 2026-0003. As of 2026-11-17 it is active only on the dedicated
  Simplicity signet and on a patched regtest, not on mainnet, testnet or the default
  signet.

## Not yet decided

- **A raw form.** A field naming a program by its encoded bytes, with witnesses as bits.
  See [decision 0005](../../docs/decisions/0005-simplicity-forms.md), "Left open".
- **Which chain a program is for, if `chain` is removed.** A program is written against
  one chain's jets, and today the manifest's `chain` says which.

## History

- **2026-12-15:** no manifest has to list `simplicity`. Listing an extension that
  depends on it stood for it.
- **2026-12-04:** first draft. Until now `simplicity` meant "compiles SimplicityHL", which
  is now [`simplicityhl`](../simplicityhl/README.md).
