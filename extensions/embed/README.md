# `embed`

- **Status:** draft
- **Depends on:** `liquid`

## Summary

Lets an output carry a message inside its value rangeproof. Only the holder of the
output's blinding key can read it. The proof is the same size with or without a message,
so the transaction's size and fee don't change.

Elements signs every confidential output's rangeproof over a message chosen by whoever
builds the transaction, and uses only the first 64 bytes of it. The rest is recovered
unchanged when the proof is rewound. This extension writes there.

## Fields

`embed.rangeproof` on an output, in one of these forms:

| Form | Meaning |
|---|---|
| `"some text"` or `{ "message": "some text" }` | UTF-8 text |
| `{ "data": ... }` | Raw bytes, written as an OP_RETURN `data` field is: hex, a `concat(...)` expression in braces, or a typed `{ "parts": [...] }` layout |
| `{ "nostr.event": { ... } }` | Added by the [`nostr`](../nostr/README.md) extension |

```json
{ "id": "payment", "destination": "{params.recipient}", "amount_sat": "{params.amount}",
  "embed.rangeproof": { "message": "{params.note}" } }
```

## Rules

- The output must be one that will be confidential. `embed.rangeproof` is invalid on a
  change, OP_RETURN, burn, `liquid.fee` or `script_hash` destination, and on an output
  with `"liquid.confidential": false`.
- The object form carries exactly one key.
- The payload is at most 3125 bytes. A longer one is an error, never truncated: a literal
  is measured when the manifest is validated, and anything else when the transaction is
  built.
- Text follows the [rule for every value](../../docs/expressions.md#where-expressions-appear).
  In braces it is an expression, `"{params.note}"`, which must resolve. With no brace it
  is literal, whatever it looks like. It is not a template: `"paid {params.amount}"` is
  an error.

## What the wallet must show

The whole message, before signing, for each output that carries one:

- for text, every line of it and its length in bytes;
- for raw bytes, all of them, in hex, and their length.

Nothing is summarised or cut short. A shortened message would let a manifest put the
part that matters past the cut.

Text comes from a manifest or a param, so a wallet must show it in a way that can't move
the cursor, reorder the screen or pass for the wallet's own output.

## What a wallet without it does

It refuses the manifest. A stock blinder writes its own rangeproof message, so a wallet
that can't replace it would build a valid transaction, send the funds, and drop the
message without saying so.

## On chain

The message field of the output's value rangeproof, after the 64 bytes Elements uses
(the asset id and the asset blinding factor), holds one frame:

```text
magic "LRPM" (4 bytes) | version (1 byte) | length (2 bytes, LE) | payload | crc32 (4 bytes, LE)
```

- `version` is `1`.
- `length` is the payload's length in bytes.
- The message field holds 3200 bytes in all, which is what Elements' rangeproofs allow.
  After the 64-byte prefix and 11 bytes of framing, 3125 are left for the payload.

To read a message, a wallet rewinds the rangeproof with the output's blinding key, skips
the first 64 bytes, and checks the magic, the version and the checksum. An output with no
frame carries no message.

This layout is useful to any Liquid wallet, including one that doesn't read manifests, so
it should move to an ELIP. This document would then cite it.

## History

- **2026-12-15:** a message is computed only when it is written in braces. It was
  computed when the whole string was a reference.
- **2026-12-04:** first draft. `rangeproof_embed`, which was in the unreleased format
  `0.3.1`, becomes `embed.rangeproof`.
