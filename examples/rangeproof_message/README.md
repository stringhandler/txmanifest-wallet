# rangeproof_message

Carry a message inside a confidential output's value rangeproof, on Liquid.

Elements signs every confidential output's value rangeproof over a message supplied by
whoever builds the transaction, and uses only the first 64 bytes of it (the asset id and
the asset blinding factor). The rest is recovered verbatim by a rewind and is readable
only by the holder of the output's blinding key. The proof is the same size either way,
so about 3125 bytes per output are free: the transaction's size and fee don't change.

Any confidential output may carry one, with `rangeproof_embed`:

```jsonc
// plain text; params.X / instance.X references are resolved first
"rangeproof_embed": "hello from inside a rangeproof"
"rangeproof_embed": { "message": "params.note" }

// raw bytes, in the same dialect as an OP_RETURN `data` field
"rangeproof_embed": { "data": { "parts": [ { "type": "u64", "value": "params.seq" } ] } }

// a nostr event, signed at build time with a key this wallet derives
"rangeproof_embed": { "nostr": {
  "kind": 1,
  "content": "params.content",
  "tags": [["t", "liquid"]],
  "sign_with": "wallet"          // or a BIP32 path
} }
```

For the nostr form the wallet fills in `pubkey`, `id` and `sig`, so what lands on chain is
a complete NIP-01 event a relay will accept. The manifest never carries a secret:
`sign_with` names a wallet key, and the nostr identity is that key's x-only pubkey, the
one `info` prints. The wallet's oracle key is refused: an oracle key signs attestations
and nothing else.

A manifest with a `rangeproof_embed` declares `"requires": ["embed"]`, so a
wallet that can't write a rangeproof's message refuses it up front instead of sending the
output without one. The nostr form adds `"nostr"`, for a wallet with no nostr signer.

A message only exists on a confidential output. `validate` rejects one on a change,
OP_RETURN, burn, fee or `script_hash` destination, or on an output that sets
`"confidential": false`.

## Actions

| Action | What it does |
|--------|--------------|
| `Send` | Pay a confidential address with a plain-text message only the recipient can read. |
| `Post` | Publish a signed nostr event in the output's rangeproof. |

```sh
tx-manifest-wallet run examples/rangeproof_message/txmanifest.json Send --wallet wallet.json
tx-manifest-wallet sync --wallet wallet.json
tx-manifest-wallet read-messages --wallet wallet.json
```

`read-messages` reads only the wallet's own outputs, since the blinding key is what
unlocks a message. Send to one of your own confidential addresses to read it back.

The frame is byte-compatible with
[`liquidrangeproof`](https://github.com/stringhandler/liquidrangeproof) and the
`liquid-nostr-bridge` relay, so outputs written here can be read by those tools.
