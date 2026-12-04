# `nostr`

- **Status:** draft
- **Depends on:** `embed`, and through it `liquid`

## Summary

Lets a manifest have the wallet sign a nostr event and carry it in an output's
rangeproof. The manifest gives the event's unsigned fields and names a wallet key. The
wallet fills in `pubkey`, `id` and `sig` when it builds the transaction, so what reaches
the chain is a complete NIP-01 event that a relay will accept.

Because the event is signed where it is written, anything that later republishes it to
a relay is only a transport: it can't forge events for the author. The manifest never
carries a secret.

## Fields

`nostr.event` inside an output's [`embed.rangeproof`](../embed/README.md):

| Field | Required | Meaning |
|---|---|---|
| `content` | yes | The event's content |
| `kind` | no | `1`, a text note (the default), or `30023`, a long-form article |
| `tags` | no | The event's tags, each an array of strings whose first element is the tag name |
| `created_at` | no | Unix seconds. Defaults to the moment the transaction is built |
| `sign_with` | no | The wallet key that signs: `"wallet"` (the default) or a NIP-06 path, `m/44h/1237h/<account>h/0/0` |

```json
{ "id": "post", "destination": "wallet", "amount_sat": "1000",
  "embed.rangeproof": { "nostr.event": {
    "kind": 1,
    "content": "{params.content}",
    "tags": [["t", "liquid"]],
    "sign_with": "wallet"
  } } }
```

`content`, `sign_with`, `created_at` and every element of every tag may be an expression
in braces, evaluated before signing.

A manifest that uses this lists `"requires": ["embed", "nostr"]`. The event sits inside
`embed.rangeproof`, and each extension is listed by name. It lists `liquid` as well if it
has a `liquid.` field.

## Rules

- Every rule of [`embed`](../embed/README.md) applies to the output.
- `kind` is `1` or `30023`. No other kind may be signed. An event is signed because a
  manifest says so, and a kind that rewrites a profile or a contact list, or deletes
  other events, can't be made clear on a payment screen.
- `sign_with` is `"wallet"` or a NIP-06 path, or an expression that gives one of
  them. No other key may sign. The signer's public key is published as the event's
  author, so a manifest must not be able to name the key behind one of the wallet's
  addresses.
- The signed event must fit in the 3125 bytes `embed` allows. The `id`, `pubkey` and
  `sig` and the event's own punctuation take at least 333 of them, which leaves at most
  2792 for the content and tags.
- `created_at` is part of what the event id commits to. Set it only when a reproducible
  id matters.

## What the wallet must show

Before signing, for each event:

- that the wallet is about to sign a nostr event, and with which of its keys;
- the kind, by number and by name;
- `created_at`, if the manifest sets it;
- every tag, in full, written so that one tag can't pass for two;
- the whole content and its length in bytes.

Nothing is summarised or cut short. The event's `id` and `sig` need not be shown: they
exist only once the event is built, and neither is what a user is reading for.

## What a wallet without it does

It refuses the manifest. A wallet that implements `embed` but has no nostr signer has
nothing to put in the rangeproof, and must not send the output without the event.

## On chain

The `embed` payload is the signed event as JSON, in the form NIP-01 defines, with nothing
around it. A reader that recovers a payload can tell it is an event by parsing it and
checking the id and signature.

- **NIP-01** for the event's structure, serialisation, id and signature.
- **NIP-06** for deriving a nostr key from the wallet's seed.

How an event travels from a rangeproof to a relay is outside this extension.

## History

- **2026-12-15:** a manifest lists `embed` beside `nostr`. Listing `nostr` stood for it.
- **2026-12-04:** first draft. `rangeproof_embed.nostr`, which was in the unreleased
  format `0.3.1`, becomes `nostr.event` inside `embed.rangeproof`.
