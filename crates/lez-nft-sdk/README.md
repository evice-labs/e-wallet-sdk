# LEZ NFT SDK, 0.1.0

A Rust crate for LEZ wallets: show and claim NFTs of the Logos NFT mint programs (v1 to v5), such
as Logos Pioneers, Zombies and the game prizes, and any collection people make with them.

The NFTs are ordinary ones of Logos's reference NFT program (`DCRRy1…mw6w`). A wallet that supports
that program already lists and sends them. This crate adds the rest:

| You get | From |
|---|---|
| Which collection it is, checked against the chain | `Collection::check` |
| The copy's number, and its note or prompt | `Collection::copy_read`, `CopyInfo::read` |
| Its picture, stored on LEZ | `Picture::of`, `FileFetch` |
| A claim, ready for the person to approve | `Collection::claim` |

It makes no network calls and holds no keys. It names what to read and what to sign; the wallet does
both. Testnet only (LEZ 0.4.1), not audited.

## Show an NFT

`examples/show.rs` is the whole flow in one file, against the live testnet.

1. The holding names its `definition`. `net.config_of(&definition)` gives the collection's config
   account if it is a known one. The chain has no link from a definition back to its config, so for
   other collections add them to `net.known`, or ask the person for the config. The public list at
   `https://lez.itsremi.app/faucet/pioneers/collections` has the ones people listed; it is a hint,
   and `Collection::check` decides. Without a config you can still show the definition's own name and
   picture.
2. Read `net.config_reads(config)`. The one that isn't empty is the collection's.
3. Read `Collection::definition_read(..)`, then call `Collection::check(..)`.
4. Read `collection.copy_read(&holding)` and pass it to `CopyInfo::read`.

## Pictures

**Our `cid://` links are not Logos Storage links.** The files are in LEZ transactions, so a Logos
Storage node doesn't have them. `PictureSource::of(link)` tells the two apart. The link is also the
picture itself, not a JSON file about it.

In Wallez, `sdk_engine::media::resolve_lez_picture` does all of this.

`FileFetch` names the transactions to read, and checks every byte against the link. If the file is a
`PictureList`, each copy has its own picture: use `for_copy(number)`. Check `image_mime` before
showing anything.

`Picture::Drawn` is a copy made from a prompt (Zombies). Its picture is drawn by the collection's own
app and isn't stored anywhere, so show the prompt with the collection's picture.

## Claim an NFT

```rust
let plan = collection.claim(payer, holding, None)?;            // v5: Some("pink mohawk")
```

Send `plan.message` to `plan.program` with `plan.accounts` in order; the first account is the one
called. `Access::Signs` accounts are the wallet's own.

`sdk_engine::nft::minted::claim_mentions(&plan)` gives the mentions `propose_pub_tx` takes (root
index 0).

- `holding` is a public account with no NFT in it: one account holds one NFT. Make a fresh one.
- Save `holding` before sending. If the answer is lost, read the holding (and for v5
  `collection.words_read(prompt)`) before trying again, or the person may pay twice.
- For v5, `words_read` also says whether someone has those words already.
- `plan.gas_limit` is set where one was measured. Otherwise simulate first.
- `ClaimError::MinterOnly`: a prize that only the game's referee gives out. Hide the claim button.

## Known limits

- A copy's number and note stay with the account that claimed it. After a transfer they can't be
  found from the new account: show the number as unknown.
- Claims go into a public account. To hold the NFT privately, send it to a private account after.
- Making a collection, and private proofs of holding one, are not in this version.

## Tests

`cargo test -p lez-nft-sdk`. `tests/real_claims.json` has claims from LEZ testnet, of all five mint
versions. The SDK must rebuild each with the same accounts, signers and bytes (a v4 minter's note
aside), and refuse the one the chain refused.
