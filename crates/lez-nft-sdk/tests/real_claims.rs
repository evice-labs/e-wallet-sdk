// SPDX-License-Identifier: MIT OR Apache-2.0
//! Claims LEZ testnet accepted (or refused only for who sent them), rebuilt by the SDK: the same
//! accounts, the same signers, the same bytes.
use lee_core::account::AccountId;
use lez_nft_sdk::{Access, ClaimAccount, ClaimError, Collection, MintVersion, Network, Note};
use serde_json::Value;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn id(b: &[u8]) -> AccountId {
    AccountId::new(b.try_into().unwrap())
}
fn fixtures() -> Vec<Value> {
    serde_json::from_str(include_str!("real_claims.json")).unwrap()
}
fn field(v: &Value, k: &str) -> Vec<u8> {
    unhex(v[k].as_str().unwrap())
}
fn collection(net: &Network, f: &Value) -> Collection {
    let (state, def) = (field(f, "config_state"), field(f, "definition_state"));
    let mut c = Collection::check(
        net,
        id(&field(f, "program")),
        id(&field(f, "config")),
        &state,
        &def,
    )
    .unwrap();
    // A collection that sold out since still rebuilds its old claims.
    c.minted = 0;
    c
}

#[test]
fn plans_match_claims_on_chain() {
    let net = Network::testnet();
    let native = [0_u8; 32];
    let mut seen = std::collections::BTreeSet::new();
    for f in fixtures() {
        let c = collection(&net, &f);
        let message = field(&f, "message");
        let (payer, holding) = (id(&message[1..33]), id(&message[33..65]));
        let prompt = (c.version == MintVersion::V5)
            .then(|| String::from_utf8(message[69..].to_vec()).unwrap());
        if c.minter.is_some_and(|m| m != payer) {
            // The chain refused this one (block 28536); so does the SDK.
            assert_eq!(c.claim(payer, holding, None), Err(ClaimError::MinterOnly));
            continue;
        }
        let plan = c.claim(payer, holding, prompt.as_deref()).unwrap();
        // A v4 minter writes a note; a wallet's own claim has none.
        if c.version == MintVersion::V4 {
            assert_eq!(plan.message[..65], message[..65]);
        } else {
            assert_eq!(plan.message, message);
        }
        for a in &plan.accounts {
            if let Access::Program(seed) = a.access {
                let seed = lez_nft_sdk::PdaSeed::new(seed);
                assert_eq!(AccountId::for_public_pda(&plan.program, &seed), a.account);
            }
        }
        let mut ours: Vec<(Vec<u8>, Vec<u8>, bool)> = plan
            .accounts
            .iter()
            .map(|a: &ClaimAccount| {
                // A minter claims into someone else's open holding, which doesn't sign.
                let signs =
                    a.access == Access::Signs && !(c.minter.is_some() && a.account == holding);
                (
                    a.account.value().to_vec(),
                    a.program.map_or(native.to_vec(), |p| p.value().to_vec()),
                    signs,
                )
            })
            .collect();
        ours.sort();
        let theirs: Vec<_> = f["actors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| {
                (
                    unhex(a[0].as_str().unwrap()),
                    unhex(a[1].as_str().unwrap()),
                    a[2] == 1,
                )
            })
            .collect();
        assert_eq!(ours, theirs, "{:?} block {}", c.version, f["block"]);
        assert_eq!(plan.program.value().to_vec(), field(&f, "program"));
        seen.insert(c.version);
    }
    println!("versions compared: {seen:?}");
    assert_eq!(seen.len(), 5, "a claim of every mint version");
}

#[test]
fn records_and_words_read_back() {
    let net = Network::testnet();
    for f in fixtures() {
        let c = collection(&net, &f);
        let holding = id(&field(&f, "message")[33..65]);
        assert_eq!(
            c.copy_read(&holding).is_some(),
            c.version != MintVersion::V1
        );
        let Some(raw) = f["copy_state"].as_str().map(unhex) else {
            continue;
        };
        let copy = lez_nft_sdk::CopyInfo::read(&c, &holding, &raw).unwrap();
        assert!(copy.number >= 1);
        // Another account never gets this copy's number.
        assert_eq!(lez_nft_sdk::CopyInfo::read(&c, &c.definition, &raw), None);
        if let Note::Prompt(p) = &copy.note {
            let words = f["words_state"].as_str().map(unhex).unwrap();
            assert_eq!(
                lez_nft_sdk::words_owner(&words),
                lez_nft_sdk::WordsOwner::Copy {
                    holding,
                    number: copy.number
                }
            );
            assert_eq!(p.as_bytes(), &field(&f, "message")[69..]);
        }
    }
}

#[test]
fn claims_that_would_fail_are_refused_before_signing() {
    let net = Network::testnet();
    let me = id(&[7; 32]);
    let holding = id(&[8; 32]);
    for f in fixtures() {
        let mut c = collection(&net, &f);
        if c.minter.is_some() {
            assert_eq!(c.claim(me, holding, None), Err(ClaimError::MinterOnly));
        } else if c.version == MintVersion::V5 {
            assert_eq!(c.claim(me, holding, None), Err(ClaimError::NeedsPrompt));
            assert_eq!(
                c.claim(me, holding, Some("789")),
                Err(ClaimError::BadPrompt)
            );
            c.minted = u64::MAX;
            assert_eq!(c.claim(me, holding, Some("king")), Err(ClaimError::SoldOut));
        } else {
            assert_eq!(
                c.claim(me, holding, Some("king")),
                Err(ClaimError::NoPrompt)
            );
        }
    }
}

#[test]
fn a_changed_collection_is_refused() {
    let net = Network::testnet();
    for f in fixtures() {
        let (p, cfg) = (id(&field(&f, "program")), id(&field(&f, "config")));
        let (state, def) = (field(&f, "config_state"), field(&f, "definition_state"));
        // Version, salt, staging account, definition, master.
        for i in 0..129 {
            let mut bad = state.clone();
            bad[i] ^= 1;
            assert!(
                Collection::check(&net, p, cfg, &bad, &def).is_err(),
                "byte {i}"
            );
        }
        assert!(Collection::check(&net, p, cfg, &state, &[]).is_err());
        assert!(Collection::check(&net, p, id(&[1; 32]), &state, &def).is_err());
        assert!(Collection::check(&net, cfg, cfg, &state, &def).is_err());
    }
}
