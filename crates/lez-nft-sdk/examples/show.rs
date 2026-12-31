// SPDX-License-Identifier: MIT OR Apache-2.0
//! Reads collections from LEZ testnet with the SDK, the way a wallet would. Read only.
//!
//! `cargo run -p lez-nft-sdk --example show`: every known collection, with its picture.
//! `… --example show -- <config> <holding>`: one collection, and the copy claimed into `holding`.
use base64::Engine as _;
use lez_nft_sdk::*;
use serde_json::{json, Value};

fn rpc(method: &str, params: Value) -> Result<Value, String> {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let reply: Value = ureq::post("https://testnet.lez.logos.co")
        .timeout(std::time::Duration::from_secs(20))
        .set("content-type", "application/json")
        .send_string(&body.to_string())
        .map_err(|e| e.to_string())?
        .into_string()
        .map_err(|e| e.to_string())
        .and_then(|t| serde_json::from_str(&t).map_err(|e| e.to_string()))?;
    reply
        .get("result")
        .cloned()
        .ok_or_else(|| reply.to_string())
}

fn state(r: Read) -> Result<Vec<u8>, String> {
    let program = r.program.to_string();
    let v = rpc(
        "getAccountView",
        json!([{"account_id": r.account.to_string(), "program_account_id": program}]),
    )?;
    let bytes = v["data"]["actor_states"][&program]
        .as_array()
        .cloned()
        .unwrap_or_default();
    Ok(bytes
        .iter()
        .filter_map(|n| n.as_u64().map(|n| n as u8))
        .collect())
}

fn file(net: &Network, uri: &str) -> Result<Vec<u8>, String> {
    let mut f = FileFetch::new(net, uri).map_err(|e| e.to_string())?;
    loop {
        let needs = f.needs();
        if needs.is_empty() {
            return f.finish().map_err(|e| e.to_string());
        }
        for hash in needs {
            let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
            let v = rpc("getTransaction", json!([hex]))?;
            let raw = base64::engine::general_purpose::STANDARD
                .decode(v[0].as_str().ok_or("not found")?)
                .map_err(|e| e.to_string())?;
            f.add(hash, &raw).map_err(|e| e.to_string())?;
        }
    }
}

fn show(net: &Network, config: AccountId, holding: Option<AccountId>) -> Result<(), String> {
    let (read, raw) = net
        .config_reads(config)
        .into_iter()
        .find_map(|r| match state(r) {
            Ok(s) if s.is_empty() => None,
            other => Some(other.map(|s| (r, s))),
        })
        .ok_or("no such collection")??;
    let def = state(Collection::definition_read(net, &raw).map_err(|e| e.to_string())?)?;
    let c = Collection::check(net, read.program, config, &raw, &def).map_err(|e| e.to_string())?;
    if let Some(k) = net.known.iter().find(|k| k.config == config) {
        assert_eq!(k.definition, c.definition, "the built-in list is wrong");
    }
    println!(
        "{} ({:?}): {} of {} claimed, price {}",
        clean_text(&c.name),
        c.version,
        c.minted,
        c.copies,
        c.price
    );
    let copy = match holding.and_then(|h| Some((h, c.copy_read(&h)?))) {
        Some((h, r)) => CopyInfo::read(&c, &h, &state(r)?),
        None => None,
    };
    if holding.is_some() {
        println!("  copy: {copy:?}");
    }
    let (uri, number) = match Picture::of(&c, copy.as_ref()) {
        Picture::Own(PictureSource::OnChain(cid)) => (cid, None),
        Picture::Collection(PictureSource::OnChain(cid)) => (cid, copy.map(|c| c.number)),
        Picture::Drawn {
            prompt,
            cover: PictureSource::OnChain(cid),
        } => {
            println!("  drawn from: {prompt}");
            (cid, None)
        }
        other => return Err(format!("picture elsewhere: {other:?}")),
    };
    let mut bytes = file(net, &uri)?;
    if let Some(list) = PictureList::read(&bytes) {
        println!("  a picture for each of {} copies", list.len());
        let one = number
            .map_or(Some(list.cover()), |n| list.for_copy(n))
            .ok_or("no picture for this copy")?;
        bytes = file(net, one)?;
    }
    println!(
        "  picture: {} bytes, {}",
        bytes.len(),
        image_mime(&bytes).ok_or("not a picture")?
    );
    Ok(())
}

fn main() {
    let net = Network::testnet();
    let args: Vec<AccountId> = std::env::args()
        .skip(1)
        .map(|a| a.parse().expect("an account id"))
        .collect();
    let configs = if args.is_empty() {
        net.known.iter().map(|k| k.config).collect()
    } else {
        vec![args[0]]
    };
    let mut failed = false;
    for c in configs {
        if let Err(e) = show(&net, c, args.get(1).copied()) {
            println!("{c}: {e}");
            failed = true;
        }
    }
    std::process::exit(i32::from(failed));
}
