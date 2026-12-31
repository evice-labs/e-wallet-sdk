// SPDX-License-Identifier: MIT OR Apache-2.0
//! Whatever the chain returns, the SDK answers with an error, not a crash.
use lez_nft_sdk::*;

fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

#[test]
fn noise_is_refused() {
    let net = Network::testnet();
    let program = net.mint_programs[4].1;
    let config = net.known[1].config;
    for seed in 0..20_000_u64 {
        let mut raw = noise(seed, (seed % 400) as usize);
        for first in [0, 1, 2, 3] {
            if let Some(b) = raw.first_mut() {
                *b = first;
            }
            assert!(Collection::check(&net, program, config, &raw, &raw).is_err());
            let _ = Collection::definition_read(&net, &raw);
            let _ = words_owner(&raw);
            let _ = PictureList::read(&raw);
            let _ = image_mime(&raw);
            let text = String::from_utf8_lossy(&raw);
            let _ = PictureSource::of(&text);
            let _ = prompt_words(&text);
            let _ = clean_text(&text);
            let mut f = FileFetch::new(
                &net,
                "cid://zz3MgqSM4z6K4Zy4bhjTiBm2LRTYtN77KeSBaZQrayhEprfS29we1",
            )
            .unwrap();
            let want = f.needs()[0];
            assert_eq!(f.add(want, &raw), Err(FileError::WrongTransaction));
        }
    }
}

#[test]
fn links_say_where_the_picture_is() {
    let ours = "zz3MgqSM4z6K4Zy4bhjTiBm2LRTYtN77KeSBaZQrayhEprfS29we1";
    for link in [
        ours.to_owned(),
        format!("cid://{ours}"),
        format!(" CID:{ours} "),
    ] {
        assert_eq!(
            PictureSource::of(&link),
            PictureSource::OnChain(ours.to_owned())
        );
    }
    for link in [
        "",
        "cid://zDvZRwzm2sDSvQQAuuGw5s3vzAuuiRmTEWLNLBezYXXmkZWxBDjh",
        "https://x.org/a.png",
        "é",
        "cidé",
    ] {
        assert_eq!(
            PictureSource::of(link),
            PictureSource::Other(link.to_owned())
        );
    }
}

#[test]
fn a_picture_list_never_gives_another_copys_picture() {
    let a = "cid://zz3MgqSM4z6K4Zy4bhjTiBm2LRTYtN77KeSBaZQrayhEprfS29we1";
    let b = "cid://zz3MgqSM55yNC17GLjvRzmeErPk7aSLj8hv5ngWbck32EKQxWGEQt";
    for text in [
        format!("pioneers-art-list/v1\n{a}\n{b}\n"),
        format!("pioneers-art-list/v1\r\n{a}\r\n{b}"),
    ] {
        let l = PictureList::read(text.as_bytes()).unwrap();
        assert_eq!((l.len(), l.cover()), (2, a));
        assert_eq!(
            (l.for_copy(0), l.for_copy(1), l.for_copy(2), l.for_copy(3)),
            (None, Some(a), Some(b), None)
        );
    }
    for bad in [
        "pioneers-art-list/v1\n",
        "pioneers-art-list/v1\n\n",
        "pioneers-art-list/v1\nhttps://x\n",
        "other\n",
    ] {
        assert_eq!(PictureList::read(bad.as_bytes()), None, "{bad:?}");
    }
}
