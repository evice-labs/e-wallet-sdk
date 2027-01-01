// SPDX-License-Identifier: MIT OR Apache-2.0
//! Every picture must stay as it is, square for square: people own them.

use sha2::{Digest, Sha256};
use zombie_art::{MAX_TEXT, SIDE, draw, tidy};

/// Made by the Zombies app's own painter. The ones marked `font` were also drawn by the collection's
/// font, a separate program.
const PICTURES: [(&str, &str); 12] = [
    (
        "",
        "b18ade06ffa05950ccd031bc9df39e598d438e976bf9961c438cae64419145a1",
    ),
    (
        "zombies",
        "f083a9af48d6ee8d364f9eee7d553be100f5d201f8241b74439bc409434595a1",
    ),
    (
        "magic skeleton king",
        "107794a64b52d91f3f3960828cd29bedfa6ba71834cafe1048f22784a6387ff9",
    ),
    (
        "Pink Mohawk, 2 horns!",
        "ae0f206e287c2c1b901363b93d4a1ec8c02c978b6185a3eaaab122e10c3e94c4",
    ),
    // font
    (
        "pink mohawk 3d glasses",
        "428111d8c2a1c81168a929fa74d239edaa9c7407a67ae0136e53a43eed4557a4",
    ),
    // font
    (
        "One BIG eye, 2 horns & a xyzzqq hat",
        "041c03b5e6bf7add55e0738dc71267ac2e910b737a9a2cf364b7dae59a3bd88a",
    ),
    // font
    (
        "bloody king",
        "cdb0308b1a2e58b31b146eb1c2e35abcf03d5c4afc968ce6b182f727ff333515",
    ),
    // font
    (
        "Don't 0 arms!  3D",
        "9161562386eb7a23a1b1d8a855e68651dae6f3e60da40834daf4d005be91ae5d",
    ),
    (
        "no hair, green skin, 3 eyes",
        "bdb2d28548221d8b1e3f018a639e6b5b049068f3cd8880b7e25765247a10d83a",
    ),
    (
        "cowboy hat and gold chain",
        "c9b1554bf0ee97a3764632b45bb096cd6dd488c1564bcfc6dd4dd08c594120d6",
    ),
    (
        "red wizard with a beard",
        "bbb661fb27e60dc01ebdf91b3b245de19cc7dbe65d2652ca87d1229016e1b8b9",
    ),
    (
        "xyzzqq qqxyz",
        "b42784f9645d6dcfe132008ba07e54439e10bbf9821653358e2b2d1a63a6756b",
    ),
];

#[test]
fn the_pictures_are_the_collections_own() {
    for (prompt, sha) in PICTURES {
        let rgb = draw(prompt);
        assert_eq!(rgb.len(), SIDE * SIDE * 3);
        assert_eq!(hex::encode(Sha256::digest(&rgb)), sha, "{prompt}");
    }
}

#[test]
fn the_same_words_are_the_same_zombie() {
    assert_eq!(tidy("Pink Mohawk, 2 horns!"), "pink mohawk two horns");
    assert_eq!(
        draw("Pink Mohawk, 2 horns!"),
        draw("pink MOHAWK two  horns")
    );
    for (prompt, _) in PICTURES {
        assert_eq!(tidy(&tidy(prompt)), tidy(prompt));
    }
}

#[test]
fn the_tidy_words_draw_what_the_prompt_draws() {
    // The longest prompts the mint program takes, and the ones that grow most.
    let longest = [
        "3 ".repeat(60),
        "3a".repeat(60),
        "0".repeat(120),
        "king ".repeat(24),
    ];
    for prompt in longest
        .iter()
        .map(String::as_str)
        .chain(PICTURES.map(|p| p.0))
    {
        assert!(tidy(prompt).len() < MAX_TEXT);
        assert_eq!(draw(&tidy(prompt)), draw(prompt), "{prompt}");
    }
    // The last word counts, however long the words became.
    assert_ne!(
        draw(&tidy(&format!("{}a", "3".repeat(119)))),
        draw(&tidy(&"3".repeat(119)))
    );
}

#[test]
fn takes_any_text() {
    for text in [
        "\u{0}",
        "🧟🧟",
        "3",
        "3 - d",
        "0123456789",
        "''''",
        "\u{202e}gnik",
    ] {
        assert_eq!(draw(text).len(), SIDE * SIDE * 3);
    }
    // Far longer than the mint program takes: the rest is ignored.
    let long = "a king ".repeat(10_000);
    let cut: String = long.chars().take(MAX_TEXT).collect();
    assert_eq!(draw(&long), draw(&cut));
}
