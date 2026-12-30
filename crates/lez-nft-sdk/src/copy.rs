// SPDX-License-Identifier: MIT OR Apache-2.0
//! What is recorded about one copy: its number, and its note or prompt.

use lee_core::account::AccountId;
use mint_core::{mintable_words, CopyRecordV2, MAX_NOTE_LEN};
use serde_json::{Map, Value};

use crate::{picture::chunk_uri, Collection, MintVersion};

const MAX_ROWS: usize = 6;
const MAX_LABEL_CHARS: usize = 24;
const MAX_VALUE_CHARS: usize = 48;
const MAX_CID_CHARS: usize = 128;

/// One copy, as recorded when it was claimed.
///
/// The record stays with the account that claimed the copy. After a transfer the new holder has
/// no record: show "number unknown" then, never a guess.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyInfo {
    /// 1 for the first copy claimed.
    pub number: u64,
    pub note: Note,
}

/// What is written on a copy. Someone else's text, whoever wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Note {
    None,
    /// The prompt a v5 copy was made from, as typed. Printable ASCII.
    Prompt(String),
    /// A game's note.
    Game(GameNote),
    /// A note in no known form.
    Other(Vec<u8>),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GameNote {
    /// The game's LNS name.
    pub game: Option<String>,
    /// This copy's own picture (`cid://…`).
    pub picture: Option<String>,
    /// What to show, as label and value, in order.
    pub rows: Vec<(String, String)>,
}

impl CopyInfo {
    /// Reads the state of [`Collection::copy_read`]'s account. `None` when there is no record
    /// for `holding` in this collection.
    #[must_use]
    pub fn read(collection: &Collection, holding: &AccountId, state: &[u8]) -> Option<Self> {
        let r = CopyRecordV2::decode_any(state)?;
        if r.config != collection.config || r.holding != *holding || r.number == 0 {
            return None;
        }
        Some(Self {
            number: r.number,
            note: Note::read(collection.version, r.note),
        })
    }
}

impl Note {
    fn read(version: MintVersion, raw: Vec<u8>) -> Self {
        if raw.is_empty() {
            return Self::None;
        }
        if version == MintVersion::V5 {
            // Only what the program accepts is a prompt, so it is ASCII.
            return match (mintable_words(&raw), String::from_utf8(raw)) {
                (Some(_), Ok(prompt)) => Self::Prompt(prompt),
                (_, Ok(text)) => Self::Other(text.into_bytes()),
                (_, Err(e)) => Self::Other(e.into_bytes()),
            };
        }
        match game_note(&raw) {
            Some(note) => Self::Game(note),
            None => Self::Other(raw),
        }
    }
}

fn game_note(raw: &[u8]) -> Option<GameNote> {
    if raw.len() > MAX_NOTE_LEN {
        return None;
    }
    let v: Value = serde_json::from_slice(raw).ok()?;
    let o = v.as_object()?;
    let rows = match o.get("v")?.as_u64()? {
        1 => v1_rows(o),
        2 => o.get("rows").map(v2_rows).unwrap_or_default(),
        _ => return None,
    };
    Some(GameNote {
        game: text(o, "game", 64),
        picture: o
            .get("picture")
            .and_then(Value::as_str)
            .filter(|p| p.len() <= MAX_CID_CHARS)
            .and_then(chunk_uri),
        rows,
    })
}

fn v1_rows(o: &Map<String, Value>) -> Vec<(String, String)> {
    let number = |key: &str| o.get(key).and_then(Value::as_u64);
    [
        ("Character", text(o, "character", MAX_VALUE_CHARS)),
        ("Score", number("score").map(|n| n.to_string())),
        ("Time", number("time_ms").map(run_time)),
        ("Lives lost", number("lives_lost").map(|n| n.to_string())),
    ]
    .into_iter()
    .filter_map(|(label, value)| Some((label.to_owned(), value?)))
    .collect()
}

/// `[[label, value], …]`. A row that is too long is left out, not cut: a cut value could read as
/// another one.
fn v2_rows(v: &Value) -> Vec<(String, String)> {
    let cell = |v: &Value, max: usize| {
        let clean = clean_text(v.as_str()?);
        (1..=max).contains(&clean.chars().count()).then_some(clean)
    };
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| match row.as_array()?.as_slice() {
            [label, value] => Some((cell(label, MAX_LABEL_CHARS)?, cell(value, MAX_VALUE_CHARS)?)),
            _ => None,
        })
        .take(MAX_ROWS)
        .collect()
}

fn text(o: &Map<String, Value>, key: &str, max: usize) -> Option<String> {
    let clean = clean_text(o.get(key)?.as_str()?);
    (1..=max).contains(&clean.chars().count()).then_some(clean)
}

/// `512250` ms is `8:32.25`.
fn run_time(ms: u64) -> String {
    let h = ms / 10;
    format!("{}:{:02}.{:02}", h / 6000, h / 100 % 60, h % 100)
}

/// Text without control characters or the ones that reorder what is shown around them.
#[must_use]
pub fn clean_text(raw: &str) -> String {
    let reorders = |c: char| matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    raw.chars()
        .filter(|c| !c.is_control() && !reorders(*c))
        .collect::<String>()
        .trim()
        .to_owned()
}
