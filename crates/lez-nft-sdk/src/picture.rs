// SPDX-License-Identifier: MIT OR Apache-2.0
//! Pictures. Ours are stored on LEZ itself (ChunkTech), in transactions, not on Logos Storage,
//! although both are written `cid://…`. The CID says which one it is.

use std::{collections::BTreeMap, fmt};

use lee_core::account::AccountId;
use lez_chunk_core::{
    decode_cid, encode_cid, sha256, validate_manifest, verify_and_reassemble, Instruction,
    Manifest, PieceData,
};

use crate::{Collection, CopyInfo, Network, Note};

const LIST_MAGIC: &str = "pioneers-art-list/v1";
const MAX_LIST_ENTRIES: usize = 1_000;
const MAX_LIST_BYTES: usize = 128 * 1024;

/// The largest file [`FileFetch::new`] accepts, stored or unpacked.
pub const DEFAULT_MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Where a picture link points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PictureSource {
    /// On LEZ: fetch with [`FileFetch`]. The value is the CID, without `cid://`.
    OnChain(String),
    /// Anything else (Logos Storage, a web address, empty): the wallet's own rules apply.
    Other(String),
}

impl PictureSource {
    #[must_use]
    pub fn of(uri: &str) -> Self {
        match on_chain_hash(uri) {
            Some(hash) => Self::OnChain(encode_cid(&hash)),
            None => Self::Other(uri.trim().to_owned()),
        }
    }
}

fn on_chain_hash(uri: &str) -> Option<[u8; 32]> {
    let t = uri.trim();
    let bare = match t.get(..4) {
        Some(p) if p.eq_ignore_ascii_case("cid:") => {
            let rest = &t[4..];
            rest.strip_prefix("//").unwrap_or(rest)
        }
        _ => t,
    };
    // A CID is about 54 characters; base58 is slow on long text.
    (bare.len() <= 128).then(|| decode_cid(bare).ok())?
}

pub(crate) fn chunk_uri(uri: &str) -> Option<String> {
    on_chain_hash(uri).map(|h| format!("cid://{}", encode_cid(&h)))
}

/// What to show for one copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Picture {
    /// This copy's own picture.
    Own(PictureSource),
    /// The collection's link. If the file turns out to be a [`PictureList`], pick this copy's
    /// entry from it.
    Collection(PictureSource),
    /// The copy's picture is drawn from its prompt by the collection's own app, and isn't stored.
    /// Show the prompt, with the collection's picture as the cover.
    Drawn {
        prompt: String,
        cover: PictureSource,
    },
}

impl Picture {
    #[must_use]
    pub fn of(collection: &Collection, copy: Option<&CopyInfo>) -> Self {
        let cover = PictureSource::of(&collection.uri);
        match copy.map(|c| &c.note) {
            Some(Note::Prompt(prompt)) => Self::Drawn {
                prompt: prompt.clone(),
                cover,
            },
            Some(Note::Game(g)) if g.picture.is_some() => {
                Self::Own(PictureSource::of(g.picture.as_deref().unwrap_or_default()))
            }
            _ => Self::Collection(cover),
        }
    }
}

/// One picture per copy: a small text file a collection's link may point at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PictureList(Vec<String>);

impl PictureList {
    /// `None` when `file` is no list (it is then the picture itself) or a broken one.
    #[must_use]
    pub fn read(file: &[u8]) -> Option<Self> {
        if file.len() > MAX_LIST_BYTES {
            return None;
        }
        let text = std::str::from_utf8(file).ok()?;
        let mut lines = text.strip_suffix('\n').unwrap_or(text).split('\n');
        let trim = |l: &str| l.strip_suffix('\r').unwrap_or(l).to_owned();
        if trim(lines.next()?) != LIST_MAGIC {
            return None;
        }
        let entries = lines
            .take(MAX_LIST_ENTRIES + 1)
            .map(|l| chunk_uri(&trim(l)))
            .collect::<Option<Vec<_>>>()?;
        (1..=MAX_LIST_ENTRIES)
            .contains(&entries.len())
            .then_some(Self(entries))
    }

    /// The first picture, which stands for the whole collection.
    #[must_use]
    pub fn cover(&self) -> &str {
        &self.0[0]
    }

    /// Copy `number`'s picture. `None` when the list has none: never another copy's.
    #[must_use]
    pub fn for_copy(&self, number: u64) -> Option<&str> {
        let i = usize::try_from(number.checked_sub(1)?).ok()?;
        self.0.get(i).map(String::as_str)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The type of a picture, from its first bytes. `None`: don't show it.
#[must_use]
pub fn image_mime(bytes: &[u8]) -> Option<&'static str> {
    match bytes {
        [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, ..] => Some("image/png"),
        [0xff, 0xd8, 0xff, ..] => Some("image/jpeg"),
        [b'G', b'I', b'F', b'8', b'7' | b'9', b'a', ..] => Some("image/gif"),
        [b'R', b'I', b'F', b'F', _, _, _, _, b'W', b'E', b'B', b'P', ..] => Some("image/webp"),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileError {
    /// Not a link to a file on LEZ.
    NotOnChain,
    /// The transaction is not the one asked for, or was not sent to a file program.
    WrongTransaction,
    TooLarge,
    /// The file doesn't match its own hashes.
    Damaged(String),
}

impl fmt::Display for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotOnChain => f.write_str("This link is not a file on LEZ."),
            Self::WrongTransaction => f.write_str("The network returned the wrong transaction."),
            Self::TooLarge => f.write_str("This file is too large to show."),
            Self::Damaged(why) => write!(f, "This file is damaged: {why}"),
        }
    }
}

impl std::error::Error for FileError {}

/// Fetches one file from LEZ without doing the network calls itself:
///
/// 1. [`FileFetch::needs`] names transactions; read each with `getTransaction` (hash in hex; the
///    reply's first item is the transaction in base64).
/// 2. Give the bytes to [`FileFetch::add`]. Repeat until `needs` is empty.
/// 3. [`FileFetch::finish`] checks the whole file and returns it.
///
/// Every byte is checked against the CID, so the node that answers need not be trusted.
#[derive(Debug, Clone)]
pub struct FileFetch {
    programs: Vec<AccountId>,
    max_bytes: u64,
    manifest_hash: [u8; 32],
    manifest: Option<(AccountId, Manifest)>,
    pieces: BTreeMap<[u8; 32], PieceData>,
}

impl FileFetch {
    pub fn new(net: &Network, uri: &str) -> Result<Self, FileError> {
        Self::with_limit(net, uri, DEFAULT_MAX_FILE_BYTES)
    }

    pub fn with_limit(net: &Network, uri: &str, max_bytes: u64) -> Result<Self, FileError> {
        Ok(Self {
            programs: net.chunk_programs.clone(),
            max_bytes,
            manifest_hash: on_chain_hash(uri).ok_or(FileError::NotOnChain)?,
            manifest: None,
            pieces: BTreeMap::new(),
        })
    }

    /// The transactions still to read; they can be read at the same time.
    #[must_use]
    pub fn needs(&self) -> Vec<[u8; 32]> {
        let Some((_, m)) = &self.manifest else {
            return vec![self.manifest_hash];
        };
        let mut out: Vec<_> = m
            .piece_txs
            .iter()
            .filter(|h| !self.pieces.contains_key(*h))
            .copied()
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Adds the transaction `hash`, as the network returned it.
    pub fn add(&mut self, hash: [u8; 32], transaction: &[u8]) -> Result<(), FileError> {
        let (program, message) =
            root_message(transaction, &hash).ok_or(FileError::WrongTransaction)?;
        let instruction = borsh::from_slice::<Instruction>(message)
            .map_err(|_| FileError::Damaged("it can't be read".to_owned()))?;
        match (&self.manifest, instruction) {
            (None, Instruction::Manifest(m)) if hash == self.manifest_hash => {
                if !self.programs.contains(&program) {
                    return Err(FileError::WrongTransaction);
                }
                validate_manifest(&m).map_err(FileError::Damaged)?;
                if m.total_size.max(m.original_size) > self.max_bytes {
                    return Err(FileError::TooLarge);
                }
                self.manifest = Some((program, m));
            }
            (
                Some((p, m)),
                Instruction::Piece {
                    root,
                    index,
                    total,
                    data,
                },
            ) if *p == program && m.piece_txs.contains(&hash) => {
                self.pieces.insert(
                    hash,
                    PieceData {
                        root,
                        index,
                        total,
                        data,
                    },
                );
            }
            _ => return Err(FileError::WrongTransaction),
        }
        Ok(())
    }

    /// The file, once [`FileFetch::needs`] is empty.
    pub fn finish(self) -> Result<Vec<u8>, FileError> {
        let (_, m) = self
            .manifest
            .ok_or_else(|| FileError::Damaged("nothing was read yet".to_owned()))?;
        let pieces = m
            .piece_txs
            .iter()
            .map(|h| self.pieces.get(h).cloned())
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| FileError::Damaged("a piece is missing".to_owned()))?;
        verify_and_reassemble(&m, &pieces).map_err(FileError::Damaged)
    }
}

/// The program and message of a public LEZ 0.4.1 transaction whose hash is `hash`.
///
/// Layout: tag 0, then actors (65 bytes each), authorized accounts (32), promotions (8) and
/// private signers (64), each after a u32 count; then the root actor (account and program) and the
/// message after its u32 length. The hash covers everything after the tag.
fn root_message<'a>(tx: &'a [u8], hash: &[u8; 32]) -> Option<(AccountId, &'a [u8])> {
    let (tag, body) = tx.split_first()?;
    if *tag != 0 || sha256(body) != *hash {
        return None;
    }
    let mut rest = body;
    for item in [65, 32, 8, 64] {
        let n = take_len(&mut rest)?;
        take(&mut rest, n.checked_mul(item)?)?;
    }
    let root = take(&mut rest, 64)?;
    let program: [u8; 32] = root[32..].try_into().ok()?;
    let n = take_len(&mut rest)?;
    Some((AccountId::new(program), take(&mut rest, n)?))
}

fn take<'a>(rest: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = (rest.get(..n)?, rest.get(n..)?);
    *rest = tail;
    Some(head)
}

fn take_len(rest: &mut &[u8]) -> Option<usize> {
    let n: [u8; 4] = take(rest, 4)?.try_into().ok()?;
    usize::try_from(u32::from_le_bytes(n)).ok()
}
