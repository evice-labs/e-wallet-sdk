// SPDX-License-Identifier: MIT OR Apache-2.0
//! Show and claim NFTs of the LNS Jef NFT SDK mint programs (v1–v5) in any LEZ wallet.
//!
//! The NFTs themselves live in Logos's reference NFT program, which a wallet may support already.
//! This crate adds what the mint programs put on top: which collection a copy is from, its
//! number, its note or prompt, its picture, and how to claim one.
//!
//! It does no network access and holds no keys. It says which accounts and transactions to read
//! and what to sign; the wallet reads, asks the person, signs and sends. Everything read from the
//! chain is treated as untrusted: nothing here panics on it.

mod claim;
mod collection;
mod copy;
mod network;
mod picture;

pub use claim::{
    prompt_words, words_owner, Access, ClaimAccount, ClaimError, ClaimPlan, WordsOwner,
};
pub use collection::{Collection, CollectionError};
pub use copy::{clean_text, CopyInfo, GameNote, Note};
pub use lee_core::{account::AccountId, program::PdaSeed};
pub use network::{Known, MintVersion, Network, Read};
pub use picture::{
    image_mime, FileError, FileFetch, Picture, PictureList, PictureSource, DEFAULT_MAX_FILE_BYTES,
};
