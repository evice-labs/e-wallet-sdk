// SPDX-License-Identifier: MIT OR Apache-2.0
//! A collection, read from its config account and checked against its NFT definition.

use std::fmt;

use lee_core::account::AccountId;
use mint_core::{
    config_pda, copy_pda, definition_pda, master_pda,
    nft_wire::{NftMetadata, MAX_CREATORS_LEN, MAX_NAME_LEN, MAX_URI_LEN},
    MintStateV3, MAX_DESCRIPTION_LEN,
};

use crate::{MintVersion, Network, Read};

/// A collection that passed [`Collection::check`]. Its texts are the creator's own words: show
/// them as plain text (see [`crate::clean_text`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Collection {
    pub version: MintVersion,
    pub mint_program: AccountId,
    pub nft_program: AccountId,
    pub config: AccountId,
    /// The NFT definition: what an NFT holding names as its collection.
    pub definition: AccountId,
    pub name: String,
    pub description: String,
    /// The collection's picture; see [`crate::PictureSource`].
    pub uri: String,
    /// In LEZ base units; 0 is free.
    pub price: u128,
    pub treasury: AccountId,
    /// How many copies there can be, and how many are claimed.
    pub copies: u128,
    pub minted: u64,
    /// The only account that gives out copies, when there is one.
    pub minter: Option<AccountId>,
    pub(crate) salt: [u8; 32],
    pub(crate) staging: AccountId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectionError {
    /// The program is not one of the network's mint programs.
    UnknownProgram,
    /// The config account is empty or can't be read.
    Unreadable,
    /// The accounts the config names are not its own.
    WrongAccounts,
    /// The NFT definition is missing, unreadable or says something else.
    DefinitionMismatch,
}

impl fmt::Display for CollectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownProgram => "This collection was not made with a known mint program.",
            Self::Unreadable => "This collection could not be read.",
            Self::WrongAccounts => "This collection's accounts don't belong to it.",
            Self::DefinitionMismatch => "This collection doesn't match its NFT definition.",
        })
    }
}

impl std::error::Error for CollectionError {}

impl Collection {
    /// The NFT definition to read for a config, before [`Collection::check`].
    pub fn definition_read(net: &Network, config_state: &[u8]) -> Result<Read, CollectionError> {
        let state = MintStateV3::decode_any(config_state).ok_or(CollectionError::Unreadable)?;
        Ok(Read {
            account: state.definition,
            program: net.nft_program,
        })
    }

    /// Checks a collection: `config_state` is `mint_program`'s state in `config`, and
    /// `definition_state` the NFT program's state in the account [`Collection::definition_read`]
    /// names.
    pub fn check(
        net: &Network,
        mint_program: AccountId,
        config: AccountId,
        config_state: &[u8],
        definition_state: &[u8],
    ) -> Result<Self, CollectionError> {
        let version = net
            .mint_version(&mint_program)
            .ok_or(CollectionError::UnknownProgram)?;
        let s = MintStateV3::decode_any(config_state)
            .filter(|s| {
                s.version == version.state_version()
                    && s.supply >= 1
                    && s.name.len() <= MAX_NAME_LEN
                    && s.uri.len() <= MAX_URI_LEN
                    && s.description.len() <= MAX_DESCRIPTION_LEN
            })
            .ok_or(CollectionError::Unreadable)?;
        if config != config_pda(&mint_program, &s.salt, &s.staging)
            || s.definition != definition_pda(&mint_program, &s.salt, &s.staging)
            || s.master != master_pda(&mint_program, &s.salt, &s.staging)
        {
            return Err(CollectionError::WrongAccounts);
        }
        let (name, supply, metadata) =
            decode_definition(definition_state).ok_or(CollectionError::DefinitionMismatch)?;
        if name != s.name || supply != s.supply || metadata.uri != s.uri {
            return Err(CollectionError::DefinitionMismatch);
        }
        Ok(Self {
            version,
            mint_program,
            nft_program: net.nft_program,
            config,
            definition: s.definition,
            name: s.name,
            description: s.description,
            uri: s.uri,
            price: s.price,
            treasury: s.treasury,
            // The master keeps one unit.
            copies: s.supply - 1,
            minted: s.minted,
            minter: s.minter,
            salt: s.salt,
            staging: s.staging,
        })
    }

    #[must_use]
    pub fn sold_out(&self) -> bool {
        u128::from(self.minted) >= self.copies
    }

    /// Where the number and note of the copy claimed by `holding` are kept. `None` for a v1
    /// collection, which records neither.
    #[must_use]
    pub fn copy_read(&self, holding: &AccountId) -> Option<Read> {
        self.version.records_copies().then(|| Read {
            account: copy_pda(&self.mint_program, &self.config, holding),
            program: self.mint_program,
        })
    }
}

/// `NftState::Definition` of the reference NFT program: tag 0, name, supply, metadata.
fn decode_definition(bytes: &[u8]) -> Option<(String, u128, NftMetadata)> {
    let (tag, rest) = bytes.split_first()?;
    if *tag != 0 {
        return None;
    }
    borsh::from_slice::<(String, u128, NftMetadata)>(rest)
        .ok()
        .filter(|(_, _, m)| m.creators.len() <= MAX_CREATORS_LEN)
}
