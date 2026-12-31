// SPDX-License-Identifier: MIT OR Apache-2.0
//! Claiming a copy: the one public transaction to show the person, sign and send.

use std::fmt;

use lee_core::{account::AccountId, program::PdaSeed};
use mint_core::{
    config_seed, copy_seed, master_seed, mintable_words, words_pda, words_seed, MintMessage,
    MintMessageV4, WordsRecord,
};

use crate::{Collection, MintVersion, Read};

/// How the transaction uses an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// One of the wallet's own accounts: it signs.
    Signs,
    /// Declared only, not signed for.
    Declared,
    /// The mint program's own account, declared by its seed (`PdaSeed::new(seed)`); not signed for.
    Program([u8; 32]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimAccount {
    pub account: AccountId,
    /// Whose state in the account is used. `None` is its LEZ balance.
    pub program: Option<AccountId>,
    pub access: Access,
}

/// A public transaction: call `program` in the first account with `message`, declaring
/// `accounts` in this order. `payer` pays the fee.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimPlan {
    pub program: AccountId,
    pub payer: AccountId,
    pub holding: AccountId,
    pub accounts: Vec<ClaimAccount>,
    pub message: Vec<u8>,
    /// What the person pays besides the fee, in LEZ base units.
    pub price: u128,
    /// A gas limit that is always enough, when one was measured. Otherwise simulate first.
    pub gas_limit: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimError {
    SoldOut,
    /// Only the collection's minter gives out copies (a game's prizes, for example).
    MinterOnly,
    /// This collection's copies are made from a prompt.
    NeedsPrompt,
    /// This collection takes no prompt.
    NoPrompt,
    /// Not 1 to 120 plain characters with a word in them.
    BadPrompt,
}

impl fmt::Display for ClaimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SoldOut => "All copies are taken.",
            Self::MinterOnly => "Only this collection's minter can give out its copies.",
            Self::NeedsPrompt => "Type a few words to make this NFT from.",
            Self::NoPrompt => "This collection's NFTs aren't made from words.",
            Self::BadPrompt => {
                "Use 1 to 120 plain letters, numbers and signs, with at least one word."
            }
        })
    }
}

impl std::error::Error for ClaimError {}

/// The words of a prompt, as the program compares them: "Pink mohawk!" and "pink MOHAWK" are the
/// same. `None` when the prompt can't be used.
#[must_use]
pub fn prompt_words(prompt: &str) -> Option<String> {
    String::from_utf8(mintable_words(prompt.as_bytes())?).ok()
}

/// Who has a prompt's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WordsOwner {
    Free,
    /// Copy `number`, claimed into `holding`. If that is the holding you were claiming into, your
    /// earlier claim landed: don't send another.
    Copy {
        holding: AccountId,
        number: u64,
    },
    /// Taken, by a record that can't be read.
    Unreadable,
}

/// Reads the state of [`Collection::words_read`]'s account.
#[must_use]
pub fn words_owner(state: &[u8]) -> WordsOwner {
    if state.is_empty() {
        return WordsOwner::Free;
    }
    WordsRecord::decode(state).map_or(WordsOwner::Unreadable, |r| WordsOwner::Copy {
        holding: r.holding,
        number: r.number,
    })
}

/// 1.5 times the heaviest v5 claim measured (182,712 cycles).
const PROMPT_CLAIM_GAS: u64 = 273_000;

impl Collection {
    /// The account that says whether a prompt's words are taken. Read it before claiming, and
    /// again before a second try.
    pub fn words_read(&self, prompt: &str) -> Result<Read, ClaimError> {
        if self.version != MintVersion::V5 {
            return Err(ClaimError::NoPrompt);
        }
        let words = mintable_words(prompt.as_bytes()).ok_or(ClaimError::BadPrompt)?;
        Ok(Read {
            account: words_pda(&self.mint_program, &self.config, &words),
            program: self.mint_program,
        })
    }

    /// Claims one copy into `holding`, paid by `payer`. `prompt` is for v5 collections only.
    ///
    /// `holding` must be a public account of this wallet with no NFT state yet: an account holds
    /// one NFT. Save it before sending, so a claim whose answer was lost can be found again.
    pub fn claim(
        &self,
        payer: AccountId,
        holding: AccountId,
        prompt: Option<&str>,
    ) -> Result<ClaimPlan, ClaimError> {
        if self.minter.is_some_and(|m| m != payer) {
            return Err(ClaimError::MinterOnly);
        }
        let words = match (self.version == MintVersion::V5, prompt) {
            (true, Some(p)) => Some(mintable_words(p.as_bytes()).ok_or(ClaimError::BadPrompt)?),
            (true, None) => return Err(ClaimError::NeedsPrompt),
            (false, Some(_)) => return Err(ClaimError::NoPrompt),
            (false, None) => None,
        };
        if self.sold_out() {
            return Err(ClaimError::SoldOut);
        }

        let (mint, nft) = (self.mint_program, self.nft_program);
        let by_seed = |seed: PdaSeed, program| ClaimAccount {
            account: AccountId::for_public_pda(&mint, &seed),
            program: Some(program),
            access: Access::Program(seed.as_ref().try_into().expect("a seed is 32 bytes")),
        };
        let mut accounts = vec![
            by_seed(config_seed(&self.salt, &self.staging), mint),
            ClaimAccount {
                account: self.definition,
                program: Some(nft),
                access: Access::Declared,
            },
            by_seed(master_seed(&self.salt, &self.staging), nft),
            ClaimAccount {
                account: holding,
                program: Some(nft),
                access: Access::Signs,
            },
        ];
        // The payer's balance: for the price, and as the minter's signature.
        if self.price > 0 || self.minter.is_some() {
            accounts.push(ClaimAccount {
                account: payer,
                program: None,
                access: Access::Signs,
            });
        }
        if self.price > 0 {
            accounts.push(ClaimAccount {
                account: self.treasury,
                program: None,
                access: Access::Declared,
            });
        }
        if self.version.records_copies() {
            accounts.push(by_seed(copy_seed(&self.config, &holding), mint));
        }
        if let Some(words) = &words {
            accounts.push(by_seed(words_seed(&self.config, words), mint));
        }

        let message = if self.version >= MintVersion::V4 {
            borsh::to_vec(&MintMessageV4::Claim {
                payer,
                to: holding,
                note: prompt.unwrap_or_default().as_bytes().to_vec(),
            })
        } else {
            borsh::to_vec(&MintMessage::Claim { payer, to: holding })
        }
        .expect("writing to memory does not fail");

        Ok(ClaimPlan {
            program: mint,
            payer,
            holding,
            accounts,
            message,
            price: self.price,
            gas_limit: (words.is_some() && self.price == 0).then_some(PROMPT_CLAIM_GAS),
        })
    }
}
