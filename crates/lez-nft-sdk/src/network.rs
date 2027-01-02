// SPDX-License-Identifier: MIT OR Apache-2.0
//! The program ids of one network. Use [`Network::testnet`], or fill in your own.

use lee_core::account::AccountId;

/// Which mint program a collection was made with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MintVersion {
    /// Anyone claims. Copies are not numbered on chain.
    V1,
    /// V1, and each copy's number is recorded.
    V2,
    /// V2, and a collection may name the only account that gives out copies.
    V3,
    /// V3, and that account may write a note on each copy.
    V4,
    /// Each copy is made from a prompt; the same words belong to one copy only.
    V5,
}

impl MintVersion {
    #[must_use]
    pub fn records_copies(self) -> bool {
        self != Self::V1
    }

    /// The version byte this program writes in its collection accounts.
    pub(crate) fn state_version(self) -> u8 {
        match self {
            Self::V1 | Self::V2 => mint_core::MINT_STATE_VERSION,
            _ => mint_core::MINT_STATE_V3_VERSION,
        }
    }
}

/// One account state to read: `program`'s state in `account`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Read {
    pub account: AccountId,
    pub program: AccountId,
}

/// A collection to look for: its NFT definition and its config account. A hint only: it is
/// checked against the chain by [`crate::Collection::check`] like any other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Known {
    pub definition: AccountId,
    pub config: AccountId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    /// Logos's reference NFT program.
    pub nft_program: AccountId,
    pub mint_programs: Vec<(MintVersion, AccountId)>,
    /// The programs pictures are stored with (ChunkTech).
    pub chunk_programs: Vec<AccountId>,
    /// Collections a wallet can recognise without asking anyone. Add your own.
    pub known: Vec<Known>,
}

fn id(text: &str) -> AccountId {
    text.parse().expect("a built-in id is base58 of 32 bytes")
}

impl Network {
    /// The official LEZ 0.4.1 testnet.
    #[must_use]
    pub fn testnet() -> Self {
        let known = |definition: &str, config: &str| Known {
            definition: id(definition),
            config: id(config),
        };
        Self {
            nft_program: id("DCRRy1brERFcJyHeUXHi84MLrwBB2gxM53kuT9Wxmw6w"),
            mint_programs: vec![
                (
                    MintVersion::V1,
                    id("ExAMVE3LNeCgUhiSgLKot338XW8eSmSicb1SZTVUKBXN"),
                ),
                (
                    MintVersion::V2,
                    id("23eARzbKafnY943Ve2tyQ2rN8UTsn2TFFwsT5aY5836K"),
                ),
                (
                    MintVersion::V3,
                    id("7k5RtUxNEGzSGVLJMJxdNbT3mTqpwx8jZDtkKbvzxbpx"),
                ),
                (
                    MintVersion::V4,
                    id("2FrbT6PkM9En9ZkYV8CYxVwNXRRqibEsKvnv1PmXngP9"),
                ),
                (
                    MintVersion::V5,
                    id("A87cJcWrp5w4t5ttMogoz6b43TKdTnFGgcBfnAeUAjj2"),
                ),
            ],
            chunk_programs: vec![
                id("Gh1qTEPBjXcSTrWFuyG5vH3WqtKYesMCHoALGCjKCRVb"),
                id("G6P3usoP91WiTi8ZnvtMLfPgayK5z8wCtoXqC4uJmCHE"),
            ],
            known: vec![
                // Wallez Pioneer Edition
                known(
                    "BJYkfhU5ECH3myGBSP1nR3S3GcXeiC5ZMnmYgBZ8hoNK",
                    "BKvXYBmZhrGegEkU5g8nyg6vHVwgNaT4XQQzvrnheUjU",
                ),
                // Logos Pioneers
                known(
                    "BbxXG4eshE44L9CyyRfvGp9Cf8RucgEMoaNBWgDJk4mb",
                    "H25kNSuciWPV3rpNLVWGXCwDCik3AiQfUqc1H2JkRZHK",
                ),
                // Zombies
                known(
                    "DtnjynQJF1bWBmHztbKET5oKUxkBGGcpYoKDmJRSbVnb",
                    "8BarYWtk4qp7bnenJspmy6vKbXTeNaf5PFpRuFQArvx8",
                ),
                // Santa Run Completion
                known(
                    "GMXMrzxPGUChufZjTKQoCxQpPxHAGeMtqnhGnwow4sgo",
                    "7AqYKzSyprCQsza39wT2vbMsUthP7MDEvvWWuQyJKT7Y",
                ),
                // Santa Run Finishers
                known(
                    "r5ZgjoemqKexyehEA8FxJUuG3yByHAP7Rqhz7YKi29g",
                    "9yjzHJBrrmurM22tvVG7NGAZYsh28yxd1zKhaHDDf5vX",
                ),
                // Gauntlet Run Finishers
                known(
                    "8txFF6wdRoe529AWqUGbH6Z2cF3xeTJ2pNZ8SuUALeGz",
                    "5rgtCwddmHHBQUGVx4urwegDGtBundP7Qca8y99LHHSX",
                ),
            ],
        }
    }

    #[must_use]
    pub fn mint_version(&self, program: &AccountId) -> Option<MintVersion> {
        self.mint_programs
            .iter()
            .find(|(_, p)| p == program)
            .map(|(v, _)| *v)
    }

    /// The config account of a held NFT's collection, when it is a known one.
    #[must_use]
    pub fn config_of(&self, definition: &AccountId) -> Option<AccountId> {
        self.known
            .iter()
            .find(|k| k.definition == *definition)
            .map(|k| k.config)
    }

    /// The reads that find `config`: one per mint program. At most one has any state; pass that
    /// one's program and bytes to [`crate::Collection::check`].
    #[must_use]
    pub fn config_reads(&self, config: AccountId) -> Vec<Read> {
        self.mint_programs
            .iter()
            .map(|(_, program)| Read {
                account: config,
                program: *program,
            })
            .collect()
    }
}
