//! NFTs of the Logos NFT mint programs (`lez-nft-sdk`): claim plans as Wallez mentions.

use crate::request::{PubTxIdentity, PubTxMention};
use lez_nft_sdk::{Access, ClaimPlan};

/// The mentions of a claim, for `propose_pub_tx` / `send_pub_tx` with root index 0.
pub fn claim_mentions(plan: &ClaimPlan) -> Vec<PubTxMention> {
    plan.accounts
        .iter()
        .map(|a| {
            let (identity, authorizes) = match a.access {
                Access::Signs => (
                    PubTxIdentity::Public {
                        account_id: a.account,
                    },
                    true,
                ),
                Access::Declared => (
                    PubTxIdentity::PublicNoSign {
                        account_id: a.account,
                    },
                    false,
                ),
                Access::Program(seed) => (
                    PubTxIdentity::PublicPda {
                        pda_program: plan.program,
                        seed,
                    },
                    false,
                ),
            };
            PubTxMention {
                identity,
                program_id: a
                    .program
                    .unwrap_or(lee_core::native_token::NATIVE_TOKEN_PROGRAM_ID),
                authorizes,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use lez_nft_sdk::{AccountId, ClaimAccount};

    #[test]
    fn only_the_wallets_own_accounts_sign() {
        let id = |n: u8| AccountId::new([n; 32]);
        let account = |n, program, access| ClaimAccount {
            account: id(n),
            program,
            access,
        };
        let plan = ClaimPlan {
            program: id(1),
            payer: id(2),
            holding: id(3),
            accounts: vec![
                account(4, Some(id(1)), Access::Program([9; 32])),
                account(5, Some(id(6)), Access::Declared),
                account(3, Some(id(6)), Access::Signs),
                account(2, None, Access::Signs),
            ],
            message: vec![],
            price: 0,
            gas_limit: None,
        };
        let m = claim_mentions(&plan);
        assert_eq!(
            m.iter().map(|m| m.authorizes).collect::<Vec<_>>(),
            [false, false, true, true]
        );
        assert_eq!(
            m[0].identity,
            PubTxIdentity::PublicPda {
                pda_program: id(1),
                seed: [9; 32]
            }
        );
        assert_eq!(m[2].identity, PubTxIdentity::Public { account_id: id(3) });
        assert_eq!(
            m[3].program_id,
            lee_core::native_token::NATIVE_TOKEN_PROGRAM_ID
        );
    }
}
