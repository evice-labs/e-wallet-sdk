//! Program decoder for LEZ v0.4.x `programs/nft` (`nft_core::Message`).

use super::{DecodedInstruction, ProgramDecoder};

use lee::AccountId;
use nft_core::Message;

use crate::nft::{decode_nft_message, default_nft_program_id};

pub struct NftDecoder;

impl NftDecoder {
    pub fn name() -> &'static str {
        "nft"
    }

    pub fn decode_message(program_id: &AccountId, data: &[u8]) -> Option<DecodedInstruction> {
        let msg = decode_nft_message(data).ok()?;
        let program = hex::encode(program_id.to_bytes());
        match msg {
            Message::NewDefinition {
                name,
                printable_supply,
                metadata,
                master,
            } => Some(DecodedInstruction {
                program,
                operation: "NewDefinition".into(),
                fields: vec![
                    ("Name".into(), name),
                    ("PrintableSupply".into(), printable_supply.to_string()),
                    (
                        "MetadataStandard".into(),
                        format!("{:?}", metadata.standard),
                    ),
                    ("MetadataUri".into(), metadata.uri),
                    ("Creators".into(), metadata.creators),
                    ("MasterHolding".into(), master.to_string()),
                ],
                raw: data.to_vec(),
            }),
            Message::InitializeHolding { definition } => Some(DecodedInstruction {
                program,
                operation: "InitializeHolding".into(),
                fields: vec![("Definition".into(), definition.to_string())],
                raw: data.to_vec(),
            }),
            Message::Transfer { to } => Some(DecodedInstruction {
                program,
                operation: "Transfer".into(),
                fields: vec![("Recipient".into(), to.to_string())],
                raw: data.to_vec(),
            }),
            Message::PrintNft { to } => Some(DecodedInstruction {
                program,
                operation: "PrintNft".into(),
                fields: vec![("Recipient".into(), to.to_string())],
                raw: data.to_vec(),
            }),
            Message::Burn { amount } => Some(DecodedInstruction {
                program,
                operation: "Burn".into(),
                fields: vec![("Amount".into(), amount.to_string())],
                raw: data.to_vec(),
            }),
            Message::ReadState => Some(DecodedInstruction {
                program,
                operation: "ReadState".into(),
                fields: vec![],
                raw: data.to_vec(),
            }),
        }
    }
}

impl ProgramDecoder for NftDecoder {
    fn program_ids(&self) -> Vec<AccountId> {
        vec![default_nft_program_id()]
    }

    fn decode(&self, program_id: &AccountId, data: &[u8]) -> Option<DecodedInstruction> {
        Self::decode_message(program_id, data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nft_core::{MetadataStandard, NftMetadata};

    #[test]
    fn decodes_all_nft_core_messages() {
        let decoder = NftDecoder;
        let prog = default_nft_program_id();
        let target = AccountId::new([5u8; 32]);

        let transfer_bytes = borsh::to_vec(&Message::Transfer { to: target }).unwrap();
        let d_transfer = decoder.decode(&prog, &transfer_bytes).unwrap();
        assert_eq!(d_transfer.operation, "Transfer");
        assert_eq!(d_transfer.fields[0].1, target.to_string());

        let init_bytes = borsh::to_vec(&Message::InitializeHolding { definition: target }).unwrap();
        let d_init = decoder.decode(&prog, &init_bytes).unwrap();
        assert_eq!(d_init.operation, "InitializeHolding");

        let print_bytes = borsh::to_vec(&Message::PrintNft { to: target }).unwrap();
        let d_print = decoder.decode(&prog, &print_bytes).unwrap();
        assert_eq!(d_print.operation, "PrintNft");

        let burn_bytes = borsh::to_vec(&Message::Burn { amount: 1 }).unwrap();
        let d_burn = decoder.decode(&prog, &burn_bytes).unwrap();
        assert_eq!(d_burn.operation, "Burn");
        assert_eq!(d_burn.fields[0].1, "1");

        let new_def_bytes = borsh::to_vec(&Message::NewDefinition {
            name: "Logos".into(),
            printable_supply: 10,
            metadata: NftMetadata {
                standard: MetadataStandard::Simple,
                uri: "logos://xyz".into(),
                creators: "Team".into(),
            },
            master: target,
        })
        .unwrap();
        let d_new = decoder.decode(&prog, &new_def_bytes).unwrap();
        assert_eq!(d_new.operation, "NewDefinition");

        let read_bytes = borsh::to_vec(&Message::ReadState).unwrap();
        assert_eq!(
            decoder.decode(&prog, &read_bytes).unwrap().operation,
            "ReadState"
        );

        assert!(decoder.decode(&prog, &[0xff, 0x00]).is_none());
    }
}
