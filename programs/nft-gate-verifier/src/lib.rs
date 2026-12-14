//! On-chain LEZ actor program verifying **Wallez-NFT-Membership-v1** proofs via
//! the shared deterministic `#![no_std]` [`nft_membership_verifier`] crate.

use borsh::{BorshDeserialize, BorshSerialize};
use lee_core::program::{ProgramEvent, ReceiveInput, Response};
use nft_membership_verifier::{
    MAX_RING_SIZE, VerificationRequest, VerificationSnapshot, VerifyError,
    compute_collection_set_root, decode_non_identity_point, verify_membership_proof,
};
use sha2::{Digest, Sha256};

/// Persistent on-chain state stored in the NFT gate actor account.
#[derive(Debug, Clone, PartialEq, Eq, Default, BorshSerialize, BorshDeserialize)]
pub struct GateState {
    pub initialized: bool,
    pub nft_program_id: [u8; 32],
    pub collection_id: [u8; 32],
    pub anchor_block_id: u64,
    pub member_keys: Vec<[u8; 32]>,
    pub set_root: [u8; 32],
    pub used_context_nullifiers: Vec<([u8; 32], [u8; 32])>,
    pub revoked_epoch_tags: Vec<[u8; 32]>,
    pub verified_action_count: u64,
}

/// Instructions handled by `nft-gate-verifier`.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum GateMessage {
    InitializeGate {
        nft_program_id: [u8; 32],
        collection_id: [u8; 32],
        anchor_block_id: u64,
        initial_members: Vec<[u8; 32]>,
    },
    RegisterMembers {
        anchor_block_id: u64,
        new_members: Vec<[u8; 32]>,
    },
    VerifyAndGate {
        expected_context_id: [u8; 32],
        current_block_hint: u64,
        submission_id: [u8; 32],
        proof: Box<nft_membership_verifier::MembershipProof>,
    },
}

/// Anonymous on-chain event emitted upon successful membership verification.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct GateVerifiedEvent {
    pub submission_id: [u8; 32],
    pub collection_id: [u8; 32],
    pub context_id: [u8; 32],
    pub context_nullifier: [u8; 32],
    pub epoch: u64,
    pub action_index: u64,
}

/// Deterministic errors produced by the gate verifier actor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateError {
    AlreadyInitialized,
    NotInitialized,
    Unauthorized,
    DeserializationFailed,
    SerializationFailed,
    InvalidMemberKey,
    DuplicateMemberKey,
    RingTooLarge,
    NonMonotonicAnchor,
    InvalidWindow,
    Verification(VerifyError),
}

impl GateError {
    /// Returns a stable error string matching `VerifyError::code()` for verification
    /// failures so host and zkVM guest diagnostics match 1:1.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::AlreadyInitialized => "ALREADY_INITIALIZED",
            Self::NotInitialized => "NOT_INITIALIZED",
            Self::Unauthorized => "UNAUTHORIZED",
            Self::DeserializationFailed => "DESERIALIZATION_FAILED",
            Self::SerializationFailed => "SERIALIZATION_FAILED",
            Self::InvalidMemberKey => "INVALID_MEMBER_KEY",
            Self::DuplicateMemberKey => "DUPLICATE_MEMBER_KEY",
            Self::RingTooLarge => "RING_TOO_LARGE",
            Self::NonMonotonicAnchor => "NON_MONOTONIC_ANCHOR",
            Self::InvalidWindow => "INVALID_WINDOW",
            Self::Verification(v) => v.code(),
        }
    }
}

/// Computes the canonical 8-byte LEZ event selector for `nft_gate_verifier::GateVerified`.
#[must_use]
pub fn gate_verified_selector() -> [u8; 8] {
    let hash = Sha256::digest(b"nft_gate_verifier::GateVerified");
    let mut selector = [0_u8; 8];
    selector.copy_from_slice(&hash[..8]);
    selector
}

fn validate_and_append_members(
    existing: &mut Vec<[u8; 32]>,
    additions: &[[u8; 32]],
) -> Result<(), GateError> {
    if existing.len().saturating_add(additions.len()) > MAX_RING_SIZE {
        return Err(GateError::RingTooLarge);
    }
    for key in additions {
        decode_non_identity_point(key).map_err(|_| GateError::InvalidMemberKey)?;
        if existing.contains(key) {
            return Err(GateError::DuplicateMemberKey);
        }
        existing.push(*key);
    }
    Ok(())
}

/// Checked actor handler shared across unit tests and the RISC0 guest entrypoint.
pub fn handle_message_checked(input: &ReceiveInput) -> Result<Response, GateError> {
    let mut state: GateState = if input.pre_state.is_empty() {
        GateState::default()
    } else {
        borsh::from_slice(&input.pre_state).map_err(|_| GateError::DeserializationFailed)?
    };

    let msg: GateMessage =
        borsh::from_slice(&input.message).map_err(|_| GateError::DeserializationFailed)?;

    match msg {
        GateMessage::InitializeGate {
            nft_program_id,
            collection_id,
            anchor_block_id,
            initial_members,
        } => {
            if state.initialized {
                return Err(GateError::AlreadyInitialized);
            }
            if !input.is_authorized() {
                return Err(GateError::Unauthorized);
            }

            let mut members = Vec::with_capacity(initial_members.len());
            validate_and_append_members(&mut members, &initial_members)?;

            let set_root = compute_collection_set_root(
                &nft_program_id,
                &collection_id,
                anchor_block_id,
                &members,
            );

            state.initialized = true;
            state.nft_program_id = nft_program_id;
            state.collection_id = collection_id;
            state.anchor_block_id = anchor_block_id;
            state.member_keys = members;
            state.set_root = set_root;

            let post_bytes = borsh::to_vec(&state).map_err(|_| GateError::SerializationFailed)?;
            Ok(Response::set_state(post_bytes))
        }
        GateMessage::RegisterMembers {
            anchor_block_id,
            new_members,
        } => {
            if !state.initialized {
                return Err(GateError::NotInitialized);
            }
            if !input.is_authorized() {
                return Err(GateError::Unauthorized);
            }
            if anchor_block_id < state.anchor_block_id {
                return Err(GateError::NonMonotonicAnchor);
            }

            validate_and_append_members(&mut state.member_keys, &new_members)?;
            state.anchor_block_id = anchor_block_id;
            state.set_root = compute_collection_set_root(
                &state.nft_program_id,
                &state.collection_id,
                anchor_block_id,
                &state.member_keys,
            );

            let post_bytes = borsh::to_vec(&state).map_err(|_| GateError::SerializationFailed)?;
            Ok(Response::set_state(post_bytes))
        }
        GateMessage::VerifyAndGate {
            expected_context_id,
            current_block_hint,
            submission_id,
            proof,
        } => {
            if !state.initialized {
                return Err(GateError::NotInitialized);
            }

            let request = VerificationRequest {
                expected_nft_program_id: state.nft_program_id,
                expected_collection_id: state.collection_id,
                expected_context_id,
            };
            let snapshot = VerificationSnapshot {
                anchor_block_id: state.anchor_block_id,
                current_block: current_block_hint,
                ring_keys: &state.member_keys,
                expected_set_root: state.set_root,
                used_context_nullifiers: &state.used_context_nullifiers,
                revoked_epoch_tags: &state.revoked_epoch_tags,
            };

            let verified = verify_membership_proof(&proof, &request, &snapshot)
                .map_err(GateError::Verification)?;

            state
                .used_context_nullifiers
                .push((verified.context_id, verified.context_nullifier));
            for tag in &verified.prior_revocation_tags {
                if !state.revoked_epoch_tags.contains(tag) {
                    state.revoked_epoch_tags.push(*tag);
                }
            }
            state.verified_action_count = state.verified_action_count.saturating_add(1);

            let event_payload = GateVerifiedEvent {
                submission_id,
                collection_id: verified.collection_id,
                context_id: verified.context_id,
                context_nullifier: verified.context_nullifier,
                epoch: verified.epoch,
                action_index: state.verified_action_count,
            };
            let event_data =
                borsh::to_vec(&event_payload).map_err(|_| GateError::SerializationFailed)?;
            let post_bytes = borsh::to_vec(&state).map_err(|_| GateError::SerializationFailed)?;

            let response = Response::set_state(post_bytes)
                .event(ProgramEvent {
                    selector: gate_verified_selector(),
                    data: event_data,
                })
                // Bind consensus block validity window so LEZ settles only inside [anchor, expires_at).
                .try_block_window(verified.anchor_block_id..verified.expires_at_block)
                .map_err(|_| GateError::InvalidWindow)?;

            Ok(response)
        }
    }
}

/// LEZ RISC0 actor entrypoint handler. Panics with a deterministic `NFT_GATE_ERR:<CODE>`
/// marker if verification or state transition validation fails.
pub fn handle_message(input: &ReceiveInput) -> Response {
    handle_message_checked(input).unwrap_or_else(|err| panic!("NFT_GATE_ERR:{}", err.code()))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use lee_core::account::{AccountId, Actor};
    use nft_membership_prover::{MemberSecretKey, ProveInput, generate_membership_proof};
    use nft_membership_verifier::{
        VerificationRequest, VerificationSnapshot, compute_collection_set_root,
        verify_membership_proof,
    };
    use rand::{RngCore, SeedableRng, rngs::StdRng};

    use super::*;

    fn test_actor() -> Actor {
        Actor::new(AccountId::new([0x01; 32]), AccountId::new([0x02; 32]))
    }

    #[test]
    fn onchain_handler_matches_offchain_verifier_state_transitions() {
        let mut rng = StdRng::seed_from_u64(512);
        let nft_program_id = [0x11_u8; 32];
        let collection_id = [0x22_u8; 32];
        let context_id = [0x33_u8; 32];
        let submission_id = [0x44_u8; 32];

        let mut ring = Vec::new();
        let mut sk_opt = None;
        for i in 0..8 {
            let mut root = [0_u8; 32];
            rng.fill_bytes(&mut root);
            let mut salt = [0_u8; 32];
            salt[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let sk =
                MemberSecretKey::derive(&root, &nft_program_id, &collection_id, &salt).unwrap();
            ring.push(sk.public_key_bytes());
            if i == 2 {
                sk_opt = Some(sk);
            }
        }
        let sk = sk_opt.unwrap();

        let actor = test_actor();
        let mut grants = BTreeSet::new();
        grants.insert(actor);

        let init_msg = GateMessage::InitializeGate {
            nft_program_id,
            collection_id,
            anchor_block_id: 100,
            initial_members: ring.clone(),
        };
        let init_resp = handle_message_checked(&ReceiveInput {
            receiver: actor,
            from: None,
            grants,
            pre_state: Default::default(),
            message: borsh::to_vec(&init_msg).unwrap(),
        })
        .expect("initialize gate");

        let state_after_init = init_resp.post_state.unwrap();
        let parsed_state: GateState = borsh::from_slice(&state_after_init).unwrap();
        assert_eq!(
            parsed_state.set_root,
            compute_collection_set_root(&nft_program_id, &collection_id, 100, &ring)
        );

        let proof = generate_membership_proof(
            &ProveInput {
                secret_key: &sk,
                nft_program_id,
                collection_id,
                anchor_block_id: 100,
                expires_at_block: 500,
                context_id,
                epoch: 0,
                revocation_depth: 0,
                ring_keys: &ring,
            },
            &mut rng,
        )
        .unwrap();

        // Off-chain verify first
        let offchain_res = verify_membership_proof(
            &proof,
            &VerificationRequest {
                expected_nft_program_id: nft_program_id,
                expected_collection_id: collection_id,
                expected_context_id: context_id,
            },
            &VerificationSnapshot {
                anchor_block_id: 100,
                current_block: 120,
                ring_keys: &ring,
                expected_set_root: parsed_state.set_root,
                used_context_nullifiers: &[],
                revoked_epoch_tags: &[],
            },
        );
        assert!(offchain_res.is_ok());

        // On-chain verify (no grants required on VerifyAndGate)
        let verify_msg = GateMessage::VerifyAndGate {
            expected_context_id: context_id,
            current_block_hint: 120,
            submission_id,
            proof: Box::new(proof),
        };
        let verify_resp = handle_message_checked(&ReceiveInput {
            receiver: actor,
            from: None,
            grants: BTreeSet::new(),
            pre_state: state_after_init,
            message: borsh::to_vec(&verify_msg).unwrap(),
        })
        .expect("on-chain verify gate");

        assert_eq!(verify_resp.events.len(), 1);
        assert_eq!(verify_resp.validity.blocks.start(), Some(100));
        assert_eq!(verify_resp.validity.blocks.end(), Some(500));

        // Replay must fail identically on-chain with ReplayDetected
        let state_after_verify = verify_resp.post_state.unwrap();
        let replay_err = handle_message_checked(&ReceiveInput {
            receiver: actor,
            from: None,
            grants: BTreeSet::new(),
            pre_state: state_after_verify,
            message: borsh::to_vec(&verify_msg).unwrap(),
        })
        .unwrap_err();
        assert_eq!(
            replay_err,
            GateError::Verification(VerifyError::ReplayDetected)
        );
    }
}
