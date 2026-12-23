//! Worked example showing how any third-party application verifies a
//! **Wallez-NFT-Membership-v1** proof completely off-chain with zero transaction
//! and zero trusted backend server.
//!
//! Run with:
//! `cargo run --example offchain_verify -p nft-membership-prover`

use nft_membership_prover::{MemberSecretKey, ProveInput, generate_membership_proof};
use nft_membership_verifier::{
    VerificationSnapshot, VerifyError, compute_collection_set_root, derive_context_id_from_label,
    verify_offchain_borsh,
};
use rand::{RngCore, SeedableRng, rngs::StdRng};

fn main() {
    let mut rng = StdRng::seed_from_u64(42);
    let nft_program_id = [0x11_u8; 32];
    let collection_id = [0x22_u8; 32];
    let anchor_block_id = 1_000_u64;
    let current_block = 1_050_u64;
    let expires_at_block = 2_200_u64;
    let context_label = "evice-nft-gate:members-lounge:v1";
    let context_id = derive_context_id_from_label(context_label);

    // Build an anonymity ring of 8 collection member keys (holder sits at index 3).
    let mut ring = Vec::with_capacity(8);
    let mut holder_sk = None;
    for i in 0..8_u64 {
        let mut root_secret = [0_u8; 32];
        rng.fill_bytes(&mut root_secret);
        let mut holding_salt = [0_u8; 32];
        holding_salt[..8].copy_from_slice(&i.to_le_bytes());
        let sk =
            MemberSecretKey::derive(&root_secret, &nft_program_id, &collection_id, &holding_salt)
                .expect("derive member secret");
        ring.push(sk.public_key_bytes());
        if i == 3 {
            holder_sk = Some(sk);
        }
    }
    let holder_sk = holder_sk.expect("holder key");
    let expected_set_root =
        compute_collection_set_root(&nft_program_id, &collection_id, anchor_block_id, &ring);

    // Prover generates a zero-knowledge membership proof client-side.
    let proof = generate_membership_proof(
        &ProveInput {
            secret_key: &holder_sk,
            nft_program_id,
            collection_id,
            anchor_block_id,
            expires_at_block,
            context_id,
            epoch: 0,
            revocation_depth: 0,
            ring_keys: &ring,
        },
        &mut rng,
    )
    .expect("generate proof");
    let proof_borsh = borsh::to_vec(&proof).expect("serialize proof");

    // 1. Valid verification against anchored snapshot.
    let valid_snap = VerificationSnapshot {
        anchor_block_id,
        current_block,
        ring_keys: &ring,
        expected_set_root,
        used_context_nullifiers: &[],
        revoked_epoch_tags: &[],
    };
    let verified = verify_offchain_borsh(
        &proof_borsh,
        nft_program_id,
        collection_id,
        context_id,
        &valid_snap,
    )
    .expect("proof must verify off-chain");
    println!(
        "[VALID] collection={} ring_size={} window={}..{} epoch={} nullifier={}...",
        hex::encode(&verified.collection_id[..4]),
        verified.ring_size,
        verified.anchor_block_id,
        verified.expires_at_block,
        verified.epoch,
        hex::encode(&verified.context_nullifier[..6]),
    );

    // 2. Context mismatch must be rejected deterministically.
    let wrong_ctx = derive_context_id_from_label("other-dapp:other-context");
    assert_eq!(
        verify_offchain_borsh(
            &proof_borsh,
            nft_program_id,
            collection_id,
            wrong_ctx,
            &valid_snap
        )
        .unwrap_err(),
        VerifyError::ContextMismatch
    );
    println!("[REJECTED] wrong context -> CONTEXT_MISMATCH");

    // 3. Replaying the same context nullifier must be rejected deterministically.
    let used = [(verified.context_id, verified.context_nullifier)];
    let replay_snap = VerificationSnapshot {
        used_context_nullifiers: &used,
        ..valid_snap
    };
    assert_eq!(
        verify_offchain_borsh(
            &proof_borsh,
            nft_program_id,
            collection_id,
            context_id,
            &replay_snap
        )
        .unwrap_err(),
        VerifyError::ReplayDetected
    );
    println!("[REJECTED] reused nullifier -> REPLAY_DETECTED");

    // 4. Past validity window must be rejected deterministically.
    let expired_snap = VerificationSnapshot {
        current_block: expires_at_block,
        ..valid_snap
    };
    assert_eq!(
        verify_offchain_borsh(
            &proof_borsh,
            nft_program_id,
            collection_id,
            context_id,
            &expired_snap
        )
        .unwrap_err(),
        VerifyError::ProofExpired
    );
    println!("[REJECTED] past expiry block -> PROOF_EXPIRED");
}
