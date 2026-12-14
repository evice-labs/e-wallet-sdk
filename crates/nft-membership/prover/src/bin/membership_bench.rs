//! Benchmark & Cross-Target Equivalence Runner for `nft-gate-verifier`.
//!
//! Run after compiling the guest ELF (`just build-nft-gate`):
//! `cargo run --release -p nft-membership-prover --bin membership_bench -- programs/nft-gate-verifier/guest/target/riscv32im-risc0-zkvm-elf/release/nft-gate-verifier`

use std::{collections::BTreeSet, env, fs, path::PathBuf, time::Instant};

use lee_core::{
    account::{AccountId, Actor, ActorState},
    from_frame,
    program::{ReceiveInput, Transition},
    to_frame,
};
use nft_gate_verifier::{GateMessage, GateState};
use nft_membership_prover::{MemberSecretKey, ProveInput, generate_membership_proof};
use nft_membership_verifier::{
    MAX_RING_SIZE, VerificationRequest, VerificationSnapshot, VerifyError,
    compute_collection_set_root, verify_membership_proof,
};
use rand::{RngCore, SeedableRng, rngs::StdRng};
use risc0_binfmt::ProgramBinary;
use risc0_zkos_v1compat::V1COMPAT_ELF;
use risc0_zkvm::{ExecutorEnv, ExitCode, default_executor};

/// LEZ v0.4.1 per-transaction action-phase gas cap (`fee_core::market::MAX_GAS_EXEC`).
const MAX_GAS_EXEC: u64 = 10_000_000;

struct Stats {
    min_ms: f64,
    median_ms: f64,
    mean_ms: f64,
}

fn compute_stats(mut samples: Vec<f64>) -> Stats {
    samples.sort_by(f64::total_cmp);
    let min_ms = *samples.first().unwrap_or(&0.0);
    let median_ms = samples[samples.len() / 2];
    let mean_ms = samples.iter().sum::<f64>() / (samples.len() as f64);
    Stats {
        min_ms,
        median_ms,
        mean_ms,
    }
}

fn fixture_ring(
    rng: &mut StdRng,
    size: usize,
    signer_idx: usize,
    nft_program_id: [u8; 32],
    collection_id: [u8; 32],
) -> (MemberSecretKey, Vec<[u8; 32]>) {
    let mut keys = Vec::with_capacity(size);
    let mut signer = None;
    for i in 0..size {
        let mut root = [0_u8; 32];
        rng.fill_bytes(&mut root);
        let mut salt = [0_u8; 32];
        salt[..8].copy_from_slice(&(i as u64).to_le_bytes());
        let sk = MemberSecretKey::derive(&root, &nft_program_id, &collection_id, &salt)
            .expect("derive key");
        keys.push(sk.public_key_bytes());
        if i == signer_idx {
            signer = Some(sk);
        }
    }
    (signer.expect("valid signer idx"), keys)
}

enum GuestOutcome {
    Ok {
        cycles: u64,
        segments: usize,
        exec_ms: f64,
        transition: Box<Transition>,
    },
    ErrCode(String),
}

type EquivalenceCase = (
    &'static str,
    ActorState,
    [u8; 32],
    u64,
    nft_membership_verifier::MembershipProof,
    Option<VerifyError>,
);

fn execute_guest(program_elf: &[u8], input: &ReceiveInput) -> GuestOutcome {
    let payload = borsh::to_vec(input).expect("serialize ReceiveInput");
    let mut builder = ExecutorEnv::builder();
    builder.session_limit(Some(32 * 1024 * 1024));
    builder.write_slice(&to_frame(&payload));
    let env = builder.build().expect("build executor env");

    let start = Instant::now();
    match default_executor().execute(env, program_elf) {
        Ok(session) => {
            let exec_ms = start.elapsed().as_secs_f64() * 1000.0;
            let cycles = session.cycles();
            let segments = session.segments.len();
            match session.exit_code {
                ExitCode::Halted(0) => {
                    let frame = from_frame(&session.journal.bytes).expect("valid journal frame");
                    let transition: Transition =
                        borsh::from_slice(frame).expect("valid transition borsh");
                    GuestOutcome::Ok {
                        cycles,
                        segments,
                        exec_ms,
                        transition: Box::new(transition),
                    }
                }
                other => GuestOutcome::ErrCode(format!("EXIT:{other:?}")),
            }
        }
        Err(err) => {
            let msg = format!("{err:#}");
            if let Some(idx) = msg.find("NFT_GATE_ERR:") {
                let tail = &msg[idx + "NFT_GATE_ERR:".len()..];
                let code: String = tail
                    .chars()
                    .take_while(|c| c.is_ascii_uppercase() || *c == '_')
                    .collect();
                GuestOutcome::ErrCode(code)
            } else {
                GuestOutcome::ErrCode(format!("VM_ERR:{msg}"))
            }
        }
    }
}

fn init_guest_state(
    program_elf: &[u8],
    actor: Actor,
    nft_program_id: [u8; 32],
    collection_id: [u8; 32],
    anchor_block_id: u64,
    ring: Vec<[u8; 32]>,
) -> ActorState {
    let mut grants = BTreeSet::new();
    grants.insert(actor);
    let init_input = ReceiveInput {
        receiver: actor,
        from: None,
        grants,
        pre_state: ActorState::default(),
        message: borsh::to_vec(&GateMessage::InitializeGate {
            nft_program_id,
            collection_id,
            anchor_block_id,
            initial_members: ring,
        })
        .expect("serialize init"),
    };
    match execute_guest(program_elf, &init_input) {
        GuestOutcome::Ok { transition, .. } => {
            transition.response.post_state.expect("init post_state")
        }
        GuestOutcome::ErrCode(code) => panic!("failed to init guest state: {code}"),
    }
}

fn main() {
    let elf_path: PathBuf = env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(
                "programs/nft-gate-verifier/guest/target/riscv32im-risc0-zkvm-elf/release/nft-gate-verifier",
            )
        });

    let user_elf = fs::read(&elf_path)
        .unwrap_or_else(|e| panic!("failed to read guest ELF at {}: {e}", elf_path.display()));
    let binary = ProgramBinary::new(&user_elf, V1COMPAT_ELF);
    let image_id = binary.compute_image_id().expect("compute RISC0 ImageID");
    let attached_elf = binary.encode();

    println!("═══ NFT Gate Verifier Binary ═══");
    println!("Guest ELF path : {}", elf_path.display());
    println!("User ELF bytes : {}", user_elf.len());
    println!("ProgramBinary  : {} bytes", attached_elf.len());
    println!("ImageID        : {}", hex::encode(image_id.as_bytes()));
    println!("MAX_RING_SIZE  : {}", MAX_RING_SIZE);
    println!("LEZ MAX_GAS    : {} cycles\n", MAX_GAS_EXEC);

    let mut rng = StdRng::seed_from_u64(20_261_214);
    let nft_program_id = [0x11_u8; 32];
    let collection_id = [0x22_u8; 32];
    let context_id = [0x33_u8; 32];
    let submission_id = [0x44_u8; 32];
    let actor = Actor::new(AccountId::new([0x01; 32]), AccountId::new([0x02; 32]));

    println!(
        "═══ Benchmark Sweep (Epoch 0, 10 Prove iters, 50 Off-chain Verify iters, Real RISC0 Guest) ═══"
    );
    println!(
        "{:>6} | {:>10} | {:>14} | {:>14} | {:>12} | {:>8} | {:>9} | {:>10}",
        "Ring N",
        "Proof (B)",
        "Prove med (ms)",
        "Offch med (ms)",
        "Guest Cycles",
        "Segs",
        "% MAX_GAS",
        "Exec (ms)"
    );
    println!("{}", "-".repeat(102));

    let ring_sizes: Vec<usize> = [4usize, 8, 16, 32, 64, 128]
        .into_iter()
        .filter(|n| *n <= MAX_RING_SIZE)
        .collect();

    for ring_n in ring_sizes {
        let (sk, ring) = fixture_ring(&mut rng, ring_n, ring_n / 2, nft_program_id, collection_id);
        let set_root = compute_collection_set_root(&nft_program_id, &collection_id, 100, &ring);

        let prove_input = ProveInput {
            secret_key: &sk,
            nft_program_id,
            collection_id,
            anchor_block_id: 100,
            expires_at_block: 500,
            context_id,
            epoch: 0,
            revocation_depth: 0,
            ring_keys: &ring,
        };

        // Warmup + prove timing
        let sample_proof = generate_membership_proof(&prove_input, &mut rng).expect("warmup prove");
        let proof_bytes = borsh::to_vec(&sample_proof).expect("serialize proof").len();

        let mut prove_samples = Vec::with_capacity(10);
        for _ in 0..10 {
            let t0 = Instant::now();
            let _ = generate_membership_proof(&prove_input, &mut rng).expect("prove");
            prove_samples.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        let prove_stats = compute_stats(prove_samples);

        // Warmup + off-chain verify timing
        let request = VerificationRequest {
            expected_nft_program_id: nft_program_id,
            expected_collection_id: collection_id,
            expected_context_id: context_id,
        };
        let snapshot = VerificationSnapshot {
            anchor_block_id: 100,
            current_block: 120,
            ring_keys: &ring,
            expected_set_root: set_root,
            used_context_nullifiers: &[],
            revoked_epoch_tags: &[],
        };
        for _ in 0..5 {
            verify_membership_proof(&sample_proof, &request, &snapshot).expect("warmup verify");
        }
        let mut verify_samples = Vec::with_capacity(50);
        for _ in 0..50 {
            let t0 = Instant::now();
            verify_membership_proof(&sample_proof, &request, &snapshot).expect("verify");
            verify_samples.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        let verify_stats = compute_stats(verify_samples);

        // Real RISC0 guest execution
        let pre_state = init_guest_state(
            &attached_elf,
            actor,
            nft_program_id,
            collection_id,
            100,
            ring.clone(),
        );
        let verify_msg = GateMessage::VerifyAndGate {
            expected_context_id: context_id,
            current_block_hint: 120,
            submission_id,
            proof: Box::new(sample_proof),
        };
        let verify_input = ReceiveInput {
            receiver: actor,
            from: None,
            grants: BTreeSet::new(),
            pre_state,
            message: borsh::to_vec(&verify_msg).expect("serialize verify msg"),
        };
        match execute_guest(&attached_elf, &verify_input) {
            GuestOutcome::Ok {
                cycles,
                segments,
                exec_ms,
                transition,
            } => {
                assert_eq!(transition.response.validity.blocks.start(), Some(100));
                assert_eq!(transition.response.validity.blocks.end(), Some(500));
                let pct = (cycles as f64 / MAX_GAS_EXEC as f64) * 100.0;
                println!(
                    "{:>6} | {:>10} | {:>14.3} | {:>14.3} | {:>12} | {:>8} | {:>8.2}% | {:>10.2}",
                    ring_n,
                    proof_bytes,
                    prove_stats.median_ms,
                    verify_stats.median_ms,
                    cycles,
                    segments,
                    pct,
                    exec_ms,
                );
                let _ = (
                    prove_stats.min_ms,
                    prove_stats.mean_ms,
                    verify_stats.min_ms,
                    verify_stats.mean_ms,
                );
            }
            GuestOutcome::ErrCode(code) => {
                panic!("guest verification failed unexpectedly at N={ring_n}: {code}");
            }
        }
    }

    println!("\n═══ Cross-Target Equivalence Matrix (Native vs Real RISC0 Guest) ═══");
    let (sk, ring) = fixture_ring(&mut rng, 8, 2, nft_program_id, collection_id);
    let context_b = [0x99_u8; 32];

    let proof_e0 = generate_membership_proof(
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

    let proof_e1 = generate_membership_proof(
        &ProveInput {
            secret_key: &sk,
            nft_program_id,
            collection_id,
            anchor_block_id: 100,
            expires_at_block: 500,
            context_id: context_b,
            epoch: 1,
            revocation_depth: 1,
            ring_keys: &ring,
        },
        &mut rng,
    )
    .unwrap();

    let empty_state = init_guest_state(
        &attached_elf,
        actor,
        nft_program_id,
        collection_id,
        100,
        vec![],
    );
    let populated_state = init_guest_state(
        &attached_elf,
        actor,
        nft_program_id,
        collection_id,
        100,
        ring.clone(),
    );

    // Execute epoch 1 first to produce a post-state containing both used_context_nullifiers & revoked_epoch_tags
    let post_e1_state = match execute_guest(
        &attached_elf,
        &ReceiveInput {
            receiver: actor,
            from: None,
            grants: BTreeSet::new(),
            pre_state: populated_state.clone(),
            message: borsh::to_vec(&GateMessage::VerifyAndGate {
                expected_context_id: context_b,
                current_block_hint: 120,
                submission_id,
                proof: Box::new(proof_e1.clone()),
            })
            .unwrap(),
        },
    ) {
        GuestOutcome::Ok { transition, .. } => transition.response.post_state.unwrap(),
        GuestOutcome::ErrCode(c) => panic!("epoch 1 gate setup failed: {c}"),
    };

    // Case tuple: (name, pre_state_bytes, expected_context_id, current_block, proof)
    let mut bad_window = proof_e0.clone();
    bad_window.public_inputs.expires_at_block = 100;

    let mut malformed = proof_e0.clone();
    malformed.zd = [0xFF_u8; 32];

    let mut wrong_collection = proof_e0.clone();
    wrong_collection.public_inputs.collection_id = [0xFE_u8; 32];

    let mut wrong_anchor = proof_e0.clone();
    wrong_anchor.public_inputs.anchor_block_id = 101;

    let mut forged = proof_e0.clone();
    forged.zd[0] ^= 0x01;

    let cases: Vec<EquivalenceCase> = vec![
        (
            "Valid",
            populated_state.clone(),
            context_id,
            120,
            proof_e0.clone(),
            None,
        ),
        (
            "NotAMember",
            empty_state,
            context_id,
            120,
            proof_e0.clone(),
            Some(VerifyError::NotAMember),
        ),
        (
            "MalformedProof",
            populated_state.clone(),
            context_id,
            120,
            malformed,
            Some(VerifyError::MalformedProof),
        ),
        (
            "InvalidValidityWindow",
            populated_state.clone(),
            context_id,
            120,
            bad_window,
            Some(VerifyError::InvalidValidityWindow),
        ),
        (
            "CollectionMismatch",
            populated_state.clone(),
            context_id,
            120,
            wrong_collection,
            Some(VerifyError::CollectionMismatch),
        ),
        (
            "ContextMismatch",
            populated_state.clone(),
            context_b,
            120,
            proof_e0.clone(),
            Some(VerifyError::ContextMismatch),
        ),
        (
            "AnchorUnavailable",
            populated_state.clone(),
            context_id,
            120,
            wrong_anchor,
            Some(VerifyError::AnchorUnavailable),
        ),
        (
            "ProofExpired",
            populated_state.clone(),
            context_id,
            500,
            proof_e0.clone(),
            Some(VerifyError::ProofExpired),
        ),
        (
            "ProofSuperseded",
            post_e1_state.clone(),
            context_id,
            120,
            proof_e0.clone(),
            Some(VerifyError::ProofSuperseded),
        ),
        (
            "ReplayDetected",
            post_e1_state.clone(),
            context_b,
            120,
            proof_e1,
            Some(VerifyError::ReplayDetected),
        ),
        (
            "InvalidProof",
            populated_state,
            context_id,
            120,
            forged,
            Some(VerifyError::InvalidProof),
        ),
    ];

    for (name, state_bytes, exp_ctx, curr_blk, case_proof, expected) in cases {
        let state: GateState = borsh::from_slice(&state_bytes).unwrap();
        let req = VerificationRequest {
            expected_nft_program_id: state.nft_program_id,
            expected_collection_id: state.collection_id,
            expected_context_id: exp_ctx,
        };
        let snap = VerificationSnapshot {
            anchor_block_id: state.anchor_block_id,
            current_block: curr_blk,
            ring_keys: &state.member_keys,
            expected_set_root: state.set_root,
            used_context_nullifiers: &state.used_context_nullifiers,
            revoked_epoch_tags: &state.revoked_epoch_tags,
        };
        let native_code = match verify_membership_proof(&case_proof, &req, &snap) {
            Ok(_) => "OK".to_string(),
            Err(e) => e.code().to_string(),
        };

        let guest_code = match execute_guest(
            &attached_elf,
            &ReceiveInput {
                receiver: actor,
                from: None,
                grants: BTreeSet::new(),
                pre_state: state_bytes,
                message: borsh::to_vec(&GateMessage::VerifyAndGate {
                    expected_context_id: exp_ctx,
                    current_block_hint: curr_blk,
                    submission_id,
                    proof: Box::new(case_proof),
                })
                .unwrap(),
            },
        ) {
            GuestOutcome::Ok { .. } => "OK".to_string(),
            GuestOutcome::ErrCode(c) => c,
        };

        let expected_str = expected.map_or_else(|| "OK".to_string(), |e| e.code().to_string());
        assert_eq!(native_code, expected_str, "native mismatch for {name}");
        assert_eq!(guest_code, expected_str, "guest mismatch for {name}");
        assert_eq!(native_code, guest_code, "equivalence mismatch for {name}");
        println!("[PASS] {name:<22} -> native={native_code} | guest={guest_code}");
    }
}
