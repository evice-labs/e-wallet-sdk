mod mint;

use anyhow::{Context, Result};
use borsh::BorshDeserialize;
use clap::{Parser, Subcommand};
use lee::AccountId;
use nft_gate_verifier::{GateMessage, GateState};
use nft_membership_verifier::compute_collection_set_root;
use program_loader_core::MAX_SEGMENT_DATA_LEN;
use sequencer_service_rpc::SequencerClient;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::str::FromStr;
use testimonial_program::{TestimonialInstruction, derive_testimonial_pda_seed};
use wallet::{
    WalletCore, account::AccountIdWithPrivacy, cli::CliAccountMention,
    program_facades::program_loader::ProgramLoader,
};

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct NetworkDeployment {
    pub sequencer_rpc: String,
    pub testimonial_program_header: Option<String>,
    #[serde(default)]
    pub nft_gate_verifier_program_header: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct DeploymentsConfig {
    pub network: String,
    pub sequencer_rpc: String,
    pub testimonial_program_header: Option<String>,
    #[serde(default)]
    pub nft_gate_verifier_program_header: Option<String>,
    #[serde(default)]
    pub networks: HashMap<String, NetworkDeployment>,
}

impl Default for DeploymentsConfig {
    fn default() -> Self {
        let mut networks = HashMap::new();
        networks.insert(
            "standalone".into(),
            NetworkDeployment {
                sequencer_rpc: "http://127.0.0.1:3040".into(),
                testimonial_program_header: None,
                nft_gate_verifier_program_header: None,
            },
        );
        networks.insert(
            "testnet".into(),
            NetworkDeployment {
                sequencer_rpc: "https://testnet.lez.logos.co".into(),
                testimonial_program_header: None,
                nft_gate_verifier_program_header: None,
            },
        );
        Self {
            network: "standalone".into(),
            sequencer_rpc: "http://127.0.0.1:3040".into(),
            testimonial_program_header: None,
            nft_gate_verifier_program_header: None,
            networks,
        }
    }
}

pub fn get_deployments() -> DeploymentsConfig {
    const EMBEDDED: &str = include_str!("../../../deployments.json");
    if let Ok(content) = std::fs::read_to_string("deployments.json")
        && let Ok(cfg) = serde_json::from_str(&content)
    {
        return cfg;
    }
    serde_json::from_str(EMBEDDED).unwrap_or_default()
}

pub fn save_deployments(cfg: &DeploymentsConfig) -> Result<()> {
    let serialized = serde_json::to_string_pretty(cfg)?;
    std::fs::write("deployments.json", serialized)?;
    Ok(())
}

pub(crate) fn resolve_account_mention(
    raw: &str,
    wallet_core: &WalletCore<SequencerClient>,
) -> Result<AccountId> {
    let mention = CliAccountMention::from_str(raw)
        .map_err(|e| anyhow::anyhow!("Invalid account mention '{}': {}", raw, e))?;
    Ok(extract_account_id(mention.resolve(wallet_core.storage())?))
}

fn resolve_gate_program_id(
    deployments: &DeploymentsConfig,
    network: &str,
    explicit: Option<String>,
    wallet_core: &WalletCore<SequencerClient>,
) -> Result<AccountId> {
    let prog_str = explicit
        .or_else(|| {
            deployments
                .networks
                .get(network)
                .and_then(|n| n.nft_gate_verifier_program_header.clone())
        })
        .or_else(|| deployments.nft_gate_verifier_program_header.clone())
        .context("No gate verifier program header specified and deployments.json has null nft_gate_verifier_program_header")?;
    resolve_account_mention(&prog_str, wallet_core)
}

fn decode_member_keys(keys_hex: &[String]) -> Result<Vec<[u8; 32]>> {
    let mut out = Vec::with_capacity(keys_hex.len());
    for raw in keys_hex {
        let clean = raw
            .trim()
            .strip_prefix("0x")
            .or_else(|| raw.trim().strip_prefix("0X"))
            .unwrap_or_else(|| raw.trim());
        let bytes =
            hex::decode(clean).with_context(|| format!("Invalid member key hex '{}'", raw))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("Member key '{}' must be 32 bytes (64 hex chars)", raw))?;
        out.push(arr);
    }
    Ok(out)
}

fn extract_account_id(acc: AccountIdWithPrivacy) -> AccountId {
    match acc {
        AccountIdWithPrivacy::Public(id) | AccountIdWithPrivacy::Private(id) => id,
    }
}

fn genesis_alice() -> testnet_initial_state::PublicAccountPrivateInitialData {
    testnet_initial_state::initial_pub_accounts_private_keys()
        .into_iter()
        .next()
        .expect("testnet_initial_state must define initial public account A")
}

pub fn alice_account_id() -> AccountId {
    genesis_alice().account_id
}

pub(crate) fn resolve_payer_id(
    wallet_core: &WalletCore<SequencerClient>,
    payer: Option<String>,
) -> Result<AccountId> {
    if let Some(p) = payer {
        let mention = CliAccountMention::from_str(&p)
            .map_err(|e| anyhow::anyhow!("Invalid payer mention: {e}"))?;
        return Ok(extract_account_id(mention.resolve(wallet_core.storage())?));
    }
    let alice_id = alice_account_id();
    if wallet_core
        .storage()
        .key_chain()
        .pub_account_secret(alice_id)
        .is_some()
    {
        return Ok(alice_id);
    }
    let (first, _) = wallet_core
        .storage()
        .key_chain()
        .public_account_ids()
        .next()
        .context("No public accounts available in wallet keystore")?;
    Ok(first)
}

#[derive(Deserialize, Debug, Default)]
struct SubmissionsConfig {
    wallet: Option<String>,
    #[allow(dead_code)]
    nft: Option<String>,
    #[allow(dead_code)]
    blockchain: Option<String>,
}

fn get_default_submission_id() -> Result<[u8; 32]> {
    const EMBEDDED_SUBMISSIONS: &str = include_str!("../../../submissions.json");
    let raw_json = std::fs::read_to_string("submissions.json")
        .unwrap_or_else(|_| EMBEDDED_SUBMISSIONS.to_string());
    let cfg: SubmissionsConfig =
        serde_json::from_str(&raw_json).context("Failed to parse submissions.json")?;
    let entry = cfg
        .wallet
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("Missing 'wallet' entry in submissions.json")?;
    let clean_hex = entry
        .strip_prefix("0x")
        .or_else(|| entry.strip_prefix("0X"))
        .unwrap_or(entry);
    if clean_hex.len() == 64 && clean_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = hex::decode(clean_hex).context("Invalid hex wallet submission_id")?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("wallet submission_id must be 32 bytes"))?;
        return Ok(arr);
    }
    let mut hasher = Sha256::new();
    hasher.update(entry.as_bytes());
    Ok(hasher.finalize().into())
}

pub fn get_wallet_core(network: &str) -> Result<WalletCore<SequencerClient>> {
    if network == "standalone" {
        let dev_dir = std::path::PathBuf::from("dev-env/.dev_wallet");
        std::fs::create_dir_all(&dev_dir)?;
        let config_path = dev_dir.join("wallet_config.json");
        let storage_path = dev_dir.join("storage.json");
        let sequencer_url = std::env::var("LEZ_SEQUENCER_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:3040".to_string());

        let needs_write = if config_path.exists() {
            std::fs::read_to_string(&config_path)
                .ok()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                .and_then(|v| {
                    v.get("sequencer")
                        .and_then(|seq| seq.get("sequencer_addr"))
                        .and_then(|a| a.as_str())
                        .map(|addr| addr != sequencer_url)
                })
                .unwrap_or(true)
        } else {
            true
        };

        if needs_write {
            let cfg = serde_json::json!({
                "sequencer": {
                    "sequencer_addr": sequencer_url
                },
                "seq_poll_timeout": "30s",
                "seq_tx_poll_max_blocks": 15,
                "seq_poll_max_retries": 10,
                "seq_block_poll_max_amount": 100
            });
            std::fs::write(&config_path, serde_json::to_string_pretty(&cfg)?)?;
        }

        let mut wallet_core = if storage_path.exists() {
            WalletCore::new_update_chain(config_path, storage_path, None, "")?
        } else {
            let (wallet, _mnemonic) =
                WalletCore::new_init_storage(config_path, storage_path, None, "")?;
            wallet
        };

        let alice = genesis_alice();
        if wallet_core
            .storage()
            .key_chain()
            .pub_account_secret(alice.account_id)
            .is_none()
        {
            wallet_core
                .storage_mut()
                .key_chain_mut()
                .add_imported_public_account(alice.secret);
            wallet_core.store_persistent_data()?;
        }
        Ok(wallet_core)
    } else {
        WalletCore::from_env().context("Failed to initialize WalletCore from environment")
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "lez-dispatcher",
    version,
    about = "On-Chain Dispatcher and Program Deployment Tool for Evice Wallet SDK"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum DeployKind {
    Testimonial,
    NftGate,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Deploy a compiled program ELF/binary to LEZ via ProgramLoader
    Deploy {
        #[arg(long, help = "Path to compiled program ELF or binary")]
        bin: String,
        #[arg(
            long,
            value_enum,
            default_value_t = DeployKind::Testimonial,
            help = "Deployment slot to record in deployments.json"
        )]
        kind: DeployKind,
        #[arg(
            long,
            help = "Payer account address (defaults to first public account in wallet)"
        )]
        payer: Option<String>,
        #[arg(
            long,
            default_value = "standalone",
            help = "Network target: standalone or testnet"
        )]
        network: String,
    },
    /// Submit an on-chain testimonial attributed to submissions.json (`wallet`)
    SubmitTestimonial {
        #[arg(long, help = "Testimonial text message (max 280 bytes)")]
        text: String,
        #[arg(long, help = "Optional user handle or moniker (max 64 bytes)")]
        username: Option<String>,
        #[arg(
            long,
            help = "Hex-encoded 32-byte submission identifier (defaults to 'wallet' in submissions.json)"
        )]
        submission_id: Option<String>,
        #[arg(long, help = "Target program header (defaults to deployments.json)")]
        program: Option<String>,
        #[arg(long, help = "Payer/submitter account")]
        payer: Option<String>,
        #[arg(
            long,
            default_value = "standalone",
            help = "Network target: standalone or testnet"
        )]
        network: String,
        #[arg(long, default_value = "false")]
        json: bool,
    },
    /// Inspect deployments.json and on-chain environment status
    Status {
        #[arg(long, default_value = "false")]
        json: bool,
    },
    /// Initialize a new or existing on-chain NFT gate actor account
    InitNftGate {
        #[arg(long, help = "NFT program ID (e.g. DCRRy1br...)")]
        nft_program: String,
        #[arg(long, help = "Collection definition AccountId")]
        collection_id: String,
        #[arg(long, num_args = 1.., help = "Hex-encoded 32-byte Ristretto member public keys")]
        members: Vec<String>,
        #[arg(
            long,
            help = "Optional existing gate public account ID (creates fresh account if omitted)"
        )]
        gate_account: Option<String>,
        #[arg(
            long,
            help = "NFT gate verifier program header (defaults to deployments.json)"
        )]
        program: Option<String>,
        #[arg(long, help = "Payer/authority public account")]
        payer: Option<String>,
        #[arg(
            long,
            default_value = "standalone",
            help = "Network target: standalone or testnet"
        )]
        network: String,
        #[arg(long, default_value = "false")]
        json: bool,
    },
    /// Register additional blinded member keys into an initialized NFT gate
    RegisterGateMembers {
        #[arg(long, help = "Initialized gate actor public account ID")]
        gate_account: String,
        #[arg(long, num_args = 1.., help = "Hex-encoded 32-byte Ristretto member public keys")]
        members: Vec<String>,
        #[arg(
            long,
            help = "NFT gate verifier program header (defaults to deployments.json)"
        )]
        program: Option<String>,
        #[arg(long, help = "Payer/authority public account")]
        payer: Option<String>,
        #[arg(
            long,
            default_value = "standalone",
            help = "Network target: standalone or testnet"
        )]
        network: String,
        #[arg(long, default_value = "false")]
        json: bool,
    },
    /// Inspect an initialized on-chain NFT gate actor state
    InspectNftGate {
        #[arg(long, help = "Gate actor public account ID")]
        gate_account: String,
        #[arg(
            long,
            help = "NFT gate verifier program header (defaults to deployments.json)"
        )]
        program: Option<String>,
        #[arg(
            long,
            default_value = "standalone",
            help = "Network target: standalone or testnet"
        )]
        network: String,
        #[arg(long, default_value = "false")]
        json: bool,
    },
    /// Create a new Mint V3 NFT collection (open self-claim by default, numbered copies + description)
    #[allow(clippy::too_many_arguments)]
    CreateMintCollection {
        #[arg(long, help = "Collection display name (max 64 UTF-8 bytes)")]
        name: String,
        #[arg(
            long,
            default_value = "",
            help = "On-chain collection description (max 280 UTF-8 bytes)"
        )]
        description: String,
        #[arg(
            long,
            help = "Metadata or picture URI (e.g. logos://<CID>, max 256 bytes)"
        )]
        uri: String,
        #[arg(
            long,
            help = "Number of claimable copies (master PDA holds 1 additional unit)"
        )]
        copies: u128,
        #[arg(
            long,
            default_value_t = 0,
            help = "Claim price in base units (0 = free self-claim)"
        )]
        price: u128,
        #[arg(
            long,
            default_value = "Evice Labs",
            help = "Creators metadata string (max 256 bytes)"
        )]
        creators: String,
        #[arg(long, value_enum, default_value_t = mint::MetadataStandardArg::Simple, help = "NFT metadata standard")]
        standard: mint::MetadataStandardArg,
        #[arg(long, help = "Treasury public account (defaults to payer)")]
        treasury: Option<String>,
        #[arg(
            long,
            help = "Optional fresh staging public account owned by wallet (creates new if omitted)"
        )]
        staging: Option<String>,
        #[arg(long, help = "Optional 32-byte salt hex (random if omitted)")]
        salt: Option<String>,
        #[arg(
            long,
            help = "Override Mint V3 program ID (defaults to testnet Mint V3)"
        )]
        mint_program: Option<String>,
        #[arg(long, help = "Override NFT program ID (defaults to testnet nft_core)")]
        nft_program: Option<String>,
        #[arg(
            long,
            help = "Payer public account (defaults to first public account in wallet)"
        )]
        payer: Option<String>,
        #[arg(
            long,
            help = "Path to wallet directory containing wallet_config.json and storage.json"
        )]
        wallet_dir: Option<String>,
        #[arg(
            long,
            default_value = "testnet",
            help = "Network target: testnet or standalone"
        )]
        network: String,
        #[arg(
            long,
            default_value = "false",
            help = "Preview derived PDAs and payload without sending"
        )]
        dry_run: bool,
        #[arg(long, default_value = "false")]
        json: bool,
    },
    /// Read live Mint collection claim stats (passwordless, supports v1-v5)
    MintStats {
        #[arg(long, help = "Collection config or known definition AccountId")]
        config: String,
        #[arg(
            long,
            default_value = "testnet",
            help = "Network target: testnet or standalone"
        )]
        network: String,
        #[arg(long, help = "Optional custom LEZ sequencer RPC URL")]
        rpc: Option<String>,
        #[arg(long, default_value = "false")]
        json: bool,
    },
    /// Submit a raw instruction call to any on-chain program
    Raw {
        #[arg(long)]
        program: String,
        #[arg(long, num_args = 1.., value_delimiter = ' ')]
        accounts: Vec<String>,
        #[arg(long)]
        data_hex: String,
        #[arg(long)]
        payer: Option<String>,
        #[arg(
            long,
            default_value = "standalone",
            help = "Network target: standalone or testnet"
        )]
        network: String,
        #[arg(long, default_value = "false")]
        json: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let mut deployments = get_deployments();

    match cli.command {
        Commands::Status { json } => {
            if json {
                println!("{}", json!(deployments));
            } else {
                println!("╔══════════════════════════════════════════════════════════╗");
                println!("║                 LEZ PROGRAM DEPLOYMENTS                  ║");
                println!("╠══════════════════════════════════════════════════════════╣");
                println!("║ Active Network:   {:<38} ║", deployments.network);
                println!("║ Sequencer RPC:    {:<38} ║", deployments.sequencer_rpc);
                println!(
                    "║ Testimonial Header: {:<36} ║",
                    deployments
                        .testimonial_program_header
                        .as_deref()
                        .unwrap_or("Not Deployed (null)")
                );
                println!(
                    "║ NFT Gate Header:    {:<36} ║",
                    deployments
                        .nft_gate_verifier_program_header
                        .as_deref()
                        .unwrap_or("Not Deployed (null)")
                );
                println!("╚══════════════════════════════════════════════════════════╝");
            }
            Ok(())
        }

        Commands::Deploy {
            bin,
            kind,
            payer,
            network,
        } => {
            let mut wallet_core = get_wallet_core(&network)?;

            let bytecode = std::fs::read(&bin)
                .with_context(|| format!("Failed to read program binary at '{}'", bin))?;

            // Automatically encapsulate raw guest ELF into ProgramBinary if needed
            let program_bytes = if bytecode.starts_with(b"\x7fELF") {
                risc0_binfmt::ProgramBinary::new(&bytecode, risc0_zkos_v1compat::V1COMPAT_ELF)
                    .encode()
            } else {
                bytecode
            };

            let payer_id = resolve_payer_id(&wallet_core, payer)?;

            let binary = risc0_binfmt::ProgramBinary::decode(&program_bytes)
                .context("Failed to decode program binary as RISC0 ProgramBinary")?;
            let segment_count = binary.user_elf.len().div_ceil(MAX_SEGMENT_DATA_LEN);

            println!(
                "Deploying program from '{}' (total size: {} bytes, user_elf: {} bytes, segments: {})...",
                bin,
                program_bytes.len(),
                binary.user_elf.len(),
                segment_count
            );
            println!("Payer Account: {}", payer_id);

            let header = wallet_core.create_new_account_public(None).0;
            let segments: Vec<AccountId> =
                std::iter::repeat_with(|| wallet_core.create_new_account_public(None).0)
                    .take(segment_count)
                    .collect();
            wallet_core.store_persistent_data()?;

            let program_id = ProgramLoader(&wallet_core)
                .deploy(header, &segments, program_bytes, true, Some(payer_id))
                .await
                .context("Program deployment failed")?;

            let header_str = format!("Public/{}", program_id);
            println!("[✓] Program Deployed Successfully!");
            println!("    Program Header Account ID: {}", header_str);

            if let Some(entry) = deployments.networks.get_mut(&network) {
                match kind {
                    DeployKind::Testimonial => {
                        entry.testimonial_program_header = Some(header_str.clone());
                    }
                    DeployKind::NftGate => {
                        entry.nft_gate_verifier_program_header = Some(header_str.clone());
                    }
                }
            }
            if deployments.network == network {
                match kind {
                    DeployKind::Testimonial => {
                        deployments.testimonial_program_header = Some(header_str);
                    }
                    DeployKind::NftGate => {
                        deployments.nft_gate_verifier_program_header = Some(header_str);
                    }
                }
            }
            save_deployments(&deployments)?;
            println!("[✓] Updated deployments.json for network '{}'", network);
            Ok(())
        }

        Commands::SubmitTestimonial {
            text,
            username,
            submission_id,
            program,
            payer,
            network,
            json,
        } => {
            let wallet_core = get_wallet_core(&network)?;

            let sub_id_bytes = if let Some(hex_str) = submission_id {
                let clean = hex_str.trim_start_matches("0x").trim();
                let bytes = hex::decode(clean).context("Invalid hex for submission_id")?;
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                arr
            } else {
                get_default_submission_id()?
            };

            let prog_str = program
                .or_else(|| {
                    deployments
                        .networks
                        .get(&network)
                        .and_then(|n| n.testimonial_program_header.clone())
                })
                .or_else(|| deployments.testimonial_program_header.clone())
                .context("No program header specified and deployments.json has null testimonial_program_header")?;

            let program_mention = CliAccountMention::from_str(&prog_str)
                .map_err(|e| anyhow::anyhow!("Invalid program header: {e}"))?;
            let program_id = extract_account_id(program_mention.resolve(wallet_core.storage())?);

            let payer_id = resolve_payer_id(&wallet_core, payer)?;

            let pda_seed_bytes = derive_testimonial_pda_seed(payer_id.value(), &sub_id_bytes);
            let pda_id = AccountId::for_public_pda(
                &program_id,
                &lee_core::program::PdaSeed::new(pda_seed_bytes),
            );

            let instruction = TestimonialInstruction::SubmitTestimonial {
                submission_id: sub_id_bytes,
                text: text.clone(),
                username: username.clone(),
            };
            let instruction_data = instruction
                .to_bytes()
                .map_err(|e| anyhow::anyhow!("Failed to serialize instruction: {e}"))?;

            let mentions = vec![
                wallet::AccountIdentity::PublicNoSign(pda_id)
                    .select_program_actor_state(program_id),
                wallet::AccountIdentity::Public(payer_id).select_program_actor_state(program_id),
            ];

            if !json {
                println!(
                    "Submitting testimonial to sequencer: {}",
                    deployments.sequencer_rpc
                );
                println!("  Target Program:  {}", program_id);
                println!("  Submitter/Payer: {}", payer_id);
                println!("  Derived PDA:     {}", pda_id);
                println!("  Text:            \"{}\"", text);
                if let Some(ref u) = username {
                    println!("  Username:        {}", u);
                }
            }

            let tx_hash = wallet_core
                .send_pub_tx_paid_by(mentions, 0, instruction_data, Some(payer_id))
                .await
                .map_err(|e| {
                    anyhow::anyhow!("Failed to submit transaction to sequencer: {:?}", e)
                })?;

            let poller = wallet_core.poller();
            let (_, block_id) = poller
                .poll_tx(tx_hash)
                .await
                .context("Transaction polling failed")?;

            if json {
                println!(
                    "{}",
                    json!({
                        "ok": true,
                        "tx_hash": tx_hash.to_string(),
                        "block_id": block_id.to_string(),
                        "pda_account": format!("Public/{}", pda_id),
                        "program_id": format!("Public/{}", program_id),
                        "submitter": format!("Public/{}", payer_id),
                    })
                );
            } else {
                println!("[✓] Testimonial Confirmed on LEZ!");
                println!("    Transaction Hash: {}", tx_hash);
                println!("    Block ID:         {}", block_id);
                println!("    PDA Account:      Public/{}", pda_id);
            }
            Ok(())
        }

        Commands::InitNftGate {
            nft_program,
            collection_id,
            members,
            gate_account,
            program,
            payer,
            network,
            json,
        } => {
            let mut wallet_core = get_wallet_core(&network)?;
            let gate_prog = resolve_gate_program_id(&deployments, &network, program, &wallet_core)?;
            let nft_prog_id = resolve_account_mention(&nft_program, &wallet_core)?;
            let col_id = resolve_account_mention(&collection_id, &wallet_core)?;
            let member_keys = decode_member_keys(&members)?;
            let payer_id = resolve_payer_id(&wallet_core, payer)?;

            let gate_id = if let Some(existing) = gate_account {
                resolve_account_mention(&existing, &wallet_core)?
            } else {
                let id = wallet_core.create_new_account_public(None).0;
                wallet_core.store_persistent_data()?;
                id
            };

            let anchor_block_id = wallet_core
                .get_last_block_id()
                .await
                .context("Failed to fetch current block height for gate anchor")?;

            let set_root = compute_collection_set_root(
                nft_prog_id.value(),
                col_id.value(),
                anchor_block_id,
                &member_keys,
            );

            let msg = GateMessage::InitializeGate {
                nft_program_id: *nft_prog_id.value(),
                collection_id: *col_id.value(),
                anchor_block_id,
                initial_members: member_keys.clone(),
            };
            let calldata = borsh::to_vec(&msg)?;

            let mentions = vec![
                wallet::AccountIdentity::Public(gate_id).select_program_actor_state(gate_prog),
            ];
            let tx_hash = wallet_core
                .send_pub_tx_paid_by(mentions, 0, calldata, Some(payer_id))
                .await
                .map_err(|e| anyhow::anyhow!("InitializeGate tx failed: {:?}", e))?;
            let (_, block_id) = wallet_core
                .poller()
                .poll_tx(tx_hash)
                .await
                .context("InitializeGate confirmation failed")?;

            if json {
                println!(
                    "{}",
                    json!({
                        "ok": true,
                        "gate_account": format!("Public/{}", gate_id),
                        "program_id": format!("Public/{}", gate_prog),
                        "collection_id": col_id.to_string(),
                        "anchor_block_id": anchor_block_id,
                        "ring_size": member_keys.len(),
                        "set_root_hex": hex::encode(set_root),
                        "tx_hash": tx_hash.to_string(),
                        "block_id": block_id.to_string(),
                    })
                );
            } else {
                println!("[✓] NFT Gate Initialized!");
                println!("    Gate Account:    Public/{}", gate_id);
                println!("    Program Header:  Public/{}", gate_prog);
                println!("    Collection ID:   {}", col_id);
                println!("    Anchor Block:    {}", anchor_block_id);
                println!("    Ring Size:       {}", member_keys.len());
                println!("    Set Root:        {}", hex::encode(set_root));
                println!("    Tx Hash:         {} (block {})", tx_hash, block_id);
            }
            Ok(())
        }

        Commands::RegisterGateMembers {
            gate_account,
            members,
            program,
            payer,
            network,
            json,
        } => {
            let wallet_core = get_wallet_core(&network)?;
            let gate_prog = resolve_gate_program_id(&deployments, &network, program, &wallet_core)?;
            let gate_id = resolve_account_mention(&gate_account, &wallet_core)?;
            let new_members = decode_member_keys(&members)?;
            let payer_id = resolve_payer_id(&wallet_core, payer)?;

            let anchor_block_id = wallet_core
                .get_last_block_id()
                .await
                .context("Failed to fetch current block height for gate anchor")?;

            let msg = GateMessage::RegisterMembers {
                anchor_block_id,
                new_members: new_members.clone(),
            };
            let calldata = borsh::to_vec(&msg)?;

            let mentions = vec![
                wallet::AccountIdentity::Public(gate_id).select_program_actor_state(gate_prog),
            ];
            let tx_hash = wallet_core
                .send_pub_tx_paid_by(mentions, 0, calldata, Some(payer_id))
                .await
                .map_err(|e| anyhow::anyhow!("RegisterMembers tx failed: {:?}", e))?;
            let (_, block_id) = wallet_core
                .poller()
                .poll_tx(tx_hash)
                .await
                .context("RegisterMembers confirmation failed")?;

            if json {
                println!(
                    "{}",
                    json!({
                        "ok": true,
                        "gate_account": format!("Public/{}", gate_id),
                        "program_id": format!("Public/{}", gate_prog),
                        "anchor_block_id": anchor_block_id,
                        "added_members": new_members.len(),
                        "tx_hash": tx_hash.to_string(),
                        "block_id": block_id.to_string(),
                    })
                );
            } else {
                println!(
                    "[✓] Registered {} member(s) on NFT gate Public/{} (tx {}, block {})",
                    new_members.len(),
                    gate_id,
                    tx_hash,
                    block_id
                );
            }
            Ok(())
        }

        Commands::InspectNftGate {
            gate_account,
            program,
            network,
            json,
        } => {
            let wallet_core = get_wallet_core(&network)?;
            let gate_prog = resolve_gate_program_id(&deployments, &network, program, &wallet_core)?;
            let gate_id = resolve_account_mention(&gate_account, &wallet_core)?;
            let actor = lee::Actor::new(gate_id, gate_prog);
            let acc = wallet_core
                .get_account_view(actor)
                .await
                .map_err(|e| anyhow::anyhow!("Failed fetching gate actor view: {:?}", e))?
                .with_context(|| format!("Gate account {} not found", gate_id))?;
            let raw = acc
                .data
                .actor_states
                .get(&gate_prog)
                .with_context(|| format!("Gate account {} has empty actor state", gate_id))?;
            let state = GateState::try_from_slice(raw.as_ref())
                .context("Failed decoding GateState Borsh data")?;
            let member_keys_hex: Vec<String> = state.member_keys.iter().map(hex::encode).collect();

            if json {
                println!(
                    "{}",
                    json!({
                        "ok": true,
                        "gate_account": format!("Public/{}", gate_id),
                        "program_id": format!("Public/{}", gate_prog),
                        "initialized": state.initialized,
                        "nft_program_id": AccountId::new(state.nft_program_id).to_string(),
                        "collection_id": AccountId::new(state.collection_id).to_string(),
                        "anchor_block_id": state.anchor_block_id,
                        "ring_size": state.member_keys.len(),
                        "member_keys_hex": member_keys_hex,
                        "set_root_hex": hex::encode(state.set_root),
                        "verified_action_count": state.verified_action_count,
                        "used_nullifier_count": state.used_context_nullifiers.len(),
                        "revoked_epoch_tag_count": state.revoked_epoch_tags.len(),
                    })
                );
            } else {
                println!("NFT Gate State: Public/{}", gate_id);
                println!("  Program Header:       Public/{}", gate_prog);
                println!("  Initialized:          {}", state.initialized);
                println!(
                    "  NFT Program ID:       {}",
                    AccountId::new(state.nft_program_id)
                );
                println!(
                    "  Collection ID:        {}",
                    AccountId::new(state.collection_id)
                );
                println!("  Anchor Block:         {}", state.anchor_block_id);
                println!("  Ring Size:            {}", state.member_keys.len());
                println!("  Set Root:             {}", hex::encode(state.set_root));
                println!("  Verified Actions:     {}", state.verified_action_count);
                println!(
                    "  Used Nullifiers:      {}",
                    state.used_context_nullifiers.len()
                );
                println!("  Revoked Epoch Tags:   {}", state.revoked_epoch_tags.len());
            }
            Ok(())
        }

        Commands::CreateMintCollection {
            name,
            description,
            uri,
            copies,
            price,
            creators,
            standard,
            treasury,
            staging,
            salt,
            mint_program,
            nft_program,
            payer,
            wallet_dir,
            network,
            dry_run,
            json,
        } => {
            mint::run_create_mint_collection(mint::CreateMintCollectionArgs {
                name,
                description,
                uri,
                copies,
                price,
                creators,
                standard,
                treasury,
                staging,
                salt,
                mint_program,
                nft_program,
                payer,
                wallet_dir,
                network,
                dry_run,
                json,
            })
            .await
        }

        Commands::MintStats {
            config,
            network,
            rpc,
            json,
        } => mint::run_mint_stats(&config, &network, rpc.as_deref(), json).await,

        Commands::Raw {
            program,
            accounts,
            data_hex,
            payer,
            network,
            json,
        } => {
            let wallet_core = get_wallet_core(&network)?;

            let program_mention =
                CliAccountMention::from_str(&program).map_err(|e| anyhow::anyhow!("{e}"))?;
            let program_id = extract_account_id(program_mention.resolve(wallet_core.storage())?);

            let clean_hex = data_hex.trim_start_matches("0x").trim();
            let instruction_data = hex::decode(clean_hex).context("Failed to decode data_hex")?;

            let mut mentions = Vec::new();
            for raw in &accounts {
                let trimmed = raw.trim();
                let (clean, force_sign) = if let Some(stripped) = trimmed.strip_suffix(":sign") {
                    (stripped, Some(true))
                } else if let Some(stripped) = trimmed.strip_suffix(":nosign") {
                    (stripped, Some(false))
                } else {
                    (trimmed, None)
                };
                let mention =
                    CliAccountMention::from_str(clean).map_err(|e| anyhow::anyhow!("{e}"))?;
                let resolved = mention.resolve(wallet_core.storage())?;
                let id = extract_account_id(resolved);
                let should_sign = force_sign.unwrap_or_else(|| {
                    wallet_core
                        .storage()
                        .key_chain()
                        .pub_account_secret(id)
                        .is_some()
                });
                let identity = if should_sign {
                    wallet::AccountIdentity::Public(id)
                } else {
                    wallet::AccountIdentity::PublicNoSign(id)
                };
                mentions.push(identity.select_program_actor_state(program_id));
            }

            let payer_id = if let Some(p) = payer {
                let m = CliAccountMention::from_str(&p).map_err(|e| anyhow::anyhow!("{e}"))?;
                Some(extract_account_id(m.resolve(wallet_core.storage())?))
            } else {
                None
            };

            let tx_hash = wallet_core
                .send_pub_tx_paid_by(mentions, 0, instruction_data, payer_id)
                .await
                .map_err(|e| anyhow::anyhow!("Failed to submit raw transaction: {:?}", e))?;

            let poller = wallet_core.poller();
            let (_, block_id) = poller
                .poll_tx(tx_hash)
                .await
                .context("Transaction confirmation error")?;

            if json {
                println!(
                    "{}",
                    json!({
                        "ok": true,
                        "tx_hash": tx_hash.to_string(),
                        "block_id": block_id.to_string()
                    })
                );
            } else {
                println!(
                    "[✓] Confirmed on-chain! tx_hash={} block_id={}",
                    tx_hash, block_id
                );
            }
            Ok(())
        }
    }
}
