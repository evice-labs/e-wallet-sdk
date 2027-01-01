use std::path::PathBuf;
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use lee::{AccountId, Actor};
use lez_nft_sdk::{Collection, MintVersion, Network, Read, clean_text};
use mint_core::{
    MAX_DESCRIPTION_LEN, MintMessageV3, config_pda, config_seed, definition_pda, definition_seed,
    master_pda, master_seed,
    nft_wire::{MAX_CREATORS_LEN, MAX_NAME_LEN, MAX_URI_LEN, MetadataStandard, NftMetadata},
};
use rand::RngCore;
use sequencer_service_rpc::{RpcClient, SequencerClient, SequencerClientBuilder};
use serde_json::json;
use wallet::{AccountIdentity, WalletCore};

use crate::{get_wallet_core, resolve_account_mention, resolve_payer_id};

const DEFAULT_TESTNET_RPC: &str = "https://testnet.lez.logos.co";
const DEFAULT_STANDALONE_RPC: &str = "http://127.0.0.1:3040";

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataStandardArg {
    Simple,
    Expanded,
}

impl From<MetadataStandardArg> for MetadataStandard {
    fn from(value: MetadataStandardArg) -> Self {
        match value {
            MetadataStandardArg::Simple => Self::Simple,
            MetadataStandardArg::Expanded => Self::Expanded,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CreateMintCollectionArgs {
    pub name: String,
    pub description: String,
    pub uri: String,
    pub copies: u128,
    pub price: u128,
    pub creators: String,
    pub standard: MetadataStandardArg,
    pub treasury: Option<String>,
    pub staging: Option<String>,
    pub salt: Option<String>,
    pub mint_program: Option<String>,
    pub nft_program: Option<String>,
    pub payer: Option<String>,
    pub wallet_dir: Option<String>,
    pub network: String,
    pub dry_run: bool,
    pub json: bool,
}

#[derive(Debug, Clone)]
pub struct ValidatedCollectionParams {
    pub name: String,
    pub description: String,
    pub uri: String,
    pub creators: String,
    pub copies: u128,
    pub printable_supply: u128,
    pub price: u128,
    pub standard: MetadataStandard,
}

pub fn validate_collection_params(
    name: &str,
    description: &str,
    uri: &str,
    creators: &str,
    copies: u128,
    price: u128,
    standard: MetadataStandard,
) -> Result<ValidatedCollectionParams> {
    let name = name.trim().to_string();
    let description = description.trim().to_string();
    let uri = uri.trim().to_string();
    let creators = creators.trim().to_string();

    if copies < 1 {
        bail!("--copies must be at least 1");
    }
    let printable_supply = copies
        .checked_add(1)
        .context("--copies overflows u128 when adding 1 for master PDA")?;
    if name.is_empty() {
        bail!("--name must not be empty");
    }
    if name.len() > MAX_NAME_LEN {
        bail!(
            "--name exceeds {} UTF-8 bytes (got {})",
            MAX_NAME_LEN,
            name.len()
        );
    }
    if description.len() > MAX_DESCRIPTION_LEN {
        bail!(
            "--description exceeds {} UTF-8 bytes (got {})",
            MAX_DESCRIPTION_LEN,
            description.len()
        );
    }
    if uri.is_empty() {
        bail!("--uri must not be empty");
    }
    if uri.len() > MAX_URI_LEN {
        bail!(
            "--uri exceeds {} UTF-8 bytes (got {})",
            MAX_URI_LEN,
            uri.len()
        );
    }
    if creators.len() > MAX_CREATORS_LEN {
        bail!(
            "--creators exceeds {} UTF-8 bytes (got {})",
            MAX_CREATORS_LEN,
            creators.len()
        );
    }

    Ok(ValidatedCollectionParams {
        name,
        description,
        uri,
        creators,
        copies,
        printable_supply,
        price,
        standard,
    })
}

pub fn parse_salt_hex(raw: &str) -> Result<[u8; 32]> {
    let trimmed = raw.trim();
    let clean = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let bytes = hex::decode(clean).with_context(|| format!("Invalid salt hex '{}'", raw))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("--salt must be exactly 32 bytes (64 hex chars)"))
}

pub fn default_mint_v3_program(net: &Network) -> Result<AccountId> {
    net.mint_programs
        .iter()
        .find_map(|(ver, id)| (*ver == MintVersion::V3).then_some(*id))
        .context("Network does not define a Mint V3 program ID")
}

pub fn build_init_v3_calldata(
    salt: [u8; 32],
    params: &ValidatedCollectionParams,
    treasury: AccountId,
    minter: Option<AccountId>,
) -> Result<Vec<u8>> {
    let msg = MintMessageV3::Init {
        salt,
        name: params.name.clone(),
        printable_supply: params.printable_supply,
        metadata: NftMetadata {
            standard: params.standard,
            uri: params.uri.clone(),
            creators: params.creators.clone(),
        },
        price: params.price,
        treasury,
        minter,
        description: params.description.clone(),
    };
    borsh::to_vec(&msg).context("Failed to Borsh-serialize MintMessageV3::Init")
}

pub fn build_init_v3_mentions(
    mint_program: AccountId,
    nft_program: AccountId,
    staging: AccountId,
    salt: [u8; 32],
) -> Vec<wallet::AccountMention> {
    let cfg_seed = config_seed(&salt, &staging);
    let def_seed = definition_seed(&salt, &staging);
    let mstr_seed = master_seed(&salt, &staging);

    vec![
        AccountIdentity::Public(staging).select_program_actor_state(mint_program),
        AccountIdentity::Public(staging).select_program_actor_state(nft_program),
        AccountIdentity::PublicPda {
            program: mint_program,
            seed: cfg_seed,
        }
        .select_program_actor_state(mint_program)
        .without_authorization(),
        AccountIdentity::PublicPda {
            program: mint_program,
            seed: def_seed,
        }
        .select_program_actor_state(nft_program)
        .without_authorization(),
        AccountIdentity::PublicPda {
            program: mint_program,
            seed: mstr_seed,
        }
        .select_program_actor_state(nft_program)
        .without_authorization(),
    ]
}

fn parse_account_id_plain(raw: &str) -> Result<AccountId> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("Public/")
        .or_else(|| trimmed.strip_prefix("public/"))
        .unwrap_or(trimmed);
    AccountId::from_str(stripped).map_err(|e| anyhow::anyhow!("Invalid AccountId '{}': {}", raw, e))
}

fn open_wallet_with_dir(
    network: &str,
    wallet_dir_opt: Option<&str>,
) -> Result<WalletCore<SequencerClient>> {
    let Some(dir_str) = wallet_dir_opt else {
        return get_wallet_core(network);
    };
    let dir = PathBuf::from(dir_str);
    let config_path = dir.join("wallet_config.json");
    let storage_path = dir.join("storage.json");
    if !config_path.exists() {
        bail!("Missing wallet config at {}", config_path.display());
    }
    if !storage_path.exists() {
        bail!("Missing wallet storage at {}", storage_path.display());
    }
    let password = match std::env::var("LEZ_WALLET_PASSWORD") {
        Ok(pw) => pw,
        Err(_) => rpassword::prompt_password("Wallet password: ")
            .context("Failed to read wallet password from terminal")?,
    };
    WalletCore::new_update_chain(config_path, storage_path, None, &password)
        .map_err(|e| anyhow::anyhow!("Failed to open wallet at {}: {}", dir.display(), e))
}

fn resolve_rpc_url(network: &str, rpc_override: Option<&str>) -> String {
    if let Some(url) = rpc_override {
        return url.trim().to_string();
    }
    match network {
        "standalone" => std::env::var("LEZ_SEQUENCER_URL")
            .unwrap_or_else(|_| DEFAULT_STANDALONE_RPC.to_string()),
        _ => DEFAULT_TESTNET_RPC.to_string(),
    }
}

async fn read_actor_state(client: &SequencerClient, read: Read) -> Result<Vec<u8>> {
    let actor = Actor::new(read.account, read.program);
    let view = RpcClient::get_account_view(client, actor)
        .await
        .map_err(|e| anyhow::anyhow!("RPC get_account_view failed for {}: {}", read.account, e))?;
    Ok(view
        .and_then(|acc| acc.data.actor_states.get(&read.program).cloned())
        .map(|bytes| bytes.as_ref().to_vec())
        .unwrap_or_default())
}

pub async fn run_create_mint_collection(args: CreateMintCollectionArgs) -> Result<()> {
    let params = validate_collection_params(
        &args.name,
        &args.description,
        &args.uri,
        &args.creators,
        args.copies,
        args.price,
        args.standard.into(),
    )?;

    let mut net = Network::testnet();
    let mint_program = match args.mint_program.as_deref() {
        Some(raw) => parse_account_id_plain(raw)?,
        None => default_mint_v3_program(&net)?,
    };
    let nft_program = match args.nft_program.as_deref() {
        Some(raw) => parse_account_id_plain(raw)?,
        None => net.nft_program,
    };
    net.nft_program = nft_program;
    if !net.mint_programs.iter().any(|(_, id)| *id == mint_program) {
        net.mint_programs.push((MintVersion::V3, mint_program));
    }

    let salt = match args.salt.as_deref() {
        Some(raw) => parse_salt_hex(raw)?,
        None => {
            let mut s = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut s);
            s
        }
    };

    if args.dry_run {
        let preview_staging = match args.staging.as_deref() {
            Some(raw) => parse_account_id_plain(raw)?,
            None => AccountId::new([0u8; 32]),
        };
        let is_placeholder_staging = args.staging.is_none();
        let cfg_pda = config_pda(&mint_program, &salt, &preview_staging);
        let def_pda = definition_pda(&mint_program, &salt, &preview_staging);
        let mstr_pda = master_pda(&mint_program, &salt, &preview_staging);
        let preview_treasury = match args.treasury.as_deref().or(args.payer.as_deref()) {
            Some(raw) => parse_account_id_plain(raw)?,
            None => preview_staging,
        };
        let calldata = build_init_v3_calldata(salt, &params, preview_treasury, None)?;

        if args.json {
            println!(
                "{}",
                json!({
                    "ok": true,
                    "dry_run": true,
                    "network": args.network,
                    "mint_version": "v3",
                    "mint_program_id": mint_program.to_string(),
                    "nft_program_id": nft_program.to_string(),
                    "name": params.name,
                    "description": params.description,
                    "uri": params.uri,
                    "creators": params.creators,
                    "copies": params.copies.to_string(),
                    "printable_supply": params.printable_supply.to_string(),
                    "price": params.price.to_string(),
                    "minter": serde_json::Value::Null,
                    "salt_hex": hex::encode(salt),
                    "staging_account_id": preview_staging.to_string(),
                    "staging_is_preview_placeholder": is_placeholder_staging,
                    "config_pda": cfg_pda.to_string(),
                    "definition_pda": def_pda.to_string(),
                    "master_pda": mstr_pda.to_string(),
                    "calldata_bytes": calldata.len(),
                })
            );
        } else {
            println!("== Dry Run: Mint V3 Create Collection ==");
            println!("  Network:          {}", args.network);
            println!("  Mint Program V3:  {}", mint_program);
            println!("  NFT Program:      {}", nft_program);
            println!("  Name:             {}", params.name);
            println!("  Description:      {}", params.description);
            println!("  URI:              {}", params.uri);
            println!("  Creators:         {}", params.creators);
            println!("  Claimable Copies: {}", params.copies);
            println!(
                "  Printable Supply: {} (includes 1 unit kept by master PDA)",
                params.printable_supply
            );
            println!("  Price:            {} (0 = free self-claim)", params.price);
            println!("  Minter:           None (open self-claim)");
            println!("  Salt (hex):       {}", hex::encode(salt));
            if is_placeholder_staging {
                println!(
                    "  Staging Account:  {} (preview — fresh public account will be created on live run)",
                    preview_staging
                );
            } else {
                println!("  Staging Account:  {}", preview_staging);
            }
            println!("  Config PDA:       {}", cfg_pda);
            println!("  Definition PDA:   {}", def_pda);
            println!("  Master PDA:       {}", mstr_pda);
            println!("  Calldata Size:    {} bytes", calldata.len());
            println!("  Status:           DRY RUN ONLY — nothing signed or broadcast.");
        }
        return Ok(());
    }

    let mut wallet_core = open_wallet_with_dir(&args.network, args.wallet_dir.as_deref())?;
    let payer_id = resolve_payer_id(&wallet_core, args.payer.clone())?;
    let treasury_id = match args.treasury {
        Some(raw) => resolve_account_mention(&raw, &wallet_core)?,
        None => payer_id,
    };
    let staging_id = match args.staging {
        Some(raw) => resolve_account_mention(&raw, &wallet_core)?,
        None => {
            let id = wallet_core.create_new_account_public(None).0;
            wallet_core.store_persistent_data()?;
            id
        }
    };

    if wallet_core
        .storage()
        .key_chain()
        .pub_account_secret(staging_id)
        .is_none()
    {
        bail!(
            "Staging account {} is not owned by the opened wallet",
            staging_id
        );
    }

    let cfg_pda = config_pda(&mint_program, &salt, &staging_id);
    let def_pda = definition_pda(&mint_program, &salt, &staging_id);
    let mstr_pda = master_pda(&mint_program, &salt, &staging_id);

    // Fail-fast pre-checks before spending gas.
    let staging_nft_view = wallet_core
        .get_account_view(Actor::new(staging_id, nft_program))
        .await
        .map_err(|e| anyhow::anyhow!("Failed checking staging NFT state: {:?}", e))?;
    if staging_nft_view
        .and_then(|a| a.data.actor_states.get(&nft_program).cloned())
        .is_some_and(|s| !s.as_ref().is_empty())
    {
        bail!(
            "Staging account {} already has an NFT actor state; omit --staging to use a fresh account",
            staging_id
        );
    }

    let cfg_view = wallet_core
        .get_account_view(Actor::new(cfg_pda, mint_program))
        .await
        .map_err(|e| anyhow::anyhow!("Failed checking config PDA state: {:?}", e))?;
    if cfg_view
        .and_then(|a| a.data.actor_states.get(&mint_program).cloned())
        .is_some_and(|s| !s.as_ref().is_empty())
    {
        bail!("Config PDA {} is already initialized", cfg_pda);
    }

    let calldata = build_init_v3_calldata(salt, &params, treasury_id, None)?;
    let mentions = build_init_v3_mentions(mint_program, nft_program, staging_id, salt);

    if !args.json {
        println!("Submitting Mint V3 Init transaction...");
        println!("  Payer:            {}", payer_id);
        println!("  Treasury:         {}", treasury_id);
        println!("  Staging:          {}", staging_id);
        println!("  Config PDA:       {}", cfg_pda);
        println!("  Definition PDA:   {}", def_pda);
        println!("  Master PDA:       {}", mstr_pda);
        println!("  Claimable Copies: {}", params.copies);
    }

    let tx_hash = wallet_core
        .send_pub_tx_paid_by(mentions, 0, calldata, Some(payer_id))
        .await
        .map_err(|e| anyhow::anyhow!("Mint V3 Init transaction failed: {:?}", e))?;

    let (_, block_id) = wallet_core
        .poller()
        .poll_tx(tx_hash)
        .await
        .context("Failed waiting for Mint V3 Init confirmation")?;

    // Read back and verify via lez-nft-sdk Collection::check.
    let cfg_bytes = wallet_core
        .get_account_view(Actor::new(cfg_pda, mint_program))
        .await
        .map_err(|e| anyhow::anyhow!("Failed reading back config PDA: {:?}", e))?
        .and_then(|a| a.data.actor_states.get(&mint_program).cloned())
        .map(|b| b.as_ref().to_vec())
        .unwrap_or_default();
    let def_bytes = wallet_core
        .get_account_view(Actor::new(def_pda, nft_program))
        .await
        .map_err(|e| anyhow::anyhow!("Failed reading back definition PDA: {:?}", e))?
        .and_then(|a| a.data.actor_states.get(&nft_program).cloned())
        .map(|b| b.as_ref().to_vec())
        .unwrap_or_default();

    let verified = Collection::check(&net, mint_program, cfg_pda, &cfg_bytes, &def_bytes)
        .map_err(|e| anyhow::anyhow!("Post-deploy verification failed: {}", e))?;

    if args.json {
        println!(
            "{}",
            json!({
                "ok": true,
                "tx_hash": tx_hash.to_string(),
                "block_id": block_id.to_string(),
                "mint_program_id": mint_program.to_string(),
                "nft_program_id": nft_program.to_string(),
                "staging_account_id": staging_id.to_string(),
                "config_id": verified.config.to_string(),
                "definition_id": verified.definition.to_string(),
                "master_id": mstr_pda.to_string(),
                "salt_hex": hex::encode(salt),
                "name": clean_text(&verified.name),
                "description": clean_text(&verified.description),
                "uri": clean_text(&verified.uri),
                "copies": verified.copies.to_string(),
                "printable_supply": params.printable_supply.to_string(),
                "minted": verified.minted,
                "price": verified.price.to_string(),
            })
        );
    } else {
        println!("[✓] Mint V3 Collection Deployed & Verified!");
        println!("    Tx Hash:          {}", tx_hash);
        println!("    Block ID:         {}", block_id);
        println!("    CONFIG_ID:        {}", verified.config);
        println!("    DEFINITION_ID:    {}", verified.definition);
        println!("    MASTER_ID:        {}", mstr_pda);
        println!("    Claimable Copies: {}", verified.copies);
        println!("    Printable Supply: {}", params.printable_supply);
        println!(
            "    known() entry:    known(\"{}\", \"{}\"),",
            verified.definition, verified.config
        );
    }
    Ok(())
}

pub async fn run_mint_stats(
    config_or_def: &str,
    network: &str,
    rpc_override: Option<&str>,
    json: bool,
) -> Result<()> {
    let target = parse_account_id_plain(config_or_def)?;
    let net = Network::testnet();
    let config_id = net.config_of(&target).unwrap_or(target);
    let rpc_url = resolve_rpc_url(network, rpc_override);
    let client = SequencerClientBuilder::default()
        .build(&rpc_url)
        .map_err(|e| anyhow::anyhow!("Failed to build sequencer client for {}: {}", rpc_url, e))?;

    let mut found: Option<(Read, Vec<u8>)> = None;
    for read in net.config_reads(config_id) {
        let bytes = read_actor_state(&client, read).await?;
        if !bytes.is_empty() {
            found = Some((read, bytes));
            break;
        }
    }
    let Some((read, cfg_raw)) = found else {
        bail!(
            "No mint collection config found at {} on {}",
            config_id,
            rpc_url
        );
    };
    let def_read = Collection::definition_read(&net, &cfg_raw)
        .map_err(|e| anyhow::anyhow!("Failed decoding collection config: {}", e))?;
    let def_raw = read_actor_state(&client, def_read).await?;
    let col = Collection::check(&net, read.program, config_id, &cfg_raw, &def_raw)
        .map_err(|e| anyhow::anyhow!("Collection verification failed: {}", e))?;

    let version_str = match col.version {
        MintVersion::V1 => "v1",
        MintVersion::V2 => "v2",
        MintVersion::V3 => "v3",
        MintVersion::V4 => "v4",
        MintVersion::V5 => "v5",
    };
    let remaining = col.copies.saturating_sub(u128::from(col.minted));
    let claimed_pct = if col.copies > 0 {
        (col.minted as f64 / col.copies as f64) * 100.0
    } else {
        0.0
    };
    let clean_name = clean_text(&col.name);
    let clean_desc = clean_text(&col.description);
    let clean_uri = clean_text(&col.uri);

    if json {
        println!(
            "{}",
            json!({
                "ok": true,
                "network": network,
                "rpc": rpc_url,
                "name": clean_name,
                "version": version_str,
                "description": clean_desc,
                "uri": clean_uri,
                "config_id": col.config.to_string(),
                "definition_id": col.definition.to_string(),
                "mint_program_id": col.mint_program.to_string(),
                "nft_program_id": col.nft_program.to_string(),
                "price": col.price.to_string(),
                "minter": col.minter.map(|id| id.to_string()),
                "minted": col.minted,
                "copies": col.copies.to_string(),
                "remaining": remaining.to_string(),
                "claimed_pct": (claimed_pct * 100.0).round() / 100.0,
                "sold_out": col.sold_out(),
            })
        );
    } else {
        println!("Mint Collection Stats ({})", version_str.to_uppercase());
        println!("  Name:            {}", clean_name);
        if !clean_desc.is_empty() {
            println!("  Description:     {}", clean_desc);
        }
        println!("  URI:             {}", clean_uri);
        println!("  Config ID:       {}", col.config);
        println!("  Definition ID:   {}", col.definition);
        println!("  Mint Program:    {}", col.mint_program);
        println!("  NFT Program:     {}", col.nft_program);
        println!(
            "  Price:           {}",
            if col.price == 0 {
                "0 (free)".to_string()
            } else {
                col.price.to_string()
            }
        );
        println!(
            "  Minter Gate:     {}",
            match col.minter {
                Some(id) => id.to_string(),
                None => "None (open self-claim)".to_string(),
            }
        );
        println!(
            "  Claimed:         {} / {} ({:.2}%)",
            col.minted, col.copies, claimed_pct
        );
        println!("  Remaining:       {}", remaining);
        println!("  Sold Out:        {}", col.sold_out());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use borsh::BorshDeserialize;

    #[test]
    fn test_validate_collection_params_111_copies_and_bounds() {
        let ok = validate_collection_params(
            " Wallez Pioneer Edition ",
            "2-sided Wallez Pioneer Edition Coin",
            "logos://zDvZRwzmExample",
            "Evice Labs",
            111,
            0,
            MetadataStandard::Simple,
        )
        .expect("valid params");
        assert_eq!(ok.name, "Wallez Pioneer Edition");
        assert_eq!(ok.description, "2-sided Wallez Pioneer Edition Coin");
        assert_eq!(ok.copies, 111);
        assert_eq!(ok.printable_supply, 112);

        assert!(
            validate_collection_params("", "desc", "logos://x", "", 1, 0, MetadataStandard::Simple)
                .is_err()
        );
        assert!(
            validate_collection_params("Name", "", "logos://x", "", 0, 0, MetadataStandard::Simple)
                .is_err()
        );
        let too_long_desc = "a".repeat(MAX_DESCRIPTION_LEN + 1);
        assert!(
            validate_collection_params(
                "Name",
                &too_long_desc,
                "logos://x",
                "",
                1,
                0,
                MetadataStandard::Simple
            )
            .is_err()
        );
        let too_long_uri = "a".repeat(MAX_URI_LEN + 1);
        assert!(
            validate_collection_params(
                "Name",
                "desc",
                &too_long_uri,
                "",
                1,
                0,
                MetadataStandard::Simple
            )
            .is_err()
        );
        let too_long_name = "a".repeat(MAX_NAME_LEN + 1);
        assert!(
            validate_collection_params(
                &too_long_name,
                "desc",
                "logos://x",
                "",
                1,
                0,
                MetadataStandard::Simple
            )
            .is_err()
        );
    }

    #[test]
    fn test_parse_salt_hex_valid_and_invalid() {
        let raw = format!("0x{}", "ab".repeat(32));
        let parsed = parse_salt_hex(&raw).expect("valid salt");
        assert_eq!(parsed, [0xab; 32]);
        assert_eq!(parse_salt_hex(&"cd".repeat(32)).unwrap(), [0xcd; 32]);
        assert!(parse_salt_hex("1234").is_err());
        assert!(parse_salt_hex(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn test_build_init_v3_calldata_and_mentions() {
        let params = validate_collection_params(
            "Wallez Pioneer Edition",
            "2-sided Wallez Pioneer Edition Coin",
            "logos://zDvZRwzmExample",
            "Evice Labs",
            111,
            0,
            MetadataStandard::Simple,
        )
        .unwrap();
        let salt = [0x42; 32];
        let staging = AccountId::new([1; 32]);
        let treasury = AccountId::new([2; 32]);
        let mint_prog = AccountId::new([3; 32]);
        let nft_prog = AccountId::new([4; 32]);

        let bytes = build_init_v3_calldata(salt, &params, treasury, None).unwrap();
        let decoded = MintMessageV3::try_from_slice(&bytes).expect("round-trip decode");
        assert_eq!(
            decoded,
            MintMessageV3::Init {
                salt,
                name: "Wallez Pioneer Edition".to_string(),
                printable_supply: 112,
                metadata: NftMetadata {
                    standard: MetadataStandard::Simple,
                    uri: "logos://zDvZRwzmExample".to_string(),
                    creators: "Evice Labs".to_string(),
                },
                price: 0,
                treasury,
                minter: None,
                description: "2-sided Wallez Pioneer Edition Coin".to_string(),
            }
        );

        let mentions = build_init_v3_mentions(mint_prog, nft_prog, staging, salt);
        assert_eq!(mentions.len(), 5);
    }
}
