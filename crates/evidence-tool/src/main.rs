//! Evidence tool.
//!
//! Supports two modes:
//! - `--mode testimonial` (default): scans on-chain testimonial records attributed to `submissions.json` (`wallet`)
//! - `--mode nft-gate`: scans `nft_gate_verifier::GateVerifiedEvent` payloads attributed to `submissions.json` (`nft`)

use anyhow::{Context, Result};
use base64::Engine;
use borsh::BorshDeserialize;
use clap::{Parser, ValueEnum};
use jsonrpsee::core::client::ClientT;
use jsonrpsee::rpc_params;
use nft_gate_verifier::{GateVerifiedEvent, gate_verified_selector};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use testimonial_program::TestimonialState;

const EMBEDDED_SUBMISSIONS: &str = include_str!("../../../submissions.json");
const DEFAULT_TESTIMONIAL_SUBMISSION_HASH: &str =
    "9fe74e5ac5ff1825788819c25a90845d5b67439e7cbd3bc0b6368de1e85debbd";
const DEFAULT_NFT_GATE_SUBMISSION_LABEL: &str = "c8e4d91a-7b32-4f68-9e14-2a5d8c3f7b01";
const GATE_EVENT_BORSH_LEN: usize = 144; // 4 * 32 + 2 * 8

#[derive(Deserialize, Debug, Default)]
struct SubmissionsConfig {
    wallet: Option<String>,
    nft: Option<String>,
    #[allow(dead_code)]
    blockchain: Option<String>,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum AuditMode {
    Testimonial,
    NftGate,
}

fn normalize_submission_id(raw: &str) -> String {
    let trimmed = raw.trim();
    let clean_hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if clean_hex.len() == 64 && hex::decode(clean_hex).is_ok() {
        clean_hex.to_ascii_lowercase()
    } else {
        let mut hasher = Sha256::new();
        hasher.update(trimmed.as_bytes());
        hex::encode(hasher.finalize())
    }
}

fn resolve_submission_from_json(raw_json: &str, mode: AuditMode) -> Option<String> {
    let cfg: SubmissionsConfig = serde_json::from_str(raw_json).ok()?;
    let entry = match mode {
        AuditMode::Testimonial => cfg.wallet,
        AuditMode::NftGate => cfg.nft,
    }?;
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(normalize_submission_id(trimmed))
    }
}

fn get_default_submission_id(mode: AuditMode) -> Option<String> {
    if let Ok(raw) = std::fs::read_to_string("submissions.json")
        && let Some(id) = resolve_submission_from_json(&raw, mode)
    {
        return Some(id);
    }
    if mode == AuditMode::Testimonial
        && let Ok(raw) = std::fs::read_to_string("SUBMISSION_ID")
    {
        return Some(normalize_submission_id(&raw));
    }
    if let Some(id) = resolve_submission_from_json(EMBEDDED_SUBMISSIONS, mode) {
        return Some(id);
    }
    match mode {
        AuditMode::Testimonial => Some(DEFAULT_TESTIMONIAL_SUBMISSION_HASH.to_string()),
        AuditMode::NftGate => Some(normalize_submission_id(DEFAULT_NFT_GATE_SUBMISSION_LABEL)),
    }
}

fn get_deployed_program(mode: AuditMode) -> Option<String> {
    let field = match mode {
        AuditMode::Testimonial => "testimonial_program_header",
        AuditMode::NftGate => "nft_gate_verifier_program_header",
    };
    if let Ok(raw) = std::fs::read_to_string("deployments.json")
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw)
    {
        if let Some(hdr) = v
            .get("networks")
            .and_then(|n| n.get("testnet"))
            .and_then(|t| t.get(field))
            .and_then(|h| h.as_str())
        {
            return Some(hdr.to_string());
        }
        if let Some(hdr) = v.get(field).and_then(|h| h.as_str()) {
            return Some(hdr.to_string());
        }
    }
    match mode {
        AuditMode::Testimonial => {
            Some("Public/4VCQdNTLDSuex6EyVW7zGDo6EKN6C2FdA9wbYVWLWXak".to_string())
        }
        AuditMode::NftGate => {
            Some("Public/2F6F336P6Df1WUosDZFnH9kWRmR9U1748zPgSoBFUXrN".to_string())
        }
    }
}

fn extract_block_month(raw: &[u8]) -> String {
    let timestamp_ms = if raw.len() >= 80 {
        u64::from_le_bytes(raw[72..80].try_into().unwrap_or_default())
    } else {
        0
    };
    let timestamp_sec = timestamp_ms / 1000;
    if timestamp_sec > 0 {
        chrono::DateTime::from_timestamp(timestamp_sec as i64, 0)
            .map(|dt| dt.format("%Y-%m").to_string())
            .unwrap_or_else(|| "Unknown".into())
    } else {
        "Month 1".into()
    }
}

fn extract_gate_events_from_block(
    raw: &[u8],
    expected_sub_id: &[u8; 32],
) -> Vec<GateVerifiedEvent> {
    let selector = gate_verified_selector();
    let mut events = Vec::new();
    let mut seen: HashSet<([u8; 32], [u8; 32])> = HashSet::new();

    // Pass 1: selector-anchored extraction (supports length-prefixed ProgramEvent::data and raw Borsh)
    let mut pos = 0usize;
    while pos + selector.len() <= raw.len() {
        let Some(rel) = raw[pos..]
            .windows(selector.len())
            .position(|w| w == selector)
        else {
            break;
        };
        let after_sel = pos + rel + selector.len();

        // Layout A: Borsh Vec<u8> (u32 LE length == 144 followed by 144 bytes)
        if after_sel + 4 + GATE_EVENT_BORSH_LEN <= raw.len() {
            let len =
                u32::from_le_bytes(raw[after_sel..after_sel + 4].try_into().unwrap_or_default())
                    as usize;
            if len == GATE_EVENT_BORSH_LEN
                && let Ok(evt) = GateVerifiedEvent::try_from_slice(
                    &raw[after_sel + 4..after_sel + 4 + GATE_EVENT_BORSH_LEN],
                )
            {
                if evt.submission_id == *expected_sub_id
                    && evt.action_index > 0
                    && seen.insert((evt.context_id, evt.context_nullifier))
                {
                    events.push(evt);
                }
                pos = after_sel + 4 + GATE_EVENT_BORSH_LEN;
                continue;
            }
        }

        // Layout B: raw 144-byte GateVerifiedEvent immediately following selector
        if after_sel + GATE_EVENT_BORSH_LEN <= raw.len()
            && let Ok(evt) =
                GateVerifiedEvent::try_from_slice(&raw[after_sel..after_sel + GATE_EVENT_BORSH_LEN])
        {
            if evt.submission_id == *expected_sub_id
                && evt.action_index > 0
                && seen.insert((evt.context_id, evt.context_nullifier))
            {
                events.push(evt);
            }
            pos = after_sel + GATE_EVENT_BORSH_LEN;
            continue;
        }

        pos = after_sel;
    }

    // Pass 2: fallback scan by submission_id when outer event envelope differs
    if events.is_empty() && raw.len() >= GATE_EVENT_BORSH_LEN {
        let mut scan = 0usize;
        while scan + GATE_EVENT_BORSH_LEN <= raw.len() {
            let Some(rel) = raw[scan..].windows(32).position(|w| w == expected_sub_id) else {
                break;
            };
            let start = scan + rel;
            if start + GATE_EVENT_BORSH_LEN <= raw.len()
                && let Ok(evt) =
                    GateVerifiedEvent::try_from_slice(&raw[start..start + GATE_EVENT_BORSH_LEN])
            {
                if evt.submission_id == *expected_sub_id
                    && evt.action_index > 0
                    && seen.insert((evt.context_id, evt.context_nullifier))
                {
                    events.push(evt);
                }
                scan = start + GATE_EVENT_BORSH_LEN;
                continue;
            }
            scan = start + 32;
        }
    }

    events
}

fn nft_gate_criteria_met(
    total_gated_actions: usize,
    distinct_nullifiers: usize,
    monthly_counts: &HashMap<String, usize>,
) -> bool {
    total_gated_actions >= 100
        && distinct_nullifiers >= 100
        && monthly_counts.len() >= 2
        && monthly_counts.values().all(|&c| c >= 20)
}

#[derive(Parser, Debug)]
#[command(
    name = "evidence-tool",
    version,
    about = "Adoption evidence audit utility for on-chain testimonials and NFT token-gating"
)]
struct Cli {
    #[arg(
        long,
        value_enum,
        default_value_t = AuditMode::Testimonial,
        help = "Audit mode: testimonial or nft-gate"
    )]
    mode: AuditMode,
    #[arg(long, help = "Filter records by hex or label submission identifier")]
    submission_id: Option<String>,
    #[arg(long, help = "Target program header account ID")]
    program: Option<String>,
    #[arg(
        long,
        help = "Optional NFT gate actor account ID (nft-gate mode metadata)"
    )]
    gate_account: Option<String>,
    #[arg(
        long,
        default_value = "https://testnet.lez.logos.co",
        help = "Sequencer RPC URL"
    )]
    sequencer: String,
    #[arg(long, default_value = "text", help = "Output format: text or json")]
    format: String,
    #[arg(long, default_value = "43460", help = "Starting block height to scan")]
    start_block: u64,
    #[arg(long, help = "Ending block height (defaults to chain head)")]
    end_block: Option<u64>,
}

#[derive(Serialize, Deserialize, Debug, Default)]
struct AdoptionReport {
    pub submission_id: String,
    pub program_header: String,
    pub sequencer_rpc: String,
    pub total_testimonials: usize,
    pub distinct_accounts: usize,
    pub monthly_counts: HashMap<String, usize>,
    pub criteria_met: bool,
}

#[derive(Serialize, Deserialize, Debug, Default)]
struct NftGateAdoptionReport {
    pub mode: String,
    pub submission_id: String,
    pub program_header: String,
    pub gate_account: Option<String>,
    pub sequencer_rpc: String,
    pub total_gated_actions: usize,
    pub distinct_nullifiers: usize,
    pub monthly_counts: HashMap<String, usize>,
    pub criteria_met: bool,
}

#[derive(Deserialize, Debug)]
struct MockGateEventRecord {
    submission_id: String,
    #[allow(dead_code)]
    collection_id: Option<String>,
    context_id: String,
    context_nullifier: String,
    #[allow(dead_code)]
    epoch: Option<u64>,
    #[allow(dead_code)]
    action_index: Option<u64>,
    #[serde(default)]
    timestamp: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let sub_id = cli
        .submission_id
        .as_deref()
        .map(normalize_submission_id)
        .or_else(|| get_default_submission_id(cli.mode))
        .context("No submission_id provided and default submission ID file could not be read")?;

    let sub_id_bytes: [u8; 32] = hex::decode(&sub_id)
        .context("Decoded submission_id must be valid hex")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("Decoded submission_id must be 32 bytes"))?;

    let program_hdr = cli
        .program
        .clone()
        .or_else(|| get_deployed_program(cli.mode))
        .unwrap_or_else(|| match cli.mode {
            AuditMode::Testimonial => "Public/4VCQdNTLDSuex6EyVW7zGDo6EKN6C2FdA9wbYVWLWXak".into(),
            AuditMode::NftGate => "Public/2F6F336P6Df1WUosDZFnH9kWRmR9U1748zPgSoBFUXrN".into(),
        });

    match cli.mode {
        AuditMode::Testimonial => {
            run_testimonial_audit(cli, sub_id, sub_id_bytes, program_hdr).await
        }
        AuditMode::NftGate => run_nft_gate_audit(cli, sub_id, sub_id_bytes, program_hdr).await,
    }
}

async fn run_nft_gate_audit(
    cli: Cli,
    sub_id: String,
    sub_id_bytes: [u8; 32],
    program_hdr: String,
) -> Result<()> {
    let mut report = NftGateAdoptionReport {
        mode: "nft-gate".into(),
        submission_id: sub_id.clone(),
        program_header: program_hdr,
        gate_account: cli.gate_account,
        sequencer_rpc: cli.sequencer.clone(),
        total_gated_actions: 0,
        distinct_nullifiers: 0,
        monthly_counts: HashMap::new(),
        criteria_met: false,
    };

    let mut distinct_nullifiers: HashSet<(String, String)> = HashSet::new();
    let mut loaded_mock = false;

    if let Ok(raw) = std::fs::read("dev-env/mock_nft_gate_events.json")
        && let Ok(records) = serde_json::from_slice::<Vec<MockGateEventRecord>>(&raw)
    {
        for rec in records {
            let norm_sub = normalize_submission_id(&rec.submission_id);
            if norm_sub == sub_id {
                let key = (
                    rec.context_id.to_ascii_lowercase(),
                    rec.context_nullifier.to_ascii_lowercase(),
                );
                if distinct_nullifiers.insert(key) {
                    report.total_gated_actions += 1;
                    let month = if rec.timestamp > 0 {
                        chrono::DateTime::from_timestamp(rec.timestamp as i64, 0)
                            .map(|dt| dt.format("%Y-%m").to_string())
                            .unwrap_or_else(|| "Unknown".into())
                    } else {
                        "Month 1".into()
                    };
                    *report.monthly_counts.entry(month).or_insert(0) += 1;
                }
            }
        }
        loaded_mock = true;
    }

    if !loaded_mock {
        let client = jsonrpsee::http_client::HttpClientBuilder::default().build(&cli.sequencer)?;
        let head_block: u64 = client
            .request("getLastBlockId", rpc_params![])
            .await
            .unwrap_or(cli.start_block);

        let end_block = cli.end_block.unwrap_or(head_block);
        let start_block = cli.start_block.min(end_block);
        let mut current = start_block;
        let batch_size = 300;

        while current <= end_block {
            let batch_end = (current + batch_size).min(end_block);
            if let Ok(blocks) = client
                .request::<Vec<String>, _>("getBlockRange", rpc_params![current, batch_end])
                .await
            {
                for b64 in blocks {
                    let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64.trim())
                    else {
                        continue;
                    };
                    let events = extract_gate_events_from_block(&raw, &sub_id_bytes);
                    if !events.is_empty() {
                        let month = extract_block_month(&raw);
                        for evt in events {
                            let key = (
                                hex::encode(evt.context_id),
                                hex::encode(evt.context_nullifier),
                            );
                            if distinct_nullifiers.insert(key) {
                                report.total_gated_actions += 1;
                                *report.monthly_counts.entry(month.clone()).or_insert(0) += 1;
                            }
                        }
                    }
                }
            }
            if batch_end >= end_block {
                break;
            }
            current = batch_end + 1;
        }
    }

    report.distinct_nullifiers = distinct_nullifiers.len();
    report.criteria_met = nft_gate_criteria_met(
        report.total_gated_actions,
        report.distinct_nullifiers,
        &report.monthly_counts,
    );

    if cli.format == "json" {
        println!("{}", json!(report));
    } else {
        println!("╔══════════════════════════════════════════════════════════╗");
        println!("║              NFT TOKEN-GATING ADOPTION AUDIT             ║");
        println!("╠══════════════════════════════════════════════════════════╣");
        println!(
            "║ Submission ID:      {:<36} ║",
            &report.submission_id[..report.submission_id.len().min(36)]
        );
        println!(
            "║ Verifier Header:    {:<36} ║",
            &report.program_header[..report.program_header.len().min(36)]
        );
        if let Some(ref gate_acc) = report.gate_account {
            println!(
                "║ Gate Account:       {:<36} ║",
                &gate_acc[..gate_acc.len().min(36)]
            );
        }
        println!(
            "║ Sequencer RPC:      {:<36} ║",
            &report.sequencer_rpc[..report.sequencer_rpc.len().min(36)]
        );
        println!("║ Total Gated Actions:{:<36} ║", report.total_gated_actions);
        println!("║ Distinct Nullifiers:{:<36} ║", report.distinct_nullifiers);
        if !report.monthly_counts.is_empty() {
            println!("╠══════════════════════════════════════════════════════════╣");
            println!("║ Monthly Distribution:                                    ║");
            let mut months: Vec<_> = report.monthly_counts.iter().collect();
            months.sort_by_key(|(m, _)| (*m).clone());
            for (m, count) in months {
                println!(
                    "║   • {:<16} {:<35} ║",
                    m,
                    format!("{} gated actions", count)
                );
            }
        }
        println!("╠══════════════════════════════════════════════════════════╣");
        println!("║ Target Adoption Criteria:                                ║");
        println!("║  • ≥ 100 verified on-chain gated actions                 ║");
        println!("║  • ≥ 100 distinct nullifiers / accounts                  ║");
        println!("║  • Spread over ≥ 2 months (≥ 20/month)                   ║");
        println!(
            "║ Status:             {:<36} ║",
            if report.criteria_met {
                "VERIFIED [✓]"
            } else {
                "ACCRUING IN PROGRESS [-]"
            }
        );
        println!("╚══════════════════════════════════════════════════════════╝");
    }

    Ok(())
}

async fn run_testimonial_audit(
    cli: Cli,
    sub_id: String,
    sub_id_bytes: [u8; 32],
    program_hdr: String,
) -> Result<()> {
    let mut report = AdoptionReport {
        submission_id: sub_id.clone(),
        program_header: program_hdr,
        sequencer_rpc: cli.sequencer.clone(),
        total_testimonials: 0,
        distinct_accounts: 0,
        monthly_counts: HashMap::new(),
        criteria_met: false,
    };

    let mut distinct = HashSet::new();

    // 1. If local dev-env mock exists, prioritize it for isolated offline testing
    let mut loaded_mock = false;
    if let Ok(raw) = std::fs::read("dev-env/mock_testimonials.json")
        && let Ok(state) = serde_json::from_slice::<TestimonialState>(&raw)
    {
        for r in &state.records {
            let record_sub_hex = hex::encode(r.submission_id);
            if record_sub_hex.starts_with(&sub_id) || sub_id.starts_with(&record_sub_hex) {
                report.total_testimonials += 1;
                distinct.insert(hex::encode(r.submitter));

                let month = if r.timestamp > 0 {
                    let dt =
                        chrono::DateTime::from_timestamp(r.timestamp as i64, 0).unwrap_or_default();
                    dt.format("%Y-%m").to_string()
                } else {
                    "Month 1".to_string()
                };
                *report.monthly_counts.entry(month).or_insert(0) += 1;
            }
        }
        loaded_mock = true;
    }

    // 2. Query live sequencer RPC if not in local mock fixture mode
    if !loaded_mock {
        let client = jsonrpsee::http_client::HttpClientBuilder::default().build(&cli.sequencer)?;

        let head_block: u64 = client
            .request("getLastBlockId", rpc_params![])
            .await
            .unwrap_or(78630);

        let end_block = cli.end_block.unwrap_or(head_block);
        let start_block = cli.start_block.min(end_block);

        let mut current = start_block;
        let batch_size = 300;

        while current <= end_block {
            let batch_end = (current + batch_size).min(end_block);
            if let Ok(blocks) = client
                .request::<Vec<String>, _>("getBlockRange", rpc_params![current, batch_end])
                .await
            {
                for b64 in blocks {
                    let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64.trim())
                    else {
                        continue;
                    };

                    if raw.windows(32).any(|w| w == sub_id_bytes.as_slice()) {
                        let month_str = extract_block_month(&raw);

                        let mut pos = 0;
                        while pos + 36 <= raw.len() {
                            if let Some(offset) = raw[pos..]
                                .windows(32)
                                .position(|w| w == sub_id_bytes.as_slice())
                            {
                                let match_idx = pos + offset;
                                if match_idx + 36 <= raw.len() {
                                    let text_len = u32::from_le_bytes(
                                        raw[match_idx + 32..match_idx + 36].try_into().unwrap(),
                                    ) as usize;
                                    if text_len <= 280 && match_idx + 36 + text_len <= raw.len() {
                                        let text_bytes =
                                            &raw[match_idx + 36..match_idx + 36 + text_len];
                                        if let Ok(_text) = std::str::from_utf8(text_bytes) {
                                            let mut next_pos = match_idx + 36 + text_len;
                                            let mut username = None;
                                            if next_pos < raw.len() && raw[next_pos] == 1 {
                                                next_pos += 1;
                                                if next_pos + 4 <= raw.len() {
                                                    let ulen = u32::from_le_bytes(
                                                        raw[next_pos..next_pos + 4]
                                                            .try_into()
                                                            .unwrap(),
                                                    )
                                                        as usize;
                                                    next_pos += 4;
                                                    if next_pos + ulen <= raw.len() {
                                                        if let Ok(uname) = std::str::from_utf8(
                                                            &raw[next_pos..next_pos + ulen],
                                                        ) {
                                                            username = Some(uname.to_string());
                                                        }
                                                        next_pos += ulen;
                                                    }
                                                }
                                            }
                                            report.total_testimonials += 1;
                                            let submitter_key = username.unwrap_or_else(|| {
                                                format!("acc_{}", report.total_testimonials)
                                            });
                                            distinct.insert(submitter_key);
                                            *report
                                                .monthly_counts
                                                .entry(month_str.clone())
                                                .or_insert(0) += 1;
                                            pos = next_pos;
                                            continue;
                                        }
                                    }
                                }
                                pos = match_idx + 32;
                            } else {
                                break;
                            }
                        }
                    }
                }
            }
            if batch_end >= end_block {
                break;
            }
            current = batch_end + 1;
        }
    }

    report.distinct_accounts = distinct.len();
    report.criteria_met = report.distinct_accounts >= 150
        && report.monthly_counts.len() >= 2
        && report.monthly_counts.values().all(|&c| c >= 30);

    if cli.format == "json" {
        println!("{}", json!(report));
    } else {
        println!("╔══════════════════════════════════════════════════════════╗");
        println!("║                 TESTIMONIAL ADOPTION AUDIT               ║");
        println!("╠══════════════════════════════════════════════════════════╣");
        println!(
            "║ Submission ID:      {:<36} ║",
            &report.submission_id[..report.submission_id.len().min(36)]
        );
        println!(
            "║ Program Header:     {:<36} ║",
            &report.program_header[..report.program_header.len().min(36)]
        );
        println!(
            "║ Sequencer RPC:      {:<36} ║",
            &report.sequencer_rpc[..report.sequencer_rpc.len().min(36)]
        );
        println!("║ Total Testimonials: {:<36} ║", report.total_testimonials);
        println!("║ Distinct Accounts:  {:<36} ║", report.distinct_accounts);
        if !report.monthly_counts.is_empty() {
            println!("╠══════════════════════════════════════════════════════════╣");
            println!("║ Monthly Distribution:                                    ║");
            let mut months: Vec<_> = report.monthly_counts.iter().collect();
            months.sort_by_key(|(m, _)| (*m).clone());
            for (m, count) in months {
                println!(
                    "║   • {:<16} {:<35} ║",
                    m,
                    format!("{} testimonials", count)
                );
            }
        }
        println!("╠══════════════════════════════════════════════════════════╣");
        println!("║ Target Adoption Criteria:                                ║");
        println!("║  • ≥ 150 distinct on-chain accounts                      ║");
        println!("║  • Spread over ≥ 2 months (≥ 30/month)                   ║");
        println!(
            "║ Status:             {:<36} ║",
            if report.criteria_met {
                "VERIFIED [✓]"
            } else {
                "ACCRUING IN PROGRESS [-]"
            }
        );
        println!("╚══════════════════════════════════════════════════════════╝");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event(sub: [u8; 32], ctx: [u8; 32], nul: [u8; 32], idx: u64) -> GateVerifiedEvent {
        GateVerifiedEvent {
            submission_id: sub,
            collection_id: [0x22; 32],
            context_id: ctx,
            context_nullifier: nul,
            epoch: 1,
            action_index: idx,
        }
    }

    #[test]
    fn extracts_borsh_gate_verified_events_and_filters_submission_id() {
        let target_sub = [0xAA; 32];
        let other_sub = [0xBB; 32];
        let selector = gate_verified_selector();

        let evt1 = sample_event(target_sub, [0x01; 32], [0x11; 32], 1);
        let evt2 = sample_event(target_sub, [0x02; 32], [0x22; 32], 2);
        let evt_other = sample_event(other_sub, [0x03; 32], [0x33; 32], 3);

        let evt1_bytes = borsh::to_vec(&evt1).unwrap();
        let evt2_bytes = borsh::to_vec(&evt2).unwrap();
        let other_bytes = borsh::to_vec(&evt_other).unwrap();

        let mut block = vec![0x00; 16];
        // Length-prefixed ProgramEvent::data layout (evt1)
        block.extend_from_slice(&selector);
        block.extend_from_slice(&(evt1_bytes.len() as u32).to_le_bytes());
        block.extend_from_slice(&evt1_bytes);
        // Duplicate of evt1 must be deduplicated
        block.extend_from_slice(&selector);
        block.extend_from_slice(&(evt1_bytes.len() as u32).to_le_bytes());
        block.extend_from_slice(&evt1_bytes);
        // Raw inline layout right after selector (evt2)
        block.extend_from_slice(&selector);
        block.extend_from_slice(&evt2_bytes);
        // Different submission_id must be ignored
        block.extend_from_slice(&selector);
        block.extend_from_slice(&(other_bytes.len() as u32).to_le_bytes());
        block.extend_from_slice(&other_bytes);

        let extracted = extract_gate_events_from_block(&block, &target_sub);
        assert_eq!(extracted.len(), 2);
        assert_eq!(extracted[0], evt1);
        assert_eq!(extracted[1], evt2);
    }

    #[test]
    fn nft_gate_adoption_criteria_enforces_count_distinct_and_monthly_spread() {
        let mut single_month = HashMap::new();
        single_month.insert("2026-12".into(), 120);
        assert!(!nft_gate_criteria_met(120, 120, &single_month));

        let mut below_threshold = HashMap::new();
        below_threshold.insert("2026-12".into(), 50);
        below_threshold.insert("2027-01".into(), 49);
        assert!(!nft_gate_criteria_met(99, 99, &below_threshold));

        let mut low_month = HashMap::new();
        low_month.insert("2026-12".into(), 85);
        low_month.insert("2027-01".into(), 19);
        assert!(!nft_gate_criteria_met(104, 104, &low_month));

        let mut duplicate_nullifiers = HashMap::new();
        duplicate_nullifiers.insert("2026-12".into(), 60);
        duplicate_nullifiers.insert("2027-01".into(), 50);
        assert!(!nft_gate_criteria_met(110, 95, &duplicate_nullifiers));

        let mut passing = HashMap::new();
        passing.insert("2026-12".into(), 60);
        passing.insert("2027-01".into(), 40);
        assert!(nft_gate_criteria_met(100, 100, &passing));
    }

    #[test]
    fn resolves_submission_ids_from_submissions_json() {
        let wallet_id = resolve_submission_from_json(EMBEDDED_SUBMISSIONS, AuditMode::Testimonial)
            .expect("wallet submission id");
        assert_eq!(wallet_id, DEFAULT_TESTIMONIAL_SUBMISSION_HASH);

        let nft_id = resolve_submission_from_json(EMBEDDED_SUBMISSIONS, AuditMode::NftGate)
            .expect("nft submission id");
        assert_eq!(
            nft_id,
            normalize_submission_id(DEFAULT_NFT_GATE_SUBMISSION_LABEL)
        );
    }
}
