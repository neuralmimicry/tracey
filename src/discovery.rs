//! Authenticated UDP gossip for peer discovery and distributed intelligence.
//!
//! Announcements include capability data and optional TraceyBan/TraceyGuard
//! advertisements signed with a shared-key digest.

use crate::capabilities::Capabilities;
use crate::config::DiscoveryConfig;
use crate::coordination::{CoordinatorRole, PrometheusProbe};
use crate::event::now_ms;
use crate::governance::GovernanceState;
use crate::inventory::Inventory;
use crate::peer_compat::{self, SchemaField};
use crate::shutdown::ShutdownListener;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{HashSet, VecDeque};
use std::net::IpAddr;
use std::time::Duration;

const MAX_FUTURE_SKEW_MS: u64 = 30_000;
const MAX_AGENT_ID_LEN: usize = 128;
const MAX_ADDR_LEN: usize = 256;
const MAX_VERSION_LEN: usize = 64;
const MAX_TAGS: usize = 64;
const MAX_TAG_LEN: usize = 64;
const DISCOVERY_PREVIEW_BYTES: usize = 160;
const MAX_DISCOVERY_TARGETS: usize = 32;
const MAX_DISCOVERY_OBSERVED_PEERS: usize = 128;

/// Largest UDP payload an IPv4 datagram can carry.
///
/// Gossip receive buffers use this size so the kernel never truncates a
/// datagram. A truncated announcement fails to parse and is dropped, which
/// used to silence any node with more than about 30 bans (TRACEY-NMSTT-G07).
pub const MAX_UDP_PAYLOAD: usize = 65_507;

/// Upper bound for one serialised discovery announcement.
///
/// Above this, the sender drops the oldest ban, probe and fault entries
/// until the signed announcement fits, so presence and election input always
/// get through. 48 KiB holds the production maxima (256 bans plus 64 faults)
/// untrimmed and stays inside [`MAX_UDP_PAYLOAD`].
pub const MAX_ANNOUNCEMENT_BYTES: usize = 48 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentAnnouncement {
    pub agent_id: String,
    #[serde(default)]
    pub agent_version: Option<String>,
    pub ts_ms: u64,
    pub addr: Option<String>,
    pub status_addr: Option<String>,
    pub ban_advertisement: Option<crate::tracey_ban::BanAdvertisement>,
    pub fault_advertisement: Option<crate::tracey_guard::FaultAdvertisement>,
    #[serde(default)]
    pub slurm: Option<crate::slurm::SlurmSnapshot>,
    pub capabilities: Capabilities,
    pub signature: String,
    pub is_coordinator: Option<bool>,
    pub coordinator_epoch: Option<u64>,
    pub score: Option<u64>,
    #[serde(default)]
    pub prometheus_probe: Option<PrometheusProbe>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentPresence {
    pub agent_id: String,
    #[serde(default)]
    pub agent_version: Option<String>,
    pub ts_ms: u64,
    pub addr: Option<String>,
    pub status_addr: Option<String>,
    #[serde(default)]
    pub observed_addr: Option<String>,
    pub ban_advertisement: Option<crate::tracey_ban::BanAdvertisement>,
    pub fault_advertisement: Option<crate::tracey_guard::FaultAdvertisement>,
    #[serde(default)]
    pub slurm: Option<crate::slurm::SlurmSnapshot>,
    pub capabilities: Capabilities,
    pub source: String,
    pub is_coordinator: Option<bool>,
    pub coordinator_epoch: Option<u64>,
    pub score: Option<u64>,
    #[serde(default)]
    pub prometheus_probe: Option<PrometheusProbe>,
}

pub async fn spawn_discovery(
    config: DiscoveryConfig,
    agent_id: String,
    agent_version: String,
    inventory: Inventory,
    mut shutdown: ShutdownListener,
    governance_state: std::sync::Arc<tokio::sync::RwLock<GovernanceState>>,
    coordinator_role: std::sync::Arc<tokio::sync::RwLock<CoordinatorRole>>,
    coordination: crate::coordination::Coordination,
    status_addr: Option<String>,
    capabilities: Capabilities,
    slurm: crate::slurm::SlurmRuntimeHandle,
    ban_intel: Option<crate::tracey_ban::BanIntelHub>,
    max_advertised_ips: usize,
    fault_intel: Option<crate::tracey_guard::FaultIntelHub>,
    max_advertised_faults: usize,
) -> std::io::Result<()> {
    if !config.enabled {
        tracing::info!("discovery disabled");
        return Ok(());
    }

    // Retry while a previous core still holds the port during a handoff.
    let socket = crate::bind::bind_udp(
        &config.bind_addr,
        crate::bind::BindRetry::HANDOFF,
        &mut shutdown,
    )
    .await?;
    socket.set_broadcast(true)?;

    let announce_interval = Duration::from_millis(config.announce_interval_ms);
    let ttl = config.ttl_ms;
    let mut ticker = tokio::time::interval(announce_interval);
    let mut buf = vec![0u8; MAX_UDP_PAYLOAD];
    let shared_key = derive_key(&config.shared_key);
    let discovery_targets = parse_discovery_targets(&config.broadcast_addr);
    let mut observed_peer_set: HashSet<String> = HashSet::new();
    let mut observed_peer_order: VecDeque<String> = VecDeque::new();
    tracing::info!(
        bind = %config.bind_addr,
        target_count = discovery_targets.len(),
        targets = %discovery_targets.join(","),
        "discovery enabled"
    );

    loop {
        tokio::select! {
            _ = shutdown.wait() => {
                tracing::info!("discovery shutting down");
                break;
            }
            _ = ticker.tick() => {
                let enabled = governance_state.read().await.discovery_enabled;
                if enabled {
                    let mut role = coordinator_role.read().await.clone();
                    let ban_advertisement = if let Some(intel) = &ban_intel {
                        Some(intel.build_advertisement(max_advertised_ips).await)
                    } else {
                        None
                    };
                    let mut fault_advertisement = if let Some(intel) = &fault_intel {
                        Some(intel.build_advertisement(max_advertised_faults).await)
                    } else {
                        None
                    };
                    quantize_signed_floats(&mut role, fault_advertisement.as_mut());
                    let slurm_snapshot = slurm.snapshot().await;
                    let announcement_capabilities = if let Some(snapshot) = &slurm_snapshot {
                        capabilities.with_extra_tags(snapshot.capability_tags())
                    } else {
                        capabilities.clone()
                    };
                    let encoded = encode_announcement_within(
                        MAX_ANNOUNCEMENT_BYTES,
                        ban_advertisement,
                        fault_advertisement,
                        |ban, fault| {
                            build_announcement(
                                &agent_id,
                                &agent_version,
                                &config,
                                &announcement_capabilities,
                                &shared_key,
                                &role,
                                status_addr.as_deref(),
                                ban,
                                fault,
                                slurm_snapshot.clone(),
                            )
                        },
                    );
                    if let Ok(encoded) = &encoded {
                        if encoded.dropped_entries > 0 {
                            tracing::warn!(
                                dropped = encoded.dropped_entries,
                                bytes = encoded.payload.len(),
                                cap = MAX_ANNOUNCEMENT_BYTES,
                                "discovery announcement trimmed: oldest ban/fault entries not advertised this round"
                            );
                        }
                        if encoded.payload.len() > MAX_ANNOUNCEMENT_BYTES {
                            tracing::warn!(
                                bytes = encoded.payload.len(),
                                cap = MAX_ANNOUNCEMENT_BYTES,
                                "discovery announcement still exceeds the size cap without ban/fault entries"
                            );
                        }
                    }
                    match encoded.map(|encoded| encoded.payload) {
                        Ok(payload) => {
                            let mut send_targets = discovery_targets.clone();
                            send_targets.extend(observed_peer_order.iter().cloned());
                            let mut sent = HashSet::new();
                            for target in send_targets {
                                if !sent.insert(target.clone()) {
                                    continue;
                                }
                                if let Err(err) = socket.send_to(&payload, &target).await {
                                    tracing::warn!(
                                        target = %target,
                                        error = %err,
                                        "discovery gossip send failed"
                                    );
                                }
                            }
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "discovery announcement serialization failed");
                        }
                    }
                }
            }
            recv = socket.recv_from(&mut buf) => {
                if let Ok((size, peer)) = recv {
                    if !governance_state.read().await.discovery_enabled {
                        continue;
                    }
                    let mut announcement = match serde_json::from_slice::<AgentAnnouncement>(&buf[..size]) {
                        Ok(announcement) => announcement,
                        Err(err) => {
                            match parse_announcement_lossy(&buf[..size]) {
                                Ok((announcement, affinity)) => {
                                    tracing::info!(
                                        peer = %peer,
                                        size,
                                        affinity,
                                        payload_preview = %payload_preview(&buf[..size], DISCOVERY_PREVIEW_BYTES),
                                        "discovery announcement recovered with fuzzy parser"
                                    );
                                    announcement
                                }
                                Err(reason) => {
                                    tracing::warn!(
                                        peer = %peer,
                                        size,
                                        error = %err,
                                        reason = %reason,
                                        payload_preview = %payload_preview(&buf[..size], DISCOVERY_PREVIEW_BYTES),
                                        "invalid discovery announcement format"
                                    );
                                    continue;
                                }
                            }
                        }
                    };
                    if announcement.agent_id == agent_id {
                        continue;
                    }
                    if !valid_signature(&announcement, &shared_key) {
                        tracing::warn!(peer = %peer, agent_id = %announcement.agent_id, "discovery signature mismatch");
                        continue;
                    }
                    let now = now_ms();
                    if let Err(reason) = validate_announcement_semantics(&announcement, ttl, now) {
                        tracing::warn!(
                            peer = %peer,
                            agent_id = %announcement.agent_id,
                            reason = %reason,
                            "invalid discovery announcement semantics"
                        );
                        continue;
                    }
                    sanitize_announcement(&mut announcement, max_advertised_ips, &peer.to_string(), now);
                    sanitize_fault_announcement(
                        &mut announcement,
                        max_advertised_faults,
                        &peer.to_string(),
                    );
                    let observed = peer.to_string();
                    if !observed_peer_set.contains(&observed) {
                        if observed_peer_order.len() >= MAX_DISCOVERY_OBSERVED_PEERS
                            && let Some(evicted) = observed_peer_order.pop_front()
                        {
                            observed_peer_set.remove(&evicted);
                        }
                        observed_peer_set.insert(observed.clone());
                        observed_peer_order.push_back(observed);
                    }

                    let presence = AgentPresence {
                        agent_id: announcement.agent_id,
                        agent_version: announcement.agent_version,
                        ts_ms: announcement.ts_ms,
                        addr: announcement.addr,
                        status_addr: announcement.status_addr,
                        observed_addr: Some(peer.to_string()),
                        ban_advertisement: announcement.ban_advertisement.clone(),
                        fault_advertisement: announcement.fault_advertisement.clone(),
                        slurm: announcement.slurm.clone(),
                        capabilities: announcement.capabilities,
                        source: "gossip".to_string(),
                        is_coordinator: announcement.is_coordinator,
                        coordinator_epoch: announcement.coordinator_epoch,
                        score: announcement.score,
                        prometheus_probe: announcement.prometheus_probe,
                    };
                    if let Some(intel) = &ban_intel
                        && let Some(advertisement) = &presence.ban_advertisement
                    {
                        intel.ingest_remote(&presence.agent_id, advertisement.clone()).await;
                    }
                    if let Some(intel) = &fault_intel
                        && let Some(advertisement) = &presence.fault_advertisement
                    {
                        intel.ingest_remote(&presence.agent_id, advertisement.clone()).await;
                    }
                    inventory.record_agent(presence.clone()).await;
                    coordination.record_presence(presence).await;
                } else if let Err(err) = recv {
                    tracing::warn!(error = %err, "discovery receive failed");
                }
            }
        }
    }

    Ok(())
}

fn parse_discovery_targets(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for token in raw
        .split(|ch: char| ch == ',' || ch == ';' || ch.is_whitespace())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        if seen.insert(token.to_string()) {
            out.push(token.to_string());
        }
        if out.len() >= MAX_DISCOVERY_TARGETS {
            break;
        }
    }
    if out.is_empty() {
        out.push("255.255.255.255:47990".to_string());
    }
    out
}

/// Scale that keeps six decimal places on floats the signature covers.
const SIGNED_FLOAT_DECIMALS: f64 = 1e6;

/// Rounds a float that the announcement signature covers to six decimals.
///
/// The signature includes digests of the probe and fault advertisements, which
/// a receiver recomputes by re-serialising the floats it parsed. serde_json
/// without `float_roundtrip` (Tracey 0.2.0080 and earlier) parses about 15 %
/// of 17-digit values one ULP off, so the digest differed, every peer dropped
/// the whole announcement as a signature mismatch, and the sender vanished
/// from all peer lists until its next Prometheus probe sample. A value with at
/// most six decimals parses exactly with either parser.
fn quantize_signed_float(value: f64) -> f64 {
    if !value.is_finite() {
        return value;
    }
    let scaled = (value * SIGNED_FLOAT_DECIMALS).round();
    // Beyond 2^53 the scaled value is no longer an exact integer.
    if scaled.abs() >= 9_007_199_254_740_992.0 {
        return value;
    }
    scaled / SIGNED_FLOAT_DECIMALS
}

/// Quantises every float that the announcement signature covers.
fn quantize_signed_floats(
    role: &mut CoordinatorRole,
    fault_advertisement: Option<&mut crate::tracey_guard::FaultAdvertisement>,
) {
    if let Some(probe) = role.prometheus_probe.as_mut() {
        probe.bandwidth_mbps = quantize_signed_float(probe.bandwidth_mbps);
    }
    if let Some(advertisement) = fault_advertisement {
        for entry in &mut advertisement.entries {
            entry.risk = quantize_signed_float(entry.risk);
            entry.confidence = quantize_signed_float(entry.confidence);
        }
    }
}

fn build_announcement(
    agent_id: &str,
    agent_version: &str,
    config: &DiscoveryConfig,
    capabilities: &Capabilities,
    key: &[u8; 32],
    role: &CoordinatorRole,
    status_addr: Option<&str>,
    ban_advertisement: Option<crate::tracey_ban::BanAdvertisement>,
    fault_advertisement: Option<crate::tracey_guard::FaultAdvertisement>,
    slurm: Option<crate::slurm::SlurmSnapshot>,
) -> AgentAnnouncement {
    let ts_ms = now_ms();
    let addr = config.advertise_addr.clone();
    let signature = sign_payload(
        agent_id,
        agent_version,
        ts_ms,
        addr.as_deref(),
        capabilities,
        role,
        status_addr,
        ban_advertisement.as_ref(),
        fault_advertisement.as_ref(),
        key,
    );
    AgentAnnouncement {
        agent_id: agent_id.to_string(),
        agent_version: Some(agent_version.to_string()),
        ts_ms,
        addr,
        status_addr: status_addr.map(|v| v.to_string()),
        ban_advertisement,
        fault_advertisement,
        slurm,
        capabilities: capabilities.clone(),
        signature,
        is_coordinator: Some(role.is_coordinator),
        coordinator_epoch: Some(role.epoch),
        score: Some(role.score),
        prometheus_probe: role.prometheus_probe.clone(),
    }
}

/// A serialised announcement and how many advertisement entries were left
/// out to fit the size cap.
struct EncodedAnnouncement {
    payload: Vec<u8>,
    dropped_entries: usize,
}

/// Serialises the announcement that `build` produces, halving the ban,
/// probe and fault entry lists (oldest entries go first, because the
/// advertisement builders sort newest-first) until it fits in `cap` bytes.
///
/// `build` must sign what it builds, so every attempt carries a valid MAC
/// over exactly the entries it contains. When no entries are left the last
/// payload is returned as is, even if it is still larger than `cap`.
fn encode_announcement_within(
    cap: usize,
    mut ban: Option<crate::tracey_ban::BanAdvertisement>,
    mut fault: Option<crate::tracey_guard::FaultAdvertisement>,
    build: impl Fn(
        Option<crate::tracey_ban::BanAdvertisement>,
        Option<crate::tracey_guard::FaultAdvertisement>,
    ) -> AgentAnnouncement,
) -> Result<EncodedAnnouncement, serde_json::Error> {
    let entry_count =
        |ban: &Option<crate::tracey_ban::BanAdvertisement>,
         fault: &Option<crate::tracey_guard::FaultAdvertisement>| {
            ban.as_ref()
                .map(|adv| adv.entries.len() + adv.probe_entries.len())
                .unwrap_or(0)
                + fault.as_ref().map(|adv| adv.entries.len()).unwrap_or(0)
        };
    let initial = entry_count(&ban, &fault);
    loop {
        let payload = serde_json::to_vec(&build(ban.clone(), fault.clone()))?;
        let remaining = entry_count(&ban, &fault);
        if payload.len() <= cap || remaining == 0 {
            return Ok(EncodedAnnouncement {
                payload,
                dropped_entries: initial - remaining,
            });
        }
        if let Some(adv) = ban.as_mut() {
            adv.entries.truncate(adv.entries.len() / 2);
            adv.probe_entries.truncate(adv.probe_entries.len() / 2);
        }
        if let Some(adv) = fault.as_mut() {
            adv.entries.truncate(adv.entries.len() / 2);
        }
    }
}

fn valid_signature(announcement: &AgentAnnouncement, key: &[u8; 32]) -> bool {
    let role = CoordinatorRole {
        agent_id: announcement.agent_id.clone(),
        score: announcement.score.unwrap_or(0),
        is_coordinator: announcement.is_coordinator.unwrap_or(false),
        leader_rank: 0,
        leader_count: 0,
        epoch: announcement.coordinator_epoch.unwrap_or(0),
        last_update_ms: announcement.ts_ms,
        proxy_agent_id: None,
        proxy_latency_ms: None,
        proxy_addr: None,
        is_prometheus_exporter: false,
        prometheus_exporter_agent_id: None,
        prometheus_exporter_addr: None,
        prometheus_exporter_latency_ms: None,
        prometheus_exporter_bandwidth_mbps: None,
        prometheus_probe: announcement.prometheus_probe.clone(),
    };
    if let Some(agent_version) = announcement
        .agent_version
        .as_deref()
        .filter(|value| !value.trim().is_empty())
    {
        let expected = sign_payload(
            &announcement.agent_id,
            agent_version,
            announcement.ts_ms,
            announcement.addr.as_deref(),
            &announcement.capabilities,
            &role,
            announcement.status_addr.as_deref(),
            announcement.ban_advertisement.as_ref(),
            announcement.fault_advertisement.as_ref(),
            key,
        );
        return normalize_eq(&announcement.signature, &expected);
    }

    let legacy = sign_payload_legacy(
        &announcement.agent_id,
        announcement.ts_ms,
        announcement.addr.as_deref(),
        &announcement.capabilities,
        &role,
        announcement.status_addr.as_deref(),
        announcement.ban_advertisement.as_ref(),
        announcement.fault_advertisement.as_ref(),
        key,
    );
    normalize_eq(&announcement.signature, &legacy)
}

fn validate_announcement_semantics(
    announcement: &AgentAnnouncement,
    ttl_ms: u64,
    now: u64,
) -> Result<(), String> {
    let agent_id = announcement.agent_id.trim();
    if agent_id.is_empty() {
        return Err("agent_id is empty".to_string());
    }
    if agent_id.len() > MAX_AGENT_ID_LEN {
        return Err(format!("agent_id too long (>{})", MAX_AGENT_ID_LEN));
    }
    if let Some(agent_version) = &announcement.agent_version {
        validate_text_field("agent_version", agent_version, MAX_VERSION_LEN)?;
    }
    if !is_hex64(&announcement.signature) {
        return Err("signature format invalid".to_string());
    }
    if announcement.ts_ms == 0 {
        return Err("timestamp is zero".to_string());
    }
    if now.saturating_sub(announcement.ts_ms) > ttl_ms {
        return Err("announcement expired".to_string());
    }
    if announcement.ts_ms.saturating_sub(now) > MAX_FUTURE_SKEW_MS {
        return Err(format!(
            "announcement timestamp too far in future (>{}ms)",
            MAX_FUTURE_SKEW_MS
        ));
    }
    if let Some(addr) = &announcement.addr {
        validate_text_field("addr", addr, MAX_ADDR_LEN)?;
    }
    if let Some(status_addr) = &announcement.status_addr {
        validate_text_field("status_addr", status_addr, MAX_ADDR_LEN)?;
    }
    if announcement.capabilities.cpu_cores == 0 {
        return Err("capabilities.cpu_cores must be > 0".to_string());
    }
    if announcement.capabilities.tags.len() > MAX_TAGS {
        return Err(format!("too many capability tags (>{})", MAX_TAGS));
    }
    for tag in &announcement.capabilities.tags {
        validate_text_field("capability_tag", tag, MAX_TAG_LEN)?;
    }
    if let Some(probe) = &announcement.prometheus_probe {
        if !probe.bandwidth_mbps.is_finite() || probe.bandwidth_mbps < 0.0 {
            return Err("prometheus_probe.bandwidth_mbps invalid".to_string());
        }
        if probe.sampled_at_ms > now.saturating_add(MAX_FUTURE_SKEW_MS) {
            return Err("prometheus_probe.sampled_at_ms too far in future".to_string());
        }
    }
    Ok(())
}

fn validate_text_field(name: &str, value: &str, max_len: usize) -> Result<(), String> {
    let value = value.trim();
    if value.is_empty() {
        return Err(format!("{} is empty", name));
    }
    if value.len() > max_len {
        return Err(format!("{} too long (>{})", name, max_len));
    }
    if value.chars().any(|ch| ch.is_control()) {
        return Err(format!("{} contains control characters", name));
    }
    Ok(())
}

fn parse_announcement_lossy(payload: &[u8]) -> Result<(AgentAnnouncement, f64), String> {
    let root = peer_compat::parse_bytes(payload).map_err(|err| err.to_string())?;
    let fields = [
        SchemaField {
            aliases: &[
                "agent_id", "agentId", "peer_id", "peerId", "node_id", "nodeId", "id",
            ],
            required: true,
            weight: 2.0,
        },
        SchemaField {
            aliases: &[
                "ts_ms",
                "timestamp_ms",
                "timestamp",
                "ts",
                "seen_ms",
                "updated_ms",
            ],
            required: true,
            weight: 1.5,
        },
        SchemaField {
            aliases: &["signature", "sig", "mac", "digest"],
            required: true,
            weight: 2.0,
        },
        SchemaField {
            aliases: &["capabilities", "capability", "traits", "os", "platform"],
            required: true,
            weight: 1.8,
        },
        SchemaField {
            aliases: &[
                "status_addr",
                "statusAddr",
                "status_url",
                "statusUrl",
                "api_addr",
            ],
            required: false,
            weight: 0.8,
        },
    ];
    let matched = peer_compat::best_object(&root, &fields, 2.4, 4)
        .ok_or_else(|| "payload did not resemble a discovery announcement".to_string())?;
    let map = matched.map;

    let agent_id = peer_compat::value_for(
        map,
        &[
            "agent_id", "agentId", "peer_id", "peerId", "node_id", "nodeId", "id",
        ],
    )
    .and_then(peer_compat::coerce_string)
    .ok_or_else(|| "missing agent identifier".to_string())?;
    let ts_ms = peer_compat::value_for(
        map,
        &[
            "ts_ms",
            "timestamp_ms",
            "timestamp",
            "ts",
            "seen_ms",
            "updated_ms",
        ],
    )
    .and_then(peer_compat::coerce_u64)
    .ok_or_else(|| "missing timestamp".to_string())?;
    let signature = peer_compat::value_for(map, &["signature", "sig", "mac", "digest"])
        .and_then(peer_compat::coerce_string)
        .ok_or_else(|| "missing signature".to_string())?;
    let capabilities =
        parse_capabilities_lossy(map).ok_or_else(|| "missing capability data".to_string())?;

    let is_coordinator = peer_compat::value_for(
        map,
        &["is_coordinator", "isCoordinator", "leader", "coordinator"],
    )
    .and_then(parse_role_flag);

    Ok((
        AgentAnnouncement {
            agent_id,
            agent_version: peer_compat::value_for(
                map,
                &[
                    "agent_version",
                    "agentVersion",
                    "version",
                    "build_version",
                    "buildVersion",
                ],
            )
            .and_then(peer_compat::coerce_string),
            ts_ms,
            addr: peer_compat::value_for(
                map,
                &[
                    "addr",
                    "advertise_addr",
                    "advertiseAddr",
                    "discovery_addr",
                    "discoveryAddr",
                    "peer_addr",
                    "peerAddr",
                ],
            )
            .and_then(peer_compat::coerce_string),
            status_addr: peer_compat::value_for(
                map,
                &[
                    "status_addr",
                    "statusAddr",
                    "status_url",
                    "statusUrl",
                    "api_addr",
                ],
            )
            .and_then(peer_compat::coerce_string),
            ban_advertisement: peer_compat::value_for(
                map,
                &["ban_advertisement", "banAdvertisement", "ban_ad", "bans"],
            )
            .and_then(parse_ban_advertisement_lossy),
            fault_advertisement: peer_compat::value_for(
                map,
                &[
                    "fault_advertisement",
                    "faultAdvertisement",
                    "fault_ad",
                    "faults",
                ],
            )
            .and_then(parse_fault_advertisement_lossy),
            slurm: peer_compat::value_for(map, &["slurm", "slurm_status", "slurmSnapshot"])
                .and_then(parse_slurm_snapshot_lossy),
            capabilities,
            signature,
            is_coordinator,
            coordinator_epoch: peer_compat::value_for(
                map,
                &[
                    "coordinator_epoch",
                    "coordinatorEpoch",
                    "epoch",
                    "leader_epoch",
                ],
            )
            .and_then(peer_compat::coerce_u64),
            score: peer_compat::value_for(map, &["score", "rank_score", "weight"])
                .and_then(peer_compat::coerce_u64),
            prometheus_probe: peer_compat::value_for(
                map,
                &[
                    "prometheus_probe",
                    "prometheusProbe",
                    "probe",
                    "metrics_probe",
                ],
            )
            .and_then(parse_prometheus_probe_lossy),
        },
        matched.score,
    ))
}

fn parse_capabilities_lossy(map: &Map<String, Value>) -> Option<Capabilities> {
    let source = peer_compat::object_for(
        map,
        &[
            "capabilities",
            "capability",
            "traits",
            "host",
            "system",
            "node",
        ],
    )
    .unwrap_or_else(|| map.clone());

    let os = peer_compat::value_for(&source, &["os", "platform", "operating_system"])
        .and_then(peer_compat::coerce_string)?;
    let arch = peer_compat::value_for(&source, &["arch", "architecture", "cpu_arch"])
        .and_then(peer_compat::coerce_string)?;
    let cpu_cores = peer_compat::value_for(
        &source,
        &[
            "cpu_cores",
            "cpuCores",
            "cores",
            "cpu_count",
            "cpuCount",
            "cpus",
        ],
    )
    .and_then(peer_compat::coerce_usize)
    .unwrap_or(1);

    let mut seen = HashSet::new();
    let mut tags = Vec::new();
    if let Some(value) = peer_compat::value_for(
        &source,
        &[
            "tags",
            "labels",
            "roles",
            "capability_tags",
            "capabilityTags",
        ],
    ) {
        for tag in peer_compat::coerce_string_vec(value) {
            let trimmed = tag.trim();
            if trimmed.is_empty() {
                continue;
            }
            if seen.insert(trimmed.to_string()) {
                tags.push(trimmed.to_string());
            }
        }
    }

    Some(Capabilities {
        os,
        arch,
        cpu_cores,
        tags,
    })
}

fn parse_ban_advertisement_lossy(value: &Value) -> Option<crate::tracey_ban::BanAdvertisement> {
    let object = peer_compat::value_as_object(value)?;
    let ts_ms = peer_compat::value_for(&object, &["ts_ms", "timestamp_ms", "timestamp"])
        .and_then(peer_compat::coerce_u64)
        .unwrap_or(0);
    let epoch = peer_compat::value_for(&object, &["epoch", "version", "generation"])
        .and_then(peer_compat::coerce_u64)
        .unwrap_or(0);
    let entries =
        if let Some(items) = peer_compat::array_for(&object, &["entries", "bans", "items"]) {
            items
                .into_iter()
                .filter_map(|entry| parse_ban_entry_lossy(&entry, ts_ms))
                .collect()
        } else {
            Vec::new()
        };
    Some(crate::tracey_ban::BanAdvertisement {
        ts_ms,
        epoch,
        entries,
        probe_entries: if let Some(items) =
            peer_compat::array_for(&object, &["probe_entries", "probeEntries", "probes"])
        {
            items
                .into_iter()
                .filter_map(|entry| parse_probe_entry_lossy(&entry))
                .collect()
        } else {
            Vec::new()
        },
    })
}

fn parse_ban_entry_lossy(
    value: &Value,
    advertisement_ts_ms: u64,
) -> Option<crate::tracey_ban::BanAdvertisementEntry> {
    let object = peer_compat::value_as_object(value)?;
    let ip = peer_compat::value_for(&object, &["ip", "address", "addr", "host"])
        .and_then(peer_compat::coerce_string)?;
    let jail = peer_compat::value_for(&object, &["jail", "source", "rule", "name"])
        .and_then(peer_compat::coerce_string)?;
    Some(crate::tracey_ban::BanAdvertisementEntry {
        ip,
        jail,
        expires_ms: peer_compat::value_for(&object, &["expires_ms", "expires", "until_ms"])
            .and_then(peer_compat::coerce_u64),
        ban_count: peer_compat::value_for(&object, &["ban_count", "count", "hits"])
            .and_then(peer_compat::coerce_u32)
            .unwrap_or(1),
        last_ban_ms: peer_compat::value_for(
            &object,
            &["last_ban_ms", "last_seen_ms", "ts_ms", "timestamp_ms"],
        )
        .and_then(peer_compat::coerce_u64)
        .unwrap_or(advertisement_ts_ms),
    })
}

fn parse_probe_entry_lossy(value: &Value) -> Option<crate::tracey_ban::BanProbeAdvertisementEntry> {
    let object = peer_compat::value_as_object(value)?;
    let ip = peer_compat::value_for(&object, &["ip", "address", "addr", "host"])
        .and_then(peer_compat::coerce_string)?;
    let sampled_at_ms = peer_compat::value_for(
        &object,
        &["sampled_at_ms", "sampledAtMs", "ts_ms", "timestamp_ms"],
    )
    .and_then(peer_compat::coerce_u64)
    .unwrap_or(0);
    if sampled_at_ms == 0 {
        return None;
    }
    let mode = peer_compat::value_for(&object, &["mode", "probe_mode", "probeMode"])
        .and_then(peer_compat::coerce_string)
        .unwrap_or_default();
    let mut open_ports = Vec::new();
    if let Some(raw_ports) = peer_compat::value_for(
        &object,
        &["open_ports", "openPorts", "ports", "open_tcp_ports"],
    ) {
        if let Some(items) = raw_ports.as_array() {
            for value in items {
                if let Some(port) = peer_compat::coerce_u64(value)
                    && (1..=u16::MAX as u64).contains(&port)
                {
                    open_ports.push(port as u16);
                }
            }
        } else if let Some(port) = peer_compat::coerce_u64(raw_ports)
            && (1..=u16::MAX as u64).contains(&port)
        {
            open_ports.push(port as u16);
        }
    }
    Some(crate::tracey_ban::BanProbeAdvertisementEntry {
        ip,
        sampled_at_ms,
        mode,
        open_ports,
    })
}

fn parse_fault_advertisement_lossy(
    value: &Value,
) -> Option<crate::tracey_guard::FaultAdvertisement> {
    let object = peer_compat::value_as_object(value)?;
    let ts_ms = peer_compat::value_for(&object, &["ts_ms", "timestamp_ms", "timestamp"])
        .and_then(peer_compat::coerce_u64)
        .unwrap_or(0);
    let epoch = peer_compat::value_for(&object, &["epoch", "version", "generation"])
        .and_then(peer_compat::coerce_u64)
        .unwrap_or(0);
    let entries = if let Some(items) =
        peer_compat::array_for(&object, &["entries", "faults", "items", "recent_faults"])
    {
        items
            .into_iter()
            .filter_map(|entry| parse_fault_entry_lossy(&entry))
            .collect()
    } else {
        Vec::new()
    };
    Some(crate::tracey_guard::FaultAdvertisement {
        ts_ms,
        epoch,
        entries,
    })
}

fn parse_fault_entry_lossy(value: &Value) -> Option<crate::tracey_guard::FaultAdvertisementEntry> {
    let object = peer_compat::value_as_object(value)?;
    let risk_value = peer_compat::value_for(&object, &["risk", "score", "mean_risk"])
        .and_then(peer_compat::coerce_unit_interval)
        .unwrap_or(0.0);
    let confidence_value =
        peer_compat::value_for(&object, &["confidence", "certainty", "mean_confidence"])
            .and_then(peer_compat::coerce_unit_interval)
            .unwrap_or(0.0);
    Some(crate::tracey_guard::FaultAdvertisementEntry {
        key: peer_compat::value_for(&object, &["key", "signature", "fault_key"])
            .and_then(peer_compat::coerce_string)?,
        gpu_id: peer_compat::value_for(&object, &["gpu_id", "gpuId", "device_id", "deviceId"])
            .and_then(peer_compat::coerce_string)?,
        probe_type: peer_compat::value_for(
            &object,
            &[
                "probe_type",
                "probeType",
                "probe",
                "fault_type",
                "faultType",
            ],
        )
        .and_then(peer_compat::coerce_string)?,
        state: peer_compat::value_for(&object, &["state", "status"])
            .and_then(peer_compat::coerce_string)
            .unwrap_or_else(|| "unknown".to_string()),
        severity: peer_compat::value_for(&object, &["severity", "level"])
            .and_then(peer_compat::coerce_string)
            .unwrap_or_else(|| infer_severity_label(risk_value).to_string()),
        risk: risk_value,
        confidence: confidence_value,
        count: peer_compat::value_for(&object, &["count", "hits", "samples"])
            .and_then(peer_compat::coerce_u64)
            .unwrap_or(1),
        first_seen_ms: peer_compat::value_for(
            &object,
            &["first_seen_ms", "firstSeenMs", "started_ms", "ts_ms"],
        )
        .and_then(peer_compat::coerce_u64)
        .unwrap_or(0),
        last_seen_ms: peer_compat::value_for(
            &object,
            &["last_seen_ms", "lastSeenMs", "updated_ms", "ts_ms"],
        )
        .and_then(peer_compat::coerce_u64)
        .unwrap_or(0),
    })
}

fn parse_slurm_snapshot_lossy(value: &Value) -> Option<crate::slurm::SlurmSnapshot> {
    let object = peer_compat::value_as_object(value)?;
    let mut snapshot = crate::slurm::SlurmSnapshot {
        updated_ms: peer_compat::value_for(
            &object,
            &["updated_ms", "timestamp_ms", "sampled_at_ms", "ts_ms"],
        )
        .and_then(peer_compat::coerce_u64)
        .unwrap_or(0),
        mode: peer_compat::value_for(&object, &["mode", "deployment_mode", "slurm_mode"])
            .and_then(peer_compat::coerce_string)
            .unwrap_or_default(),
        cluster_name: peer_compat::value_for(&object, &["cluster_name", "clusterName", "cluster"])
            .and_then(peer_compat::coerce_string),
        roles: peer_compat::value_for(&object, &["roles", "role", "labels"])
            .map(peer_compat::coerce_string_vec)
            .unwrap_or_default(),
        controller_healthy: peer_compat::value_for(
            &object,
            &[
                "controller_healthy",
                "controllerHealthy",
                "healthy",
                "ready",
            ],
        )
        .and_then(peer_compat::coerce_bool)
        .unwrap_or(false),
        nodes_total: peer_compat::value_for(&object, &["nodes_total", "nodesTotal", "nodes"])
            .and_then(peer_compat::coerce_u32)
            .unwrap_or(0),
        nodes_idle: peer_compat::value_for(&object, &["nodes_idle", "nodesIdle"])
            .and_then(peer_compat::coerce_u32)
            .unwrap_or(0),
        nodes_allocated: peer_compat::value_for(
            &object,
            &["nodes_allocated", "nodesAllocated", "nodes_busy"],
        )
        .and_then(peer_compat::coerce_u32)
        .unwrap_or(0),
        nodes_down: peer_compat::value_for(&object, &["nodes_down", "nodesDown"])
            .and_then(peer_compat::coerce_u32)
            .unwrap_or(0),
        nodes_other: peer_compat::value_for(&object, &["nodes_other", "nodesOther"])
            .and_then(peer_compat::coerce_u32)
            .unwrap_or(0),
        jobs_total: peer_compat::value_for(&object, &["jobs_total", "jobsTotal", "jobs"])
            .and_then(peer_compat::coerce_u32)
            .unwrap_or(0),
        jobs_pending: peer_compat::value_for(&object, &["jobs_pending", "jobsPending"])
            .and_then(peer_compat::coerce_u32)
            .unwrap_or(0),
        jobs_running: peer_compat::value_for(&object, &["jobs_running", "jobsRunning"])
            .and_then(peer_compat::coerce_u32)
            .unwrap_or(0),
        jobs_completing: peer_compat::value_for(&object, &["jobs_completing", "jobsCompleting"])
            .and_then(peer_compat::coerce_u32)
            .unwrap_or(0),
        jobs_failed: peer_compat::value_for(&object, &["jobs_failed", "jobsFailed"])
            .and_then(peer_compat::coerce_u32)
            .unwrap_or(0),
        jobs_other: peer_compat::value_for(&object, &["jobs_other", "jobsOther"])
            .and_then(peer_compat::coerce_u32)
            .unwrap_or(0),
    };
    snapshot.sanitize();
    Some(snapshot)
}

fn parse_prometheus_probe_lossy(value: &Value) -> Option<PrometheusProbe> {
    let object = peer_compat::value_as_object(value)?;
    Some(PrometheusProbe {
        ready: peer_compat::value_for(&object, &["ready", "healthy", "up"])
            .and_then(peer_compat::coerce_bool)
            .unwrap_or(false),
        latency_ms: peer_compat::value_for(
            &object,
            &["latency_ms", "latencyMs", "latency", "duration_ms"],
        )
        .and_then(peer_compat::coerce_u64)
        .unwrap_or(0),
        bandwidth_mbps: peer_compat::value_for(
            &object,
            &[
                "bandwidth_mbps",
                "bandwidthMbps",
                "bandwidth",
                "throughput_mbps",
            ],
        )
        .and_then(peer_compat::coerce_f64)
        .unwrap_or(0.0),
        sampled_at_ms: peer_compat::value_for(
            &object,
            &["sampled_at_ms", "sampledAtMs", "updated_ms", "ts_ms"],
        )
        .and_then(peer_compat::coerce_u64)
        .unwrap_or(0),
    })
}

fn parse_role_flag(value: &Value) -> Option<bool> {
    peer_compat::coerce_bool(value).or_else(|| {
        peer_compat::coerce_string(value).map(|text| {
            matches!(
                text.trim().to_ascii_lowercase().as_str(),
                "coordinator" | "leader" | "primary"
            )
        })
    })
}

fn infer_severity_label(risk: f64) -> &'static str {
    if risk >= 0.95 {
        "critical"
    } else if risk >= 0.8 {
        "high"
    } else if risk >= 0.55 {
        "medium"
    } else {
        "low"
    }
}

fn sanitize_announcement(
    announcement: &mut AgentAnnouncement,
    max_advertised_ips: usize,
    peer: &str,
    now: u64,
) {
    if let Some(advertisement) = announcement.ban_advertisement.as_mut() {
        let original_len = advertisement.entries.len();
        let mut dropped = 0usize;
        let mut cleaned = Vec::with_capacity(advertisement.entries.len());
        for mut entry in advertisement.entries.drain(..) {
            if entry.jail.trim().is_empty() || entry.jail.len() > MAX_AGENT_ID_LEN {
                dropped += 1;
                continue;
            }
            let Ok(ip) = entry.ip.parse::<IpAddr>() else {
                dropped += 1;
                continue;
            };
            entry.ip = ip.to_string();
            if entry.expires_ms.is_some_and(|expires| expires <= now) {
                dropped += 1;
                continue;
            }
            cleaned.push(entry);
            if cleaned.len() >= max_advertised_ips {
                break;
            }
        }
        if dropped > 0 {
            tracing::warn!(
                peer = %peer,
                agent_id = %announcement.agent_id,
                dropped_entries = dropped,
                "discovery ban advertisement contained invalid entries"
            );
        }
        if original_len > max_advertised_ips {
            tracing::warn!(
                peer = %peer,
                agent_id = %announcement.agent_id,
                received_entries = original_len,
                max_advertised_ips,
                "discovery ban advertisement exceeded maximum entries and was truncated"
            );
        }
        advertisement.entries = cleaned;

        let original_probe_len = advertisement.probe_entries.len();
        let mut cleaned_probe = Vec::with_capacity(advertisement.probe_entries.len());
        for mut entry in advertisement.probe_entries.drain(..) {
            let Ok(ip) = entry.ip.parse::<IpAddr>() else {
                continue;
            };
            if entry.sampled_at_ms == 0 || entry.sampled_at_ms > now.saturating_add(60_000) {
                continue;
            }
            entry.ip = ip.to_string();
            entry.mode = entry.mode.trim().to_string();
            entry.open_ports = entry
                .open_ports
                .into_iter()
                .filter(|port| *port > 0)
                .take(16)
                .collect::<Vec<_>>();
            entry.open_ports.sort_unstable();
            entry.open_ports.dedup();
            cleaned_probe.push(entry);
            if cleaned_probe.len() >= max_advertised_ips {
                break;
            }
        }
        if original_probe_len > max_advertised_ips {
            tracing::warn!(
                peer = %peer,
                agent_id = %announcement.agent_id,
                received_entries = original_probe_len,
                max_advertised_ips,
                "discovery ban probe advertisement exceeded maximum entries and was truncated"
            );
        }
        advertisement.probe_entries = cleaned_probe;
    }

    let drop_slurm = if let Some(snapshot) = announcement.slurm.as_mut() {
        snapshot.sanitize();
        snapshot.mode.is_empty() || snapshot.roles.is_empty()
    } else {
        false
    };
    if drop_slurm {
        tracing::warn!(
            peer = %peer,
            agent_id = %announcement.agent_id,
            "discovery slurm advertisement was invalid and has been dropped"
        );
        announcement.slurm = None;
    }
}

fn sanitize_fault_announcement(
    announcement: &mut AgentAnnouncement,
    max_advertised_faults: usize,
    peer: &str,
) {
    let Some(advertisement) = announcement.fault_advertisement.as_mut() else {
        return;
    };

    let original_len = advertisement.entries.len();
    let mut cleaned = Vec::with_capacity(advertisement.entries.len());
    let mut dropped = 0usize;

    for mut entry in advertisement.entries.drain(..) {
        if entry.key.trim().is_empty() || entry.key.len() > 256 {
            dropped += 1;
            continue;
        }
        if entry.gpu_id.trim().is_empty() || entry.gpu_id.len() > MAX_AGENT_ID_LEN {
            dropped += 1;
            continue;
        }
        if entry.probe_type.trim().is_empty() || entry.probe_type.len() > MAX_TAG_LEN {
            dropped += 1;
            continue;
        }
        entry.key = entry.key.trim().to_string();
        entry.gpu_id = entry.gpu_id.trim().to_string();
        entry.probe_type = entry.probe_type.trim().to_ascii_lowercase();
        entry.state = entry.state.trim().to_ascii_lowercase();
        entry.severity = entry.severity.trim().to_ascii_lowercase();
        entry.risk = entry.risk.clamp(0.0, 1.0);
        entry.confidence = entry.confidence.clamp(0.0, 1.0);
        cleaned.push(entry);
        if cleaned.len() >= max_advertised_faults {
            break;
        }
    }

    if dropped > 0 {
        tracing::warn!(
            peer = %peer,
            agent_id = %announcement.agent_id,
            dropped_entries = dropped,
            "discovery fault advertisement contained invalid entries"
        );
    }
    if original_len > max_advertised_faults {
        tracing::warn!(
            peer = %peer,
            agent_id = %announcement.agent_id,
            received_entries = original_len,
            max_advertised_faults,
            "discovery fault advertisement exceeded maximum entries and was truncated"
        );
    }
    advertisement.entries = cleaned;
}

fn sign_payload(
    agent_id: &str,
    agent_version: &str,
    ts_ms: u64,
    addr: Option<&str>,
    capabilities: &Capabilities,
    role: &CoordinatorRole,
    status_addr: Option<&str>,
    ban_advertisement: Option<&crate::tracey_ban::BanAdvertisement>,
    fault_advertisement: Option<&crate::tracey_guard::FaultAdvertisement>,
    key: &[u8; 32],
) -> String {
    let ban_digest = ban_advertisement
        .and_then(|advertisement| serde_json::to_vec(advertisement).ok())
        .map(|payload| blake3::hash(&payload).to_hex().to_string())
        .unwrap_or_default();
    let fault_digest = fault_advertisement
        .and_then(|advertisement| serde_json::to_vec(advertisement).ok())
        .map(|payload| blake3::hash(&payload).to_hex().to_string())
        .unwrap_or_default();
    let probe_digest = role
        .prometheus_probe
        .as_ref()
        .and_then(|probe| serde_json::to_vec(probe).ok())
        .map(|payload| blake3::hash(&payload).to_hex().to_string())
        .unwrap_or_default();
    let payload = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        agent_id,
        agent_version,
        ts_ms,
        addr.unwrap_or(""),
        status_addr.unwrap_or(""),
        capabilities.os,
        capabilities.arch,
        capabilities.cpu_cores,
        capabilities.tags.join(","),
        role.is_coordinator,
        role.epoch,
        role.score,
        ban_digest,
        fault_digest,
        probe_digest
    );
    let hash = blake3::keyed_hash(key, payload.as_bytes());
    to_hex(hash.as_bytes())
}

fn sign_payload_legacy(
    agent_id: &str,
    ts_ms: u64,
    addr: Option<&str>,
    capabilities: &Capabilities,
    role: &CoordinatorRole,
    status_addr: Option<&str>,
    ban_advertisement: Option<&crate::tracey_ban::BanAdvertisement>,
    fault_advertisement: Option<&crate::tracey_guard::FaultAdvertisement>,
    key: &[u8; 32],
) -> String {
    let ban_digest = ban_advertisement
        .and_then(|advertisement| serde_json::to_vec(advertisement).ok())
        .map(|payload| blake3::hash(&payload).to_hex().to_string())
        .unwrap_or_default();
    let fault_digest = fault_advertisement
        .and_then(|advertisement| serde_json::to_vec(advertisement).ok())
        .map(|payload| blake3::hash(&payload).to_hex().to_string())
        .unwrap_or_default();
    let probe_digest = role
        .prometheus_probe
        .as_ref()
        .and_then(|probe| serde_json::to_vec(probe).ok())
        .map(|payload| blake3::hash(&payload).to_hex().to_string())
        .unwrap_or_default();
    let payload = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        agent_id,
        ts_ms,
        addr.unwrap_or(""),
        status_addr.unwrap_or(""),
        capabilities.os,
        capabilities.arch,
        capabilities.cpu_cores,
        capabilities.tags.join(","),
        role.is_coordinator,
        role.epoch,
        role.score,
        ban_digest,
        fault_digest,
        probe_digest
    );
    let hash = blake3::keyed_hash(key, payload.as_bytes());
    to_hex(hash.as_bytes())
}

fn derive_key(shared: &str) -> [u8; 32] {
    let hash = blake3::hash(shared.as_bytes());
    *hash.as_bytes()
}

fn to_hex(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

fn normalize_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (ca, cb) in a.as_bytes().iter().zip(b.as_bytes().iter()) {
        diff |= ca ^ cb;
    }
    diff == 0
}

fn is_hex64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn payload_preview(payload: &[u8], max: usize) -> String {
    let limit = payload.len().min(max);
    let preview = String::from_utf8_lossy(&payload[..limit]).to_string();
    preview.replace('\n', "\\n").replace('\r', "\\r")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capabilities::Capabilities;
    use crate::tracey_ban::{BanAdvertisement, BanAdvertisementEntry};
    use proptest::prelude::*;

    #[test]
    fn parse_discovery_targets_supports_multi_target_strings() {
        let targets = parse_discovery_targets(
            "192.168.1.255:47990, 81.130.134.82:47990;tracey.edge.example:47990",
        );
        assert_eq!(
            targets,
            vec![
                "192.168.1.255:47990".to_string(),
                "81.130.134.82:47990".to_string(),
                "tracey.edge.example:47990".to_string()
            ]
        );
    }

    #[test]
    fn parse_discovery_targets_falls_back_to_default_when_empty() {
        let targets = parse_discovery_targets("  , ;  ");
        assert_eq!(targets, vec!["255.255.255.255:47990".to_string()]);
    }

    #[test]
    fn sanitize_announcement_drops_invalid_ban_entries() {
        let now = now_ms();
        let mut announcement = AgentAnnouncement {
            agent_id: "peer-1".to_string(),
            agent_version: Some("1.2.3".to_string()),
            ts_ms: now,
            addr: Some("10.0.0.2:47990".to_string()),
            status_addr: Some("10.0.0.2:48000".to_string()),
            ban_advertisement: Some(BanAdvertisement {
                ts_ms: now,
                epoch: 1,
                entries: vec![
                    BanAdvertisementEntry {
                        ip: "10.0.0.1".to_string(),
                        jail: "ssh".to_string(),
                        expires_ms: Some(now + 5_000),
                        ban_count: 1,
                        last_ban_ms: now,
                    },
                    BanAdvertisementEntry {
                        ip: "999.0.0.1".to_string(),
                        jail: "ssh".to_string(),
                        expires_ms: Some(now + 5_000),
                        ban_count: 1,
                        last_ban_ms: now,
                    },
                    BanAdvertisementEntry {
                        ip: "10.0.0.2".to_string(),
                        jail: "".to_string(),
                        expires_ms: Some(now + 5_000),
                        ban_count: 1,
                        last_ban_ms: now,
                    },
                    BanAdvertisementEntry {
                        ip: "10.0.0.3".to_string(),
                        jail: "ssh".to_string(),
                        expires_ms: Some(now.saturating_sub(1)),
                        ban_count: 1,
                        last_ban_ms: now,
                    },
                ],
                probe_entries: Vec::new(),
            }),
            fault_advertisement: None,
            slurm: None,
            capabilities: Capabilities {
                os: "linux".to_string(),
                arch: "x86_64".to_string(),
                cpu_cores: 4,
                tags: vec!["test".to_string()],
            },
            signature: "0".repeat(64),
            is_coordinator: Some(false),
            coordinator_epoch: Some(1),
            score: Some(1),
            prometheus_probe: None,
        };

        sanitize_announcement(&mut announcement, 8, "127.0.0.1:12345", now);
        let entries = announcement
            .ban_advertisement
            .expect("advertisement present")
            .entries;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].ip, "10.0.0.1");
    }

    proptest! {
        #[test]
        fn discovery_payload_parsing_is_panic_safe(payload in prop::collection::vec(any::<u8>(), 0..1024)) {
            if let Ok(mut announcement) = serde_json::from_slice::<AgentAnnouncement>(&payload) {
                let now = now_ms();
                let _ = validate_announcement_semantics(&announcement, 10_000, now);
                sanitize_announcement(&mut announcement, 64, "fuzz-peer", now);
                let _ = valid_signature(&announcement, &derive_key("fuzz-key"));
            }
        }

        #[test]
        fn discovery_semantic_validation_is_panic_safe(
            agent_id in ".{0,220}",
            signature in ".{0,120}",
            addr in prop::option::of(".{0,300}"),
            status_addr in prop::option::of(".{0,300}"),
            cpu_cores in 0usize..8usize,
            tags in prop::collection::vec(".{0,96}", 0..96),
            ts in any::<u64>(),
        ) {
            let announcement = AgentAnnouncement {
                agent_id,
                agent_version: None,
                ts_ms: ts,
                addr,
                status_addr,
                ban_advertisement: None,
                fault_advertisement: None,
                slurm: None,
                capabilities: Capabilities {
                    os: "linux".to_string(),
                    arch: "x86_64".to_string(),
                    cpu_cores,
                    tags,
                },
                signature,
                is_coordinator: Some(false),
                coordinator_epoch: Some(0),
                score: Some(0),
                prometheus_probe: None,
            };

            let _ = validate_announcement_semantics(&announcement, 20_000, now_ms());
        }
    }

    fn sized_role() -> CoordinatorRole {
        CoordinatorRole {
            agent_id: "peer-big".to_string(),
            score: 1,
            is_coordinator: false,
            leader_rank: 0,
            leader_count: 1,
            epoch: 1,
            last_update_ms: 1,
            proxy_agent_id: None,
            proxy_latency_ms: None,
            proxy_addr: None,
            is_prometheus_exporter: false,
            prometheus_exporter_agent_id: None,
            prometheus_exporter_addr: None,
            prometheus_exporter_latency_ms: None,
            prometheus_exporter_bandwidth_mbps: None,
            prometheus_probe: None,
        }
    }

    /// Ban and fault advertisements sorted newest-first, as the real
    /// builders return them.
    fn large_advertisements(
        bans: usize,
        faults: usize,
    ) -> (
        crate::tracey_ban::BanAdvertisement,
        crate::tracey_guard::FaultAdvertisement,
    ) {
        let now = now_ms();
        let ban = crate::tracey_ban::BanAdvertisement {
            ts_ms: now,
            epoch: 1,
            entries: (0..bans)
                .map(|i| crate::tracey_ban::BanAdvertisementEntry {
                    ip: format!("10.{}.{}.{}", (i >> 16) & 255, (i >> 8) & 255, i & 255),
                    jail: "sshd-auth".to_string(),
                    expires_ms: Some(now + 600_000),
                    ban_count: 3,
                    last_ban_ms: now - i as u64,
                })
                .collect(),
            probe_entries: Vec::new(),
        };
        let fault = crate::tracey_guard::FaultAdvertisement {
            ts_ms: now,
            epoch: 1,
            entries: (0..faults)
                .map(|i| crate::tracey_guard::FaultAdvertisementEntry {
                    key: format!("gpu-{i}:ecc:degraded"),
                    gpu_id: format!("gpu-{i}"),
                    probe_type: "ecc".to_string(),
                    state: "degraded".to_string(),
                    severity: "high".to_string(),
                    risk: 0.8,
                    confidence: 0.9,
                    count: 4,
                    first_seen_ms: now - 10_000,
                    last_seen_ms: now - i as u64,
                })
                .collect(),
        };
        (ban, fault)
    }

    fn encode_sized(cap: usize, bans: usize, faults: usize, key: &[u8; 32]) -> EncodedAnnouncement {
        let (ban, fault) = large_advertisements(bans, faults);
        let config = DiscoveryConfig::default();
        let capabilities = Capabilities {
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            cpu_cores: 8,
            tags: vec!["room:lab".to_string()],
        };
        let role = sized_role();
        encode_announcement_within(cap, Some(ban), Some(fault), |ban, fault| {
            build_announcement(
                "peer-big",
                "1.2.3",
                &config,
                &capabilities,
                key,
                &role,
                Some("http://10.0.0.2:48000"),
                ban,
                fault,
                None,
            )
        })
        .expect("announcement serialises")
    }

    #[test]
    fn oversized_announcement_is_trimmed_to_fit_and_stays_signed() {
        let key = derive_key("size-test-key");
        // Production advertises up to 256 bans; 1024 bans and 128 faults is
        // well beyond the cap.
        let encoded = encode_sized(MAX_ANNOUNCEMENT_BYTES, 1024, 128, &key);
        assert!(encoded.payload.len() <= MAX_ANNOUNCEMENT_BYTES);
        assert!(encoded.dropped_entries > 0);

        let parsed: AgentAnnouncement =
            serde_json::from_slice(&encoded.payload).expect("trimmed payload parses");
        assert!(
            valid_signature(&parsed, &key),
            "trimmed payload must stay signed"
        );
        let bans = parsed.ban_advertisement.expect("bans kept").entries;
        assert!(!bans.is_empty());
        assert_eq!(bans[0].ip, "10.0.0.0", "newest ban is kept first");
    }

    #[test]
    fn production_sized_announcement_is_not_trimmed() {
        let key = derive_key("size-test-key");
        let encoded = encode_sized(MAX_ANNOUNCEMENT_BYTES, 256, 64, &key);
        assert_eq!(
            encoded.dropped_entries,
            0,
            "256 bans + 64 faults ({} bytes) must fit",
            encoded.payload.len()
        );
        assert!(
            encoded.payload.len() > 4096,
            "this is the size that a 4 KiB buffer used to truncate"
        );
        assert!(encoded.payload.len() <= MAX_ANNOUNCEMENT_BYTES);
    }

    #[tokio::test]
    async fn maximum_size_announcement_round_trips_over_udp() {
        let key = derive_key("size-test-key");
        let encoded = encode_sized(MAX_ANNOUNCEMENT_BYTES, 1024, 128, &key);
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind receiver");
        let sender = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind sender");
        let target = receiver.local_addr().unwrap();

        // The old 4 KiB buffer: the kernel truncates and the parse fails.
        sender.send_to(&encoded.payload, target).await.unwrap();
        let mut small = vec![0u8; 4096];
        let (size, _) = receiver.recv_from(&mut small).await.unwrap();
        assert_eq!(size, 4096);
        assert!(serde_json::from_slice::<AgentAnnouncement>(&small[..size]).is_err());

        // The new buffer receives the whole datagram.
        sender.send_to(&encoded.payload, target).await.unwrap();
        let mut buf = vec![0u8; MAX_UDP_PAYLOAD];
        let (size, _) = receiver.recv_from(&mut buf).await.unwrap();
        assert_eq!(size, encoded.payload.len());
        let parsed: AgentAnnouncement = serde_json::from_slice(&buf[..size]).expect("parses");
        assert!(valid_signature(&parsed, &key));
    }

    #[test]
    fn discovery_signature_binds_agent_version() {
        let key = derive_key("shared-key");
        let role = CoordinatorRole {
            agent_id: "peer-1".to_string(),
            score: 7,
            is_coordinator: true,
            leader_rank: 0,
            leader_count: 1,
            epoch: 3,
            last_update_ms: 1,
            proxy_agent_id: None,
            proxy_latency_ms: None,
            proxy_addr: None,
            is_prometheus_exporter: false,
            prometheus_exporter_agent_id: None,
            prometheus_exporter_addr: None,
            prometheus_exporter_latency_ms: None,
            prometheus_exporter_bandwidth_mbps: None,
            prometheus_probe: None,
        };
        let capabilities = Capabilities {
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            cpu_cores: 8,
            tags: vec!["room:lab".to_string()],
        };
        let ts_ms = 42;
        let signature = sign_payload(
            "peer-1",
            "1.2.3",
            ts_ms,
            Some("10.0.0.2:47990"),
            &capabilities,
            &role,
            Some("https://10.0.0.2:48000/status"),
            None,
            None,
            &key,
        );

        let mut announcement = AgentAnnouncement {
            agent_id: "peer-1".to_string(),
            agent_version: Some("1.2.3".to_string()),
            ts_ms,
            addr: Some("10.0.0.2:47990".to_string()),
            status_addr: Some("https://10.0.0.2:48000/status".to_string()),
            ban_advertisement: None,
            fault_advertisement: None,
            slurm: None,
            capabilities,
            signature,
            is_coordinator: Some(true),
            coordinator_epoch: Some(3),
            score: Some(7),
            prometheus_probe: None,
        };
        assert!(valid_signature(&announcement, &key));

        announcement.agent_version = Some("9.9.9".to_string());
        assert!(!valid_signature(&announcement, &key));
    }

    #[test]
    fn discovery_signature_accepts_legacy_announcements_without_version() {
        let key = derive_key("shared-key");
        let role = CoordinatorRole {
            agent_id: "peer-1".to_string(),
            score: 7,
            is_coordinator: false,
            leader_rank: 0,
            leader_count: 1,
            epoch: 2,
            last_update_ms: 1,
            proxy_agent_id: None,
            proxy_latency_ms: None,
            proxy_addr: None,
            is_prometheus_exporter: false,
            prometheus_exporter_agent_id: None,
            prometheus_exporter_addr: None,
            prometheus_exporter_latency_ms: None,
            prometheus_exporter_bandwidth_mbps: None,
            prometheus_probe: None,
        };
        let capabilities = Capabilities {
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            cpu_cores: 4,
            tags: vec!["test".to_string()],
        };
        let ts_ms = 55;
        let signature = sign_payload_legacy(
            "peer-1",
            ts_ms,
            Some("10.0.0.2:47990"),
            &capabilities,
            &role,
            Some("http://10.0.0.2:48000/status"),
            None,
            None,
            &key,
        );
        let announcement = AgentAnnouncement {
            agent_id: "peer-1".to_string(),
            agent_version: None,
            ts_ms,
            addr: Some("10.0.0.2:47990".to_string()),
            status_addr: Some("http://10.0.0.2:48000/status".to_string()),
            ban_advertisement: None,
            fault_advertisement: None,
            slurm: None,
            capabilities,
            signature,
            is_coordinator: Some(false),
            coordinator_epoch: Some(2),
            score: Some(7),
            prometheus_probe: None,
        };
        assert!(valid_signature(&announcement, &key));
    }

    #[test]
    fn fuzzy_discovery_parser_recovers_wrapped_camel_case_payload() {
        let key = derive_key("shared-key");
        let role = CoordinatorRole {
            agent_id: "peer-42".to_string(),
            score: 9,
            is_coordinator: true,
            leader_rank: 0,
            leader_count: 1,
            epoch: 5,
            last_update_ms: 1,
            proxy_agent_id: None,
            proxy_latency_ms: None,
            proxy_addr: None,
            is_prometheus_exporter: false,
            prometheus_exporter_agent_id: None,
            prometheus_exporter_addr: None,
            prometheus_exporter_latency_ms: None,
            prometheus_exporter_bandwidth_mbps: None,
            prometheus_probe: Some(PrometheusProbe {
                ready: true,
                latency_ms: 12,
                bandwidth_mbps: 37.5,
                sampled_at_ms: 77,
            }),
        };
        let capabilities = Capabilities {
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            cpu_cores: 8,
            tags: vec!["room:lab".to_string(), "jetson".to_string()],
        };
        let signature = sign_payload(
            "peer-42",
            "2.4.6",
            77,
            Some("10.0.0.42:47990"),
            &capabilities,
            &role,
            Some("https://10.0.0.42:48000/status"),
            None,
            None,
            &key,
        );
        let payload = serde_json::json!({
            "wrapper": {
                "announcement": {
                    "agentId": "peer-42",
                    "agentVersion": "2.4.6",
                    "timestamp_ms": "77",
                    "advertiseAddr": "10.0.0.42:47990",
                    "statusUrl": "https://10.0.0.42:48000/status",
                    "traits": {
                        "platform": "linux",
                        "architecture": "x86_64",
                        "cores": "8",
                        "labels": "room:lab, jetson"
                    },
                    "leader": "true",
                    "epoch": "5",
                    "weight": "9",
                    "probe": {
                        "healthy": "true",
                        "latency": "12ms",
                        "bandwidth": "37.5",
                        "updated_ms": "77"
                    },
                    "sig": signature
                }
            }
        })
        .to_string();

        let (announcement, affinity) =
            parse_announcement_lossy(payload.as_bytes()).expect("payload should recover");

        assert!(affinity >= 2.4);
        assert_eq!(announcement.agent_id, "peer-42");
        assert_eq!(announcement.agent_version.as_deref(), Some("2.4.6"));
        assert_eq!(announcement.capabilities.cpu_cores, 8);
        assert_eq!(
            announcement.capabilities.tags,
            vec!["room:lab".to_string(), "jetson".to_string()]
        );
        assert_eq!(announcement.score, Some(9));
        assert!(valid_signature(&announcement, &key));
    }

    /// Parses a JSON number the way serde_json does without `float_roundtrip`
    /// (Tracey 0.2.0080): the decimal significand is converted to f64 first
    /// and then scaled by one power of ten, which rounds twice.
    fn parse_like_lossy_serde_json(text: &str) -> f64 {
        let (negative, rest) = match text.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, text),
        };
        let (mantissa, exp) = match rest.split_once(['e', 'E']) {
            Some((mantissa, exp)) => (mantissa, exp.parse::<i32>().expect("exponent")),
            None => (rest, 0),
        };
        let (int_part, frac_part) = mantissa.split_once('.').unwrap_or((mantissa, ""));
        let digits = format!("{int_part}{frac_part}");
        let significand: u64 = digits.parse().expect("significand fits in u64");
        let exponent = exp - frac_part.len() as i32;
        let pow = 10f64.powi(exponent.abs());
        let value = if exponent < 0 {
            significand as f64 / pow
        } else {
            significand as f64 * pow
        };
        if negative { -value } else { value }
    }

    fn probe_role(bandwidth_mbps: f64) -> CoordinatorRole {
        let mut role = sized_role();
        role.agent_id = "tracey-qc05".to_string();
        role.is_coordinator = true;
        role.prometheus_probe = Some(PrometheusProbe {
            ready: true,
            latency_ms: 2,
            bandwidth_mbps,
            sampled_at_ms: 1_796_897_984_213,
        });
        role
    }

    fn fault_with(risk: f64, confidence: f64) -> crate::tracey_guard::FaultAdvertisement {
        crate::tracey_guard::FaultAdvertisement {
            ts_ms: now_ms(),
            epoch: 1,
            entries: vec![crate::tracey_guard::FaultAdvertisementEntry {
                key: "gpu-0:ecc:degraded".to_string(),
                gpu_id: "gpu-0".to_string(),
                probe_type: "ecc".to_string(),
                state: "degraded".to_string(),
                severity: "high".to_string(),
                risk,
                confidence,
                count: 1,
                first_seen_ms: now_ms(),
                last_seen_ms: now_ms(),
            }],
        }
    }

    fn signed_round_trip(
        role: &CoordinatorRole,
        fault: Option<crate::tracey_guard::FaultAdvertisement>,
        key: &[u8; 32],
    ) -> bool {
        let config = DiscoveryConfig::default();
        let capabilities = Capabilities {
            os: "linux".to_string(),
            arch: "aarch64".to_string(),
            cpu_cores: 46,
            tags: vec!["room:lab".to_string()],
        };
        let announcement = build_announcement(
            &role.agent_id,
            "0.2.0080",
            &config,
            &capabilities,
            key,
            role,
            Some("http://192.168.1.65:48000"),
            None,
            fault,
            None,
        );
        let payload = serde_json::to_vec(&announcement).expect("announcement serialises");
        let parsed: AgentAnnouncement =
            serde_json::from_slice(&payload).expect("announcement parses");
        valid_signature(&parsed, key)
    }

    /// A probe sample whose bandwidth needs 17 digits used to make every peer
    /// reject the agent's announcements, hiding it from all peer lists until
    /// the next sample (two minutes later, or longer on a run of bad samples).
    #[test]
    fn signature_survives_json_round_trip_of_unquantized_floats() {
        let key = derive_key("float-round-trip-key");
        // serde_json without float_roundtrip parses this as ...388.
        let bad_bandwidth: f64 = 0.091_489_257_078_913_87;
        assert_ne!(
            parse_like_lossy_serde_json(&serde_json::to_string(&bad_bandwidth).unwrap()).to_bits(),
            bad_bandwidth.to_bits(),
            "the reference value must reproduce the lossy parse"
        );
        assert!(signed_round_trip(&probe_role(bad_bandwidth), None, &key));
        assert!(signed_round_trip(
            &probe_role(0.25),
            Some(fault_with(0.945_186_930_934_260_9, 0.965_040_225_397_784_1)),
            &key,
        ));

        // A peer that has not upgraded still sends raw probe samples.
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..2_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let bandwidth = (state >> 11) as f64 / (1u64 << 53) as f64 * 0.3;
            assert!(
                signed_round_trip(&probe_role(bandwidth), None, &key),
                "bandwidth {bandwidth:?} broke the announcement signature"
            );
        }
    }

    /// Senders quantise signed floats so that receivers still on the lossy
    /// parser verify their announcements during a rolling upgrade.
    #[test]
    fn quantized_signed_floats_parse_exactly_with_the_lossy_parser() {
        let mut state: u64 = 0x0123_4567_89AB_CDEF;
        for _ in 0..20_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let unit = (state >> 11) as f64 / (1u64 << 53) as f64;
            for raw in [unit, unit * 0.3, unit * 2_000.0, unit * 1e-5] {
                let mut role = probe_role(raw);
                let mut fault = fault_with(unit, 1.0 - unit);
                quantize_signed_floats(&mut role, Some(&mut fault));
                let pairs = [
                    (raw, role.prometheus_probe.as_ref().unwrap().bandwidth_mbps),
                    (unit, fault.entries[0].risk),
                    (1.0 - unit, fault.entries[0].confidence),
                ];
                for (original, value) in pairs {
                    let text = serde_json::to_string(&value).unwrap();
                    assert_eq!(
                        parse_like_lossy_serde_json(&text).to_bits(),
                        value.to_bits(),
                        "{original:?} quantised to {text} does not survive the lossy parser"
                    );
                    assert!((value - original).abs() <= 5e-7 + f64::EPSILON * original);
                }
            }
        }
        assert!(quantize_signed_float(f64::NAN).is_nan());
        assert_eq!(quantize_signed_float(f64::INFINITY), f64::INFINITY);
        assert_eq!(quantize_signed_float(1e300), 1e300);
    }
}
