//! HTTP status/control surface for local and proxied cluster state.
//!
//! Includes posture-aware snapshots, TraceyBan summaries, and TraceyGuard
//! status/control endpoints with optional auth gating.

use crate::auth::{AccessRequirement, AuthGate};
use crate::continuum_loop::{ContinuumLoopSnapshot, derive_continuum_loop_snapshot};
use crate::coordination::{Coordination, CoordinatorRole};
use crate::event::now_ms;
use crate::governance::GovernanceState;
use crate::location::AgentLocationSnapshot;
use crate::peer_compat::{self, SchemaField};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

const STATUS_BODY_PREVIEW_BYTES: usize = 256;
const STATUS_MAX_AGENT_ID_LEN: usize = 128;

#[derive(Debug)]
enum ProxySnapshotParseError {
    Syntax(serde_json::Error),
    Semantics(String),
}

#[derive(Clone)]
pub struct StatusService {
    pub agent_id: String,
    pub agent_version: String,
    pub coordination: Coordination,
    pub coordination_role: Arc<tokio::sync::RwLock<CoordinatorRole>>,
    pub governance_state: Arc<tokio::sync::RwLock<GovernanceState>>,
    pub client: reqwest::Client,
    pub status_addr: Option<String>,
    pub auth: AuthGate,
    pub probe_watch: crate::probe_watch::ProbeWatchHandle,
    pub telemetry_http_probe_watch: Option<crate::probe_watch::ProbeWatchHandle>,
    pub telemetry_grpc_probe_watch: Option<crate::probe_watch::ProbeWatchHandle>,
    pub loader_probe_watch: Option<crate::probe_watch::ProbeWatchSnapshotHandle>,
    pub ban_intel: Option<crate::tracey_ban::BanIntelHub>,
    pub tracey_ban: Option<crate::tracey_ban::TraceyBanRuntimeHandle>,
    pub tracey_guard: Option<crate::tracey_guard::TraceyGuardRuntimeHandle>,
    pub slurm: crate::slurm::SlurmRuntimeHandle,
    pub prometheus_export: Option<crate::prometheus_export::PrometheusExportHandle>,
    pub continuum_autoscaler: Option<crate::autoscaler::ContinuumAutoscalerHandle>,
    pub continuum_assessment: Option<crate::continuum_assessment::ContinuumAssessmentHandle>,
    pub continuum_telemetry: Option<crate::continuum_telemetry::ContinuumTelemetryHandle>,
    pub resource_forecast: Option<crate::resource_forecast::ResourceForecastHandle>,
    pub loader_threats: Option<crate::loader_threat::LoaderThreatStatusHandle>,
    pub ai_lab: crate::ai_lab::AiLabStatusSnapshot,
}

#[derive(Serialize, Deserialize)]
struct StatusSnapshot {
    ts_ms: u64,
    #[serde(default)]
    status: Option<String>,
    agent_id: String,
    #[serde(default)]
    agent_version: Option<String>,
    #[serde(default)]
    status_addr: Option<String>,
    is_coordinator: bool,
    leader_rank: usize,
    leader_count: usize,
    proxy_agent_id: Option<String>,
    proxy_addr: Option<String>,
    proxy_latency_ms: Option<u64>,
    #[serde(default)]
    is_prometheus_exporter: bool,
    #[serde(default)]
    prometheus_exporter_agent_id: Option<String>,
    #[serde(default)]
    prometheus_exporter_addr: Option<String>,
    #[serde(default)]
    prometheus_exporter_latency_ms: Option<u64>,
    #[serde(default)]
    prometheus_exporter_bandwidth_mbps: Option<f64>,
    #[serde(default)]
    local_prometheus_probe_ready: Option<bool>,
    #[serde(default)]
    local_prometheus_latency_ms: Option<u64>,
    #[serde(default)]
    local_prometheus_bandwidth_mbps: Option<f64>,
    posture: String,
    decision_threshold: f64,
    active_response: bool,
    shutdown_enabled: bool,
    update_enabled: bool,
    telemetry_enabled: bool,
    discovery_enabled: bool,
    tracey_ban_local_bans: usize,
    tracey_ban_remote_bans: usize,
    tracey_ban_remote_agents: usize,
    tracey_ban_local_entries: Vec<String>,
    tracey_ban_remote_entries: Vec<String>,
    #[serde(default)]
    blocked_ip_locations: Vec<crate::location::BlockedIpLocationSnapshot>,
    #[serde(default)]
    tracey_guard: Option<crate::tracey_guard::TraceyGuardStatusSnapshot>,
    #[serde(default)]
    slurm: Option<crate::slurm::SlurmSnapshot>,
    #[serde(default)]
    continuum_autoscaler: Option<crate::autoscaler::ContinuumAutoscalerSnapshot>,
    #[serde(default)]
    continuum_assessment: Option<crate::continuum_assessment::ContinuumAssessmentSnapshot>,
    #[serde(default)]
    continuum_telemetry: Option<crate::continuum_telemetry::ContinuumTelemetrySnapshot>,
    #[serde(default)]
    resource_forecast: Option<crate::resource_forecast::ResourceForecastSnapshot>,
    #[serde(default)]
    continuum_loop: Option<ContinuumLoopSnapshot>,
    #[serde(default)]
    loader_threats: Option<crate::loader_threat::LoaderThreatSnapshot>,
    #[serde(default)]
    ai_lab: crate::ai_lab::AiLabStatusSnapshot,
    #[serde(default)]
    probe_watch: Option<crate::probe_watch::ProbeWatchSnapshot>,
    #[serde(default)]
    location: AgentLocationSnapshot,
    #[serde(default)]
    peer_locations: Vec<AgentLocationSnapshot>,
}

pub async fn spawn_status(
    service: StatusService,
    listen_addr: SocketAddr,
    mut shutdown: crate::shutdown::ShutdownListener,
) {
    let app = status_router(service);
    // Retry while a previous core still holds the port during a handoff.
    let listener =
        match crate::bind::bind_tcp(listen_addr, crate::bind::BindRetry::HANDOFF, &mut shutdown)
            .await
        {
            Ok(listener) => listener,
            Err(err) => {
                tracing::warn!(addr = %listen_addr, error = %err, "status server bind failed");
                return;
            }
        };
    if let Err(err) = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move { shutdown.wait().await })
    .await
    {
        tracing::warn!("status server failed: {}", err);
    }
}

fn status_router(service: StatusService) -> Router {
    Router::new()
        .route("/status", get(status_handler))
        .route("/health", get(status_handler))
        .route("/ready", get(status_handler))
        .route("/tracey_ban", get(tracey_ban_handler))
        .route("/control/tracey_ban", post(tracey_ban_control_handler))
        .route("/tracey_guard", get(tracey_guard_handler))
        .route("/tracey_guard/deepdive", get(tracey_guard_handler))
        .route("/control/tracey_guard", post(tracey_guard_control_handler))
        .route("/probe_watch", get(probe_watch_handler))
        .route("/metrics", get(metrics_handler))
        .route("/prometheus/ingest", post(prometheus_ingest_handler))
        .fallback(fallback_handler)
        .with_state(service)
}

async fn status_handler(
    State(service): State<StatusService>,
    remote: Option<ConnectInfo<SocketAddr>>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Json<StatusSnapshot>, StatusCode> {
    let remote = remote.map(|value| value.0);
    if let Err(code) = service
        .auth
        .authorize_http(&headers, AccessRequirement::tracey_observe(), remote)
        .await
    {
        observe_status_request(
            &service,
            remote,
            "GET",
            uri.path(),
            &headers,
            code,
            true,
            false,
            Some(false),
        )
        .await;
        return Err(code);
    }
    observe_status_request(
        &service,
        remote,
        "GET",
        uri.path(),
        &headers,
        StatusCode::OK,
        true,
        false,
        Some(true),
    )
    .await;
    let hop_raw = headers
        .get("x-tracey-proxy-hop")
        .and_then(|val| val.to_str().ok())
        .unwrap_or("0");
    let hop = match hop_raw.parse::<u8>() {
        Ok(value) => value,
        Err(err) => {
            tracing::warn!(
                hop_raw = %hop_raw,
                error = %err,
                "invalid status proxy hop header"
            );
            0
        }
    };

    let role = service.coordination_role.read().await.clone();
    let is_proxy = role.proxy_agent_id.as_deref() == Some(&service.agent_id);

    if hop == 0 && !is_proxy {
        if let Some(proxy_addr) = &role.proxy_addr {
            let auth_header = headers.get("authorization").and_then(|v| v.to_str().ok());
            if let Some(resp) = forward_to_proxy(&service, proxy_addr, auth_header).await {
                return Ok(Json(resp));
            }
        }
    }

    Ok(Json(local_snapshot(&service, &role).await))
}

async fn tracey_ban_handler(
    State(service): State<StatusService>,
    remote: Option<ConnectInfo<SocketAddr>>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Json<crate::tracey_ban::TraceyBanStatusSnapshot>, StatusCode> {
    let remote = remote.map(|value| value.0);
    if let Err(code) = service
        .auth
        .authorize_http(&headers, AccessRequirement::tracey_observe(), remote)
        .await
    {
        observe_status_request(
            &service,
            remote,
            "GET",
            uri.path(),
            &headers,
            code,
            true,
            false,
            Some(false),
        )
        .await;
        return Err(code);
    }
    let Some(runtime) = &service.tracey_ban else {
        observe_status_request(
            &service,
            remote,
            "GET",
            uri.path(),
            &headers,
            StatusCode::NOT_FOUND,
            true,
            false,
            Some(true),
        )
        .await;
        return Err(StatusCode::NOT_FOUND);
    };
    observe_status_request(
        &service,
        remote,
        "GET",
        uri.path(),
        &headers,
        StatusCode::OK,
        true,
        false,
        Some(true),
    )
    .await;
    Ok(Json(runtime.snapshot().await))
}

async fn tracey_ban_control_handler(
    State(service): State<StatusService>,
    remote: Option<ConnectInfo<SocketAddr>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let remote = remote.map(|value| value.0);
    if let Err(code) = service
        .auth
        .authorize_http(&headers, AccessRequirement::tracey_control(), remote)
        .await
    {
        observe_status_request(
            &service,
            remote,
            "POST",
            uri.path(),
            &headers,
            code,
            true,
            true,
            Some(false),
        )
        .await;
        return Err(code);
    }
    let Some(runtime) = &service.tracey_ban else {
        observe_status_request(
            &service,
            remote,
            "POST",
            uri.path(),
            &headers,
            StatusCode::NOT_FOUND,
            true,
            true,
            Some(true),
        )
        .await;
        return Err(StatusCode::NOT_FOUND);
    };
    let request = match parse_control_body(&body) {
        Ok(request) => request,
        Err(code) => {
            observe_status_request(
                &service,
                remote,
                "POST",
                uri.path(),
                &headers,
                code,
                true,
                true,
                Some(true),
            )
            .await;
            return Err(code);
        }
    };
    observe_status_request(
        &service,
        remote,
        "POST",
        uri.path(),
        &headers,
        StatusCode::OK,
        true,
        true,
        Some(true),
    )
    .await;
    let control = runtime.apply_control(request).await;
    let snapshot = runtime.snapshot().await;
    Ok(Json(serde_json::json!({
        "control": control,
        "summary": snapshot.summary,
        "updated_ms": now_ms()
    })))
}

/// Parses a control request body. Control handlers call this only after the
/// caller is authorised, so unauthenticated callers never reach the parser.
fn parse_control_body<T: DeserializeOwned>(body: &[u8]) -> Result<T, StatusCode> {
    serde_json::from_slice(body).map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)
}

async fn tracey_guard_handler(
    State(service): State<StatusService>,
    remote: Option<ConnectInfo<SocketAddr>>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Json<crate::tracey_guard::TraceyGuardStatusSnapshot>, StatusCode> {
    let remote = remote.map(|value| value.0);
    if let Err(code) = service
        .auth
        .authorize_http(&headers, AccessRequirement::tracey_observe(), remote)
        .await
    {
        observe_status_request(
            &service,
            remote,
            "GET",
            uri.path(),
            &headers,
            code,
            true,
            false,
            Some(false),
        )
        .await;
        return Err(code);
    }
    let Some(runtime) = &service.tracey_guard else {
        observe_status_request(
            &service,
            remote,
            "GET",
            uri.path(),
            &headers,
            StatusCode::NOT_FOUND,
            true,
            false,
            Some(true),
        )
        .await;
        return Err(StatusCode::NOT_FOUND);
    };
    observe_status_request(
        &service,
        remote,
        "GET",
        uri.path(),
        &headers,
        StatusCode::OK,
        true,
        false,
        Some(true),
    )
    .await;
    Ok(Json(runtime.snapshot().await))
}

async fn tracey_guard_control_handler(
    State(service): State<StatusService>,
    remote: Option<ConnectInfo<SocketAddr>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let remote = remote.map(|value| value.0);
    if let Err(code) = service
        .auth
        .authorize_http(&headers, AccessRequirement::tracey_control(), remote)
        .await
    {
        observe_status_request(
            &service,
            remote,
            "POST",
            uri.path(),
            &headers,
            code,
            true,
            true,
            Some(false),
        )
        .await;
        return Err(code);
    }
    let Some(runtime) = &service.tracey_guard else {
        observe_status_request(
            &service,
            remote,
            "POST",
            uri.path(),
            &headers,
            StatusCode::NOT_FOUND,
            true,
            true,
            Some(true),
        )
        .await;
        return Err(StatusCode::NOT_FOUND);
    };
    let request = match parse_control_body(&body) {
        Ok(request) => request,
        Err(code) => {
            observe_status_request(
                &service,
                remote,
                "POST",
                uri.path(),
                &headers,
                code,
                true,
                true,
                Some(true),
            )
            .await;
            return Err(code);
        }
    };
    observe_status_request(
        &service,
        remote,
        "POST",
        uri.path(),
        &headers,
        StatusCode::OK,
        true,
        true,
        Some(true),
    )
    .await;
    let control = runtime.apply_control(request).await;
    let snapshot = runtime.snapshot().await;
    Ok(Json(serde_json::json!({
        "control": control,
        "summary": snapshot.summary,
        "updated_ms": now_ms()
    })))
}

async fn probe_watch_handler(
    State(service): State<StatusService>,
    remote: Option<ConnectInfo<SocketAddr>>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Json<crate::probe_watch::ProbeWatchSnapshot>, StatusCode> {
    let remote = remote.map(|value| value.0);
    if let Err(code) = service
        .auth
        .authorize_http(&headers, AccessRequirement::tracey_observe(), remote)
        .await
    {
        observe_status_request(
            &service,
            remote,
            "GET",
            uri.path(),
            &headers,
            code,
            true,
            false,
            Some(false),
        )
        .await;
        return Err(code);
    }
    let Some(snapshot) = aggregate_probe_watch_snapshot(&service).await else {
        observe_status_request(
            &service,
            remote,
            "GET",
            uri.path(),
            &headers,
            StatusCode::NOT_FOUND,
            true,
            false,
            Some(true),
        )
        .await;
        return Err(StatusCode::NOT_FOUND);
    };
    observe_status_request(
        &service,
        remote,
        "GET",
        uri.path(),
        &headers,
        StatusCode::OK,
        true,
        false,
        Some(true),
    )
    .await;
    Ok(Json(snapshot))
}

async fn metrics_handler(
    State(service): State<StatusService>,
    remote: Option<ConnectInfo<SocketAddr>>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, StatusCode> {
    let remote = remote.map(|value| value.0);
    let Some(export) = &service.prometheus_export else {
        observe_status_request(
            &service,
            remote,
            "GET",
            uri.path(),
            &headers,
            StatusCode::NOT_FOUND,
            true,
            false,
            None,
        )
        .await;
        return Err(StatusCode::NOT_FOUND);
    };
    let body = export.render_metrics().await;
    observe_status_request(
        &service,
        remote,
        "GET",
        uri.path(),
        &headers,
        StatusCode::OK,
        true,
        false,
        None,
    )
    .await;
    Ok((
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    ))
}

async fn prometheus_ingest_handler(
    State(service): State<StatusService>,
    remote: Option<ConnectInfo<SocketAddr>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let remote = remote.map(|value| value.0);
    let Some(export) = &service.prometheus_export else {
        observe_status_request(
            &service,
            remote,
            "POST",
            uri.path(),
            &headers,
            StatusCode::NOT_FOUND,
            true,
            false,
            None,
        )
        .await;
        return StatusCode::NOT_FOUND;
    };
    let status = match export.ingest_http(&headers, &body).await {
        Ok(()) => StatusCode::ACCEPTED,
        Err(code) => code,
    };
    observe_status_request(
        &service,
        remote,
        "POST",
        uri.path(),
        &headers,
        status,
        true,
        false,
        None,
    )
    .await;
    status
}

async fn fallback_handler(
    State(service): State<StatusService>,
    remote: Option<ConnectInfo<SocketAddr>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> StatusCode {
    observe_status_request(
        &service,
        remote.map(|value| value.0),
        method.as_str(),
        uri.path(),
        &headers,
        StatusCode::NOT_FOUND,
        false,
        uri.path().starts_with("/control/"),
        None,
    )
    .await;
    StatusCode::NOT_FOUND
}

async fn observe_status_request(
    service: &StatusService,
    remote_addr: Option<SocketAddr>,
    method: &str,
    path: &str,
    headers: &HeaderMap,
    status_code: StatusCode,
    known_route: bool,
    control_route: bool,
    authorized: Option<bool>,
) {
    service
        .probe_watch
        .observe_http(crate::probe_watch::ProbeObservation {
            remote_addr,
            method,
            path,
            status_code,
            headers,
            known_route,
            control_route,
            authorized,
        })
        .await;
}

async fn aggregate_probe_watch_snapshot(
    service: &StatusService,
) -> Option<crate::probe_watch::ProbeWatchSnapshot> {
    let mut surfaces = Vec::new();
    if let Some(snapshot) = service.probe_watch.surface_snapshot().await {
        surfaces.push(snapshot);
    }
    if let Some(handle) = &service.telemetry_http_probe_watch
        && let Some(snapshot) = handle.surface_snapshot().await
    {
        surfaces.push(snapshot);
    }
    if let Some(handle) = &service.telemetry_grpc_probe_watch
        && let Some(snapshot) = handle.surface_snapshot().await
    {
        surfaces.push(snapshot);
    }
    if let Some(handle) = &service.loader_probe_watch
        && let Some(snapshot) = handle.snapshot().await
    {
        surfaces.push(snapshot);
    }
    crate::probe_watch::aggregate_snapshots(surfaces)
}

async fn forward_to_proxy(
    service: &StatusService,
    proxy_addr: &str,
    auth_header: Option<&str>,
) -> Option<StatusSnapshot> {
    let url = normalize_url(proxy_addr, "/status");
    let mut request = service.client.get(url).header("x-tracey-proxy-hop", "1");
    if let Some(auth) = auth_header {
        request = request.header("authorization", auth);
    }

    match request.send().await {
        Ok(resp) => {
            if !resp.status().is_success() {
                tracing::warn!(
                    proxy_addr = %proxy_addr,
                    status = %resp.status(),
                    "proxy status request failed"
                );
                return None;
            }
            let body = match resp.text().await {
                Ok(body) => body,
                Err(err) => {
                    tracing::warn!(
                        proxy_addr = %proxy_addr,
                        error = %err,
                        "failed reading proxy status body"
                    );
                    return None;
                }
            };
            match parse_proxy_snapshot(&body) {
                Ok(snapshot) => Some(snapshot),
                Err(ProxySnapshotParseError::Syntax(err)) => {
                    tracing::warn!(
                        proxy_addr = %proxy_addr,
                        error = %err,
                        body_preview = %body_preview(&body, STATUS_BODY_PREVIEW_BYTES),
                        "invalid proxy status payload"
                    );
                    None
                }
                Err(ProxySnapshotParseError::Semantics(reason)) => {
                    tracing::warn!(
                        proxy_addr = %proxy_addr,
                        reason = %reason,
                        "invalid proxy status semantics"
                    );
                    None
                }
            }
        }
        Err(err) => {
            tracing::warn!(
                proxy_addr = %proxy_addr,
                error = %err,
                "proxy status request transport failed"
            );
            None
        }
    }
}

async fn local_snapshot(service: &StatusService, role: &CoordinatorRole) -> StatusSnapshot {
    let state = service.governance_state.read().await;
    let presence = service.coordination.presence_snapshot().await;
    let ban_snapshot = if let Some(ban_intel) = &service.ban_intel {
        ban_intel.snapshot(16).await
    } else {
        crate::tracey_ban::BanStatusSnapshot::default()
    };
    let (local_probe_entries, remote_probe_entries) = if let Some(ban_intel) = &service.ban_intel {
        (
            ban_intel.local_probe_entries(16).await,
            ban_intel.remote_probe_entries(16).await,
        )
    } else {
        (Vec::new(), Vec::new())
    };

    let tracey_guard = if let Some(tracey_guard) = &service.tracey_guard {
        Some(tracey_guard.snapshot().await)
    } else {
        None
    };
    let slurm = service.slurm.snapshot().await;
    let continuum_autoscaler = if let Some(autoscaler) = &service.continuum_autoscaler {
        Some(autoscaler.snapshot().await)
    } else {
        None
    };
    let continuum_assessment = if let Some(assessment) = &service.continuum_assessment {
        Some(assessment.snapshot().await)
    } else {
        None
    };
    let mut continuum_telemetry = if let Some(continuum) = &service.continuum_telemetry {
        Some(continuum.snapshot().await)
    } else {
        None
    };
    let resource_forecast = if let Some(forecast) = &service.resource_forecast {
        Some(forecast.snapshot().await)
    } else {
        None
    };
    let loader_threats = if let Some(loader_threats) = &service.loader_threats {
        loader_threats.snapshot().await
    } else {
        None
    };
    let probe_watch = aggregate_probe_watch_snapshot(service).await;
    let continuum_loop = Some(derive_continuum_loop_snapshot(
        continuum_autoscaler.as_ref(),
        continuum_assessment.as_ref(),
        continuum_telemetry.as_ref(),
        tracey_guard.as_ref(),
        loader_threats.as_ref(),
        slurm.as_ref(),
    ));
    let local_probe = role.prometheus_probe.clone();
    let (mut location, peer_locations) = crate::location::infer_cluster_locations(
        &service.agent_id,
        role,
        service.status_addr.as_deref(),
        &presence,
    );
    if location.agent_version.is_none() {
        location.agent_version = Some(service.agent_version.clone());
    }
    if let Some(continuum) = continuum_telemetry.as_mut() {
        merge_continuum_snapshot(continuum, &location, tracey_guard.as_ref());
    }
    let blocked_ip_locations = crate::location::infer_blocked_ip_locations(
        &ban_snapshot.local_entries,
        &ban_snapshot.remote_entries,
        &local_probe_entries,
        &remote_probe_entries,
        &location,
        &peer_locations,
    );
    if let Some(ban_intel) = &service.ban_intel {
        publish_blocked_ip_probe_intel(ban_intel, &blocked_ip_locations).await;
    }

    StatusSnapshot {
        ts_ms: now_ms(),
        status: Some(status_for_posture(state.posture)),
        agent_id: service.agent_id.clone(),
        agent_version: Some(service.agent_version.clone()),
        status_addr: service.status_addr.clone(),
        is_coordinator: role.is_coordinator,
        leader_rank: role.leader_rank,
        leader_count: role.leader_count,
        proxy_agent_id: role.proxy_agent_id.clone(),
        proxy_addr: role.proxy_addr.clone(),
        proxy_latency_ms: role.proxy_latency_ms,
        is_prometheus_exporter: role.is_prometheus_exporter,
        prometheus_exporter_agent_id: role.prometheus_exporter_agent_id.clone(),
        prometheus_exporter_addr: role.prometheus_exporter_addr.clone(),
        prometheus_exporter_latency_ms: role.prometheus_exporter_latency_ms,
        prometheus_exporter_bandwidth_mbps: role.prometheus_exporter_bandwidth_mbps,
        local_prometheus_probe_ready: local_probe.as_ref().map(|probe| probe.ready),
        local_prometheus_latency_ms: local_probe.as_ref().map(|probe| probe.latency_ms),
        local_prometheus_bandwidth_mbps: local_probe.as_ref().map(|probe| probe.bandwidth_mbps),
        posture: format!("{:?}", state.posture),
        decision_threshold: state.decision_threshold,
        active_response: state.active_response,
        shutdown_enabled: state.shutdown_enabled,
        update_enabled: state.update_enabled,
        telemetry_enabled: state.telemetry_enabled,
        discovery_enabled: state.discovery_enabled,
        tracey_ban_local_bans: ban_snapshot.local_ban_count,
        tracey_ban_remote_bans: ban_snapshot.remote_ban_count,
        tracey_ban_remote_agents: ban_snapshot.remote_agents,
        tracey_ban_local_entries: ban_snapshot
            .local_entries
            .iter()
            .map(|entry| format!("{}:{} ({})", entry.jail, entry.ip, entry.ban_count))
            .collect(),
        tracey_ban_remote_entries: ban_snapshot
            .remote_entries
            .iter()
            .map(|entry| format!("{}:{} ({})", entry.jail, entry.ip, entry.ban_count))
            .collect(),
        blocked_ip_locations,
        tracey_guard,
        slurm,
        continuum_autoscaler,
        continuum_assessment,
        continuum_telemetry,
        resource_forecast,
        continuum_loop,
        loader_threats,
        ai_lab: service.ai_lab.clone(),
        probe_watch,
        location,
        peer_locations,
    }
}

async fn publish_blocked_ip_probe_intel(
    ban_intel: &crate::tracey_ban::BanIntelHub,
    blocked_ip_locations: &[crate::location::BlockedIpLocationSnapshot],
) {
    for entry in blocked_ip_locations {
        if entry.probe.status != "cached" || entry.probe.origin != "local" {
            continue;
        }
        let Some(sampled_at_ms) = entry.probe.sampled_at_ms else {
            continue;
        };
        let _ = ban_intel
            .update_local_probe_observation(crate::tracey_ban::BanProbeAdvertisementEntry {
                ip: entry.ip.clone(),
                sampled_at_ms,
                mode: entry.probe.mode.clone(),
                open_ports: entry.probe.open_ports.clone(),
            })
            .await;
    }
}

fn status_for_posture(posture: crate::governance::Posture) -> String {
    match posture {
        crate::governance::Posture::Relaxed | crate::governance::Posture::Balanced => {
            "healthy".to_string()
        }
        crate::governance::Posture::Strict => "degraded".to_string(),
        crate::governance::Posture::Lockdown => "offline".to_string(),
    }
}

fn merge_continuum_snapshot(
    snapshot: &mut crate::continuum_telemetry::ContinuumTelemetrySnapshot,
    location: &AgentLocationSnapshot,
    tracey_guard: Option<&crate::tracey_guard::TraceyGuardStatusSnapshot>,
) {
    if snapshot.identity.host.trim().is_empty() && !location.host.trim().is_empty() {
        snapshot.identity.host = location.host.clone();
    }
    fill_continuum_location(&mut snapshot.identity.site, location.site.as_ref());
    fill_continuum_location(&mut snapshot.identity.building, location.building.as_ref());
    fill_continuum_location(&mut snapshot.identity.room, location.room.as_ref());
    fill_continuum_location(&mut snapshot.identity.network, location.network.as_ref());
    fill_continuum_location(&mut snapshot.identity.physical, location.physical.as_ref());
    fill_continuum_location(&mut snapshot.identity.zone, location.geo.as_ref());

    let Some(guard) = tracey_guard else {
        return;
    };

    let by_gpu: HashMap<_, _> = guard
        .gpu_health
        .iter()
        .map(|entry| (entry.gpu_id.as_str(), entry))
        .collect();

    for gpu in &mut snapshot.gpus {
        if let Some(view) = by_gpu.get(gpu.gpu_id.as_str()) {
            gpu.guard_state = Some(format!("{:?}", view.state).to_ascii_lowercase());
            gpu.reliability_score = Some(view.reliability_score.clamp(0.0, 1.0));
            gpu.probe_fail_count = Some(view.probe_fail_count);
            gpu.probe_error_count = Some(view.probe_error_count);
            gpu.consecutive_failures = Some(view.consecutive_failures);
            gpu.sm_count = Some(view.sm_count);
            gpu.last_guard_reason = Some(view.last_reason.clone());
            gpu.last_guard_transition_ms = Some(view.last_transition_ms);
            gpu.last_guard_risk = Some(view.last_risk.clamp(0.0, 1.0));
            gpu.last_guard_confidence = Some(view.last_confidence.clamp(0.0, 1.0));
        }
    }
}

fn fill_continuum_location(
    target: &mut Option<String>,
    guess: Option<&crate::location::LocationGuess>,
) {
    if target.is_some() {
        return;
    }
    let Some(guess) = guess else {
        return;
    };
    if guess.label.trim().is_empty() {
        return;
    }
    *target = Some(guess.label.clone());
}

fn normalize_url(addr: &str, path: &str) -> String {
    let addr = addr.trim_end_matches('/');
    let path = path.trim_start_matches('/');
    if addr.starts_with("http://") || addr.starts_with("https://") {
        format!("{}/{}", addr, path)
    } else {
        format!("http://{}/{}", addr, path)
    }
}

fn validate_proxy_snapshot(snapshot: &StatusSnapshot) -> Result<(), String> {
    if snapshot.agent_id.trim().is_empty() {
        return Err("agent_id is empty".to_string());
    }
    if snapshot.agent_id.len() > STATUS_MAX_AGENT_ID_LEN {
        return Err(format!("agent_id too long (>{})", STATUS_MAX_AGENT_ID_LEN));
    }
    if snapshot.leader_count == 0 {
        return Err("leader_count must be > 0".to_string());
    }
    if snapshot.leader_rank != usize::MAX && snapshot.leader_rank >= snapshot.leader_count {
        return Err("leader_rank must be less than leader_count".to_string());
    }
    if !(0.0..=1.0).contains(&snapshot.decision_threshold) {
        return Err("decision_threshold out of range [0,1]".to_string());
    }
    Ok(())
}

fn parse_proxy_snapshot(body: &str) -> Result<StatusSnapshot, ProxySnapshotParseError> {
    let snapshot = match serde_json::from_str::<StatusSnapshot>(body) {
        Ok(snapshot) => snapshot,
        Err(err) => {
            let (snapshot, affinity) = parse_proxy_snapshot_lossy(body)
                .map_err(|_| ProxySnapshotParseError::Syntax(err))?;
            tracing::info!(affinity, "proxy status payload recovered with fuzzy parser");
            snapshot
        }
    };
    validate_proxy_snapshot(&snapshot).map_err(ProxySnapshotParseError::Semantics)?;
    Ok(snapshot)
}

fn parse_proxy_snapshot_lossy(body: &str) -> Result<(StatusSnapshot, f64), String> {
    let root = peer_compat::parse_str(body).map_err(|err| err.to_string())?;
    let fields = [
        SchemaField {
            aliases: &["agent_id", "agentId", "node_id", "nodeId", "id"],
            required: true,
            weight: 2.0,
        },
        SchemaField {
            aliases: &["posture", "status", "health"],
            required: false,
            weight: 1.0,
        },
        SchemaField {
            aliases: &[
                "decision_threshold",
                "decisionThreshold",
                "threshold",
                "risk_threshold",
            ],
            required: false,
            weight: 1.2,
        },
        SchemaField {
            aliases: &["leader_count", "leaderCount", "leaders"],
            required: false,
            weight: 0.8,
        },
        SchemaField {
            aliases: &["proxy_addr", "proxyAddr", "status_addr", "statusAddr"],
            required: false,
            weight: 0.8,
        },
    ];
    let matched = peer_compat::best_object(&root, &fields, 1.6, 4)
        .ok_or_else(|| "payload did not resemble a Tracey status snapshot".to_string())?;
    let map = matched.map;

    let agent_id = peer_compat::value_for(map, &["agent_id", "agentId", "node_id", "nodeId", "id"])
        .and_then(peer_compat::coerce_string)
        .ok_or_else(|| "missing agent identifier".to_string())?;

    let posture = peer_compat::value_for(map, &["posture", "mode"])
        .and_then(peer_compat::coerce_string)
        .unwrap_or_else(|| "Balanced".to_string());
    let status =
        peer_compat::value_for(map, &["status", "health"]).and_then(peer_compat::coerce_string);
    let decision_threshold = peer_compat::value_for(
        map,
        &[
            "decision_threshold",
            "decisionThreshold",
            "threshold",
            "risk_threshold",
        ],
    )
    .and_then(peer_compat::coerce_unit_interval)
    .unwrap_or(0.75);
    let leader_count = peer_compat::value_for(map, &["leader_count", "leaderCount", "leaders"])
        .and_then(peer_compat::coerce_usize)
        .unwrap_or(1)
        .max(1);

    Ok((
        StatusSnapshot {
            ts_ms: peer_compat::value_for(
                map,
                &["ts_ms", "timestamp_ms", "timestamp", "updated_ms"],
            )
            .and_then(peer_compat::coerce_u64)
            .unwrap_or_else(now_ms),
            status,
            agent_id,
            agent_version: peer_compat::value_for(
                map,
                &["agent_version", "agentVersion", "version", "build_version"],
            )
            .and_then(peer_compat::coerce_string),
            status_addr: peer_compat::value_for(
                map,
                &["status_addr", "statusAddr", "status_url", "statusUrl"],
            )
            .and_then(peer_compat::coerce_string),
            is_coordinator: peer_compat::value_for(
                map,
                &["is_coordinator", "isCoordinator", "leader", "coordinator"],
            )
            .and_then(peer_compat::coerce_bool)
            .unwrap_or(false),
            leader_rank: peer_compat::value_for(map, &["leader_rank", "leaderRank", "rank"])
                .and_then(peer_compat::coerce_usize)
                .unwrap_or(0),
            leader_count,
            proxy_agent_id: peer_compat::value_for(
                map,
                &["proxy_agent_id", "proxyAgentId", "proxy_id", "proxyId"],
            )
            .and_then(peer_compat::coerce_string),
            proxy_addr: peer_compat::value_for(
                map,
                &["proxy_addr", "proxyAddr", "proxy_url", "proxyUrl"],
            )
            .and_then(peer_compat::coerce_string),
            proxy_latency_ms: peer_compat::value_for(
                map,
                &["proxy_latency_ms", "proxyLatencyMs", "proxy_latency"],
            )
            .and_then(peer_compat::coerce_u64),
            is_prometheus_exporter: peer_compat::value_for(
                map,
                &[
                    "is_prometheus_exporter",
                    "isPrometheusExporter",
                    "prometheus_exporter",
                ],
            )
            .and_then(peer_compat::coerce_bool)
            .unwrap_or(false),
            prometheus_exporter_agent_id: peer_compat::value_for(
                map,
                &[
                    "prometheus_exporter_agent_id",
                    "prometheusExporterAgentId",
                    "exporter_agent_id",
                ],
            )
            .and_then(peer_compat::coerce_string),
            prometheus_exporter_addr: peer_compat::value_for(
                map,
                &[
                    "prometheus_exporter_addr",
                    "prometheusExporterAddr",
                    "exporter_addr",
                ],
            )
            .and_then(peer_compat::coerce_string),
            prometheus_exporter_latency_ms: peer_compat::value_for(
                map,
                &[
                    "prometheus_exporter_latency_ms",
                    "prometheusExporterLatencyMs",
                    "exporter_latency_ms",
                ],
            )
            .and_then(peer_compat::coerce_u64),
            prometheus_exporter_bandwidth_mbps: peer_compat::value_for(
                map,
                &[
                    "prometheus_exporter_bandwidth_mbps",
                    "prometheusExporterBandwidthMbps",
                    "exporter_bandwidth_mbps",
                ],
            )
            .and_then(peer_compat::coerce_f64),
            local_prometheus_probe_ready: peer_compat::value_for(
                map,
                &[
                    "local_prometheus_probe_ready",
                    "localPrometheusProbeReady",
                    "probe_ready",
                ],
            )
            .and_then(peer_compat::coerce_bool),
            local_prometheus_latency_ms: peer_compat::value_for(
                map,
                &[
                    "local_prometheus_latency_ms",
                    "localPrometheusLatencyMs",
                    "probe_latency_ms",
                ],
            )
            .and_then(peer_compat::coerce_u64),
            local_prometheus_bandwidth_mbps: peer_compat::value_for(
                map,
                &[
                    "local_prometheus_bandwidth_mbps",
                    "localPrometheusBandwidthMbps",
                    "probe_bandwidth_mbps",
                ],
            )
            .and_then(peer_compat::coerce_f64),
            posture,
            decision_threshold,
            active_response: peer_compat::value_for(
                map,
                &["active_response", "activeResponse", "response_enabled"],
            )
            .and_then(peer_compat::coerce_bool)
            .unwrap_or(false),
            shutdown_enabled: peer_compat::value_for(map, &["shutdown_enabled", "shutdownEnabled"])
                .and_then(peer_compat::coerce_bool)
                .unwrap_or(false),
            update_enabled: peer_compat::value_for(map, &["update_enabled", "updateEnabled"])
                .and_then(peer_compat::coerce_bool)
                .unwrap_or(false),
            telemetry_enabled: peer_compat::value_for(
                map,
                &["telemetry_enabled", "telemetryEnabled"],
            )
            .and_then(peer_compat::coerce_bool)
            .unwrap_or(false),
            discovery_enabled: peer_compat::value_for(
                map,
                &["discovery_enabled", "discoveryEnabled"],
            )
            .and_then(peer_compat::coerce_bool)
            .unwrap_or(false),
            tracey_ban_local_bans: peer_compat::value_for(
                map,
                &["tracey_ban_local_bans", "traceyBanLocalBans", "local_bans"],
            )
            .and_then(peer_compat::coerce_usize)
            .unwrap_or(0),
            tracey_ban_remote_bans: peer_compat::value_for(
                map,
                &[
                    "tracey_ban_remote_bans",
                    "traceyBanRemoteBans",
                    "remote_bans",
                ],
            )
            .and_then(peer_compat::coerce_usize)
            .unwrap_or(0),
            tracey_ban_remote_agents: peer_compat::value_for(
                map,
                &[
                    "tracey_ban_remote_agents",
                    "traceyBanRemoteAgents",
                    "remote_agents",
                ],
            )
            .and_then(peer_compat::coerce_usize)
            .unwrap_or(0),
            tracey_ban_local_entries: peer_compat::value_for(
                map,
                &[
                    "tracey_ban_local_entries",
                    "traceyBanLocalEntries",
                    "local_entries",
                ],
            )
            .map(peer_compat::coerce_string_vec)
            .unwrap_or_default(),
            tracey_ban_remote_entries: peer_compat::value_for(
                map,
                &[
                    "tracey_ban_remote_entries",
                    "traceyBanRemoteEntries",
                    "remote_entries",
                ],
            )
            .map(peer_compat::coerce_string_vec)
            .unwrap_or_default(),
            blocked_ip_locations: parse_array_field(
                map,
                &[
                    "blocked_ip_locations",
                    "blockedIpLocations",
                    "ban_ip_locations",
                    "banIpLocations",
                ],
            ),
            tracey_guard: parse_object_field(map, &["tracey_guard", "traceyGuard"]),
            slurm: parse_object_field(map, &["slurm", "slurm_status", "slurmSnapshot"]),
            continuum_autoscaler: parse_object_field(
                map,
                &["continuum_autoscaler", "continuumAutoscaler", "autoscaler"],
            ),
            continuum_assessment: parse_object_field(
                map,
                &[
                    "continuum_assessment",
                    "continuumAssessment",
                    "compromise_assessment",
                    "compromiseAssessment",
                ],
            ),
            continuum_telemetry: parse_object_field(
                map,
                &["continuum_telemetry", "continuumTelemetry", "continuum"],
            ),
            resource_forecast: parse_object_field(
                map,
                &["resource_forecast", "resourceForecast", "forecast"],
            ),
            continuum_loop: parse_object_field(
                map,
                &[
                    "continuum_loop",
                    "continuumLoop",
                    "adaptive_loop",
                    "adaptiveLoop",
                ],
            ),
            loader_threats: parse_object_field(
                map,
                &[
                    "loader_threats",
                    "loaderThreats",
                    "loader_security",
                    "loaderSecurity",
                ],
            ),
            ai_lab: parse_object_field(map, &["ai_lab", "aiLab"]).unwrap_or_default(),
            probe_watch: parse_object_field(map, &["probe_watch", "probeWatch"]),
            location: parse_object_field(map, &["location", "agent_location"]).unwrap_or_default(),
            peer_locations: parse_array_field(map, &["peer_locations", "peerLocations", "peers"]),
        },
        matched.score,
    ))
}

fn parse_object_field<T>(map: &Map<String, Value>, aliases: &[&str]) -> Option<T>
where
    T: DeserializeOwned,
{
    peer_compat::value_for(map, aliases)
        .cloned()
        .and_then(|value| serde_json::from_value(value).ok())
}

fn parse_array_field<T>(map: &Map<String, Value>, aliases: &[&str]) -> Vec<T>
where
    T: DeserializeOwned,
{
    peer_compat::value_for(map, aliases)
        .and_then(peer_compat::value_as_array)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|value| serde_json::from_value(value).ok())
        .collect()
}

fn body_preview(body: &str, max: usize) -> String {
    let end = body
        .char_indices()
        .nth(max)
        .map(|(idx, _)| idx)
        .unwrap_or(body.len());
    body[..end].replace('\n', "\\n").replace('\r', "\\r")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthSystem;
    use crate::bus::EventBus;
    use crate::capabilities::Capabilities;
    use crate::config::Config;
    use crate::gpu::GpuBackendConfig;
    use crate::shutdown::Shutdown;
    use crate::storage::Storage;
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use axum::{Json, routing::get};
    use proptest::prelude::*;
    use std::path::PathBuf;
    use std::time::Duration;
    use tower::util::ServiceExt;

    struct TraceyGuardRouteHarness {
        app: Router,
        runtime: crate::tracey_guard::TraceyGuardRuntimeHandle,
        shutdown: Shutdown,
        log_path: PathBuf,
        session_handle: Option<tokio::task::JoinHandle<()>>,
    }

    impl TraceyGuardRouteHarness {
        async fn cleanup(self) {
            self.shutdown.trigger();
            tokio::time::sleep(Duration::from_millis(25)).await;
            if let Some(handle) = self.session_handle {
                handle.abort();
            }
            let _ = tokio::fs::remove_file(&self.log_path).await;
        }
    }

    async fn tracey_guard_harness() -> TraceyGuardRouteHarness {
        let mut cfg = Config::default();
        cfg.agent_id = "status-test-agent".to_string();
        cfg.tracey_guard.synthetic_devices = 1;
        cfg.tracey_guard.max_devices = 1;
        tracey_guard_harness_with_config(cfg, None).await
    }

    async fn tracey_guard_harness_with_config(
        cfg: Config,
        session_handle: Option<tokio::task::JoinHandle<()>>,
    ) -> TraceyGuardRouteHarness {
        let coordination = Coordination::new(
            cfg.agent_id.clone(),
            cfg.coordination.clone(),
            &cfg.discovery.shared_key,
            Capabilities {
                os: "linux".to_string(),
                arch: "x86_64".to_string(),
                cpu_cores: 4,
                tags: vec!["test".to_string()],
            },
            "test-version".to_string(),
        );
        let coordination_role = coordination.role_handle();
        let governance_state =
            Arc::new(tokio::sync::RwLock::new(GovernanceState::from_config(&cfg)));
        let auth = AuthSystem::from_config(&cfg.auth).status_gate();

        let log_path = std::env::temp_dir().join(format!(
            "tracey-status-tracey-guard-{}-{}.jsonl",
            std::process::id(),
            now_ms()
        ));
        let mut storage_cfg = cfg.storage.clone();
        storage_cfg.log_path = log_path.clone();

        let (shutdown, shutdown_listener) = Shutdown::new();
        let storage = Storage::new(storage_cfg, shutdown_listener.clone())
            .await
            .expect("storage should start");
        let bus = EventBus::new(64);
        let runtime = crate::tracey_guard::spawn_tracey_guard(
            cfg.tracey_guard.clone(),
            GpuBackendConfig {
                sysfs_enabled: false,
                nvml_enabled: false,
                rocm_enabled: false,
                max_devices: 1,
            },
            bus.clone(),
            storage.clone(),
            shutdown_listener,
        );

        TraceyGuardRouteHarness {
            app: status_router(StatusService {
                agent_id: cfg.agent_id.clone(),
                agent_version: "test-version".to_string(),
                coordination,
                coordination_role,
                governance_state,
                client: reqwest::Client::new(),
                status_addr: Some("http://127.0.0.1:48000".to_string()),
                auth,
                probe_watch: crate::probe_watch::ProbeWatchHandle::enabled("status", bus, storage),
                telemetry_http_probe_watch: None,
                telemetry_grpc_probe_watch: None,
                loader_probe_watch: None,
                ban_intel: None,
                tracey_ban: None,
                tracey_guard: Some(runtime.clone()),
                slurm: crate::slurm::SlurmRuntimeHandle::default(),
                prometheus_export: None,
                continuum_autoscaler: None,
                continuum_assessment: None,
                continuum_telemetry: None,
                resource_forecast: None,
                loader_threats: None,
                ai_lab: crate::ai_lab::AiLabStatusSnapshot::from_config(&cfg.ai_lab),
            }),
            runtime,
            shutdown,
            log_path,
            session_handle,
        }
    }

    async fn spawn_session_server(
        status: StatusCode,
        payload: Value,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock session server");
        let addr = listener.local_addr().expect("mock session server addr");
        let app = Router::new().route(
            "/api/session",
            get(move || {
                let payload = payload.clone();
                async move { (status, Json(payload)) }
            }),
        );
        let handle = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("run mock session server");
        });
        (format!("http://{}", addr), handle)
    }

    async fn request_json(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
        let response = app
            .clone()
            .oneshot(request)
            .await
            .expect("router should respond");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("response body should read");
        let value = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).expect("response body should be valid json")
        };
        (status, value)
    }

    async fn wait_for_runtime_snapshot(
        runtime: &crate::tracey_guard::TraceyGuardRuntimeHandle,
    ) -> crate::tracey_guard::TraceyGuardStatusSnapshot {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let snapshot = runtime.snapshot().await;
                if snapshot.summary.total_devices > 0
                    && snapshot.control.max_parallel_tasks > 0
                    && !snapshot.gpu_health.is_empty()
                {
                    return snapshot;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("tracey_guard runtime should publish a snapshot")
    }

    #[tokio::test]
    async fn tracey_guard_route_returns_runtime_snapshot() {
        let harness = tracey_guard_harness().await;
        let expected = wait_for_runtime_snapshot(&harness.runtime).await;

        let (status, body) = request_json(
            &harness.app,
            Request::builder()
                .uri("/tracey_guard")
                .body(Body::empty())
                .expect("request"),
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["summary"]["enabled"], Value::Bool(true));
        assert_eq!(
            body["summary"]["total_devices"].as_u64(),
            Some(expected.summary.total_devices as u64)
        );
        assert_eq!(
            body["control"]["max_parallel_tasks"].as_u64(),
            Some(expected.control.max_parallel_tasks as u64)
        );
        assert_eq!(
            body["gpu_health"]
                .as_array()
                .map(|entries| entries.len())
                .unwrap_or_default(),
            expected.gpu_health.len()
        );

        harness.cleanup().await;
    }

    #[tokio::test]
    async fn tracey_guard_control_route_updates_runtime_controls() {
        let harness = tracey_guard_harness().await;
        wait_for_runtime_snapshot(&harness.runtime).await;

        let (status, body) = request_json(
            &harness.app,
            Request::builder()
                .method("POST")
                .uri("/control/tracey_guard")
                .header("content-type", "application/json")
                .extension(ConnectInfo(loopback_peer()))
                .body(Body::from(
                    serde_json::json!({
                        "enabled": false,
                        "deep_dive": true,
                        "tmr_enabled": false,
                        "overhead_budget_pct": 7.5,
                        "max_parallel_tasks": 8,
                        "force_scan": true
                    })
                    .to_string(),
                ))
                .expect("request"),
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["control"]["enabled"], Value::Bool(false));
        assert_eq!(body["control"]["deep_dive"], Value::Bool(true));
        assert_eq!(body["control"]["tmr_enabled"], Value::Bool(false));
        assert_eq!(body["control"]["overhead_budget_pct"].as_f64(), Some(7.5));
        assert_eq!(body["control"]["max_parallel_tasks"].as_u64(), Some(8));
        assert!(
            body["control"]["force_scan_epoch"]
                .as_u64()
                .unwrap_or_default()
                >= 1
        );

        let reflected = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let (status, body) = request_json(
                    &harness.app,
                    Request::builder()
                        .uri("/tracey_guard")
                        .body(Body::empty())
                        .expect("request"),
                )
                .await;
                if status == StatusCode::OK
                    && body["control"]["enabled"] == Value::Bool(false)
                    && body["control"]["deep_dive"] == Value::Bool(true)
                    && body["control"]["tmr_enabled"] == Value::Bool(false)
                    && body["control"]["max_parallel_tasks"].as_u64() == Some(8)
                    && body["control"]["force_scan_epoch"]
                        .as_u64()
                        .unwrap_or_default()
                        >= 1
                    && body["summary"]["enabled"] == Value::Bool(false)
                {
                    return body;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("tracey_guard route should reflect updated controls");

        assert_eq!(reflected["summary"]["enabled"], Value::Bool(false));
        assert_eq!(
            reflected["control"]["overhead_budget_pct"].as_f64(),
            Some(7.5)
        );

        harness.cleanup().await;
    }

    #[tokio::test]
    async fn tracey_guard_routes_enforce_observe_vs_control_access() {
        let (base_url, session_handle) = spawn_session_server(
            StatusCode::OK,
            serde_json::json!({
                "authenticated": true,
                "user": "observer",
                "role": "user",
                "groups": ["user"],
                "service_access": {
                    "tracey": {
                        "service_key": "tracey",
                        "access_level": "none",
                        "public_access_level": "observe"
                    }
                }
            }),
        )
        .await;
        let mut cfg = Config::default();
        cfg.agent_id = "status-authz-test-agent".to_string();
        cfg.tracey_guard.synthetic_devices = 1;
        cfg.tracey_guard.max_devices = 1;
        cfg.auth.mode = "token".to_string();
        cfg.auth.token.session_url = Some(format!("{}/api/session", base_url));
        let harness = tracey_guard_harness_with_config(cfg, Some(session_handle)).await;
        wait_for_runtime_snapshot(&harness.runtime).await;

        let (observe_status, _) = request_json(
            &harness.app,
            Request::builder()
                .uri("/tracey_guard")
                .header("authorization", "Bearer observe-token")
                .body(Body::empty())
                .expect("request"),
        )
        .await;
        assert_eq!(observe_status, StatusCode::OK);

        let (control_status, _) = request_json(
            &harness.app,
            Request::builder()
                .method("POST")
                .uri("/control/tracey_guard")
                .header("authorization", "Bearer observe-token")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "enabled": false
                    })
                    .to_string(),
                ))
                .expect("request"),
        )
        .await;
        assert_eq!(control_status, StatusCode::FORBIDDEN);

        harness.cleanup().await;
    }

    fn loopback_peer() -> SocketAddr {
        "127.0.0.1:50000".parse().expect("loopback addr")
    }

    fn remote_peer() -> SocketAddr {
        "192.0.2.10:50000".parse().expect("remote addr")
    }

    fn random_token() -> String {
        crate::update::tests::operator_key()
    }

    /// Sends one request and returns its status. `peer` becomes the
    /// connection's `ConnectInfo`, as `into_make_service_with_connect_info`
    /// would set it.
    async fn route_status(
        app: &Router,
        method: &str,
        uri: &str,
        token: Option<&str>,
        peer: Option<SocketAddr>,
    ) -> StatusCode {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        if let Some(peer) = peer {
            builder = builder.extension(ConnectInfo(peer));
        }
        let body = if method == "POST" {
            builder = builder.header("content-type", "application/json");
            Body::from("{}")
        } else {
            Body::empty()
        };
        app.clone()
            .oneshot(builder.body(body).expect("request"))
            .await
            .expect("router should respond")
            .status()
    }

    async fn auth_harness(
        mode: &str,
        protect_status: bool,
        static_token: Option<String>,
    ) -> TraceyGuardRouteHarness {
        let mut cfg = Config::default();
        cfg.agent_id = format!("status-auth-{mode}-{protect_status}");
        cfg.tracey_guard.synthetic_devices = 1;
        cfg.tracey_guard.max_devices = 1;
        cfg.auth.mode = mode.to_string();
        cfg.auth.protect_status = protect_status;
        cfg.auth.token.static_token = static_token;
        tracey_guard_harness_with_config(cfg, None).await
    }

    const CONTROL_ROUTES: [&str; 2] = ["/control/tracey_ban", "/control/tracey_guard"];

    #[tokio::test]
    async fn control_routes_require_auth_even_when_status_is_unprotected() {
        // swarmhpc production: token auth with protect_status=false.
        let token = random_token();
        let harness = auth_harness("token", false, Some(token.clone())).await;
        wait_for_runtime_snapshot(&harness.runtime).await;

        // Read-only status stays open, as protect_status=false intends.
        assert_eq!(
            route_status(
                &harness.app,
                "GET",
                "/tracey_guard",
                None,
                Some(remote_peer())
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            route_status(&harness.app, "GET", "/status", None, Some(remote_peer())).await,
            StatusCode::OK
        );

        for route in CONTROL_ROUTES {
            for peer in [Some(remote_peer()), Some(loopback_peer()), None] {
                assert_eq!(
                    route_status(&harness.app, "POST", route, None, peer).await,
                    StatusCode::UNAUTHORIZED,
                    "{route} without a token from {peer:?}"
                );
                assert_eq!(
                    route_status(&harness.app, "POST", route, Some("wrong-token"), peer).await,
                    StatusCode::UNAUTHORIZED,
                    "{route} with a wrong token from {peer:?}"
                );
            }
        }
        // A valid control token still works; TraceyBan is not running in
        // this harness, so its route answers 404 only after auth passes.
        assert_eq!(
            route_status(
                &harness.app,
                "POST",
                "/control/tracey_guard",
                Some(&token),
                Some(remote_peer())
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            route_status(
                &harness.app,
                "POST",
                "/control/tracey_ban",
                Some(&token),
                Some(remote_peer())
            )
            .await,
            StatusCode::NOT_FOUND
        );

        harness.cleanup().await;
    }

    #[tokio::test]
    async fn protect_status_true_still_protects_reads_and_control() {
        let token = random_token();
        let harness = auth_harness("token", true, Some(token.clone())).await;
        wait_for_runtime_snapshot(&harness.runtime).await;

        assert_eq!(
            route_status(
                &harness.app,
                "GET",
                "/tracey_guard",
                None,
                Some(remote_peer())
            )
            .await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            route_status(
                &harness.app,
                "GET",
                "/tracey_guard",
                Some(&token),
                Some(remote_peer())
            )
            .await,
            StatusCode::OK
        );
        for route in CONTROL_ROUTES {
            assert_eq!(
                route_status(&harness.app, "POST", route, None, Some(remote_peer())).await,
                StatusCode::UNAUTHORIZED
            );
        }

        harness.cleanup().await;
    }

    #[tokio::test]
    async fn auth_off_serves_control_to_loopback_only() {
        for protect_status in [true, false] {
            let harness = auth_harness("off", protect_status, None).await;
            wait_for_runtime_snapshot(&harness.runtime).await;

            assert_eq!(
                route_status(
                    &harness.app,
                    "GET",
                    "/tracey_guard",
                    None,
                    Some(remote_peer())
                )
                .await,
                StatusCode::OK
            );
            for route in CONTROL_ROUTES {
                assert_eq!(
                    route_status(&harness.app, "POST", route, None, Some(remote_peer())).await,
                    StatusCode::FORBIDDEN,
                    "{route} from a remote peer with auth off"
                );
                assert_eq!(
                    route_status(&harness.app, "POST", route, None, None).await,
                    StatusCode::FORBIDDEN,
                    "{route} from an unknown peer with auth off"
                );
            }
            assert_eq!(
                route_status(
                    &harness.app,
                    "POST",
                    "/control/tracey_guard",
                    None,
                    Some(loopback_peer())
                )
                .await,
                StatusCode::OK
            );

            harness.cleanup().await;
        }
    }

    #[tokio::test]
    async fn status_snapshot_surfaces_probe_watch_alerts() {
        let harness = tracey_guard_harness().await;
        wait_for_runtime_snapshot(&harness.runtime).await;

        let (status, body) = request_json(
            &harness.app,
            Request::builder()
                .uri("/status")
                .header("x-neuralmimicry-redteam", "live-probe")
                .header("x-neuralmimicry-run-id", "test-run")
                .header("user-agent", "NeuralMimicry-RedTeam/0.1")
                .body(Body::empty())
                .expect("request"),
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        assert!(
            body["probe_watch"]["recent_alerts"]
                .as_array()
                .is_some_and(|alerts| !alerts.is_empty())
        );
        assert!(
            body["probe_watch"]["recent_alerts"]
                .as_array()
                .unwrap_or(&Vec::new())
                .iter()
                .any(|alert| {
                    alert["classification"].as_str() == Some("cooperative_probe")
                        || alert["classification"].as_str() == Some("path_scan")
                })
        );

        harness.cleanup().await;
    }

    #[test]
    fn parse_proxy_snapshot_rejects_semantic_violations() {
        let payload = serde_json::json!({
            "ts_ms": 1,
            "agent_id": "peer-a",
            "is_coordinator": false,
            "leader_rank": 0,
            "leader_count": 0,
            "proxy_agent_id": null,
            "proxy_addr": null,
            "proxy_latency_ms": null,
            "posture": "Balanced",
            "decision_threshold": 0.5,
            "active_response": false,
            "shutdown_enabled": false,
            "update_enabled": true,
            "telemetry_enabled": true,
            "discovery_enabled": true,
            "tracey_ban_local_bans": 0,
            "tracey_ban_remote_bans": 0,
            "tracey_ban_remote_agents": 0,
            "tracey_ban_local_entries": [],
            "tracey_ban_remote_entries": []
        })
        .to_string();

        match parse_proxy_snapshot(&payload) {
            Err(ProxySnapshotParseError::Semantics(reason)) => {
                assert!(reason.contains("leader_count"));
            }
            _ => panic!("expected semantic error for invalid leader_count"),
        }
    }

    #[test]
    fn parse_proxy_snapshot_recovers_wrapped_camel_case_payload() {
        let payload = serde_json::json!({
            "response": {
                "statusSnapshot": {
                    "timestamp_ms": "99",
                    "agentId": "peer-a",
                    "agentVersion": "2.3.4",
                    "statusUrl": "https://peer-a.example/status",
                    "leaderCount": "2",
                    "leaderRank": "1",
                    "proxyAddr": "https://leader.example/status",
                    "proxyLatencyMs": "18",
                    "decisionThreshold": "62%",
                    "posture": "Strict",
                    "activeResponse": "yes",
                    "shutdownEnabled": "false",
                    "updateEnabled": "true",
                    "telemetryEnabled": "true",
                    "discoveryEnabled": "true",
                    "traceyBanLocalBans": "1",
                    "traceyBanRemoteBans": "2",
                    "traceyBanRemoteAgents": "1",
                    "traceyBanLocalEntries": ["ssh:192.0.2.10 (2)"],
                    "traceyBanRemoteEntries": ["api:192.0.2.11 (1)"],
                    "peerLocations": [
                        {
                            "agent_id": "peer-b",
                            "host": "peer-b",
                            "relation": "peer"
                        }
                    ]
                }
            }
        })
        .to_string();

        let snapshot = parse_proxy_snapshot(&payload).expect("payload should recover");

        assert_eq!(snapshot.agent_id, "peer-a");
        assert_eq!(snapshot.agent_version.as_deref(), Some("2.3.4"));
        assert_eq!(snapshot.decision_threshold, 0.62);
        assert!(snapshot.active_response);
        assert_eq!(snapshot.leader_count, 2);
        assert_eq!(snapshot.peer_locations.len(), 1);
        assert_eq!(snapshot.proxy_latency_ms, Some(18));
    }

    proptest! {
        #[test]
        fn proxy_payload_parser_is_panic_safe(body in ".{0,2048}") {
            let _ = parse_proxy_snapshot(&body);
        }

        #[test]
        fn proxy_payload_semantic_validator_is_panic_safe(
            agent_id in ".{0,220}",
            leader_rank in 0usize..20usize,
            leader_count in 0usize..20usize,
            decision_threshold in -5.0f64..5.0f64,
            local_entries in prop::collection::vec(".{0,64}", 0..16),
            remote_entries in prop::collection::vec(".{0,64}", 0..16),
        ) {
            let body = serde_json::json!({
                "ts_ms": 1,
                "agent_id": agent_id,
                "is_coordinator": false,
                "leader_rank": leader_rank,
                "leader_count": leader_count,
                "proxy_agent_id": null,
                "proxy_addr": null,
                "proxy_latency_ms": null,
                "posture": "Balanced",
                "decision_threshold": decision_threshold,
                "active_response": false,
                "shutdown_enabled": false,
                "update_enabled": true,
                "telemetry_enabled": true,
                "discovery_enabled": true,
                "tracey_ban_local_bans": 0,
                "tracey_ban_remote_bans": 0,
                "tracey_ban_remote_agents": 0,
                "tracey_ban_local_entries": local_entries,
                "tracey_ban_remote_entries": remote_entries
            })
            .to_string();

            let _ = parse_proxy_snapshot(&body);
        }
    }
}
