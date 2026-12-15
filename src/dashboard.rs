use crate::ai_lab::AiLabStatusSnapshot;
use crate::autoscaler::ContinuumAutoscalerSnapshot;
use crate::config::{Config, StatusConfig, StorageConfig};
use crate::continuum_assessment::ContinuumAssessmentSnapshot;
use crate::continuum_loop::ContinuumLoopSnapshot;
use crate::continuum_telemetry::ContinuumTelemetrySnapshot;
use crate::event::{Event, EventKind, Severity, now_ms};
use crate::governance::GovernanceUpdate;
use crate::location::{
    AgentLocationSnapshot, BlockedIpLocationSnapshot, infer_single_agent_location,
};
use crate::security::Action;
use crate::slurm::SlurmSnapshot;
use crate::storage::BanUpdateRecord;
use crate::swarm::Decision;
use crate::tracey_guard::TraceyGuardStatusSnapshot;
use crossterm::cursor;
use crossterm::event::{self, Event as CEvent, KeyCode, KeyEventKind};
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::backend::CrosstermBackend;
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Sparkline, Table, Wrap};
use reqwest::blocking::Client;
use serde::Deserialize;
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

const DEFAULT_REFRESH_MS: u64 = 1_000;
const DEFAULT_TAIL_BYTES: usize = 512 * 1024;
const MAX_TAIL_LINES: usize = 700;
const HISTORY_POINTS: usize = 64;
const MAX_ACTIVITY_ROWS: usize = 10;
const MAX_PROCESS_ROWS: usize = 5;
const MAX_GPU_ROWS: usize = 4;
const MAX_DISK_ROWS: usize = 3;
const MAX_BAN_LINES: usize = 6;
const MAX_CLUSTER_PRESSURE: usize = 3;
const MAX_TELEMETRY_GPU_ROWS: usize = 6;
const MAX_TELEMETRY_ACTION_ROWS: usize = 8;
const MAX_TELEMETRY_EXECUTION_ROWS: usize = 8;
const MAX_TELEMETRY_SENSOR_ROWS: usize = 4;
const MIN_TUI_WIDTH: u16 = 120;
const MIN_TUI_HEIGHT: u16 = 33;

pub fn run_tracey_top(args: Vec<String>) -> Result<(), Box<dyn Error>> {
    run_dashboard(args, "tracey-top")
}

pub fn run_tracey_tui(args: Vec<String>) -> Result<(), Box<dyn Error>> {
    run_dashboard(strip_dashboard_flag(args), "tracey --tui")
}

fn run_dashboard(args: Vec<String>, invocation: &str) -> Result<(), Box<dyn Error>> {
    let config = Config::try_load()?;
    let mut options = TopOptions::parse(&args, &config)?;
    if options.show_help {
        print_help(&config, invocation);
        return Ok(());
    }

    let client = Client::builder()
        .timeout(Duration::from_millis(1_200))
        .build()?;
    resolve_attach_target(&mut options, &client);

    let mut app = TraceyTopApp::new(options);
    app.refresh(&client);

    let mut terminal = TerminalSession::enter()?;
    loop {
        terminal.draw(|frame| draw_ui(frame, &app))?;

        if event::poll(app.time_until_refresh())? {
            if let CEvent::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Release {
                    continue;
                }
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => break,
                    KeyCode::Char('r') => app.refresh(&client),
                    KeyCode::Tab | KeyCode::Right => app.next_page(),
                    KeyCode::BackTab | KeyCode::Left => app.previous_page(),
                    KeyCode::Char('1') => app.set_page(DashboardPage::Overview),
                    KeyCode::Char('2') => app.set_page(DashboardPage::Locations),
                    KeyCode::Char('3') => app.set_page(DashboardPage::Telemetry),
                    KeyCode::Char('4') => app.set_page(DashboardPage::AiLab),
                    _ => {}
                }
            }
        }

        if app.refresh_due() {
            app.refresh(&client);
        }
    }

    Ok(())
}

fn strip_dashboard_flag(args: Vec<String>) -> Vec<String> {
    let mut filtered = Vec::with_capacity(args.len());
    if let Some(program) = args.first() {
        filtered.push(program.clone());
    }
    filtered.extend(args.into_iter().skip(1).filter(|arg| arg != "--tui"));
    filtered
}

#[derive(Clone, Debug)]
struct TopOptions {
    status_url: String,
    log_path: Option<PathBuf>,
    refresh_interval: Duration,
    auth_token: Option<String>,
    tail_bytes: usize,
    show_help: bool,
    status_explicit: bool,
    log_path_explicit: bool,
    attach_label: Option<String>,
}

impl TopOptions {
    fn parse(args: &[String], config: &Config) -> Result<Self, Box<dyn Error>> {
        let mut status_url = default_status_url(config);
        let mut log_path = Some(config.storage.log_path.clone());
        let mut refresh_interval = Duration::from_millis(DEFAULT_REFRESH_MS);
        let mut auth_token = None;
        let mut tail_bytes = DEFAULT_TAIL_BYTES;
        let mut show_help = false;
        let mut status_explicit = false;
        let mut log_path_explicit = false;

        let mut idx = 1;
        while idx < args.len() {
            match args[idx].as_str() {
                "--status" => {
                    idx += 1;
                    let value = args.get(idx).ok_or("missing value for --status")?;
                    status_url = normalize_status_url(value);
                    status_explicit = true;
                }
                "--log-path" => {
                    idx += 1;
                    let value = args.get(idx).ok_or("missing value for --log-path")?;
                    log_path = Some(PathBuf::from(value));
                    log_path_explicit = true;
                }
                "--no-log" => {
                    log_path = None;
                    log_path_explicit = true;
                }
                "--refresh-ms" => {
                    idx += 1;
                    let value = args.get(idx).ok_or("missing value for --refresh-ms")?;
                    let millis = value.parse::<u64>()?;
                    refresh_interval = Duration::from_millis(millis.max(250));
                }
                "--bearer" => {
                    idx += 1;
                    let value = args.get(idx).ok_or("missing value for --bearer")?;
                    auth_token = Some(value.to_string());
                }
                "--tail-bytes" => {
                    idx += 1;
                    let value = args.get(idx).ok_or("missing value for --tail-bytes")?;
                    tail_bytes = value.parse::<usize>()?.max(16 * 1024);
                }
                "--help" | "-h" => {
                    show_help = true;
                }
                other => {
                    return Err(format!("unrecognized argument '{other}'").into());
                }
            }
            idx += 1;
        }

        Ok(Self {
            status_url,
            log_path,
            refresh_interval,
            auth_token,
            tail_bytes,
            show_help,
            status_explicit,
            log_path_explicit,
            attach_label: None,
        })
    }
}

#[derive(Clone, Debug)]
struct LocalAgentAttach {
    pid: u32,
    status_url: String,
    log_path: Option<PathBuf>,
    label: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct AttachConfigFile {
    status: AttachStatusConfigFile,
    storage: AttachStorageConfigFile,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
struct AttachStatusConfigFile {
    enabled: bool,
    listen_addr: Option<String>,
}

impl Default for AttachStatusConfigFile {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: None,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct AttachStorageConfigFile {
    log_path: Option<PathBuf>,
}

fn resolve_attach_target(options: &mut TopOptions, client: &Client) {
    if options.status_explicit && options.log_path_explicit {
        return;
    }

    let Some(local_agent) = detect_local_agent_attach(client, options.auth_token.as_deref()) else {
        return;
    };

    if !options.status_explicit {
        options.status_url = local_agent.status_url.clone();
    }
    if !options.log_path_explicit {
        options.log_path = local_agent.log_path.clone();
    }
    options.attach_label = Some(local_agent.label);
}

fn detect_local_agent_attach(
    client: &Client,
    auth_token: Option<&str>,
) -> Option<LocalAgentAttach> {
    let current_pid = std::process::id();
    // sysinfo 0.40: System::new() fails on unsupported platforms; without a
    // process list there is no local agent to attach to.
    let mut system = System::new().ok()?;
    system.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing()
            .with_cmd(UpdateKind::OnlyIfNotSet)
            .with_cwd(UpdateKind::OnlyIfNotSet)
            .with_environ(UpdateKind::OnlyIfNotSet)
            .with_exe(UpdateKind::OnlyIfNotSet),
    );

    let mut candidates = Vec::new();
    for (pid, process) in system.processes() {
        let pid = pid.as_u32();
        if pid == current_pid {
            continue;
        }
        if !is_local_tracey_agent_process(process.name(), process.cmd()) {
            continue;
        }
        if let Some(candidate) = build_local_agent_attach(process, pid) {
            candidates.push(candidate);
        }
    }

    candidates.sort_by(|left, right| right.pid.cmp(&left.pid));
    candidates
        .into_iter()
        .find(|candidate| probe_status_endpoint(client, &candidate.status_url, auth_token))
}

fn is_local_tracey_agent_process(name: &std::ffi::OsStr, cmd: &[OsString]) -> bool {
    let name = name.to_string_lossy().to_ascii_lowercase();
    let cmd_parts: Vec<String> = cmd
        .iter()
        .map(|part| part.to_string_lossy().to_string())
        .collect();
    let first = cmd_parts
        .first()
        .map(|value| file_name_of(value))
        .unwrap_or_default();
    let is_tracey_binary = matches!(name.as_str(), "tracey" | "tracey-core")
        || matches!(first.as_str(), "tracey" | "tracey-core");

    if !is_tracey_binary {
        return false;
    }
    if cmd_parts
        .iter()
        .any(|arg| arg == "--tui" || arg == "sign-update")
    {
        return false;
    }
    if cmd_parts
        .iter()
        .any(|arg| matches!(arg.as_str(), "--version" | "-V" | "--supervisor"))
    {
        return false;
    }
    true
}

fn build_local_agent_attach(process: &sysinfo::Process, pid: u32) -> Option<LocalAgentAttach> {
    let cwd = process
        .cwd()
        .map(Path::to_path_buf)
        .or_else(|| read_proc_cwd(pid));
    let mut env_map = parse_process_environ(process.environ());
    if env_map.is_empty() {
        env_map = read_proc_environ(pid);
    }
    let attach_cfg = load_attach_config(&env_map, cwd.as_deref());
    if !attach_cfg.status.enabled {
        return None;
    }

    let listen_addr = attach_cfg
        .status
        .listen_addr
        .clone()
        .unwrap_or_else(|| StatusConfig::default().listen_addr);
    let status_url = normalize_status_url(&listen_addr);

    let log_path = resolve_agent_log_path(&env_map, &attach_cfg, cwd.as_deref());
    let display_cwd = cwd
        .as_ref()
        .map(|path| truncate(&path.display().to_string(), 22))
        .unwrap_or_else(|| "?".to_string());
    let label = format!("local agent pid {pid} {display_cwd}");

    Some(LocalAgentAttach {
        pid,
        status_url,
        log_path,
        label,
    })
}

fn parse_process_environ(values: &[OsString]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for raw in values {
        let raw = raw.to_string_lossy();
        let Some((key, value)) = raw.split_once('=') else {
            continue;
        };
        map.insert(key.to_string(), value.to_string());
    }
    map
}

fn read_proc_cwd(pid: u32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/cwd")).ok()
}

fn read_proc_environ(pid: u32) -> HashMap<String, String> {
    let Ok(bytes) = std::fs::read(format!("/proc/{pid}/environ")) else {
        return HashMap::new();
    };

    let mut map = HashMap::new();
    for raw in bytes.split(|byte| *byte == b'\0') {
        if raw.is_empty() {
            continue;
        }
        let raw = String::from_utf8_lossy(raw);
        let Some((key, value)) = raw.split_once('=') else {
            continue;
        };
        map.insert(key.to_string(), value.to_string());
    }
    map
}

fn load_attach_config(env_map: &HashMap<String, String>, cwd: Option<&Path>) -> AttachConfigFile {
    let Some(raw_path) = env_map.get("TRACEY_CONFIG") else {
        return AttachConfigFile::default();
    };
    let path = resolve_process_path(PathBuf::from(raw_path), cwd);
    let Ok(body) = std::fs::read_to_string(&path) else {
        return AttachConfigFile::default();
    };
    serde_json::from_str::<AttachConfigFile>(&body).unwrap_or_default()
}

fn resolve_agent_log_path(
    env_map: &HashMap<String, String>,
    attach_cfg: &AttachConfigFile,
    cwd: Option<&Path>,
) -> Option<PathBuf> {
    let raw = env_map
        .get("TRACEY_STORAGE_PATH")
        .or_else(|| env_map.get("NM_STORAGE_PATH"))
        .map(PathBuf::from)
        .or_else(|| attach_cfg.storage.log_path.clone())
        .unwrap_or_else(|| StorageConfig::default().log_path);
    let path = resolve_process_path(raw, cwd);
    path.exists().then_some(path)
}

fn resolve_process_path(path: PathBuf, cwd: Option<&Path>) -> PathBuf {
    if path.is_absolute() {
        path
    } else if let Some(cwd) = cwd {
        cwd.join(path)
    } else {
        path
    }
}

fn probe_status_endpoint(client: &Client, status_url: &str, auth_token: Option<&str>) -> bool {
    let mut request = client.get(status_url);
    if let Some(token) = auth_token {
        request = request.bearer_auth(token);
    }
    match request.send() {
        Ok(response) => {
            response.status().is_success()
                || response.status() == reqwest::StatusCode::UNAUTHORIZED
                || response.status() == reqwest::StatusCode::FORBIDDEN
        }
        Err(_) => false,
    }
}

fn file_name_of(value: &str) -> String {
    Path::new(value)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(value)
        .to_ascii_lowercase()
}

fn print_help(config: &Config, invocation: &str) {
    println!(
        "{invocation}\n\nUsage:\n  {invocation} [--status <url>] [--bearer <token>] [--log-path <path> | --no-log]\n             [--refresh-ms <ms>] [--tail-bytes <bytes>]\n\nDefaults:\n  status url : {}\n  log path   : {}\n  refresh    : {}ms\n  tail bytes : {}\n\nNotes:\n  auto attach: prefers a reachable local tracey agent when --status is omitted\n  transport  : loopback targets default to http, other no-scheme targets default to https\n  header     : shows the active status transport as 🔒 https or 🔓 http\n  overview   : page 1 includes the closed-loop plan/ramp/optimise/repeat summary\n  location   : page 2 renders the inferred cluster map and location evidence\n  telemetry  : page 3 renders Continuum host, gpu, action, and probe telemetry\n  ai-lab     : page 4 renders lab policy and typed action/evidence records\n  minimum tty: {}x{}\n\nKeys:\n  q, Esc       quit\n  r            refresh immediately\n  Tab, ←/→     switch page\n  1 / 2 / 3 / 4 jump to overview, locations, telemetry, or ai-lab\n",
        default_status_url(config),
        config.storage.log_path.display(),
        DEFAULT_REFRESH_MS,
        DEFAULT_TAIL_BYTES,
        MIN_TUI_WIDTH,
        MIN_TUI_HEIGHT
    );
}

fn default_status_url(config: &Config) -> String {
    let raw = config
        .status
        .public_addr
        .as_deref()
        .unwrap_or(config.status.listen_addr.as_str());
    normalize_status_url(raw)
}

fn normalize_status_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    let (scheme, rest) =
        split_status_scheme(trimmed).unwrap_or((preferred_status_scheme(trimmed), trimmed));
    let rewritten = rewrite_unspecified_status_host(rest);

    let url = format!("{scheme}{rewritten}");
    if url.trim_end_matches('/').ends_with("/status") {
        url
    } else {
        format!("{}/status", url.trim_end_matches('/'))
    }
}

fn split_status_scheme(raw: &str) -> Option<(&'static str, &str)> {
    if let Some(value) = raw.strip_prefix("http://") {
        Some(("http://", value))
    } else if let Some(value) = raw.strip_prefix("https://") {
        Some(("https://", value))
    } else {
        None
    }
}

fn preferred_status_scheme(raw: &str) -> &'static str {
    if is_local_status_target(raw) {
        "http://"
    } else {
        "https://"
    }
}

fn is_local_status_target(raw: &str) -> bool {
    let authority = raw.split('/').next().unwrap_or(raw).trim();
    if authority.is_empty() {
        return false;
    }

    let host = status_authority_host(authority);
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }

    let host = host.trim_matches('[').trim_matches(']');
    host.parse::<IpAddr>()
        .map(|ip| ip.is_loopback() || ip.is_unspecified())
        .unwrap_or(false)
}

fn status_authority_host(authority: &str) -> &str {
    if let Some(host) = authority.strip_prefix('[') {
        return host.split(']').next().unwrap_or(host);
    }

    if authority.bytes().filter(|byte| *byte == b':').count() > 1 {
        authority
    } else {
        authority.split(':').next().unwrap_or(authority)
    }
}

fn rewrite_unspecified_status_host(rest: &str) -> String {
    if let Some(port) = rest.strip_prefix("0.0.0.0:") {
        format!("127.0.0.1:{port}")
    } else if rest == "0.0.0.0" {
        "127.0.0.1".to_string()
    } else if let Some(port) = rest.strip_prefix("[::]:") {
        format!("[::1]:{port}")
    } else if rest == "[::]" || rest == "::" {
        "[::1]".to_string()
    } else {
        rest.to_string()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StatusTransport {
    Secure,
    Insecure,
}

impl StatusTransport {
    fn from_url(url: &str) -> Self {
        if url.trim_start().starts_with("https://") {
            Self::Secure
        } else {
            Self::Insecure
        }
    }

    fn badge(self) -> &'static str {
        match self {
            Self::Secure => "🔒 https",
            Self::Insecure => "🔓 http",
        }
    }

    fn color(self, theme: Theme) -> Color {
        match self {
            Self::Secure => theme.good,
            Self::Insecure => theme.bad,
        }
    }
}

#[derive(Clone, Debug)]
struct TraceyTopApp {
    options: TopOptions,
    page: DashboardPage,
    status: Option<StatusSnapshot>,
    log_view: LogView,
    status_error: Option<String>,
    log_error: Option<String>,
    last_refresh: Instant,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DashboardPage {
    Overview,
    Locations,
    Telemetry,
    AiLab,
}

impl DashboardPage {
    fn next(self) -> Self {
        match self {
            Self::Overview => Self::Locations,
            Self::Locations => Self::Telemetry,
            Self::Telemetry => Self::AiLab,
            Self::AiLab => Self::Overview,
        }
    }

    fn previous(self) -> Self {
        self.next()
    }

    fn label(self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::Locations => "locations",
            Self::Telemetry => "telemetry",
            Self::AiLab => "ai-lab",
        }
    }

    fn shortcut(self) -> &'static str {
        match self {
            Self::Overview => "1/4",
            Self::Locations => "2/4",
            Self::Telemetry => "3/4",
            Self::AiLab => "4/4",
        }
    }
}

impl TraceyTopApp {
    fn new(options: TopOptions) -> Self {
        Self {
            last_refresh: Instant::now() - options.refresh_interval,
            options,
            page: DashboardPage::Overview,
            status: None,
            log_view: LogView::default(),
            status_error: None,
            log_error: None,
        }
    }

    fn refresh_due(&self) -> bool {
        self.last_refresh.elapsed() >= self.options.refresh_interval
    }

    fn time_until_refresh(&self) -> Duration {
        self.options
            .refresh_interval
            .saturating_sub(self.last_refresh.elapsed())
    }

    fn next_page(&mut self) {
        self.page = self.page.next();
    }

    fn previous_page(&mut self) {
        self.page = self.page.previous();
    }

    fn set_page(&mut self, page: DashboardPage) {
        self.page = page;
    }

    fn refresh(&mut self, client: &Client) {
        self.last_refresh = Instant::now();

        match fetch_status(client, &self.options) {
            Ok(status) => {
                self.status = Some(status);
                self.status_error = None;
            }
            Err(err) => {
                self.status_error = Some(err.to_string());
            }
        }

        if let Some(path) = &self.options.log_path {
            match read_log_view(path, self.options.tail_bytes) {
                Ok(log_view) => {
                    self.log_view = log_view;
                    self.log_error = None;
                }
                Err(err) => {
                    self.log_error = Some(err.to_string());
                }
            }
        } else {
            self.log_view = LogView::default();
            self.log_error = None;
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
struct StatusSnapshot {
    ts_ms: u64,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    status_addr: Option<String>,
    agent_id: String,
    #[serde(default)]
    agent_version: Option<String>,
    is_coordinator: bool,
    leader_rank: usize,
    leader_count: usize,
    #[serde(default)]
    proxy_agent_id: Option<String>,
    #[serde(default)]
    proxy_addr: Option<String>,
    #[serde(default)]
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
    #[serde(default)]
    tracey_ban_local_entries: Vec<String>,
    #[serde(default)]
    tracey_ban_remote_entries: Vec<String>,
    #[serde(default)]
    blocked_ip_locations: Vec<BlockedIpLocationSnapshot>,
    #[serde(default)]
    tracey_guard: Option<TraceyGuardStatusSnapshot>,
    #[serde(default)]
    slurm: Option<SlurmSnapshot>,
    #[serde(default)]
    continuum_autoscaler: Option<ContinuumAutoscalerSnapshot>,
    #[serde(default)]
    continuum_assessment: Option<ContinuumAssessmentSnapshot>,
    #[serde(default)]
    continuum_telemetry: Option<ContinuumTelemetrySnapshot>,
    #[serde(default)]
    continuum_loop: Option<ContinuumLoopSnapshot>,
    #[serde(default)]
    ai_lab: AiLabStatusSnapshot,
    #[serde(default)]
    location: AgentLocationSnapshot,
    #[serde(default)]
    peer_locations: Vec<AgentLocationSnapshot>,
}

fn fetch_status(client: &Client, options: &TopOptions) -> Result<StatusSnapshot, Box<dyn Error>> {
    let mut request = client.get(&options.status_url);
    if let Some(token) = &options.auth_token {
        request = request.bearer_auth(token);
    }
    let response = request.send()?;
    if !response.status().is_success() {
        return Err(format!("status request failed with {}", response.status()).into());
    }
    Ok(response.json::<StatusSnapshot>()?)
}

#[derive(Clone, Debug, Default)]
struct LogView {
    cpu_history: Vec<u64>,
    mem_history: Vec<u64>,
    net_history: Vec<u64>,
    risk_history: Vec<u64>,
    last_cpu_pct: Option<f64>,
    last_mem_pct: Option<f64>,
    last_net_rx_bps: Option<f64>,
    last_net_tx_bps: Option<f64>,
    process_rows: Vec<ProcessRow>,
    gpu_rows: Vec<GpuRow>,
    disk_rows: Vec<DiskRow>,
    activity_rows: Vec<ActivityRow>,
    ai_lab_rows: Vec<LabActivityRow>,
    last_log_ts_ms: Option<u64>,
}

#[derive(Clone, Debug, Default)]
struct ProcessRow {
    pid: u32,
    name: String,
    cpu_pct: Option<f64>,
    mem_bytes: Option<f64>,
    io_bps: Option<f64>,
}

#[derive(Clone, Debug, Default)]
struct GpuRow {
    id: String,
    name: String,
    source: String,
    util_pct: Option<f64>,
    temp_c: Option<f64>,
    power_w: Option<f64>,
}

#[derive(Clone, Debug, Default)]
struct DiskRow {
    mount: String,
    used_ratio: Option<f64>,
    used_bytes: Option<f64>,
    total_bytes: Option<f64>,
}

#[derive(Clone, Debug)]
struct ActivityRow {
    ts_ms: u64,
    kind: &'static str,
    item: String,
    score: Option<f64>,
    detail: String,
    tone: Tone,
}

#[derive(Clone, Debug)]
struct LabActivityRow {
    ts_ms: u64,
    kind: String,
    scenario_id: String,
    actor: String,
    action: String,
    target: String,
    detail: String,
    tone: Tone,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Tone {
    Good,
    Warn,
    Bad,
    Info,
    #[default]
    Neutral,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct RawLogRecord {
    #[serde(rename = "type")]
    record_type: String,
    payload: Value,
}

fn read_log_view(path: &Path, tail_bytes: usize) -> io::Result<LogView> {
    let lines = read_tail_lines(path, tail_bytes, MAX_TAIL_LINES)?;
    Ok(build_log_view(&lines))
}

fn read_tail_lines(path: &Path, tail_bytes: usize, max_lines: usize) -> io::Result<Vec<String>> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let start = len.saturating_sub(tail_bytes as u64);
    file.seek(SeekFrom::Start(start))?;

    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<&str> = text.lines().collect();
    if start > 0 && !text.starts_with('\n') && !text.starts_with('\r') && !lines.is_empty() {
        lines.remove(0);
    }

    let mut selected = Vec::new();
    for line in lines.into_iter().rev().take(max_lines).rev() {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            selected.push(trimmed.to_string());
        }
    }
    Ok(selected)
}

fn build_log_view(lines: &[String]) -> LogView {
    let mut cpu_history = Vec::new();
    let mut mem_history = Vec::new();
    let mut risk_history = Vec::new();
    let mut net_by_ts: BTreeMap<u64, (f64, f64)> = BTreeMap::new();
    let mut processes: HashMap<u32, ProcessRow> = HashMap::new();
    let mut gpus: HashMap<String, GpuRow> = HashMap::new();
    let mut disks: HashMap<String, DiskRow> = HashMap::new();
    let mut activity_rows = Vec::new();
    let mut ai_lab_rows = Vec::new();
    let mut last_log_ts_ms = None;

    for line in lines {
        let Ok(raw) = serde_json::from_str::<RawLogRecord>(line) else {
            continue;
        };
        match raw.record_type.as_str() {
            "event" => {
                if let Ok(event) = serde_json::from_value::<Event>(raw.payload) {
                    last_log_ts_ms = max_u64(last_log_ts_ms, Some(event.ts_ms));
                    ingest_event(
                        &event,
                        &mut cpu_history,
                        &mut mem_history,
                        &mut net_by_ts,
                        &mut processes,
                        &mut gpus,
                        &mut disks,
                        &mut activity_rows,
                    );
                }
            }
            "decision" => {
                if let Ok(decision) = serde_json::from_value::<Decision>(raw.payload) {
                    last_log_ts_ms = max_u64(last_log_ts_ms, Some(decision.ts_ms));
                    push_history(
                        &mut risk_history,
                        (decision.mean_risk.clamp(0.0, 1.0) * 100.0) as u64,
                    );
                    activity_rows.push(ActivityRow {
                        ts_ms: decision.ts_ms,
                        kind: "DECISION",
                        item: format!(
                            "{} {}",
                            short_event_kind(decision.kind),
                            short_action(decision.action)
                        ),
                        score: Some(decision.mean_risk),
                        detail: truncate(
                            &format!(
                                "conf {:.2} quorum {}/{} {}",
                                decision.mean_confidence,
                                decision.quorum,
                                decision.agents,
                                decision.reason
                            ),
                            64,
                        ),
                        tone: tone_for_action(decision.action),
                    });
                }
            }
            "governance_update" => {
                if let Ok(update) = serde_json::from_value::<GovernanceUpdate>(raw.payload) {
                    last_log_ts_ms = max_u64(last_log_ts_ms, Some(update.ts_ms));
                    activity_rows.push(ActivityRow {
                        ts_ms: update.ts_ms,
                        kind: "POSTURE",
                        item: format!("{:?}", update.posture),
                        score: Some(update.support_ratio),
                        detail: truncate(
                            &format!("votes {} {}", update.total_votes, update.reason),
                            64,
                        ),
                        tone: posture_tone(&format!("{:?}", update.posture)),
                    });
                }
            }
            "ban_update" => {
                if let Ok(update) = serde_json::from_value::<BanUpdateRecord>(raw.payload) {
                    last_log_ts_ms = max_u64(last_log_ts_ms, Some(update.ts_ms));
                    let action = if update.banned { "ban" } else { "unban" };
                    activity_rows.push(ActivityRow {
                        ts_ms: update.ts_ms,
                        kind: "BAN",
                        item: format!("{} {}", action, update.ip),
                        score: update.fuzzy_risk,
                        detail: truncate(&format!("{} {}", update.jail, update.reason), 64),
                        tone: if update.banned { Tone::Bad } else { Tone::Good },
                    });
                }
            }
            "update_record" => {
                if let Ok(update) =
                    serde_json::from_value::<crate::update::UpdateRecord>(raw.payload)
                {
                    last_log_ts_ms = max_u64(last_log_ts_ms, Some(update.ts_ms));
                    activity_rows.push(ActivityRow {
                        ts_ms: update.ts_ms,
                        kind: "UPDATE",
                        item: update.status,
                        score: None,
                        detail: truncate(
                            &format!(
                                "{} {}",
                                update.version.unwrap_or_else(|| "unknown".to_string()),
                                update.detail
                            ),
                            64,
                        ),
                        tone: Tone::Info,
                    });
                }
            }
            "security_event" | "action_proposal" | "action_decision" | "action_result" => {
                if let Some(row) = parse_ai_lab_row(raw.record_type.as_str(), &raw.payload) {
                    last_log_ts_ms = max_u64(last_log_ts_ms, Some(row.ts_ms));
                    ai_lab_rows.push(row);
                }
            }
            _ => {}
        }
    }

    let mut net_history = Vec::new();
    for (_, (rx_bps, tx_bps)) in net_by_ts.iter().rev().take(HISTORY_POINTS).rev() {
        net_history.push((rx_bps + tx_bps).round() as u64);
    }
    let (last_net_rx_bps, last_net_tx_bps) = net_by_ts
        .iter()
        .last()
        .map(|(_, value)| (Some(value.0), Some(value.1)))
        .unwrap_or((None, None));

    activity_rows.sort_by(|left, right| right.ts_ms.cmp(&left.ts_ms));
    activity_rows.truncate(MAX_ACTIVITY_ROWS);
    ai_lab_rows.sort_by(|left, right| right.ts_ms.cmp(&left.ts_ms));
    ai_lab_rows.truncate(MAX_ACTIVITY_ROWS);

    let mut process_rows: Vec<ProcessRow> = processes.into_values().collect();
    process_rows.sort_by(compare_process_rows);
    process_rows.truncate(MAX_PROCESS_ROWS);

    let mut gpu_rows: Vec<GpuRow> = gpus.into_values().collect();
    gpu_rows.sort_by(compare_gpu_rows);
    gpu_rows.truncate(MAX_GPU_ROWS);

    let mut disk_rows: Vec<DiskRow> = disks.into_values().collect();
    disk_rows.sort_by(compare_disk_rows);
    disk_rows.truncate(MAX_DISK_ROWS);

    LogView {
        last_cpu_pct: cpu_history.last().copied().map(|value| value as f64),
        last_mem_pct: mem_history.last().copied().map(|value| value as f64),
        cpu_history,
        mem_history,
        net_history,
        risk_history,
        last_net_rx_bps,
        last_net_tx_bps,
        process_rows,
        gpu_rows,
        disk_rows,
        activity_rows,
        ai_lab_rows,
        last_log_ts_ms,
    }
}

fn parse_ai_lab_row(record_type: &str, payload: &Value) -> Option<LabActivityRow> {
    let ts_ms = match record_type {
        "security_event" => json_u64(payload, "timestamp_ms"),
        "action_decision" => json_u64(payload, "decided_at_ms"),
        "action_result" => json_u64(payload, "finished_at_ms"),
        _ => None,
    }
    .or_else(|| json_u64(payload, "started_at_ms"))
    .unwrap_or_else(now_ms);
    let scenario_id = json_string(payload, "scenario_id").unwrap_or_else(|| "unknown".to_string());
    let actor = json_string(payload, "actor").unwrap_or_else(|| "-".to_string());
    let action = json_string(payload, "action")
        .or_else(|| json_string(payload, "event_type"))
        .unwrap_or_else(|| record_type.to_string());
    let target = payload
        .get("target")
        .and_then(|target| {
            json_string(target, "host")
                .or_else(|| json_string(target, "ip"))
                .or_else(|| json_string(target, "role"))
        })
        .or_else(|| json_string(payload, "host"))
        .or_else(|| json_string(payload, "destination_ip"))
        .unwrap_or_else(|| "-".to_string());
    let detail = json_string(payload, "reason")
        .or_else(|| json_string(payload, "summary"))
        .or_else(|| json_string(payload, "rationale"))
        .or_else(|| {
            payload
                .get("attributes")
                .and_then(|attrs| json_string(attrs, "detail"))
        })
        .unwrap_or_else(|| record_type.to_string());
    let tone = match record_type {
        "action_decision" if payload.get("permitted").and_then(Value::as_bool) == Some(false) => {
            Tone::Bad
        }
        "action_result" if payload.get("executed").and_then(Value::as_bool) == Some(false) => {
            Tone::Warn
        }
        "security_event" => Tone::Info,
        _ => Tone::Neutral,
    };

    Some(LabActivityRow {
        ts_ms,
        kind: record_type.replace('_', " "),
        scenario_id,
        actor,
        action,
        target,
        detail: truncate(&detail, 80),
        tone,
    })
}

fn json_string(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(|value| match value {
        Value::String(raw) => Some(raw.clone()),
        Value::Number(raw) => Some(raw.to_string()),
        Value::Bool(raw) => Some(raw.to_string()),
        _ => None,
    })
}

fn json_u64(value: &Value, key: &str) -> Option<u64> {
    value.get(key).and_then(Value::as_u64)
}

#[allow(clippy::too_many_arguments)]
fn ingest_event(
    event: &Event,
    cpu_history: &mut Vec<u64>,
    mem_history: &mut Vec<u64>,
    net_by_ts: &mut BTreeMap<u64, (f64, f64)>,
    processes: &mut HashMap<u32, ProcessRow>,
    gpus: &mut HashMap<String, GpuRow>,
    disks: &mut HashMap<String, DiskRow>,
    activity_rows: &mut Vec<ActivityRow>,
) {
    if event.source == "embedded" {
        ingest_embedded_event(
            event,
            cpu_history,
            mem_history,
            net_by_ts,
            processes,
            gpus,
            disks,
        );
        return;
    }

    if event.severity == Severity::Low && event.kind == EventKind::SystemMetric {
        return;
    }

    let metric = event.attributes.get("metric").cloned().unwrap_or_default();
    let mut detail_parts = Vec::new();
    for key in [
        "process", "iface", "device", "mount", "gpu_id", "user", "action", "reason", "state",
    ] {
        if let Some(value) = event.attributes.get(key) {
            detail_parts.push(format!("{key}={value}"));
        }
    }
    if detail_parts.is_empty() {
        if let Some(value) = event.attributes.get("value") {
            detail_parts.push(format!("value={value}"));
        }
    }

    let item = if metric.is_empty() {
        event.source.clone()
    } else {
        format!("{} {}", event.source, metric)
    };

    activity_rows.push(ActivityRow {
        ts_ms: event.ts_ms,
        kind: "EVENT",
        item: truncate(&item, 28),
        score: Some(event.signal),
        detail: truncate(&detail_parts.join(" "), 64),
        tone: tone_for_severity(event.severity),
    });
}

fn ingest_embedded_event(
    event: &Event,
    cpu_history: &mut Vec<u64>,
    mem_history: &mut Vec<u64>,
    net_by_ts: &mut BTreeMap<u64, (f64, f64)>,
    processes: &mut HashMap<u32, ProcessRow>,
    gpus: &mut HashMap<String, GpuRow>,
    disks: &mut HashMap<String, DiskRow>,
) {
    let metric = event
        .attributes
        .get("metric")
        .map(String::as_str)
        .unwrap_or("");
    let value = parse_attr_f64(event, "value");
    match metric {
        "cpu_usage" => {
            push_history(
                cpu_history,
                value.unwrap_or(event.signal * 100.0).round() as u64,
            );
        }
        "mem_used" => {
            push_history(
                mem_history,
                (event.signal.clamp(0.0, 1.0) * 100.0).round() as u64,
            );
        }
        "net_rx_bps" => {
            if let Some(value) = value {
                net_by_ts.entry(event.ts_ms).or_default().0 += value;
            }
        }
        "net_tx_bps" => {
            if let Some(value) = value {
                net_by_ts.entry(event.ts_ms).or_default().1 += value;
            }
        }
        "process_cpu_percent" => {
            if let Some(pid) = parse_attr_u32(event, "pid") {
                let row = processes.entry(pid).or_insert_with(|| ProcessRow {
                    pid,
                    name: event
                        .attributes
                        .get("process")
                        .cloned()
                        .unwrap_or_else(|| "unknown".to_string()),
                    ..ProcessRow::default()
                });
                row.cpu_pct = value;
                if let Some(name) = event.attributes.get("process") {
                    row.name = name.clone();
                }
            }
        }
        "process_mem_rss_bytes" => {
            if let Some(pid) = parse_attr_u32(event, "pid") {
                let row = processes.entry(pid).or_insert_with(|| ProcessRow {
                    pid,
                    name: event
                        .attributes
                        .get("process")
                        .cloned()
                        .unwrap_or_else(|| "unknown".to_string()),
                    ..ProcessRow::default()
                });
                row.mem_bytes = value;
                if let Some(name) = event.attributes.get("process") {
                    row.name = name.clone();
                }
            }
        }
        "process_io_bps" => {
            if let Some(pid) = parse_attr_u32(event, "pid") {
                let row = processes.entry(pid).or_insert_with(|| ProcessRow {
                    pid,
                    name: event
                        .attributes
                        .get("process")
                        .cloned()
                        .unwrap_or_else(|| "unknown".to_string()),
                    ..ProcessRow::default()
                });
                row.io_bps = value;
                if let Some(name) = event.attributes.get("process") {
                    row.name = name.clone();
                }
            }
        }
        "gpu_util_percent" | "gpu_temp_c" | "gpu_power_w" => {
            let gpu_id = event
                .attributes
                .get("gpu_id")
                .cloned()
                .unwrap_or_else(|| "unknown".to_string());
            let row = gpus.entry(gpu_id.clone()).or_insert_with(|| GpuRow {
                id: gpu_id.clone(),
                name: event
                    .attributes
                    .get("gpu_name")
                    .cloned()
                    .unwrap_or_else(|| "gpu".to_string()),
                source: event
                    .attributes
                    .get("gpu_source")
                    .cloned()
                    .unwrap_or_else(|| "embedded".to_string()),
                ..GpuRow::default()
            });
            if let Some(name) = event.attributes.get("gpu_name") {
                row.name = name.clone();
            }
            if let Some(source) = event.attributes.get("gpu_source") {
                row.source = source.clone();
            }
            match metric {
                "gpu_util_percent" => row.util_pct = value,
                "gpu_temp_c" => row.temp_c = value,
                "gpu_power_w" => row.power_w = value,
                _ => {}
            }
        }
        "disk_used_bytes" | "disk_total_bytes" => {
            let mount = event
                .attributes
                .get("mount")
                .cloned()
                .unwrap_or_else(|| "/".to_string());
            let row = disks.entry(mount.clone()).or_insert_with(|| DiskRow {
                mount: mount.clone(),
                ..DiskRow::default()
            });
            if metric == "disk_used_bytes" {
                row.used_bytes = value;
                row.used_ratio = parse_attr_f64(event, "used_ratio").or(Some(event.signal));
            } else {
                row.total_bytes = value;
            }
        }
        _ => {}
    }
}

fn parse_attr_f64(event: &Event, key: &str) -> Option<f64> {
    event
        .attributes
        .get(key)
        .and_then(|value| value.parse::<f64>().ok())
}

fn parse_attr_u32(event: &Event, key: &str) -> Option<u32> {
    event
        .attributes
        .get(key)
        .and_then(|value| value.parse::<u32>().ok())
}

fn push_history(values: &mut Vec<u64>, value: u64) {
    values.push(value);
    if values.len() > HISTORY_POINTS {
        let drop = values.len() - HISTORY_POINTS;
        values.drain(0..drop);
    }
}

fn max_u64(left: Option<u64>, right: Option<u64>) -> Option<u64> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.max(right)),
        (Some(left), None) => Some(left),
        (None, Some(right)) => Some(right),
        (None, None) => None,
    }
}

fn compare_process_rows(left: &ProcessRow, right: &ProcessRow) -> Ordering {
    cmp_opt_desc(right.cpu_pct, left.cpu_pct)
        .then_with(|| cmp_opt_desc(right.mem_bytes, left.mem_bytes))
        .then_with(|| cmp_opt_desc(right.io_bps, left.io_bps))
        .then_with(|| left.name.cmp(&right.name))
}

fn compare_gpu_rows(left: &GpuRow, right: &GpuRow) -> Ordering {
    cmp_opt_desc(right.util_pct, left.util_pct)
        .then_with(|| cmp_opt_desc(right.temp_c, left.temp_c))
        .then_with(|| left.id.cmp(&right.id))
}

fn compare_disk_rows(left: &DiskRow, right: &DiskRow) -> Ordering {
    cmp_opt_desc(right.used_ratio, left.used_ratio)
        .then_with(|| cmp_opt_desc(right.used_bytes, left.used_bytes))
        .then_with(|| left.mount.cmp(&right.mount))
}

fn cmp_opt_desc(left: Option<f64>, right: Option<f64>) -> Ordering {
    match (left, right) {
        (Some(left), Some(right)) => left.partial_cmp(&right).unwrap_or(Ordering::Equal),
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => Ordering::Equal,
    }
}

fn short_event_kind(kind: EventKind) -> &'static str {
    match kind {
        EventKind::SystemMetric => "metric",
        EventKind::NetworkFlow => "net",
        EventKind::UserAction => "user",
        EventKind::AutomationAction => "auto",
        EventKind::Observability => "obs",
    }
}

fn short_action(action: Action) -> &'static str {
    match action {
        Action::Monitor => "monitor",
        Action::Alert => "alert",
        Action::Throttle => "throttle",
        Action::Isolate => "isolate",
        Action::Shutdown => "shutdown",
    }
}

fn tone_for_action(action: Action) -> Tone {
    match action {
        Action::Monitor => Tone::Neutral,
        Action::Alert => Tone::Warn,
        Action::Throttle | Action::Isolate | Action::Shutdown => Tone::Bad,
    }
}

fn tone_for_severity(severity: Severity) -> Tone {
    match severity {
        Severity::Low => Tone::Neutral,
        Severity::Medium => Tone::Info,
        Severity::High => Tone::Warn,
        Severity::Critical => Tone::Bad,
    }
}

fn posture_tone(posture: &str) -> Tone {
    match posture {
        "Relaxed" | "healthy" => Tone::Good,
        "Balanced" => Tone::Info,
        "Strict" | "degraded" => Tone::Warn,
        "Lockdown" | "offline" => Tone::Bad,
        _ => Tone::Neutral,
    }
}

#[derive(Clone, Copy)]
struct Theme {
    frame: Color,
    accent: Color,
    good: Color,
    warn: Color,
    bad: Color,
    muted: Color,
    text: Color,
    cpu: Color,
    mem: Color,
    net: Color,
    risk: Color,
}

impl Default for Theme {
    fn default() -> Self {
        Self {
            frame: Color::Rgb(70, 90, 110),
            accent: Color::Rgb(102, 217, 239),
            good: Color::Rgb(166, 226, 46),
            warn: Color::Rgb(253, 151, 31),
            bad: Color::Rgb(249, 38, 114),
            muted: Color::Rgb(117, 113, 94),
            text: Color::Rgb(248, 248, 242),
            cpu: Color::Rgb(166, 226, 46),
            mem: Color::Rgb(230, 219, 116),
            net: Color::Rgb(174, 129, 255),
            risk: Color::Rgb(249, 38, 114),
        }
    }
}

struct TerminalSession {
    terminal: Terminal<CrosstermBackend<io::Stdout>>,
}

impl TerminalSession {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        crossterm::execute!(stdout, EnterAlternateScreen, cursor::Hide)?;
        let backend = CrosstermBackend::new(stdout);
        let mut terminal = Terminal::new(backend)?;
        terminal.clear()?;
        Ok(Self { terminal })
    }

    fn draw<F>(&mut self, render: F) -> io::Result<()>
    where
        F: FnOnce(&mut Frame),
    {
        self.terminal.draw(render).map(|_| ())
    }
}

impl Drop for TerminalSession {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = crossterm::execute!(io::stdout(), LeaveAlternateScreen, cursor::Show);
        let _ = self.terminal.show_cursor();
    }
}

fn draw_ui(frame: &mut Frame, app: &TraceyTopApp) {
    let theme = Theme::default();
    let area = frame.area();
    if area.width < MIN_TUI_WIDTH || area.height < MIN_TUI_HEIGHT {
        render_resize_notice(frame, area, theme);
        return;
    }

    match app.page {
        DashboardPage::Overview => render_overview_page(frame, area, app, theme),
        DashboardPage::Locations => render_locations_page(frame, area, app, theme),
        DashboardPage::Telemetry => render_telemetry_page(frame, area, app, theme),
        DashboardPage::AiLab => render_ai_lab_page(frame, area, app, theme),
    }
}

fn render_overview_page(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Length(10),
            Constraint::Length(9),
            Constraint::Min(9),
            Constraint::Length(1),
        ])
        .split(area);

    render_header(frame, outer[0], app, theme);

    let top = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(28),
            Constraint::Percentage(32),
            Constraint::Percentage(40),
        ])
        .split(outer[1]);
    render_governance_panel(frame, top[0], app, theme);
    render_coordination_panel(frame, top[1], app, theme);
    render_guard_panel(frame, top[2], app, theme);

    let middle = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
        .split(outer[2]);
    render_signals_panel(frame, middle[0], app, theme);
    render_activity_panel(frame, middle[1], app, theme);

    let bottom = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(28),
            Constraint::Percentage(32),
            Constraint::Percentage(40),
        ])
        .split(outer[3]);
    render_ban_panel(frame, bottom[0], app, theme);
    render_cluster_panel(frame, bottom[1], app, theme);
    render_workload_panel(frame, bottom[2], app, theme);

    render_footer(frame, outer[4], app, theme);
}

fn render_locations_page(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    let banner_height = u16::from(location_inference_banner_text(app).is_some());
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Length(banner_height),
            Constraint::Length(9),
            Constraint::Min(18),
            Constraint::Length(1),
        ])
        .split(area);

    render_header(frame, outer[0], app, theme);
    render_location_inference_banner(frame, outer[1], app, theme);

    let summary = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(outer[2]);
    render_local_location_panel(frame, summary[0], app, theme);
    render_location_summary_panel(frame, summary[1], app, theme);
    render_location_map_panel(frame, outer[3], app, theme);
    render_footer(frame, outer[4], app, theme);
}

fn render_telemetry_page(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Length(9),
            Constraint::Length(11),
            Constraint::Min(9),
            Constraint::Length(1),
        ])
        .split(area);

    render_header(frame, outer[0], app, theme);

    let top = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(29),
            Constraint::Percentage(33),
            Constraint::Percentage(38),
        ])
        .split(outer[1]);
    render_telemetry_identity_panel(frame, top[0], app, theme);
    render_telemetry_server_panel(frame, top[1], app, theme);
    render_telemetry_guard_detail_panel(frame, top[2], app, theme);

    let middle = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(34),
            Constraint::Percentage(28),
            Constraint::Percentage(38),
        ])
        .split(outer[2]);
    render_telemetry_sensor_panel(frame, middle[0], app, theme);
    render_telemetry_storage_panel(frame, middle[1], app, theme);
    render_telemetry_gpu_panel(frame, middle[2], app, theme);

    let bottom = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(outer[3]);
    render_telemetry_actions_panel(frame, bottom[0], app, theme);
    render_telemetry_execution_panel(frame, bottom[1], app, theme);

    render_footer(frame, outer[4], app, theme);
}

fn render_ai_lab_page(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Length(10),
            Constraint::Min(16),
            Constraint::Length(1),
        ])
        .split(area);

    render_header(frame, outer[0], app, theme);

    let top = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
        .split(outer[1]);
    render_ai_lab_policy_panel(frame, top[0], app, theme);
    render_ai_lab_scope_panel(frame, top[1], app, theme);
    render_ai_lab_timeline_panel(frame, outer[2], app, theme);
    render_footer(frame, outer[3], app, theme);
}

fn render_ai_lab_policy_panel(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    let Some(status) = &app.status else {
        frame.render_widget(
            Paragraph::new(error_line(theme, "status unavailable"))
                .block(panel_block(" ai-lab policy ", theme)),
            area,
        );
        return;
    };
    let lab = &status.ai_lab;
    let lines = vec![
        kv_line(
            theme,
            "enabled",
            if lab.enabled { "true" } else { "false" },
            Some(if lab.enabled {
                Tone::Good
            } else {
                Tone::Neutral
            }),
        ),
        kv_line(theme, "lab", &lab.lab_id, Some(Tone::Info)),
        kv_line(
            theme,
            "dry-run",
            if lab.default_dry_run { "true" } else { "false" },
            Some(if lab.default_dry_run {
                Tone::Good
            } else {
                Tone::Warn
            }),
        ),
        kv_line(
            theme,
            "kill switch",
            if lab.kill_switch_engaged {
                "engaged"
            } else {
                "clear"
            },
            Some(if lab.kill_switch_engaged {
                Tone::Bad
            } else {
                Tone::Good
            }),
        ),
        kv_line(theme, "evidence", &lab.evidence_root, None),
        kv_line(
            theme,
            "limits",
            &format!(
                "{} concurrent, {} req/s, {} min",
                lab.maximum_concurrent_actions,
                lab.maximum_requests_per_second,
                lab.maximum_scenario_duration_minutes
            ),
            None,
        ),
    ];

    frame.render_widget(
        Paragraph::new(lines)
            .block(panel_block(" ai-lab policy ", theme))
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn render_ai_lab_scope_panel(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    let Some(status) = &app.status else {
        frame.render_widget(
            Paragraph::new(error_line(theme, "status unavailable"))
                .block(panel_block(" ai-lab scope ", theme)),
            area,
        );
        return;
    };
    let lab = &status.ai_lab;
    let mut lines = Vec::new();
    lines.push(kv_line(
        theme,
        "boundary",
        &lab.safety_boundary,
        Some(Tone::Info),
    ));
    lines.push(kv_line(
        theme,
        "networks",
        &lab.allowed_networks.join(", "),
        None,
    ));
    lines.push(kv_line(theme, "hosts", &lab.allowed_hosts.join(", "), None));
    lines.push(kv_line(
        theme,
        "actions",
        &format!("{} reviewed adapters", lab.allowed_actions.len()),
        None,
    ));
    lines.push(Line::from(vec![Span::styled(
        truncate(&lab.allowed_actions.join(", "), 110),
        Style::default().fg(theme.text),
    )]));

    frame.render_widget(
        Paragraph::new(lines)
            .block(panel_block(" ai-lab scope ", theme))
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn render_ai_lab_timeline_panel(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    if app.log_view.ai_lab_rows.is_empty() {
        frame.render_widget(
            Paragraph::new("No ai-lab records in the attached JSONL log yet.")
                .block(panel_block(" ai-lab timeline ", theme))
                .wrap(Wrap { trim: true }),
            area,
        );
        return;
    }

    let rows = app
        .log_view
        .ai_lab_rows
        .iter()
        .take(MAX_ACTIVITY_ROWS)
        .map(|row| {
            Row::new(vec![
                Cell::from(human_age_ms(now_ms().saturating_sub(row.ts_ms))),
                Cell::from(row.kind.clone()),
                Cell::from(truncate(&row.scenario_id, 18)),
                Cell::from(row.actor.clone()),
                Cell::from(row.action.clone()),
                Cell::from(row.target.clone()),
                Cell::from(row.detail.clone()),
            ])
            .style(Style::default().fg(tone_color(row.tone, theme)))
        });
    let table = Table::new(
        rows,
        [
            Constraint::Length(10),
            Constraint::Length(16),
            Constraint::Length(20),
            Constraint::Length(12),
            Constraint::Length(28),
            Constraint::Length(22),
            Constraint::Min(24),
        ],
    )
    .header(
        Row::new(vec![
            "age",
            "type",
            "scenario",
            "actor",
            "action/event",
            "target",
            "detail",
        ])
        .style(Style::default().fg(theme.muted)),
    )
    .block(panel_block(" ai-lab timeline ", theme));
    frame.render_widget(table, area);
}

fn render_telemetry_identity_panel(
    frame: &mut Frame,
    area: Rect,
    app: &TraceyTopApp,
    theme: Theme,
) {
    let block = panel_block(" continuum identity ", theme);
    let Some(status) = &app.status else {
        frame.render_widget(
            Paragraph::new(vec![error_line(theme, "waiting for status snapshot")])
                .block(block)
                .wrap(Wrap { trim: true }),
            area,
        );
        return;
    };
    let Some(telemetry) = status.continuum_telemetry.as_ref() else {
        frame.render_widget(
            Paragraph::new(vec![error_line(theme, "continuum telemetry unavailable")])
                .block(block)
                .wrap(Wrap { trim: true }),
            area,
        );
        return;
    };

    let identity = &telemetry.identity;
    let mut lines = Vec::new();
    lines.push(kv_line(
        theme,
        "host",
        if identity.host.trim().is_empty() {
            status.agent_id.as_str()
        } else {
            identity.host.as_str()
        },
        Some(Tone::Info),
    ));
    lines.push(kv_line(
        theme,
        "agent",
        &status.agent_id,
        Some(Tone::Neutral),
    ));
    if let Some(zone) = identity.zone.as_deref() {
        lines.push(kv_line(theme, "zone", zone, Some(Tone::Neutral)));
    }
    if let Some(rack) = identity.rack.as_deref() {
        lines.push(kv_line(theme, "rack", rack, Some(Tone::Neutral)));
    }
    if let Some(row) = identity.row.as_deref() {
        lines.push(kv_line(theme, "row", row, Some(Tone::Neutral)));
    }
    if let Some(site) = identity.site.as_deref() {
        lines.push(kv_line(theme, "site", site, Some(Tone::Neutral)));
    }
    if let Some(building) = identity.building.as_deref() {
        lines.push(kv_line(theme, "building", building, Some(Tone::Neutral)));
    }
    if let Some(room) = identity.room.as_deref() {
        lines.push(kv_line(theme, "room", room, Some(Tone::Neutral)));
    }
    if let Some(network) = identity.network.as_deref() {
        lines.push(kv_line(theme, "network", network, Some(Tone::Neutral)));
    }
    lines.push(kv_line(
        theme,
        "telemetry",
        &human_age_ms(now_ms().saturating_sub(telemetry.ts_ms)),
        Some(if now_ms().saturating_sub(telemetry.ts_ms) <= 5_000 {
            Tone::Good
        } else {
            Tone::Warn
        }),
    ));
    lines.push(kv_line(
        theme,
        "estate",
        &format!(
            "{} gpus / {} actions",
            telemetry.gpus.len(),
            telemetry.recent_actions.len()
        ),
        Some(Tone::Info),
    ));

    frame.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}

fn render_telemetry_server_panel(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    let block = panel_block(" server summary ", theme);
    let Some(telemetry) = telemetry_snapshot(app) else {
        frame.render_widget(
            Paragraph::new(vec![error_line(theme, "continuum telemetry unavailable")])
                .block(block)
                .wrap(Wrap { trim: true }),
            area,
        );
        return;
    };

    let server = &telemetry.server;
    let cpu_tone = tone_for_pct(server.cpu_usage_pct.unwrap_or_default());
    let mem_tone = tone_for_pct(server.mem_used_pct.unwrap_or_default());
    let temp_tone = tone_for_temp(server.gpu_temperature_max_c.unwrap_or_default());
    let ecc_tone = if server.ecc.uncorrected_total > 0 {
        Tone::Warn
    } else {
        Tone::Good
    };
    let autonomy_tone = tone_for_ratio(server.autonomy_risk.unwrap_or_default());

    let lines = vec![
        kv_line(
            theme,
            "cpu / mem",
            &format!(
                "{} / {}",
                format_opt_pct(server.cpu_usage_pct),
                format_opt_pct(server.mem_used_pct)
            ),
            Some(if cpu_tone == Tone::Warn || mem_tone == Tone::Warn {
                Tone::Warn
            } else {
                Tone::Info
            }),
        ),
        kv_line(
            theme,
            "app / swap",
            &format!(
                "{} / {}",
                format_opt_pct(server.mem_app_used_pct),
                format_opt_pct(server.swap_used_pct)
            ),
            Some(tone_for_pct(server.swap_used_pct.unwrap_or_default())),
        ),
        kv_line(
            theme,
            "network",
            &format!(
                "rx {} tx {}",
                format_opt_bps(server.net_rx_bps),
                format_opt_bps(server.net_tx_bps)
            ),
            Some(Tone::Neutral),
        ),
        kv_line(
            theme,
            "gpu estate",
            &format!(
                "util {} temp {} power {}",
                format_opt_pct(server.gpu_utilization_avg_pct),
                format_opt_temp(server.gpu_temperature_max_c),
                format_opt_power(server.gpu_power_total_w)
            ),
            Some(temp_tone),
        ),
        kv_line(
            theme,
            "alerts",
            &format!(
                "thermal={} fan={} actions={}",
                server.thermal_alerts, server.fan_alerts, server.recent_action_count
            ),
            Some(if server.thermal_alerts > 0 || server.fan_alerts > 0 {
                Tone::Warn
            } else {
                Tone::Good
            }),
        ),
        kv_line(
            theme,
            "ecc",
            &format!(
                "corr={} uncorr={}",
                server.ecc.corrected_total, server.ecc.uncorrected_total
            ),
            Some(ecc_tone),
        ),
        kv_line(
            theme,
            "autonomy",
            &format!(
                "risk {} {}",
                format_opt_ratio_pct(server.autonomy_risk),
                server.autonomy_action.as_deref().unwrap_or("idle")
            ),
            Some(autonomy_tone),
        ),
        if let Some(assessment) = assessment_snapshot(app) {
            kv_line(
                theme,
                "assessment",
                &format!(
                    "{} risk {} cve={} kev={} {}",
                    assessment.summary.status,
                    format_ratio_pct(assessment.summary.compromise_risk),
                    assessment.summary.cve_matches,
                    assessment.summary.kev_matches,
                    assessment_comm_brief(assessment)
                ),
                Some(assessment_tone(assessment)),
            )
        } else {
            kv_line(
                theme,
                "sensors",
                &format!(
                    "{} thermal / {} fan / {} power",
                    telemetry.server.thermal_sensors.len(),
                    telemetry.server.fan_sensors.len(),
                    telemetry.server.power_sensors.len()
                ),
                Some(Tone::Neutral),
            )
        },
    ];

    frame.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}

fn render_telemetry_guard_detail_panel(
    frame: &mut Frame,
    area: Rect,
    app: &TraceyTopApp,
    theme: Theme,
) {
    let block = panel_block(" guard detail ", theme);
    let Some(status) = &app.status else {
        frame.render_widget(
            Paragraph::new(vec![error_line(theme, "waiting for status snapshot")])
                .block(block)
                .wrap(Wrap { trim: true }),
            area,
        );
        return;
    };
    let Some(guard) = status.tracey_guard.as_ref() else {
        frame.render_widget(
            Paragraph::new(vec![error_line(theme, "tracey guard snapshot unavailable")])
                .block(block)
                .wrap(Wrap { trim: true }),
            area,
        );
        return;
    };

    let mut lines = Vec::new();
    lines.push(kv_line(
        theme,
        "mode",
        &format!(
            "{} deep={} tmr={} budget={:.1}%",
            bool_word(guard.summary.enabled),
            bool_word(guard.summary.deep_dive),
            bool_word(guard.control.tmr_enabled),
            guard.summary.overhead_budget_pct
        ),
        Some(if guard.summary.enabled {
            Tone::Good
        } else {
            Tone::Warn
        }),
    ));
    lines.push(kv_line(
        theme,
        "scheduler",
        &format!(
            "{}ms / {}ms sig {:.2}",
            guard.summary.scheduler_poll_ms,
            guard.summary.scheduler_target_poll_ms,
            guard.summary.scheduler_signal
        ),
        Some(Tone::Info),
    ));
    lines.push(kv_line(
        theme,
        "devices",
        &format!(
            "{} total {} healthy {} suspect {} quarantine",
            guard.summary.total_devices,
            guard.summary.healthy_devices,
            guard.summary.suspect_devices,
            guard.summary.quarantined_devices
        ),
        Some(if guard.summary.quarantined_devices > 0 {
            Tone::Warn
        } else {
            Tone::Good
        }),
    ));
    lines.push(kv_line(
        theme,
        "runtime",
        &format!(
            "exec={} fail={} err={} timeout={}",
            guard.summary.total_executions,
            guard.summary.total_failures,
            guard.summary.total_errors,
            guard.summary.total_timeouts
        ),
        Some(
            if guard.summary.total_failures > 0
                || guard.summary.total_errors > 0
                || guard.summary.total_timeouts > 0
            {
                Tone::Warn
            } else {
                Tone::Good
            },
        ),
    ));
    lines.push(kv_line(
        theme,
        "fault intel",
        &format!(
            "local={} remote={} support={}",
            guard.recent_faults.len(),
            guard.remote_faults.len(),
            guard.summary.remote_fault_support
        ),
        Some(
            if !guard.recent_faults.is_empty() || !guard.remote_faults.is_empty() {
                Tone::Warn
            } else {
                Tone::Good
            },
        ),
    ));

    if let Some((name, counters)) = guard.summary.probes.iter().max_by(|left, right| {
        left.1
            .fail
            .cmp(&right.1.fail)
            .then_with(|| left.1.executions.cmp(&right.1.executions))
    }) {
        lines.push(kv_line(
            theme,
            "hot probe",
            &format!(
                "{} pass={} fail={} risk={:.2}",
                truncate(name, 10),
                counters.pass,
                counters.fail,
                counters.last_risk
            ),
            Some(if counters.fail > 0 {
                Tone::Warn
            } else {
                Tone::Good
            }),
        ));
    }

    if let Some(gpu) = highest_risk_guard_gpu(guard) {
        lines.push(kv_line(
            theme,
            "hot gpu",
            &format!(
                "{} {:?} risk={:.2} conf={:.2}",
                truncate(&gpu.gpu_id, 10),
                gpu.state,
                gpu.last_risk,
                gpu.last_confidence
            ),
            Some(tone_for_guard_state(&format!("{:?}", gpu.state))),
        ));
        lines.push(kv_line(
            theme,
            "reason",
            &format!(
                "sm={} probe={} {}",
                gpu.sm_count,
                human_age_ms(now_ms().saturating_sub(gpu.last_probe_ms)),
                truncate(&gpu.last_reason, 24)
            ),
            Some(Tone::Neutral),
        ));
    }

    frame.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}

fn render_telemetry_sensor_panel(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    let block = panel_block(" thermal / fan / power ", theme);
    let Some(telemetry) = telemetry_snapshot(app) else {
        frame.render_widget(
            Paragraph::new(vec![error_line(theme, "continuum telemetry unavailable")])
                .block(block)
                .wrap(Wrap { trim: true }),
            area,
        );
        return;
    };

    let rows_per_section = (MAX_TELEMETRY_SENSOR_ROWS / 2).max(1);
    let mut lines = Vec::new();
    lines.push(section_line(theme, "thermals"));
    if telemetry.server.thermal_sensors.is_empty() {
        lines.push(kv_line(theme, "temp", "none reported", Some(Tone::Neutral)));
    } else {
        for sensor in telemetry
            .server
            .thermal_sensors
            .iter()
            .take(rows_per_section)
        {
            lines.push(kv_line(
                theme,
                &truncate(sensor.label.as_str(), 11),
                &format!("{} {}", format_temp(sensor.temp_c), sensor.severity),
                Some(tone_for_guard_state(&sensor.severity)),
            ));
        }
    }

    lines.push(section_line(theme, "fans"));
    if telemetry.server.fan_sensors.is_empty() {
        lines.push(kv_line(theme, "fan", "none reported", Some(Tone::Neutral)));
    } else {
        for sensor in telemetry.server.fan_sensors.iter().take(rows_per_section) {
            let rpm = sensor
                .rpm
                .map(|value| format!("{value}rpm"))
                .unwrap_or_else(|| "n/a".to_string());
            let pwm = sensor
                .pwm_percent
                .map(|value| format!("{value:.0}%"))
                .unwrap_or_else(|| "n/a".to_string());
            lines.push(kv_line(
                theme,
                &truncate(sensor.label.as_str(), 11),
                &format!("{rpm} pwm {pwm}"),
                Some(tone_for_guard_state(&sensor.severity)),
            ));
        }
    }

    lines.push(section_line(theme, "power"));
    if telemetry.server.power_sensors.is_empty() {
        lines.push(kv_line(
            theme,
            "power",
            "none reported",
            Some(Tone::Neutral),
        ));
    } else {
        for sensor in telemetry.server.power_sensors.iter().take(rows_per_section) {
            lines.push(kv_line(
                theme,
                &truncate(sensor.label.as_str(), 11),
                &format!("{} {}", format_power(sensor.power_w), sensor.severity),
                Some(tone_for_guard_state(&sensor.severity)),
            ));
        }
    }

    frame.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}

fn render_telemetry_storage_panel(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    let block = panel_block(" storage / process ", theme);
    let Some(telemetry) = telemetry_snapshot(app) else {
        frame.render_widget(
            Paragraph::new(vec![error_line(theme, "continuum telemetry unavailable")])
                .block(block)
                .wrap(Wrap { trim: true }),
            area,
        );
        return;
    };

    let mut lines = Vec::new();
    lines.push(section_line(theme, "disks"));
    if telemetry.server.disks.is_empty() {
        lines.push(kv_line(theme, "disk", "none reported", Some(Tone::Neutral)));
    } else {
        for disk in telemetry.server.disks.iter().take(2) {
            lines.push(kv_line(
                theme,
                &truncate(&disk.mount, 11),
                &format!(
                    "{} / {} {}",
                    disk.used_bytes
                        .map(format_bytes)
                        .unwrap_or_else(|| "n/a".to_string()),
                    disk.total_bytes
                        .map(format_bytes)
                        .unwrap_or_else(|| "n/a".to_string()),
                    disk.used_ratio
                        .map(|value| format!("{:.0}%", value * 100.0))
                        .unwrap_or_else(|| "n/a".to_string())
                ),
                Some(if disk.used_ratio.unwrap_or_default() >= 0.85 {
                    Tone::Warn
                } else {
                    Tone::Neutral
                }),
            ));
        }
    }

    lines.push(section_line(theme, "procs"));
    if telemetry.server.processes.is_empty() {
        lines.push(kv_line(theme, "proc", "none reported", Some(Tone::Neutral)));
    } else {
        for process in telemetry.server.processes.iter().take(2) {
            lines.push(kv_line(
                theme,
                &truncate(&process.name, 11),
                &format!(
                    "cpu {} mem {}",
                    process
                        .cpu_pct
                        .map(|value| format!("{value:.0}%"))
                        .unwrap_or_else(|| "n/a".to_string()),
                    process
                        .mem_bytes
                        .map(format_bytes)
                        .unwrap_or_else(|| "n/a".to_string())
                ),
                Some(tone_for_pct(process.cpu_pct.unwrap_or_default())),
            ));
        }
    }

    frame.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}

fn render_telemetry_gpu_panel(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    let block = panel_block(" gpu estate ", theme);
    let Some(telemetry) = telemetry_snapshot(app) else {
        frame.render_widget(
            Paragraph::new("continuum telemetry unavailable")
                .block(block)
                .style(Style::default().fg(theme.bad)),
            area,
        );
        return;
    };
    if telemetry.gpus.is_empty() {
        frame.render_widget(
            Paragraph::new("no gpu telemetry reported")
                .block(block)
                .style(Style::default().fg(theme.muted)),
            area,
        );
        return;
    }

    let header = Row::new(vec!["gpu", "state", "util", "temp", "mem", "risk"]).style(
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD),
    );
    let rows = telemetry
        .gpus
        .iter()
        .take(MAX_TELEMETRY_GPU_ROWS)
        .map(|gpu| {
            let state = gpu
                .guard_state
                .as_deref()
                .unwrap_or_else(|| gpu.source.as_deref().unwrap_or("ok"));
            Row::new(vec![
                Cell::from(truncate(&gpu.gpu_id, 10)),
                Cell::from(truncate(state, 10)),
                Cell::from(format_opt_pct(gpu.util_pct)),
                Cell::from(format_opt_temp(gpu.temp_c)),
                Cell::from(format!(
                    "{} / {}",
                    gpu.mem_used_bytes
                        .map(|value| format_bytes(value as f64))
                        .unwrap_or_else(|| "n/a".to_string()),
                    gpu.mem_total_bytes
                        .map(|value| format_bytes(value as f64))
                        .unwrap_or_else(|| "n/a".to_string())
                )),
                Cell::from(format!(
                    "{} / {}",
                    format_opt_ratio_pct(gpu.last_guard_risk),
                    format_opt_ratio_pct(gpu.last_guard_confidence)
                )),
            ])
            .style(Style::default().fg(tone_color(tone_for_guard_state(state), theme)))
        });
    let table = Table::new(
        rows,
        [
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(6),
            Constraint::Length(7),
            Constraint::Length(17),
            Constraint::Min(9),
        ],
    )
    .header(header)
    .block(block)
    .column_spacing(1);
    frame.render_widget(table, area);
}

fn render_telemetry_actions_panel(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    let block = panel_block(" recent actions ", theme);
    let Some(telemetry) = telemetry_snapshot(app) else {
        frame.render_widget(
            Paragraph::new("continuum telemetry unavailable")
                .block(block)
                .style(Style::default().fg(theme.bad)),
            area,
        );
        return;
    };
    if telemetry.recent_actions.is_empty() {
        frame.render_widget(
            Paragraph::new("no autonomous or hardware actions recorded")
                .block(block)
                .style(Style::default().fg(theme.muted)),
            area,
        );
        return;
    }

    let header = Row::new(vec!["age", "action", "gpu", "detail"]).style(
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD),
    );
    let rows = telemetry
        .recent_actions
        .iter()
        .take(MAX_TELEMETRY_ACTION_ROWS)
        .map(|action| {
            Row::new(vec![
                Cell::from(human_age_ms(now_ms().saturating_sub(action.ts_ms))),
                Cell::from(truncate(
                    &format!("{} {}", action.category, action.action),
                    18,
                )),
                Cell::from(truncate(action.gpu_id.as_deref().unwrap_or("-"), 8)),
                Cell::from(truncate(&action.detail, 44)),
            ])
            .style(Style::default().fg(tone_color(tone_from_text(action.tone.as_str()), theme)))
        });
    let table = Table::new(
        rows,
        [
            Constraint::Length(7),
            Constraint::Length(18),
            Constraint::Length(8),
            Constraint::Min(12),
        ],
    )
    .header(header)
    .block(block)
    .column_spacing(1);
    frame.render_widget(table, area);
}

fn render_telemetry_execution_panel(
    frame: &mut Frame,
    area: Rect,
    app: &TraceyTopApp,
    theme: Theme,
) {
    let block = panel_block(" probe executions ", theme);
    let Some(guard) = guard_snapshot(app) else {
        frame.render_widget(
            Paragraph::new("tracey guard snapshot unavailable")
                .block(block)
                .style(Style::default().fg(theme.bad)),
            area,
        );
        return;
    };

    let inner = block.inner(area);
    frame.render_widget(block, area);
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(4)])
        .split(inner);

    let summary = vec![
        Line::from(vec![
            Span::styled("faults ", Style::default().fg(theme.muted)),
            Span::styled(
                format!(
                    "local={} remote={} support={}",
                    guard.recent_faults.len(),
                    guard.remote_faults.len(),
                    guard.summary.remote_fault_support
                ),
                Style::default().fg(if !guard.recent_faults.is_empty() {
                    theme.warn
                } else {
                    theme.text
                }),
            ),
        ]),
        Line::from(vec![
            Span::styled("recent ", Style::default().fg(theme.muted)),
            Span::styled(
                format!(
                    "exec={} timeline={} tmr={}",
                    guard.recent_executions.len(),
                    guard.timeline.len(),
                    bool_word(guard.control.tmr_enabled)
                ),
                Style::default().fg(theme.text),
            ),
        ]),
        Line::from(vec![
            Span::styled("assess ", Style::default().fg(theme.muted)),
            Span::styled(
                assessment_snapshot(app)
                    .map(|assessment| {
                        format!(
                            "{} risk={} cve={} kev={} {} {}",
                            assessment.summary.status,
                            format_ratio_pct(assessment.summary.compromise_risk),
                            assessment.summary.cve_matches,
                            assessment.summary.kev_matches,
                            assessment.summary.recommended_action,
                            assessment_comm_brief(assessment)
                        )
                    })
                    .unwrap_or_else(|| "unavailable".to_string()),
                Style::default().fg(assessment_snapshot(app)
                    .map(|assessment| tone_color(assessment_tone(assessment), theme))
                    .unwrap_or(theme.muted)),
            ),
        ]),
    ];
    frame.render_widget(Paragraph::new(summary), rows[0]);

    if guard.recent_executions.is_empty() {
        frame.render_widget(
            Paragraph::new("no recent probe executions").style(Style::default().fg(theme.muted)),
            rows[1],
        );
        return;
    }

    let header = Row::new(vec!["age", "gpu/sm", "probe", "state", "risk", "context"]).style(
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD),
    );
    let table_rows = guard
        .recent_executions
        .iter()
        .take(MAX_TELEMETRY_EXECUTION_ROWS)
        .map(|execution| {
            let probe_state = format!("{:?}", execution.probe_state).to_ascii_lowercase();
            Row::new(vec![
                Cell::from(human_age_ms(now_ms().saturating_sub(execution.ts_ms))),
                Cell::from(format!(
                    "{}:{}",
                    truncate(&execution.gpu_id, 8),
                    execution.sm_id
                )),
                Cell::from(truncate(execution.probe_type.as_str(), 10)),
                Cell::from(truncate(&probe_state, 8)),
                Cell::from(format!(
                    "{} / {}",
                    format_ratio_pct(execution.risk),
                    format_ratio_pct(execution.confidence)
                )),
                Cell::from(truncate(&execution_context_summary(execution), 30)),
            ])
            .style(Style::default().fg(tone_color(tone_from_text(&probe_state), theme)))
        });
    let table = Table::new(
        table_rows,
        [
            Constraint::Length(7),
            Constraint::Length(12),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Length(12),
            Constraint::Min(12),
        ],
    )
    .header(header)
    .column_spacing(1);
    frame.render_widget(table, rows[1]);
}

fn effective_self_location(app: &TraceyTopApp) -> Option<AgentLocationSnapshot> {
    let status = app.status.as_ref()?;
    if !status.location.agent_id.trim().is_empty() {
        let mut location = status.location.clone();
        if location.agent_version.is_none() {
            location.agent_version = status.agent_version.clone();
        }
        return Some(location);
    }

    let status_addr = status
        .status_addr
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .or(Some(app.options.status_url.as_str()));
    let mut location =
        infer_single_agent_location(&status.agent_id, status_addr, status.is_coordinator);
    location.agent_version = status.agent_version.clone();
    Some(location)
}

fn location_inference_banner_text(app: &TraceyTopApp) -> Option<&'static str> {
    app.status
        .as_ref()
        .filter(|status| status.location.agent_id.trim().is_empty())
        .map(|_| {
            "client-side fallback inference active: self location synthesized from target url and local runtime hints"
        })
}

fn effective_peer_locations(
    app: &TraceyTopApp,
    self_location: Option<&AgentLocationSnapshot>,
) -> Vec<AgentLocationSnapshot> {
    let Some(status) = &app.status else {
        return Vec::new();
    };

    let mut peers = status.peer_locations.clone();
    if let Some(self_location) = self_location {
        peers.retain(|peer| peer.agent_id != self_location.agent_id);
    }
    peers
}

fn render_location_inference_banner(
    frame: &mut Frame,
    area: Rect,
    app: &TraceyTopApp,
    theme: Theme,
) {
    let Some(text) = location_inference_banner_text(app) else {
        return;
    };
    let line = Line::from(vec![
        Span::styled(
            " FALLBACK ",
            Style::default()
                .fg(Color::Black)
                .bg(theme.warn)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" {text}"),
            Style::default().fg(theme.warn).add_modifier(Modifier::BOLD),
        ),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

fn render_header(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    let block = panel_block(" tracey tui ", theme);
    let lines = build_header_lines(app, theme);
    frame.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}

fn build_header_lines<'a>(app: &'a TraceyTopApp, theme: Theme) -> Vec<Line<'a>> {
    let status = app.status.as_ref();
    let agent = status
        .map(|value| value.agent_id.as_str())
        .unwrap_or("status-unavailable");
    let version = status
        .and_then(|value| value.agent_version.as_deref())
        .filter(|value| !value.trim().is_empty())
        .map(|value| format!("v{value}"))
        .unwrap_or_else(|| "v?".to_string());
    let posture = status
        .map(|value| value.posture.as_str())
        .unwrap_or("offline");
    let health = status
        .and_then(|value| value.status.as_deref())
        .unwrap_or("offline");
    let role = if status.is_some_and(|value| value.is_coordinator) {
        "coordinator"
    } else {
        "follower"
    };
    let log_target = app
        .options
        .log_path
        .as_ref()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| "disabled".to_string());
    let attach = app
        .options
        .attach_label
        .as_deref()
        .unwrap_or("configured target");
    let transport = StatusTransport::from_url(&app.options.status_url);
    let topology = status
        .and_then(|value| value.continuum_telemetry.as_ref())
        .map(|telemetry| {
            let zone = telemetry.identity.zone.as_deref().unwrap_or("zone?");
            let rack = telemetry.identity.rack.as_deref().unwrap_or("rack?");
            format!("{zone}/{rack}")
        })
        .unwrap_or_else(|| "zone?/rack?".to_string());

    vec![
        Line::from(vec![
            Span::styled("agent ", Style::default().fg(theme.muted)),
            Span::styled(
                agent,
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("  "),
            Span::styled(version, Style::default().fg(theme.muted)),
            Span::raw("  "),
            Span::styled("posture ", Style::default().fg(theme.muted)),
            Span::styled(
                posture,
                Style::default().fg(tone_color(posture_tone(posture), theme)),
            ),
            Span::raw("  "),
            Span::styled("health ", Style::default().fg(theme.muted)),
            Span::styled(
                health,
                Style::default().fg(tone_color(posture_tone(health), theme)),
            ),
            Span::raw("  "),
            Span::styled("role ", Style::default().fg(theme.muted)),
            Span::styled(role, Style::default().fg(theme.text)),
            Span::raw("  "),
            Span::styled("topology ", Style::default().fg(theme.muted)),
            Span::styled(truncate(&topology, 16), Style::default().fg(theme.text)),
        ]),
        Line::from(vec![
            Span::styled("page ", Style::default().fg(theme.muted)),
            Span::raw(app.page.label()),
            Span::raw("  "),
            Span::styled("conn ", Style::default().fg(theme.muted)),
            Span::styled(
                transport.badge(),
                Style::default()
                    .fg(transport.color(theme))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("  "),
            Span::styled("status ", Style::default().fg(theme.muted)),
            Span::raw(truncate(&app.options.status_url, 28)),
            Span::raw("  "),
            Span::styled("attach ", Style::default().fg(theme.muted)),
            Span::raw(truncate(attach, 18)),
            Span::raw("  "),
            Span::styled("log ", Style::default().fg(theme.muted)),
            Span::raw(truncate(&log_target, 18)),
            Span::raw("  "),
            Span::styled("refresh ", Style::default().fg(theme.muted)),
            Span::raw(format!("{}ms", app.options.refresh_interval.as_millis())),
        ]),
    ]
}

fn render_resize_notice(frame: &mut Frame, area: Rect, theme: Theme) {
    let lines = vec![
        Line::from(Span::styled(
            "Window too small for the Tracey dashboard.",
            Style::default().fg(theme.bad).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(format!("Current size : {} x {}", area.width, area.height)),
        Line::from(format!(
            "Minimum size : {} x {}",
            MIN_TUI_WIDTH, MIN_TUI_HEIGHT
        )),
        Line::from(""),
        Line::from(
            "Enlarge the terminal. The dashboard will redraw automatically once the window is large enough.",
        ),
        Line::from("Press q or Esc to quit."),
    ];
    let paragraph = Paragraph::new(lines)
        .block(panel_block(" tracey tui ", theme))
        .alignment(Alignment::Center)
        .wrap(Wrap { trim: true });
    frame.render_widget(paragraph, area);
}

fn render_governance_panel(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    let block = panel_block(" governance ", theme);
    let mut lines = Vec::new();
    if let Some(status) = &app.status {
        lines.push(kv_line(
            theme,
            "posture",
            &status.posture,
            Some(posture_tone(&status.posture)),
        ));
        lines.push(kv_line(
            theme,
            "threshold",
            &format!("{:.2}", status.decision_threshold),
            None,
        ));
        lines.push(kv_line(
            theme,
            "response",
            bool_word(status.active_response),
            Some(if status.active_response {
                Tone::Warn
            } else {
                Tone::Neutral
            }),
        ));
        lines.push(kv_line(
            theme,
            "shutdown",
            bool_word(status.shutdown_enabled),
            Some(if status.shutdown_enabled {
                Tone::Bad
            } else {
                Tone::Neutral
            }),
        ));
        lines.push(kv_line(
            theme,
            "update",
            bool_word(status.update_enabled),
            Some(if status.update_enabled {
                Tone::Good
            } else {
                Tone::Warn
            }),
        ));
        lines.push(kv_line(
            theme,
            "telemetry",
            bool_word(status.telemetry_enabled),
            Some(if status.telemetry_enabled {
                Tone::Good
            } else {
                Tone::Neutral
            }),
        ));
        lines.push(kv_line(
            theme,
            "discovery",
            bool_word(status.discovery_enabled),
            Some(if status.discovery_enabled {
                Tone::Good
            } else {
                Tone::Neutral
            }),
        ));
        lines.push(kv_line(
            theme,
            "snapshot age",
            &human_age_ms(now_ms().saturating_sub(status.ts_ms)),
            None,
        ));
    } else {
        lines.push(error_line(
            theme,
            app.status_error.as_deref().unwrap_or("status offline"),
        ));
    }
    frame.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}

fn render_coordination_panel(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    let block = panel_block(" coordination ", theme);
    let mut lines = Vec::new();
    if let Some(status) = &app.status {
        let role = if status.is_coordinator {
            format!(
                "leader {}/{}",
                status.leader_rank.saturating_add(1),
                status.leader_count
            )
        } else {
            format!(
                "follower {}/{}",
                status.leader_rank.saturating_add(1),
                status.leader_count
            )
        };
        lines.push(kv_line(theme, "role", &role, Some(Tone::Info)));
        lines.push(kv_line(
            theme,
            "proxy",
            &format!(
                "{} {}",
                status.proxy_agent_id.as_deref().unwrap_or("none"),
                status
                    .proxy_latency_ms
                    .map(|value| format!("({})", human_age_ms(value)))
                    .unwrap_or_default()
            ),
            None,
        ));
        lines.push(kv_line(
            theme,
            "exporter",
            &format!(
                "{} {} {}",
                status.prometheus_exporter_agent_id.as_deref().unwrap_or(
                    if status.is_prometheus_exporter {
                        "self"
                    } else {
                        "none"
                    }
                ),
                status
                    .prometheus_exporter_latency_ms
                    .map(human_age_ms)
                    .unwrap_or_default(),
                status
                    .prometheus_exporter_bandwidth_mbps
                    .map(format_mbps)
                    .unwrap_or_default()
            ),
            Some(if status.is_prometheus_exporter {
                Tone::Good
            } else {
                Tone::Neutral
            }),
        ));
        lines.push(kv_line(
            theme,
            "probe",
            &format!(
                "{} {} {}",
                status
                    .local_prometheus_probe_ready
                    .map(bool_word)
                    .unwrap_or("n/a"),
                status
                    .local_prometheus_latency_ms
                    .map(human_age_ms)
                    .unwrap_or_else(|| "".to_string()),
                status
                    .local_prometheus_bandwidth_mbps
                    .map(format_mbps)
                    .unwrap_or_else(|| "".to_string())
            )
            .trim()
            .to_string(),
            Some(if status.local_prometheus_probe_ready == Some(true) {
                Tone::Good
            } else {
                Tone::Neutral
            }),
        ));
        if let Some(addr) = &status.proxy_addr {
            lines.push(kv_line(theme, "proxy addr", &truncate(addr, 28), None));
        }
        if let Some(addr) = &status.prometheus_exporter_addr {
            lines.push(kv_line(theme, "exp addr", &truncate(addr, 28), None));
        }
    } else {
        lines.push(error_line(
            theme,
            app.status_error.as_deref().unwrap_or("status offline"),
        ));
    }
    frame.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}

fn render_guard_panel(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    let block = panel_block(" tracey guard ", theme);
    let mut lines = Vec::new();
    if let Some(guard) = app
        .status
        .as_ref()
        .and_then(|status| status.tracey_guard.as_ref())
    {
        lines.push(kv_line(
            theme,
            "mode",
            &format!(
                "{} deep={} budget={:.1}%",
                bool_word(guard.summary.enabled),
                bool_word(guard.summary.deep_dive),
                guard.summary.overhead_budget_pct
            ),
            Some(if guard.summary.enabled {
                Tone::Good
            } else {
                Tone::Warn
            }),
        ));
        lines.push(kv_line(
            theme,
            "devices",
            &format!(
                "{} total / {} healthy / {} suspect / {} quarantine",
                guard.summary.total_devices,
                guard.summary.healthy_devices,
                guard.summary.suspect_devices,
                guard.summary.quarantined_devices
            ),
            None,
        ));
        lines.push(kv_line(
            theme,
            "runtime",
            &format!(
                "exec={} fail={} err={} timeout={}",
                guard.summary.total_executions,
                guard.summary.total_failures,
                guard.summary.total_errors,
                guard.summary.total_timeouts
            ),
            None,
        ));
        lines.push(kv_line(
            theme,
            "fault intel",
            &format!(
                "local={} remote={} support={}",
                guard.recent_faults.len(),
                guard.remote_faults.len(),
                guard.summary.remote_fault_support
            ),
            Some(if !guard.recent_faults.is_empty() {
                Tone::Warn
            } else {
                Tone::Good
            }),
        ));

        let mut probe_rows: Vec<_> = guard.summary.probes.iter().collect();
        probe_rows.sort_by(|left, right| right.1.executions.cmp(&left.1.executions));
        for (name, counters) in probe_rows.into_iter().take(2) {
            lines.push(kv_line(
                theme,
                &truncate(name, 10),
                &format!(
                    "pass={} fail={} risk={:.2}",
                    counters.pass, counters.fail, counters.last_risk
                ),
                Some(if counters.fail > 0 {
                    Tone::Warn
                } else {
                    Tone::Good
                }),
            ));
        }

        for gpu in guard.gpu_health.iter().take(2) {
            lines.push(kv_line(
                theme,
                &truncate(&gpu.gpu_id, 10),
                &format!(
                    "{:?} rel={:.2} fail={} {}",
                    gpu.state,
                    gpu.reliability_score,
                    gpu.consecutive_failures,
                    truncate(&gpu.last_reason, 18)
                ),
                Some(match format!("{:?}", gpu.state).as_str() {
                    "Healthy" => Tone::Good,
                    "Suspect" => Tone::Warn,
                    _ => Tone::Bad,
                }),
            ));
        }
    } else {
        lines.push(error_line(
            theme,
            app.status_error
                .as_deref()
                .unwrap_or("tracey guard snapshot unavailable"),
        ));
    }
    frame.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}

fn render_signals_panel(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    let block = panel_block(" signal history ", theme);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if app.log_view.cpu_history.is_empty()
        && app.log_view.mem_history.is_empty()
        && app.log_view.net_history.is_empty()
        && app.log_view.risk_history.is_empty()
    {
        let message = if let Some(error) = &app.log_error {
            format!("log unavailable: {error}")
        } else if app.options.log_path.is_none() {
            "log tail disabled".to_string()
        } else {
            "waiting for embedded metrics in the storage log".to_string()
        };
        frame.render_widget(
            Paragraph::new(message).style(Style::default().fg(theme.muted)),
            inner,
        );
        return;
    }

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(2),
            Constraint::Length(2),
            Constraint::Length(2),
        ])
        .split(inner);

    render_signal_row(
        frame,
        rows[0],
        theme,
        "cpu",
        &app.log_view.cpu_history,
        app.log_view
            .last_cpu_pct
            .map(|value| format!("{value:.0}%")),
        theme.cpu,
    );
    render_signal_row(
        frame,
        rows[1],
        theme,
        "mem",
        &app.log_view.mem_history,
        app.log_view
            .last_mem_pct
            .map(|value| format!("{value:.0}%")),
        theme.mem,
    );
    render_signal_row(
        frame,
        rows[2],
        theme,
        "net",
        &app.log_view.net_history,
        Some(format!(
            "{} / {}",
            app.log_view
                .last_net_rx_bps
                .map(format_bps)
                .unwrap_or_else(|| "n/a".to_string()),
            app.log_view
                .last_net_tx_bps
                .map(format_bps)
                .unwrap_or_else(|| "n/a".to_string())
        )),
        theme.net,
    );
    render_signal_row(
        frame,
        rows[3],
        theme,
        "risk",
        &app.log_view.risk_history,
        app.log_view
            .risk_history
            .last()
            .map(|value| format!("{:.2}", (*value as f64) / 100.0)),
        theme.risk,
    );
}

fn render_signal_row(
    frame: &mut Frame,
    area: Rect,
    theme: Theme,
    label: &str,
    history: &[u64],
    value: Option<String>,
    color: Color,
) {
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Length(6),
            Constraint::Min(10),
            Constraint::Length(20),
        ])
        .split(area);

    frame.render_widget(
        Paragraph::new(label).style(Style::default().fg(theme.muted)),
        chunks[0],
    );
    frame.render_widget(
        Sparkline::default()
            .data(history)
            .style(Style::default().fg(color)),
        chunks[1],
    );
    frame.render_widget(
        Paragraph::new(value.unwrap_or_else(|| "n/a".to_string()))
            .alignment(Alignment::Right)
            .style(Style::default().fg(color)),
        chunks[2],
    );
}

fn render_activity_panel(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    let block = panel_block(" activity ", theme);
    if app.log_view.activity_rows.is_empty() {
        let message = if let Some(error) = &app.log_error {
            format!("activity unavailable: {error}")
        } else {
            "waiting for recent decisions and events".to_string()
        };
        frame.render_widget(
            Paragraph::new(message)
                .block(block)
                .style(Style::default().fg(theme.muted)),
            area,
        );
        return;
    }

    let header = Row::new(vec!["age", "type", "item", "score", "detail"]).style(
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD),
    );
    let rows = app.log_view.activity_rows.iter().map(|row| {
        let score = row
            .score
            .map(|value| format!("{value:.2}"))
            .unwrap_or_else(|| "-".to_string());
        Row::new(vec![
            Cell::from(human_age_ms(now_ms().saturating_sub(row.ts_ms))),
            Cell::from(row.kind),
            Cell::from(truncate(&row.item, 20)),
            Cell::from(score),
            Cell::from(truncate(&row.detail, 50)),
        ])
        .style(Style::default().fg(tone_color(row.tone, theme)))
    });

    let table = Table::new(
        rows,
        [
            Constraint::Length(7),
            Constraint::Length(9),
            Constraint::Length(20),
            Constraint::Length(7),
            Constraint::Min(12),
        ],
    )
    .header(header)
    .block(block)
    .column_spacing(1);
    frame.render_widget(table, area);
}

fn render_ban_panel(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    let block = panel_block(" ban intel ", theme);
    let mut lines = Vec::new();
    if let Some(status) = &app.status {
        lines.push(kv_line(
            theme,
            "counts",
            &format!(
                "local={} remote={} agents={}",
                status.tracey_ban_local_bans,
                status.tracey_ban_remote_bans,
                status.tracey_ban_remote_agents
            ),
            Some(
                if status.tracey_ban_local_bans > 0 || status.tracey_ban_remote_bans > 0 {
                    Tone::Warn
                } else {
                    Tone::Good
                },
            ),
        ));
        let mut shown = 0usize;
        for entry in status
            .tracey_ban_local_entries
            .iter()
            .take(MAX_BAN_LINES / 2)
        {
            lines.push(kv_line(
                theme,
                "local",
                &truncate(entry, 32),
                Some(Tone::Bad),
            ));
            shown += 1;
        }
        for entry in status
            .tracey_ban_remote_entries
            .iter()
            .take(MAX_BAN_LINES.saturating_sub(shown))
        {
            lines.push(kv_line(
                theme,
                "remote",
                &truncate(entry, 32),
                Some(Tone::Warn),
            ));
        }
    } else {
        lines.push(error_line(
            theme,
            app.status_error.as_deref().unwrap_or("status offline"),
        ));
    }
    frame.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}

fn render_cluster_panel(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    let block = panel_block(" cluster / scale ", theme);
    let mut lines = Vec::new();
    if let Some(status) = &app.status {
        if let Some(loop_snapshot) = continuum_loop_snapshot(app) {
            lines.push(kv_line(
                theme,
                "loop",
                &format!(
                    "{} overall {} place {}",
                    loop_snapshot.mode,
                    format_ratio_pct(loop_snapshot.overall_score),
                    format_ratio_pct(loop_snapshot.placement_score)
                ),
                Some(continuum_loop_tone(&loop_snapshot.mode)),
            ));
            lines.push(kv_line(
                theme,
                "phases",
                &format!(
                    "P {} R {} O {} Re {}",
                    compact_loop_status(&loop_snapshot.plan.status),
                    compact_loop_status(&loop_snapshot.ramp.status),
                    compact_loop_status(&loop_snapshot.optimize.status),
                    compact_loop_status(&loop_snapshot.repeat.status)
                ),
                Some(continuum_loop_tone(&loop_snapshot.optimize.status)),
            ));
            lines.push(kv_line(
                theme,
                "next",
                &truncate(&loop_snapshot.next_action, 40),
                Some(Tone::Info),
            ));
        }
        if let Some(slurm) = &status.slurm {
            lines.push(kv_line(
                theme,
                "slurm",
                &format!(
                    "{} {}",
                    slurm.mode,
                    slurm.cluster_name.as_deref().unwrap_or("cluster")
                ),
                Some(if slurm.controller_healthy {
                    Tone::Good
                } else {
                    Tone::Warn
                }),
            ));
            if !slurm.roles.is_empty() {
                lines.push(kv_line(theme, "roles", &slurm.roles.join(","), None));
            }
            lines.push(kv_line(
                theme,
                "nodes",
                &format!(
                    "{} total {} idle {} alloc {} down",
                    slurm.nodes_total, slurm.nodes_idle, slurm.nodes_allocated, slurm.nodes_down
                ),
                None,
            ));
            lines.push(kv_line(
                theme,
                "jobs",
                &format!(
                    "{} total {} pending {} running {} failed",
                    slurm.jobs_total, slurm.jobs_pending, slurm.jobs_running, slurm.jobs_failed
                ),
                None,
            ));
        }
        if let Some(autoscaler) = &status.continuum_autoscaler {
            lines.push(kv_line(
                theme,
                "autoscale",
                &format!(
                    "{} req={} active={}",
                    autoscaler.controller_role,
                    autoscaler.requested_remote_nodes,
                    autoscaler.active_remote_nodes
                ),
                Some(if autoscaler.enabled {
                    Tone::Info
                } else {
                    Tone::Neutral
                }),
            ));
            if !autoscaler.pressure_signals.is_empty() {
                lines.push(kv_line(
                    theme,
                    "pressure",
                    &truncate(
                        &autoscaler
                            .pressure_signals
                            .iter()
                            .take(MAX_CLUSTER_PRESSURE)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(" | "),
                        40,
                    ),
                    Some(Tone::Warn),
                ));
            }
            if let Some(action) = &autoscaler.last_action {
                lines.push(kv_line(theme, "last action", &truncate(action, 40), None));
            }
        }
        if lines.is_empty() {
            lines.push(kv_line(
                theme,
                "cluster",
                "no slurm or autoscaler snapshot",
                Some(Tone::Neutral),
            ));
        }
    } else {
        lines.push(error_line(
            theme,
            app.status_error.as_deref().unwrap_or("status offline"),
        ));
    }
    frame.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}

fn render_workload_panel(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    let block = panel_block(" workloads ", theme);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut process_rows = process_rows_from_telemetry(app);
    if process_rows.is_empty() {
        process_rows = app.log_view.process_rows.clone();
    }
    process_rows.sort_by(compare_process_rows);
    process_rows.truncate(MAX_PROCESS_ROWS);

    let mut gpu_rows = gpu_rows_from_telemetry(app);
    if gpu_rows.is_empty() {
        gpu_rows = app.log_view.gpu_rows.clone();
    }
    gpu_rows.sort_by(compare_gpu_rows);
    gpu_rows.truncate(MAX_GPU_ROWS);

    let mut disk_rows = disk_rows_from_telemetry(app);
    if disk_rows.is_empty() {
        disk_rows = app.log_view.disk_rows.clone();
    }
    disk_rows.sort_by(compare_disk_rows);
    disk_rows.truncate(MAX_DISK_ROWS);

    if !process_rows.is_empty() {
        let sections = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(5), Constraint::Length(2)])
            .split(inner);
        let header = Row::new(vec!["pid", "proc", "cpu", "mem", "io"]).style(
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        );
        let rows = process_rows.iter().map(|row| {
            Row::new(vec![
                Cell::from(row.pid.to_string()),
                Cell::from(truncate(&row.name, 14)),
                Cell::from(
                    row.cpu_pct
                        .map(|value| format!("{value:.1}"))
                        .unwrap_or_else(|| "-".to_string()),
                ),
                Cell::from(
                    row.mem_bytes
                        .map(format_bytes)
                        .unwrap_or_else(|| "-".to_string()),
                ),
                Cell::from(
                    row.io_bps
                        .map(format_bps)
                        .unwrap_or_else(|| "-".to_string()),
                ),
            ])
        });
        let table = Table::new(
            rows,
            [
                Constraint::Length(6),
                Constraint::Length(14),
                Constraint::Length(6),
                Constraint::Length(10),
                Constraint::Min(8),
            ],
        )
        .header(header)
        .column_spacing(1);
        frame.render_widget(table, sections[0]);

        let summary = workload_summary(app);
        frame.render_widget(
            Paragraph::new(summary).style(Style::default().fg(theme.muted)),
            sections[1],
        );
        return;
    }

    let mut lines = Vec::new();
    for gpu in &gpu_rows {
        lines.push(kv_line(
            theme,
            &truncate(&gpu.id, 10),
            &format!(
                "{} util={} temp={} power={}",
                truncate(&gpu.name, 10),
                gpu.util_pct
                    .map(|value| format!("{value:.0}%"))
                    .unwrap_or_else(|| "n/a".to_string()),
                gpu.temp_c
                    .map(|value| format!("{value:.0}C"))
                    .unwrap_or_else(|| "n/a".to_string()),
                gpu.power_w
                    .map(|value| format!("{value:.0}W"))
                    .unwrap_or_else(|| "n/a".to_string())
            ),
            Some(Tone::Info),
        ));
    }
    for disk in &disk_rows {
        lines.push(kv_line(
            theme,
            &truncate(&disk.mount, 10),
            &format!(
                "{} of {} ({})",
                disk.used_bytes
                    .map(format_bytes)
                    .unwrap_or_else(|| "n/a".to_string()),
                disk.total_bytes
                    .map(format_bytes)
                    .unwrap_or_else(|| "n/a".to_string()),
                disk.used_ratio
                    .map(|value| format!("{:.0}%", value * 100.0))
                    .unwrap_or_else(|| "n/a".to_string())
            ),
            Some(if disk.used_ratio.unwrap_or(0.0) >= 0.85 {
                Tone::Warn
            } else {
                Tone::Neutral
            }),
        ));
    }
    if lines.is_empty() {
        lines.push(error_line(
            theme,
            app.log_error
                .as_deref()
                .unwrap_or("waiting for process, gpu, or disk samples"),
        ));
    }
    frame.render_widget(
        Paragraph::new(lines).block(panel_block(" workloads ", theme)),
        area,
    );
}

fn workload_summary(app: &TraceyTopApp) -> String {
    let mut gpu_rows = gpu_rows_from_telemetry(app);
    if gpu_rows.is_empty() {
        gpu_rows = app.log_view.gpu_rows.clone();
    }
    gpu_rows.sort_by(compare_gpu_rows);

    let mut disk_rows = disk_rows_from_telemetry(app);
    if disk_rows.is_empty() {
        disk_rows = app.log_view.disk_rows.clone();
    }
    disk_rows.sort_by(compare_disk_rows);

    let mut summary = Vec::new();
    if let Some(gpu) = gpu_rows.first() {
        summary.push(format!(
            "gpu {} util {} temp {}",
            gpu.id,
            gpu.util_pct
                .map(|value| format!("{value:.0}%"))
                .unwrap_or_else(|| "n/a".to_string()),
            gpu.temp_c
                .map(|value| format!("{value:.0}C"))
                .unwrap_or_else(|| "n/a".to_string())
        ));
    }
    if let Some(disk) = disk_rows.first() {
        summary.push(format!(
            "disk {} {}",
            disk.mount,
            disk.used_ratio
                .map(|value| format!("{:.0}% used", value * 100.0))
                .unwrap_or_else(|| "n/a".to_string())
        ));
    }
    if summary.is_empty() {
        "no gpu or disk summary from recent embedded samples".to_string()
    } else {
        truncate(&summary.join(" | "), 80)
    }
}

fn render_local_location_panel(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    if app.status.is_none() {
        frame.render_widget(
            Paragraph::new(vec![error_line(theme, "waiting for status snapshot")])
                .block(panel_block(" self / inference ", theme)),
            area,
        );
        return;
    }
    let Some(location) = effective_self_location(app) else {
        frame.render_widget(
            Paragraph::new(vec![error_line(theme, "location inference unavailable")])
                .block(panel_block(" self / inference ", theme)),
            area,
        );
        return;
    };
    let mut lines = Vec::new();
    lines.push(kv_line(theme, "host", &location.host, Some(Tone::Info)));
    lines.push(kv_line(
        theme,
        "relation",
        &location.relation,
        Some(Tone::Neutral),
    ));
    if let Some(system) = location.system.as_deref() {
        lines.push(kv_line(theme, "system", system, Some(Tone::Neutral)));
    }
    if let Some(cpu) = location.cpu.as_deref() {
        lines.push(kv_line(theme, "cpu", cpu, Some(Tone::Neutral)));
    }
    if let Some(process) = location.process.as_deref() {
        lines.push(kv_line(theme, "process", process, Some(Tone::Neutral)));
    }
    if let Some(threads) = location.threads {
        lines.push(kv_line(
            theme,
            "threads",
            &threads.to_string(),
            Some(Tone::Neutral),
        ));
    }
    lines.push(location_guess_line(theme, "geo", location.geo.as_ref()));
    lines.push(location_guess_line(theme, "site", location.site.as_ref()));
    lines.push(location_guess_line(
        theme,
        "building",
        location.building.as_ref(),
    ));
    lines.push(location_guess_line(theme, "room", location.room.as_ref()));
    lines.push(location_guess_line(
        theme,
        "network",
        location.network.as_ref(),
    ));
    lines.push(location_guess_line(
        theme,
        "physical",
        location.physical.as_ref(),
    ));
    if let Some(status_addr) = location.status_addr.as_deref() {
        lines.push(kv_line(
            theme,
            "status",
            &format!(
                "{} {}",
                if location.secure_status {
                    "🔒"
                } else {
                    "🔓"
                },
                status_addr
            ),
            Some(if location.secure_status {
                Tone::Good
            } else {
                Tone::Warn
            }),
        ));
    }
    if !location.addresses.is_empty() {
        lines.push(kv_line(
            theme,
            "ip",
            &location.addresses.join(", "),
            Some(Tone::Info),
        ));
    }
    if !location.evidence.is_empty() {
        lines.push(kv_line(
            theme,
            "evidence",
            &location.evidence.join(" | "),
            Some(Tone::Neutral),
        ));
    }

    frame.render_widget(
        Paragraph::new(lines)
            .block(panel_block(" self / inference ", theme))
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn render_location_summary_panel(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    let Some(status) = &app.status else {
        frame.render_widget(
            Paragraph::new(vec![error_line(theme, "waiting for cluster topology")])
                .block(panel_block(" cluster location ", theme)),
            area,
        );
        return;
    };

    let Some(location) = effective_self_location(app) else {
        frame.render_widget(
            Paragraph::new(vec![error_line(theme, "location inference unavailable")])
                .block(panel_block(" cluster location ", theme)),
            area,
        );
        return;
    };

    let peers = effective_peer_locations(app, Some(&location));
    let secure_count = peers.iter().filter(|peer| peer.secure_status).count()
        + usize::from(location.secure_status);
    let insecure_count = peers.len() + 1usize - secure_count;
    let same_room = peers
        .iter()
        .filter(|peer| same_location_guess(location.room.as_ref(), peer.room.as_ref()))
        .count();
    let same_building = peers
        .iter()
        .filter(|peer| same_location_guess(location.building.as_ref(), peer.building.as_ref()))
        .count();
    let mut lines = vec![
        kv_line(
            theme,
            "cluster",
            &format!("{} nodes / {} peers", peers.len() + 1, peers.len()),
            Some(Tone::Info),
        ),
        kv_line(
            theme,
            "coordinator",
            status
                .proxy_agent_id
                .as_deref()
                .unwrap_or(status.agent_id.as_str()),
            Some(Tone::Neutral),
        ),
        kv_line(
            theme,
            "security",
            &format!("{secure_count} secure / {insecure_count} insecure"),
            Some(if insecure_count == 0 {
                Tone::Good
            } else {
                Tone::Warn
            }),
        ),
        kv_line(
            theme,
            "same room",
            &format!("{same_room} peers share the strongest room hypothesis"),
            Some(Tone::Neutral),
        ),
        kv_line(
            theme,
            "same bldg",
            &format!("{same_building} peers align on building/site"),
            Some(Tone::Neutral),
        ),
    ];

    let mut nearest: Vec<_> = peers.iter().collect();
    nearest.sort_by(|left, right| {
        left.latency_ms
            .cmp(&right.latency_ms)
            .then_with(|| left.host.cmp(&right.host))
            .then_with(|| left.agent_id.cmp(&right.agent_id))
    });
    for peer in nearest.into_iter().take(4) {
        let room = location_guess_compact(peer.room.as_ref().or(peer.network.as_ref()));
        let latency = peer
            .latency_ms
            .map(|value| format!("{value}ms"))
            .unwrap_or_else(|| "n/a".to_string());
        let lock = if peer.secure_status { "🔒" } else { "🔓" };
        lines.push(kv_line(
            theme,
            &truncate(&peer.host, 11),
            &format!("{lock} {latency} {} {}", peer.relation, room),
            Some(if peer.latency_ms.unwrap_or(u64::MAX) <= 10 {
                Tone::Good
            } else {
                Tone::Info
            }),
        ));
    }

    if peers.is_empty() {
        lines.push(error_line(
            theme,
            "no remote peers discovered yet; map will update from discovery gossip",
        ));
    }

    frame.render_widget(
        Paragraph::new(lines)
            .block(panel_block(" cluster location ", theme))
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn render_location_map_panel(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    let lines = build_location_map_lines(app, area.width.saturating_sub(2) as usize, area.height);
    frame.render_widget(
        Paragraph::new(lines)
            .block(panel_block(" inferred map ", theme))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn build_location_map_lines(app: &TraceyTopApp, width: usize, height: u16) -> Vec<Line<'static>> {
    if app.status.is_none() {
        return vec![Line::from("waiting for status snapshot")];
    }

    let Some(self_location) = effective_self_location(app) else {
        return vec![Line::from("location inference unavailable")];
    };

    let mut nodes = Vec::new();
    nodes.push(self_location.clone());
    nodes.extend(effective_peer_locations(app, Some(&self_location)));

    nodes.sort_by(|left, right| {
        right
            .is_self
            .cmp(&left.is_self)
            .then_with(|| left.latency_ms.cmp(&right.latency_ms))
            .then_with(|| left.host.cmp(&right.host))
            .then_with(|| left.agent_id.cmp(&right.agent_id))
    });

    let mut rows: Vec<(String, String, String, AgentLocationSnapshot)> = nodes
        .into_iter()
        .map(|node| {
            let geo = diagram_group_label(node.geo.as_ref(), "geo ?");
            let site = diagram_group_label(node.site.as_ref().or(node.building.as_ref()), "site ?");
            let room = diagram_group_label(node.room.as_ref().or(node.network.as_ref()), "room ?");
            (geo, site, room, node)
        })
        .collect();
    rows.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| left.1.cmp(&right.1))
            .then_with(|| left.2.cmp(&right.2))
            .then_with(|| right.3.is_self.cmp(&left.3.is_self))
            .then_with(|| left.3.latency_ms.cmp(&right.3.latency_ms))
            .then_with(|| left.3.host.cmp(&right.3.host))
    });

    let mut lines = vec![Line::from("fuzzy location graph")];
    let mut current_geo: Option<String> = None;
    let mut current_site: Option<String> = None;
    let mut current_room: Option<String> = None;

    for (geo, site, room, node) in rows {
        if current_geo.as_deref() != Some(geo.as_str()) {
            lines.push(Line::from(truncate(&format!("geo {geo}"), width)));
            current_geo = Some(geo.clone());
            current_site = None;
            current_room = None;
        }
        if current_site.as_deref() != Some(site.as_str()) {
            lines.push(Line::from(truncate(&format!("|- site {site}"), width)));
            current_site = Some(site.clone());
            current_room = None;
        }
        if current_room.as_deref() != Some(room.as_str()) {
            lines.push(Line::from(truncate(&format!("|  `- room {room}"), width)));
            current_room = Some(room.clone());
        }
        lines.push(Line::from(truncate(
            &format!("|     |- {}", location_map_node(&node)),
            width,
        )));
    }

    if let Some(status) = &app.status {
        let blocked = status
            .blocked_ip_locations
            .iter()
            .take(5)
            .collect::<Vec<_>>();
        if !blocked.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(truncate(
                "blocked ip location hypotheses",
                width,
            )));
            for entry in blocked {
                let geo = location_guess_compact(entry.geo.as_ref().or(entry.site.as_ref()));
                let room = location_guess_compact(entry.room.as_ref().or(entry.network.as_ref()));
                let physical = location_guess_compact(entry.physical.as_ref());
                let ports = if entry.probe.open_ports.is_empty() {
                    "-".to_string()
                } else {
                    entry
                        .probe
                        .open_ports
                        .iter()
                        .map(|port| port.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                };
                lines.push(Line::from(truncate(
                    &format!(
                        "|- {} src={} conf={:.0}% geo={} room={} phys={} probe={} ports={} bans={}",
                        entry.ip,
                        entry.source,
                        entry.confidence * 100.0,
                        geo,
                        room,
                        physical,
                        entry.probe.status,
                        ports,
                        entry.ban_count
                    ),
                    width,
                )));
            }
        }
    }

    let max_lines = height.saturating_sub(2) as usize;
    if lines.len() > max_lines {
        let hidden = lines.len() - max_lines + 1;
        lines.truncate(max_lines.saturating_sub(1));
        lines.push(Line::from(truncate(
            &format!("... {hidden} more rows hidden; widen or filter the cluster"),
            width,
        )));
    }
    lines
}

fn location_map_node(node: &AgentLocationSnapshot) -> String {
    let lock = if node.secure_status { "🔒" } else { "🔓" };
    let version = format!(
        "ver={}",
        node.agent_version
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .map(|value| format!("v{value}"))
            .unwrap_or_else(|| "v?".to_string())
    );
    let latency = node
        .latency_ms
        .map(|value| format!("{value}ms"))
        .unwrap_or_else(|| "n/a".to_string());
    let room = location_guess_compact(node.room.as_ref().or(node.network.as_ref()));
    let physical = location_guess_compact(node.physical.as_ref());
    let mut parts = vec![
        if node.is_self { "self" } else { "peer" }.to_string(),
        node.host.clone(),
        version,
        lock.to_string(),
        format!("lat={latency}"),
        format!("role={}", node.relation),
        format!("room={room}"),
        format!("phys={physical}"),
    ];
    if let Some(building) = node.building.as_ref() {
        parts.push(format!(
            "bldg={} {:.0}%",
            building.label,
            building.confidence * 100.0
        ));
    }
    parts.join(" ")
}

fn diagram_group_label(guess: Option<&crate::location::LocationGuess>, fallback: &str) -> String {
    guess
        .map(|value| format!("{} ({:.0}%)", value.label, value.confidence * 100.0))
        .unwrap_or_else(|| fallback.to_string())
}

fn location_guess_line(
    theme: Theme,
    key: &str,
    guess: Option<&crate::location::LocationGuess>,
) -> Line<'static> {
    match guess {
        Some(guess) => kv_line(
            theme,
            key,
            &format!("{} ({:.0}%)", guess.label, guess.confidence * 100.0),
            Some(tone_for_location_confidence(guess.confidence)),
        ),
        None => kv_line(theme, key, "?", Some(Tone::Warn)),
    }
}

fn location_guess_compact(guess: Option<&crate::location::LocationGuess>) -> String {
    guess
        .map(|value| format!("{}:{:.0}%", value.label, value.confidence * 100.0))
        .unwrap_or_else(|| "?".to_string())
}

fn tone_for_location_confidence(confidence: f64) -> Tone {
    if confidence >= 0.80 {
        Tone::Good
    } else if confidence >= 0.55 {
        Tone::Info
    } else if confidence >= 0.35 {
        Tone::Warn
    } else {
        Tone::Bad
    }
}

fn same_location_guess(
    left: Option<&crate::location::LocationGuess>,
    right: Option<&crate::location::LocationGuess>,
) -> bool {
    matches!(
        (left, right),
        (Some(left), Some(right)) if left.label.eq_ignore_ascii_case(&right.label)
    )
}

fn telemetry_snapshot(app: &TraceyTopApp) -> Option<&ContinuumTelemetrySnapshot> {
    app.status
        .as_ref()
        .and_then(|status| status.continuum_telemetry.as_ref())
}

fn assessment_snapshot(app: &TraceyTopApp) -> Option<&ContinuumAssessmentSnapshot> {
    app.status
        .as_ref()
        .and_then(|status| status.continuum_assessment.as_ref())
}

fn assessment_comm_brief(assessment: &ContinuumAssessmentSnapshot) -> String {
    let comm = &assessment.communication;
    format!(
        "comm p{}/{} r{}/{} dup={} sm={}",
        comm.plan_fetch_successes,
        comm.plan_fetch_failures,
        comm.report_successes,
        comm.report_failures,
        comm.duplicate_reports,
        comm.semantic_failures + comm.stale_plan_recoveries
    )
}

fn assessment_tone(assessment: &ContinuumAssessmentSnapshot) -> Tone {
    let risk_tone = tone_for_ratio(assessment.summary.compromise_risk);
    if assessment.communication.consecutive_failures > 0
        || assessment.communication.auth_failures > 0
    {
        Tone::Warn
    } else {
        risk_tone
    }
}

fn continuum_loop_snapshot(app: &TraceyTopApp) -> Option<&ContinuumLoopSnapshot> {
    app.status
        .as_ref()
        .and_then(|status| status.continuum_loop.as_ref())
}

fn continuum_loop_tone(status: &str) -> Tone {
    match status.trim().to_ascii_lowercase().as_str() {
        "ready" | "steady" | "open" | "learning" => Tone::Good,
        "balanced" | "watch" | "standby" | "local_only" | "manual" => Tone::Neutral,
        "active" | "degraded" | "tight" => Tone::Warn,
        "constrained" | "avoid" | "stale" => Tone::Bad,
        _ => Tone::Info,
    }
}

fn compact_loop_status(status: &str) -> String {
    match status.trim().to_ascii_lowercase().as_str() {
        "local_only" => "local".to_string(),
        "constrained" => "constrain".to_string(),
        "learning" => "learn".to_string(),
        "balanced" => "balance".to_string(),
        other if !other.is_empty() => other.to_string(),
        _ => "-".to_string(),
    }
}

fn guard_snapshot(app: &TraceyTopApp) -> Option<&TraceyGuardStatusSnapshot> {
    app.status
        .as_ref()
        .and_then(|status| status.tracey_guard.as_ref())
}

fn highest_risk_guard_gpu(
    guard: &TraceyGuardStatusSnapshot,
) -> Option<&crate::tracey_guard::GpuHealthView> {
    guard.gpu_health.iter().max_by(|left, right| {
        let left_score = left.last_risk + (left.consecutive_failures as f64 * 0.05);
        let right_score = right.last_risk + (right.consecutive_failures as f64 * 0.05);
        left_score
            .partial_cmp(&right_score)
            .unwrap_or(Ordering::Equal)
            .then_with(|| left.last_probe_ms.cmp(&right.last_probe_ms))
    })
}

fn tone_from_text(value: &str) -> Tone {
    match value.trim().to_ascii_lowercase().as_str() {
        "good" | "healthy" | "pass" | "ok" | "nominal" | "on" => Tone::Good,
        "warn" | "warning" | "suspect" | "degraded" | "timeout" | "deep_test" | "deep-test" => {
            Tone::Warn
        }
        "bad" | "error" | "fail" | "failed" | "critical" | "high" | "quarantined" | "condemned"
        | "shutdown" | "isolate" | "offline" => Tone::Bad,
        "info" | "medium" | "observability" | "operator" | "automation" | "system" | "network" => {
            Tone::Info
        }
        _ => Tone::Neutral,
    }
}

fn tone_for_guard_state(value: &str) -> Tone {
    tone_from_text(value)
}

fn tone_for_pct(value: f64) -> Tone {
    if value >= 90.0 {
        Tone::Bad
    } else if value >= 75.0 {
        Tone::Warn
    } else if value > 0.0 {
        Tone::Info
    } else {
        Tone::Neutral
    }
}

fn tone_for_temp(value: f64) -> Tone {
    if value >= 88.0 {
        Tone::Bad
    } else if value >= 78.0 {
        Tone::Warn
    } else if value > 0.0 {
        Tone::Info
    } else {
        Tone::Neutral
    }
}

fn tone_for_ratio(value: f64) -> Tone {
    if value >= 0.80 {
        Tone::Bad
    } else if value >= 0.50 {
        Tone::Warn
    } else if value > 0.0 {
        Tone::Info
    } else {
        Tone::Neutral
    }
}

fn section_line(theme: Theme, title: &str) -> Line<'static> {
    Line::from(vec![Span::styled(
        format!("> {title}"),
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD),
    )])
}

fn format_pct(value: f64) -> String {
    format!("{value:.0}%")
}

fn format_ratio_pct(value: f64) -> String {
    format!("{:.0}%", value.clamp(0.0, 1.0) * 100.0)
}

fn format_temp(value: f64) -> String {
    format!("{value:.0}C")
}

fn format_power(value: f64) -> String {
    format!("{value:.0}W")
}

fn format_opt_pct(value: Option<f64>) -> String {
    value.map(format_pct).unwrap_or_else(|| "n/a".to_string())
}

fn format_opt_ratio_pct(value: Option<f64>) -> String {
    value
        .map(format_ratio_pct)
        .unwrap_or_else(|| "n/a".to_string())
}

fn format_opt_temp(value: Option<f64>) -> String {
    value.map(format_temp).unwrap_or_else(|| "n/a".to_string())
}

fn format_opt_power(value: Option<f64>) -> String {
    value.map(format_power).unwrap_or_else(|| "n/a".to_string())
}

fn format_opt_bps(value: Option<f64>) -> String {
    value.map(format_bps).unwrap_or_else(|| "n/a".to_string())
}

fn execution_context_summary(execution: &crate::tracey_guard::ProbeExecution) -> String {
    let context = &execution.context;
    let mut parts = Vec::new();
    for key in [
        "mem_used_ratio",
        "ecc_error_count",
        "deep_dive",
        "remote_support",
    ] {
        if let Some(value) = context.get(key) {
            let label = match key {
                "mem_used_ratio" => format!(
                    "mem {}",
                    value
                        .parse::<f64>()
                        .ok()
                        .map(format_ratio_pct)
                        .unwrap_or_else(|| value.clone())
                ),
                "ecc_error_count" => format!("ecc {value}"),
                "deep_dive" => format!("deep {value}"),
                "remote_support" => format!("remote {value}"),
                _ => format!("{key}={value}"),
            };
            parts.push(label);
        }
    }
    if parts.is_empty() {
        parts.push(format!(
            "{}ns mismatch={}",
            execution.execution_time_ns, execution.mismatch_count
        ));
    }
    parts.join(" ")
}

fn process_rows_from_telemetry(app: &TraceyTopApp) -> Vec<ProcessRow> {
    let Some(telemetry) = telemetry_snapshot(app) else {
        return Vec::new();
    };
    telemetry
        .server
        .processes
        .iter()
        .map(|process| ProcessRow {
            pid: process.pid,
            name: process.name.clone(),
            cpu_pct: process.cpu_pct,
            mem_bytes: process.mem_bytes,
            io_bps: process.io_bps,
        })
        .collect()
}

fn gpu_rows_from_telemetry(app: &TraceyTopApp) -> Vec<GpuRow> {
    let Some(telemetry) = telemetry_snapshot(app) else {
        return Vec::new();
    };
    telemetry
        .gpus
        .iter()
        .map(|gpu| GpuRow {
            id: gpu.gpu_id.clone(),
            name: gpu.name.clone().unwrap_or_else(|| "gpu".to_string()),
            source: gpu
                .guard_state
                .clone()
                .or_else(|| gpu.source.clone())
                .unwrap_or_else(|| "embedded".to_string()),
            util_pct: gpu.util_pct,
            temp_c: gpu.temp_c,
            power_w: gpu.power_w,
        })
        .collect()
}

fn disk_rows_from_telemetry(app: &TraceyTopApp) -> Vec<DiskRow> {
    let Some(telemetry) = telemetry_snapshot(app) else {
        return Vec::new();
    };
    telemetry
        .server
        .disks
        .iter()
        .map(|disk| DiskRow {
            mount: disk.mount.clone(),
            used_ratio: disk.used_ratio,
            used_bytes: disk.used_bytes,
            total_bytes: disk.total_bytes,
        })
        .collect()
}

fn render_footer(frame: &mut Frame, area: Rect, app: &TraceyTopApp, theme: Theme) {
    let mut parts = Vec::new();
    parts.push(Span::styled("q/Esc", Style::default().fg(theme.accent)));
    parts.push(Span::styled(" quit  ", Style::default().fg(theme.muted)));
    parts.push(Span::styled("r", Style::default().fg(theme.accent)));
    parts.push(Span::styled(" refresh  ", Style::default().fg(theme.muted)));
    parts.push(Span::styled("Tab/←/→", Style::default().fg(theme.accent)));
    parts.push(Span::styled(
        format!(" page {} {}  ", app.page.label(), app.page.shortcut()),
        Style::default().fg(theme.muted),
    ));

    if let Some(status_error) = &app.status_error {
        parts.push(Span::styled(
            truncate(status_error, 42),
            Style::default().fg(theme.bad),
        ));
    } else if let Some(log_error) = &app.log_error {
        parts.push(Span::styled(
            truncate(log_error, 42),
            Style::default().fg(theme.warn),
        ));
    } else if let Some(ts_ms) = app.log_view.last_log_ts_ms {
        parts.push(Span::styled(
            format!("log age {}", human_age_ms(now_ms().saturating_sub(ts_ms))),
            Style::default().fg(theme.muted),
        ));
    }

    frame.render_widget(Paragraph::new(Line::from(parts)), area);
}

fn panel_block<'a>(title: &'a str, theme: Theme) -> Block<'a> {
    Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.frame))
        .title(Span::styled(
            title,
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
        ))
}

fn kv_line(theme: Theme, key: &str, value: &str, tone: Option<Tone>) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{key:<11}"), Style::default().fg(theme.muted)),
        Span::styled(
            truncate(value, 52),
            Style::default().fg(tone
                .map(|tone| tone_color(tone, theme))
                .unwrap_or(theme.text)),
        ),
    ])
}

fn error_line(theme: Theme, value: &str) -> Line<'static> {
    Line::from(vec![Span::styled(
        truncate(value, 60),
        Style::default().fg(theme.bad),
    )])
}

fn tone_color(tone: Tone, theme: Theme) -> Color {
    match tone {
        Tone::Good => theme.good,
        Tone::Warn => theme.warn,
        Tone::Bad => theme.bad,
        Tone::Info => theme.accent,
        Tone::Neutral => theme.text,
    }
}

fn bool_word(value: bool) -> &'static str {
    if value { "on" } else { "off" }
}

fn truncate(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_string();
    }
    value
        .chars()
        .take(max_chars.saturating_sub(3))
        .collect::<String>()
        + "..."
}

fn human_age_ms(ms: u64) -> String {
    if ms < 1_000 {
        format!("{}ms", ms)
    } else if ms < 60_000 {
        format!("{:.1}s", (ms as f64) / 1_000.0)
    } else if ms < 3_600_000 {
        format!("{:.1}m", (ms as f64) / 60_000.0)
    } else {
        format!("{:.1}h", (ms as f64) / 3_600_000.0)
    }
}

fn format_mbps(value: f64) -> String {
    format!("{value:.0}Mbps")
}

fn format_bytes(value: f64) -> String {
    human_bytes(value, false)
}

fn format_bps(value: f64) -> String {
    human_bytes(value, true)
}

fn human_bytes(value: f64, per_second: bool) -> String {
    let mut scaled = value.max(0.0);
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut idx = 0usize;
    while scaled >= 1024.0 && idx + 1 < units.len() {
        scaled /= 1024.0;
        idx += 1;
    }
    if per_second {
        format!("{scaled:.1} {}/s", units[idx])
    } else {
        format!("{scaled:.1} {}", units[idx])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::location::LocationGuess;
    use serde_json::json;
    use std::fs;
    use std::time::Duration;

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "tracey-top-test-{}-{}-{}",
            name,
            std::process::id(),
            now_ms()
        ))
    }

    fn test_options(status_url: &str) -> TopOptions {
        TopOptions {
            status_url: status_url.to_string(),
            log_path: None,
            refresh_interval: Duration::from_secs(1),
            auth_token: None,
            tail_bytes: DEFAULT_TAIL_BYTES,
            show_help: false,
            status_explicit: true,
            log_path_explicit: true,
            attach_label: Some("test".to_string()),
        }
    }

    fn test_status(agent_id: &str) -> StatusSnapshot {
        StatusSnapshot {
            ts_ms: 1,
            status: Some("healthy".to_string()),
            status_addr: None,
            agent_id: agent_id.to_string(),
            agent_version: Some(crate::package_version().to_string()),
            is_coordinator: true,
            leader_rank: 0,
            leader_count: 1,
            proxy_agent_id: None,
            proxy_addr: None,
            proxy_latency_ms: None,
            is_prometheus_exporter: false,
            prometheus_exporter_agent_id: None,
            prometheus_exporter_addr: None,
            prometheus_exporter_latency_ms: None,
            prometheus_exporter_bandwidth_mbps: None,
            local_prometheus_probe_ready: None,
            local_prometheus_latency_ms: None,
            local_prometheus_bandwidth_mbps: None,
            posture: "Balanced".to_string(),
            decision_threshold: 0.5,
            active_response: false,
            shutdown_enabled: false,
            update_enabled: false,
            telemetry_enabled: true,
            discovery_enabled: true,
            tracey_ban_local_bans: 0,
            tracey_ban_remote_bans: 0,
            tracey_ban_remote_agents: 0,
            tracey_ban_local_entries: Vec::new(),
            tracey_ban_remote_entries: Vec::new(),
            blocked_ip_locations: Vec::new(),
            tracey_guard: None,
            slurm: None,
            continuum_autoscaler: None,
            continuum_assessment: None,
            continuum_telemetry: None,
            continuum_loop: None,
            ai_lab: AiLabStatusSnapshot::default(),
            location: AgentLocationSnapshot::default(),
            peer_locations: Vec::new(),
        }
    }

    fn test_app(status_url: &str, status: StatusSnapshot) -> TraceyTopApp {
        TraceyTopApp {
            options: test_options(status_url),
            page: DashboardPage::Locations,
            status: Some(status),
            log_view: LogView::default(),
            status_error: None,
            log_error: None,
            last_refresh: Instant::now(),
        }
    }

    fn line_text(line: &Line<'_>) -> String {
        line.spans
            .iter()
            .map(|span| span.content.as_ref())
            .collect::<String>()
    }

    #[test]
    fn normalize_status_url_rewrites_unspecified_bind_hosts() {
        assert_eq!(
            normalize_status_url("0.0.0.0:48000"),
            "http://127.0.0.1:48000/status"
        );
        assert_eq!(normalize_status_url("0.0.0.0"), "http://127.0.0.1/status");
        assert_eq!(
            normalize_status_url("http://[::]:48000"),
            "http://[::1]:48000/status"
        );
        assert_eq!(normalize_status_url("[::]"), "http://[::1]/status");
        assert_eq!(
            normalize_status_url("https://tracey.local:48000/status"),
            "https://tracey.local:48000/status"
        );
    }

    #[test]
    fn normalize_status_url_prefers_https_for_non_loopback_targets() {
        assert_eq!(
            normalize_status_url("tracey.example.com:48000"),
            "https://tracey.example.com:48000/status"
        );
        assert_eq!(
            normalize_status_url("192.0.2.15:48000"),
            "https://192.0.2.15:48000/status"
        );
    }

    #[test]
    fn normalize_status_url_keeps_loopback_targets_on_http() {
        assert_eq!(
            normalize_status_url("localhost:48000"),
            "http://localhost:48000/status"
        );
        assert_eq!(
            normalize_status_url("127.0.0.1:48000"),
            "http://127.0.0.1:48000/status"
        );
        assert_eq!(
            normalize_status_url("[::1]:48000"),
            "http://[::1]:48000/status"
        );
    }

    #[test]
    fn default_status_url_prefers_https_for_public_addr_without_scheme() {
        let mut config = Config::default();
        config.status.public_addr = Some("tracey.example.com:48000".to_string());
        assert_eq!(
            default_status_url(&config),
            "https://tracey.example.com:48000/status"
        );
    }

    #[test]
    fn read_tail_lines_drops_partial_prefix() {
        let path = temp_path("tail-lines");
        fs::write(&path, "ignored-prefix\nline-one\nline-two\nline-three\n").unwrap();
        let lines = read_tail_lines(&path, 22, 10).unwrap();
        assert_eq!(
            lines,
            vec!["line-two".to_string(), "line-three".to_string()]
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn build_log_view_extracts_metrics_and_activity() {
        let event_cpu = json!({
            "type": "event",
            "payload": {
                "id": 1,
                "ts_ms": 10,
                "source": "embedded",
                "kind": "system_metric",
                "signal": 0.42,
                "severity": "medium",
                "attributes": {
                    "metric": "cpu_usage",
                    "value": "42.000",
                    "unit": "percent"
                }
            }
        })
        .to_string();
        let event_proc = json!({
            "type": "event",
            "payload": {
                "id": 2,
                "ts_ms": 11,
                "source": "embedded",
                "kind": "system_metric",
                "signal": 0.55,
                "severity": "medium",
                "attributes": {
                    "metric": "process_cpu_percent",
                    "value": "55.000",
                    "pid": "123",
                    "process": "tracey"
                }
            }
        })
        .to_string();
        let decision = json!({
            "type": "decision",
            "payload": {
                "event_id": 7,
                "ts_ms": 12,
                "kind": "observability",
                "action": "alert",
                "mean_risk": 0.81,
                "mean_confidence": 0.77,
                "telemetry": {
                    "fuzzy_order": 2,
                    "mean_z_abs": 1.2,
                    "mean_core_risk": 0.81,
                    "mean_interval_width": 0.18,
                    "mean_edge_membership": 0.44,
                    "mean_security_context": 0.55,
                    "mean_metric_context": 0.66,
                    "mean_aarnn_context": 0.0,
                    "mean_learned_confidence": 0.77
                },
                "quorum": 3,
                "agents": 4,
                "reason": "unit test"
            }
        })
        .to_string();

        let view = build_log_view(&[event_cpu, event_proc, decision]);
        assert_eq!(view.last_cpu_pct, Some(42.0));
        assert_eq!(view.process_rows.len(), 1);
        assert_eq!(view.process_rows[0].name, "tracey");
        assert_eq!(view.activity_rows.len(), 1);
        assert_eq!(view.activity_rows[0].kind, "DECISION");
        assert_eq!(view.risk_history.last().copied(), Some(81));
    }

    #[test]
    fn load_attach_config_uses_local_agent_config_and_storage_override() {
        let dir = temp_path("attach-config");
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("tracey.json");
        let override_log = dir.join("override.log");
        fs::write(
            &cfg_path,
            r#"{
                "status": { "enabled": true, "listen_addr": "0.0.0.0:49000" },
                "storage": { "log_path": "from-config.log" }
            }"#,
        )
        .unwrap();
        fs::write(&override_log, "").unwrap();

        let mut env_map = HashMap::new();
        env_map.insert("TRACEY_CONFIG".to_string(), "tracey.json".to_string());
        env_map.insert(
            "TRACEY_STORAGE_PATH".to_string(),
            "override.log".to_string(),
        );

        let cfg = load_attach_config(&env_map, Some(&dir));
        assert!(cfg.status.enabled);
        assert_eq!(cfg.status.listen_addr.as_deref(), Some("0.0.0.0:49000"));
        assert_eq!(
            resolve_agent_log_path(&env_map, &cfg, Some(&dir)),
            Some(override_log.clone())
        );
        assert_eq!(
            normalize_status_url(cfg.status.listen_addr.as_deref().unwrap()),
            "http://127.0.0.1:49000/status"
        );

        let _ = fs::remove_file(&cfg_path);
        let _ = fs::remove_file(&override_log);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn effective_self_location_falls_back_for_older_agents() {
        let mut status = test_status("cortex-1000");
        status.status_addr = Some("http://127.0.0.1:48000/status".to_string());
        let app = test_app("http://127.0.0.1:48000/status", status);

        let location = effective_self_location(&app).expect("fallback location");
        assert_eq!(location.agent_id, "cortex-1000");
        assert!(location.is_self);
        assert!(location.room.is_some());
        assert!(location.network.is_some());
        assert_eq!(
            location.status_addr.as_deref(),
            Some("http://127.0.0.1:48000/status")
        );
        assert_eq!(
            location.agent_version.as_deref(),
            Some(crate::package_version())
        );
    }

    #[test]
    fn fallback_banner_appears_when_server_location_is_missing() {
        let app = test_app("http://127.0.0.1:48000/status", test_status("cortex-1000"));

        let banner = location_inference_banner_text(&app).expect("fallback banner");
        assert!(banner.contains("client-side fallback inference active"));
    }

    #[test]
    fn fallback_banner_is_hidden_when_server_location_exists() {
        let mut status = test_status("cortex-1000");
        status.location.agent_id = "cortex-1000".to_string();
        status.location.host = "cortex".to_string();
        let app = test_app("http://127.0.0.1:48000/status", status);

        assert!(location_inference_banner_text(&app).is_none());
    }

    #[test]
    fn location_map_uses_fallback_self_snapshot() {
        let app = test_app("http://127.0.0.1:48000/status", test_status("cortex-1000"));

        let text = build_location_map_lines(&app, 90, 12)
            .iter()
            .map(line_text)
            .collect::<Vec<_>>()
            .join("\n");

        assert!(text.contains("fuzzy location graph"));
        assert!(text.contains("self"));
        assert!(text.contains(&format!("ver=v{}", crate::package_version())));
        assert!(text.contains("role=self"));
        assert!(!text.contains("location inference unavailable"));
    }

    #[test]
    fn header_lines_show_agent_version_discreetly() {
        let app = test_app(
            "https://tracey.example.com:48000/status",
            test_status("cortex-1000"),
        );
        let text = build_header_lines(&app, Theme::default())
            .iter()
            .map(line_text)
            .collect::<Vec<_>>()
            .join("\n");

        assert!(text.contains(&format!("v{}", crate::package_version())));
        assert!(text.contains("agent cortex-1000"));
    }

    #[test]
    fn location_map_shows_blocked_ip_location_hypotheses() {
        let mut status = test_status("cortex-1000");
        status.blocked_ip_locations.push(BlockedIpLocationSnapshot {
            ip: "185.136.52.240".to_string(),
            source: "local+remote".to_string(),
            ban_count: 6,
            confidence: 0.73,
            physical: Some(LocationGuess {
                label: "internet-host".to_string(),
                confidence: 0.57,
            }),
            probe: crate::location::BlockedIpProbeSnapshot {
                mode: "minimal_tcp_connect".to_string(),
                status: "cached".to_string(),
                origin: "local".to_string(),
                sampled_at_ms: Some(1),
                open_ports: vec![443],
            },
            ..BlockedIpLocationSnapshot::default()
        });
        let app = test_app("https://tracey.example.com:48000/status", status);

        let text = build_location_map_lines(&app, 120, 14)
            .iter()
            .map(line_text)
            .collect::<Vec<_>>()
            .join("\n");

        assert!(text.contains("blocked ip location hypotheses"));
        assert!(text.contains("185.136.52.240"));
        assert!(text.contains("phys=internet-host"));
        assert!(text.contains("probe=cached"));
    }

    #[test]
    fn location_map_shows_peer_versions() {
        let mut status = test_status("cortex-1000");
        status.location.agent_id = "cortex-1000".to_string();
        status.location.agent_version = Some("1.2.3".to_string());
        status.location.host = "cortex".to_string();
        status.location.relation = "self,coord".to_string();
        status.location.is_self = true;
        status.location.is_coordinator = true;
        status.peer_locations.push(AgentLocationSnapshot {
            agent_id: "peer-2000".to_string(),
            agent_version: Some("2.4.6".to_string()),
            host: "peerbox".to_string(),
            relation: "peer".to_string(),
            latency_ms: Some(8),
            secure_status: true,
            ..AgentLocationSnapshot::default()
        });
        let app = test_app("https://tracey.example.com:48000/status", status);

        let text = build_location_map_lines(&app, 120, 12)
            .iter()
            .map(line_text)
            .collect::<Vec<_>>()
            .join("\n");

        assert!(text.contains("ver=v1.2.3"));
        assert!(text.contains("ver=v2.4.6"));
        assert!(text.contains("peerbox"));
    }
}
