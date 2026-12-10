//! Shared Tracey runtime library used by the core agent and loader binaries.

pub mod aer;
pub mod ai_lab;
pub mod assets;
pub mod auth;
pub mod autoscaler;
pub mod bind;
pub mod bus;
pub mod capabilities;
mod cli;
pub mod config;
pub mod continuum_assessment;
pub mod continuum_loop;
pub mod continuum_telemetry;
pub mod coordination;
pub mod dashboard;
pub mod discovery;
pub mod embedded;
pub mod event;
pub mod governance;
pub mod gpu;
pub mod inventory;
pub mod loader;
pub mod loader_threat;
pub mod location;
pub mod network_ebpf;
pub mod network_intel;
mod peer_compat;
mod probe_backoff;
pub mod probe_watch;
pub mod prometheus_export;
pub mod redact;
pub mod refiner_tracking;
pub mod resource_forecast;
pub mod security;
pub mod sensors;
pub mod shutdown;
pub mod slurm;
pub mod status;
pub mod stimuli;
pub mod storage;
pub mod supervisor;
pub mod swarm;
pub mod telemetry;
pub mod tracey_ban;
pub mod tracey_guard;
pub mod tuning;
pub mod update;
pub mod version;

use crate::bus::EventBus;
use crate::config::Config;
use crate::shutdown::Shutdown;
use crate::swarm::{AdaptiveScorer, Agent, Coordinator, LearningSnapshot, SwarmDirective};
use crate::tracey_ban::{BanIntelHub, TraceyBanRuntimeHandle};
use crate::tracey_guard::TraceyGuardRuntimeHandle;
use crate::update::UpdateManager;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, watch};

/// Log level used when `RUST_LOG` is unset.
///
/// `warn` keeps security warnings (published keys, refused updates, failed
/// config reloads) visible in journald without the volume of `info`.
pub const DEFAULT_LOG_DIRECTIVE: &str = "warn";

/// Installs the global tracing subscriber. `RUST_LOG` overrides the default
/// [`DEFAULT_LOG_DIRECTIVE`].
pub fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(DEFAULT_LOG_DIRECTIVE));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}

/// How long `run_tracey` waits after triggering shutdown before it returns,
/// so tasks can flush and release their sockets. Well inside systemd's
/// default `TimeoutStopSec` of 90 s.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

pub fn package_version() -> &'static str {
    version::build_version()
}

pub fn release_version() -> &'static str {
    version::release_version()
}

fn listen_port(addr: &str) -> Option<u16> {
    addr.parse::<SocketAddr>()
        .ok()
        .map(|addr| addr.port())
        .or_else(|| addr.rsplit(':').next()?.parse::<u16>().ok())
}

pub async fn run_tracey(args: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
    if args.get(1).map(String::as_str) == Some("sign-update") {
        if let Err(msg) = update::run_sign_update(&args[2..]) {
            return Err(std::io::Error::new(std::io::ErrorKind::Other, msg).into());
        }
        return Ok(());
    }
    if matches!(args.get(1).map(String::as_str), Some("--version" | "-V")) {
        println!("{}", package_version());
        return Ok(());
    }
    if cli::maybe_run_cli(&args).await? {
        return Ok(());
    }

    if args.iter().any(|arg| arg == "--tui") {
        let result = tokio::task::spawn_blocking(move || {
            dashboard::run_tracey_tui(args).map_err(|err| err.to_string())
        })
        .await
        .map_err(|err| {
            std::io::Error::new(
                std::io::ErrorKind::Other,
                format!("tracey tui task failed: {}", err),
            )
        })?;
        if let Err(message) = result {
            return Err(std::io::Error::new(std::io::ErrorKind::Other, message).into());
        }
        return Ok(());
    }

    if args.iter().any(|arg| arg == "--supervisor") && std::env::var("TRACEY_SUPERVISED").is_err() {
        supervisor::run_supervisor().await?;
        return Ok(());
    }

    let runtime_options = cli::parse_runtime_start_options(&args)?;
    let mut config = Config::try_load()?;
    if let Some(mode) = runtime_options.ebpf_mode {
        tracing::info!(mode = %mode, "runtime eBPF mode override enabled");
        config.embedded.network_ebpf_mode = mode;
    }
    // Keys and tokens are redacted (TRACEY-NMSTT-G10).
    tracing::info!(config = %redact::redacted_json(&config), "tracey starting");
    if let Some(code) = tracey_ban::maybe_elevate_for_tracey_ban(&config.tracey_ban) {
        std::process::exit(code);
    }

    if config.discovery.enabled && config.discovery.shared_key == update::PLACEHOLDER_SHARED_KEY {
        tracing::warn!(
            "discovery shared_key is using the default value; rotate it before production"
        );
    }

    let (shutdown, shutdown_listener) = Shutdown::new();
    // Install the SIGTERM handler before anything long-running starts, so a
    // systemd stop during startup is also an orderly stop.
    let mut termination = shutdown::TerminationSignals::install();
    shutdown::spawn_shutdown_watcher(shutdown.clone());

    let bus = EventBus::new(config.bus_capacity);
    let storage = storage::Storage::new(config.storage.clone(), shutdown_listener.clone()).await?;
    let inventory = inventory::Inventory::new(
        config.inventory.clone(),
        storage.clone(),
        shutdown_listener.clone(),
    );

    let (assessment_tx, assessment_rx) = mpsc::channel(config.assessment_channel_capacity);
    let (governance_tx, governance_rx) = mpsc::channel(config.assessment_channel_capacity);
    let (directive_tx, directive_rx) = watch::channel(SwarmDirective::default());
    let (learning_tx, learning_rx) = watch::channel(LearningSnapshot::default());
    let (decision_tx, _) = broadcast::channel(config.assessment_channel_capacity);

    let tuner = if config.tuning.enabled {
        Some(tuning::AdaptiveTuner::new(
            config.tuning.clone(),
            config.decision_threshold,
        ))
    } else {
        None
    };

    let governance_state = std::sync::Arc::new(tokio::sync::RwLock::new(
        governance::GovernanceState::from_config(&config),
    ));
    let ban_intel = BanIntelHub::new(config.tracey_ban.remote_ttl_ms);
    let tracey_guard = if config.tracey_guard.enabled {
        tracey_guard::spawn_tracey_guard(
            config.tracey_guard.clone(),
            gpu::GpuBackendConfig::from_embedded_with_limit(
                &config.embedded,
                config.tracey_guard.max_devices,
            ),
            bus.clone(),
            storage.clone(),
            shutdown_listener.clone(),
        )
    } else {
        TraceyGuardRuntimeHandle::disabled(config.tracey_guard.remote_fault_ttl_ms)
    };

    let auth_system = auth::AuthSystem::from_config(&config.auth);
    let slurm_runtime = slurm::spawn_slurm_runtime(shutdown_listener.clone()).await;

    let local_capabilities = capabilities::Capabilities::local()
        .with_extra_tags(location::local_capability_tags())
        .with_extra_tags(slurm_runtime.capability_tags().await);

    let coordination = coordination::Coordination::new(
        config.agent_id.clone(),
        config.coordination.clone(),
        &config.discovery.shared_key,
        local_capabilities.clone(),
        package_version().to_string(),
    );
    let coordination_role = coordination.role_handle();
    let coordination_for_election = coordination.clone();
    let coordination_governance = governance_state.clone();
    tokio::spawn(async move {
        coordination_for_election
            .spawn_election(coordination_governance)
            .await;
    });

    let coordinator = Coordinator::new(
        assessment_rx,
        governance_rx,
        directive_tx,
        learning_tx,
        config.policy.clone(),
        config.decision_threshold,
        Duration::from_millis(config.decision_ttl_ms),
        config.assessment_quorum,
        config.active_response,
        config.shutdown_enabled,
        Duration::from_millis(config.learning_broadcast_ms),
        Duration::from_millis(config.directive_broadcast_ms),
        storage.clone(),
        decision_tx.clone(),
        AdaptiveScorer::new(config.min_samples, config.fuzzy.clone()),
        tuner,
        config.governance.clone(),
        governance_state.clone(),
        coordination.clone(),
    );
    tokio::spawn(coordinator.run(shutdown_listener.clone()));

    let prometheus_export_handle = prometheus_export::spawn_prometheus_exporter(
        config.prometheus_log_export.clone(),
        config.agent_id.clone(),
        bus.subscribe(),
        decision_tx.subscribe(),
        coordination.clone(),
        shutdown_listener.clone(),
        &config.discovery.shared_key,
    );
    let continuum_telemetry = continuum_telemetry::spawn_continuum_telemetry(
        config.agent_id.clone(),
        bus.subscribe(),
        decision_tx.subscribe(),
        shutdown_listener.clone(),
    );
    let resource_forecast = resource_forecast::spawn_resource_forecast(
        config.resource_forecast.clone(),
        continuum_telemetry.clone(),
        shutdown_listener.clone(),
    );
    // Peers poll /status and push /prometheus/ingest on the status surface.
    let status_probe_watch =
        probe_watch::ProbeWatchHandle::enabled("status", bus.clone(), storage.clone())
            .with_verified_peers(coordination.verified_peer_ips());
    let telemetry_http_probe_watch =
        probe_watch::ProbeWatchHandle::enabled("telemetry_http", bus.clone(), storage.clone());
    let telemetry_grpc_probe_watch =
        probe_watch::ProbeWatchHandle::enabled("telemetry_grpc", bus.clone(), storage.clone());
    let loader_threat_status = match loader_threat::LoaderThreatStatusHandle::from_config(
        &config.loader,
    ) {
        Ok(handle) => Some(handle),
        Err(err) => {
            tracing::warn!(
                error = %err,
                "loader threat snapshot handle unavailable; status and assessment will omit loader threat intel"
            );
            None
        }
    };
    let loader_probe_watch_status = if config.loader.enabled {
        match probe_watch::ProbeWatchSnapshotHandle::from_loader_config(&config.loader) {
            Ok(handle) => Some(handle),
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "loader probe-watch snapshot handle unavailable; status will omit loader probe intel"
                );
                None
            }
        }
    } else {
        None
    };
    let mut continuum_assessment_config = config.continuum_assessment.clone();
    if continuum_assessment_config.inherit_global_fuzzy {
        continuum_assessment_config.fuzzy = config.fuzzy.clone();
        continuum_assessment_config.min_samples = config.min_samples;
    }
    let continuum_assessment = continuum_assessment::spawn_continuum_assessment(
        continuum_assessment_config,
        config.agent_id.clone(),
        bus.clone(),
        storage.clone(),
        config.policy.clone(),
        config.min_samples,
        config.fuzzy.clone(),
        continuum_telemetry.clone(),
        tracey_guard.clone(),
        loader_threat_status.clone(),
        shutdown_listener.clone(),
    );
    let continuum_autoscaler = autoscaler::spawn_continuum_autoscaler(
        config.continuum_autoscaler.clone(),
        config.agent_id.clone(),
        coordination_role.clone(),
        slurm_runtime.clone(),
        shutdown_listener.clone(),
    );
    let mut tracey_ban_config = config.tracey_ban.clone();
    if tracey_ban_config.inherit_global_fuzzy {
        tracey_ban_config.fuzzy = config.fuzzy.clone();
        tracey_ban_config.min_samples = config.min_samples;
    }
    let tracey_ban_runtime = if config.tracey_ban.enabled {
        tracey_ban::spawn_tracey_ban(
            tracey_ban_config,
            bus.clone(),
            storage.clone(),
            shutdown_listener.clone(),
            ban_intel.clone(),
        )
    } else {
        TraceyBanRuntimeHandle::disabled(ban_intel.clone())
    };

    for id in 0..config.agents {
        let agent = Agent::new(
            id as u32,
            bus.subscribe(),
            assessment_tx.clone(),
            learning_rx.clone(),
            directive_rx.clone(),
            AdaptiveScorer::new(config.min_samples, config.fuzzy.clone()),
            config.policy.clone(),
            config.learning_merge_alpha,
            governance_tx.clone(),
            config.governance.clone(),
        );
        tokio::spawn(agent.run(shutdown_listener.clone()));
    }

    let mut status_advertise_addr: Option<String> = None;
    if config.status.enabled {
        match config.status.listen_addr.parse::<SocketAddr>() {
            Ok(listen_addr) => {
                let status_public = config
                    .status
                    .public_addr
                    .clone()
                    .or_else(|| config.discovery.advertise_addr.clone())
                    .or_else(|| Some(config.status.listen_addr.clone()));
                status_advertise_addr = status_public.clone();
                let client = reqwest::Client::builder()
                    .timeout(Duration::from_millis(config.status.proxy_timeout_ms))
                    .build()
                    .unwrap_or_else(|err| {
                        tracing::warn!("status client init failed: {}", err);
                        reqwest::Client::new()
                    });
                let service = status::StatusService {
                    agent_id: config.agent_id.clone(),
                    agent_version: package_version().to_string(),
                    coordination: coordination.clone(),
                    coordination_role: coordination_role.clone(),
                    governance_state: governance_state.clone(),
                    client,
                    status_addr: status_public.clone(),
                    auth: auth_system.status_gate(),
                    probe_watch: status_probe_watch.clone(),
                    telemetry_http_probe_watch: if config.telemetry.enabled
                        && config.telemetry.otlp.enabled
                        && config.telemetry.otlp.enable_http
                    {
                        Some(telemetry_http_probe_watch.clone())
                    } else {
                        None
                    },
                    telemetry_grpc_probe_watch: if config.telemetry.enabled
                        && config.telemetry.otlp.enabled
                        && config.telemetry.otlp.enable_grpc
                    {
                        Some(telemetry_grpc_probe_watch.clone())
                    } else {
                        None
                    },
                    loader_probe_watch: loader_probe_watch_status.clone(),
                    ban_intel: if config.tracey_ban.enabled {
                        Some(ban_intel.clone())
                    } else {
                        None
                    },
                    tracey_ban: Some(tracey_ban_runtime.clone()),
                    tracey_guard: Some(tracey_guard.clone()),
                    slurm: slurm_runtime.clone(),
                    prometheus_export: prometheus_export_handle.clone(),
                    continuum_autoscaler: Some(continuum_autoscaler.clone()),
                    continuum_assessment: Some(continuum_assessment.clone()),
                    continuum_telemetry: Some(continuum_telemetry.clone()),
                    resource_forecast: Some(resource_forecast.clone()),
                    loader_threats: loader_threat_status.clone(),
                    ai_lab: ai_lab::AiLabStatusSnapshot::from_config(&config.ai_lab),
                };
                let status_shutdown = shutdown_listener.clone();
                tokio::spawn(status::spawn_status(service, listen_addr, status_shutdown));
            }
            Err(err) => {
                tracing::warn!(
                    addr = %config.status.listen_addr,
                    error = %err,
                    "invalid status.listen_addr; status disabled"
                );
            }
        }
    }

    sensors::spawn_default_sensors(
        bus.clone(),
        storage.clone(),
        config.clone(),
        shutdown_listener.clone(),
    );
    let mut embedded_targets = embedded::EmbeddedRuntimeTargets::default();
    if config.status.enabled
        && let Some(port) = listen_port(&config.status.listen_addr)
    {
        embedded_targets
            .network_ebpf_targets
            .push(network_ebpf::NetworkEbpfTarget {
                surface: "status".to_string(),
                port,
            });
    }
    if config.loader.enabled
        && let Some(port) = listen_port(&config.loader.transfer_listen_addr)
    {
        embedded_targets
            .network_ebpf_targets
            .push(network_ebpf::NetworkEbpfTarget {
                surface: "loader_transfer".to_string(),
                port,
            });
    }
    if config.telemetry.enabled && config.telemetry.otlp.enabled {
        if config.telemetry.otlp.enable_http
            && let Some(port) = listen_port(&config.telemetry.otlp.http_addr)
        {
            embedded_targets
                .network_ebpf_targets
                .push(network_ebpf::NetworkEbpfTarget {
                    surface: "telemetry_http".to_string(),
                    port,
                });
        }
        if config.telemetry.otlp.enable_grpc
            && let Some(port) = listen_port(&config.telemetry.otlp.grpc_addr)
        {
            embedded_targets
                .network_ebpf_targets
                .push(network_ebpf::NetworkEbpfTarget {
                    surface: "telemetry_grpc".to_string(),
                    port,
                });
        }
    }
    embedded::spawn_embedded_collectors(
        bus.clone(),
        storage.clone(),
        config.embedded.clone(),
        embedded_targets,
        shutdown_listener.clone(),
    )
    .await
    .map_err(std::io::Error::other)?;

    let stimuli_config = config.stimuli.clone();
    let stimuli_bus = bus.clone();
    let stimuli_shutdown = shutdown_listener.clone();
    let stimuli_governance = governance_state.clone();
    tokio::spawn(async move {
        if let Err(err) = stimuli::spawn_stimuli(
            stimuli_config,
            stimuli_bus,
            stimuli_governance,
            stimuli_shutdown,
        )
        .await
        {
            tracing::warn!("stimuli bridge failed: {}", err);
        }
    });

    let telemetry_config = config.telemetry.clone();
    let telemetry_bus = bus.clone();
    let telemetry_storage = storage.clone();
    let telemetry_shutdown = shutdown_listener.clone();
    let telemetry_governance = governance_state.clone();
    let telemetry_auth = auth_system.clone();
    tokio::spawn(async move {
        telemetry::spawn_telemetry(
            telemetry_bus,
            telemetry_storage,
            telemetry_config,
            telemetry_shutdown,
            telemetry_governance,
            telemetry_auth,
            telemetry_http_probe_watch,
            telemetry_grpc_probe_watch,
        )
        .await;
    });

    let discovery_config = config.discovery.clone();
    let discovery_agent_id = config.agent_id.clone();
    let discovery_inventory = inventory.clone();
    let discovery_shutdown = shutdown_listener.clone();
    let discovery_governance = governance_state.clone();
    let discovery_coordination = coordination.clone();
    let discovery_role = coordination_role.clone();
    let discovery_status_addr = status_advertise_addr.clone();
    let discovery_slurm_runtime = slurm_runtime.clone();
    let discovery_ban_intel = if config.tracey_ban.enabled {
        Some(ban_intel.clone())
    } else {
        None
    };
    let discovery_ban_max = config.tracey_ban.max_advertised_ips;
    let discovery_fault_hub = tracey_guard.fault_hub();
    let discovery_fault_max = config.tracey_guard.max_advertised_faults;
    tokio::spawn(async move {
        if let Err(err) = discovery::spawn_discovery(
            discovery_config,
            discovery_agent_id,
            package_version().to_string(),
            discovery_inventory,
            discovery_shutdown,
            discovery_governance,
            discovery_role,
            discovery_coordination,
            discovery_status_addr,
            local_capabilities,
            discovery_slurm_runtime,
            discovery_ban_intel,
            discovery_ban_max,
            Some(discovery_fault_hub),
            discovery_fault_max,
        )
        .await
        {
            tracing::warn!("discovery failed: {}", err);
        }
    });

    let asset_config = config.asset_feed.clone();
    let asset_inventory = inventory.clone();
    let asset_shutdown = shutdown_listener.clone();
    let asset_governance = governance_state.clone();
    tokio::spawn(async move {
        assets::spawn_asset_feed(
            asset_config,
            asset_inventory,
            asset_shutdown,
            asset_governance,
        )
        .await;
    });

    let refiner_config = config.refiner.clone();
    let refiner_bus = bus.clone();
    let refiner_storage = storage.clone();
    let refiner_shutdown = shutdown_listener.clone();
    tokio::spawn(async move {
        refiner_tracking::spawn_refiner_tracking(
            refiner_bus,
            refiner_storage,
            refiner_config,
            refiner_shutdown,
        )
        .await;
    });

    let update_manager = UpdateManager::new(
        config.update.clone(),
        update::TrustKey::from_config(&config),
        shutdown.clone(),
        storage.clone(),
        shutdown_listener.clone(),
        governance_state.clone(),
    );
    tokio::spawn(update_manager.run());

    update::signal_handoff_ready().await;

    // Stop on Ctrl-C, SIGTERM, or the cooperative trigger (a supervisor or
    // loader handoff request, or an applied update). Before TRACEY-NMSTT-G08
    // only Ctrl-C was handled, so a handoff always ended in a kill.
    let reason =
        shutdown::wait_for_termination(&mut termination, &mut shutdown_listener.clone()).await;
    tracing::info!(?reason, "tracey shutting down");

    shutdown.trigger();
    // Give tasks time to observe the trigger: storage flushes its writer,
    // TraceyBan and servers stop accepting work.
    tokio::time::sleep(SHUTDOWN_GRACE).await;

    Ok(())
}
