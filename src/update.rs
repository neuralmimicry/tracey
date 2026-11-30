//! OTA update staging, signature verification, and supervised handoff.
//!
//! Update bundles are verified with keyed BLAKE3 signatures before activation.
//!
//! # Trust model
//!
//! A bundle that arrives from outside the running process (a peer loader, the
//! update directory, or a remote update server) is only ever verified with an
//! operator-provisioned [`TrustKey`]. A trust key is the configured
//! `update.shared_key` after [`TrustKey::from_config`] has checked that it:
//!
//! - is set, and at least [`MIN_TRUST_KEY_LEN`] bytes long;
//! - is not a value published in this repository (the old built-in default,
//!   documentation examples, or test fixtures, see [`TrustKeyError::Published`]);
//! - is not reused from `discovery.shared_key` or `auth.token.static_token`.
//!
//! The signature is checked over the exact bytes that are later executed: the
//! verified bytes are written to a private staging file, and that file is
//! hashed again immediately before it is started ([`reverify_staged_binary`]).
//!
//! The keyed BLAKE3 scheme is symmetric, so every holder of the trust key can
//! also sign. Keep the key off hosts that do not need to verify updates, and
//! keep loader peer distribution (`loader.peer_sync_enabled`) off unless every
//! host that holds the key is trusted to publish cores.

use crate::config::Config;
use crate::event::now_ms;
use crate::peer_compat::{self, SchemaField};
use crate::shutdown::{Shutdown, ShutdownListener};
use crate::storage::Storage;
use crate::supervisor;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;
use tokio::fs;
use tokio::process::Command;

/// The placeholder that older releases shipped as the default
/// `update.shared_key` and `discovery.shared_key`. It is public, so it is
/// never accepted as a [`TrustKey`].
pub const PLACEHOLDER_SHARED_KEY: &str = "tracey-dev-key-change-me";

/// A key that is deliberately published in this repository so that the test
/// suite can prove published keys are refused. It must never be configured.
pub const PUBLISHED_TEST_FIXTURE_KEY: &str = "tracey-published-test-fixture-key-0123456789";

/// Minimum length, in bytes, of an operator-provisioned trust key.
///
/// 32 bytes of random text (for example `openssl rand -hex 32`, which gives
/// 64 hex characters) is the intended input.
pub const MIN_TRUST_KEY_LEN: usize = 32;

/// Minimum number of distinct bytes in a trust key; rejects `aaaa...`-style
/// keys that pass the length check but carry almost no entropy.
const MIN_TRUST_KEY_DISTINCT_BYTES: usize = 8;

/// Values that appear in this repository's defaults, docs, scripts and tests.
/// Compared case-insensitively after trimming.
const PUBLISHED_KEYS: &[&str] = &[
    PLACEHOLDER_SHARED_KEY,
    PUBLISHED_TEST_FIXTURE_KEY,
    "rotate-this-key",
    "replace-this-key",
    "test-shared-key",
    "loader-test-key",
    "shared-key",
    "static-secret",
    "another-secret",
    "fuzz-key",
];

/// Fragments that mark a value copied from documentation rather than
/// generated. A key containing any of them is refused.
const PUBLISHED_KEY_MARKERS: &[&str] = &[
    "change-me",
    "changeme",
    "change_me",
    "rotate-this",
    "replace-this",
    "replace-me",
    "tracey-dev-key",
    "published-test-fixture",
];

/// Why a configured value cannot be used as an update trust key.
///
/// The messages never include the key itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustKeyError {
    /// `update.shared_key` is empty or unset.
    Missing,
    /// The key is published in this repository (built-in default, docs
    /// example, or test fixture), so anyone can sign with it.
    Published,
    /// The key is shorter than [`MIN_TRUST_KEY_LEN`] bytes.
    TooShort { len: usize },
    /// The key uses fewer than eight distinct bytes.
    LowEntropy,
    /// The key is the same value as another, more widely shared secret.
    Reused { field: &'static str },
}

impl fmt::Display for TrustKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str(
                "update.shared_key (TRACEY_UPDATE_SHARED_KEY) is not set; provision a random key of at least 32 bytes",
            ),
            Self::Published => f.write_str(
                "update.shared_key is a value published in the Tracey repository (default, docs example or test fixture); provision a random key",
            ),
            Self::TooShort { len } => write!(
                f,
                "update.shared_key is {len} bytes; at least {MIN_TRUST_KEY_LEN} random bytes are required"
            ),
            Self::LowEntropy => f.write_str(
                "update.shared_key has too few distinct characters to be a random key",
            ),
            Self::Reused { field } => write!(
                f,
                "update.shared_key must not reuse {field}; provision a dedicated update key"
            ),
        }
    }
}

impl std::error::Error for TrustKeyError {}

/// An operator-provisioned key that update artefacts from outside the process
/// must be signed with.
///
/// It can only be built through [`TrustKey::new`] or
/// [`TrustKey::from_config`], so holding one proves that the published,
/// short and reused keys were refused. `Debug` never prints the key.
#[derive(Clone)]
pub struct TrustKey(String);

impl TrustKey {
    /// Validates a raw key: set, not published, long and varied enough.
    pub fn new(raw: &str) -> Result<Self, TrustKeyError> {
        let key = raw.trim();
        if key.is_empty() {
            return Err(TrustKeyError::Missing);
        }
        let lowered = key.to_ascii_lowercase();
        if PUBLISHED_KEYS
            .iter()
            .any(|published| lowered == published.to_ascii_lowercase())
            || PUBLISHED_KEY_MARKERS
                .iter()
                .any(|marker| lowered.contains(marker))
        {
            return Err(TrustKeyError::Published);
        }
        if key.len() < MIN_TRUST_KEY_LEN {
            return Err(TrustKeyError::TooShort { len: key.len() });
        }
        let distinct = key.bytes().collect::<std::collections::HashSet<u8>>().len();
        if distinct < MIN_TRUST_KEY_DISTINCT_BYTES {
            return Err(TrustKeyError::LowEntropy);
        }
        Ok(Self(key.to_string()))
    }

    /// Builds the trust key from `update.shared_key` and refuses a key that
    /// reuses `discovery.shared_key` or `auth.token.static_token`.
    ///
    /// The discovery key MACs gossip that every node sends, and the static
    /// token travels in HTTP headers; neither may double as the key that
    /// authorises executable code.
    pub fn from_config(config: &Config) -> Result<Self, TrustKeyError> {
        let key = Self::new(&config.update.shared_key)?;
        if config.discovery.shared_key.trim() == key.0 {
            return Err(TrustKeyError::Reused {
                field: "discovery.shared_key",
            });
        }
        if config
            .auth
            .token
            .static_token
            .as_deref()
            .map(str::trim)
            .is_some_and(|token| token == key.0)
        {
            return Err(TrustKeyError::Reused {
                field: "auth.token.static_token",
            });
        }
        Ok(key)
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for TrustKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TrustKey(<redacted>)")
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum UpdateChannel {
    Production,
    Development,
}

impl UpdateChannel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::Development => "development",
        }
    }

    pub fn distributable(&self) -> bool {
        matches!(self, Self::Production)
    }
}

impl Default for UpdateChannel {
    fn default() -> Self {
        Self::Production
    }
}

impl fmt::Display for UpdateChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UpdateChannel {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "production" | "prod" => Ok(Self::Production),
            "development" | "dev" => Ok(Self::Development),
            other => Err(format!("unsupported update channel: {}", other)),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateRemoteConfig {
    pub enabled: bool,
    pub base_url: String,
    pub metadata_path: String,
    pub bundle_path: String,
    pub signature_path: String,
    pub ca_cert_path: Option<PathBuf>,
    pub client_identity_path: Option<PathBuf>,
    pub timeout_ms: u64,
}

impl Default for UpdateRemoteConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            base_url: "https://updates.example.com/tracey".to_string(),
            metadata_path: "tracey.update.meta.json".to_string(),
            bundle_path: "tracey.update".to_string(),
            signature_path: "tracey.update.sig".to_string(),
            ca_cert_path: None,
            client_identity_path: None,
            timeout_ms: 8000,
        }
    }
}

/// Settings for the in-process update manager and for the trust key that
/// every update path verifies against.
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateConfig {
    pub enabled: bool,
    pub update_dir: PathBuf,
    pub bundle_name: String,
    pub signature_name: String,
    pub metadata_name: String,
    pub local_channel: UpdateChannel,
    /// Operator-provisioned update trust key (`TRACEY_UPDATE_SHARED_KEY`).
    ///
    /// Empty by default. The update manager, staged loader/supervisor
    /// handoffs and loader peer sync all refuse to run until it holds a
    /// random key that [`TrustKey::from_config`] accepts.
    pub shared_key: String,
    pub poll_interval_ms: u64,
    pub handoff_timeout_ms: u64,
    pub remote: UpdateRemoteConfig,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            update_dir: PathBuf::from("updates"),
            bundle_name: "tracey.update".to_string(),
            signature_name: "tracey.update.sig".to_string(),
            metadata_name: "tracey.update.meta.json".to_string(),
            local_channel: UpdateChannel::Production,
            shared_key: String::new(),
            poll_interval_ms: 5000,
            handoff_timeout_ms: 10_000,
            remote: UpdateRemoteConfig::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpdateMetadata {
    pub version: String,
    pub os: String,
    pub arch: String,
    pub blake3: String,
    #[serde(default)]
    pub channel: UpdateChannel,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpdateRecord {
    pub ts_ms: u64,
    pub status: String,
    pub detail: String,
    pub version: Option<String>,
    pub os: Option<String>,
    pub arch: Option<String>,
}

pub struct UpdateManager {
    config: UpdateConfig,
    trust_key: Result<TrustKey, TrustKeyError>,
    shutdown: Shutdown,
    storage: Storage,
    shutdown_listener: ShutdownListener,
    governance_state: std::sync::Arc<tokio::sync::RwLock<crate::governance::GovernanceState>>,
}

impl UpdateManager {
    /// Creates an update manager bound to governance and shutdown channels.
    ///
    /// `trust_key` is the result of [`TrustKey::from_config`]; when it is an
    /// error and the manager is enabled, [`UpdateManager::run`] refuses to
    /// start rather than verify bundles with a weak or published key.
    pub fn new(
        config: UpdateConfig,
        trust_key: Result<TrustKey, TrustKeyError>,
        shutdown: Shutdown,
        storage: Storage,
        shutdown_listener: ShutdownListener,
        governance_state: std::sync::Arc<tokio::sync::RwLock<crate::governance::GovernanceState>>,
    ) -> Self {
        Self {
            config,
            trust_key,
            shutdown,
            storage,
            shutdown_listener,
            governance_state,
        }
    }

    /// Runs periodic local/remote update checks until shutdown.
    pub async fn run(mut self) {
        if !self.config.enabled {
            tracing::info!("update manager disabled");
            return;
        }

        let trust_key = match &self.trust_key {
            Ok(key) => key.clone(),
            Err(err) => {
                tracing::error!(
                    error = %err,
                    "update manager refused to start: no usable update trust key"
                );
                return;
            }
        };

        let mut ticker = tokio::time::interval(Duration::from_millis(self.config.poll_interval_ms));
        loop {
            tokio::select! {
                _ = self.shutdown_listener.wait() => {
                    break;
                }
                _ = ticker.tick() => {
                    if !self.is_update_enabled().await {
                        continue;
                    }
                    if let Err(err) = self.check_once(&trust_key).await {
                        tracing::warn!("update check failed: {}", err);
                    }
                }
            }
        }
    }

    async fn is_update_enabled(&self) -> bool {
        let state = self.governance_state.read().await;
        state.update_enabled
    }

    async fn check_once(&mut self, trust_key: &TrustKey) -> Result<(), UpdateError> {
        let update_dir = &self.config.update_dir;
        fs::create_dir_all(update_dir)
            .await
            .map_err(UpdateError::Io)?;

        if self.config.remote.enabled {
            self.fetch_remote().await?;
        }

        let bundle_path = update_dir.join(&self.config.bundle_name);
        let signature_path = update_dir.join(&self.config.signature_name);
        let metadata_path = update_dir.join(&self.config.metadata_name);

        if !bundle_path.exists() {
            return Ok(());
        }

        let metadata_bytes = fs::read(&metadata_path).await.map_err(UpdateError::Io)?;
        let signature = fs::read_to_string(&signature_path)
            .await
            .map_err(UpdateError::Io)?;
        let bundle_bytes = fs::read(&bundle_path).await.map_err(UpdateError::Io)?;
        let metadata =
            verify_trusted_artifacts(&metadata_bytes, &bundle_bytes, signature.trim(), trust_key)?;

        if metadata.os != std::env::consts::OS || metadata.arch != std::env::consts::ARCH {
            self.record(UpdateRecord {
                ts_ms: now_ms(),
                status: "rejected".to_string(),
                detail: "os/arch mismatch".to_string(),
                version: Some(metadata.version),
                os: Some(metadata.os),
                arch: Some(metadata.arch),
            })
            .await;
            return Err(UpdateError::Metadata("os/arch mismatch".to_string()));
        }

        if metadata.channel != self.config.local_channel {
            self.record(UpdateRecord {
                ts_ms: now_ms(),
                status: "ignored".to_string(),
                detail: format!(
                    "channel mismatch: local={} incoming={}",
                    self.config.local_channel, metadata.channel
                ),
                version: Some(metadata.version),
                os: Some(metadata.os),
                arch: Some(metadata.arch),
            })
            .await;
            return Ok(());
        }

        // Stage the bytes that were verified, not a fresh read of the bundle
        // file, so a swap after verification cannot change what runs.
        let binary_path = stage_binary(update_dir, &bundle_bytes).await?;
        reverify_staged_binary(&binary_path, &metadata.blake3).await?;

        if std::env::var("TRACEY_SUPERVISED").is_ok() {
            supervisor::write_update_request(update_dir, &binary_path, &metadata, signature.trim())
                .await
                .map_err(UpdateError::Io)?;

            archive_update(update_dir, &bundle_path, &signature_path, &metadata_path).await;
            self.record(UpdateRecord {
                ts_ms: now_ms(),
                status: "staged".to_string(),
                detail: "supervisor handoff requested".to_string(),
                version: Some(metadata.version),
                os: Some(metadata.os),
                arch: Some(metadata.arch),
            })
            .await;
            return Ok(());
        }

        let handoff_path = update_dir.join(format!("handoff-{}.ready", std::process::id()));
        let token = generate_token();
        spawn_new_process(&binary_path, &handoff_path, &token).await?;

        let ready = wait_for_handoff(&handoff_path, &token, self.config.handoff_timeout_ms).await;
        if ready {
            archive_update(update_dir, &bundle_path, &signature_path, &metadata_path).await;
            self.record(UpdateRecord {
                ts_ms: now_ms(),
                status: "applied".to_string(),
                detail: "handoff completed".to_string(),
                version: Some(metadata.version),
                os: Some(metadata.os),
                arch: Some(metadata.arch),
            })
            .await;
            self.shutdown.trigger();
        } else {
            self.record(UpdateRecord {
                ts_ms: now_ms(),
                status: "failed".to_string(),
                detail: "handoff timeout".to_string(),
                version: Some(metadata.version),
                os: Some(metadata.os),
                arch: Some(metadata.arch),
            })
            .await;
        }

        Ok(())
    }

    async fn record(&self, record: UpdateRecord) {
        self.storage.record_update(record).await;
    }

    async fn fetch_remote(&self) -> Result<(), UpdateError> {
        let remote = &self.config.remote;
        if !remote.enabled {
            return Ok(());
        }

        if remote.base_url.trim().is_empty() {
            return Err(UpdateError::Metadata("remote base_url missing".to_string()));
        }

        let ca_path = remote
            .ca_cert_path
            .as_ref()
            .ok_or_else(|| UpdateError::Metadata("remote ca_cert_path missing".to_string()))?;
        let identity_path = remote.client_identity_path.as_ref().ok_or_else(|| {
            UpdateError::Metadata("remote client_identity_path missing".to_string())
        })?;

        let ca_bytes = fs::read(ca_path).await.map_err(UpdateError::Io)?;
        let identity_bytes = fs::read(identity_path).await.map_err(UpdateError::Io)?;

        let ca_cert = reqwest::Certificate::from_pem(&ca_bytes).map_err(UpdateError::Http)?;
        let identity = reqwest::Identity::from_pem(&identity_bytes).map_err(UpdateError::Http)?;

        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(remote.timeout_ms))
            .add_root_certificate(ca_cert)
            .identity(identity)
            .build()
            .map_err(UpdateError::Http)?;

        let metadata_url = join_url(&remote.base_url, &remote.metadata_path);
        let bundle_url = join_url(&remote.base_url, &remote.bundle_path);
        let signature_url = join_url(&remote.base_url, &remote.signature_path);

        let metadata_bytes = client
            .get(metadata_url)
            .send()
            .await
            .map_err(UpdateError::Http)?
            .bytes()
            .await
            .map_err(UpdateError::Http)?;

        let bundle_bytes = client
            .get(bundle_url)
            .send()
            .await
            .map_err(UpdateError::Http)?
            .bytes()
            .await
            .map_err(UpdateError::Http)?;

        let signature_bytes = client
            .get(signature_url)
            .send()
            .await
            .map_err(UpdateError::Http)?
            .bytes()
            .await
            .map_err(UpdateError::Http)?;

        let update_dir = &self.config.update_dir;
        let metadata_path = update_dir.join(&self.config.metadata_name);
        let bundle_path = update_dir.join(&self.config.bundle_name);
        let signature_path = update_dir.join(&self.config.signature_name);

        write_atomic(&metadata_path, &metadata_bytes)
            .await
            .map_err(UpdateError::Io)?;
        write_atomic(&bundle_path, &bundle_bytes)
            .await
            .map_err(UpdateError::Io)?;
        write_atomic(&signature_path, &signature_bytes)
            .await
            .map_err(UpdateError::Io)?;

        Ok(())
    }
}

pub(crate) fn build_metadata(
    version: impl Into<String>,
    os: impl Into<String>,
    arch: impl Into<String>,
    bundle: &[u8],
    channel: UpdateChannel,
) -> UpdateMetadata {
    let hash = blake3::hash(bundle);
    UpdateMetadata {
        version: version.into(),
        os: os.into(),
        arch: arch.into(),
        blake3: to_hex(hash.as_bytes()),
        channel,
    }
}

pub(crate) fn serialize_metadata(metadata: &UpdateMetadata) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(metadata)
}

pub(crate) fn sign_metadata_bytes(metadata: &[u8], bundle: &[u8], shared_key: &str) -> String {
    let key = derive_key(shared_key);
    sign_payload(metadata, bundle, &key)
}

pub(crate) fn verify_signed_artifacts(
    metadata_bytes: &[u8],
    bundle_bytes: &[u8],
    signature: &str,
    shared_key: &str,
) -> Result<UpdateMetadata, UpdateError> {
    let metadata = match serde_json::from_slice::<UpdateMetadata>(metadata_bytes) {
        Ok(metadata) => metadata,
        Err(err) => match parse_update_metadata_lossy(metadata_bytes) {
            Ok((metadata, affinity)) => {
                tracing::info!(affinity, version = %metadata.version, "update metadata recovered with fuzzy parser");
                metadata
            }
            Err(reason) => {
                return Err(
                    if matches!(
                        peer_compat::parse_bytes(metadata_bytes),
                        Ok(serde_json::Value::Object(_))
                    ) {
                        UpdateError::Metadata(reason)
                    } else {
                        UpdateError::Serde(err)
                    },
                );
            }
        },
    };
    let computed_hash = blake3::hash(bundle_bytes);
    if metadata.blake3 != to_hex(computed_hash.as_bytes()) {
        return Err(UpdateError::Metadata("bundle hash mismatch".to_string()));
    }
    let expected_sig = sign_metadata_bytes(metadata_bytes, bundle_bytes, shared_key);
    if !constant_time_eq(signature.trim(), &expected_sig) {
        return Err(UpdateError::Signature("invalid signature".to_string()));
    }
    Ok(metadata)
}

/// Verifies an artefact that came from outside this process (a peer, the
/// update directory, or a remote server) against the operator trust key.
///
/// This is the only verification entry point for artefacts that will be
/// executed; the `&str` variant above is kept for the loader's own at-rest
/// seal on the locally installed core.
pub(crate) fn verify_trusted_artifacts(
    metadata_bytes: &[u8],
    bundle_bytes: &[u8],
    signature: &str,
    trust_key: &TrustKey,
) -> Result<UpdateMetadata, UpdateError> {
    if signature.trim().is_empty() {
        return Err(UpdateError::Signature("missing signature".to_string()));
    }
    verify_signed_artifacts(metadata_bytes, bundle_bytes, signature, trust_key.expose())
}

fn parse_update_metadata_lossy(metadata_bytes: &[u8]) -> Result<(UpdateMetadata, f64), String> {
    let root = peer_compat::parse_bytes(metadata_bytes).map_err(|err| err.to_string())?;
    let fields = [
        SchemaField {
            aliases: &[
                "version",
                "agent_version",
                "build_version",
                "release_version",
            ],
            required: true,
            weight: 2.0,
        },
        SchemaField {
            aliases: &["os", "platform", "target_os"],
            required: true,
            weight: 1.5,
        },
        SchemaField {
            aliases: &["arch", "architecture", "target_arch"],
            required: true,
            weight: 1.5,
        },
        SchemaField {
            aliases: &["blake3", "digest", "hash", "checksum"],
            required: true,
            weight: 2.0,
        },
        SchemaField {
            aliases: &["channel", "release_channel", "track"],
            required: false,
            weight: 0.8,
        },
    ];
    let matched = peer_compat::best_object(&root, &fields, 3.0, 3)
        .ok_or_else(|| "payload did not resemble update metadata".to_string())?;
    let map = matched.map;
    let version = peer_compat::value_for(
        map,
        &[
            "version",
            "agent_version",
            "build_version",
            "release_version",
        ],
    )
    .and_then(peer_compat::coerce_string)
    .ok_or_else(|| "missing version".to_string())?;
    let os = peer_compat::value_for(map, &["os", "platform", "target_os"])
        .and_then(peer_compat::coerce_string)
        .ok_or_else(|| "missing os".to_string())?;
    let arch = peer_compat::value_for(map, &["arch", "architecture", "target_arch"])
        .and_then(peer_compat::coerce_string)
        .ok_or_else(|| "missing arch".to_string())?;
    let blake3 = peer_compat::value_for(map, &["blake3", "digest", "hash", "checksum"])
        .and_then(peer_compat::coerce_string)
        .ok_or_else(|| "missing blake3 digest".to_string())?;
    let channel = peer_compat::value_for(map, &["channel", "release_channel", "track"])
        .and_then(peer_compat::coerce_string)
        .map(|value| UpdateChannel::from_str(&value).unwrap_or_default())
        .unwrap_or_default();

    Ok((
        UpdateMetadata {
            version,
            os,
            arch,
            blake3,
            channel,
        },
        matched.score,
    ))
}

/// Writes readiness token for zero-downtime handoff when requested by parent.
pub async fn signal_handoff_ready() {
    let path = std::env::var("TRACEY_HANDOFF_PATH").ok();
    let token = std::env::var("TRACEY_HANDOFF_TOKEN").ok();
    let Some(path) = path else {
        return;
    };
    let Some(token) = token else {
        return;
    };

    if let Err(err) = fs::write(&path, token.as_bytes()).await {
        tracing::warn!("handoff readiness write failed: {}", err);
    }
}

/// CLI helper: signs an update bundle and writes metadata/signature artifacts.
pub fn run_sign_update(args: &[String]) -> Result<(), String> {
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        return Err(sign_usage());
    }

    let mut bundle = None;
    let mut version = None;
    let mut os = None;
    let mut arch = None;
    let mut out_dir = None;
    let mut key = None;
    let mut channel = None;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--bundle" => bundle = iter.next().cloned(),
            "--version" => version = iter.next().cloned(),
            "--os" => os = iter.next().cloned(),
            "--arch" => arch = iter.next().cloned(),
            "--out" => out_dir = iter.next().cloned(),
            "--key" => key = iter.next().cloned(),
            "--channel" => channel = iter.next().cloned(),
            _ => {}
        }
    }

    let bundle = bundle.ok_or_else(|| "missing --bundle".to_string())?;
    let version = version.ok_or_else(|| "missing --version".to_string())?;
    let os = os.unwrap_or_else(|| std::env::consts::OS.to_string());
    let arch = arch.unwrap_or_else(|| std::env::consts::ARCH.to_string());
    let out_dir = out_dir.unwrap_or_else(|| "updates".to_string());
    let key = key
        .or_else(|| std::env::var("TRACEY_UPDATE_KEY").ok())
        .ok_or_else(|| "missing --key or TRACEY_UPDATE_KEY".to_string())?;
    // Refuse to produce bundles that every Tracey checkout could forge.
    let key = TrustKey::new(&key).map_err(|err| format!("refusing to sign: {err}"))?;
    let channel = channel
        .map(|value| UpdateChannel::from_str(&value))
        .transpose()?
        .unwrap_or(UpdateChannel::Production);

    let bundle_path = PathBuf::from(bundle);
    let out_dir = PathBuf::from(out_dir);
    std::fs::create_dir_all(&out_dir).map_err(|err| err.to_string())?;

    let bundle_bytes = std::fs::read(&bundle_path).map_err(|err| err.to_string())?;
    let metadata = build_metadata(version, os, arch, &bundle_bytes, channel);
    let metadata_bytes = serialize_metadata(&metadata).map_err(|err| err.to_string())?;

    let metadata_path = out_dir.join("tracey.update.meta.json");
    let signature_path = out_dir.join("tracey.update.sig");
    let bundle_out = out_dir.join("tracey.update");

    std::fs::write(&metadata_path, &metadata_bytes).map_err(|err| err.to_string())?;
    let signature = sign_metadata_bytes(&metadata_bytes, &bundle_bytes, key.expose());
    std::fs::write(&signature_path, signature.as_bytes()).map_err(|err| err.to_string())?;
    std::fs::copy(&bundle_path, &bundle_out).map_err(|err| err.to_string())?;

    println!("Wrote {}", metadata_path.display());
    println!("Wrote {}", signature_path.display());
    println!("Wrote {}", bundle_out.display());

    Ok(())
}

async fn spawn_new_process(
    binary_path: &Path,
    handoff_path: &Path,
    token: &str,
) -> Result<(), UpdateError> {
    let mut command = Command::new(binary_path);
    command
        .env("TRACEY_HANDOFF_PATH", handoff_path)
        .env("TRACEY_HANDOFF_TOKEN", token)
        .env("TRACEY_UPDATED_FROM", "ota");

    command.spawn().map_err(UpdateError::Io)?;
    Ok(())
}

async fn wait_for_handoff(path: &Path, token: &str, timeout_ms: u64) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        if let Ok(contents) = fs::read_to_string(path).await {
            if contents.trim() == token {
                let _ = fs::remove_file(path).await;
                return true;
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Writes already-verified bundle bytes to `update_dir/tracey.next`.
pub(crate) async fn stage_binary(
    update_dir: &Path,
    verified_bytes: &[u8],
) -> Result<PathBuf, UpdateError> {
    stage_verified_bytes(update_dir, "tracey.next", verified_bytes)
        .await
        .map_err(UpdateError::Io)
}

/// Writes verified bytes to `dir/name` as an owner-only executable.
///
/// The directory is created owner-only (0700 on Unix) if it does not exist,
/// and the file is written to a fresh temporary name, flushed, and renamed
/// into place, so the staged path never holds partial or foreign content.
pub(crate) async fn stage_verified_bytes(
    dir: &Path,
    name: &str,
    verified_bytes: &[u8],
) -> std::io::Result<PathBuf> {
    ensure_private_dir(dir).await?;
    let staged = dir.join(name);
    let tmp = dir.join(format!(".{name}.{}.tmp", generate_token()));
    let bytes = verified_bytes.to_vec();
    let tmp_for_write = tmp.clone();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o700);
        }
        let mut file = options.open(&tmp_for_write)?;
        file.write_all(&bytes)?;
        file.sync_all()
    })
    .await
    .map_err(std::io::Error::other)??;
    if let Err(err) = fs::rename(&tmp, &staged).await {
        let _ = fs::remove_file(&tmp).await;
        return Err(err);
    }
    Ok(staged)
}

/// Creates `dir` if needed and restricts it to its owner on Unix.
pub(crate) async fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).await?;
    }
    Ok(())
}

/// Re-hashes a staged binary immediately before it is executed and checks it
/// against the BLAKE3 digest from the signed metadata.
///
/// The digest is covered by the verified signature, so a match proves the
/// file holds exactly the signed bytes.
pub(crate) async fn reverify_staged_binary(
    path: &Path,
    expected_blake3: &str,
) -> Result<(), UpdateError> {
    let bytes = fs::read(path).await.map_err(UpdateError::Io)?;
    let actual = to_hex(blake3::hash(&bytes).as_bytes());
    if !constant_time_eq(&actual, expected_blake3.trim()) {
        return Err(UpdateError::Signature(format!(
            "staged binary {} changed after verification",
            path.display()
        )));
    }
    Ok(())
}

async fn archive_update(
    update_dir: &Path,
    bundle_path: &Path,
    signature_path: &Path,
    metadata_path: &Path,
) {
    let stamp = now_ms();
    let _ = fs::rename(
        bundle_path,
        update_dir.join(format!("tracey.applied.{}", stamp)),
    )
    .await;
    let _ = fs::rename(
        signature_path,
        update_dir.join(format!("tracey.applied.{}.sig", stamp)),
    )
    .await;
    let _ = fs::rename(
        metadata_path,
        update_dir.join(format!("tracey.applied.{}.meta.json", stamp)),
    )
    .await;
}

pub(crate) fn sign_payload(metadata: &[u8], bundle: &[u8], key: &[u8; 32]) -> String {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(metadata);
    hasher.update(bundle);
    to_hex(hasher.finalize().as_bytes())
}

pub(crate) fn derive_key(shared: &str) -> [u8; 32] {
    let hash = blake3::hash(shared.as_bytes());
    *hash.as_bytes()
}

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (ca, cb) in a.as_bytes().iter().zip(b.as_bytes().iter()) {
        diff |= ca ^ cb;
    }
    diff == 0
}

pub(crate) fn generate_token() -> String {
    let seed = format!(
        "{}:{}:{:?}",
        now_ms(),
        std::process::id(),
        std::thread::current().id()
    );
    let hash = blake3::hash(seed.as_bytes());
    to_hex(hash.as_bytes())
}

fn sign_usage() -> String {
    [
        "Usage:",
        "  tracey sign-update --bundle <path> --version <v> [--os <os>] [--arch <arch>] [--channel production|development] [--out <dir>] [--key <key>]",
        "",
        "Notes:",
        "  --key can be omitted if TRACEY_UPDATE_KEY is set.",
        "  Output files default to updates/tracey.update(.meta.json/.sig).",
    ]
    .join("\n")
}

fn join_url(base: &str, path: &str) -> String {
    let base = base.trim_end_matches('/');
    let path = path.trim_start_matches('/');
    format!("{}/{}", base, path)
}

pub(crate) async fn write_atomic(path: &Path, payload: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).await?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, payload).await?;
    fs::rename(tmp, path).await
}

#[derive(Debug)]
pub enum UpdateError {
    Io(std::io::Error),
    Serde(serde_json::Error),
    Http(reqwest::Error),
    Signature(String),
    Metadata(String),
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpdateError::Io(err) => write!(f, "io: {}", err),
            UpdateError::Serde(err) => write!(f, "serde: {}", err),
            UpdateError::Http(err) => write!(f, "http: {}", err),
            UpdateError::Signature(msg) => write!(f, "signature: {}", msg),
            UpdateError::Metadata(msg) => write!(f, "metadata: {}", msg),
        }
    }
}

impl std::error::Error for UpdateError {}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A fresh random-looking key per call, standing in for an
    /// operator-provisioned key. Tests never use a fixed key literal that
    /// could pass validation, because a literal in this repo is published.
    pub(crate) fn operator_key() -> String {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seed = format!(
            "{nonce}:{}:{}",
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        to_hex(blake3::hash(seed.as_bytes()).as_bytes())
    }

    fn signed_bundle(key: &str, bundle: &[u8]) -> (Vec<u8>, String) {
        let metadata = build_metadata(
            "9.9.9",
            std::env::consts::OS,
            std::env::consts::ARCH,
            bundle,
            UpdateChannel::Production,
        );
        let metadata_bytes = serialize_metadata(&metadata).expect("metadata serializes");
        let signature = sign_metadata_bytes(&metadata_bytes, bundle, key);
        (metadata_bytes, signature)
    }

    fn config_with_update_key(key: &str) -> Config {
        let mut config = Config::default();
        config.update.shared_key = key.to_string();
        config.discovery.shared_key = operator_key();
        config
    }

    #[test]
    fn trust_key_accepts_operator_key() {
        let key = operator_key();
        assert!(TrustKey::new(&key).is_ok());
        assert!(TrustKey::from_config(&config_with_update_key(&key)).is_ok());
    }

    #[test]
    fn trust_key_refuses_repo_published_keys() {
        for key in [
            PLACEHOLDER_SHARED_KEY,
            PUBLISHED_TEST_FIXTURE_KEY,
            "TRACEY-DEV-KEY-CHANGE-ME",
            "rotate-this-key",
            "replace-this-key",
            "rotate-this-key-before-production-0123456789abcdef",
            "tracey-dev-key-change-me-but-longer-0123456789",
        ] {
            assert_eq!(
                TrustKey::new(key).unwrap_err(),
                TrustKeyError::Published,
                "{key} must be refused"
            );
        }
    }

    #[test]
    fn trust_key_refuses_missing_short_and_low_entropy_keys() {
        assert_eq!(TrustKey::new("   ").unwrap_err(), TrustKeyError::Missing);
        assert_eq!(
            TrustKey::new("abc123").unwrap_err(),
            TrustKeyError::TooShort { len: 6 }
        );
        assert_eq!(
            TrustKey::new(&"ab".repeat(32)).unwrap_err(),
            TrustKeyError::LowEntropy
        );
    }

    #[test]
    fn trust_key_refuses_reused_secrets() {
        let key = operator_key();
        let mut config = config_with_update_key(&key);
        config.discovery.shared_key = key.clone();
        assert_eq!(
            TrustKey::from_config(&config).unwrap_err(),
            TrustKeyError::Reused {
                field: "discovery.shared_key"
            }
        );

        let mut config = config_with_update_key(&key);
        config.auth.token.static_token = Some(key.clone());
        assert_eq!(
            TrustKey::from_config(&config).unwrap_err(),
            TrustKeyError::Reused {
                field: "auth.token.static_token"
            }
        );
    }

    #[test]
    fn default_config_has_no_trust_key() {
        assert_eq!(
            TrustKey::from_config(&Config::default()).unwrap_err(),
            TrustKeyError::Missing
        );
    }

    #[test]
    fn trust_key_never_prints_the_key() {
        let key = operator_key();
        let trust = TrustKey::new(&key).unwrap();
        assert!(!format!("{trust:?}").contains(&key));
        for err in [
            TrustKeyError::Missing,
            TrustKeyError::Published,
            TrustKeyError::TooShort { len: 3 },
            TrustKeyError::LowEntropy,
            TrustKeyError::Reused {
                field: "discovery.shared_key",
            },
        ] {
            assert!(!err.to_string().contains(&key));
        }
    }

    #[test]
    fn bundle_signed_with_repo_key_is_refused() {
        // An attacker who has only this repository can sign with the old
        // built-in default or with any key in the test suite.
        let bundle = b"#!/bin/sh\necho attacker\n";
        let operator = TrustKey::new(&operator_key()).unwrap();
        for repo_key in [PLACEHOLDER_SHARED_KEY, PUBLISHED_TEST_FIXTURE_KEY] {
            let (metadata, signature) = signed_bundle(repo_key, bundle);
            let err = verify_trusted_artifacts(&metadata, bundle, &signature, &operator)
                .expect_err("repo-key signature must not verify");
            assert!(matches!(err, UpdateError::Signature(_)), "{err}");
            assert!(
                TrustKey::new(repo_key).is_err(),
                "repo key must not become a trust key"
            );
        }
    }

    #[test]
    fn trusted_verification_refuses_tampering_and_missing_signature() {
        let key = operator_key();
        let operator = TrustKey::new(&key).unwrap();
        let bundle = b"tracey-core-bytes".to_vec();
        let (metadata, signature) = signed_bundle(&key, &bundle);
        assert!(verify_trusted_artifacts(&metadata, &bundle, &signature, &operator).is_ok());

        let mut tampered = bundle.clone();
        tampered[0] ^= 0x01;
        assert!(verify_trusted_artifacts(&metadata, &tampered, &signature, &operator).is_err());

        let other = TrustKey::new(&operator_key()).unwrap();
        assert!(verify_trusted_artifacts(&metadata, &bundle, &signature, &other).is_err());

        assert!(matches!(
            verify_trusted_artifacts(&metadata, &bundle, "  ", &operator),
            Err(UpdateError::Signature(_))
        ));
    }

    #[test]
    fn run_sign_update_refuses_published_and_weak_keys() {
        let dir = test_dir("sign-refuse");
        std::fs::create_dir_all(&dir).expect("create test dir");
        let bundle = dir.join("tracey.bin");
        std::fs::write(&bundle, b"binary-payload").expect("write bundle");
        for key in [PLACEHOLDER_SHARED_KEY, PUBLISHED_TEST_FIXTURE_KEY, "short"] {
            let args = vec![
                "--bundle".to_string(),
                bundle.display().to_string(),
                "--version".to_string(),
                "1.2.3".to_string(),
                "--out".to_string(),
                dir.display().to_string(),
                "--key".to_string(),
                key.to_string(),
            ];
            let err = run_sign_update(&args).expect_err("weak key must be refused");
            assert!(err.starts_with("refusing to sign"), "{err}");
        }
        assert!(!dir.join("tracey.update.sig").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn staged_bytes_are_private_and_swaps_are_detected() {
        let dir = test_dir("stage");
        let bytes = b"verified-core".to_vec();
        let digest = to_hex(blake3::hash(&bytes).as_bytes());
        let staged = stage_verified_bytes(&dir.join("staging"), "core", &bytes)
            .await
            .expect("stage verified bytes");
        assert_eq!(std::fs::read(&staged).unwrap(), bytes);
        reverify_staged_binary(&staged, &digest)
            .await
            .expect("unchanged staged file verifies");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = std::fs::metadata(&staged).unwrap().permissions().mode();
            let dir_mode = std::fs::metadata(dir.join("staging"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(file_mode & 0o077, 0, "staged file must be owner-only");
            assert_eq!(dir_mode & 0o077, 0, "staging dir must be owner-only");
        }

        std::fs::write(&staged, b"swapped-after-verify").unwrap();
        assert!(matches!(
            reverify_staged_binary(&staged, &digest).await,
            Err(UpdateError::Signature(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn test_manager(
        update_dir: &Path,
        trust_key: Result<TrustKey, TrustKeyError>,
    ) -> (UpdateManager, Shutdown) {
        let config = UpdateConfig {
            enabled: true,
            update_dir: update_dir.to_path_buf(),
            ..UpdateConfig::default()
        };
        let storage_cfg = crate::config::StorageConfig {
            log_path: update_dir.join("tracey.log.jsonl"),
            ..crate::config::StorageConfig::default()
        };
        let (shutdown, listener) = Shutdown::new();
        let storage = Storage::new(storage_cfg, listener.clone())
            .await
            .expect("storage starts");
        let governance = std::sync::Arc::new(tokio::sync::RwLock::new(
            crate::governance::GovernanceState::from_config(&Config::default()),
        ));
        (
            UpdateManager::new(
                config,
                trust_key,
                shutdown.clone(),
                storage,
                listener,
                governance,
            ),
            shutdown,
        )
    }

    #[tokio::test]
    async fn update_manager_refuses_bundle_signed_with_repo_key() {
        let dir = test_dir("manager-repo-key");
        std::fs::create_dir_all(&dir).unwrap();
        let bundle = b"#!/bin/sh\nexit 0\n";
        let (metadata, signature) = signed_bundle(PLACEHOLDER_SHARED_KEY, bundle);
        std::fs::write(dir.join("tracey.update"), bundle).unwrap();
        std::fs::write(dir.join("tracey.update.meta.json"), &metadata).unwrap();
        std::fs::write(dir.join("tracey.update.sig"), &signature).unwrap();

        let operator = TrustKey::new(&operator_key()).unwrap();
        let (mut manager, shutdown) = test_manager(&dir, Ok(operator.clone())).await;
        let err = manager
            .check_once(&operator)
            .await
            .expect_err("repo-key bundle must be refused");
        assert!(matches!(err, UpdateError::Signature(_)), "{err}");
        assert!(
            !dir.join("tracey.next").exists(),
            "nothing may be staged for execution"
        );
        shutdown.trigger();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn update_manager_without_trust_key_refuses_to_run() {
        let dir = test_dir("manager-no-key");
        std::fs::create_dir_all(&dir).unwrap();
        let (manager, shutdown) = test_manager(&dir, Err(TrustKeyError::Published)).await;
        tokio::time::timeout(Duration::from_secs(2), manager.run())
            .await
            .expect("run must return at once instead of polling for bundles");
        shutdown.trigger();
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn test_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "tracey-update-test-{}-{}-{}",
            name,
            std::process::id(),
            now_ms()
        ))
    }

    #[test]
    fn constant_time_eq_requires_identical_inputs() {
        assert!(constant_time_eq("abcd", "abcd"));
        assert!(!constant_time_eq("abcd", "abce"));
        assert!(!constant_time_eq("abcd", "abc"));
    }

    #[test]
    fn join_url_normalizes_slashes() {
        assert_eq!(
            join_url("https://updates.example.com/base/", "/tracey.update"),
            "https://updates.example.com/base/tracey.update"
        );
    }

    #[test]
    fn sign_payload_is_deterministic_for_same_inputs() {
        let key = derive_key("shared");
        let a = sign_payload(b"meta", b"bundle", &key);
        let b = sign_payload(b"meta", b"bundle", &key);
        let c = sign_payload(b"meta2", b"bundle", &key);
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn run_sign_update_writes_expected_files() {
        let dir = test_dir("sign");
        std::fs::create_dir_all(&dir).expect("create test dir");
        let bundle = dir.join("tracey.bin");
        std::fs::write(&bundle, b"binary-payload").expect("write bundle");

        let args = vec![
            "--bundle".to_string(),
            bundle.display().to_string(),
            "--version".to_string(),
            "1.2.3".to_string(),
            "--out".to_string(),
            dir.display().to_string(),
            "--key".to_string(),
            operator_key(),
        ];

        run_sign_update(&args).expect("sign-update should succeed");

        let metadata = dir.join("tracey.update.meta.json");
        let signature = dir.join("tracey.update.sig");
        let copied_bundle = dir.join("tracey.update");
        assert!(metadata.exists());
        assert!(signature.exists());
        assert!(copied_bundle.exists());

        let meta_bytes = std::fs::read(&metadata).expect("read metadata");
        let meta: UpdateMetadata =
            serde_json::from_slice(&meta_bytes).expect("metadata should parse");
        assert_eq!(meta.version, "1.2.3");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_signed_artifacts_accepts_fuzzy_metadata_schema() {
        let bundle = b"tracey-bundle";
        let digest = to_hex(blake3::hash(bundle).as_bytes());
        let metadata_bytes = serde_json::json!({
            "payload": {
                "buildVersion": "2.4.6",
                "platform": std::env::consts::OS,
                "architecture": std::env::consts::ARCH,
                "digest": digest,
                "release_channel": "prod"
            }
        })
        .to_string()
        .into_bytes();
        let signature = sign_metadata_bytes(&metadata_bytes, bundle, "shared-key");

        let metadata =
            verify_signed_artifacts(&metadata_bytes, bundle, &signature, "shared-key").unwrap();

        assert_eq!(metadata.version, "2.4.6");
        assert_eq!(metadata.channel, UpdateChannel::Production);
        assert_eq!(metadata.blake3, digest);
    }
}
