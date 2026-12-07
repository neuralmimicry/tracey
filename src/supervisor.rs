//! Supervisor process for crash restart and zero-downtime binary handoff.
//!
//! A handoff request names a staged binary. Before anything runs it, the
//! request's signature is checked against the operator trust key over the
//! exact bytes, and those bytes are copied to a private staging directory
//! that only this process writes (see [`verify_update_request`]).

use crate::config::Config;
use crate::update::{self, TrustKey, UpdateChannel, UpdateError, UpdateMetadata};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::fs;
use tokio::process::{Child, Command};

#[derive(Debug, Serialize, Deserialize)]
pub struct SupervisorRequest {
    pub binary_path: String,
    pub version: String,
    pub os: String,
    pub arch: String,
    #[serde(default)]
    pub channel: UpdateChannel,
    #[serde(default)]
    pub blake3: String,
    #[serde(default)]
    pub signature: String,
}

impl SupervisorRequest {
    pub fn metadata(&self) -> Option<UpdateMetadata> {
        if self.version.trim().is_empty()
            || self.os.trim().is_empty()
            || self.arch.trim().is_empty()
        {
            return None;
        }
        Some(UpdateMetadata {
            version: self.version.clone(),
            os: self.os.clone(),
            arch: self.arch.clone(),
            blake3: self.blake3.clone(),
            channel: self.channel.clone(),
        })
    }
}

/// A handoff request whose binary passed signature verification.
pub(crate) struct VerifiedRequest {
    /// Private copy of the verified bytes; this is the path to execute.
    pub staged_path: PathBuf,
    pub metadata: UpdateMetadata,
    pub metadata_bytes: Vec<u8>,
    pub signature: String,
}

/// Verifies a handoff request against the operator trust key and stages the
/// verified bytes in `staging_dir`.
///
/// Refuses a request without a signature, and one whose binary, metadata or
/// signature does not match. The binary named by the request is read once;
/// the staged copy is written from those verified bytes and re-hashed, so a
/// later change to the requested path cannot alter what runs.
pub(crate) async fn verify_update_request(
    request: &SupervisorRequest,
    trust_key: &TrustKey,
    staging_dir: &Path,
) -> Result<VerifiedRequest, UpdateError> {
    let metadata = request
        .metadata()
        .ok_or_else(|| UpdateError::Metadata("handoff request missing metadata".to_string()))?;
    if request.signature.trim().is_empty() {
        return Err(UpdateError::Signature(
            "handoff request is not signed".to_string(),
        ));
    }
    let bundle_bytes = fs::read(&request.binary_path)
        .await
        .map_err(UpdateError::Io)?;
    let metadata_bytes = update::serialize_metadata(&metadata).map_err(UpdateError::Serde)?;
    let signature = request.signature.trim().to_string();
    let verified =
        update::verify_trusted_artifacts(&metadata_bytes, &bundle_bytes, &signature, trust_key)?;
    let name = format!(
        "tracey-core-{}-{}",
        verified.version.replace(['/', '\\'], "_"),
        verified.blake3
    );
    let staged_path = update::stage_verified_bytes(staging_dir, &name, &bundle_bytes)
        .await
        .map_err(UpdateError::Io)?;
    update::reverify_staged_binary(&staged_path, &verified.blake3).await?;
    Ok(VerifiedRequest {
        staged_path,
        metadata: verified,
        metadata_bytes,
        signature,
    })
}

pub(crate) struct ManagedChild {
    pub child: Child,
    pub shutdown_path: PathBuf,
    pub shutdown_token: String,
}

pub async fn run_supervisor() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::try_load()?;
    let update_dir = config.update.update_dir.clone();
    let staging_dir = update_dir.join("supervisor-staging");
    let trust_key = TrustKey::from_config(&config);
    if let Err(err) = &trust_key {
        tracing::warn!(error = %err, "no update trust key: handoff requests will be refused");
    }
    let handoff_timeout = Duration::from_millis(config.update.handoff_timeout_ms);

    let mut current_binary = std::env::current_exe()?;
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|arg| arg != "--supervisor")
        .collect();

    let mut backoff = Duration::from_millis(500);
    let mut child = spawn_child(&current_binary, &args, &update_dir, None).await?;
    let mut tick = tokio::time::interval(Duration::from_millis(1000));
    let mut termination = crate::shutdown::TerminationSignals::install();

    tracing::info!("supervisor started");

    loop {
        tokio::select! {
            reason = termination.recv() => {
                // Stop the child cooperatively, then exit, instead of dying on
                // SIGTERM and orphaning it (TRACEY-NMSTT-G08).
                tracing::info!(?reason, "supervisor shutting down");
                request_shutdown(&child.shutdown_path, &child.shutdown_token).await;
                if tokio::time::timeout(handoff_timeout, child.child.wait()).await.is_err() {
                    let _ = child.child.kill().await;
                }
                return Ok(());
            }
            status = child.child.wait() => {
                tracing::warn!(code = ?status.ok().and_then(|s| s.code()), "agent exited; restarting");

                if let Some(next) = read_update_request(&update_dir).await {
                    match verify_request(&next, &trust_key, &staging_dir).await {
                        Ok(verified) => {
                            tracing::info!(next = %verified.staged_path.display(), "supervisor switching to updated binary");
                            current_binary = verified.staged_path;
                            backoff = Duration::from_millis(250);
                        }
                        Err(err) => {
                            tracing::error!(error = %err, "supervisor refused handoff request");
                        }
                    }
                }

                if backoff > Duration::from_millis(0) {
                    tokio::time::sleep(backoff).await;
                }

                child = spawn_child(&current_binary, &args, &update_dir, None).await?;

                if backoff < Duration::from_secs(10) {
                    backoff = (backoff * 2).min(Duration::from_secs(10));
                }
            }
            _ = tick.tick() => {
                if let Some(next) = read_update_request(&update_dir).await {
                    let next_binary = match verify_request(&next, &trust_key, &staging_dir).await {
                        Ok(verified) => verified.staged_path,
                        Err(err) => {
                            tracing::error!(error = %err, "supervisor refused handoff request");
                            continue;
                        }
                    };
                    tracing::info!(next = %next_binary.display(), "supervisor applying zero-downtime update");
                    match perform_handoff(&mut child, &next_binary, &args, &update_dir, handoff_timeout).await {
                        Ok(new_child) => {
                            child = new_child;
                            current_binary = next_binary;
                            backoff = Duration::from_millis(250);
                        }
                        Err(err) => {
                            tracing::warn!("handoff failed: {}", err);
                        }
                    }
                }
            }
        }
    }
}

async fn verify_request(
    request: &SupervisorRequest,
    trust_key: &Result<TrustKey, update::TrustKeyError>,
    staging_dir: &Path,
) -> Result<VerifiedRequest, Box<dyn std::error::Error>> {
    let trust_key = trust_key.as_ref().map_err(|err| err.to_string())?;
    Ok(verify_update_request(request, trust_key, staging_dir).await?)
}

pub(crate) async fn perform_handoff(
    current: &mut ManagedChild,
    next_binary: &Path,
    args: &[String],
    update_dir: &Path,
    timeout: Duration,
) -> Result<ManagedChild, std::io::Error> {
    perform_handoff_with_env(
        current,
        next_binary,
        args,
        update_dir,
        timeout,
        &[],
        None,
        "supervisor",
    )
    .await
}

pub(crate) async fn perform_handoff_with_env(
    current: &mut ManagedChild,
    next_binary: &Path,
    args: &[String],
    update_dir: &Path,
    timeout: Duration,
    extra_env: &[(String, String)],
    current_dir: Option<&Path>,
    updated_from: &str,
) -> Result<ManagedChild, std::io::Error> {
    let handoff_token = generate_token();
    let handoff_path = update_dir.join(format!("handoff-{}.ready", handoff_token));

    let mut next = spawn_child_with_env(
        next_binary,
        args,
        update_dir,
        Some((handoff_path.clone(), handoff_token.clone())),
        extra_env,
        current_dir,
        updated_from,
    )
    .await?;

    let ready = wait_for_handoff(&handoff_path, &handoff_token, timeout).await;
    if !ready {
        let _ = next.child.kill().await;
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "handoff readiness timeout",
        ));
    }

    request_shutdown(&current.shutdown_path, &current.shutdown_token).await;

    let shutdown_wait = tokio::time::timeout(timeout, current.child.wait()).await;
    if shutdown_wait.is_err() {
        let _ = current.child.kill().await;
    }

    Ok(next)
}

pub(crate) async fn spawn_child(
    binary: &Path,
    args: &[String],
    update_dir: &Path,
    handoff: Option<(PathBuf, String)>,
) -> std::io::Result<ManagedChild> {
    spawn_child_with_env(binary, args, update_dir, handoff, &[], None, "supervisor").await
}

pub(crate) async fn spawn_child_with_env(
    binary: &Path,
    args: &[String],
    update_dir: &Path,
    handoff: Option<(PathBuf, String)>,
    extra_env: &[(String, String)],
    current_dir: Option<&Path>,
    updated_from: &str,
) -> std::io::Result<ManagedChild> {
    let shutdown_token = generate_token();
    let shutdown_path = update_dir.join(format!("shutdown-{}.token", shutdown_token));

    let mut command = Command::new(binary);
    command.args(args).env("TRACEY_SUPERVISED", "1");
    command
        .env("TRACEY_SHUTDOWN_PATH", &shutdown_path)
        .env("TRACEY_SHUTDOWN_TOKEN", &shutdown_token);

    if let Some(current_dir) = current_dir {
        command.current_dir(current_dir);
    }
    for (key, value) in extra_env {
        command.env(key, value);
    }

    if let Some((handoff_path, handoff_token)) = handoff {
        command
            .env("TRACEY_HANDOFF_PATH", handoff_path)
            .env("TRACEY_HANDOFF_TOKEN", handoff_token)
            .env("TRACEY_UPDATED_FROM", updated_from);
    }

    let child = command.spawn()?;

    Ok(ManagedChild {
        child,
        shutdown_path,
        shutdown_token,
    })
}

pub(crate) async fn request_shutdown(path: &Path, token: &str) {
    let _ = fs::write(path, token.as_bytes()).await;
}

pub(crate) async fn wait_for_handoff(path: &Path, token: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if Instant::now() >= deadline {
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

pub(crate) async fn read_update_request(update_dir: &Path) -> Option<SupervisorRequest> {
    let request_path = update_dir.join("tracey.supervisor.request.json");
    let raw = fs::read(&request_path).await.ok()?;
    let request: SupervisorRequest = serde_json::from_slice(&raw).ok()?;
    let _ = fs::remove_file(&request_path).await;
    if request.binary_path.is_empty() {
        return None;
    }
    Some(request)
}

pub async fn write_update_request(
    update_dir: &Path,
    binary_path: &Path,
    metadata: &UpdateMetadata,
    signature: &str,
) -> std::io::Result<()> {
    let request = SupervisorRequest {
        binary_path: binary_path.display().to_string(),
        version: metadata.version.clone(),
        os: metadata.os.clone(),
        arch: metadata.arch.clone(),
        channel: metadata.channel.clone(),
        blake3: metadata.blake3.clone(),
        signature: signature.to_string(),
    };
    let payload = serde_json::to_vec(&request)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::Other, err))?;
    let request_path = update_dir.join("tracey.supervisor.request.json");
    update::write_atomic(&request_path, &payload).await
}

fn generate_token() -> String {
    let seed = format!(
        "{}:{}:{:?}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        std::process::id(),
        std::thread::current().id()
    );
    let hash = blake3::hash(seed.as_bytes());
    update::to_hex(hash.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "tracey-supervisor-{label}-{}-{}",
            std::process::id(),
            crate::event::now_ms()
        ))
    }

    async fn signed_request(dir: &Path, key: &str) -> (SupervisorRequest, Vec<u8>) {
        let bundle = b"#!/bin/sh\nexit 0\n".to_vec();
        let metadata = update::build_metadata(
            "7.0.0",
            std::env::consts::OS,
            std::env::consts::ARCH,
            &bundle,
            UpdateChannel::Production,
        );
        let metadata_bytes = update::serialize_metadata(&metadata).unwrap();
        let signature = update::sign_metadata_bytes(&metadata_bytes, &bundle, key);
        fs::create_dir_all(dir).await.unwrap();
        let binary_path = dir.join("tracey.next");
        fs::write(&binary_path, &bundle).await.unwrap();
        (
            SupervisorRequest {
                binary_path: binary_path.display().to_string(),
                version: metadata.version,
                os: metadata.os,
                arch: metadata.arch,
                channel: metadata.channel,
                blake3: metadata.blake3,
                signature,
            },
            bundle,
        )
    }

    #[tokio::test]
    async fn verified_request_runs_a_private_copy_of_the_signed_bytes() {
        let dir = test_dir("verified");
        let key = update::tests::operator_key();
        let trust = TrustKey::new(&key).unwrap();
        let (request, bundle) = signed_request(&dir, &key).await;
        let staging = dir.join("staging");

        let verified = verify_update_request(&request, &trust, &staging)
            .await
            .expect("operator-signed request verifies");
        assert_ne!(verified.staged_path, PathBuf::from(&request.binary_path));
        assert!(verified.staged_path.starts_with(&staging));

        // Replacing the requested file afterwards cannot change what runs.
        fs::write(&request.binary_path, b"#!/bin/sh\necho swapped\n")
            .await
            .unwrap();
        assert_eq!(fs::read(&verified.staged_path).await.unwrap(), bundle);
        let _ = fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn unsigned_and_repo_key_requests_are_refused() {
        let dir = test_dir("refused");
        let trust = TrustKey::new(&update::tests::operator_key()).unwrap();
        let staging = dir.join("staging");

        let (mut unsigned, _) = signed_request(&dir, update::PLACEHOLDER_SHARED_KEY).await;
        unsigned.signature.clear();
        assert!(matches!(
            verify_update_request(&unsigned, &trust, &staging).await,
            Err(UpdateError::Signature(_))
        ));

        for repo_key in [
            update::PLACEHOLDER_SHARED_KEY,
            update::PUBLISHED_TEST_FIXTURE_KEY,
        ] {
            let (request, _) = signed_request(&dir, repo_key).await;
            assert!(matches!(
                verify_update_request(&request, &trust, &staging).await,
                Err(UpdateError::Signature(_))
            ));
        }
        let staged = std::fs::read_dir(&staging)
            .map(|entries| entries.count())
            .unwrap_or(0);
        assert_eq!(staged, 0, "refused requests must not be staged");
        let _ = fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn supervisor_refuses_requests_when_no_trust_key_is_configured() {
        let dir = test_dir("no-key");
        let (request, _) = signed_request(&dir, &update::tests::operator_key()).await;
        let err = verify_request(
            &request,
            &Err(update::TrustKeyError::Missing),
            &dir.join("staging"),
        )
        .await
        .err()
        .expect("no trust key, no handoff");
        assert!(err.to_string().contains("update.shared_key"), "{err}");
        let _ = fs::remove_dir_all(&dir).await;
    }
}
