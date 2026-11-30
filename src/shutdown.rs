//! Cooperative shutdown primitives used by all long-running tasks.
//!
//! `Shutdown` is the trigger handle, while `ShutdownListener` provides an awaitable
//! watcher clone for each task.
//!
//! [`TerminationSignals`] turns Ctrl-C and, on Unix, `SIGTERM` (what systemd
//! sends on `stop` and what a supervisor sends during a handoff) into an
//! orderly stop. Without it the process either ignored the cooperative
//! trigger or died at once on `SIGTERM`, skipping the storage flush and
//! TraceyBan cleanup (TRACEY-NMSTT-G08).

use tokio::sync::watch;

#[derive(Clone)]
pub struct Shutdown {
    tx: watch::Sender<bool>,
}

#[derive(Clone)]
pub struct ShutdownListener {
    rx: watch::Receiver<bool>,
}

impl Shutdown {
    /// Returns a trigger/listener pair.
    pub fn new() -> (Self, ShutdownListener) {
        let (tx, rx) = watch::channel(false);
        (Self { tx }, ShutdownListener { rx })
    }

    /// Signals shutdown to all listeners.
    pub fn trigger(&self) {
        let _ = self.tx.send(true);
    }
}

impl ShutdownListener {
    /// Waits until shutdown is triggered or sender closes.
    pub async fn wait(&mut self) {
        while !*self.rx.borrow() {
            if self.rx.changed().await.is_err() {
                break;
            }
        }
    }
}

/// Why a process is stopping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Termination {
    /// Ctrl-C / `SIGINT`.
    Interrupt,
    /// `SIGTERM`.
    Terminate,
    /// The cooperative [`Shutdown`] trigger fired, for example from a
    /// supervisor handoff or an applied update.
    Requested,
}

/// Process termination signal handlers.
///
/// Create it early: on Unix the `SIGTERM` handler is installed by
/// [`TerminationSignals::install`], and until then `SIGTERM` keeps its default
/// action of killing the process.
pub struct TerminationSignals {
    #[cfg(unix)]
    terminate: Option<tokio::signal::unix::Signal>,
}

impl TerminationSignals {
    /// Installs the handlers. Must be called inside a Tokio runtime.
    pub fn install() -> Self {
        #[cfg(unix)]
        {
            let terminate =
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                    Ok(signal) => Some(signal),
                    Err(err) => {
                        tracing::warn!(error = %err, "could not install SIGTERM handler");
                        None
                    }
                };
            Self { terminate }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    /// Waits for Ctrl-C or `SIGTERM`.
    pub async fn recv(&mut self) -> Termination {
        #[cfg(unix)]
        {
            let terminate = async {
                match self.terminate.as_mut() {
                    Some(signal) => {
                        signal.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                _ = ctrl_c_or_pending() => Termination::Interrupt,
                _ = terminate => Termination::Terminate,
            }
        }
        #[cfg(not(unix))]
        {
            ctrl_c_or_pending().await;
            Termination::Interrupt
        }
    }
}

/// Resolves on Ctrl-C; never resolves if the handler cannot be installed,
/// rather than reporting a Ctrl-C that did not happen.
async fn ctrl_c_or_pending() {
    if let Err(err) = tokio::signal::ctrl_c().await {
        tracing::warn!(error = %err, "could not install Ctrl-C handler");
        std::future::pending::<()>().await;
    }
}

/// Waits for a termination signal or the cooperative shutdown trigger.
pub async fn wait_for_termination(
    signals: &mut TerminationSignals,
    listener: &mut ShutdownListener,
) -> Termination {
    tokio::select! {
        reason = signals.recv() => reason,
        _ = listener.wait() => Termination::Requested,
    }
}

pub fn spawn_shutdown_watcher(shutdown: Shutdown) {
    let path = std::env::var("TRACEY_SHUTDOWN_PATH").ok();
    let token = std::env::var("TRACEY_SHUTDOWN_TOKEN").ok();
    let Some(path) = path else {
        return;
    };
    let Some(token) = token else {
        return;
    };

    tokio::spawn(async move {
        loop {
            match tokio::fs::read_to_string(&path).await {
                Ok(contents) if contents.trim() == token => {
                    let _ = tokio::fs::remove_file(&path).await;
                    shutdown.trigger();
                    break;
                }
                _ => {}
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn listener_unblocks_after_trigger() {
        let (shutdown, mut listener) = Shutdown::new();
        let waiter = tokio::spawn(async move {
            listener.wait().await;
        });
        tokio::time::sleep(Duration::from_millis(5)).await;
        shutdown.trigger();
        tokio::time::timeout(Duration::from_millis(200), waiter)
            .await
            .expect("listener should complete after trigger")
            .expect("wait task should not panic");
    }

    #[tokio::test]
    async fn cooperative_trigger_ends_the_wait() {
        let (shutdown, mut listener) = Shutdown::new();
        let mut signals = TerminationSignals::install();
        shutdown.trigger();
        let reason = tokio::time::timeout(
            Duration::from_secs(1),
            wait_for_termination(&mut signals, &mut listener),
        )
        .await
        .expect("a requested shutdown must end the wait");
        assert_eq!(reason, Termination::Requested);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sigterm_is_caught_instead_of_killing_the_process() {
        let (_shutdown, mut listener) = Shutdown::new();
        let mut signals = TerminationSignals::install();
        // SAFETY: getpid and kill have no memory-safety preconditions; the
        // handler is installed above, so SIGTERM is delivered to it.
        let rc = unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
        assert_eq!(rc, 0);
        let reason = tokio::time::timeout(
            Duration::from_secs(2),
            wait_for_termination(&mut signals, &mut listener),
        )
        .await
        .expect("SIGTERM must end the wait");
        assert_eq!(reason, Termination::Terminate);
    }
}
