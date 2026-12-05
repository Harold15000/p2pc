// SPDX-License-Identifier: AGPL-3.0-only

//! `p2pc-server serve`: opens the database and serves the API on `bind` until SIGINT or SIGTERM.
//!
//! Connections get the limits of spec §10 "Slow clients" (`[http]` in `server.toml`):
//! - at most `max_connections` open at once: the accept loop takes a semaphore permit **before** `accept`, so an
//!   extra client waits in the listen backlog until another connection closes;
//! - the header and keep-alive idle limits, per connection ([`crate::conn::ConnIo`]). A connection upgraded to a
//!   service port (H2 §7.4) leaves them, closes after `port_idle_s` without a byte, and keeps its slot of
//!   `max_connections` until it closes;
//! - the body and whole-request limits, as tower layers on the router ([`crate::app::router`]).
//!
//! Connections are served by hyper's own HTTP/1 builder (the API speaks nothing else, and the limits above are
//! HTTP/1 limits), with a `TokioTimer`. hyper-util's `server-auto` feature (and the HTTP/2 code it pulls in) is not
//! compiled at all.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use p2pc_net::relays::{RelayMapReport, Role, Severity, check_relay_map};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};

use crate::app::{AppState, router};
use crate::clock::SystemClock;
use crate::config::Config;
use crate::conn::{ConnIo, ConnState, Tracked};
use crate::gateway::endpoint::effective_relays;
use crate::gateway::{EndpointOptions, Gateway, GatewayConfig};
use crate::scheduler::Scheduler;
use crate::store::{self, OpenMode};

/// Pause after a failed `accept` (for example, out of file descriptors), so the loop does not spin.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// Runs the server with a validated config until SIGINT or SIGTERM, then drains in-flight requests.
pub async fn serve(config: Config) -> anyhow::Result<()> {
    // H2 §10.3 first: a hub that phones cannot reach through its relays does not start.
    check_hub_relays(&config.iroh.relays)?;
    let db = store::open(&config.db_path(), OpenMode::Existing).await?;
    let bind = config.bind;
    // The iroh key: created on the first start if `init` predates it; refused if group or others can read it.
    crate::identity::load_or_create(&config.data_dir)?;
    let mut state = AppState::load(db.clone(), config, Arc::new(SystemClock)).await?;
    // The scheduler (T06), created before the gateway: its boot time, from which no lease expires before
    // `lease_ttl_s`, is then never later than the gateway's restart grace. It answers the estimates too.
    let scheduler = Scheduler::new(&state, Arc::new(state.hub.clone()));
    state.nodes = Arc::new(scheduler.clone());
    // H2 §12: the slices of the midnights missed while the hub was down, and today's cap reservations, before any
    // request or agent is served and before the listener binds. A hub that cannot catch up does not start: its caps
    // would not count the services that are running.
    scheduler
        .catch_up()
        .await
        .map_err(|e| anyhow::anyhow!("cannot start: {e}"))?;
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| anyhow::anyhow!("cannot listen on {bind}: {e}"))?;
    tracing::info!(%bind, "p2pc-server listening");
    let failures = state.auth_failures.clone();
    let options = EndpointOptions::from_config(&state.config, &state.server).await;
    let mut gateway_config = GatewayConfig::new(options, rest_target(bind));
    // §10 "Tunnel budget", validated at load against `http.max_connections`.
    gateway_config.limits.http_streams_total = state.config.iroh.tunnel_max_streams as usize;
    gateway_config.reconciler = Arc::new(scheduler.clone());
    gateway_config.events = Arc::new(scheduler.clone());
    let gateway = Gateway::start(state.clone(), gateway_config).await?;
    let scheduling = scheduler.spawn(Some(state.hub.subscribe()));
    // §12: the logs and artifacts of old jobs, and staging that never finalised.
    let gc = crate::gc::spawn(state.clone());
    // H2 §5.5: every 2 s, close the connections of devices revoked (by any process) or past their expiry.
    let sweep = crate::devices_api::spawn_liveness_sweep(state.clone());
    // H2 §7.6: `<data>/templates/` is read again every 60 s, and the hub pulls the model of every healthy template
    // service that still needs it (after a restart, for every running attempt).
    let bundles = state.bundle.spawn_reload();
    let puller = state.puller.clone();
    let pulling = puller.spawn(state.clone());
    tracing::info!(address = %state.server.address(), "server address");
    serve_on(listener, state, shutdown_signal()).await?;
    scheduling.abort();
    gc.abort();
    sweep.abort();
    bundles.abort();
    pulling.abort();
    // The pulls in flight end with the hub: their streams are reset, and the next start counts them as broken.
    puller.shutdown();
    gateway.shutdown().await;
    // Write the failed authentications still queued before closing the database.
    failures.flush().await;
    db.close().await;
    tracing::info!("p2pc-server stopped");
    Ok(())
}

/// Serves on an already-bound listener until `shutdown` completes. Then it stops accepting, closes the listener,
/// lets in-flight requests finish (idle keep-alive connections close at once) and returns, waiting at most the
/// whole-request limit plus one second.
pub async fn serve_on(
    listener: TcpListener,
    state: AppState,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let http = state.config.http.clone();
    let port_idle = Duration::from_secs(u64::from(state.config.services.port_idle_s));
    let app = router(state);
    let permits = Arc::new(Semaphore::new(http.max_connections as usize));
    let graceful = Graceful::new();
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        // `ConnIo` enforces the header limit, counted from a request's first byte: hyper's timer would also run
        // while a keep-alive connection is idle (see `crate::conn`).
        .header_read_timeout(None)
        .keep_alive(true);
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        // A slot first, then the connection: over the cap, clients wait in the backlog.
        let permit = tokio::select! {
            biased;
            () = &mut shutdown => break,
            p = permits.clone().acquire_owned() => match p {
                Ok(p) => p,
                Err(_) => break,
            },
        };
        let stream = tokio::select! {
            biased;
            () = &mut shutdown => break,
            r = listener.accept() => match r {
                Ok((stream, _peer)) => stream,
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    drop(permit);
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                    continue;
                }
            },
        };
        let _ = stream.set_nodelay(true);
        let conn_state = Arc::new(ConnState::default());
        // The socket carries its slot of the cap: an upgraded port connection (H2 §7.4) keeps it for its whole
        // life, also after hyper is done with the connection.
        let io = TokioIo::new(ConnIo::new(
            stream,
            conn_state.clone(),
            http.header_read_timeout(),
            http.keepalive_idle(),
            port_idle,
            permit,
        ));
        let service = Tracked::new(TowerToHyperService::new(app.clone()), conn_state);
        // `with_upgrades`: a service port connection (H2 §7.4) takes the socket over after its `101`.
        let conn = builder.serve_connection(io, service).with_upgrades();
        let mut closing = graceful.subscribe();
        tokio::spawn(async move {
            let mut conn = std::pin::pin!(conn);
            let mut told = false;
            let ended = loop {
                tokio::select! {
                    ended = conn.as_mut() => break ended,
                    // The server is shutting down: finish the request in flight, take no other.
                    _ = closing.changed(), if !told => {
                        told = true;
                        conn.as_mut().graceful_shutdown();
                    }
                }
            };
            if let Err(e) = ended {
                tracing::debug!(error = %e, "connection closed with an error");
            }
        });
    }
    drop(listener);
    let grace = http.request_timeout() + Duration::from_secs(1);
    if tokio::time::timeout(grace, graceful.shutdown()).await.is_err() {
        tracing::warn!("connections still open after the shutdown grace period");
    }
    Ok(())
}

/// Tells every connection to shut down gracefully, and waits for them (what hyper-util's `GracefulShutdown` does,
/// for connections served `with_upgrades`, which it does not take).
///
/// Each connection task holds a receiver until hyper is done with the connection. An upgraded connection is not
/// hyper's any more: it does not hold one, so a shutdown does not wait for open service port connections.
#[derive(Debug)]
struct Graceful {
    closing: watch::Sender<()>,
}

impl Graceful {
    fn new() -> Self {
        Self {
            closing: watch::channel(()).0,
        }
    }

    /// A receiver for one connection: it changes when the server shuts down.
    fn subscribe(&self) -> watch::Receiver<()> {
        self.closing.subscribe()
    }

    /// Tells every connection, then completes when the last one has ended.
    async fn shutdown(self) {
        // An error means there is no connection to tell.
        let _ = self.closing.send(());
        self.closing.closed().await;
    }
}

/// Where `p2pc/http/1` streams connect: the REST listener, through loopback when it listens on every address.
#[must_use]
pub fn rest_target(bind: std::net::SocketAddr) -> std::net::SocketAddr {
    let ip = match bind.ip() {
        std::net::IpAddr::V4(v4) if v4.is_unspecified() => std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        std::net::IpAddr::V6(v6) if v6.is_unspecified() => std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    std::net::SocketAddr::new(ip, bind.port())
}

/// Checks the hub's relay map before the hub starts (H2 §10.3). Phones reach the hub through its home relay, which
/// iroh picks from the whole map, so every relay must be one a phone's browser can use: an `https` DNS name, with no
/// path. `configured` is `[iroh] relays`; empty means n0's public relays, which are checked as such. What the spec
/// calls an error refuses the start; a warning is logged. The web app build's relay list (its CSP, §9.5) is not known
/// here, so it is not checked.
pub fn check_hub_relays(configured: &[String]) -> anyhow::Result<()> {
    let relays: Vec<String> = if configured.is_empty() {
        effective_relays(&[]).iter().map(ToString::to_string).collect()
    } else {
        configured.to_vec()
    };
    relay_map_verdict(&check_relay_map(&relays, Role::Hub { web_relays: None }))
}

/// Logs the warnings of a hub's relay map, and refuses it when it has an error, naming every error with its code.
fn relay_map_verdict(report: &RelayMapReport) -> anyhow::Result<()> {
    let mut errors = Vec::new();
    for finding in &report.findings {
        let (problem, code) = (&finding.problem, finding.problem.code());
        match finding.severity {
            Severity::Error => errors.push(format!("{problem} ({code})")),
            Severity::Warning => tracing::warn!(code, "relay map: {problem}"),
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(anyhow::anyhow!(
            "cannot start: phones cannot reach the hub through its relay map, [iroh] relays (H2 §10.3): {}",
            errors.join("; ")
        ))
    }
}

/// Completes on SIGINT (Ctrl-C) or SIGTERM.
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %e, "cannot listen for SIGINT");
            std::future::pending::<()>().await;
        }
    };
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(e) => {
                tracing::error!(error = %e, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    tokio::select! {
        () = ctrl_c => tracing::info!("SIGINT received, shutting down"),
        () = term => tracing::info!("SIGTERM received, shutting down"),
    }
}

#[cfg(test)]
mod tests {
    use p2pc_net::relays::{Finding, RelayMapProblem};

    use super::*;

    fn relays(list: &[&str]) -> Vec<String> {
        list.iter().map(ToString::to_string).collect()
    }

    /// H2 §10.3: the hub's map, n0's public relays by default, is one phones can use.
    #[test]
    fn a_relay_map_of_https_names_is_accepted() {
        assert!(check_hub_relays(&[]).is_ok(), "n0's public relays");
        assert!(check_hub_relays(&relays(&["https://relay.example.invalid/"])).is_ok());
        assert!(
            check_hub_relays(&relays(&[
                "https://relay.example.invalid/",
                "https://use1-1.relay.n0.iroh.link./"
            ]))
            .is_ok()
        );
    }

    /// H2 §10.3: every relay of the hub's map must be one a phone's browser can use, since iroh picks the home relay
    /// from the whole map. The refusal names every problem, by its code.
    #[test]
    fn a_relay_a_phone_cannot_use_refuses_the_start() {
        for bad in [
            "http://relay.example.invalid/",
            "http://localhost:3340/",
            "https://127.0.0.1/",
            "https://192.0.2.10/",
            "https://relay.example.invalid/relay",
        ] {
            let err = check_hub_relays(&relays(&["https://relay.example.invalid/", bad]))
                .unwrap_err()
                .to_string();
            assert!(err.starts_with("cannot start: "), "{bad}: {err}");
            assert!(err.contains("[iroh] relays"), "{bad}: {err}");
            assert!(err.contains("relay_"), "{bad}: {err}");
        }
        let err = check_hub_relays(&relays(&[
            "http://a.example.invalid/",
            "https://b.example.invalid/relay",
        ]))
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("relay_not_browser_reachable") && err.contains("relay_invalid_url"),
            "{err}"
        );
    }

    /// What is not an error is logged, and refuses nothing.
    #[test]
    fn a_warning_does_not_refuse_the_start() {
        let report = RelayMapReport {
            relays: Vec::new(),
            findings: vec![Finding {
                problem: RelayMapProblem::NoAddressDiscovery { unknown: 1 },
                severity: Severity::Warning,
            }],
        };
        assert!(relay_map_verdict(&report).is_ok());
        let mut refused = report.clone();
        refused.findings.push(Finding {
            problem: RelayMapProblem::NoRelay,
            severity: Severity::Error,
        });
        let err = relay_map_verdict(&refused).unwrap_err().to_string();
        assert!(err.contains("relay_none"), "{err}");
        assert!(!err.contains("relay_no_address_discovery"), "only the errors: {err}");
    }
}
