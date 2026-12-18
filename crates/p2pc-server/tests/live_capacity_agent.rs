// SPDX-License-Identifier: AGPL-3.0-only

//! AC-H2-16 (H2 spec §8.10, SI-H2-24): live capacity on a fake node, end to end.
//!
//! **The agent is the real one**: its daemon and session over a real iroh connection (loopback, relays disabled), its
//! lease executor, and its live capacity monitor reading `/proc/meminfo`, `/proc/pressure/memory` and
//! `/sys/class/power_supply` through the agent's own `Host` seam, here rooted in a test directory. Only the sandbox
//! is a test double: no container runs; a job "runs" until the test lets it end. **The hub is the real one** too, as
//! `serve` wires it (gateway, scheduler, REST API), in this process.
//!
//! The test changes the files under the fake `/proc` and `/sys` and reads what the hub's API says:
//! - `MemAvailable` 4 GiB lower lowers `offered.memory_mb` in `GET /v1/nodes/{id}` within 10 s (`free_memory`); a
//!   job that no longer fits waits with `node_memory_low` while the running one keeps running and ends `succeeded`;
//!   `MemAvailable` back places the job within 45 s;
//! - PSI `some avg10` 25 makes the offer 0 (`memory_pressure`) within 10 s; 9 for 30 s brings it back;
//! - a system battery with no external power sets `battery_paused` within 10 s, a new job waits with
//!   `node_on_battery` and the running one finishes; with power back the job is placed 60 to 75 s later;
//! - a lease that arrives just after `MemAvailable` fell is answered `memory_unavailable`, and no attempt is counted;
//! - with `memory_mode = "fixed"` none of this changes the offer.
//!
//! It takes about 4 minutes: the timings of §8.10 are real ones here (5 s samples, 30 s and 60 s holds), which is
//! what the criterion measures. The agent's unit and session tests check the same rules on a paused clock. The waits
//! below poll the hub's API every 100 ms and tick its scheduler, each under a limit that is the criterion's own.
//!
//! This test lives in the server crate because it needs the real hub: `p2pc-agent` (Apache-2.0) cannot depend on
//! `p2pc-server` (AGPL-3.0), and the other direction is fine for a test.

// Helpers are not `#[test]` functions, so `allow-unwrap-in-tests` does not cover them. The test prints what it
// measured (`--nocapture` shows it): the criterion is about times.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

mod common;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::{Method, StatusCode};
use common::fleet::{Fleet, NowForTests};
use iroh::{RelayMode, SecretKey};
use p2pc_agent::config::{MemoryMode, Share};
use p2pc_agent::connection::daemon::{Daemon, DaemonExit};
use p2pc_agent::connection::endpoint::IrohConnector;
use p2pc_agent::connection::lease::{LeaseDecision, LeaseHandler, LeaseOffer};
use p2pc_agent::connection::load::LoadMeter;
use p2pc_agent::connection::session::{
    Approval, INVENTORY_INTERVAL, InventorySource, MAX_PENDING_DECISIONS, NodeControls, Shared,
};
use p2pc_agent::connection::watchdog::Watchdog;
use p2pc_agent::connection::{BoxFuture, Uplink};
use p2pc_agent::executor::capacity::Offer;
use p2pc_agent::executor::{Clock, Executor};
use p2pc_agent::host::Host;
use p2pc_agent::live::monitor::{HostSource, LeaseMemory, Monitor};
use p2pc_agent::sandbox::outputs::CollectedOutputs;
use p2pc_agent::sandbox::{CancelHandle, Finished, LeaseContext, Sandbox, SandboxError, SandboxEvent};
use p2pc_proto::api::{Inventory, Platform, SmokeResult};
use p2pc_proto::auth::JoinToken;
use p2pc_proto::ids::{AccountId, LeaseId};
use p2pc_proto::net::{IfAddr, SelectedAddr};
use p2pc_proto::protocol::{LeaseRejectReason, Outcome};
use p2pc_server::clock::ManualClock;
use serde_json::{Value, json};
use tokio::sync::{Notify, Semaphore, mpsc, watch};

/// The node of the fixture: 16 GiB of RAM, a memory cap of 12 GiB (the 75 % default).
const TOTAL_MB: u64 = 16_384;
const CAP_MB: u64 = 12_288;
/// `max(2 GiB, 10 % of MemTotal)`.
const RESERVE_MB: u64 = 2048;
/// What the test sandbox says each running lease uses now (its cgroup's `memory.current`).
const LEASE_USE_MB: u64 = 256;

/// No container: a job "runs" until the test ends it by the name in its command (`["run", <name>]`), then exits 0.
#[derive(Debug, Clone, Default)]
struct Sleeper(Arc<SleeperState>);

#[derive(Debug, Default)]
struct SleeperState {
    ends: Mutex<HashMap<String, Arc<Notify>>>,
    started: Mutex<Vec<String>>,
    cancelled: AtomicUsize,
}

struct SleeperJob {
    name: String,
    end: Arc<Notify>,
    events: mpsc::Sender<SandboxEvent>,
    cancel: CancelHandle,
}

impl Sleeper {
    fn end_of(&self, name: &str) -> Arc<Notify> {
        self.0.ends.lock().unwrap().entry(name.to_string()).or_default().clone()
    }

    /// Lets the job `name` exit 0.
    fn finish(&self, name: &str) {
        self.end_of(name).notify_one();
    }

    fn started(&self) -> Vec<String> {
        self.0.started.lock().unwrap().clone()
    }
}

impl Sandbox for Sleeper {
    type Job = SleeperJob;

    fn memory_in_use_mb(&self, _lease: &LeaseId) -> Option<u64> {
        Some(LEASE_USE_MB)
    }

    async fn prepare(
        &self,
        enrolled: &AccountId,
        lease: LeaseContext,
        events: mpsc::Sender<SandboxEvent>,
        cancel: CancelHandle,
    ) -> Result<SleeperJob, SandboxError> {
        if lease.account_id != *enrolled {
            return Err(SandboxError::Rejected(LeaseRejectReason::NotOwner));
        }
        let name = lease.job.command.get(1).cloned().unwrap_or_default();
        Ok(SleeperJob {
            end: self.end_of(&name),
            name,
            events,
            cancel,
        })
    }

    async fn start(&self, job: &mut SleeperJob) -> Result<(), SandboxError> {
        self.0.started.lock().unwrap().push(job.name.clone());
        let _ = job.events.send(SandboxEvent::Started).await;
        Ok(())
    }

    async fn wait(&self, job: &mut SleeperJob) -> Result<Finished, SandboxError> {
        tokio::select! {
            () = job.end.notified() => {
                let mut finished = Finished::without_run(Outcome::Exited, None);
                finished.exit_code = Some(0);
                Ok(finished)
            }
            () = job.cancel.cancelled() => {
                self.0.cancelled.fetch_add(1, Ordering::SeqCst);
                Ok(Finished::without_run(Outcome::Cancelled, None))
            }
        }
    }

    async fn collect_outputs(&self, _job: &SleeperJob) -> Result<CollectedOutputs, SandboxError> {
        Ok(CollectedOutputs::default())
    }

    async fn cleanup(&self, _job: SleeperJob) {}

    async fn smoke(&self) -> SmokeResult {
        SmokeResult { ok: true, detail: None }
    }
}

/// The executor, with a record of what it answered and of every `Cancel` that reached it.
#[derive(Debug)]
struct Spy {
    executor: Arc<Executor<Sleeper>>,
    decisions: Mutex<Vec<LeaseDecision>>,
    cancels: AtomicUsize,
}

impl LeaseHandler for Spy {
    fn lease(&self, offer: LeaseOffer) -> BoxFuture<'_, LeaseDecision> {
        Box::pin(async move {
            let decision = self.executor.lease(offer).await;
            self.decisions.lock().unwrap().push(decision);
            decision
        })
    }

    fn cancel(&self, lease_id: LeaseId, epoch: u64, reason: String) -> BoxFuture<'_, ()> {
        self.cancels.fetch_add(1, Ordering::SeqCst);
        self.executor.cancel(lease_id, epoch, reason)
    }
}

/// The hub's clock, for the agent: a lease's `deadline` is checked against the same time the hub set it by.
#[derive(Debug)]
struct HubClock(Arc<ManualClock>);

impl Clock for HubClock {
    fn now(&self) -> time::OffsetDateTime {
        self.0.now_for_tests()
    }
}

/// What a detection of the fixture's node gives: the owner's cap in `offered.memory_mb`.
#[derive(Debug)]
struct FixedInventory;

impl InventorySource for FixedInventory {
    fn detect(&self) -> BoxFuture<'_, Result<Inventory, String>> {
        Box::pin(async { Ok(common::inventory("live-node")) })
    }
}

/// Replaces a file of the fake `/proc` or `/sys` in one step, so the agent never reads half of it.
fn put(root: &Path, rel: &str, text: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let tmp = path.with_extension("new");
    std::fs::write(&tmp, text).unwrap();
    std::fs::rename(&tmp, &path).unwrap();
}

fn mem_available(root: &Path, available_mb: u64) {
    put(
        root,
        "proc/meminfo",
        &format!(
            "MemTotal:       {} kB\nMemFree:          524288 kB\nMemAvailable:   {} kB\n",
            TOTAL_MB * 1024,
            available_mb * 1024
        ),
    );
}

fn psi(root: &Path, some_avg10: f64) {
    put(
        root,
        "proc/pressure/memory",
        &format!(
            "some avg10={some_avg10:.2} avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"
        ),
    );
}

/// A laptop: one system battery and one mains supply.
fn power(root: &Path, plugged_in: bool) {
    put(root, "sys/class/power_supply/BAT0/type", "Battery\n");
    put(root, "sys/class/power_supply/AC/type", "Mains\n");
    put(
        root,
        "sys/class/power_supply/BAT0/status",
        if plugged_in { "Charging\n" } else { "Discharging\n" },
    );
    put(
        root,
        "sys/class/power_supply/AC/online",
        if plugged_in { "1\n" } else { "0\n" },
    );
}

/// What the node offers with `available_mb` free and `leases` leases running: the formula of §8.10.
fn expected_offer(available_mb: u64, leases: u64) -> u64 {
    let free = (available_mb + leases * LEASE_USE_MB).saturating_sub(RESERVE_MB);
    CAP_MB.min(free / 256 * 256)
}

fn job(name: &str, memory_mb: u64) -> Value {
    json!({"image": "docker.io/library/alpine:3", "command": ["run", name],
        "resources": {"cpu": 1, "memory_mb": memory_mb}})
}

async fn get(fleet: &Fleet, path: &str) -> Value {
    fleet.app.get(path, &fleet.app.admin).await.json()
}

/// Polls every 100 ms, ticking the hub's scheduler, until `check` gives a value. Returns it with how long it took.
/// Until then `check` says what it saw instead. Panics after `limit` with that: the limits are the criterion's own.
async fn within<T>(
    fleet: &Fleet,
    what: &str,
    limit: Duration,
    mut check: impl AsyncFnMut() -> Result<T, Value>,
) -> (T, Duration) {
    let started = Instant::now();
    loop {
        assert_eq!(
            fleet.scheduler.tick().await.errors,
            0,
            "the scheduler failed while waiting for: {what}"
        );
        match check().await {
            Ok(found) => return (found, started.elapsed()),
            Err(seen) => assert!(
                started.elapsed() <= limit,
                "not within {limit:?}: {what}; the hub says {seen}"
            ),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Waits until the node's inventory in `GET /v1/nodes/{id}` satisfies `check`, and returns it.
async fn node_shows(
    fleet: &Fleet,
    node: &str,
    what: &str,
    limit: Duration,
    check: impl Fn(&Value) -> bool,
) -> (Value, Duration) {
    within(fleet, what, limit, async || {
        let inventory = get(fleet, &format!("/v1/nodes/{node}")).await["inventory"].take();
        if check(&inventory) {
            Ok(inventory)
        } else {
            Err(inventory)
        }
    })
    .await
}

/// Waits until the job is in `status` (with `reason_code`, when given), and returns it.
async fn job_is(
    fleet: &Fleet,
    id: &str,
    status: &str,
    reason_code: Option<&str>,
    limit: Duration,
) -> (Value, Duration) {
    let what = format!("job {id} is {status} ({reason_code:?})");
    within(fleet, &what, limit, async || {
        let j = get(fleet, &format!("/v1/jobs/{id}")).await;
        let reached = j["status"] == status && reason_code.is_none_or(|code| j["reason_code"] == code);
        if reached { Ok(j) } else { Err(j) }
    })
    .await
}

/// One line of the test's report: what happened and how long after the change that caused it.
fn measured(what: &str, took: Duration) {
    eprintln!("AC-H2-16  {what}: {:.1} s", took.as_secs_f64());
}

async fn status_of(fleet: &Fleet, id: &str) -> Value {
    get(fleet, &format!("/v1/jobs/{id}")).await["status"].take()
}

/// AC-H2-16: see the module docs. SI-H2-24: through all of it, no lease is cancelled and no `Cancel` reaches the
/// executor; only new placements stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ac_h2_16_live_capacity_on_a_fake_node() {
    let s = Duration::from_secs;
    let fleet = Fleet::start().await;
    // The hub's clock is the fixture's manual one: here it follows real time, as everything else in this test does.
    let (clock, day, since) = (fleet.app.clock.clone(), fleet.app.clock.now_for_tests(), Instant::now());
    let ticking = tokio::spawn(async move {
        loop {
            clock.set(day + since.elapsed());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });

    // The fake machine: 16 GiB with 15 GiB available, calm, no battery.
    let machine = tempfile::tempdir().unwrap();
    let root = machine.path();
    let data_dir = root.join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    mem_available(root, 15_360);
    psi(root, 0.0);

    // Enroll the node with a join token, as `p2pc-agent join` does; the agent then connects with the same key.
    let r = fleet
        .app
        .call(
            Method::POST,
            "/v1/nodes/join-tokens",
            Some(&fleet.app.admin),
            Some(json!({})),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let token = JoinToken::decode(r.json()["join_token"].as_str().unwrap()).unwrap();
    let key = SecretKey::generate();
    let (joined, _welcome) = fleet.join_as(&key, token).await;
    let node_id = joined.node_id.expect("the hub welcomed the node");
    let node = node_id.to_string();
    joined.conn.close(0u32.into(), b"enrolled");
    drop(joined);

    // The real agent.
    let owner = fleet.app.account_id;
    let sandbox = Sleeper::default();
    let uplink = Uplink::new();
    let (_offers, offer_rx) = watch::channel(Some(Offer {
        ready: true,
        platform: Platform::Linux,
        cpu: 6.0,
        memory_mb: CAP_MB,
        disk_mb: 20_480,
        gpus: vec![],
    }));
    let executor = Arc::new(Executor::new(
        sandbox.clone(),
        owner,
        uplink.clone(),
        offer_rx,
        Arc::new(HubClock(fleet.app.clock.clone())),
    ));
    let (share, share_rx) = watch::channel(Share {
        memory_mode: MemoryMode::Available,
        ..Share::default()
    });
    let host = Host::with_root(root);
    let leases = Arc::downgrade(&executor);
    let leases: std::sync::Weak<dyn LeaseMemory> = leases;
    let live = Monitor::new(
        Arc::new(HostSource::new(host.clone(), Platform::Linux, &data_dir).with_leases(leases)),
        share_rx.clone(),
    );
    executor.set_admission(Arc::new(live.clone()));
    let spy = Arc::new(Spy {
        executor: executor.clone(),
        decisions: Mutex::new(Vec::new()),
        cancels: AtomicUsize::new(0),
    });
    let ttl = s(45);
    let daemon = Daemon {
        shared: Shared {
            owner,
            agent_lease_ttl: ttl,
            watchdog: Watchdog::new(ttl),
            supervisor: executor.clone(),
            handler: spy.clone(),
            inventory: Arc::new(FixedInventory),
            load: Arc::new(LoadMeter::new(host)),
            inventory_interval: INVENTORY_INTERVAL,
            decisions: Arc::new(Semaphore::new(MAX_PENDING_DECISIONS)),
            uplink,
            ports: None,
            node: Some(NodeControls {
                share: share_rx,
                approval: Approval::new(),
            }),
            volumes: None,
            blob_inputs: false,
            live: Some(live.clone()),
        },
        connector: Arc::new(IrohConnector::new(
            key,
            RelayMode::Disabled,
            fleet.addr(),
            vec![SelectedAddr::new(IfAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8), "lo")],
        )),
        backoff_seed: 1,
        state_file: None,
        server_node_id: fleet.gw.endpoint().id().to_string(),
        agent_node_id: node.clone(),
    };
    let (stop, stop_rx) = watch::channel(false);
    let (_net, net_rx) = mpsc::channel(1);
    // The monitor samples at once and then every 5 s from here: the test needs that rhythm once, further down.
    let sampling_since = Instant::now();
    tokio::spawn(live.clone().run(stop_rx.clone()));
    let agent = tokio::spawn(daemon.run(stop_rx, net_rx));

    // 0. The node is online in `available` mode, with everything free: it offers its cap.
    let (inv, _) = node_shows(
        &fleet,
        &node,
        "the node says it follows its free memory",
        s(20),
        |inv| inv["memory_limited_by"] == "share",
    )
    .await;
    assert_eq!(inv["offered"]["memory_mb"], CAP_MB);
    assert_eq!(inv["memory_cap_mb"], CAP_MB);
    assert_eq!(inv["battery_paused"], false);
    let r1 = fleet.submit(job("r1", 1024)).await;
    job_is(&fleet, &r1, "running", None, s(20)).await;

    // 1. `MemAvailable` falls by 4 GiB: the offer follows within 10 s, and says why.
    mem_available(root, 11_264);
    let low = expected_offer(11_264, 1);
    assert_eq!(low, 9472);
    let (inv, took) = node_shows(&fleet, &node, "the offer follows the fall", s(10), |inv| {
        inv["offered"]["memory_mb"] == low
    })
    .await;
    assert_eq!(inv["memory_limited_by"], "free_memory");
    measured(
        "MemAvailable 4 GiB lower -> offered.memory_mb 12288 -> 9472, free_memory",
        took,
    );
    assert_eq!(inv["memory_cap_mb"], CAP_MB, "the cap is the owner's, unchanged");
    // A job that fits the cap (12 288 − 1024 reserved) and not what is free now (9472 − 1024) waits, and says why.
    let j2 = fleet.submit(job("j2", 9216)).await;
    let (waiting, took) = job_is(&fleet, &j2, "queued", Some("node_memory_low"), s(10)).await;
    measured("a job of 9216 MiB is queued with node_memory_low", took);
    assert_eq!(
        waiting["reason"],
        "the PCs that could run it are short of free memory right now; it starts when their owners free some"
    );
    // The running job keeps running.
    assert_eq!(status_of(&fleet, &r1).await, "running");

    // 2. `MemAvailable` is back: the rise counts once it has held for 30 s, and the job is placed within 45 s.
    mem_available(root, 15_360);
    let (_, took) = job_is(&fleet, &j2, "running", None, s(45)).await;
    // The rise was first sampled after the write and then held for 30 s (a second of slack for the two clocks).
    assert!(
        took >= s(29),
        "placed {took:?} after the rise, before it had held for 30 s"
    );
    measured("MemAvailable back -> the queued job is running", took);
    // The job that ran all along ends `succeeded`.
    assert_eq!(status_of(&fleet, &r1).await, "running");
    sandbox.finish("r1");
    job_is(&fleet, &r1, "succeeded", None, s(30)).await;

    // 3. Memory pressure: PSI `some avg10` 25 makes the offer 0 within 10 s.
    psi(root, 25.0);
    let (inv, took) = node_shows(&fleet, &node, "pressure makes the offer 0", s(10), |inv| {
        inv["offered"]["memory_mb"] == 0
    })
    .await;
    assert_eq!(inv["memory_limited_by"], "memory_pressure");
    measured("PSI some avg10 25 -> offered.memory_mb 0, memory_pressure", took);
    assert_eq!(status_of(&fleet, &j2).await, "running", "what runs is not touched");
    // 9 for 30 s in a row brings it back.
    psi(root, 9.0);
    let (inv, took) = node_shows(&fleet, &node, "30 s of calm bring the offer back", s(45), |inv| {
        inv["offered"]["memory_mb"] == CAP_MB
    })
    .await;
    assert_eq!(inv["memory_limited_by"], "share");
    assert!(took >= s(29), "the offer came back after {took:?} of calm, before 30 s");
    measured("PSI some avg10 9 -> offered.memory_mb 12288 again", took);

    // 4. On battery: `battery_paused` within 10 s; a new job waits with `node_on_battery`; the running one finishes.
    power(root, false);
    let (inv, took) = node_shows(&fleet, &node, "the node says it is on battery", s(10), |inv| {
        inv["battery_paused"] == true
    })
    .await;
    measured("battery, no external power -> battery_paused", took);
    assert_eq!(
        inv["offered"]["memory_mb"], CAP_MB,
        "the memory offer is not what changed"
    );
    let j3 = fleet.submit(job("j3", 512)).await;
    let (waiting, took) = job_is(&fleet, &j3, "queued", Some("node_on_battery"), s(10)).await;
    measured("a new job is queued with node_on_battery", took);
    assert_eq!(
        waiting["reason"],
        "the PC that could run it is on battery; it starts about a minute after it is plugged in"
    );
    assert_eq!(status_of(&fleet, &j2).await, "running");
    sandbox.finish("j2");
    job_is(&fleet, &j2, "succeeded", None, s(30)).await;
    assert_eq!(status_of(&fleet, &j3).await, "queued");
    // Plugged in: the job is placed 60 to 75 s later.
    power(root, true);
    let (_, took) = job_is(&fleet, &j3, "running", None, s(75)).await;
    assert!(
        took >= s(60),
        "placed {took:?} after power came back, before the 60 s were over"
    );
    measured("power back -> the queued job is running", took);
    let inv = get(&fleet, &format!("/v1/nodes/{node}")).await["inventory"].take();
    assert_eq!(inv["battery_paused"], false);

    // 5. A lease that arrives just after `MemAvailable` fell. The hub still has the old offer for up to 5 s (until
    // the agent's next sample), so the test lets the fall happen in the middle between two samples and submits at
    // once: the hub places the job, and the agent, which takes a fresh sample for every lease, refuses it.
    let phase = sampling_since.elapsed().as_millis() % 5000;
    let to_the_middle = (7500 - phase) % 5000;
    tokio::time::sleep(Duration::from_millis(u64::try_from(to_the_middle).unwrap())).await;
    assert!(
        spy.decisions
            .lock()
            .unwrap()
            .iter()
            .all(|d| *d == LeaseDecision::Accept)
    );
    mem_available(root, 3072);
    let j4 = fleet.submit(job("j4", 4096)).await;
    let short = expected_offer(3072, 1);
    assert_eq!(short, 1280);
    let (inv, took) = node_shows(&fleet, &node, "the lower offer follows the refusal", s(10), |inv| {
        inv["offered"]["memory_mb"] == short
    })
    .await;
    assert_eq!(inv["memory_limited_by"], "free_memory");
    measured(
        "a lease just after MemAvailable fell: memory_unavailable, then offered.memory_mb 1280",
        took,
    );
    let refused: Vec<LeaseDecision> = spy
        .decisions
        .lock()
        .unwrap()
        .iter()
        .filter(|d| **d != LeaseDecision::Accept)
        .copied()
        .collect();
    assert_eq!(
        refused,
        [LeaseDecision::Reject(LeaseRejectReason::MemoryUnavailable)],
        "the lease was answered `memory_unavailable`"
    );
    // A rejected offer, never an attempt: the job waits on its first attempt, and says why.
    let (waiting, _) = job_is(&fleet, &j4, "queued", Some("node_memory_low"), s(10)).await;
    assert_eq!(waiting["attempt"], 1);
    let attempts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM job_attempts WHERE job_id = ?")
        .bind(&j4)
        .fetch_one(&fleet.app.db)
        .await
        .unwrap();
    assert_eq!(attempts, 0, "no attempt was counted");
    eprintln!("AC-H2-16  that job: queued, node_memory_low, attempt 1, 0 attempts recorded");
    assert!(!sandbox.started().contains(&"j4".to_string()), "nothing of it ran");
    assert_eq!(status_of(&fleet, &j3).await, "running");

    // 6. `memory_mode = "fixed"`: the offer is the cap again, whatever the memory and the pressure do.
    share.send_replace(Share::default());
    let (inv, _) = node_shows(&fleet, &node, "a fixed node offers its cap", s(10), |inv| {
        inv["offered"]["memory_mb"] == CAP_MB
    })
    .await;
    assert!(inv.get("memory_cap_mb").is_none_or(Value::is_null), "{inv}");
    assert!(inv.get("memory_limited_by").is_none_or(Value::is_null), "{inv}");
    psi(root, 25.0);
    mem_available(root, 1024);
    // Three samples later it still does.
    tokio::time::sleep(s(12)).await;
    let inv = get(&fleet, &format!("/v1/nodes/{node}")).await["inventory"].take();
    assert_eq!(inv["offered"]["memory_mb"], CAP_MB, "{inv}");
    assert_eq!(inv["battery_paused"], false, "{inv}");
    eprintln!("AC-H2-16  memory_mode fixed: MemAvailable 1024 MiB and PSI 25 for 12 s -> offered.memory_mb 12288");

    // SI-H2-24: nothing was ever done to a lease. No `Cancel` reached the executor, no job was cancelled, and the
    // two jobs that ran through the falls, the pressure and the battery pause ended `succeeded`.
    assert_eq!(spy.cancels.load(Ordering::SeqCst), 0);
    assert_eq!(sandbox.0.cancelled.load(Ordering::SeqCst), 0);
    assert_eq!(status_of(&fleet, &r1).await, "succeeded");
    assert_eq!(status_of(&fleet, &j2).await, "succeeded");
    assert_eq!(status_of(&fleet, &j3).await, "running");
    sandbox.finish("j3");
    job_is(&fleet, &j3, "succeeded", None, s(30)).await;
    eprintln!("AC-H2-16  3 jobs ran through it and ended succeeded; 0 Cancel messages, 0 cancelled runs");

    stop.send(true).unwrap();
    let exit = tokio::time::timeout(s(30), agent)
        .await
        .expect("the agent stops")
        .unwrap();
    assert_eq!(exit, DaemonExit::Shutdown);
    ticking.abort();
}
