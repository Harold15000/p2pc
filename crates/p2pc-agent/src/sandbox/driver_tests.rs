// SPDX-License-Identifier: Apache-2.0

//! Lifecycle tests of [`PodmanDriver`] against a mock [`Engine`], a fake cgroup tree in a temporary directory and
//! paused Tokio time (no real sleeps). The CLI mapping and real processes are covered by
//! `tests/sandbox_fake_podman.rs`; real Podman by `tests/podman_real.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use p2pc_proto::api::{
    Egress as JobEgress, InputFile, JobSpec, Outputs, Placement, Platform, Resources, Retry, SmokeResult,
};
use p2pc_proto::ids::{AccountId, LeaseId};
use p2pc_proto::protocol::{LeaseRejectReason, Outcome};
use tempfile::TempDir;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use super::*;
use crate::sandbox::cgroup::FsCgroups;
use crate::sandbox::engine::{EngineError, LeaseContainer, PULL_TIMEOUT};
use crate::sandbox::{LeaseReport, apply_smoke, smoke_once_per_boot};

// ---------------------------------------------------------------------------------------------------------------
// The mock engine

#[derive(Default)]
struct MockState {
    calls: Vec<String>,
    create_argv: Option<Vec<String>>,
    env_file_at_create: Option<String>,
    fail_create: bool,
    fail_start: bool,
    pull_hangs: bool,
    image_size: u64,
    image_present: bool,
    manifest_size: u64,
    manifest_unreadable: bool,
    /// Reading the manifest never finishes (a registry that does not answer).
    manifest_hangs: bool,
    /// Told when a manifest read starts ([`MockEngine::manifest_started`]).
    manifest_started: Option<oneshot::Sender<()>>,
    fail_pull: bool,
    /// The text of a failed pull (default: a registry refusal).
    pull_error: Option<String>,
    /// The next this-many pulls fail, and then they work.
    pulls_failing: u32,
    /// A pull runs into the pull timeout: it fails after [`PULL_TIMEOUT`] of (tokio) time, as a hung registry does.
    pull_times_out: bool,
    /// The store cannot be asked whether an image is there.
    image_exists_fails: bool,
    /// The store cannot tell the size of an image.
    image_size_fails: bool,
    /// A pull waits for a permit before it finishes ([`MockEngine::gate_pulls`]).
    pull_gate: Option<Arc<tokio::sync::Semaphore>>,
    /// Exit code right after start.
    exit_now: Option<i32>,
    /// Exit code when SIGTERM arrives; `None` ignores it.
    on_term: Option<i32>,
    exit_tx: Option<oneshot::Sender<i32>>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    sizes: VecDeque<u64>,
    oom_killed: bool,
    inspect_fails: bool,
    /// The exit future fails (Podman lost track of the container).
    exit_errors: bool,
    /// SIGKILL is accepted but nothing exits (a hung runtime).
    ignores_kill: bool,
    /// `inspect` shows a container that never started (`podman start` itself failed).
    never_started: bool,
    containers: Vec<LeaseContainer>,
    /// `podman rm` fails.
    fail_remove: bool,
    /// What `podman container exists` answers; `None`: the command itself fails.
    container_exists: Option<bool>,
    /// The `meta.json` of every volume in the argv of the last `create`, as it was then.
    volume_metas_at_create: Vec<String>,
}

#[derive(Clone, Default)]
struct MockEngine(Arc<Mutex<MockState>>);

impl MockEngine {
    fn with(f: impl FnOnce(&mut MockState)) -> Self {
        let e = Self::default();
        f(&mut e.0.lock().unwrap());
        e
    }
    fn calls(&self) -> Vec<String> {
        self.0.lock().unwrap().calls.clone()
    }
    fn record(&self, call: impl Into<String>) {
        self.0.lock().unwrap().calls.push(call.into());
    }
    /// Resolves when the next manifest read starts: an event to await instead of polling [`Self::calls`].
    fn manifest_started(&self) -> oneshot::Receiver<()> {
        let (tx, rx) = oneshot::channel();
        self.0.lock().unwrap().manifest_started = Some(tx);
        rx
    }
    /// Makes every pull wait until a permit is added to the returned semaphore, so a test can
    /// line leases up behind one running pull.
    fn gate_pulls(&self) -> Arc<tokio::sync::Semaphore> {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        self.0.lock().unwrap().pull_gate = Some(Arc::clone(&gate));
        gate
    }
    /// How many calls start with `prefix`.
    fn count(&self, prefix: &str) -> usize {
        self.calls().iter().filter(|c| c.starts_with(prefix)).count()
    }
    fn exit(&self, code: i32) {
        if let Some(tx) = self.0.lock().unwrap().exit_tx.take() {
            let _ = tx.send(code);
        }
    }
}

impl Engine for MockEngine {
    async fn pull(&self, image: &str) -> Result<(), EngineError> {
        self.record(format!("pull {image}"));
        let (hangs, fails, gate, times_out) = {
            let s = self.0.lock().unwrap();
            (s.pull_hangs, s.fail_pull, s.pull_gate.clone(), s.pull_times_out)
        };
        if hangs {
            std::future::pending::<()>().await;
        }
        if let Some(gate) = gate {
            gate.acquire().await.unwrap().forget();
        }
        let fails = fails || {
            let mut s = self.0.lock().unwrap();
            let failing = s.pulls_failing > 0;
            s.pulls_failing = s.pulls_failing.saturating_sub(1);
            failing
        };
        if times_out {
            tokio::time::sleep(PULL_TIMEOUT).await;
            return Err(EngineError::timed_out(format!(
                "podman pull: timed out after {} s",
                PULL_TIMEOUT.as_secs()
            )));
        }
        if fails {
            let text = self.0.lock().unwrap().pull_error.clone();
            return Err(EngineError::new(text.unwrap_or_else(|| {
                "podman pull exited with 125: Error: manifest unknown".into()
            })));
        }
        // What a real pull does: the image is in the store afterwards.
        self.0.lock().unwrap().image_present = true;
        Ok(())
    }

    async fn image_size(&self, _: &str) -> Result<u64, EngineError> {
        self.record("image_size");
        let s = self.0.lock().unwrap();
        if s.image_size_fails {
            return Err(EngineError::new("podman image inspect: no size".into()));
        }
        Ok(s.image_size)
    }

    async fn image_exists(&self, _: &str) -> Result<bool, EngineError> {
        self.record("image_exists");
        let s = self.0.lock().unwrap();
        if s.image_exists_fails {
            return Err(EngineError::new("podman image exists: storage".into()));
        }
        Ok(s.image_present)
    }

    async fn manifest_size(&self, _: &str) -> Result<u64, EngineError> {
        self.record("manifest");
        let hangs = {
            let mut s = self.0.lock().unwrap();
            if let Some(started) = s.manifest_started.take() {
                let _ = started.send(());
            }
            s.manifest_hangs
        };
        if hangs {
            std::future::pending::<()>().await;
        }
        let s = self.0.lock().unwrap();
        if s.manifest_unreadable {
            return Err(EngineError::new("podman manifest inspect: unsupported".into()));
        }
        Ok(s.manifest_size)
    }

    async fn remove_image(&self, image: &str) -> Result<(), EngineError> {
        self.record(format!("rmi {image}"));
        self.0.lock().unwrap().image_present = false;
        Ok(())
    }

    async fn create(&self, argv: &[String]) -> Result<(), EngineError> {
        self.record("create");
        let mut s = self.0.lock().unwrap();
        let env_at = argv.iter().position(|a| a == "--env-file").unwrap();
        s.env_file_at_create = fs::read_to_string(&argv[env_at + 1]).ok();
        s.create_argv = Some(argv.to_vec());
        // What each mounted volume's `meta.json` says at this moment: the lock must be on disk before the container
        // exists.
        s.volume_metas_at_create = argv
            .iter()
            .zip(argv.iter().skip(1))
            .filter(|(flag, _)| *flag == "-v")
            .filter_map(|(_, spec)| {
                let host = Path::new(spec.split(':').next()?);
                let is_volume = host.ends_with("data") && host.components().any(|c| c.as_os_str() == "volumes");
                is_volume
                    .then(|| fs::read_to_string(host.parent()?.join("meta.json")).ok())
                    .flatten()
            })
            .collect();
        if s.fail_create {
            return Err(EngineError::new("podman create exited with 125: Error: boom".into()));
        }
        Ok(())
    }

    fn start_attached(&self, name: &str) -> Result<Attached, EngineError> {
        self.record(format!("start {name}"));
        let mut s = self.0.lock().unwrap();
        if s.fail_start {
            return Err(EngineError::new("podman start: boom".into()));
        }
        let (tx, rx) = oneshot::channel();
        if let Some(code) = s.exit_now {
            let _ = tx.send(code);
        } else if s.exit_errors {
            // The attached `podman start` dies: the exit code is lost, the container may still run.
            drop(tx);
        } else {
            s.exit_tx = Some(tx);
        }
        Ok(Attached {
            stdout: Box::pin(std::io::Cursor::new(std::mem::take(&mut s.stdout))),
            stderr: Box::pin(std::io::Cursor::new(std::mem::take(&mut s.stderr))),
            exit: Box::pin(async move { rx.await.map_err(|_| EngineError::new("no exit".into())) }),
        })
    }

    async fn kill(&self, _: &str, signal: StopSignal) -> Result<(), EngineError> {
        self.record(format!("kill {signal:?} at {}s", now_s()));
        let (on_term, ignores_kill) = {
            let s = self.0.lock().unwrap();
            (s.on_term, s.ignores_kill)
        };
        match signal {
            StopSignal::Term => {
                if let Some(code) = on_term {
                    self.exit(code);
                }
            }
            StopSignal::Kill if ignores_kill => {}
            StopSignal::Kill => self.exit(137),
        }
        Ok(())
    }

    async fn inspect(&self, _: &str) -> Result<ContainerState, EngineError> {
        self.record("inspect");
        let mut s = self.0.lock().unwrap();
        if s.inspect_fails {
            return Err(EngineError::new(
                "podman container inspect exited with 125: Error: boom".into(),
            ));
        }
        let size = if s.sizes.len() > 1 {
            s.sizes.pop_front()
        } else {
            s.sizes.front().copied()
        };
        Ok(ContainerState {
            oom_killed: s.oom_killed,
            size_rw: size.or(Some(0)),
            started: Some(!s.never_started),
        })
    }

    async fn remove(&self, name: &str) -> Result<(), EngineError> {
        self.record(format!("rm {name}"));
        if self.0.lock().unwrap().fail_remove {
            return Err(EngineError::new("podman rm exited with 125: Error: boom".into()));
        }
        Ok(())
    }

    async fn container_exists(&self, name: &str) -> Result<bool, EngineError> {
        self.record(format!("exists {name}"));
        self.0
            .lock()
            .unwrap()
            .container_exists
            .ok_or_else(|| EngineError::new("podman container exists: Error: boom".into()))
    }

    async fn lease_containers(&self) -> Result<Vec<LeaseContainer>, EngineError> {
        self.record("ps");
        Ok(self.0.lock().unwrap().containers.clone())
    }

    async fn remove_tree(&self, path: &Path) -> Result<(), EngineError> {
        self.record("unshare rm");
        // What `podman unshare` can do and the agent cannot: get past the permissions.
        for p in walk(path) {
            if p.is_dir() {
                let _ = fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o700));
            }
        }
        fs::remove_dir_all(path).map_err(|e| EngineError::new(e.to_string()))
    }
}

thread_local! {
    static T0: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
}

/// Seconds of (paused) Tokio time since the test's [`mark_t0`].
fn now_s() -> u64 {
    T0.with(|t| t.get().map_or(0, |t0| Instant::now().duration_since(t0).as_secs()))
}

fn mark_t0() {
    T0.with(|t| t.set(Some(Instant::now())));
}

// ---------------------------------------------------------------------------------------------------------------
// The hang guard

/// Real time after which a driver test counts as hung. Every test here finishes in milliseconds; this is above the
/// 30 s FIFO watchdog of `prepare_does_its_file_work_off_the_runtime_thread`, so that one still reports its own
/// assertion.
const TEST_DEADLINE: Duration = Duration::from_secs(60);

/// Tokio's clock for one test.
#[derive(Debug, Clone, Copy)]
enum Clock {
    Real,
    /// Paused: time advances only when the runtime has nothing else to do.
    Paused,
}

/// Runs one async test on its own current-thread runtime, in its own thread, and fails it once [`TEST_DEADLINE`]
/// of **real** time passes without the body finishing.
///
/// The deadline is kept by the test's own thread with `std`'s clock, outside the runtime: an in-runtime
/// `tokio::time::timeout` cannot see a hang under a paused clock, because a task that keeps waking itself (a
/// `yield_now` loop) never lets the runtime go idle, so time never auto-advances. That is how 05-11's run spun at
/// 100 % CPU for 4 hours instead of failing. A hung body's thread is left behind and ends with the test process.
fn guarded<F, Fut>(clock: Clock, body: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()>,
{
    guarded_within(TEST_DEADLINE, clock, body);
}

/// [`guarded`] with another deadline, for the guard's own test.
fn guarded_within<F, Fut>(deadline: Duration, clock: Clock, body: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()>,
{
    let name = std::thread::current().name().unwrap_or("driver-test").to_string();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let worker = std::thread::Builder::new()
        .name(name)
        .spawn(move || {
            let mut rt = tokio::runtime::Builder::new_current_thread();
            rt.enable_all();
            if matches!(clock, Clock::Paused) {
                rt.start_paused(true);
            }
            rt.build().unwrap().block_on(body());
            let _ = done_tx.send(());
        })
        .unwrap();
    match done_rx.recv_timeout(deadline) {
        // Finished, or panicked (the sender is dropped while unwinding): report the body's own panic.
        Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            if let Err(panic) = worker.join() {
                std::panic::resume_unwind(panic);
            }
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            panic!("hung: the test did not finish within {deadline:?} of real time")
        }
    }
}

/// The 05-11 shape: a task waits for a condition that never comes by yielding in a loop, under a paused clock, with
/// a Tokio timeout around it. The timeout never fires (the runtime is never idle, so time never advances); the
/// guard's real-clock deadline does, and the test fails instead of spinning.
#[test]
fn the_guard_fails_a_test_that_spins_under_a_paused_clock() {
    let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let spin = Arc::clone(&release);
    let hung = std::panic::catch_unwind(move || {
        guarded_within(Duration::from_millis(200), Clock::Paused, move || async move {
            let waited = tokio::time::timeout(Duration::from_secs(5), async {
                while !spin.load(std::sync::atomic::Ordering::SeqCst) {
                    tokio::task::yield_now().await;
                }
            })
            .await;
            assert!(waited.is_ok(), "the paused clock advanced while a task was spinning");
        });
    });
    // Let the left-behind spinner end, so it does not burn a core for the rest of the run.
    release.store(true, std::sync::atomic::Ordering::SeqCst);
    let panic = hung.expect_err("the guard did not fail the spinning test");
    let msg = panic
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| panic.downcast_ref::<&str>().map(ToString::to_string))
        .unwrap_or_default();
    assert!(msg.starts_with("hung:"), "{msg}");
}

// ---------------------------------------------------------------------------------------------------------------
// Fixtures

/// A data disk far above the §9 floor. The tests never read the host's real free space: their temporary
/// directories may sit on a small tmpfs (on the build machine `$TMPDIR` is one, with less free space than the 5 GiB
/// floor), and then the driver rightly refuses every lease with `insufficient_capacity`.
#[derive(Debug)]
struct RoomyDisk;

impl disk::FreeSpace for RoomyDisk {
    fn space(&self, _: &Path) -> std::io::Result<disk::DiskSpace> {
        Ok(disk::DiskSpace {
            free_bytes: 90 << 30,
            total_bytes: 100 << 30,
        })
    }
}

struct Fx {
    data: TempDir,
    cg: TempDir,
    shim: PathBuf,
    owner: AccountId,
}

impl Fx {
    fn new() -> Self {
        let data = tempfile::tempdir().unwrap();
        let cg = tempfile::tempdir().unwrap();
        let shim = data.path().join("p2pc-shim");
        fs::write(&shim, b"\x7fELF shim").unwrap();
        Self {
            data,
            cg,
            shim,
            owner: AccountId::generate(),
        }
    }

    fn cfg(&self, platform: Platform) -> DriverConfig {
        let mut cfg = DriverConfig::new(self.data.path(), platform, &self.shim, true);
        cfg.free_space = Arc::new(RoomyDisk);
        cfg
    }

    fn driver(&self, engine: MockEngine) -> PodmanDriver<MockEngine, FsCgroups> {
        PodmanDriver::new(
            self.cfg(Platform::Wsl2),
            engine,
            FsCgroups::new(self.cg.path()),
            NoEgress,
        )
    }

    fn driver_with(&self, cfg: DriverConfig, engine: MockEngine) -> PodmanDriver<MockEngine, FsCgroups> {
        PodmanDriver::new(cfg, engine, FsCgroups::new(self.cg.path()), NoEgress)
    }

    fn lease(&self) -> LeaseContext {
        LeaseContext {
            lease_id: LeaseId::generate(),
            epoch: 1,
            account_id: self.owner,
            job: job(),
            gpu: None,
        }
    }

    fn lease_of(&self, image: &str) -> LeaseContext {
        let mut lease = self.lease();
        lease.job.image = image.into();
        lease
    }

    fn jobs_dir(&self) -> PathBuf {
        self.data.path().join("jobs")
    }

    /// Every path under the data dir, except the shim source.
    fn data_entries(&self) -> Vec<PathBuf> {
        walk(self.data.path()).into_iter().filter(|p| *p != self.shim).collect()
    }
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir).unwrap().flatten() {
        out.push(e.path());
        if e.file_type().unwrap().is_dir() {
            out.extend(walk(&e.path()));
        }
    }
    out
}

fn job() -> JobSpec {
    let mut env = BTreeMap::new();
    env.insert("API_TOKEN".to_string(), "s3cr3t-value".to_string());
    JobSpec {
        name: Some("weird; $(rm -rf /) `name`".into()),
        image: "docker.io/library/python:3.12-slim".into(),
        command: vec!["python".into(), "-c".into(), "print(6*7)".into()],
        env,
        files: vec![InputFile {
            path: "/inputs/data.csv".into(),
            content_b64: data_encoding::BASE64.encode(b"a,b\n1,2\n"),
        }],
        resources: Resources {
            cpu: 1.0,
            memory_mb: 512,
            gpu: 0,
            disk_mb: 1,
            devices: Vec::new(),
        },
        timeout_s: 5,
        egress: JobEgress::default(),
        outputs: Outputs { max_mb: 1 },
        placement: Placement::default(),
        retry: Retry::default(),
        idempotency_key: None,
        kind: p2pc_proto::api::JobKind::Batch,
        service: None,
        volumes: Vec::new(),
        inputs: Vec::new(),
        template: None,
    }
}

fn events() -> (mpsc::Sender<SandboxEvent>, mpsc::Receiver<SandboxEvent>) {
    mpsc::channel(1024)
}

async fn run(
    d: &PodmanDriver<MockEngine, FsCgroups>,
    fx: &Fx,
    lease: LeaseContext,
) -> (LeaseReport, Vec<SandboxEvent>) {
    let (tx, mut rx) = events();
    let report = run_lease(d, &fx.owner, lease, tx, CancelHandle::new()).await;
    let mut evs = Vec::new();
    while let Ok(e) = rx.try_recv() {
        evs.push(e);
    }
    (report, evs)
}

fn finished(r: LeaseReport) -> Finished {
    match r {
        LeaseReport::Finished { finished, .. } => finished,
        LeaseReport::Rejected(r) => panic!("rejected: {r}"),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// SI-1 and lease checks

/// SI-1: a lease of another account is refused before any file, cgroup or command exists.
#[test]
fn si1_not_owner_is_refused_before_anything() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.exit_now = Some(0));
        let d = fx.driver(engine.clone());
        let mut lease = fx.lease();
        lease.account_id = AccountId::generate();
        let (tx, mut rx) = events();
        let r = d.prepare(&fx.owner, lease, tx, CancelHandle::new()).await;
        assert_eq!(r.unwrap_err(), SandboxError::Rejected(LeaseRejectReason::NotOwner));
        assert_eq!(engine.calls(), Vec::<String>::new(), "no command ran");
        assert_eq!(fx.data_entries(), Vec::<PathBuf>::new(), "no file was created");
        assert_eq!(walk(fx.cg.path()), Vec::<PathBuf>::new(), "no cgroup was created");
        assert!(rx.try_recv().is_err(), "no event");
        // Also through run_lease, which T05b uses.
        let mut lease = fx.lease();
        lease.account_id = AccountId::generate();
        assert_eq!(
            run(&d, &fx, lease).await.0,
            LeaseReport::Rejected(LeaseRejectReason::NotOwner)
        );
        assert!(engine.calls().is_empty());
    });
}

#[test]
fn other_refusals_also_create_nothing() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let engine = MockEngine::default();
        // Not ready: never fall back to a weaker sandbox.
        let mut cfg = fx.cfg(Platform::Linux);
        cfg.ready = false;
        let d = fx.driver_with(cfg, engine.clone());
        assert_eq!(
            run(&d, &fx, fx.lease()).await.0,
            LeaseReport::Rejected(LeaseRejectReason::UnsupportedSandbox)
        );
        // An env value with a newline would inject a variable into the env file.
        let d = fx.driver(engine.clone());
        let mut lease = fx.lease();
        lease.job.env.insert("X".into(), "a\nP2PC_EVIL=1".into());
        assert_eq!(
            run(&d, &fx, lease).await.0,
            LeaseReport::Rejected(LeaseRejectReason::InvalidJob)
        );
        assert!(engine.calls().is_empty());
        assert!(fx.data_entries().is_empty());
    });
}

#[test]
fn gpu_selection_per_profile() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let uuid = "GPU-6a3d0a2e-1b2c-4d5e-8f90-123456789abc".to_string();
        let other = "GPU-0b1c2d3e-0000-4000-8000-000000000001".to_string();
        let gpu_lease = |gpu: Option<&str>| {
            let mut l = fx.lease();
            l.job.resources.gpu = 1;
            l.gpu = gpu.map(|u| GpuRef { uuid: u.into() });
            l
        };

        // Linux: the assigned GPU, by UUID.
        let engine = MockEngine::with(|s| s.exit_now = Some(0));
        let mut cfg = fx.cfg(Platform::Linux);
        cfg.offerable_gpus = vec![uuid.clone(), other.clone()];
        let d = fx.driver_with(cfg.clone(), engine.clone());
        finished(run(&d, &fx, gpu_lease(Some(&uuid))).await.0);
        let argv = engine.0.lock().unwrap().create_argv.clone().unwrap();
        assert!(argv.contains(&format!("nvidia.com/gpu={uuid}")), "{argv:?}");
        // No assignment, or an unknown GPU: refused.
        for gpu in [None, Some("GPU-ffffffff-0000-4000-8000-000000000000")] {
            let d = fx.driver_with(cfg.clone(), MockEngine::default());
            assert_eq!(
                run(&d, &fx, gpu_lease(gpu)).await.0,
                LeaseReport::Rejected(LeaseRejectReason::InsufficientCapacity)
            );
        }

        // WSL2: `all`, only with exactly one offerable GPU.
        let engine = MockEngine::with(|s| s.exit_now = Some(0));
        let mut cfg = fx.cfg(Platform::Wsl2);
        cfg.offerable_gpus = vec![uuid.clone()];
        let d = fx.driver_with(cfg.clone(), engine.clone());
        finished(run(&d, &fx, gpu_lease(Some(&uuid))).await.0);
        let argv = engine.0.lock().unwrap().create_argv.clone().unwrap();
        assert!(argv.contains(&"nvidia.com/gpu=all".to_string()), "{argv:?}");
        cfg.offerable_gpus = vec![uuid.clone(), other.clone()];
        let engine = MockEngine::default();
        let d = fx.driver_with(cfg.clone(), engine.clone());
        assert_eq!(
            run(&d, &fx, gpu_lease(Some(&uuid))).await.0,
            LeaseReport::Rejected(LeaseRejectReason::GpuSelectionUnsupported)
        );
        cfg.offerable_gpus = Vec::new();
        let d = fx.driver_with(cfg, engine.clone());
        assert_eq!(
            run(&d, &fx, gpu_lease(None)).await.0,
            LeaseReport::Rejected(LeaseRejectReason::GpuSelectionUnsupported)
        );
        assert!(engine.calls().is_empty());
        // A CPU job never gets a device.
        let engine = MockEngine::with(|s| s.exit_now = Some(0));
        let d = fx.driver_with(fx.cfg(Platform::Linux), engine.clone());
        finished(run(&d, &fx, fx.lease()).await.0);
        assert!(
            !engine
                .0
                .lock()
                .unwrap()
                .create_argv
                .clone()
                .unwrap()
                .contains(&"--device".to_string())
        );
    });
}

/// SI-H2-23 (H2 §11.6 "What a job gets", "Lease acceptance"): a lease gets `/dev/kvm` only when its job asks for it,
/// the owner turned it on and the check passes at that moment; then exactly the one fixed argument, and nothing else
/// that widens the sandbox. A job that does not ask gets no device on the same node. When the check fails, or the
/// owner turned the device off since the last inventory, the lease is `device_unavailable` and nothing is started.
#[test]
fn si_h2_23_a_lease_gets_the_device_only_when_it_asks_and_the_check_passes() {
    use p2pc_proto::api::JobDevice;

    use crate::config::Share;
    use crate::devices::{DeviceGate, FakeDevices, FileKind, NodeStat};
    use crate::host::Host;

    const KVM_ARG: &str = "--device=/dev/kvm:/dev/kvm:rw";
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let kvm = FakeDevices::usable();
        let host = Host::with_root(fx.data.path()).with_devices(Arc::new(kvm.clone()));
        let on = Share {
            devices: vec![JobDevice::Kvm],
            ..Share::default()
        };
        let (share, share_rx) = tokio::sync::watch::channel(on.clone());
        let with_gate = |platform: Platform| {
            let mut cfg = fx.cfg(platform);
            cfg.devices = Some(DeviceGate::new(share_rx.clone(), host.clone(), cfg.runtime, platform));
            cfg
        };
        let asks = |devices: &[&str]| {
            let mut lease = fx.lease();
            lease.job.resources.devices = devices.iter().map(ToString::to_string).collect();
            lease
        };
        let created = |engine: &MockEngine| engine.0.lock().unwrap().create_argv.clone().unwrap();
        let about_devices = |argv: &[String]| -> Vec<String> {
            argv.iter()
                .filter(|a| {
                    a.contains("kvm")
                        || a.starts_with("--device")
                        || a.starts_with("--group-add")
                        || a.starts_with("--cap-add")
                        || a.starts_with("--privileged")
                })
                .cloned()
                .collect()
        };

        for platform in [Platform::Linux, Platform::Wsl2] {
            // The job asks, the node offers: one argument, the fixed one.
            let engine = MockEngine::with(|s| s.exit_now = Some(0));
            let d = fx.driver_with(with_gate(platform), engine.clone());
            assert_eq!(d.admit(&asks(&["kvm"])), Ok(()));
            finished(run(&d, &fx, asks(&["kvm"])).await.0);
            let with_kvm = created(&engine);
            assert_eq!(about_devices(&with_kvm), [KVM_ARG], "{platform:?}");
            // The next job on the same node does not ask: its container is the one of a node that offers nothing.
            let engine = MockEngine::with(|s| s.exit_now = Some(0));
            let d = fx.driver_with(with_gate(platform), engine.clone());
            let lease = fx.lease();
            let lease_id = lease.lease_id;
            assert_eq!(d.admit(&lease), Ok(()));
            finished(run(&d, &fx, lease).await.0);
            let without = created(&engine);
            assert!(about_devices(&without).is_empty(), "{platform:?}: {without:?}");
            let plain_engine = MockEngine::with(|s| s.exit_now = Some(0));
            let plain = fx.driver_with(fx.cfg(platform), plain_engine.clone());
            let mut same = fx.lease();
            same.lease_id = lease_id;
            finished(run(&plain, &fx, same).await.0);
            assert_eq!(without, created(&plain_engine), "{platform:?}: byte for byte");
            // The only difference a device makes is its one argument.
            let rest: Vec<&String> = with_kvm.iter().filter(|a| *a != KVM_ARG).collect();
            assert_eq!(rest.len(), without.len(), "{platform:?}");
        }

        let refused =
            |d: PodmanDriver<MockEngine, FsCgroups>, engine: MockEngine, lease: LeaseContext, why: &'static str| {
                let fx = &fx;
                async move {
                    let before = fx.data_entries();
                    assert_eq!(d.admit(&lease), Err(LeaseRejectReason::DeviceUnavailable), "{why}");
                    // And once more in `prepare`, for a lease that did not come through the executor.
                    assert_eq!(
                        run(&d, fx, lease).await.0,
                        LeaseReport::Rejected(LeaseRejectReason::DeviceUnavailable),
                        "{why}"
                    );
                    assert!(engine.calls().is_empty(), "{why}: {:?}", engine.calls());
                    assert_eq!(fx.data_entries(), before, "{why}: nothing was made for it");
                }
            };
        // The check fails now, whatever the last inventory said.
        type Break = Box<dyn Fn(&FakeDevices)>;
        let broken: [(&str, Break); 6] = [
            ("gone", Box::new(|k| k.set_node(NodeStat::Missing))),
            (
                "a symbolic link",
                Box::new(|k| {
                    let mut node = FakeDevices::kvm_node(0o777);
                    node.kind = FileKind::Symlink;
                    k.set_node(NodeStat::Found(node));
                }),
            ),
            (
                // `lstat` reports a block device as "not a character device", with the same numbers or not.
                "a block device",
                Box::new(|k| {
                    let mut node = FakeDevices::kvm_node(0o666);
                    node.kind = FileKind::Other;
                    k.set_node(NodeStat::Found(node));
                }),
            ),
            (
                "group only",
                Box::new(|k| k.set_node(NodeStat::Found(FakeDevices::kvm_node(0o660)))),
            ),
            (
                "another device",
                Box::new(|k| {
                    let mut node = FakeDevices::kvm_node(0o666);
                    node.major = 1;
                    k.set_node(NodeStat::Found(node));
                }),
            ),
            ("cannot open", Box::new(|k| k.set_open(Err("Permission denied".into())))),
        ];
        for (why, break_it) in broken {
            break_it(&kvm);
            let engine = MockEngine::default();
            let d = fx.driver_with(with_gate(Platform::Linux), engine.clone());
            refused(d, engine, asks(&["kvm"]), why).await;
            kvm.set_node(NodeStat::Found(FakeDevices::kvm_node(0o666)));
            kvm.set_open(Ok(()));
        }
        // The owner turned it off after the inventory that offered it.
        share.send_replace(Share::default());
        let engine = MockEngine::default();
        let d = fx.driver_with(with_gate(Platform::Linux), engine.clone());
        refused(d, engine, asks(&["kvm"]), "turned off").await;
        share.send_replace(on);
        // gVisor: no device, ever.
        let engine = MockEngine::default();
        let mut cfg = fx.cfg(Platform::Linux);
        cfg.runtime = Runtime::Runsc;
        cfg.devices = Some(DeviceGate::new(
            share_rx.clone(),
            host.clone(),
            Runtime::Runsc,
            Platform::Linux,
        ));
        refused(fx.driver_with(cfg, engine.clone()), engine, asks(&["kvm"]), "runsc").await;
        // A driver that was given no gate offers nothing.
        let engine = MockEngine::default();
        refused(
            fx.driver_with(fx.cfg(Platform::Linux), engine.clone()),
            engine,
            asks(&["kvm"]),
            "no gate",
        )
        .await;

        // A name outside the closed list is `invalid_job`: no string of a job chooses a host path.
        for bad in [
            &["fuse"][..],
            &["/dev/kvm"],
            &["kvm", "/dev/sda"],
            &["kvm", "kvm"],
            &["../kvm"],
        ] {
            let engine = MockEngine::default();
            let d = fx.driver_with(with_gate(Platform::Linux), engine.clone());
            assert_eq!(
                run(&d, &fx, asks(bad)).await.0,
                LeaseReport::Rejected(LeaseRejectReason::InvalidJob),
                "{bad:?}"
            );
            assert!(engine.calls().is_empty(), "{bad:?}");
        }
        // The check ran for the leases that asked, and never for the ones that did not.
        let opens = kvm.opens();
        let engine = MockEngine::with(|s| s.exit_now = Some(0));
        let d = fx.driver_with(with_gate(Platform::Linux), engine.clone());
        finished(run(&d, &fx, fx.lease()).await.0);
        assert_eq!(kvm.opens(), opens, "a job that does not ask checks nothing");
    });
}

#[test]
fn runsc_when_configured() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.exit_now = Some(0));
        let mut cfg = fx.cfg(Platform::Linux);
        cfg.runtime = Runtime::Runsc;
        let d = fx.driver_with(cfg, engine.clone());
        finished(run(&d, &fx, fx.lease()).await.0);
        assert!(
            engine
                .0
                .lock()
                .unwrap()
                .create_argv
                .clone()
                .unwrap()
                .contains(&"--runtime=runsc".to_string())
        );
    });
}

// ---------------------------------------------------------------------------------------------------------------
// The happy path

#[test]
fn a_job_runs_end_to_end_and_everything_is_cleaned_up() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| {
            s.exit_now = Some(0);
            s.stdout = b"42\n".to_vec();
            s.stderr = b"warn\n".to_vec();
        });
        let d = fx.driver(engine.clone());
        let lease = fx.lease();
        let id = lease.lease_id;
        let (tx, mut rx) = events();
        let mut job = d.prepare(&fx.owner, lease, tx, CancelHandle::new()).await.unwrap();
        let dir = job.dir().root().to_path_buf();
        assert_eq!(dir, fx.jobs_dir().join(id.to_string()));
        assert_eq!(fs::read(dir.join("inputs/data.csv")).unwrap(), b"a,b\n1,2\n");
        assert_eq!(fs::read(dir.join("p2pc/shim")).unwrap(), b"\x7fELF shim");
        // The env file was there for `podman create` and is gone right after.
        assert_eq!(
            engine.0.lock().unwrap().env_file_at_create.as_deref(),
            Some("API_TOKEN=s3cr3t-value\n")
        );
        assert!(!dir.join("env").exists());
        assert!(fx.cg.path().join("p2pc").join(id.to_string()).is_dir());

        d.start(&mut job).await.unwrap();
        fs::write(dir.join("outputs/result.txt"), b"42\n").unwrap();
        let f = d.wait(&mut job).await.unwrap();
        assert_eq!(
            (f.outcome, f.exit_code, f.error.as_deref()),
            (Outcome::Exited, Some(0), None)
        );
        let outputs = d.collect_outputs(&job).await.unwrap();
        assert_eq!(outputs.files.len(), 1);
        assert_eq!(outputs.files[0].path, "result.txt");
        d.cleanup(job).await;

        assert!(!dir.exists(), "job dir removed");
        assert!(
            !fx.cg.path().join("p2pc").join(id.to_string()).exists(),
            "cgroup removed"
        );
        let calls = engine.calls();
        let name = format!("p2pc-{id}");
        assert_eq!(
            calls[..6],
            [
                "image_exists".to_string(),
                "manifest".into(),
                "pull docker.io/library/python:3.12-slim".into(),
                "image_size".into(),
                "create".into(),
                format!("start {name}"),
            ]
        );
        assert!(calls.ends_with(&[format!("rm {name}")]));
        let argv = engine.0.lock().unwrap().create_argv.clone().unwrap();
        assert_eq!(argv[0], "create");
        assert!(argv.contains(&"--network=none".to_string()));
        assert!(argv.contains(&"--userns=auto".to_string()));
        assert!(argv.contains(&format!("--cgroup-parent=/p2pc/{id}")));
        assert!(argv.ends_with(&[
            "--".into(),
            "docker.io/library/python:3.12-slim".into(),
            "--".into(),
            "python".into(),
            "-c".into(),
            "print(6*7)".into()
        ]));
        // The job's env value and name never reach the argv.
        assert!(
            !argv.iter().any(|a| a.contains("s3cr3t") || a.contains("rm -rf")),
            "{argv:?}"
        );

        let mut evs = Vec::new();
        while let Ok(e) = rx.try_recv() {
            evs.push(e);
        }
        assert_eq!(evs[0], SandboxEvent::Phase(Phase::Pulling));
        assert_eq!(evs[1], SandboxEvent::Phase(Phase::Creating));
        assert_eq!(evs[2], SandboxEvent::Started);
        let logs: Vec<(p2pc_proto::api::LogStream, Vec<u8>)> = evs[3..]
            .iter()
            .map(|e| match e {
                SandboxEvent::Log(c) => (c.stream, c.data.clone()),
                other => panic!("{other:?}"),
            })
            .collect();
        assert!(logs.contains(&(p2pc_proto::api::LogStream::Stdout, b"42\n".to_vec())));
        assert!(logs.contains(&(p2pc_proto::api::LogStream::Stderr, b"warn\n".to_vec())));
    });
}

#[test]
fn collect_outputs_removes_the_container_first() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.exit_now = Some(0));
        let d = fx.driver(engine.clone());
        let (tx, _rx) = events();
        let mut job = d.prepare(&fx.owner, fx.lease(), tx, CancelHandle::new()).await.unwrap();
        d.start(&mut job).await.unwrap();
        d.wait(&mut job).await.unwrap();
        let before = engine.calls().len();
        d.collect_outputs(&job).await.unwrap();
        assert_eq!(engine.calls()[before..], [format!("rm {}", job.container_name())]);
        d.cleanup(job).await;
    });
}

// ---------------------------------------------------------------------------------------------------------------
// Cleanup on errors and panics

/// §9 (ruling of 2026-11-05): the env file goes right after `podman create`, whether or not it succeeded, not only
/// when the cleanup guard later removes the job directory.
#[test]
fn the_env_file_goes_right_after_a_failed_create() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.fail_create = true);
        let d = fx.driver(engine.clone());
        let lease = fx.lease();
        let dir = fx.jobs_dir().join(lease.lease_id.to_string());
        let (tx, _rx) = events();
        let err = d.prepare(&fx.owner, lease, tx, CancelHandle::new()).await.unwrap_err();
        assert!(
            matches!(
                err,
                SandboxError::Failed {
                    code: error_code::CREATE_FAILED,
                    ..
                }
            ),
            "{err:?}"
        );
        assert!(
            engine.0.lock().unwrap().env_file_at_create.is_some(),
            "Podman got to read it"
        );
        // On this single-threaded runtime the guard's background cleanup has not run yet: the job directory is still
        // there, the env file is not.
        assert!(dir.join("inputs/data.csv").exists());
        assert!(!dir.join("env").exists());
        d.drain_background().await;
        assert!(!dir.exists());
    });
}

#[test]
fn cleanup_runs_after_an_error_mid_start() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.fail_create = true);
        let d = fx.driver(engine.clone());
        let lease = fx.lease();
        let id = lease.lease_id;
        let (report, _) = run(&d, &fx, lease).await;
        let f = finished(report);
        assert_eq!(
            (f.outcome, f.error.as_deref()),
            (Outcome::Error, Some(error_code::CREATE_FAILED))
        );
        d.drain_background().await;
        assert!(!fx.jobs_dir().join(id.to_string()).exists());
        assert!(!fx.cg.path().join("p2pc").join(id.to_string()).exists());
        assert!(engine.calls().contains(&format!("rm p2pc-{id}")));

        // A failed `podman start` too.
        let engine = MockEngine::with(|s| s.fail_start = true);
        let d = fx.driver(engine.clone());
        let lease = fx.lease();
        let id = lease.lease_id;
        let f = finished(run(&d, &fx, lease).await.0);
        assert_eq!(f.error.as_deref(), Some(error_code::START_FAILED));
        d.drain_background().await;
        assert!(!fx.jobs_dir().join(id.to_string()).exists());
        assert!(engine.calls().contains(&format!("rm p2pc-{id}")));
    });
}

#[test]
fn files_the_agent_cannot_delete_are_removed_through_podman_unshare() {
    guarded(Clock::Real, || async {
        if rustix::process::geteuid().is_root() {
            eprintln!("SKIPPED: root ignores directory permissions, so the failure cannot be staged");
            return;
        }
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.exit_now = Some(0));
        let d = fx.driver(engine.clone());
        let (tx, _rx) = events();
        let mut job = d.prepare(&fx.owner, fx.lease(), tx, CancelHandle::new()).await.unwrap();
        d.start(&mut job).await.unwrap();
        d.wait(&mut job).await.unwrap();
        // As if a non-root container user (a subordinate UID on the host) had written it.
        let locked = job.dir().outputs().join("locked");
        fs::create_dir(&locked).unwrap();
        fs::write(locked.join("f"), b"x").unwrap();
        fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o500)).unwrap();
        let root = job.dir().root().to_path_buf();
        d.cleanup(job).await;
        assert!(engine.calls().contains(&"unshare rm".to_string()));
        assert!(!root.exists());
    });
}

/// Removing a job directory never blocks the runtime thread: on this single-threaded runtime, a task that only
/// yields keeps running while a large tree is deleted. (If the deletion ran inline, `remove_job_dir` would never
/// yield and the ticker would only see the tree gone.)
#[test]
fn removing_a_large_job_dir_does_not_block_the_runtime() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let root = fx.jobs_dir().join(LeaseId::generate().to_string());
        for d in 0..20 {
            let sub = root.join(format!("outputs/d{d}"));
            fs::create_dir_all(&sub).unwrap();
            for f in 0..200 {
                fs::write(sub.join(f.to_string()), b"x").unwrap();
            }
        }
        let ticks = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let ticker = {
            let (ticks, root) = (Arc::clone(&ticks), root.clone());
            tokio::spawn(async move {
                while root.exists() {
                    ticks.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    tokio::task::yield_now().await;
                }
            })
        };
        remove_job_dir(&MockEngine::default(), &JobDir::at(root.clone()))
            .await
            .unwrap();
        assert!(!root.exists());
        ticker.await.unwrap();
        let ticks = ticks.load(std::sync::atomic::Ordering::Relaxed);
        assert!(ticks > 10, "the runtime was blocked during the removal: {ticks} ticks");
    });
}

#[test]
fn cleanup_runs_after_a_panic_in_a_task() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let engine = MockEngine::default();
        let d = Arc::new(fx.driver(engine.clone()));
        let lease = fx.lease();
        let id = lease.lease_id;
        let owner = fx.owner;
        let task = {
            let d = Arc::clone(&d);
            tokio::spawn(async move {
                let (tx, _rx) = events();
                let job = d.prepare(&owner, lease, tx, CancelHandle::new()).await.unwrap();
                assert!(job.dir().root().exists());
                panic!("the task holding the job panics");
            })
        };
        assert!(task.await.unwrap_err().is_panic());
        d.drain_background().await;
        assert!(
            !fx.jobs_dir().join(id.to_string()).exists(),
            "job dir removed by the guard"
        );
        assert!(
            !fx.cg.path().join("p2pc").join(id.to_string()).exists(),
            "cgroup removed by the guard"
        );
        assert!(
            engine.calls().contains(&format!("rm p2pc-{id}")),
            "container removed by the guard"
        );
    });
}

// ---------------------------------------------------------------------------------------------------------------
// Timeout, cancel and disk limit (paused time)

async fn prepare_and_start(
    d: &PodmanDriver<MockEngine, FsCgroups>,
    fx: &Fx,
    lease: LeaseContext,
    cancel: CancelHandle,
) -> PodmanJob<MockEngine, FsCgroups, ()> {
    let (tx, rx) = events();
    std::mem::forget(rx);
    let mut job = d.prepare(&fx.owner, lease, tx, cancel).await.unwrap();
    d.start(&mut job).await.unwrap();
    job
}

#[test]
fn timeout_sends_term_then_kill_after_the_grace() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let engine = MockEngine::default(); // ignores SIGTERM
        let d = fx.driver(engine.clone());
        mark_t0();
        let mut job = prepare_and_start(&d, &fx, fx.lease(), CancelHandle::new()).await;
        let f = d.wait(&mut job).await.unwrap();
        assert_eq!((f.outcome, f.exit_code, f.error), (Outcome::TimedOut, None, None));
        let kills: Vec<String> = engine.calls().into_iter().filter(|c| c.starts_with("kill")).collect();
        assert_eq!(kills, ["kill Term at 5s", "kill Kill at 15s"]);
        assert_eq!(f.usage.wall_ms, 15_000);
        d.cleanup(job).await;
    });
}

#[test]
fn timeout_stops_at_term_when_the_job_obeys() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.on_term = Some(143));
        let d = fx.driver(engine.clone());
        mark_t0();
        let mut job = prepare_and_start(&d, &fx, fx.lease(), CancelHandle::new()).await;
        let f = d.wait(&mut job).await.unwrap();
        assert_eq!(f.outcome, Outcome::TimedOut);
        let kills: Vec<String> = engine.calls().into_iter().filter(|c| c.starts_with("kill")).collect();
        assert_eq!(kills, ["kill Term at 5s"]);
        d.cleanup(job).await;
    });
}

/// §9 "Podman failures are not job exits": when the exit is lost, the container is stopped with the usual
/// sequence, removed, and the outcome is `lost_exit_code`.
#[test]
fn a_lost_exit_stops_and_removes_the_container() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.exit_errors = true);
        let d = fx.driver(engine.clone());
        let mut lease = fx.lease();
        lease.job.timeout_s = 3600;
        mark_t0();
        let mut job = prepare_and_start(&d, &fx, lease, CancelHandle::new()).await;
        let name = job.container_name().to_string();
        let f = d.wait(&mut job).await.unwrap();
        assert_eq!(
            (f.outcome, f.exit_code, f.error.as_deref()),
            (Outcome::Error, None, Some(error_code::LOST_EXIT))
        );
        assert_eq!(kills(&engine), ["kill Term at 0s", "kill Kill at 10s"]);
        assert!(engine.calls().contains(&format!("rm {name}")), "removed by wait itself");
        d.cleanup(job).await;
    });
}

/// Podman's own 125 for a container that never started is `start_failed`; the same 125 from a job that ran is its
/// exit code.
#[test]
fn start_failed_is_told_apart_from_a_job_exit() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| {
            s.exit_now = Some(125);
            s.never_started = true;
        });
        let d = fx.driver(engine);
        let f = finished(run(&d, &fx, fx.lease()).await.0);
        assert_eq!(
            (f.outcome, f.exit_code, f.error.as_deref()),
            (Outcome::Error, None, Some(error_code::START_FAILED))
        );
        let d = fx.driver(MockEngine::with(|s| s.exit_now = Some(125)));
        let f = finished(run(&d, &fx, fx.lease()).await.0);
        assert_eq!((f.outcome, f.exit_code), (Outcome::Exited, Some(125)));
    });
}

/// A runtime that ignores SIGKILL: after the grace the agent gives up, reports `lost_exit_code`, and cleanup still
/// runs `podman rm -f`.
#[test]
fn a_container_that_ignores_sigkill_is_still_removed() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.ignores_kill = true);
        let d = fx.driver(engine.clone());
        let lease = fx.lease(); // timeout 5 s
        let name = format!("p2pc-{}", lease.lease_id);
        mark_t0();
        let (tx, _rx) = events();
        let report = run_lease(&d, &fx.owner, lease, tx, CancelHandle::new()).await;
        let f = finished(report);
        assert_eq!(
            (f.outcome, f.error.as_deref()),
            (Outcome::Error, Some(error_code::LOST_EXIT))
        );
        assert_eq!(kills(&engine), ["kill Term at 5s", "kill Kill at 15s"]);
        let rms = engine.calls().iter().filter(|c| **c == format!("rm {name}")).count();
        assert!(rms >= 2, "wait and cleanup both run rm -f: {:?}", engine.calls());
    });
}

#[test]
fn cancel_uses_the_same_sequence() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let engine = MockEngine::default();
        let d = fx.driver(engine.clone());
        let cancel = CancelHandle::new();
        let mut lease = fx.lease();
        lease.job.timeout_s = 3600;
        mark_t0();
        let mut job = prepare_and_start(&d, &fx, lease, cancel.clone()).await;
        let canceller = {
            let cancel = cancel.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                cancel.cancel();
            })
        };
        let f = d.wait(&mut job).await.unwrap();
        canceller.await.unwrap();
        assert_eq!((f.outcome, f.exit_code), (Outcome::Cancelled, None));
        let kills: Vec<String> = engine.calls().into_iter().filter(|c| c.starts_with("kill")).collect();
        assert_eq!(kills, ["kill Term at 2s", "kill Kill at 12s"]);
        // Cancelling again is harmless.
        d.cancel(&cancel);
        d.cleanup(job).await;
    });
}

#[test]
fn cancel_during_the_pull() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.pull_hangs = true);
        let d = fx.driver(engine.clone());
        let cancel = CancelHandle::new();
        cancel.cancel();
        let lease = fx.lease();
        let id = lease.lease_id;
        let (tx, _rx) = events();
        let r = run_lease(&d, &fx.owner, lease, tx, cancel).await;
        assert_eq!(finished(r).outcome, Outcome::Cancelled);
        d.drain_background().await;
        assert!(!fx.jobs_dir().join(id.to_string()).exists());
    });
}

/// A cancel that arrives while the registry's manifest is being read (before any pull) ends the lease at once: it
/// does not wait for the read, and it pulls and removes nothing.
#[test]
fn cancel_while_the_manifest_is_read() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.manifest_hangs = true);
        let reading = engine.manifest_started();
        let d = fx.driver(engine.clone());
        let cancel = CancelHandle::new();
        let lease = fx.lease();
        let id = lease.lease_id;
        let (tx, _rx) = events();
        // The cancel follows an event from the fake (the read has started, and never finishes by itself), not a
        // poll and not the clock: nothing here can spin, and nothing races the paused clock's auto-advance. A lease
        // that ends before the read (a refusal, say) fails the test at once instead of leaving it waiting.
        let lease_run = run_lease(&d, &fx.owner, lease, tx, cancel.clone());
        tokio::pin!(lease_run);
        tokio::select! {
            biased;
            r = &mut lease_run => panic!("the lease ended before its manifest was read: {r:?}"),
            started = reading => started.expect("the fake engine is gone"),
        }
        cancel.cancel();
        // Only the hung read is left, so the runtime goes idle and the paused clock reaches this timeout at once
        // if the cancel does not interrupt the read.
        let r = tokio::time::timeout(Duration::from_secs(5), lease_run)
            .await
            .expect("the cancel did not interrupt the manifest read");
        assert_eq!(finished(r).outcome, Outcome::Cancelled);
        let calls = engine.calls();
        assert!(!calls.iter().any(|c| c.starts_with("pull")), "{calls:?}");
        assert_eq!(rmi_calls(&engine), 0, "nothing was pulled, so nothing is removed");
        d.drain_background().await;
        assert!(!fx.jobs_dir().join(id.to_string()).exists());
    });
}

#[test]
fn disk_limit_kills_with_disk_limit() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        // disk_mb = 1: the writable layer grows to 2 MiB at the third measurement.
        let engine = MockEngine::with(|s| s.sizes = VecDeque::from([0, 1024, 2 * 1024 * 1024]));
        let d = fx.driver(engine.clone());
        let mut lease = fx.lease();
        lease.job.timeout_s = 3600;
        mark_t0();
        let mut job = prepare_and_start(&d, &fx, lease, CancelHandle::new()).await;
        let f = d.wait(&mut job).await.unwrap();
        assert_eq!(
            (f.outcome, f.error.as_deref()),
            (Outcome::Error, Some(error_code::DISK_LIMIT))
        );
        let kills: Vec<String> = engine.calls().into_iter().filter(|c| c.starts_with("kill")).collect();
        assert_eq!(kills, ["kill Kill at 6s"], "every 2 s; no grace for the disk limit");
        d.cleanup(job).await;
    });
}

fn kills(engine: &MockEngine) -> Vec<String> {
    engine.calls().into_iter().filter(|c| c.starts_with("kill")).collect()
}

/// More entries in `outputs/` than the measurement budget is over the limit, however small they are.
#[test]
fn disk_limit_counts_reaching_the_entry_budget_as_over() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let engine = MockEngine::default();
        let mut cfg = fx.cfg(Platform::Wsl2);
        cfg.disk_entry_budget = 5;
        let d = fx.driver_with(cfg, engine.clone());
        let mut lease = fx.lease();
        lease.job.timeout_s = 3600;
        mark_t0();
        let mut job = prepare_and_start(&d, &fx, lease, CancelHandle::new()).await;
        for i in 0..6 {
            fs::write(job.dir().outputs().join(i.to_string()), b"").unwrap();
        }
        let f = d.wait(&mut job).await.unwrap();
        assert_eq!(f.error.as_deref(), Some(error_code::DISK_LIMIT));
        assert_eq!(kills(&engine), ["kill Kill at 2s"]);
        d.cleanup(job).await;
    });
}

/// A measurement that fails three times in a row is over the limit, never "0 bytes".
#[test]
fn disk_limit_counts_three_failed_measurements_as_over() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.inspect_fails = true);
        let d = fx.driver(engine.clone());
        let mut lease = fx.lease();
        lease.job.timeout_s = 3600;
        mark_t0();
        let mut job = prepare_and_start(&d, &fx, lease, CancelHandle::new()).await;
        let f = d.wait(&mut job).await.unwrap();
        assert_eq!(f.error.as_deref(), Some(error_code::DISK_LIMIT));
        assert_eq!(kills(&engine), ["kill Kill at 6s"], "failures at 2, 4 and 6 s");
        d.cleanup(job).await;

        // A success in between resets the count.
        let engine = MockEngine::default();
        let d = fx.driver(engine.clone());
        let mut lease = fx.lease();
        lease.job.timeout_s = 9;
        mark_t0();
        let mut job = prepare_and_start(&d, &fx, lease, CancelHandle::new()).await;
        let flip = {
            let engine = engine.clone();
            let t0 = Instant::now();
            tokio::spawn(async move {
                // Fails at 2 and 4 s, succeeds at 6 s, fails at 8 s: never three in a row.
                for (at, fails) in [(1, true), (5, false), (7, true)] {
                    tokio::time::sleep_until(t0 + std::time::Duration::from_secs(at)).await;
                    engine.0.lock().unwrap().inspect_fails = fails;
                }
            })
        };
        let f = d.wait(&mut job).await.unwrap();
        flip.await.unwrap();
        assert_eq!(f.outcome, Outcome::TimedOut, "{f:?}");
        d.cleanup(job).await;
    });
}

/// The free space of the data disk, set by the test.
#[derive(Debug, Default)]
struct FakeSpace(Mutex<Option<disk::DiskSpace>>);

impl FakeSpace {
    fn set(&self, free_gib: Option<u64>) {
        *self.0.lock().unwrap() = free_gib.map(|g| disk::DiskSpace {
            free_bytes: g << 30,
            total_bytes: 100 << 30,
        });
    }
}

impl disk::FreeSpace for FakeSpace {
    fn space(&self, _: &Path) -> std::io::Result<disk::DiskSpace> {
        self.0
            .lock()
            .unwrap()
            .ok_or_else(|| std::io::Error::other("statvfs failed"))
    }
}

/// `prepare` does its file work (job dir, inputs, shim copy, env file) and its `statvfs` on the blocking pool, never
/// on the async runtime's thread: a slow disk must not stall the heartbeat that runs on the same runtime.
#[test]
fn prepare_does_its_file_work_off_the_runtime_thread() {
    guarded(Clock::Real, || async {
        /// Records which thread asked for the free space.
        #[derive(Debug, Default)]
        struct WhereSpace(Mutex<Vec<std::thread::ThreadId>>);
        impl disk::FreeSpace for WhereSpace {
            fn space(&self, _: &Path) -> std::io::Result<disk::DiskSpace> {
                self.0.lock().unwrap().push(std::thread::current().id());
                Ok(disk::DiskSpace {
                    free_bytes: 90 << 30,
                    total_bytes: 100 << 30,
                })
            }
        }
        let fx = Fx::new();
        let space = Arc::new(WhereSpace::default());
        let mut cfg = fx.cfg(Platform::Wsl2);
        cfg.free_space = space.clone();
        // The shim is a FIFO: copying it blocks until somebody writes to it. This current-thread runtime has only this
        // thread, so the copy can finish only if it runs somewhere else (the blocking pool) while this thread feeds it.
        let fifo = fx.data.path().join("shim.fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        cfg.shim_path = fifo.clone();
        // A watchdog, so that a regression is an assertion and not a hang: after 30 s of real time it writes to the
        // FIFO itself. The test's own feeder below runs at once when the copy is off-thread.
        let rescued = Arc::new(std::sync::atomic::AtomicBool::new(false));
        {
            let (fifo, rescued) = (fifo.clone(), rescued.clone());
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(30));
                rescued.store(true, std::sync::atomic::Ordering::SeqCst);
                if let Ok(mut f) = fs::OpenOptions::new().write(true).open(&fifo) {
                    let _ = std::io::Write::write_all(&mut f, b"x");
                }
            });
        }
        let d = fx.driver_with(cfg, MockEngine::default());
        let (tx, _rx) = events();
        let runtime_thread = std::thread::current().id();
        let feed = async {
            let fifo = fifo.clone();
            tokio::task::spawn_blocking(move || {
                let mut w = fs::OpenOptions::new().write(true).open(&fifo).unwrap();
                std::io::Write::write_all(&mut w, b"\x7fELF shim").unwrap();
            })
            .await
            .unwrap();
        };
        let (job, ()) = tokio::join!(d.prepare(&fx.owner, fx.lease(), tx, CancelHandle::new()), feed);
        let job = job.unwrap();
        assert!(
            !rescued.load(std::sync::atomic::Ordering::SeqCst),
            "prepare blocked the runtime thread"
        );
        let threads = space.0.lock().unwrap().clone();
        assert!(
            !threads.is_empty() && threads.iter().all(|t| *t != runtime_thread),
            "{threads:?}"
        );
        d.cleanup(job).await;
    });
}

/// §9 "Disk floor": below max(5 GiB, 5 %) new leases are refused, and running jobs are killed.
#[test]
fn the_disk_floor_refuses_leases_and_kills_jobs() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let space = Arc::new(FakeSpace::default());
        let mut cfg = fx.cfg(Platform::Wsl2);
        cfg.free_space = space.clone();
        let engine = MockEngine::default();
        let d = fx.driver_with(cfg, engine.clone());

        // 100 GiB disk: the floor is 5 GiB.
        for free in [Some(4), None] {
            space.set(free);
            assert_eq!(
                run(&d, &fx, fx.lease()).await.0,
                LeaseReport::Rejected(LeaseRejectReason::InsufficientCapacity),
                "{free:?}"
            );
        }
        assert!(
            engine.calls().is_empty() && fx.data_entries().is_empty(),
            "nothing was created"
        );

        space.set(Some(50));
        let mut lease = fx.lease();
        lease.job.timeout_s = 3600;
        mark_t0();
        let mut job = prepare_and_start(&d, &fx, lease, CancelHandle::new()).await;
        let drop_space = {
            let space = space.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                space.set(Some(1));
            })
        };
        let f = d.wait(&mut job).await.unwrap();
        drop_space.await.unwrap();
        assert_eq!(
            (f.outcome, f.error.as_deref()),
            (Outcome::Error, Some(error_code::DISK_FLOOR))
        );
        assert_eq!(kills(&engine), ["kill Kill at 4s"]);
        d.cleanup(job).await;
        // Space recovers: leases are taken again.
        space.set(Some(50));
        let engine2 = MockEngine::with(|s| s.exit_now = Some(0));
        let mut cfg = fx.cfg(Platform::Wsl2);
        cfg.free_space = space.clone();
        let d = fx.driver_with(cfg, engine2);
        assert_eq!(finished(run(&d, &fx, fx.lease()).await.0).outcome, Outcome::Exited);
    });
}

#[test]
fn disk_limit_counts_outputs_too() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.sizes = VecDeque::from([0]));
        let d = fx.driver(engine.clone());
        let mut lease = fx.lease();
        lease.job.timeout_s = 3600;
        mark_t0();
        let mut job = prepare_and_start(&d, &fx, lease, CancelHandle::new()).await;
        fs::write(job.dir().outputs().join("big"), vec![0u8; 1024 * 1024 + 1]).unwrap();
        let f = d.wait(&mut job).await.unwrap();
        assert_eq!(f.error.as_deref(), Some(error_code::DISK_LIMIT));
        assert_eq!(kills(&engine), ["kill Kill at 2s"]);
        d.cleanup(job).await;
    });
}

// ---------------------------------------------------------------------------------------------------------------
// Memory limit

async fn oom_case(oom_kill_in_cgroup: bool, podman_oom_killed: bool) -> Finished {
    let fx = Fx::new();
    let engine = MockEngine::with(|s| s.oom_killed = podman_oom_killed);
    let d = fx.driver(engine.clone());
    let mut job = prepare_and_start(&d, &fx, fx.lease(), CancelHandle::new()).await;
    if oom_kill_in_cgroup {
        // What the WSL2 test node showed: the lease cgroup counts the kill; Podman says nothing.
        let dir = fx.cg.path().join("p2pc").join(job.lease_id().to_string());
        fs::write(dir.join("memory.events"), "low 0\nhigh 0\nmax 9\noom 1\noom_kill 1\n").unwrap();
    }
    engine.exit(137);
    let f = d.wait(&mut job).await.unwrap();
    d.cleanup(job).await;
    f
}

#[test]
fn oom_from_the_lease_cgroup_with_oomkilled_false() {
    guarded(Clock::Real, || async {
        let f = oom_case(true, false).await;
        assert_eq!(
            (f.outcome, f.error.as_deref()),
            (Outcome::Error, Some(error_code::MEMORY_LIMIT))
        );
        assert_eq!(f.stats.oom_kill, 1);
    });
}

#[test]
fn oom_from_podman_oomkilled_true() {
    guarded(Clock::Real, || async {
        let f = oom_case(false, true).await;
        assert_eq!(
            (f.outcome, f.error.as_deref()),
            (Outcome::Error, Some(error_code::MEMORY_LIMIT))
        );
    });
}

#[test]
fn exit_137_alone_is_not_memory_limit() {
    guarded(Clock::Real, || async {
        let f = oom_case(false, false).await;
        assert_eq!((f.outcome, f.exit_code, f.error), (Outcome::Exited, Some(137), None));
    });
}

// ---------------------------------------------------------------------------------------------------------------
// Image cap, egress

#[test]
fn an_image_over_the_cap_is_refused_without_pulling_it() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        // The registry's manifest already says 30 GiB (the cap is 20 GiB).
        let engine = MockEngine::with(|s| s.manifest_size = 30 << 30);
        let d = fx.driver(engine.clone());
        let f = finished(run(&d, &fx, fx.lease()).await.0);
        assert_eq!(f.error.as_deref(), Some(error_code::IMAGE_TOO_LARGE));
        let calls = engine.calls();
        assert!(!calls.iter().any(|c| c.starts_with("pull")), "never pulled: {calls:?}");
        assert!(
            !calls.iter().any(|c| c.starts_with("rmi")),
            "nothing to remove: {calls:?}"
        );
        assert!(!calls.contains(&"create".to_string()));
    });
}

fn rmi_calls(engine: &MockEngine) -> usize {
    engine.calls().iter().filter(|c| c.starts_with("rmi")).count()
}

#[test]
fn an_unreadable_manifest_falls_back_to_the_size_after_the_pull() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| {
            s.manifest_unreadable = true;
            s.image_size = 30 << 30;
        });
        let d = fx.driver(engine.clone());
        let f = finished(run(&d, &fx, fx.lease()).await.0);
        assert_eq!(f.error.as_deref(), Some(error_code::IMAGE_TOO_LARGE));
        assert_eq!(
            rmi_calls(&engine),
            1,
            "what the pull brought in is removed: {:?}",
            engine.calls()
        );
        assert!(!engine.calls().contains(&"create".to_string()));

        // Within the cap, the job runs.
        let engine = MockEngine::with(|s| {
            s.manifest_unreadable = true;
            s.exit_now = Some(0);
        });
        let d = fx.driver(engine.clone());
        assert_eq!(finished(run(&d, &fx, fx.lease()).await.0).outcome, Outcome::Exited);
    });
}

#[test]
fn a_failed_pull_removes_what_it_left_but_never_a_present_image() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.fail_pull = true);
        let d = fx.driver(engine.clone());
        let f = finished(run(&d, &fx, fx.lease()).await.0);
        assert_eq!(f.error.as_deref(), Some(error_code::IMAGE_PULL_FAILED));
        assert_eq!(rmi_calls(&engine), 1);

        // The image was already in local storage (other jobs use it): never removed, refused or not.
        for (fail_pull, image_size) in [(true, 0), (false, 30 << 30)] {
            let engine = MockEngine::with(|s| {
                s.image_present = true;
                s.manifest_unreadable = true;
                s.fail_pull = fail_pull;
                s.image_size = image_size;
            });
            let d = fx.driver(engine.clone());
            // `latest` is pulled even when present (a tag other than `latest` would not be pulled at all).
            let f = finished(run(&d, &fx, fx.lease_of("docker.io/library/python:latest")).await.0);
            assert_eq!(f.outcome, Outcome::Error);
            assert_eq!(rmi_calls(&engine), 0, "{:?}", engine.calls());
        }
    });
}

// ---------------------------------------------------------------------------------------------------------------
// Images: pull only what is missing, share concurrent pulls (§9 "Images")

const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// A present image that is not `latest` is used as it is: no manifest read, no pull. The cap is checked on its local
/// size.
#[test]
fn a_present_tag_is_neither_read_from_the_registry_nor_pulled() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        for image in [
            "docker.io/library/python:3.12-slim",
            "python:3.12-slim",
            "ghcr.io/example/tool:v1",
        ] {
            let engine = MockEngine::with(|s| {
                s.image_present = true;
                s.image_size = 124 << 20;
                s.exit_now = Some(0);
            });
            let d = fx.driver(engine.clone());
            let f = finished(run(&d, &fx, fx.lease_of(image)).await.0);
            assert_eq!(f.outcome, Outcome::Exited, "{image}");
            let calls = engine.calls();
            assert_eq!(engine.count("manifest"), 0, "{image}: {calls:?}");
            assert_eq!(engine.count("pull"), 0, "{image}: {calls:?}");
            assert_eq!(engine.count("rmi"), 0, "{image}: {calls:?}");
            assert_eq!(
                calls[..3],
                ["image_exists", "image_size", "create"],
                "{image}: {calls:?}"
            );
        }
    });
}

/// A digest never changes: a present one is used with no registry request, even when it also has a tag.
#[test]
fn a_present_digest_makes_no_registry_request() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        for image in [
            format!("docker.io/library/python@{DIGEST}"),
            format!("docker.io/library/python:3.12-slim@{DIGEST}"),
            format!("docker.io/library/python:latest@{DIGEST}"),
        ] {
            let engine = MockEngine::with(|s| {
                s.image_present = true;
                s.exit_now = Some(0);
            });
            let d = fx.driver(engine.clone());
            let f = finished(run(&d, &fx, fx.lease_of(&image)).await.0);
            assert_eq!(f.outcome, Outcome::Exited, "{image}");
            assert_eq!(
                engine.count("manifest") + engine.count("pull"),
                0,
                "{image}: {:?}",
                engine.calls()
            );
        }
    });
}

/// `latest`, spelled out or implied, is pulled for every attempt, present or not (like Kubernetes' default).
#[test]
fn latest_is_read_and_pulled_even_when_present() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        for image in [
            "docker.io/library/python:latest",
            "docker.io/library/python",
            "python",
            "ghcr.io/example/tool",
        ] {
            let engine = MockEngine::with(|s| {
                s.image_present = true;
                s.exit_now = Some(0);
            });
            let d = fx.driver(engine.clone());
            let f = finished(run(&d, &fx, fx.lease_of(image)).await.0);
            assert_eq!(f.outcome, Outcome::Exited, "{image}");
            assert_eq!(
                engine.calls()[..4],
                ["image_exists", "manifest", &format!("pull {image}"), "image_size"],
                "{image}"
            );
        }
    });
}

/// An absent image is read and pulled, as it always was (a tag other than `latest` makes no difference).
#[test]
fn an_absent_image_is_read_and_pulled() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.exit_now = Some(0));
        let d = fx.driver(engine.clone());
        let image = "docker.io/library/python:3.12-slim";
        finished(run(&d, &fx, fx.lease_of(image)).await.0);
        assert_eq!(
            engine.calls()[..4],
            ["image_exists", "manifest", &format!("pull {image}"), "image_size"]
        );
        // The pull put it in the store: the next job on it makes no registry request.
        finished(run(&d, &fx, fx.lease_of(image)).await.0);
        assert_eq!(
            (engine.count("manifest"), engine.count("pull")),
            (1, 1),
            "{:?}",
            engine.calls()
        );
    });
}

/// The cap was lowered after the pull: the present image is over it, so the lease is refused with `image_too_large`
/// and the image stays (other jobs may use it).
#[test]
fn a_present_image_over_the_cap_is_refused_and_not_removed() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| {
            s.image_present = true;
            s.image_size = 3 << 20;
        });
        let mut cfg = fx.cfg(Platform::Wsl2);
        cfg.max_image_mb = 2;
        let d = fx.driver_with(cfg, engine.clone());
        let f = finished(run(&d, &fx, fx.lease()).await.0);
        assert_eq!(f.error.as_deref(), Some(error_code::IMAGE_TOO_LARGE));
        let calls = engine.calls();
        assert_eq!(calls[..2], ["image_exists", "image_size"], "{calls:?}");
        assert_eq!(engine.count("manifest") + engine.count("pull"), 0, "{calls:?}");
        assert_eq!(rmi_calls(&engine), 0, "{calls:?}");
        assert!(!calls.contains(&"create".to_string()));
        // Just under the cap, it runs.
        let engine = MockEngine::with(|s| {
            s.image_present = true;
            s.image_size = 2 << 20;
            s.exit_now = Some(0);
        });
        let mut cfg = fx.cfg(Platform::Wsl2);
        cfg.max_image_mb = 2;
        let d = fx.driver_with(cfg, engine.clone());
        assert_eq!(finished(run(&d, &fx, fx.lease()).await.0).outcome, Outcome::Exited);
    });
}

type TestDriver = PodmanDriver<MockEngine, FsCgroups>;
type TestJob = <TestDriver as Sandbox>::Job;

/// Gives a few turns to the tasks that are not blocked: it lets every lease run up to the point where it waits for
/// something (the gated pull, or the pull of another lease). No clock is involved.
async fn settle() {
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
}

/// Starts `n` leases on `image` at once and returns when each has reached its pull phase and run as far as it can.
async fn leases_at_the_pull(
    d: &Arc<TestDriver>,
    fx: &Fx,
    image: &str,
    n: usize,
) -> (
    Vec<tokio::task::JoinHandle<Result<TestJob, SandboxError>>>,
    Vec<mpsc::Receiver<SandboxEvent>>,
) {
    let (mut tasks, mut receivers) = (Vec::new(), Vec::new());
    for _ in 0..n {
        let (tx, rx) = events();
        let (d, owner, lease) = (Arc::clone(d), fx.owner, fx.lease_of(image));
        tasks.push(tokio::spawn(async move {
            d.prepare(&owner, lease, tx, CancelHandle::new()).await
        }));
        receivers.push(rx);
    }
    for rx in &mut receivers {
        assert_eq!(rx.recv().await, Some(SandboxEvent::Phase(Phase::Pulling)));
    }
    settle().await;
    (tasks, receivers)
}

/// Five leases for the same absent image: one pull, and all five go on to start.
#[test]
fn concurrent_leases_for_an_absent_image_share_one_pull() {
    guarded(Clock::Real, || async {
        for image in [
            "docker.io/library/python:3.12-slim",
            // `latest` is pulled for every attempt, but a lease that waited for a pull that worked has the image
            // as fresh as a pull of its own would make it.
            "docker.io/library/python:latest",
            "docker.io/library/python@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ] {
            let fx = Fx::new();
            let engine = MockEngine::with(|s| s.exit_now = Some(0));
            let gate = engine.gate_pulls();
            let d = Arc::new(fx.driver(engine.clone()));
            let (tasks, _events) = leases_at_the_pull(&d, &fx, image, 5).await;
            gate.add_permits(100);
            for task in tasks {
                let mut job = task.await.unwrap().unwrap_or_else(|e| panic!("{image}: {e:?}"));
                d.start(&mut job).await.unwrap();
                assert_eq!(d.wait(&mut job).await.unwrap().outcome, Outcome::Exited);
                d.cleanup(job).await;
            }
            assert_eq!(engine.count("pull"), 1, "{image}: {:?}", engine.calls());
            assert_eq!(engine.count("manifest"), 1, "{image}: {:?}", engine.calls());
            assert_eq!(engine.count("create"), 5, "{image}");
        }
    });
}

/// A pull that failed is not retried by every lease that waited for it: one of them tries again, in case the failure
/// was a blip, and the others take that result. N leases never mean N pulls one after the other.
#[test]
fn after_a_failed_pull_one_waiting_lease_retries_and_the_rest_take_its_result() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.fail_pull = true);
        let gate = engine.gate_pulls();
        let d = Arc::new(fx.driver(engine.clone()));
        let (tasks, _events) = leases_at_the_pull(&d, &fx, "docker.io/library/python:3.12-slim", 5).await;
        assert_eq!(engine.count("pull"), 1, "the others wait: {:?}", engine.calls());
        gate.add_permits(100);
        for task in tasks {
            let e = task.await.unwrap().unwrap_err();
            assert!(
                matches!(&e, SandboxError::Failed { code, .. } if *code == error_code::IMAGE_PULL_FAILED),
                "{e:?}"
            );
        }
        assert_eq!(
            engine.count("pull"),
            2,
            "the first pull, and one retry: {:?}",
            engine.calls()
        );
        assert!(d.shared.pulls.is_empty(), "the pull step is forgotten");
    });
}

/// A retry that works serves everyone who waited: the failure of the first pull is not passed on.
#[test]
fn a_retry_that_works_serves_the_other_waiters() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| {
            s.pulls_failing = 1;
            s.exit_now = Some(0);
        });
        let gate = engine.gate_pulls();
        let d = Arc::new(fx.driver(engine.clone()));
        let (tasks, _events) = leases_at_the_pull(&d, &fx, "docker.io/library/python:3.12-slim", 4).await;
        gate.add_permits(100);
        let (mut failed, mut served) = (0, 0);
        for task in tasks {
            match task.await.unwrap() {
                Ok(job) => {
                    served += 1;
                    d.cleanup(job).await;
                }
                Err(_) => failed += 1,
            }
        }
        // The first pull failed; the retry worked, and the three leases behind it use its image.
        assert_eq!((failed, served), (1, 3));
        assert_eq!(engine.count("pull"), 2, "{:?}", engine.calls());
    });
}

/// A hung registry costs one pull timeout, not one per waiting lease: the leases behind a pull that timed out take
/// its result at once (a retry would very likely hang for another full timeout).
#[test]
fn five_waiters_on_a_hung_pull_end_within_one_pull_timeout() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.pull_times_out = true);
        let d = Arc::new(fx.driver(engine.clone()));
        let started = Instant::now();
        // The leader and five waiters.
        let (tasks, _events) = leases_at_the_pull(&d, &fx, "docker.io/library/python:3.12-slim", 6).await;
        assert_eq!(engine.count("pull"), 1, "the others wait: {:?}", engine.calls());
        for task in tasks {
            let e = task.await.unwrap().unwrap_err();
            assert!(
                matches!(&e, SandboxError::Failed { code, detail }
                    if *code == error_code::IMAGE_PULL_FAILED && detail.contains("timed out")),
                "{e:?}"
            );
        }
        let took = started.elapsed();
        assert!(
            took >= PULL_TIMEOUT && took < PULL_TIMEOUT + Duration::from_secs(60),
            "one pull timeout, not six: {took:?}"
        );
        assert_eq!(engine.count("pull"), 1, "{:?}", engine.calls());
        assert!(d.shared.pulls.is_empty());
    });
}

/// Whether a pull timed out is a fact about how it ended, not about its text: an error that Podman or the registry
/// words as "timed out after" is an ordinary failure, so one waiting lease still retries it.
#[test]
fn error_text_that_says_timed_out_does_not_make_a_failure_final() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| {
            s.fail_pull = true;
            s.pull_error =
                Some("podman pull exited with 125: Error: registry.example.invalid: timed out after 5 s".into());
        });
        let gate = engine.gate_pulls();
        let d = Arc::new(fx.driver(engine.clone()));
        let (tasks, _events) = leases_at_the_pull(&d, &fx, "docker.io/library/python:3.12-slim", 4).await;
        gate.add_permits(100);
        for task in tasks {
            assert!(task.await.unwrap().is_err());
        }
        assert_eq!(
            engine.count("pull"),
            2,
            "the first pull, and one retry: {:?}",
            engine.calls()
        );
    });
}

/// A pulled image that is over the cap is removed, and the leases that waited for that pull take the refusal: they do
/// not pull the same large image again.
#[test]
fn waiters_take_an_image_too_large_refusal_without_pulling_again() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| {
            s.manifest_unreadable = true;
            s.image_size = 30 << 30;
        });
        let gate = engine.gate_pulls();
        let d = Arc::new(fx.driver(engine.clone()));
        let (tasks, _events) = leases_at_the_pull(&d, &fx, "docker.io/library/python:3.12-slim", 4).await;
        gate.add_permits(100);
        for task in tasks {
            let e = task.await.unwrap().unwrap_err();
            assert!(
                matches!(&e, SandboxError::Failed { code, .. } if *code == error_code::IMAGE_TOO_LARGE),
                "{e:?}"
            );
        }
        assert_eq!(engine.count("pull"), 1, "{:?}", engine.calls());
    });
}

/// The store cannot be asked: the full path runs (manifest, pull, size check) even for a tag, and, when in doubt,
/// the image counts as present, so a failed or refused pull never removes it.
#[test]
fn when_image_exists_fails_the_full_path_runs_and_nothing_is_removed() {
    guarded(Clock::Real, || async {
        for (fail_pull, image_size) in [(true, 0), (false, 30 << 30)] {
            let fx = Fx::new();
            let engine = MockEngine::with(|s| {
                s.image_exists_fails = true;
                s.fail_pull = fail_pull;
                s.image_size = image_size;
            });
            let d = fx.driver(engine.clone());
            let f = finished(run(&d, &fx, fx.lease_of("docker.io/library/python:3.12-slim")).await.0);
            assert_eq!(f.outcome, Outcome::Error, "{fail_pull}");
            assert_eq!(engine.count("manifest"), 1, "{:?}", engine.calls());
            assert_eq!(engine.count("pull"), 1, "{:?}", engine.calls());
            assert_eq!(rmi_calls(&engine), 0, "{:?}", engine.calls());
        }
    });
}

/// A present image whose size cannot be read is not trusted: the full path runs, and the image is not removed when
/// that fails.
#[test]
fn when_image_size_fails_on_a_present_image_the_full_path_runs() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| {
            s.image_present = true;
            s.image_size_fails = true;
        });
        let d = fx.driver(engine.clone());
        let f = finished(run(&d, &fx, fx.lease_of("docker.io/library/python:3.12-slim")).await.0);
        assert_eq!(f.outcome, Outcome::Error);
        assert_eq!(engine.count("manifest"), 1, "{:?}", engine.calls());
        assert_eq!(engine.count("pull"), 1, "{:?}", engine.calls());
        assert_eq!(rmi_calls(&engine), 0, "it was there before: {:?}", engine.calls());
    });
}

/// A cancel ends a lease that waits for another lease's pull at once, and it starts no pull of its own.
#[test]
fn a_cancel_ends_a_lease_waiting_for_a_pull() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.pull_hangs = true);
        let d = Arc::new(fx.driver(engine.clone()));
        let (first, _events) = leases_at_the_pull(&d, &fx, "docker.io/library/python:3.12-slim", 1).await;
        assert_eq!(engine.count("pull"), 1);

        let cancel = CancelHandle::new();
        let (tx, mut rx) = events();
        let waiting = {
            let (d, owner, lease, cancel) = (Arc::clone(&d), fx.owner, fx.lease(), cancel.clone());
            tokio::spawn(async move { run_lease(&*d, &owner, lease, tx, cancel).await })
        };
        assert_eq!(rx.recv().await, Some(SandboxEvent::Phase(Phase::Pulling)));
        settle().await;
        cancel.cancel();
        let r = tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("the cancel did not end the waiting lease")
            .unwrap();
        assert_eq!(finished(r).outcome, Outcome::Cancelled);
        assert_eq!(engine.count("pull"), 1, "{:?}", engine.calls());
        assert_eq!(rmi_calls(&engine), 0);
        // The map and the lease that is pulling hold the entry; the cancelled waiter has let go of it.
        assert_eq!(d.shared.pulls.holders(), [2]);
        for task in first {
            task.abort();
            let _ = task.await;
        }
        assert!(d.shared.pulls.is_empty(), "the pull step is forgotten");
    });
}

#[derive(Clone, Default)]
struct FakeEgress(Arc<Mutex<Vec<EgressRequest>>>);

impl Egress for FakeEgress {
    type Session = ();
    fn start(&self, request: &EgressRequest) -> Result<(), String> {
        // The proxy creates its socket in p2pc/ (a plain file stands in for it here).
        fs::write(&request.socket_path, b"").map_err(|e| e.to_string())?;
        self.0.lock().unwrap().push(request.clone());
        Ok(())
    }
}

#[test]
fn egress_gets_the_socket_dir_and_the_public_addrs() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.exit_now = Some(0));
        let mut cfg = fx.cfg(Platform::Wsl2);
        let (addrs_tx, addrs_rx) = tokio::sync::watch::channel(vec!["198.51.100.7".parse().unwrap()]);
        cfg.public_addrs = addrs_rx;
        let (ready_tx, ready_rx) = tokio::sync::watch::channel(p2pc_net::EgressGate::Open);
        cfg.egress_ready = ready_rx;
        let egress = FakeEgress::default();
        let d = PodmanDriver::new(cfg, engine.clone(), FsCgroups::new(fx.cg.path()), egress.clone());
        let mut lease = fx.lease();
        lease.job.egress.allow = vec!["pypi.org".into()];
        let (tx, _rx) = events();
        let job = d.prepare(&fx.owner, lease, tx, CancelHandle::new()).await.unwrap();
        let requests = egress.0.lock().unwrap().clone();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].socket_path, job.dir().root().join("p2pc/egress.sock"));
        assert_eq!(requests[0].allow, ["pypi.org"]);
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        assert_eq!(*requests[0].public_addrs.borrow(), [ip("198.51.100.7")]);
        // A live source: a later observation reaches the running proxy.
        addrs_tx.send_replace(vec![ip("203.0.113.9")]);
        assert_eq!(*requests[0].public_addrs.borrow(), [ip("203.0.113.9")]);
        // The gate's readiness is live too, apart from the addresses.
        assert!(requests[0].egress_ready.borrow().is_open());
        ready_tx.send_replace(p2pc_net::EgressGate::Closed);
        assert!(!requests[0].egress_ready.borrow().is_open());
        assert_eq!(*requests[0].public_addrs.borrow(), [ip("203.0.113.9")]);
        // Still no network: the socket directory is the only way out.
        let argv = engine.0.lock().unwrap().create_argv.clone().unwrap();
        assert!(argv.contains(&"--network=none".to_string()));
        assert!(argv.iter().any(|a| a.ends_with("/p2pc:/.p2pc:ro,U")));
        d.cleanup(job).await;

        // Without a proxy, a job that asks for egress fails closed.
        let d = fx.driver(MockEngine::default());
        let mut lease = fx.lease();
        lease.job.egress.allow = vec!["pypi.org".into()];
        let f = finished(run(&d, &fx, lease).await.0);
        assert_eq!(f.error.as_deref(), Some(error_code::EGRESS_UNAVAILABLE));
    });
}

/// An egress provider whose proxy cannot start.
struct BrokenEgress(&'static str);

impl Egress for BrokenEgress {
    type Session = ();
    fn start(&self, _: &EgressRequest) -> Result<(), String> {
        Err(self.0.to_string())
    }
}

/// T10n: the short code goes to the server; the cause stays in the error, for the agent's log.
#[test]
fn a_proxy_that_cannot_start_says_why() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let cause = "bind /var/lib/p2pc/jobs/x/egress.sock: path must be shorter than SUN_LEN";
        let d = PodmanDriver::new(
            fx.cfg(Platform::Wsl2),
            MockEngine::default(),
            FsCgroups::new(fx.cg.path()),
            BrokenEgress(cause),
        );
        let mut lease = fx.lease();
        lease.job.egress.allow = vec!["pypi.org".into()];
        let dir = fx.jobs_dir().join(lease.lease_id.to_string());
        let (tx, _rx) = events();
        let err = d.prepare(&fx.owner, lease, tx, CancelHandle::new()).await.unwrap_err();
        let SandboxError::Failed { code, detail } = err else {
            panic!("{err:?}")
        };
        assert_eq!(code, error_code::EGRESS_UNAVAILABLE);
        assert_eq!(detail, format!("egress proxy could not start: {cause}"));
        // The job directory goes with the failed attempt.
        d.drain_background().await;
        assert!(!dir.exists());
    });
}

/// T10n review: `run_lease` (the helper the smoke test and the tests use) logs the cause at `warn` too, and still
/// reports only the short code. The capture is the binary's one global subscriber (`test_logs`), read by lease id.
#[test]
fn run_lease_logs_why_a_proxy_could_not_start() {
    crate::test_logs::install();
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let cause = "bind /var/lib/p2pc/jobs/x/egress.sock: path must be shorter than SUN_LEN";
        let d = PodmanDriver::new(
            fx.cfg(Platform::Wsl2),
            MockEngine::default(),
            FsCgroups::new(fx.cg.path()),
            BrokenEgress(cause),
        );
        let mut lease = fx.lease();
        lease.job.egress.allow = vec!["pypi.org".into()];
        let lease_id = lease.lease_id;
        let (tx, _rx) = events();
        let report = run_lease(&d, &fx.owner, lease, tx, CancelHandle::new()).await;
        // The wire still carries only the code.
        assert_eq!(finished(report).error.as_deref(), Some(error_code::EGRESS_UNAVAILABLE));
        let lines = crate::test_logs::warnings(&lease_id);
        let line = lines
            .iter()
            .find(|l| l.contains("egress proxy could not start"))
            .unwrap_or_else(|| panic!("the cause is not logged: {lines:?}"));
        assert!(line.starts_with("WARN"), "{line}");
        assert!(line.contains("path must be shorter than SUN_LEN"), "{line}");
        assert!(line.contains(error_code::EGRESS_UNAVAILABLE), "{line}");
        d.drain_background().await;
    });
}

// ---------------------------------------------------------------------------------------------------------------
// Orphan sweep and smoke

#[test]
fn the_orphan_sweep_removes_only_unclaimed_leases() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let active = LeaseId::generate();
        let stale = LeaseId::generate();
        let engine = MockEngine::with(|s| {
            s.containers = vec![
                LeaseContainer {
                    name: format!("p2pc-{active}"),
                    lease: active.to_string(),
                },
                LeaseContainer {
                    name: format!("p2pc-{stale}"),
                    lease: stale.to_string(),
                },
                LeaseContainer {
                    name: "not-ours".into(),
                    lease: stale.to_string(),
                },
            ];
        });
        let d = fx.driver(engine.clone());
        for id in [active, stale] {
            fs::create_dir_all(fx.jobs_dir().join(id.to_string()).join("outputs")).unwrap();
            fs::create_dir_all(fx.cg.path().join("p2pc").join(id.to_string())).unwrap();
        }
        fs::create_dir_all(fx.jobs_dir().join("not-a-lease")).unwrap();
        let report = d.sweep_orphans(&HashSet::from([active])).await;
        assert_eq!(report.containers, [format!("p2pc-{stale}")]);
        assert_eq!(report.job_dirs, [stale.to_string()]);
        assert_eq!(report.cgroups, [stale.to_string()]);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert!(fx.jobs_dir().join(active.to_string()).exists());
        assert!(fx.jobs_dir().join("not-a-lease").exists());
        assert!(fx.cg.path().join("p2pc").join(active.to_string()).exists());
        assert!(!engine.calls().contains(&"rm not-ours".to_string()));
    });
}

#[test]
fn smoke_runs_true_with_the_fixed_argv() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.exit_now = Some(0));
        let d = fx.driver(engine.clone());
        assert_eq!(d.smoke().await, SmokeResult { ok: true, detail: None });
        let argv = engine.0.lock().unwrap().create_argv.clone().unwrap();
        assert!(argv.contains(&"--network=none".to_string()));
        assert!(argv.ends_with(&["--".into(), DEFAULT_SMOKE_IMAGE.into(), "--".into(), "true".into()]));
        assert!(fx.data_entries().iter().all(|p| p == &fx.jobs_dir()), "cleaned up");

        let d = fx.driver(MockEngine::with(|s| s.exit_now = Some(125)));
        let failed = d.smoke().await;
        assert_eq!(
            failed,
            SmokeResult {
                ok: false,
                detail: Some("exit 125".into())
            }
        );

        // Once per boot: the marker answers until it is removed (a reboot clears /run).
        let marker = fx.data.path().join("run/smoke.json");
        assert_eq!(smoke_once_per_boot(&d, &marker).await, failed);
        let ok = fx.driver(MockEngine::with(|s| s.exit_now = Some(0)));
        assert_eq!(smoke_once_per_boot(&ok, &marker).await, failed, "cached");
        fs::remove_file(&marker).unwrap();
        assert!(smoke_once_per_boot(&ok, &marker).await.ok);

        let mut inv: p2pc_proto::api::Inventory = serde_json::from_value(serde_json::json!({
            "hostname": "node.example.invalid", "platform": "wsl2", "cpu": {"model": "x", "cores": 4},
            "memory_mb": 1024, "os": "Ubuntu 24.04", "arch": "x86_64", "gpu_status": {"status": "not_found"},
            "wsl2": {"distro_version": "1", "podman_version": "4.9.3", "cdi_present": false, "cdi_stale": false},
            "offered": {"cpu": 1.0, "memory_mb": 512, "gpu": 0}, "agent_version": "0.1.0"
        }))
        .unwrap();
        apply_smoke(&mut inv, SmokeResult { ok: true, detail: None });
        assert_eq!(inv.wsl2.unwrap().smoke, Some(SmokeResult { ok: true, detail: None }));
    });
}

// ---------------------------------------------------------------------------------------------------------------
// Services (H2 §7.2, §11.4): wall-clock limit up to 30 days, health checks, usage samples, uncapped logs

use crate::sandbox::health::{HealthCheck, HealthProbe, ProbeTarget};
use crate::sandbox::{HealthChange, UsageSample};
use p2pc_proto::protocol::HealthState;

/// How one health check answers.
#[derive(Debug, Clone, Copy)]
enum Probe {
    Pass,
    Fail,
    /// Never answers: the driver's `timeout_s` fails it.
    Hang,
}

/// A scripted health probe: the answers in order, then `then` for every later check. Records when each check ran
/// (seconds since [`mark_t0`]) and what it was for.
#[derive(Debug)]
struct FakeProbe {
    answers: Mutex<VecDeque<Probe>>,
    then: Probe,
    calls: Mutex<Vec<(u64, ProbeTarget, HealthCheck)>>,
}

impl FakeProbe {
    fn new(answers: impl IntoIterator<Item = Probe>, then: Probe) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.into_iter().collect()),
            then,
            calls: Mutex::new(Vec::new()),
        })
    }

    fn times(&self) -> Vec<u64> {
        self.calls.lock().unwrap().iter().map(|(t, _, _)| *t).collect()
    }
}

impl HealthProbe for FakeProbe {
    fn check<'a>(
        &'a self,
        target: &'a ProbeTarget,
        check: &'a HealthCheck,
    ) -> crate::connection::BoxFuture<'a, Result<(), String>> {
        self.calls
            .lock()
            .unwrap()
            .push((now_s(), target.clone(), check.clone()));
        let answer = self.answers.lock().unwrap().pop_front().unwrap_or(self.then);
        Box::pin(async move {
            match answer {
                Probe::Pass => Ok(()),
                Probe::Fail => Err("HTTP/1.1 503 Service Unavailable".into()),
                Probe::Hang => std::future::pending().await,
            }
        })
    }
}

impl Fx {
    fn service_cfg(&self, probe: Arc<FakeProbe>) -> DriverConfig {
        let mut cfg = self.cfg(Platform::Wsl2);
        cfg.health_probe = Some(probe);
        cfg
    }

    fn service_driver(&self, probe: Arc<FakeProbe>, engine: MockEngine) -> PodmanDriver<MockEngine, FsCgroups> {
        self.driver_with(self.service_cfg(probe), engine)
    }
}

/// A service lease: the private chat's shape (one port, an HTTP check), with `health` as given.
fn service_lease(fx: &Fx, health: Option<serde_json::Value>, timeout_s: u32) -> LeaseContext {
    let mut service = serde_json::json!({"ports": [{"port": 11434, "name": "api"}]});
    if let Some(h) = health {
        service["health"] = h;
    }
    let mut lease = fx.lease();
    lease.job.kind = p2pc_proto::api::JobKind::Service;
    lease.job.service = Some(serde_json::from_value(service).unwrap());
    lease.job.timeout_s = timeout_s;
    lease
}

fn http_health(interval_s: u32, timeout_s: u32, start_period_s: u32, failure_threshold: u32) -> serde_json::Value {
    serde_json::json!({"http_get": "/api/version", "port": 11434, "interval_s": interval_s,
                       "timeout_s": timeout_s, "start_period_s": start_period_s,
                       "failure_threshold": failure_threshold})
}

async fn start_collecting(
    d: &PodmanDriver<MockEngine, FsCgroups>,
    fx: &Fx,
    lease: LeaseContext,
    cancel: CancelHandle,
) -> (PodmanJob<MockEngine, FsCgroups, ()>, mpsc::Receiver<SandboxEvent>) {
    let (tx, rx) = events();
    let mut job = d.prepare(&fx.owner, lease, tx, cancel).await.unwrap();
    d.start(&mut job).await.unwrap();
    (job, rx)
}

/// The health and usage events, in order.
fn service_events(rx: &mut mpsc::Receiver<SandboxEvent>) -> (Vec<HealthChange>, Vec<UsageSample>) {
    let (mut health, mut usage) = (Vec::new(), Vec::new());
    while let Ok(e) = rx.try_recv() {
        match e {
            SandboxEvent::Health(h) => health.push(h),
            SandboxEvent::Usage(u) => usage.push(u),
            _ => {}
        }
    }
    (health, usage)
}

fn states(health: &[HealthChange]) -> Vec<HealthState> {
    health.iter().map(|h| h.state).collect()
}

/// Ends the job at `at_s` of paused time, as if the service exited with `code`.
fn exit_at(engine: &MockEngine, at_s: u64, code: i32) -> tokio::task::JoinHandle<()> {
    let engine = engine.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(at_s)).await;
        engine.exit(code);
    })
}

/// A node without a health probe (no ingress bridge yet) refuses a service as an invalid job, before anything
/// exists: it could never tell whether the service is up (H1 "must understand", H2 §6.1).
#[test]
fn a_service_is_refused_without_a_health_probe() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.exit_now = Some(0));
        let d = fx.driver(engine.clone());
        assert_eq!(
            run(&d, &fx, service_lease(&fx, None, 3600)).await.0,
            LeaseReport::Rejected(LeaseRejectReason::InvalidJob)
        );
        assert!(engine.calls().is_empty());
        assert!(fx.data_entries().is_empty());
    });
}

/// With a probe, the service rules of H2 §7.1 hold on the node too: 60 s to 30 days, never more.
#[test]
fn a_service_timeout_is_checked_against_the_service_range() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        for timeout_s in [59, 2_592_001] {
            let engine = MockEngine::with(|s| s.exit_now = Some(0));
            let d = fx.service_driver(FakeProbe::new([], Probe::Pass), engine.clone());
            assert_eq!(
                run(&d, &fx, service_lease(&fx, None, timeout_s)).await.0,
                LeaseReport::Rejected(LeaseRejectReason::InvalidJob),
                "{timeout_s}"
            );
            assert!(engine.calls().is_empty());
        }
        // A batch job keeps H1's 24 h, also on a node that runs services.
        let d = fx.service_driver(FakeProbe::new([], Probe::Pass), MockEngine::default());
        let mut lease = fx.lease();
        lease.job.timeout_s = 86_401;
        assert_eq!(
            run(&d, &fx, lease).await.0,
            LeaseReport::Rejected(LeaseRejectReason::InvalidJob)
        );
    });
}

/// SI-H2-10, golden argv: a service is the same sandbox as a batch job. Its `podman create` argv has every fixed
/// argument of H1 §9 (`--network=none` included) and nothing more.
#[test]
fn a_service_gets_the_same_fixed_argv_as_a_batch_job() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let argv_of = |engine: &MockEngine, id: &LeaseId| -> Vec<String> {
            let argv = engine.0.lock().unwrap().create_argv.clone().unwrap();
            argv.iter().map(|a| a.replace(&id.to_string(), "<lease>")).collect()
        };
        let engine = MockEngine::with(|s| s.exit_now = Some(0));
        let batch = fx.lease();
        let batch_id = batch.lease_id;
        finished(run(&fx.driver(engine.clone()), &fx, batch).await.0);
        let batch_argv = argv_of(&engine, &batch_id);

        let engine = MockEngine::with(|s| s.exit_now = Some(0));
        let service = service_lease(&fx, None, 600);
        let service_id = service.lease_id;
        let d = fx.service_driver(FakeProbe::new([], Probe::Pass), engine.clone());
        finished(run(&d, &fx, service).await.0);
        let service_argv = argv_of(&engine, &service_id);
        assert_eq!(service_argv, batch_argv);
        assert!(service_argv.contains(&"--network=none".to_string()));
        assert!(service_argv.contains(&"--cap-drop=all".to_string()));
    });
}

/// `starting` from the start, `healthy` at the first passing check; failures in the start period do not count. The
/// service then runs until it exits by itself, which is its outcome.
#[test]
fn a_service_starts_becomes_healthy_and_ends_with_its_own_exit() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let engine = MockEngine::default();
        let probe = FakeProbe::new([Probe::Fail, Probe::Fail], Probe::Pass);
        let d = fx.service_driver(Arc::clone(&probe), engine.clone());
        let lease = service_lease(&fx, Some(http_health(10, 3, 300, 3)), 3600);
        let id = lease.lease_id;
        mark_t0();
        let (mut job, mut rx) = start_collecting(&d, &fx, lease, CancelHandle::new()).await;
        let exit = exit_at(&engine, 95, 0);
        let f = d.wait(&mut job).await.unwrap();
        exit.await.unwrap();
        assert_eq!((f.outcome, f.exit_code, f.error), (Outcome::Exited, Some(0), None));
        assert!(kills(&engine).is_empty(), "never stopped: {:?}", engine.calls());
        let (health, _) = service_events(&mut rx);
        assert_eq!(states(&health), [HealthState::Starting, HealthState::Healthy]);
        assert_eq!(health[1].detail, None);
        // One check every interval from the start, through the lease's own bridge.
        assert_eq!(probe.times(), [10, 20, 30, 40, 50, 60, 70, 80, 90]);
        let (_, target, check) = probe.calls.lock().unwrap()[0].clone();
        assert_eq!(
            target,
            ProbeTarget {
                lease_id: id,
                job_dir: fx.jobs_dir().join(id.to_string())
            }
        );
        assert_eq!(
            check,
            HealthCheck::Http {
                port: 11434,
                path: "/api/version".into()
            }
        );
        d.cleanup(job).await;
    });
}

/// Still `starting` when the start period ends: one more check at once, and when it fails the agent stops the
/// service with the H1 sequence (SIGTERM, grace, SIGKILL) and reports `health_check_failed`.
#[test]
fn a_service_still_starting_after_its_start_period_is_stopped() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let engine = MockEngine::default(); // ignores SIGTERM
        let probe = FakeProbe::new([], Probe::Fail);
        let d = fx.service_driver(Arc::clone(&probe), engine.clone());
        mark_t0();
        let lease = service_lease(&fx, Some(http_health(10, 3, 25, 3)), 3600);
        let (mut job, mut rx) = start_collecting(&d, &fx, lease, CancelHandle::new()).await;
        let f = d.wait(&mut job).await.unwrap();
        assert_eq!(
            (f.outcome, f.exit_code, f.error.as_deref()),
            (Outcome::Error, None, Some(error_code::HEALTH_CHECK_FAILED))
        );
        assert_eq!(probe.times(), [10, 20, 25], "the last one when the start period ended");
        assert_eq!(kills(&engine), ["kill Term at 25s", "kill Kill at 35s"]);
        let (health, _) = service_events(&mut rx);
        assert_eq!(states(&health), [HealthState::Starting], "it never became healthy");
        d.cleanup(job).await;
    });
}

/// `failure_threshold` consecutive failed checks after `healthy`: `unhealthy` is reported, then the service is
/// stopped (`health_check_failed`). A service that obeys SIGTERM stops there.
#[test]
fn an_unhealthy_service_is_stopped() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.on_term = Some(143));
        let probe = FakeProbe::new([Probe::Pass, Probe::Fail, Probe::Pass], Probe::Fail);
        let d = fx.service_driver(Arc::clone(&probe), engine.clone());
        mark_t0();
        let lease = service_lease(&fx, Some(http_health(10, 3, 300, 3)), 3600);
        let (mut job, mut rx) = start_collecting(&d, &fx, lease, CancelHandle::new()).await;
        let f = d.wait(&mut job).await.unwrap();
        assert_eq!(
            (f.outcome, f.error.as_deref()),
            (Outcome::Error, Some(error_code::HEALTH_CHECK_FAILED))
        );
        // Healthy at 10, a failure at 20, a pass at 30 resets the count, then 40, 50 and 60 fail.
        assert_eq!(probe.times(), [10, 20, 30, 40, 50, 60]);
        assert_eq!(kills(&engine), ["kill Term at 60s"]);
        let (health, _) = service_events(&mut rx);
        assert_eq!(
            states(&health),
            [HealthState::Starting, HealthState::Healthy, HealthState::Unhealthy]
        );
        let detail = health[2].detail.as_deref().unwrap();
        assert!(
            detail.contains("3 consecutive checks failed") && detail.contains("503"),
            "{detail}"
        );
        d.cleanup(job).await;
    });
}

/// A check that does not answer fails after its `timeout_s`; with a start period of 0 the first check comes at
/// once, and it decides.
#[test]
fn a_check_that_hangs_fails_at_its_timeout() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.on_term = Some(143));
        let probe = FakeProbe::new([], Probe::Hang);
        let d = fx.service_driver(Arc::clone(&probe), engine.clone());
        mark_t0();
        let lease = service_lease(&fx, Some(http_health(10, 3, 0, 3)), 3600);
        let (mut job, _rx) = start_collecting(&d, &fx, lease, CancelHandle::new()).await;
        let f = d.wait(&mut job).await.unwrap();
        assert_eq!(f.error.as_deref(), Some(error_code::HEALTH_CHECK_FAILED));
        assert_eq!(probe.times(), [0]);
        assert_eq!(kills(&engine), ["kill Term at 3s"]);
        d.cleanup(job).await;
    });
}

/// Without a `health` block the service is healthy at its first successful connection to its first port, then not
/// checked again and never stopped for its health: here it runs to its wall-clock limit (H1's enforcement), well past
/// its start period.
#[test]
fn a_service_without_a_health_block_is_healthy_at_its_first_connection() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let engine = MockEngine::default();
        let probe = FakeProbe::new([Probe::Fail, Probe::Fail], Probe::Pass);
        let d = fx.service_driver(Arc::clone(&probe), engine.clone());
        mark_t0();
        let lease = service_lease(&fx, None, 600);
        let (mut job, mut rx) = start_collecting(&d, &fx, lease, CancelHandle::new()).await;
        let f = d.wait(&mut job).await.unwrap();
        assert_eq!((f.outcome, f.error), (Outcome::TimedOut, None));
        assert_eq!(probe.times(), [10, 20, 30]);
        assert_eq!(probe.calls.lock().unwrap()[0].2, HealthCheck::Tcp { port: 11434 });
        assert_eq!(kills(&engine), ["kill Term at 600s", "kill Kill at 610s"]);
        let (health, _) = service_events(&mut rx);
        assert_eq!(states(&health), [HealthState::Starting, HealthState::Healthy]);
        d.cleanup(job).await;
    });
}

/// H2 §7.2: a service without a `health` block is `starting` for at most the default start period (300 s, §7.1).
/// One whose first port never takes a connection is stopped then with `health_check_failed`; it no longer stays
/// `starting` until its `timeout_s`, which the hub's idle timeout (counted from the first `healthy`) never ends.
#[test]
fn a_service_without_a_health_block_that_never_connects_is_stopped_after_the_start_period() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let engine = MockEngine::default(); // ignores SIGTERM
        let probe = FakeProbe::new([], Probe::Fail);
        let d = fx.service_driver(Arc::clone(&probe), engine.clone());
        mark_t0();
        let lease = service_lease(&fx, None, 3600);
        let (mut job, mut rx) = start_collecting(&d, &fx, lease, CancelHandle::new()).await;
        let f = d.wait(&mut job).await.unwrap();
        assert_eq!(
            (f.outcome, f.exit_code, f.error.as_deref()),
            (Outcome::Error, None, Some(error_code::HEALTH_CHECK_FAILED))
        );
        let times = probe.times();
        assert_eq!(times.len(), 30, "one check every 10 s up to 300 s: {times:?}");
        assert_eq!(times.last(), Some(&300));
        assert_eq!(kills(&engine), ["kill Term at 300s", "kill Kill at 310s"]);
        let (health, _) = service_events(&mut rx);
        assert_eq!(states(&health), [HealthState::Starting], "it never became healthy");
        d.cleanup(job).await;
    });
}

/// A cancel while a check is in flight is a cancel (H1 sequence), not a health failure.
#[test]
fn a_cancelled_service_is_cancelled() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let engine = MockEngine::with(|s| s.on_term = Some(143));
        let probe = FakeProbe::new([], Probe::Hang);
        let d = fx.service_driver(Arc::clone(&probe), engine.clone());
        let cancel = CancelHandle::new();
        mark_t0();
        let lease = service_lease(&fx, Some(http_health(10, 60, 300, 3)), 3600);
        let (mut job, _rx) = start_collecting(&d, &fx, lease, cancel.clone()).await;
        let canceller = {
            let cancel = cancel.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(15)).await;
                cancel.cancel();
            })
        };
        let f = d.wait(&mut job).await.unwrap();
        canceller.await.unwrap();
        assert_eq!((f.outcome, f.error), (Outcome::Cancelled, None));
        assert_eq!(kills(&engine), ["kill Term at 15s"]);
        d.cleanup(job).await;
    });
}

/// H2 §11.4: a service keeps H1's wall-clock enforcement with its 30-day maximum. At exactly 30 days the agent
/// stops it (SIGTERM, grace, SIGKILL) and the attempt is `timed_out`.
#[test]
fn a_service_runs_up_to_its_30_day_limit_and_no_longer() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let engine = MockEngine::default();
        let mut cfg = fx.service_cfg(FakeProbe::new([], Probe::Pass));
        // Measure the disk and sample the usage about once a day, so 30 days of paused time pass in few steps (the
        // extra second keeps the last sample off the limit's instant).
        cfg.disk_check_interval = Duration::from_secs(86_400);
        cfg.usage_interval = Duration::from_secs(86_401);
        let d = fx.driver_with(cfg, engine.clone());
        mark_t0();
        let lease = service_lease(&fx, None, 2_592_000);
        let (mut job, mut rx) = start_collecting(&d, &fx, lease, CancelHandle::new()).await;
        let f = d.wait(&mut job).await.unwrap();
        assert_eq!((f.outcome, f.exit_code, f.error), (Outcome::TimedOut, None, None));
        assert_eq!(kills(&engine), ["kill Term at 2592000s", "kill Kill at 2592010s"]);
        assert_eq!(f.usage.wall_ms, 2_592_010_000);
        let (_, usage) = service_events(&mut rx);
        assert_eq!(usage.len(), 29, "one sample a day before the limit: {usage:?}");
        d.cleanup(job).await;
    });
}

/// H2 §11.4: a service's cumulative CPU and peak memory, from its lease cgroup, sampled once a minute; a batch job
/// gets none. An interval under a minute is raised to one.
#[test]
fn a_service_samples_its_usage_once_a_minute() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let engine = MockEngine::default();
        let mut cfg = fx.service_cfg(FakeProbe::new([], Probe::Pass));
        cfg.usage_interval = Duration::from_secs(1);
        let d = fx.driver_with(cfg, engine.clone());
        mark_t0();
        let lease = service_lease(&fx, None, 600);
        let cg = fx.cg.path().join("p2pc").join(lease.lease_id.to_string());
        let (mut job, mut rx) = start_collecting(&d, &fx, lease, CancelHandle::new()).await;
        let writer = {
            let cg = cg.clone();
            tokio::spawn(async move {
                // 1.5 s of CPU and 300 MiB at 30 s, 4 s and 512 MiB at 90 s.
                tokio::time::sleep(Duration::from_secs(30)).await;
                fs::write(cg.join("cpu.stat"), "usage_usec 1500000\n").unwrap();
                fs::write(cg.join("memory.peak"), format!("{}\n", 300u64 << 20)).unwrap();
                tokio::time::sleep(Duration::from_secs(60)).await;
                fs::write(cg.join("cpu.stat"), "usage_usec 4000000\n").unwrap();
                fs::write(cg.join("memory.peak"), format!("{}\n", 512u64 << 20)).unwrap();
            })
        };
        let exit = exit_at(&engine, 150, 0);
        d.wait(&mut job).await.unwrap();
        writer.await.unwrap();
        exit.await.unwrap();
        let (_, usage) = service_events(&mut rx);
        assert_eq!(
            usage,
            [
                UsageSample {
                    used_cpu_ms: 1500,
                    max_rss_mb: 300
                },
                UsageSample {
                    used_cpu_ms: 4000,
                    max_rss_mb: 512
                }
            ],
            "at 60 s and 120 s"
        );
        d.cleanup(job).await;

        // A batch job: no usage samples, no health.
        let engine = MockEngine::default();
        let d = fx.service_driver(FakeProbe::new([], Probe::Pass), engine.clone());
        let mut lease = fx.lease();
        lease.job.timeout_s = 600;
        let (mut job, mut rx) = start_collecting(&d, &fx, lease, CancelHandle::new()).await;
        let exit = exit_at(&engine, 150, 0);
        d.wait(&mut job).await.unwrap();
        exit.await.unwrap();
        assert_eq!(service_events(&mut rx), (Vec::new(), Vec::new()));
        d.cleanup(job).await;
    });
}

/// H2 §11.4: a service's logs are not capped at 64 MiB per attempt (the executor keeps the most recent 64 MiB);
/// a batch job's are, as in H1.
#[test]
fn a_service_logs_past_the_batch_cap() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let big = vec![b'x'; usize::try_from(logs::LOG_CAP_BYTES).unwrap() + 4096];
        for service in [false, true] {
            let engine = MockEngine::with(|s| {
                s.exit_now = Some(0);
                s.stdout = big.clone();
            });
            let d = fx.service_driver(FakeProbe::new([], Probe::Pass), engine);
            let lease = if service {
                service_lease(&fx, None, 600)
            } else {
                fx.lease()
            };
            let (tx, mut rx) = events();
            let counter = tokio::spawn(async move {
                let (mut bytes, mut markers) = (0usize, 0usize);
                while let Some(e) = rx.recv().await {
                    if let SandboxEvent::Log(c) = e {
                        if c.marker {
                            markers += 1;
                        } else {
                            bytes += c.data.len();
                        }
                    }
                }
                (bytes, markers)
            });
            let f = finished(run_lease(&d, &fx.owner, lease, tx, CancelHandle::new()).await);
            assert_eq!(f.outcome, Outcome::Exited);
            let (bytes, markers) = counter.await.unwrap();
            if service {
                assert_eq!((bytes, markers), (big.len(), 0));
                assert!(!f.logs.truncated);
            } else {
                assert_eq!((bytes as u64, markers), (logs::LOG_CAP_BYTES, 1));
                assert!(f.logs.truncated);
            }
        }
    });
}

// ---------------------------------------------------------------------------------------------------------------
// The ingress bridge of a service (H2 §11.2): its ports file and its socket, from `prepare` to `cleanup`

use crate::sandbox::ingress::{IngressBridge, OpenError, PORTS_FILE, SOCKET_NAME};
use std::os::unix::fs::MetadataExt as _;

impl Fx {
    /// A driver for services with `bridge` as its ingress bridge (and a scripted probe for the checks).
    fn bridged_driver(&self, bridge: &IngressBridge, engine: MockEngine) -> PodmanDriver<MockEngine, FsCgroups> {
        let mut cfg = self.service_cfg(FakeProbe::new([], Probe::Pass));
        cfg.ingress = Some(bridge.clone());
        self.driver_with(cfg, engine)
    }

    fn p2pc_dir(&self, lease: &LeaseId) -> PathBuf {
        self.jobs_dir().join(lease.to_string()).join("p2pc")
    }
}

/// A service gets `ports.json` with its ports and a place on the bridge for its `(lease_id, epoch)` before its
/// container is created; a cancel closes the bridge to new streams at once; `cleanup` takes the place away.
#[test]
fn a_service_is_attached_to_the_ingress_bridge_from_prepare_to_cleanup() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let bridge = IngressBridge::without_sockets();
        let engine = MockEngine::default();
        let d = fx.bridged_driver(&bridge, engine.clone());
        let mut lease = service_lease(&fx, None, 600);
        lease.epoch = 7;
        lease.job.service = Some(
            serde_json::from_value(
                serde_json::json!({"ports": [{"port": 11434, "name": "api"}, {"port": 8080, "name": "web"}]}),
            )
            .unwrap(),
        );
        let id = lease.lease_id;
        let (tx, _rx) = events();
        let cancel = CancelHandle::new();
        let job = d.prepare(&fx.owner, lease, tx, cancel.clone()).await.unwrap();

        // The ports the shim may forward, in the directory the container sees read-only as `/.p2pc`.
        let ports_file = fx.p2pc_dir(&id).join(PORTS_FILE);
        assert_eq!(fs::read_to_string(&ports_file).unwrap(), r#"{"ports":[11434,8080]}"#);
        assert_eq!(fs::metadata(&ports_file).unwrap().mode() & 0o7777, 0o644);
        assert_eq!(bridge.attached(&id), Some((7, vec![11434, 8080])));
        assert!(
            engine.calls().iter().any(|c| c.starts_with("create")),
            "{:?}",
            engine.calls()
        );

        // SI-H2-10: the container has no network and publishes nothing; the bridge needs no new argument.
        let argv = engine.0.lock().unwrap().create_argv.clone().unwrap();
        assert!(argv.contains(&"--network=none".to_string()), "{argv:?}");
        for arg in &argv {
            assert!(
                !(arg == "-p"
                    || arg == "-P"
                    || arg.starts_with("--publish")
                    || arg.starts_with("--expose")
                    || arg.starts_with("--network=") && arg != "--network=none"
                    || arg.contains(SOCKET_NAME)
                    || arg.contains(PORTS_FILE)),
                "{arg}"
            );
        }
        let mounts: Vec<&String> = argv.iter().filter(|a| a.contains(":/.p2pc:")).collect();
        assert_eq!(mounts.len(), 1, "{argv:?}");
        assert!(
            mounts[0].ends_with(":/.p2pc:ro,U"),
            "the bridge's files are in the read-only mount"
        );

        // The lease's cancel reaches the bridge: no new port stream for it (SI-H2-6).
        cancel.cancel();
        let refused = bridge.open_port(id, 7, 11434).await.err();
        assert_eq!(refused, Some(OpenError::StaleLease));

        d.cleanup(job).await;
        assert_eq!(bridge.attached(&id), None, "detached at cleanup");
        assert!(!fx.jobs_dir().join(id.to_string()).exists());
    });
}

/// A batch job has no ports file and no place on the bridge, on a node that runs services too.
#[test]
fn a_batch_job_is_not_attached_to_the_ingress_bridge() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let bridge = IngressBridge::without_sockets();
        let d = fx.bridged_driver(&bridge, MockEngine::default());
        let lease = fx.lease();
        let id = lease.lease_id;
        let (tx, _rx) = events();
        let job = d.prepare(&fx.owner, lease, tx, CancelHandle::new()).await.unwrap();
        assert!(!fx.p2pc_dir(&id).join(PORTS_FILE).exists());
        assert!(!fx.p2pc_dir(&id).join(SOCKET_NAME).exists());
        assert_eq!(bridge.attached(&id), None);
        d.cleanup(job).await;
    });
}

/// A `prepare` that fails after the lease was attached (here `podman create`) leaves nothing on the bridge.
#[test]
fn a_failed_prepare_detaches_the_service_from_the_ingress_bridge() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let bridge = IngressBridge::without_sockets();
        let engine = MockEngine::with(|s| s.fail_create = true);
        let d = fx.bridged_driver(&bridge, engine);
        let lease = service_lease(&fx, None, 600);
        let id = lease.lease_id;
        let (tx, _rx) = events();
        let failed = d.prepare(&fx.owner, lease, tx, CancelHandle::new()).await.err();
        assert!(
            matches!(failed, Some(SandboxError::Failed { code, .. }) if code == error_code::CREATE_FAILED),
            "{failed:?}"
        );
        assert_eq!(bridge.attached(&id), None);
        d.drain_background().await;
        assert!(!fx.jobs_dir().join(id.to_string()).exists());
    });
}

/// With the real bridge the socket is the agent's own file, 0600, next to the shim and the ports file, and it is
/// gone after `cleanup`. Skipped, loudly, where the environment forbids unix sockets.
#[test]
fn a_service_gets_its_ingress_socket_in_the_read_only_mount() {
    guarded(Clock::Real, || async {
        let forbidden = std::os::unix::net::UnixListener::bind("/nonexistent.invalid/probe")
            .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
        if forbidden {
            eprintln!("SKIPPED: this environment forbids unix sockets");
            return;
        }
        let fx = Fx::new();
        let bridge = IngressBridge::new();
        let d = fx.bridged_driver(&bridge, MockEngine::default());
        let lease = service_lease(&fx, None, 600);
        let id = lease.lease_id;
        let (tx, _rx) = events();
        let job = d.prepare(&fx.owner, lease, tx, CancelHandle::new()).await.unwrap();
        let socket = fx.p2pc_dir(&id).join(SOCKET_NAME);
        let meta = fs::symlink_metadata(&socket).unwrap();
        assert!(std::os::unix::fs::FileTypeExt::is_socket(&meta.file_type()));
        assert_eq!(meta.mode() & 0o7777, 0o600);
        let mut entries: Vec<String> = fs::read_dir(fx.p2pc_dir(&id))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        entries.sort();
        assert_eq!(entries, [SOCKET_NAME, PORTS_FILE, "shim"]);
        d.cleanup(job).await;
        assert!(fs::symlink_metadata(&socket).is_err());
    });
}

// ---------------------------------------------------------------------------------------------------------------
// Persistent volumes (H2 §11.3, SI-H2-9)

use crate::volumes::{StoreConfig, VolumeStore, dir_name};

/// The wall clock of the volume store, set by the test.
#[derive(Debug)]
struct WallClock(Mutex<time::OffsetDateTime>);

impl crate::executor::Clock for WallClock {
    fn now(&self) -> time::OffsetDateTime {
        *self.0.lock().unwrap()
    }
}

impl WallClock {
    fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(
            time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
        )))
    }

    fn advance(&self, by: time::Duration) {
        *self.0.lock().unwrap() += by;
    }
}

impl Fx {
    /// The node's volumes in the fixture's data dir, with `budget_mb` of volume space. Opening it again is an agent
    /// restart.
    fn volume_store(&self, budget_mb: u64) -> VolumeStore {
        self.volume_store_with(budget_mb, 1000, WallClock::new())
    }

    fn volume_store_with(&self, budget_mb: u64, entry_budget: usize, clock: Arc<WallClock>) -> VolumeStore {
        VolumeStore::open(StoreConfig {
            data_dir: self.data.path().to_path_buf(),
            owner: self.owner,
            budget_mb,
            retention_days: 30,
            entry_budget,
            clock,
        })
        .unwrap()
    }

    fn volume_driver(&self, store: &VolumeStore, engine: MockEngine) -> PodmanDriver<MockEngine, FsCgroups> {
        let mut cfg = self.cfg(Platform::Wsl2);
        cfg.volumes = Some(store.clone());
        self.driver_with(cfg, engine)
    }

    /// `<data_dir>/volumes/<account_id>/<hash>` of the volume `name`.
    fn volume_dir(&self, name: &str) -> PathBuf {
        self.data
            .path()
            .join("volumes")
            .join(self.owner.to_string())
            .join(dir_name(name))
    }

    /// The batch job of a launch of the `transcribe` template, with `volumes` as `(name, mount, max_mb)`.
    fn volume_lease(&self, volumes: &[(&str, &str, u64)]) -> LeaseContext {
        let mut lease = self.lease();
        lease.job.template =
            Some(serde_json::from_value(serde_json::json!({"id": "transcribe", "version": 1})).unwrap());
        lease.job.volumes = volumes
            .iter()
            .map(|(name, mount, max_mb)| {
                serde_json::from_value(serde_json::json!({"name": name, "mount": mount, "max_mb": max_mb})).unwrap()
            })
            .collect();
        lease
    }

    /// One lease with the volume `models`, 64 MiB.
    fn models_lease(&self) -> LeaseContext {
        self.volume_lease(&[("models", "/volumes/models", 64)])
    }
}

fn volume_meta(fx: &Fx, name: &str) -> serde_json::Value {
    serde_json::from_slice(&fs::read(fx.volume_dir(name).join("meta.json")).unwrap()).unwrap()
}

fn in_use_by(store: &VolumeStore, name: &str) -> Option<LeaseId> {
    let report = store.report_now();
    report
        .volumes
        .iter()
        .find(|v| v.name == name)
        .unwrap_or_else(|| panic!("no volume {name} in {report:?}"))
        .in_use_by
}

fn error_of(report: LeaseReport) -> Option<String> {
    let f = finished(report);
    assert_eq!(f.outcome, Outcome::Error, "{f:?}");
    f.error
}

/// SI-H2-9: the volumes of a template job are mounted from the agent's own per-account, hash-named directories,
/// read-write with `U`; the lock is on disk before the container is created and free once it is removed; what the job
/// left in the volume is there for the next one.
#[test]
fn a_job_mounts_its_volumes_from_the_agents_own_directories() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let store = fx.volume_store(1024);
        let engine = MockEngine::with(|s| s.exit_now = Some(0));
        let d = fx.volume_driver(&store, engine.clone());
        let lease = fx.volume_lease(&[
            ("tpl:transcribe/models", "/volumes/models", 512),
            ("cache", "/volumes/cache/hf", 64),
        ]);
        let id = lease.lease_id;
        assert_eq!(d.admit(&lease), Ok(()));
        let f = finished(run(&d, &fx, lease).await.0);
        assert_eq!((f.outcome, f.exit_code), (Outcome::Exited, Some(0)));

        let argv = engine.0.lock().unwrap().create_argv.clone().unwrap();
        let job_dir = fx.jobs_dir().join(id.to_string());
        let mounts: Vec<&String> = argv
            .iter()
            .zip(argv.iter().skip(1))
            .filter(|(flag, _)| *flag == "-v")
            .map(|(_, spec)| spec)
            .collect();
        assert_eq!(
            mounts,
            [
                &format!("{}/inputs:/inputs:ro,U", job_dir.display()),
                &format!("{}/outputs:/outputs:rw,U", job_dir.display()),
                &format!("{}/p2pc:/.p2pc:ro,U", job_dir.display()),
                &format!(
                    "{}/data:/volumes/models:rw,U",
                    fx.volume_dir("tpl:transcribe/models").display()
                ),
                &format!("{}/data:/volumes/cache/hf:rw,U", fx.volume_dir("cache").display()),
            ],
            "the three per-job directories, then the agent's own volume directories, and nothing else"
        );
        assert!(argv.contains(&"--network=none".to_string()) && argv.contains(&"--cap-drop=all".to_string()));
        // The lock was on disk when the container was created: the lease and its container, for both volumes.
        let metas = engine.0.lock().unwrap().volume_metas_at_create.clone();
        assert_eq!(metas.len(), 2);
        for meta in metas {
            let meta: serde_json::Value = serde_json::from_str(&meta).unwrap();
            assert_eq!(meta["holder"]["lease_id"], id.to_string());
            assert_eq!(meta["holder"]["container"], format!("p2pc-{id}"));
        }
        // `podman rm` succeeded: the lock is free, and nothing had to ask whether the container exists.
        assert_eq!(volume_meta(&fx, "cache").get("holder"), None);
        assert_eq!(in_use_by(&store, "tpl:transcribe/models"), None);
        assert!(store.orphaned().is_empty());
        assert_eq!(engine.count("exists"), 0);
        assert!(!job_dir.exists(), "the job directory went; the volumes stay");

        // What a job leaves is there for the next one.
        fs::write(fx.volume_dir("cache").join("data/model.bin"), b"weights").unwrap();
        let again = fx.volume_lease(&[("cache", "/volumes/cache", 64)]);
        finished(run(&d, &fx, again).await.0);
        assert_eq!(
            fs::read(fx.volume_dir("cache").join("data/model.bin")).unwrap(),
            b"weights"
        );
    });
}

/// A service is the other kind of job that mounts a volume (H2 §11.3 "Who may mount").
#[test]
fn a_service_mounts_its_volume() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let store = fx.volume_store(1024);
        let engine = MockEngine::default();
        let mut cfg = fx.service_cfg(FakeProbe::new([], Probe::Pass));
        cfg.volumes = Some(store.clone());
        let d = fx.driver_with(cfg, engine.clone());
        let mut lease = service_lease(&fx, None, 600);
        lease.job.volumes =
            serde_json::from_value(serde_json::json!([{"name": "models", "mount": "/volumes/models", "max_mb": 64}]))
                .unwrap();
        let id = lease.lease_id;
        let (tx, _rx) = events();
        let job = d.prepare(&fx.owner, lease, tx, CancelHandle::new()).await.unwrap();
        let argv = engine.0.lock().unwrap().create_argv.clone().unwrap();
        assert!(
            argv.contains(&format!(
                "{}/data:/volumes/models:rw,U",
                fx.volume_dir("models").display()
            )),
            "{argv:?}"
        );
        assert_eq!(in_use_by(&store, "models"), Some(id));
        d.cleanup(job).await;
        assert_eq!(in_use_by(&store, "models"), None);
    });
}

/// SI-H2-9: every lease that may not mount a volume is refused before anything exists for it: a node without
/// volumes, a batch job that is not a template job, another account's lease, a name or a mount that is a path, and a
/// volume that does not fit the budget.
#[test]
fn a_lease_that_may_not_mount_a_volume_is_refused_before_anything_exists() {
    guarded(Clock::Real, || async {
        use LeaseRejectReason as R;
        let fx = Fx::new();
        // A driver without a volume store does not understand volumes at all.
        let engine = MockEngine::default();
        let plain = fx.driver(engine.clone());
        assert_eq!(plain.admit(&fx.models_lease()), Err(R::InvalidJob));
        assert_eq!(
            run(&plain, &fx, fx.models_lease()).await.0,
            LeaseReport::Rejected(R::InvalidJob)
        );
        assert!(fx.data_entries().is_empty() && engine.calls().is_empty());

        let store = fx.volume_store(1024);
        let d = fx.volume_driver(&store, engine.clone());
        let before = fx.data_entries();
        // A batch job that is not a template launch.
        let mut batch = fx.models_lease();
        batch.job.template = None;
        // Another account's lease: SI-1 comes first, and its directory is never derived.
        let mut foreign = fx.models_lease();
        foreign.account_id = AccountId::generate();
        let foreign_dir = fx.data.path().join("volumes").join(foreign.account_id.to_string());
        // Another template's volume.
        let other_template = fx.volume_lease(&[("tpl:private-chat/models", "/volumes/models", 64)]);
        let cases = [
            ("a batch job without a template", batch, R::InvalidJob),
            ("another account", foreign, R::NotOwner),
            ("another template's volume", other_template, R::InvalidJob),
            (
                "a name with a slash",
                fx.volume_lease(&[("a/b", "/volumes/v", 64)]),
                R::InvalidJob,
            ),
            (
                "a name with dots",
                fx.volume_lease(&[("../../etc", "/volumes/v", 64)]),
                R::InvalidJob,
            ),
            (
                "a name with NUL",
                fx.volume_lease(&[("a\0b", "/volumes/v", 64)]),
                R::InvalidJob,
            ),
            (
                "a mount outside /volumes",
                fx.volume_lease(&[("v", "/etc", 64)]),
                R::InvalidJob,
            ),
            (
                "a mount with dots",
                fx.volume_lease(&[("v", "/volumes/../etc", 64)]),
                R::InvalidJob,
            ),
            (
                "a mount that adds an option",
                fx.volume_lease(&[("v", "/volumes/v:ro", 64)]),
                R::InvalidJob,
            ),
            (
                "a mount that adds a path",
                fx.volume_lease(&[("v", "/volumes/v:/etc", 64)]),
                R::InvalidJob,
            ),
            (
                "more than the volume budget",
                fx.volume_lease(&[("big", "/volumes/big", 1025)]),
                R::InsufficientCapacity,
            ),
        ];
        for (what, lease, reason) in cases {
            // At admission, as the executor asks; and from `prepare`, whoever calls it.
            if lease.account_id == fx.owner {
                assert_eq!(d.admit(&lease), Err(reason), "{what}");
            }
            assert_eq!(run(&d, &fx, lease).await.0, LeaseReport::Rejected(reason), "{what}");
        }
        assert!(engine.calls().is_empty(), "no command ran: {:?}", engine.calls());
        assert_eq!(fx.data_entries(), before, "nothing was created");
        assert!(!foreign_dir.exists());
        assert!(store.report_now().volumes.is_empty());
    });
}

/// What admission took goes back when `prepare` refuses the lease before it gets anywhere.
#[test]
fn volumes_taken_at_admission_go_back_when_prepare_refuses_the_lease() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let store = fx.volume_store(1024);
        let mut cfg = fx.cfg(Platform::Wsl2);
        cfg.volumes = Some(store.clone());
        cfg.ready = false;
        let d = fx.driver_with(cfg, MockEngine::default());
        let lease = fx.models_lease();
        assert_eq!(d.admit(&lease), Ok(()));
        // Held from admission on.
        assert_eq!(
            d.admit(&fx.models_lease()),
            Err(LeaseRejectReason::InsufficientCapacity)
        );
        assert_eq!(
            run(&d, &fx, lease).await.0,
            LeaseReport::Rejected(LeaseRejectReason::UnsupportedSandbox)
        );
        assert_eq!(d.admit(&fx.models_lease()), Ok(()), "the volume is free again");
        assert!(!fx.volume_dir("models").exists(), "and nothing was written for it");
    });
}

/// H2 §11.3 "One holder at a time": while a lease holds a volume, a second lease is rejected.
#[test]
fn a_volume_is_mounted_by_one_lease_at_a_time() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let store = fx.volume_store(1024);
        let engine = MockEngine::default();
        let d = fx.volume_driver(&store, engine.clone());
        let mut first = fx.models_lease();
        first.job.timeout_s = 3600;
        let first_id = first.lease_id;
        let cancel = CancelHandle::new();
        let mut job = prepare_and_start(&d, &fx, first, cancel.clone()).await;
        assert_eq!(in_use_by(&store, "models"), Some(first_id));
        assert_eq!(
            run(&d, &fx, fx.models_lease()).await.0,
            LeaseReport::Rejected(LeaseRejectReason::InsufficientCapacity)
        );
        assert_eq!(engine.count("create"), 1, "nothing was created for the second lease");
        // Another volume is free to take.
        let other = fx.volume_lease(&[("other", "/volumes/other", 64)]);
        assert_eq!(d.admit(&other), Ok(()));
        store.cancel_reservation(&other.lease_id, other.epoch);

        cancel.cancel();
        engine.exit(143);
        d.wait(&mut job).await.unwrap();
        // The lease ended; the lock goes with the container, in `cleanup`.
        assert_eq!(in_use_by(&store, "models"), Some(first_id));
        d.cleanup(job).await;
        assert_eq!(in_use_by(&store, "models"), None);
        let engine2 = MockEngine::with(|s| s.exit_now = Some(0));
        let d = fx.volume_driver(&store, engine2);
        assert_eq!(
            finished(run(&d, &fx, fx.models_lease()).await.0).outcome,
            Outcome::Exited
        );
    });
}

/// SI-H2-9: a symlink (to a file and to a directory outside the volume), a FIFO and a hard-linked file, planted in a
/// volume before it is mounted again, each fail the lease with `volume_unsafe` before any container is created; the
/// link's target is untouched; the volume is kept as it is.
#[test]
fn a_planted_link_fifo_or_hard_link_fails_the_lease_with_volume_unsafe() {
    use std::os::unix::fs::{MetadataExt, symlink};
    type Plant = fn(&Path, &Path);
    let cases: [(&str, Plant); 5] = [
        ("a symlink to a file", |data, outside| {
            symlink(outside.join("secret"), data.join("link")).unwrap();
        }),
        ("a symlink to a directory", |data, outside| {
            symlink(outside, data.join("dir-link")).unwrap();
        }),
        ("a nested symlink", |data, outside| {
            fs::create_dir(data.join("sub")).unwrap();
            symlink(outside, data.join("sub/dir-link")).unwrap();
        }),
        ("a FIFO", |data, _| {
            rustix::fs::mknodat(
                rustix::fs::CWD,
                data.join("pipe"),
                rustix::fs::FileType::Fifo,
                rustix::fs::Mode::from_raw_mode(0o600),
                0,
            )
            .unwrap();
        }),
        ("a hard-linked file", |data, outside| {
            fs::hard_link(outside.join("secret"), data.join("hard")).unwrap();
        }),
    ];
    for (what, plant) in cases {
        guarded(Clock::Real, move || async move {
            let fx = Fx::new();
            let outside = tempfile::tempdir().unwrap();
            fs::write(outside.path().join("secret"), b"the owner's file").unwrap();
            let store = fx.volume_store(1024);
            let engine = MockEngine::with(|s| s.exit_now = Some(0));
            let d = fx.volume_driver(&store, engine.clone());
            // A first job used the volume and planted something in it.
            finished(run(&d, &fx, fx.models_lease()).await.0);
            let data = fx.volume_dir("models").join("data");
            plant(&data, outside.path());
            let facts = |p: &Path| {
                let m = fs::symlink_metadata(p).unwrap();
                (m.uid(), m.gid(), m.mode(), m.len())
            };
            let (file_before, dir_before) = (facts(&outside.path().join("secret")), facts(outside.path()));
            let created = engine.count("create");

            for attempt in 0..2 {
                let lease = fx.models_lease();
                let id = lease.lease_id;
                assert_eq!(
                    error_of(run(&d, &fx, lease).await.0).as_deref(),
                    Some(error_code::VOLUME_UNSAFE),
                    "{what}, attempt {attempt}"
                );
                // The cleanup of a lease that failed in `prepare` runs in the background.
                d.drain_background().await;
                assert_eq!(engine.count("create"), created, "{what}: no container was created");
                assert_eq!(engine.count("start"), 1, "{what}: and none was started");
                // The lease's lock went with it (Podman confirmed there is no container of it).
                assert_eq!(in_use_by(&store, "models"), None, "{what}");
                assert!(!fx.jobs_dir().join(id.to_string()).exists(), "{what}");
            }
            // The target keeps its owner, its mode and its content; the volume is kept for the owner to delete.
            assert_eq!(facts(&outside.path().join("secret")), file_before, "{what}");
            assert_eq!(facts(outside.path()), dir_before, "{what}");
            assert_eq!(
                fs::read(outside.path().join("secret")).unwrap(),
                b"the owner's file",
                "{what}"
            );
            assert!(
                fs::read_dir(&data).unwrap().count() >= 1,
                "{what}: not repaired in place"
            );
            store.delete("models").unwrap();
            assert_eq!(fs::read(outside.path().join("secret")).unwrap(), b"the owner's file");
            assert_eq!(
                finished(run(&d, &fx, fx.models_lease()).await.0).outcome,
                Outcome::Exited,
                "{what}: a fresh volume after the owner deleted it"
            );
        });
    }
}

/// SI-H2-9: a symlink replacing `data/` or `<hash>/` itself fails the lease with `volume_unsafe`, and nothing is
/// mounted or written where it points.
#[test]
fn a_symlink_in_place_of_the_volume_directory_fails_the_lease_with_volume_unsafe() {
    for replace_data in [true, false] {
        guarded(Clock::Real, move || async move {
            let fx = Fx::new();
            let outside = tempfile::tempdir().unwrap();
            let store = fx.volume_store(1024);
            let engine = MockEngine::with(|s| s.exit_now = Some(0));
            let d = fx.volume_driver(&store, engine.clone());
            finished(run(&d, &fx, fx.models_lease()).await.0);
            let path = if replace_data {
                fx.volume_dir("models").join("data")
            } else {
                fx.volume_dir("models")
            };
            fs::rename(&path, fx.data.path().join("moved-away")).unwrap();
            std::os::unix::fs::symlink(outside.path(), &path).unwrap();
            assert_eq!(
                error_of(run(&d, &fx, fx.models_lease()).await.0).as_deref(),
                Some(error_code::VOLUME_UNSAFE)
            );
            d.drain_background().await;
            assert_eq!(engine.count("create"), 1, "only the first job's container");
            assert_eq!(
                fs::read_dir(outside.path()).unwrap().count(),
                0,
                "nothing was written through the link"
            );
        });
    }
}

/// SI-H2-9, the one-holder lock: a lease that ends while `podman rm` fails keeps the lock, the volume is reported in
/// use by it, and a second lease is rejected. Every sweep retries the removal; only Podman's own word that the
/// container is gone frees the volume, and a command that fails is not that word.
#[test]
fn a_lease_that_ends_while_podman_rm_fails_keeps_the_lock() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let store = fx.volume_store(1024);
        let engine = MockEngine::with(|s| {
            s.exit_now = Some(0);
            s.fail_remove = true;
            s.container_exists = Some(true);
        });
        let d = fx.volume_driver(&store, engine.clone());
        let lease = fx.models_lease();
        let id = lease.lease_id;
        // The job itself ran and ended.
        let f = finished(run(&d, &fx, lease).await.0);
        assert_eq!((f.outcome, f.exit_code), (Outcome::Exited, Some(0)));
        assert!(engine.calls().contains(&format!("exists p2pc-{id}")));

        let still_held = |why: &str| {
            assert_eq!(store.orphaned(), [id], "{why}");
            assert_eq!(in_use_by(&store, "models"), Some(id), "{why}");
            assert_eq!(
                volume_meta(&fx, "models")["holder"]["lease_id"],
                id.to_string(),
                "{why}"
            );
        };
        still_held("podman rm failed and the container still exists");
        let created = engine.count("create");
        assert_eq!(
            run(&d, &fx, fx.models_lease()).await.0,
            LeaseReport::Rejected(LeaseRejectReason::InsufficientCapacity)
        );
        assert_eq!(
            d.admit(&fx.models_lease()),
            Err(LeaseRejectReason::InsufficientCapacity)
        );
        assert_eq!(engine.count("create"), created);
        assert!(matches!(
            store.delete("models"),
            Err(crate::volumes::DeleteError::InUse(Some(lease))) if lease == id
        ));

        // The sweep retries the removal. Still failing, and the container still there: nothing changes.
        d.maintain_volumes().await;
        still_held("the retry failed too");
        // Podman cannot even say whether it exists: that confirms nothing.
        engine.0.lock().unwrap().container_exists = None;
        d.maintain_volumes().await;
        still_held("an error is not an answer");
        // `podman container exists` reports it absent.
        engine.0.lock().unwrap().container_exists = Some(false);
        d.maintain_volumes().await;
        assert!(store.orphaned().is_empty());
        assert_eq!(in_use_by(&store, "models"), None);
        assert_eq!(volume_meta(&fx, "models").get("holder"), None);

        // Or `podman rm` works at a later sweep.
        engine.0.lock().unwrap().container_exists = Some(true);
        let lease = fx.models_lease();
        let id = lease.lease_id;
        finished(run(&d, &fx, lease).await.0);
        assert_eq!(in_use_by(&store, "models"), Some(id));
        engine.0.lock().unwrap().fail_remove = false;
        d.maintain_volumes().await;
        assert_eq!(in_use_by(&store, "models"), None);
        assert_eq!(
            finished(run(&d, &fx, fx.models_lease()).await.0).outcome,
            Outcome::Exited
        );
    });
}

/// SI-H2-9, the one-holder lock across a restart: an agent restarted with an orphaned container still holding the
/// volume walks and mounts nothing until its sweep has removed the container and Podman reports it absent.
#[test]
fn a_restarted_agent_mounts_nothing_until_its_sweep_confirmed_the_orphan_gone() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let held_by = {
            let store = fx.volume_store(1024);
            let d = fx.volume_driver(&store, MockEngine::default());
            let lease = fx.models_lease();
            let id = lease.lease_id;
            let (tx, _rx) = events();
            let job = d.prepare(&fx.owner, lease, tx, CancelHandle::new()).await.unwrap();
            // The agent is killed here: no cleanup runs, and its container lives on.
            std::mem::forget(job);
            id
        };
        // What that container can still do: plant a link. A walk would refuse it with `volume_unsafe`, so any other
        // refusal shows that nothing was walked.
        std::os::unix::fs::symlink("/etc", fx.volume_dir("models").join("data/planted")).unwrap();
        // A job directory of the dead process, as the sweep finds it.
        assert!(fx.jobs_dir().join(held_by.to_string()).exists());

        // The restart. Podman still has the container, and cannot remove it yet.
        let store = fx.volume_store(1024);
        let engine = MockEngine::with(|s| {
            s.exit_now = Some(0);
            s.fail_remove = true;
            s.container_exists = Some(true);
            s.containers = vec![LeaseContainer {
                name: format!("p2pc-{held_by}"),
                lease: held_by.to_string(),
            }];
        });
        let d = fx.volume_driver(&store, engine.clone());
        assert_eq!(
            in_use_by(&store, "models"),
            Some(held_by),
            "held from the start, before any sweep"
        );
        assert_eq!(
            run(&d, &fx, fx.models_lease()).await.0,
            LeaseReport::Rejected(LeaseRejectReason::InsufficientCapacity),
            "even before the sweep ran"
        );
        let report = d.sweep_orphans(&HashSet::new()).await;
        assert!(report.volume_locks.is_empty(), "{report:?}");
        assert!(!report.errors.is_empty());
        assert_eq!(in_use_by(&store, "models"), Some(held_by));
        assert_eq!(
            run(&d, &fx, fx.models_lease()).await.0,
            LeaseReport::Rejected(LeaseRejectReason::InsufficientCapacity),
            "rejected, not walked: the container may still write to the volume"
        );
        assert_eq!(engine.count("create"), 0);
        assert_eq!(
            volume_meta(&fx, "models")["holder"]["lease_id"],
            held_by.to_string(),
            "the lock on disk is untouched"
        );

        // The sweep removes the container: Podman confirms it gone, and only then is the lock cleared.
        engine.0.lock().unwrap().fail_remove = false;
        let report = d.sweep_orphans(&HashSet::new()).await;
        assert_eq!(report.containers, [format!("p2pc-{held_by}")]);
        assert_eq!(report.volume_locks, [held_by.to_string()]);
        assert_eq!(in_use_by(&store, "models"), None);
        assert_eq!(volume_meta(&fx, "models").get("holder"), None);
        // Now the volume is walked for the next lease, which finds the link.
        assert_eq!(
            error_of(run(&d, &fx, fx.models_lease()).await.0).as_deref(),
            Some(error_code::VOLUME_UNSAFE)
        );
        d.drain_background().await;
        assert_eq!(engine.count("create"), 0);
        // And, once clean, mounted.
        fs::remove_file(fx.volume_dir("models").join("data/planted")).unwrap();
        assert_eq!(
            finished(run(&d, &fx, fx.models_lease()).await.0).outcome,
            Outcome::Exited
        );
        assert_eq!(engine.count("create"), 1);
    });
}

/// A lease the sweep is told is active keeps its volume: the sweep never frees what a running lease holds.
#[test]
fn the_sweep_leaves_the_volumes_of_active_leases_alone() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let held_by = {
            let store = fx.volume_store(1024);
            let d = fx.volume_driver(&store, MockEngine::default());
            let lease = fx.models_lease();
            let id = lease.lease_id;
            let (tx, _rx) = events();
            std::mem::forget(d.prepare(&fx.owner, lease, tx, CancelHandle::new()).await.unwrap());
            id
        };
        let store = fx.volume_store(1024);
        let engine = MockEngine::default();
        let d = fx.volume_driver(&store, engine.clone());
        let report = d.sweep_orphans(&HashSet::from([held_by])).await;
        assert!(report.volume_locks.is_empty());
        assert_eq!(in_use_by(&store, "models"), Some(held_by));
        assert!(!engine.calls().contains(&format!("rm p2pc-{held_by}")));
    });
}

/// The upkeep, which runs every minute beside the jobs, is for orphaned holds only: it neither removes the
/// container of a run in progress nor frees its volume.
#[test]
fn the_upkeep_leaves_a_run_in_progress_alone() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let store = fx.volume_store(1024);
        let engine = MockEngine::default();
        let d = fx.volume_driver(&store, engine.clone());
        let mut lease = fx.models_lease();
        lease.job.timeout_s = 3600;
        let id = lease.lease_id;
        let cancel = CancelHandle::new();
        let mut job = prepare_and_start(&d, &fx, lease, cancel.clone()).await;
        d.maintain_volumes().await;
        d.sweep_orphans(&HashSet::from([id])).await;
        assert_eq!(engine.count("rm "), 0, "{:?}", engine.calls());
        assert_eq!(in_use_by(&store, "models"), Some(id));
        assert_eq!(volume_meta(&fx, "models")["holder"]["lease_id"], id.to_string());
        assert_eq!(store.usage(&id, 1).len(), 1, "still locked for the run");
        cancel.cancel();
        engine.exit(143);
        d.wait(&mut job).await.unwrap();
        d.cleanup(job).await;
        assert_eq!(in_use_by(&store, "models"), None);
    });
}

/// H2 §11.3 "Size": a volume over its `max_mb` stops the lease with `volume_limit`, measured every 2 s like the
/// disk, and it fails closed like the disk: over the entry budget, or unmeasurable three times in a row.
#[test]
fn a_volume_over_its_limit_stops_the_lease_with_volume_limit() {
    type Fill = fn(&Path);
    let cases: [(&str, Fill, &str); 3] = [
        (
            "over max_mb",
            |volume| {
                // A sparse file: its apparent size counts.
                fs::File::create(volume.join("data/blob"))
                    .unwrap()
                    .set_len(65 << 20)
                    .unwrap();
            },
            "kill Kill at 2s",
        ),
        (
            "over the entry budget",
            |volume| {
                for i in 0..6 {
                    fs::write(volume.join("data").join(i.to_string()), b"").unwrap();
                }
            },
            "kill Kill at 2s",
        ),
        (
            "unmeasurable three times",
            |volume| {
                fs::rename(volume.join("data"), volume.join("gone")).unwrap();
            },
            "kill Kill at 6s",
        ),
    ];
    for (what, fill, kill) in cases {
        guarded(Clock::Paused, move || async move {
            let fx = Fx::new();
            let store = fx.volume_store_with(1024, 5, WallClock::new());
            let engine = MockEngine::default();
            let d = fx.volume_driver(&store, engine.clone());
            let mut lease = fx.models_lease();
            lease.job.timeout_s = 3600;
            mark_t0();
            let mut job = prepare_and_start(&d, &fx, lease, CancelHandle::new()).await;
            fill(&fx.volume_dir("models"));
            let f = d.wait(&mut job).await.unwrap();
            assert_eq!(
                (f.outcome, f.error.as_deref()),
                (Outcome::Error, Some(error_code::VOLUME_LIMIT)),
                "{what}"
            );
            assert_eq!(
                kills(&engine),
                [kill],
                "{what}: SIGKILL, no grace, as for the disk limit"
            );
            d.cleanup(job).await;
            assert_eq!(store.orphaned(), Vec::<LeaseId>::new(), "{what}");
        });
    }
}

/// A volume within its limit never stops the job, however long it runs.
#[test]
fn a_volume_within_its_limit_is_left_alone() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let store = fx.volume_store(1024);
        let engine = MockEngine::default();
        let d = fx.volume_driver(&store, engine.clone());
        let mut lease = fx.models_lease();
        lease.job.timeout_s = 3600;
        mark_t0();
        let mut job = prepare_and_start(&d, &fx, lease, CancelHandle::new()).await;
        fs::File::create(fx.volume_dir("models").join("data/blob"))
            .unwrap()
            .set_len(63 << 20)
            .unwrap();
        let exit = exit_at(&engine, 600, 0);
        let f = d.wait(&mut job).await.unwrap();
        exit.await.unwrap();
        assert_eq!((f.outcome, f.exit_code), (Outcome::Exited, Some(0)));
        assert!(kills(&engine).is_empty());
        d.cleanup(job).await;
        assert_eq!(
            store.report_now().volumes[0].size_mb,
            64,
            "63 MiB and a directory, rounded up"
        );
    });
}

/// The data disk: below the floor while `path` exists.
#[derive(Debug)]
struct FullWhile(Mutex<Option<PathBuf>>);

impl disk::FreeSpace for FullWhile {
    fn space(&self, _: &Path) -> std::io::Result<disk::DiskSpace> {
        let full = self.0.lock().unwrap().as_ref().is_some_and(|p| p.exists());
        Ok(disk::DiskSpace {
            free_bytes: if full { 1 << 30 } else { 50 << 30 },
            total_bytes: 100 << 30,
        })
    }
}

/// H2 §11.3 "Retention": under the H1 disk floor the agent evicts unused volumes before it refuses a lease or kills
/// a job.
#[test]
fn under_the_disk_floor_unused_volumes_go_before_a_job_does() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let clock = WallClock::new();
        let store = fx.volume_store_with(1024, 1000, clock.clone());
        let space = Arc::new(FullWhile(Mutex::new(None)));
        let engine = MockEngine::default();
        let mut cfg = fx.cfg(Platform::Wsl2);
        cfg.volumes = Some(store.clone());
        cfg.free_space = space.clone();
        let d = fx.driver_with(cfg, engine.clone());
        // Two unused volumes.
        for name in ["first", "second"] {
            let lease = fx.volume_lease(&[(name, "/volumes/v", 64)]);
            let (tx, _rx) = events();
            let job = d.prepare(&fx.owner, lease, tx, CancelHandle::new()).await.unwrap();
            d.cleanup(job).await;
            clock.advance(time::Duration::hours(1));
        }
        assert_eq!(store.report_now().volumes.len(), 2);

        // Below the floor while `first` is on disk: a new lease is taken, and `first` is gone.
        *space.0.lock().unwrap() = Some(fx.volume_dir("first"));
        let mut lease = fx.lease();
        lease.job.timeout_s = 3600;
        mark_t0();
        let mut job = prepare_and_start(&d, &fx, lease, CancelHandle::new()).await;
        assert!(!fx.volume_dir("first").exists());
        assert!(fx.volume_dir("second").exists(), "no more than it takes");

        // Below the floor again while the job runs: `second` goes, the job does not.
        *space.0.lock().unwrap() = Some(fx.volume_dir("second"));
        let exit = exit_at(&engine, 10, 0);
        let f = d.wait(&mut job).await.unwrap();
        exit.await.unwrap();
        assert_eq!((f.outcome, f.exit_code), (Outcome::Exited, Some(0)));
        assert!(kills(&engine).is_empty());
        assert!(!fx.volume_dir("second").exists());
        d.cleanup(job).await;

        // Nothing unused is left: now the floor does what it does in H1.
        *space.0.lock().unwrap() = Some(fx.data.path().to_path_buf());
        assert_eq!(
            run(&d, &fx, fx.lease()).await.0,
            LeaseReport::Rejected(LeaseRejectReason::InsufficientCapacity)
        );
    });
}

/// The periodic upkeep deletes the unused volumes past their retention, and never one in use.
#[test]
fn the_upkeep_expires_unused_volumes() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let clock = WallClock::new();
        let store = fx.volume_store_with(1024, 1000, clock.clone());
        let engine = MockEngine::with(|s| s.exit_now = Some(0));
        let d = fx.volume_driver(&store, engine.clone());
        finished(run(&d, &fx, fx.volume_lease(&[("stale", "/volumes/v", 64)])).await.0);
        let held = fx.volume_lease(&[("held", "/volumes/v", 64)]);
        let (tx, _rx) = events();
        let job = d.prepare(&fx.owner, held, tx, CancelHandle::new()).await.unwrap();
        clock.advance(time::Duration::days(29));
        d.maintain_volumes().await;
        assert!(fx.volume_dir("stale").exists());
        clock.advance(time::Duration::days(1));
        d.maintain_volumes().await;
        assert!(!fx.volume_dir("stale").exists());
        clock.advance(time::Duration::days(365));
        d.maintain_volumes().await;
        assert!(fx.volume_dir("held").exists(), "a volume in use never expires");
        d.cleanup(job).await;
        // A driver without volumes has nothing to keep.
        fx.driver(MockEngine::default()).maintain_volumes().await;
    });
}

// ---------------------------------------------------------------------------------------------------------------
// Blob inputs (H2 §6.1, §7.5): fetched at job start over `BlobFetch` streams, verified, placed under `inputs/`.

/// How the fake hub answers a `BlobFetch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HubAnswer {
    /// The blob's bytes.
    Serve,
    /// As many bytes, not the blob's.
    Forge,
    /// `ok: false`, `gone`.
    Gone,
    /// No stream opens: the connection to the hub is gone.
    Unreachable,
}

/// The hub end of the agent connection: serves the blobs it holds on every stream the agent opens, and records each
/// header.
#[derive(Debug)]
struct BlobHub {
    blobs: Mutex<HashMap<String, Vec<u8>>>,
    headers: Mutex<Vec<serde_json::Value>>,
    answer: HubAnswer,
}

impl BlobHub {
    fn new(answer: HubAnswer) -> Arc<Self> {
        Arc::new(Self {
            blobs: Mutex::new(HashMap::new()),
            headers: Mutex::new(Vec::new()),
            answer,
        })
    }

    /// Holds `data`; returns its reference.
    fn hold(&self, data: &[u8]) -> p2pc_proto::api::BlobRef {
        use sha2::Digest as _;
        let digest = p2pc_proto::api::Sha256Digest(sha2::Sha256::digest(data).into());
        self.blobs.lock().unwrap().insert(digest.to_string(), data.to_vec());
        p2pc_proto::api::BlobRef(digest)
    }

    fn headers(&self) -> Vec<serde_json::Value> {
        self.headers.lock().unwrap().clone()
    }
}

/// The hub's side of one stream.
async fn serve_blob(
    hub: Arc<BlobHub>,
    mut r: impl tokio::io::AsyncRead + Unpin,
    mut w: impl tokio::io::AsyncWrite + Unpin,
) {
    use tokio::io::AsyncWriteExt as _;
    let Ok(Some(body)) = p2pc_proto::protocol::read_frame_bytes(&mut r, 4096).await else {
        return;
    };
    let header: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let digest = header["sha256"].as_str().unwrap_or_default().to_string();
    hub.headers.lock().unwrap().push(header);
    let data = hub.blobs.lock().unwrap().get(&digest).cloned();
    match (hub.answer, data) {
        (HubAnswer::Gone, _) | (_, None) => {
            let ack = serde_json::json!({"ok": false, "reason": "gone"});
            p2pc_proto::protocol::write_frame(&mut w, &ack).await.unwrap();
        }
        (answer, Some(mut data)) => {
            let ack = serde_json::json!({"ok": true, "size": data.len()});
            p2pc_proto::protocol::write_frame(&mut w, &ack).await.unwrap();
            if answer == HubAnswer::Forge {
                for b in &mut data {
                    *b ^= 0xff;
                }
            }
            let _ = w.write_all(&data).await;
        }
    }
    // The hub keeps its side open: the agent reads exactly `size` bytes.
    std::future::pending::<()>().await;
}

impl crate::connection::StreamOpener for BlobHubStreams {
    fn open_bi(
        &self,
    ) -> crate::connection::BoxFuture<
        '_,
        Result<
            (
                crate::connection::transport::BoxWrite,
                crate::connection::transport::BoxRead,
            ),
            crate::connection::transport::ConnectError,
        >,
    > {
        let hub = Arc::clone(&self.0);
        Box::pin(async move {
            if hub.answer == HubAnswer::Unreachable {
                return Err(crate::connection::transport::ConnectError(
                    "the connection is gone".into(),
                ));
            }
            let (agent, far) = tokio::io::duplex(1 << 20);
            let (ar, aw) = tokio::io::split(agent);
            let (fr, fw) = tokio::io::split(far);
            tokio::spawn(serve_blob(hub, fr, fw));
            Ok((
                Box::new(aw) as crate::connection::transport::BoxWrite,
                Box::new(ar) as crate::connection::transport::BoxRead,
            ))
        })
    }
}

#[derive(Debug)]
struct BlobHubStreams(Arc<BlobHub>);

/// A driver whose blob inputs go through `hub`, over a welcomed session (keep the returned sender alive).
fn blob_driver(
    fx: &Fx,
    hub: &Arc<BlobHub>,
    engine: MockEngine,
) -> (
    PodmanDriver<MockEngine, FsCgroups>,
    mpsc::Sender<crate::connection::uplink::JobFrame>,
) {
    let uplink = crate::connection::Uplink::new();
    let (jobs, _rx) = mpsc::channel(4);
    uplink.connect(crate::connection::Port::new(
        &jobs,
        Arc::new(BlobHubStreams(Arc::clone(hub))),
    ));
    let mut cfg = fx.cfg(Platform::Wsl2);
    cfg.blobs = Some(crate::blobs::BlobInputs::new(uplink));
    (fx.driver_with(cfg, engine), jobs)
}

/// A batch lease with the fixture's inline file and one blob input at `/inputs/audio`, with `disk_mb` of disk.
fn blob_lease(fx: &Fx, blob: p2pc_proto::api::BlobRef, disk_mb: u64) -> LeaseContext {
    let mut lease = fx.lease();
    lease.epoch = 7;
    lease.job.resources.disk_mb = disk_mb;
    lease.job.inputs = vec![p2pc_proto::api::BlobInput {
        path: "/inputs/audio".into(),
        blob,
    }];
    lease
}

/// H2 §6.1, §7.5: each blob input is asked for with its lease and epoch (fencing, SI-H2-6), verified, and written
/// under `inputs/` like an inline file (0644, read-only in the container with the rest of `/inputs`), before the
/// container is created.
#[test]
fn blob_inputs_are_fetched_with_the_lease_verified_and_placed_under_inputs() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let hub = BlobHub::new(HubAnswer::Serve);
        let audio = b"RIFF fake audio".repeat(1000);
        let blob = hub.hold(&audio);
        let engine = MockEngine::default();
        let (d, _session) = blob_driver(&fx, &hub, engine.clone());
        let lease = blob_lease(&fx, blob, 128);
        let id = lease.lease_id;
        let (tx, _rx) = events();
        let job = d.prepare(&fx.owner, lease, tx, CancelHandle::new()).await.unwrap();
        let inputs = fx.jobs_dir().join(id.to_string()).join("inputs");
        assert_eq!(fs::read(inputs.join("audio")).unwrap(), audio);
        assert_eq!(
            fs::read(inputs.join("data.csv")).unwrap(),
            b"a,b\n1,2\n",
            "inline files too"
        );
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            fs::metadata(inputs.join("audio")).unwrap().permissions().mode() & 0o7777,
            0o644
        );
        assert_eq!(
            hub.headers(),
            [serde_json::json!({"type": "blob_fetch", "lease_id": id, "epoch": 7, "sha256": blob.0.to_string()})]
        );
        assert_eq!(engine.count("create"), 1);
        d.cleanup(job).await;
    });
}

/// H2 §6.1 "Blob integrity": bytes that do not hash to the digest fail the lease with `input_integrity`, a
/// `start_failed`-class error: no container, and the job directory (with what was written) is removed.
#[test]
fn a_blob_that_does_not_match_its_digest_fails_with_input_integrity() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let hub = BlobHub::new(HubAnswer::Forge);
        let blob = hub.hold(b"the real audio");
        let engine = MockEngine::default();
        let (d, _session) = blob_driver(&fx, &hub, engine.clone());
        let lease = blob_lease(&fx, blob, 128);
        let id = lease.lease_id;
        let f = finished(run(&d, &fx, lease).await.0);
        assert_eq!(
            (f.outcome, f.error.as_deref()),
            (Outcome::Error, Some(error_code::INPUT_INTEGRITY))
        );
        assert_eq!(engine.count("create"), 0, "{:?}", engine.calls());
        d.drain_background().await;
        assert!(!fx.jobs_dir().join(id.to_string()).exists());
    });
}

/// H2 §7.1, §7.5: blob inputs and inline files fit in `resources.disk_mb` minus 64 MiB. A blob that would go over is
/// refused before any of its bytes is read (`invalid_input`); one that fits exactly is taken. A refusal of the hub
/// (`gone`) fails the lease the same way.
#[test]
fn blob_inputs_are_bounded_by_the_disk_minus_64_mib() {
    guarded(Clock::Real, || async {
        const MIB: usize = 1024 * 1024;
        // 65 MiB of disk: 1 MiB for inputs, minus the 8 bytes of the inline file.
        let room = MIB - b"a,b\n1,2\n".len();
        for (size, fits) in [(room, true), (room + 1, false)] {
            let fx = Fx::new();
            let hub = BlobHub::new(HubAnswer::Serve);
            let blob = hub.hold(&vec![7u8; size]);
            let engine = MockEngine::with(|s| s.exit_now = Some(0));
            let (d, _session) = blob_driver(&fx, &hub, engine.clone());
            let f = finished(run(&d, &fx, blob_lease(&fx, blob, 65)).await.0);
            if fits {
                assert_eq!((f.outcome, f.error), (Outcome::Exited, None), "{size}");
            } else {
                assert_eq!(
                    (f.outcome, f.error.as_deref()),
                    (Outcome::Error, Some(error_code::INVALID_INPUT)),
                    "{size}"
                );
                assert_eq!(engine.count("create"), 0);
            }
        }
        let fx = Fx::new();
        let hub = BlobHub::new(HubAnswer::Gone);
        let blob = hub.hold(b"deleted meanwhile");
        let engine = MockEngine::default();
        let (d, _session) = blob_driver(&fx, &hub, engine.clone());
        let f = finished(run(&d, &fx, blob_lease(&fx, blob, 128)).await.0);
        assert_eq!(
            (f.outcome, f.error.as_deref()),
            (Outcome::Error, Some(error_code::INVALID_INPUT))
        );
        assert_eq!(engine.count("create"), 0);
    });
}

/// H2 §6.1 "must understand": a node without the `BlobFetch` client refuses a lease with blob inputs as an invalid
/// job, before anything exists.
#[test]
fn without_a_blob_client_a_lease_with_blob_inputs_is_an_invalid_job() {
    guarded(Clock::Real, || async {
        let fx = Fx::new();
        let hub = BlobHub::new(HubAnswer::Serve);
        let blob = hub.hold(b"x");
        let engine = MockEngine::default();
        let d = fx.driver(engine.clone());
        assert_eq!(
            run(&d, &fx, blob_lease(&fx, blob, 128)).await.0,
            LeaseReport::Rejected(LeaseRejectReason::InvalidJob)
        );
        assert!(engine.calls().is_empty());
        assert!(fx.data_entries().is_empty());
    });
}

/// While the agent is reconnecting the fetch waits for a session; a cancel ends that wait (the lease timer or the
/// hub's `Cancel` bound it), before any pull.
#[test]
fn a_cancel_ends_a_blob_fetch_waiting_for_a_session() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let engine = MockEngine::default();
        let mut cfg = fx.cfg(Platform::Wsl2);
        cfg.blobs = Some(crate::blobs::BlobInputs::new(crate::connection::Uplink::new()));
        let d = fx.driver_with(cfg, engine.clone());
        let hub = BlobHub::new(HubAnswer::Serve);
        let lease = blob_lease(&fx, hub.hold(b"x"), 128);
        let id = lease.lease_id;
        let cancel = CancelHandle::new();
        let canceller = {
            let cancel = cancel.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(30)).await;
                cancel.cancel();
            })
        };
        let (tx, _rx) = events();
        let r = run_lease(&d, &fx.owner, lease, tx, cancel).await;
        canceller.await.unwrap();
        assert_eq!(finished(r).outcome, Outcome::Cancelled);
        assert_eq!(engine.count("pull"), 0, "{:?}", engine.calls());
        d.drain_background().await;
        assert!(!fx.jobs_dir().join(id.to_string()).exists());
    });
}

/// Review P3 of T2-24: a fetch that failed on the way every time is the link's failure, not the job's input: it is
/// reported as `sandbox_setup`, never as `invalid_input`.
#[test]
fn a_blob_fetch_that_keeps_failing_on_the_way_is_sandbox_setup_not_invalid_input() {
    guarded(Clock::Paused, || async {
        let fx = Fx::new();
        let hub = BlobHub::new(HubAnswer::Unreachable);
        let blob = hub.hold(b"never delivered");
        let engine = MockEngine::default();
        let (d, _session) = blob_driver(&fx, &hub, engine.clone());
        let f = finished(run(&d, &fx, blob_lease(&fx, blob, 128)).await.0);
        assert_eq!(
            (f.outcome, f.error.as_deref()),
            (Outcome::Error, Some(error_code::SANDBOX_SETUP))
        );
        assert_eq!(engine.count("create"), 0, "{:?}", engine.calls());
    });
}

/// Review P3 of T2-24: the blob inputs sit in `inputs/`, outside the running disk measurement (the writable layer
/// and `outputs/`), so what they take comes off the job's disk limit: inputs and what the job writes stay within
/// `resources.disk_mb` together (H2 §7.1 leaves the job at least 64 MiB).
#[test]
fn delivered_blob_inputs_count_against_the_disk_limit() {
    guarded(Clock::Paused, || async {
        const MIB: u64 = 1024 * 1024;
        let fx = Fx::new();
        let hub = BlobHub::new(HubAnswer::Serve);
        let blob = hub.hold(&vec![7u8; 1024 * 1024]);
        // disk_mb = 66 with a 1 MiB blob: the job may write 65 MiB. Its writable layer grows to 65.5 MiB.
        let engine = MockEngine::with(|s| s.sizes = VecDeque::from([0, 65 * MIB + MIB / 2]));
        let (d, _session) = blob_driver(&fx, &hub, engine.clone());
        let mut lease = blob_lease(&fx, blob, 66);
        lease.job.timeout_s = 3600;
        mark_t0();
        let mut job = prepare_and_start(&d, &fx, lease, CancelHandle::new()).await;
        let f = d.wait(&mut job).await.unwrap();
        assert_eq!(
            (f.outcome, f.error.as_deref()),
            (Outcome::Error, Some(error_code::DISK_LIMIT))
        );
        assert_eq!(kills(&engine), ["kill Kill at 4s"]);
        d.cleanup(job).await;

        // The same growth without a blob input is within `disk_mb`: H1's rule, unchanged.
        let engine = MockEngine::with(|s| s.sizes = VecDeque::from([0, 65 * MIB + MIB / 2]));
        let d = fx.driver(engine.clone());
        let mut lease = fx.lease();
        lease.job.resources.disk_mb = 66;
        lease.job.timeout_s = 60;
        let mut job = prepare_and_start(&d, &fx, lease, CancelHandle::new()).await;
        let f = d.wait(&mut job).await.unwrap();
        assert_eq!((f.outcome, f.error), (Outcome::TimedOut, None));
        d.cleanup(job).await;
    });
}
