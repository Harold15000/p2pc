// SPDX-License-Identifier: Apache-2.0

//! Job devices on the node (H2 spec §11.6): what the node may hand to a job that asks for a host device.
//!
//! A job gets a device only when it asked for it by name, the node's owner turned that name on (`[share] devices`,
//! off by default) and the check of this module passes. The closed list of names is [`JobDevice`], with one entry:
//! `kvm`, the host's `/dev/kvm`. Nothing here takes a path from a job: the path of a name is fixed in code.
//!
//! **The `kvm` check** ([`check_kvm`]) is the same on every profile, native Linux and WSL2 alike. The node offers
//! `kvm` only while all of these hold:
//!
//! 1. the runtime is not `runsc` (no run has tried a device with gVisor): `job_devices_unsupported`;
//! 2. `/dev/kvm`, read with `lstat`, exists (`kvm_missing`) and is the character device 10:232, never a symbolic link
//!    (`kvm_not_device`);
//! 3. its mode lets **others** read and write it (`kvm_group_only`). Podman gives a job the container's own groups,
//!    not the service user's, and runs it as unprivileged host uids that do not own the device, so only those bits
//!    reach every job;
//! 4. the agent opens it read-write as its own user (`kvm_not_openable`).
//!
//! It runs at each detection (every `Hello`, every 10 minutes, after a share change) and again when a lease that asks
//! for the device is accepted ([`DeviceGate`]). The agent never changes the mode of a device: [`Problem::hint`] tells
//! the owner what to do.
//!
//! **`containers.conf`** ([`containers_conf_devices`]). A `devices` default in a `containers.conf` that Podman reads
//! reaches **every** container, asked or not. While one is set the sandbox is not ready, so the node gets no job at
//! all; doctor names each file and the fix.
//!
//! The file reads and the `lstat`/`open` go through [`DeviceAccess`], so the tests run the real check against fakes:
//! a test cannot make a character device.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use p2pc_proto::api::{JobDevice, Platform};
use p2pc_proto::protocol::{LeaseRejectReason, MAX_SANDBOX_PROBLEMS};
use serde::Serialize;
use tokio::sync::watch;

use crate::config::{Runtime, Share};
use crate::host::Host;
use crate::platform::Problem;

/// The major number of `/dev/kvm` (the `misc` devices).
pub const KVM_MAJOR: u32 = 10;
/// The minor number of `/dev/kvm`.
pub const KVM_MINOR: u32 = 232;
/// The mode bits a job needs on a device: read and write for others.
pub const OTHERS_READ_WRITE: u32 = 0o006;

/// What kind of file a path is, as `lstat` sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    /// A character device.
    CharDevice,
    /// A symbolic link (never followed).
    Symlink,
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// Anything else: a block device, a socket, a FIFO.
    Other,
}

impl fmt::Display for FileKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::CharDevice => "a character device",
            Self::Symlink => "a symbolic link",
            Self::File => "a regular file",
            Self::Directory => "a directory",
            Self::Other => "not a character device",
        })
    }
}

/// What `lstat` says about a path that exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DeviceNode {
    /// Its kind.
    pub kind: FileKind,
    /// The device's major number (0 unless it is a device).
    pub major: u32,
    /// The device's minor number.
    pub minor: u32,
    /// The permission bits (`st_mode & 0o7777`).
    pub mode: u32,
    /// The owning group.
    pub gid: u32,
}

/// The result of `lstat` on a device path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum NodeStat {
    /// The path does not exist.
    Missing,
    /// `lstat` failed for another reason.
    Unreadable {
        /// The error.
        reason: String,
    },
    /// The path exists.
    Found(DeviceNode),
}

/// Whether the process could open a device read-write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", content = "why", rename_all = "snake_case")]
pub enum OpenCheck {
    /// It opened.
    Ok,
    /// It did not: the error.
    Failed(String),
    /// Not tried: the check does not run as the agent's user (`sudo p2pc-agent doctor`), so its answer would be
    /// about another user. Why.
    NotChecked(String),
}

/// The syscalls of the device check, behind a trait so that tests give the answers of a machine they are not.
pub trait DeviceAccess: Send + Sync + fmt::Debug + 'static {
    /// `lstat(path)`: never follows a symbolic link.
    fn lstat(&self, path: &Path) -> NodeStat;
    /// Opens `path` read-write as the process's own user, and closes it again.
    fn open_read_write(&self, path: &Path) -> Result<(), String>;
    /// The process's effective and supplementary group IDs, if they can be read.
    fn groups(&self) -> Option<Vec<u32>>;
}

/// The real machine.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemDevices;

impl DeviceAccess for SystemDevices {
    fn lstat(&self, path: &Path) -> NodeStat {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
        let meta = match std::fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return NodeStat::Missing,
            Err(e) => return NodeStat::Unreadable { reason: e.to_string() },
        };
        let file_type = meta.file_type();
        let kind = if file_type.is_symlink() {
            FileKind::Symlink
        } else if file_type.is_char_device() {
            FileKind::CharDevice
        } else if file_type.is_file() {
            FileKind::File
        } else if file_type.is_dir() {
            FileKind::Directory
        } else {
            FileKind::Other
        };
        let is_device = file_type.is_char_device() || file_type.is_block_device();
        let rdev = meta.rdev();
        NodeStat::Found(DeviceNode {
            kind,
            major: if is_device { rustix::fs::major(rdev) } else { 0 },
            minor: if is_device { rustix::fs::minor(rdev) } else { 0 },
            mode: meta.mode() & 0o7777,
            gid: meta.gid(),
        })
    }

    fn open_read_write(&self, path: &Path) -> Result<(), String> {
        // Opening `/dev/kvm` changes nothing: KVM does something only on an ioctl, and the agent sends none.
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map(drop)
            .map_err(|e| e.to_string())
    }

    fn groups(&self) -> Option<Vec<u32>> {
        let mut groups = vec![rustix::process::getegid().as_raw()];
        groups.extend(
            rustix::process::getgroups()
                .ok()?
                .into_iter()
                .map(rustix::process::Gid::as_raw),
        );
        Some(groups)
    }
}

/// Everything the `kvm` check looks at, read once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KvmFacts {
    /// `lstat("/dev/kvm")`.
    pub node: NodeStat,
    /// Whether the process opened it read-write. Tried only for the character device 10:232.
    pub open: OpenCheck,
    /// The name of the device's group, when `/etc/group` has it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Whether the user the check ran as is in the device's group; `None` when that is not known, or the check does
    /// not run as the agent's user.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_group: Option<bool>,
}

impl KvmFacts {
    /// Nothing could be read (the detection's file reads did not finish): the device is not offered.
    #[must_use]
    pub fn unknown(reason: impl Into<String>) -> Self {
        Self {
            node: NodeStat::Unreadable { reason: reason.into() },
            open: OpenCheck::NotChecked("the device could not be read".into()),
            group: None,
            in_group: None,
        }
    }
}

/// Reads the `kvm` facts of `host`. `not_the_agent`: why the open and the group membership would be about another
/// user than the agent's (doctor run with `sudo`); they are then left unchecked.
#[must_use]
pub fn kvm_facts(host: &Host, not_the_agent: Option<&str>) -> KvmFacts {
    read_kvm_facts(host, not_the_agent, true)
}

/// [`kvm_facts`]; `group_name`: whether to look the device's group up in `/etc/group`. Only doctor's text uses the
/// name, so the check at lease acceptance skips that read (FL-01 review P3 3): it does only the `lstat` and the open.
fn read_kvm_facts(host: &Host, not_the_agent: Option<&str>, group_name: bool) -> KvmFacts {
    let access = host.devices();
    let path = host.path(JobDevice::Kvm.host_path());
    let node = access.lstat(&path);
    let NodeStat::Found(found) = &node else {
        return KvmFacts {
            node,
            open: OpenCheck::NotChecked("there is no device to open".into()),
            group: None,
            in_group: None,
        };
    };
    let group = if group_name {
        host.read("/etc/group")
            .ok()
            .and_then(|text| self::group_name(&text, found.gid))
    } else {
        None
    };
    let is_kvm = found.kind == FileKind::CharDevice && (found.major, found.minor) == (KVM_MAJOR, KVM_MINOR);
    let (open, in_group) = match not_the_agent {
        Some(why) => (OpenCheck::NotChecked(why.to_string()), None),
        None => (
            if is_kvm {
                match access.open_read_write(&path) {
                    Ok(()) => OpenCheck::Ok,
                    Err(e) => OpenCheck::Failed(e),
                }
            } else {
                // Never open something that is not the device: a FIFO would block, a link leads elsewhere.
                OpenCheck::NotChecked("it is not the KVM device".into())
            },
            access.groups().map(|groups| groups.contains(&found.gid)),
        ),
    };
    KvmFacts {
        node,
        open,
        group,
        in_group,
    }
}

/// The name of group `gid` in the text of `/etc/group`.
fn group_name(etc_group: &str, gid: u32) -> Option<String> {
    etc_group.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let _password = fields.next()?;
        let id: u32 = fields.next()?.trim().parse().ok()?;
        let ok = !name.is_empty() && name.len() <= 32 && name.bytes().all(|b| b.is_ascii_graphic());
        (id == gid && ok).then(|| name.to_string())
    })
}

/// What the check says about a device the owner turned on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DeviceState {
    /// Every check passed: the node offers it.
    Offered,
    /// Every check that could run passed, but the open was not tried, because the check does not run as the agent's
    /// user. Doctor says so; the agent itself never reports this.
    OpenNotChecked {
        /// Why.
        why: String,
    },
    /// A check failed: which, and its fix.
    Failed(Problem),
}

impl DeviceState {
    /// Whether the node offers the device: only with every check passed.
    #[must_use]
    pub fn is_offered(&self) -> bool {
        matches!(self, Self::Offered)
    }

    /// The failed check, if any.
    #[must_use]
    pub fn problem(&self) -> Option<&Problem> {
        match self {
            Self::Failed(problem) => Some(problem),
            _ => None,
        }
    }
}

/// The fix of `kvm_group_only` on native Linux (H2 §11.6 "Doctor"). The agent never applies it.
pub const KVM_GROUP_ONLY_FIX_LINUX: &str = "add a udev rule `KERNEL==\"kvm\", MODE=\"0666\"`, which gives KVM to every \
     local user (for example in /etc/udev/rules.d/99-p2pc-kvm.rules, then `sudo udevadm control --reload` and `sudo \
     udevadm trigger /dev/kvm`). The agent never changes the mode itself";

/// The fix of `kvm_group_only` on WSL2 (H2 §11.6 "Doctor"). The agent never applies it.
pub const KVM_GROUP_ONLY_FIX_WSL2: &str = "add a boot step in the node distro that sets 0666 (`chmod 0666 /dev/kvm` at \
     every start of the distro). Warning: the WSL2 VM's `/dev` may be shared by every distro of that Windows user, so \
     the change would reach all of them (not verified). The agent never changes the mode itself";

/// How to turn a device off again, for the fixes that the owner may not want to apply.
const OR_TURN_IT_OFF: &str = "or stop offering it: `p2pc-agent share set --devices none`";

/// The `kvm` check of H2 §11.6, over facts read with [`kvm_facts`]. The verdict does not depend on `platform`: only
/// the fix of `kvm_group_only` does.
#[must_use]
pub fn check_kvm(runtime: Runtime, platform: Platform, facts: &KvmFacts) -> DeviceState {
    let path = JobDevice::Kvm.host_path();
    let fail = |code: &'static str, detail: String, hint: String| DeviceState::Failed(Problem::new(code, detail, hint));
    if runtime == Runtime::Runsc {
        return fail(
            "job_devices_unsupported",
            "the runtime is runsc (gVisor), and no run has tried a job device with it".into(),
            format!("set runtime = \"crun\" in agent.toml, {OR_TURN_IT_OFF}"),
        );
    }
    let node = match &facts.node {
        NodeStat::Missing => {
            return fail(
                "kvm_missing",
                format!("{path} does not exist"),
                "KVM is not available on this machine: virtualization is off in the firmware (turn on Intel VT-x or \
                 AMD-V), the module is not loaded (`sudo modprobe kvm_intel` or `sudo modprobe kvm_amd`), or nested \
                 virtualization is off (in a virtual machine, and on WSL2)"
                    .into(),
            );
        }
        NodeStat::Unreadable { reason } => {
            return fail(
                "kvm_not_device",
                format!("{path} cannot be read: {reason}"),
                format!("check that /dev is mounted and readable by the agent's user, {OR_TURN_IT_OFF}"),
            );
        }
        NodeStat::Found(node) => node,
    };
    if node.kind != FileKind::CharDevice || (node.major, node.minor) != (KVM_MAJOR, KVM_MINOR) {
        let what = if node.kind == FileKind::CharDevice {
            format!("the character device {}:{}", node.major, node.minor)
        } else {
            node.kind.to_string()
        };
        return fail(
            "kvm_not_device",
            format!("{path} is {what}, not the KVM character device {KVM_MAJOR}:{KVM_MINOR}"),
            format!(
                "something replaced the device node: remove it and load the kvm module again, or restart the \
                 machine, {OR_TURN_IT_OFF}"
            ),
        );
    }
    if node.mode & OTHERS_READ_WRITE != OTHERS_READ_WRITE {
        let group = facts
            .group
            .as_ref()
            .map_or_else(|| format!("gid {}", node.gid), |name| format!("`{name}`"));
        let membership = match facts.in_group {
            Some(true) => format!("the agent's user is in group {group}, but a job is not"),
            Some(false) => format!("the agent's user is not in group {group}, and a job never is"),
            None => format!("whether the agent's user is in group {group} was not checked"),
        };
        return fail(
            "kvm_group_only",
            format!(
                "{path} has mode {:04o} (group {group}): others cannot read and write it, and a job runs as neither \
                 its owner nor its group; {membership}",
                node.mode
            ),
            match platform {
                Platform::Linux => KVM_GROUP_ONLY_FIX_LINUX,
                Platform::Wsl2 => KVM_GROUP_ONLY_FIX_WSL2,
            }
            .into(),
        );
    }
    match &facts.open {
        OpenCheck::Ok => DeviceState::Offered,
        OpenCheck::Failed(error) => fail(
            "kvm_not_openable",
            format!("the agent's user cannot open {path} read-write: {error}"),
            format!(
                "check that no security policy (SELinux, AppArmor, a device cgroup) refuses it for the agent's user, \
                 {OR_TURN_IT_OFF}"
            ),
        ),
        OpenCheck::NotChecked(why) => DeviceState::OpenNotChecked { why: why.clone() },
    }
}

/// Reads the facts of `device` on `host` and checks them: the whole check, as the agent's own user. It does not look
/// the device's group up in `/etc/group` (a failure names it by gid): this runs at lease acceptance, on the runtime.
#[must_use]
pub fn check_device(host: &Host, runtime: Runtime, platform: Platform, device: JobDevice) -> DeviceState {
    match device {
        JobDevice::Kvm => check_kvm(runtime, platform, &read_kvm_facts(host, None, false)),
    }
}

/// A device the owner turned on, as `p2pc-agent doctor` and `p2pc-agent inventory --json` show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceReport {
    /// Its name in the closed list.
    pub name: JobDevice,
    /// The verdict of its check.
    #[serde(flatten)]
    pub state: DeviceState,
}

/// The verdict of each device in `opted_in`, in the closed list's order, each once.
#[must_use]
pub fn report(opted_in: &[JobDevice], runtime: Runtime, platform: Platform, kvm: &KvmFacts) -> Vec<DeviceReport> {
    JobDevice::ALL
        .into_iter()
        .filter(|device| opted_in.contains(device))
        .map(|name| DeviceReport {
            name,
            state: match name {
                JobDevice::Kvm => check_kvm(runtime, platform, kvm),
            },
        })
        .collect()
}

/// The names the node offers now: `Inventory.devices` (H2 §11.6 "Protocol").
#[must_use]
pub fn offered(reports: &[DeviceReport]) -> Vec<String> {
    reports
        .iter()
        .filter(|r| r.state.is_offered())
        .map(|r| r.name.as_str().to_string())
        .collect()
}

/// Parses `p2pc-agent share set --devices`: `none`, or names of the closed list separated by commas.
///
/// # Errors
/// A name that is not in the closed list, or one given twice. The message names the list; it never suggests a path.
pub fn parse_share_devices(s: &str) -> Result<Vec<JobDevice>, String> {
    if s == "none" {
        return Ok(Vec::new());
    }
    let known = || {
        JobDevice::ALL
            .iter()
            .map(|d| format!("`{d}`"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut devices = Vec::new();
    for name in s.split(',') {
        let Some(device) = JobDevice::from_name(name) else {
            return Err(format!(
                "unknown device: expected \"none\" or names separated by commas from this list: {}",
                known()
            ));
        };
        if devices.contains(&device) {
            return Err(format!("`{device}` is listed twice"));
        }
        devices.push(device);
    }
    Ok(devices)
}

/// The value of `p2pc-agent share set --devices`: see [`parse_share_devices`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareDevices(pub Vec<JobDevice>);

impl std::str::FromStr for ShareDevices {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_share_devices(s).map(Self)
    }
}

// --- Lease acceptance --------------------------------------------------------------------------------------------

/// The check at lease acceptance (H2 §11.6 "Lease acceptance"): the share in force and the machine as they are now,
/// not as the last detection saw them.
#[derive(Debug, Clone)]
pub struct DeviceGate {
    share: watch::Receiver<Share>,
    host: Host,
    runtime: Runtime,
    platform: Platform,
}

impl DeviceGate {
    /// A gate over the owner's live share (`p2pc-agent share set` changes it while the agent runs).
    #[must_use]
    pub fn new(share: watch::Receiver<Share>, host: Host, runtime: Runtime, platform: Platform) -> Self {
        Self {
            share,
            host,
            runtime,
            platform,
        }
    }

    /// The devices a lease gets, from the names its job asks for.
    ///
    /// # Errors
    /// `invalid_job` for a name outside the closed list; `device_unavailable` when a requested device is not turned
    /// on (any more), or its check fails now.
    pub fn admit(&self, requested: &[String]) -> Result<Vec<JobDevice>, LeaseRejectReason> {
        let mut devices = JobDevice::parse_all(requested).ok_or(LeaseRejectReason::InvalidJob)?;
        if devices.is_empty() {
            return Ok(devices);
        }
        // The job's validation already refused a name given twice; here it simply counts once.
        devices.dedup();
        let opted_in = self.share.borrow().devices.clone();
        for device in &devices {
            if !opted_in.contains(device) {
                tracing::info!(%device, "a lease asks for a device the owner has not turned on");
                return Err(LeaseRejectReason::DeviceUnavailable);
            }
            let state = check_device(&self.host, self.runtime, self.platform, *device);
            if !state.is_offered() {
                let code = state.problem().map_or("not_checked", |p| p.code);
                tracing::warn!(%device, code, "a lease asks for a device whose check fails now");
                return Err(LeaseRejectReason::DeviceUnavailable);
            }
        }
        Ok(devices)
    }
}

// --- containers.conf ---------------------------------------------------------------------------------------------

/// The fix of `containers_conf_devices` (H2 §11.6). The agent never applies it. An agent builds its sandbox driver
/// once, at start (`node::build`): one that started while the line was there reports the node ready again at its
/// next detection, but takes leases only after a restart, as with every other §9.0 problem.
pub const CONTAINERS_CONF_DEVICES_FIX: &str = "delete that `devices` line and use `p2pc-agent share set --devices kvm` \
     instead: a job then gets the device only when it asks for it. The node is ready again at the agent's next \
     detection (at most 10 minutes); an agent that started while the line was there runs jobs again only after a \
     restart, so restart it";

/// Most drop-in files read from one directory.
const MAX_DROP_INS: usize = 256;

/// Where Podman looks for `containers.conf`, from the environment the agent gives it (its own).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ContainersConfEnv {
    /// `CONTAINERS_CONF`: when set, Podman reads this file instead of the system's and the user's.
    pub containers_conf: Option<PathBuf>,
    /// `CONTAINERS_CONF_OVERRIDE`: a file Podman reads last, whatever else is set.
    pub containers_conf_override: Option<PathBuf>,
    /// `XDG_CONFIG_HOME`.
    pub xdg_config_home: Option<PathBuf>,
    /// `HOME`.
    pub home: Option<PathBuf>,
}

impl ContainersConfEnv {
    /// The agent's own environment, which Podman inherits.
    #[must_use]
    pub fn system() -> Self {
        let var = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
        Self {
            containers_conf: var("CONTAINERS_CONF"),
            containers_conf_override: var("CONTAINERS_CONF_OVERRIDE"),
            xdg_config_home: var("XDG_CONFIG_HOME"),
            home: var("HOME"),
        }
    }

    /// The user's configuration directory for containers: `$XDG_CONFIG_HOME/containers`, else
    /// `$HOME/.config/containers`.
    fn user_dir(&self) -> Option<PathBuf> {
        self.xdg_config_home
            .clone()
            .or_else(|| self.home.as_ref().map(|home| home.join(".config")))
            .map(|config| config.join("containers"))
    }
}

/// What one `containers.conf` file says about `devices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfDevices {
    /// The file.
    pub file: String,
    /// The `devices` default it sets; empty when the file could not be read or understood.
    pub devices: Vec<String>,
    /// Why the file could not be read or understood, when it could not: the agent then cannot tell whether it sets a
    /// default, and treats it as one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unreadable: Option<String>,
}

/// The `containers.conf` files Podman may read for the user that runs it, in its order (containers.conf(5)): the
/// system files and their drop-ins, then the user's own and its drop-ins; with `CONTAINERS_CONF` set, that file
/// instead of all of them; and `CONTAINERS_CONF_OVERRIDE` last. The drop-in directories of every Podman version are
/// listed, and the user's files whether Podman runs rootless or not: a file Podman would not read can only make the
/// node not ready, never hand a device to a job.
#[must_use]
pub fn containers_conf_paths(env: &ContainersConfEnv) -> Vec<ConfPath> {
    const DROP_INS: [&str; 3] = [
        "containers.conf.d",
        "containers.rootless.conf.d",
        "containers.rootful.conf.d",
    ];
    let mut paths = Vec::new();
    match &env.containers_conf {
        Some(file) => paths.push(ConfPath::File(file.clone())),
        None => {
            let mut dirs = vec![PathBuf::from("/usr/share/containers"), PathBuf::from("/etc/containers")];
            dirs.extend(env.user_dir());
            for dir in dirs {
                paths.push(ConfPath::File(dir.join("containers.conf")));
                for drop_in in DROP_INS {
                    paths.push(ConfPath::DropIns(dir.join(drop_in)));
                }
            }
        }
    }
    if let Some(file) = &env.containers_conf_override {
        paths.push(ConfPath::File(file.clone()));
    }
    paths
}

/// One place Podman reads configuration from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfPath {
    /// One file.
    File(PathBuf),
    /// Every `*.conf` file of a directory, in name order.
    DropIns(PathBuf),
}

/// Every `containers.conf` that sets a `devices` default for the containers of the user that runs Podman, or that the
/// agent cannot read (so it cannot tell): H2 §11.6 `containers_conf_devices`. Empty means none does.
#[must_use]
pub fn containers_conf_devices(host: &Host, env: &ContainersConfEnv) -> Vec<ConfDevices> {
    let mut found = Vec::new();
    for path in containers_conf_paths(env) {
        match path {
            ConfPath::File(file) => found.extend(read_conf(host, &file)),
            // A directory that cannot be listed completely fails closed: a `*.conf` file it hides could set a default.
            ConfPath::DropIns(dir) => match host.list_dir_complete(&dir, MAX_DROP_INS) {
                Ok(names) => {
                    for name in names {
                        if name.ends_with(".conf") {
                            found.extend(read_conf(host, &dir.join(name)));
                        }
                    }
                }
                Err(why) => found.push(ConfDevices {
                    file: dir.display().to_string(),
                    devices: Vec::new(),
                    unreadable: Some(why),
                }),
            },
        }
    }
    found
}

/// What the file at `path` says about `devices`: `None` when it is missing or sets none.
fn read_conf(host: &Host, path: &Path) -> Option<ConfDevices> {
    let file = path.display().to_string();
    let unreadable = |why: String| {
        Some(ConfDevices {
            file: file.clone(),
            devices: Vec::new(),
            unreadable: Some(why),
        })
    };
    let text = match host.read(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => return unreadable(e.to_string()),
    };
    let doc: toml::Table = match text.parse() {
        Ok(doc) => doc,
        // The parse error could quote the file's lines: say only that it is not valid.
        Err(_) => return unreadable("it is not valid TOML".into()),
    };
    // Podman's TOML decoder matches table and key names without regard to case (FL-01 review P3 1): so does this, and
    // every spelling found counts.
    fn named<'t>(table: &'t toml::Table, name: &str) -> Vec<&'t toml::Value> {
        table
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
            .collect()
    }
    let mut devices = Vec::new();
    for containers in named(&doc, "containers").into_iter().filter_map(toml::Value::as_table) {
        for value in named(containers, "devices") {
            let toml::Value::Array(entries) = value else {
                return unreadable("its `devices` is not a list".into());
            };
            devices.extend(
                entries
                    .iter()
                    // The other form of an entry is an option table (`{append = true}`): not a device.
                    .filter_map(|e| e.as_str())
                    .map(crate::inventory::clean),
            );
        }
    }
    (!devices.is_empty()).then_some(ConfDevices {
        file,
        devices,
        unreadable: None,
    })
}

/// Most `containers_conf_devices` problems reported, the last one counting the files past the others (FL-01 review
/// P3 2): the inventory refuses more than [`MAX_SANDBOX_PROBLEMS`] problems in all, and a refused inventory keeps the
/// last one, which could say ready.
pub const MAX_CONF_PROBLEMS: usize = 8;
// Room for every other §9.0 problem next to them.
const _: () = assert!(MAX_CONF_PROBLEMS < MAX_SANDBOX_PROBLEMS / 2);

/// The §9.0 problem of each file in `found`: blocking, so the sandbox is not ready while one is there. Past
/// [`MAX_CONF_PROBLEMS`] files, the first ones are named and one more problem counts the rest.
#[must_use]
pub fn containers_conf_problems(found: &[ConfDevices]) -> Vec<Problem> {
    let named = if found.len() > MAX_CONF_PROBLEMS {
        MAX_CONF_PROBLEMS - 1
    } else {
        found.len()
    };
    let mut problems: Vec<Problem> = found[..named]
        .iter()
        .map(|conf| {
            let detail = match &conf.unreadable {
                None => format!(
                    "{} sets a `devices` default ({}), which Podman gives to every container, so every job would get \
                     it whether it asked or not",
                    conf.file,
                    conf.devices.join(", ")
                ),
                Some(why) => format!(
                    "{} cannot be checked for a `devices` default ({why}), so the agent cannot tell that jobs get no \
                     device they did not ask for",
                    conf.file
                ),
            };
            let hint = match &conf.unreadable {
                None => format!("in {}: {CONTAINERS_CONF_DEVICES_FIX}", conf.file),
                Some(_) => format!(
                    "make {} a valid file (or a drop-in directory of at most {MAX_DROP_INS} entries) that the agent's \
                     user can read, with no `devices` line; for KVM use `p2pc-agent share set --devices kvm` instead",
                    conf.file
                ),
            };
            Problem::new("containers_conf_devices", detail, hint)
        })
        .collect();
    let more = found.len() - named;
    if more > 0 {
        problems.push(Problem::new(
            "containers_conf_devices",
            format!(
                "and {more} more files set a `devices` default or cannot be checked (the first ones are listed above)"
            ),
            format!(
                "fix the files above, then run `p2pc-agent doctor` again to see the rest; {CONTAINERS_CONF_DEVICES_FIX}"
            ),
        ));
    }
    problems
}

/// A [`Host`] wired to a scripted [`DeviceAccess`], for the tests of this crate and its integration tests.
#[derive(Debug, Clone)]
pub struct FakeDevices {
    state: Arc<std::sync::Mutex<FakeState>>,
}

#[derive(Debug, Clone)]
struct FakeState {
    node: NodeStat,
    open: Result<(), String>,
    groups: Option<Vec<u32>>,
    lstats: u64,
    opens: u64,
}

impl FakeDevices {
    /// A machine whose `/dev/kvm` is `node`, which the process can open, and whose user is in groups 1000 and 100.
    #[must_use]
    pub fn new(node: NodeStat) -> Self {
        Self {
            state: Arc::new(std::sync::Mutex::new(FakeState {
                node,
                open: Ok(()),
                groups: Some(vec![1000, 100]),
                lstats: 0,
                opens: 0,
            })),
        }
    }

    /// The usable device: `crw-rw-rw- root kvm 10, 232`.
    #[must_use]
    pub fn usable() -> Self {
        Self::new(NodeStat::Found(Self::kvm_node(0o666)))
    }

    /// The KVM character device with permission bits `mode`, owned by group 993.
    #[must_use]
    pub fn kvm_node(mode: u32) -> DeviceNode {
        DeviceNode {
            kind: FileKind::CharDevice,
            major: KVM_MAJOR,
            minor: KVM_MINOR,
            mode,
            gid: 993,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FakeState> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Replaces what `lstat` answers from now on.
    pub fn set_node(&self, node: NodeStat) {
        self.lock().node = node;
    }

    /// Makes the open fail with `error`, or work again.
    pub fn set_open(&self, open: Result<(), String>) {
        self.lock().open = open;
    }

    /// Sets the process's groups.
    pub fn set_groups(&self, groups: Option<Vec<u32>>) {
        self.lock().groups = groups;
    }

    /// How many times the device was opened.
    #[must_use]
    pub fn opens(&self) -> u64 {
        self.lock().opens
    }

    /// How many times the device was looked at (`lstat`).
    #[must_use]
    pub fn lstats(&self) -> u64 {
        self.lock().lstats
    }
}

impl DeviceAccess for FakeDevices {
    fn lstat(&self, _path: &Path) -> NodeStat {
        let mut state = self.lock();
        state.lstats += 1;
        state.node.clone()
    }

    fn open_read_write(&self, _path: &Path) -> Result<(), String> {
        let mut state = self.lock();
        state.opens += 1;
        state.open.clone()
    }

    fn groups(&self) -> Option<Vec<u32>> {
        self.lock().groups.clone()
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn facts(node: NodeStat) -> KvmFacts {
        KvmFacts {
            node,
            open: OpenCheck::Ok,
            group: Some("kvm".into()),
            in_group: Some(false),
        }
    }

    fn found(node: DeviceNode) -> NodeStat {
        NodeStat::Found(node)
    }

    fn code(state: &DeviceState) -> &'static str {
        match state {
            DeviceState::Offered => "offered",
            DeviceState::OpenNotChecked { .. } => "open_not_checked",
            DeviceState::Failed(problem) => problem.code,
        }
    }

    /// Every case of the check, each with the code it must give.
    fn cases() -> Vec<(&'static str, Runtime, KvmFacts, &'static str)> {
        let kvm = FakeDevices::kvm_node;
        let with_open = |open: OpenCheck| KvmFacts {
            open,
            ..facts(found(kvm(0o666)))
        };
        vec![
            ("the open device", Runtime::Crun, facts(found(kvm(0o666))), "offered"),
            (
                "world-writable with more bits",
                Runtime::Crun,
                facts(found(kvm(0o777))),
                "offered",
            ),
            (
                "runsc",
                Runtime::Runsc,
                facts(found(kvm(0o666))),
                "job_devices_unsupported",
            ),
            (
                "runsc without a device",
                Runtime::Runsc,
                facts(NodeStat::Missing),
                "job_devices_unsupported",
            ),
            ("no device", Runtime::Crun, facts(NodeStat::Missing), "kvm_missing"),
            (
                "lstat fails",
                Runtime::Crun,
                facts(NodeStat::Unreadable {
                    reason: "Permission denied".into(),
                }),
                "kvm_not_device",
            ),
            (
                "a symbolic link",
                Runtime::Crun,
                facts(found(DeviceNode {
                    kind: FileKind::Symlink,
                    major: 0,
                    minor: 0,
                    mode: 0o777,
                    gid: 0,
                })),
                "kvm_not_device",
            ),
            (
                "a regular file",
                Runtime::Crun,
                facts(found(DeviceNode {
                    kind: FileKind::File,
                    major: 0,
                    minor: 0,
                    mode: 0o666,
                    gid: 0,
                })),
                "kvm_not_device",
            ),
            (
                "another character device (/dev/null is 1:3)",
                Runtime::Crun,
                facts(found(DeviceNode {
                    major: 1,
                    minor: 3,
                    ..kvm(0o666)
                })),
                "kvm_not_device",
            ),
            (
                "the right major, another minor",
                Runtime::Crun,
                facts(found(DeviceNode {
                    minor: 231,
                    ..kvm(0o666)
                })),
                "kvm_not_device",
            ),
            (
                "group only: crw-rw----",
                Runtime::Crun,
                facts(found(kvm(0o660))),
                "kvm_group_only",
            ),
            (
                "others read only",
                Runtime::Crun,
                facts(found(kvm(0o664))),
                "kvm_group_only",
            ),
            (
                "others write only",
                Runtime::Crun,
                facts(found(kvm(0o662))),
                "kvm_group_only",
            ),
            ("owner only", Runtime::Crun, facts(found(kvm(0o600))), "kvm_group_only"),
            (
                "the open fails",
                Runtime::Crun,
                with_open(OpenCheck::Failed("Permission denied (os error 13)".into())),
                "kvm_not_openable",
            ),
            (
                "the open was not tried",
                Runtime::Crun,
                with_open(OpenCheck::NotChecked("doctor runs as uid 0".into())),
                "open_not_checked",
            ),
        ]
    }

    /// SI-H2-23 (H2 §11.6 "The `kvm` check"): a node offers `kvm` only when the runtime is not `runsc`, `/dev/kvm` is
    /// the character device 10:232 and not a symbolic link, others may read and write it, and the agent opened it.
    /// Each failure has its own code, and only the fully passed check offers the device.
    #[test]
    fn the_kvm_check_passes_only_with_every_condition() {
        for (name, runtime, facts, want) in cases() {
            let state = check_kvm(runtime, Platform::Linux, &facts);
            assert_eq!(code(&state), want, "{name}");
            assert_eq!(state.is_offered(), want == "offered", "{name}");
            if let Some(problem) = state.problem() {
                assert!(!problem.detail.is_empty() && !problem.hint.is_empty(), "{name}");
            }
        }
    }

    /// SI-H2-23 (H2 §11.6: "the same on every profile"): WSL2 gets no special case. Every case gives the same verdict
    /// on both platforms; a group-only `/dev/kvm`, as a WSL2 distro with systemd-udev shows it, is not offered there
    /// either.
    #[test]
    fn the_check_is_the_same_on_linux_and_wsl2() {
        for (name, runtime, facts, _) in cases() {
            let linux = check_kvm(runtime, Platform::Linux, &facts);
            let wsl2 = check_kvm(runtime, Platform::Wsl2, &facts);
            assert_eq!(code(&linux), code(&wsl2), "{name}");
            assert_eq!(linux.is_offered(), wsl2.is_offered(), "{name}");
            // Only the fix of `kvm_group_only` names the platform.
            if code(&linux) != "kvm_group_only" {
                assert_eq!(linux, wsl2, "{name}");
            }
        }
        let group_only = facts(found(FakeDevices::kvm_node(0o660)));
        assert!(!check_kvm(Runtime::Crun, Platform::Wsl2, &group_only).is_offered());
    }

    /// SI-H2-23 (H2 §11.6 "Doctor"): the fix of `kvm_group_only`, word for word: a udev rule on native Linux, which
    /// gives KVM to every local user; a boot step on WSL2, with the warning about the VM's shared `/dev`. The detail
    /// says whether the agent's user is in the device's group. No fix asks the agent to change the mode.
    #[test]
    fn kvm_group_only_says_the_fix_of_each_platform_and_the_membership() {
        let mut f = facts(found(FakeDevices::kvm_node(0o660)));
        let problem = |f: &KvmFacts, platform| check_kvm(Runtime::Crun, platform, f).problem().cloned().unwrap();
        let linux = problem(&f, Platform::Linux);
        assert_eq!(linux.code, "kvm_group_only");
        assert!(
            linux
                .hint
                .contains("a udev rule `KERNEL==\"kvm\", MODE=\"0666\"`, which gives KVM to every local user"),
            "{}",
            linux.hint
        );
        let wsl2 = problem(&f, Platform::Wsl2);
        assert!(
            wsl2.hint.contains("a boot step in the node distro that sets 0666"),
            "{}",
            wsl2.hint
        );
        assert!(
            wsl2.hint.contains(
                "the WSL2 VM's `/dev` may be shared by every distro of that Windows user, so the change would reach \
                 all of them (not verified)"
            ),
            "{}",
            wsl2.hint
        );
        assert!(!wsl2.hint.contains("udev"), "{}", wsl2.hint);
        for hint in [&linux.hint, &wsl2.hint] {
            assert!(hint.contains("The agent never changes the mode itself"), "{hint}");
        }
        assert!(linux.detail.contains("mode 0660"), "{}", linux.detail);
        assert!(
            linux.detail.contains("the agent's user is not in group `kvm`"),
            "{}",
            linux.detail
        );
        f.in_group = Some(true);
        assert!(
            problem(&f, Platform::Linux)
                .detail
                .contains("the agent's user is in group `kvm`, but a job is not")
        );
        // Unknown membership (doctor as another user) and a group without a name.
        f.in_group = None;
        f.group = None;
        let unknown = problem(&f, Platform::Linux);
        assert!(
            unknown
                .detail
                .contains("whether the agent's user is in group gid 993 was not checked"),
            "{}",
            unknown.detail
        );
    }

    /// SI-H2-23: the facts are read with `lstat` and one open, through the seam. The open is tried only for the KVM
    /// device itself, never for a link or another file, and never when the check does not run as the agent's user.
    #[test]
    fn the_facts_come_from_lstat_and_one_open() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("etc")).unwrap();
        fs::write(dir.path().join("etc/group"), "root:x:0:\nkvm:x:993:someone\nbad\n").unwrap();
        let fake = FakeDevices::usable();
        let host = Host::with_root(dir.path()).with_devices(Arc::new(fake.clone()));
        let facts = kvm_facts(&host, None);
        assert_eq!(facts.open, OpenCheck::Ok);
        assert_eq!(facts.group.as_deref(), Some("kvm"));
        assert_eq!(facts.in_group, Some(false));
        assert_eq!(fake.opens(), 1);
        assert!(check_kvm(Runtime::Crun, Platform::Linux, &facts).is_offered());

        fake.set_groups(Some(vec![1000, 993]));
        assert_eq!(kvm_facts(&host, None).in_group, Some(true));
        fake.set_open(Err("Permission denied (os error 13)".into()));
        let facts = kvm_facts(&host, None);
        assert_eq!(
            code(&check_kvm(Runtime::Crun, Platform::Linux, &facts)),
            "kvm_not_openable"
        );

        // Not the device: nothing is opened.
        let before = fake.opens();
        for node in [
            NodeStat::Missing,
            found(DeviceNode {
                kind: FileKind::Symlink,
                ..FakeDevices::kvm_node(0o777)
            }),
            found(DeviceNode {
                major: 1,
                minor: 3,
                ..FakeDevices::kvm_node(0o666)
            }),
        ] {
            fake.set_node(node);
            assert!(matches!(kvm_facts(&host, None).open, OpenCheck::NotChecked(_)));
        }
        assert_eq!(fake.opens(), before);

        // As another user: neither the open nor the membership is about the agent, so neither is checked.
        fake.set_node(found(FakeDevices::kvm_node(0o666)));
        let facts = kvm_facts(&host, Some("doctor runs as uid 0"));
        assert_eq!(facts.open, OpenCheck::NotChecked("doctor runs as uid 0".into()));
        assert_eq!(facts.in_group, None);
        assert_eq!(fake.opens(), before);
        let state = check_kvm(Runtime::Crun, Platform::Linux, &facts);
        assert_eq!(code(&state), "open_not_checked");
        assert!(!state.is_offered(), "an unchecked device is never put in the inventory");
    }

    /// SI-H2-23: on the real filesystem, `lstat` never follows a symbolic link, and a regular file named `kvm` is not
    /// the device.
    #[test]
    fn the_real_lstat_does_not_follow_a_link() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("dev")).unwrap();
        let host = Host::with_root(dir.path());
        assert_eq!(kvm_facts(&host, None).node, NodeStat::Missing);
        assert_eq!(
            code(&check_device(&host, Runtime::Crun, Platform::Linux, JobDevice::Kvm)),
            "kvm_missing"
        );

        fs::write(dir.path().join("dev/kvm"), b"").unwrap();
        let facts = kvm_facts(&host, None);
        assert!(matches!(&facts.node, NodeStat::Found(n) if n.kind == FileKind::File));
        assert!(matches!(facts.open, OpenCheck::NotChecked(_)), "a file is never opened");
        assert_eq!(
            code(&check_kvm(Runtime::Crun, Platform::Linux, &facts)),
            "kvm_not_device"
        );

        // A link to a real character device: `lstat` sees the link.
        fs::remove_file(dir.path().join("dev/kvm")).unwrap();
        std::os::unix::fs::symlink("/dev/null", dir.path().join("dev/kvm")).unwrap();
        let facts = kvm_facts(&host, None);
        assert!(matches!(&facts.node, NodeStat::Found(n) if n.kind == FileKind::Symlink));
        assert_eq!(
            code(&check_kvm(Runtime::Crun, Platform::Linux, &facts)),
            "kvm_not_device"
        );

        // The real `/dev/null` is a character device, numbered 1:3: the numbers are read, and they are not KVM's.
        let NodeStat::Found(null) = SystemDevices.lstat(Path::new("/dev/null")) else {
            panic!("/dev/null is missing");
        };
        assert_eq!((null.kind, null.major, null.minor), (FileKind::CharDevice, 1, 3));
    }

    /// SI-H2-23 (H2 §11.6 "Opt-in per node"): `share set --devices` takes names of the closed list or `none`, and
    /// refuses anything else, a path included, without repeating it as something to try.
    #[test]
    fn share_devices_are_names_of_the_closed_list() {
        assert_eq!(parse_share_devices("kvm"), Ok(vec![JobDevice::Kvm]));
        assert_eq!(parse_share_devices("none"), Ok(Vec::new()));
        for bad in [
            "", "fuse", "/dev/kvm", "KVM", "kvm,", "kvm,fuse", "all", "kvm none", "none,kvm",
        ] {
            let e = parse_share_devices(bad).unwrap_err();
            assert!(e.contains("`kvm`"), "{bad:?}: {e}");
            assert!(!e.contains("/dev"), "{bad:?}: {e}");
        }
        assert_eq!(parse_share_devices("kvm,kvm").unwrap_err(), "`kvm` is listed twice");
    }

    /// SI-H2-23: the inventory lists a device only when its owner turned it on **and** its check passed; a device
    /// whose open was not tried is not offered.
    #[test]
    fn only_an_opted_in_device_that_passes_is_offered() {
        let usable = facts(found(FakeDevices::kvm_node(0o666)));
        let on = [JobDevice::Kvm];
        let of = |opted: &[JobDevice], runtime, kvm: &KvmFacts| offered(&report(opted, runtime, Platform::Linux, kvm));
        assert_eq!(of(&on, Runtime::Crun, &usable), ["kvm"]);
        // Off by default: a usable device is not offered until the owner turns it on.
        assert!(of(&[], Runtime::Crun, &usable).is_empty());
        assert!(of(&on, Runtime::Runsc, &usable).is_empty());
        assert!(of(&on, Runtime::Crun, &facts(found(FakeDevices::kvm_node(0o660)))).is_empty());
        assert!(of(&on, Runtime::Crun, &facts(NodeStat::Missing)).is_empty());
        let unchecked = KvmFacts {
            open: OpenCheck::NotChecked("doctor runs as uid 0".into()),
            ..usable.clone()
        };
        assert!(of(&on, Runtime::Crun, &unchecked).is_empty());
        // Listed twice in a hand-written share: reported once.
        assert_eq!(of(&[JobDevice::Kvm, JobDevice::Kvm], Runtime::Crun, &usable), ["kvm"]);
    }

    fn gate(fake: &FakeDevices, share: &Share, runtime: Runtime) -> (DeviceGate, watch::Sender<Share>) {
        let (tx, rx) = watch::channel(share.clone());
        let host = Host::with_root("/nonexistent-p2pc-test-root").with_devices(Arc::new(fake.clone()));
        (DeviceGate::new(rx, host, runtime, Platform::Linux), tx)
    }

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(ToString::to_string).collect()
    }

    /// SI-H2-23 (H2 §11.6 "Lease acceptance"): the check runs again when a lease is accepted, against the share in
    /// force and the machine as they are then. A name outside the closed list is `invalid_job`; a device that is not
    /// turned on, was turned off, or whose check fails now is `device_unavailable`.
    #[test]
    fn the_gate_checks_again_at_lease_acceptance() {
        use LeaseRejectReason::{DeviceUnavailable, InvalidJob};
        let fake = FakeDevices::usable();
        let on = Share {
            devices: vec![JobDevice::Kvm],
            ..Share::default()
        };
        let (g, share) = gate(&fake, &on, Runtime::Crun);
        assert_eq!(g.admit(&names(&["kvm"])), Ok(vec![JobDevice::Kvm]));
        // A lease without devices gets none, and nothing is checked for it.
        let opens = fake.opens();
        assert_eq!(g.admit(&[]), Ok(Vec::new()));
        assert_eq!(fake.opens(), opens);
        // Names are parsed strictly.
        for bad in [&["fuse"][..], &["/dev/kvm"], &["kvm", "/dev/sda"], &["KVM"], &[""]] {
            assert_eq!(g.admit(&names(bad)), Err(InvalidJob), "{bad:?}");
        }
        assert_eq!(g.admit(&names(&["kvm", "kvm"])), Ok(vec![JobDevice::Kvm]), "once");
        // The machine changed since the last detection.
        fake.set_node(found(FakeDevices::kvm_node(0o660)));
        assert_eq!(g.admit(&names(&["kvm"])), Err(DeviceUnavailable));
        fake.set_node(NodeStat::Missing);
        assert_eq!(g.admit(&names(&["kvm"])), Err(DeviceUnavailable));
        fake.set_node(found(FakeDevices::kvm_node(0o666)));
        fake.set_open(Err("Permission denied (os error 13)".into()));
        assert_eq!(g.admit(&names(&["kvm"])), Err(DeviceUnavailable));
        fake.set_open(Ok(()));
        assert_eq!(g.admit(&names(&["kvm"])), Ok(vec![JobDevice::Kvm]));
        // The owner turned it off (`share set --devices none`): no lease gets it from that moment.
        share.send_replace(Share::default());
        assert_eq!(g.admit(&names(&["kvm"])), Err(DeviceUnavailable));
        // Off by default, and never with runsc.
        let (off, _keep) = gate(&fake, &Share::default(), Runtime::Crun);
        assert_eq!(off.admit(&names(&["kvm"])), Err(DeviceUnavailable));
        let (runsc, _keep) = gate(&fake, &on, Runtime::Runsc);
        assert_eq!(runsc.admit(&names(&["kvm"])), Err(DeviceUnavailable));
    }

    /// FL-01 review P3 3: the check at lease acceptance does only the `lstat` and the open. It never reads
    /// `/etc/group`, which can be large and is only for doctor's text: its `kvm_group_only` names the group by gid.
    /// Doctor and the detection still name it.
    #[test]
    fn the_check_at_lease_acceptance_does_not_read_etc_group() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("etc")).unwrap();
        fs::write(dir.path().join("etc/group"), "kvm:x:993:\n").unwrap();
        let fake = FakeDevices::new(found(FakeDevices::kvm_node(0o660)));
        let host = Host::with_root(dir.path()).with_devices(Arc::new(fake.clone()));
        let state = check_device(&host, Runtime::Crun, Platform::Linux, JobDevice::Kvm);
        let problem = state.problem().unwrap();
        assert_eq!(problem.code, "kvm_group_only");
        assert!(problem.detail.contains("(group gid 993)"), "{}", problem.detail);
        assert!(!problem.detail.contains("`kvm`"), "{}", problem.detail);
        assert_eq!(fake.lstats(), 1);
        // Doctor and the detection read the facts with the group's name.
        assert_eq!(kvm_facts(&host, None).group.as_deref(), Some("kvm"));
    }

    fn conf_host() -> (tempfile::TempDir, Host) {
        let dir = tempfile::tempdir().unwrap();
        let host = Host::with_root(dir.path());
        (dir, host)
    }

    fn write(root: &Path, path: &str, text: &str) {
        let full = root.join(path.trim_start_matches('/'));
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, text).unwrap();
    }

    fn user_env() -> ContainersConfEnv {
        ContainersConfEnv {
            home: Some("/home/agent".into()),
            ..ContainersConfEnv::default()
        }
    }

    const PILOT: &str = "[containers]\ndevices = [\"/dev/kvm:/dev/kvm:rwm\"]\n";

    /// SI-H2-23 (H2 §11.6 `containers_conf_devices`): a `devices` default in any `containers.conf` Podman reads for
    /// the user that runs it is found, whichever file holds it: the system files, their drop-ins, the user's own (the
    /// pilot's workaround), and the files `CONTAINERS_CONF` and `CONTAINERS_CONF_OVERRIDE` name. Each file is named.
    #[test]
    fn a_devices_default_is_found_in_every_file_podman_reads() {
        let files = [
            "/usr/share/containers/containers.conf",
            "/etc/containers/containers.conf",
            "/etc/containers/containers.conf.d/50-kvm.conf",
            "/usr/share/containers/containers.conf.d/10-vendor.conf",
            "/etc/containers/containers.rootless.conf.d/kvm.conf",
            "/etc/containers/containers.rootful.conf.d/kvm.conf",
            "/home/agent/.config/containers/containers.conf",
            "/home/agent/.config/containers/containers.conf.d/kvm.conf",
        ];
        for file in files {
            let (dir, host) = conf_host();
            write(dir.path(), file, PILOT);
            let found = containers_conf_devices(&host, &user_env());
            assert_eq!(
                found,
                [ConfDevices {
                    file: file.into(),
                    devices: vec!["/dev/kvm:/dev/kvm:rwm".into()],
                    unreadable: None,
                }],
                "{file}"
            );
            let problems = containers_conf_problems(&found);
            assert_eq!(problems.len(), 1);
            assert_eq!(problems[0].code, "containers_conf_devices");
            assert!(problems[0].detail.contains(file), "{}", problems[0].detail);
            assert!(problems[0].hint.contains(file), "{}", problems[0].hint);
            assert!(
                problems[0]
                    .hint
                    .contains("delete that `devices` line and use `p2pc-agent share set --devices kvm` instead"),
                "{}",
                problems[0].hint
            );
            assert!(
                problems[0].hint.contains("ready again at the agent's next detection"),
                "{}",
                problems[0].hint
            );
        }
        // `XDG_CONFIG_HOME` moves the user's files.
        let (dir, host) = conf_host();
        write(dir.path(), "/xdg/containers/containers.conf", PILOT);
        let env = ContainersConfEnv {
            xdg_config_home: Some("/xdg".into()),
            ..user_env()
        };
        assert_eq!(containers_conf_devices(&host, &env).len(), 1);
        assert!(containers_conf_devices(&host, &user_env()).is_empty());
        // `CONTAINERS_CONF`: that file is read instead of the others; `CONTAINERS_CONF_OVERRIDE` is read as well.
        let (dir, host) = conf_host();
        write(dir.path(), "/opt/one.conf", PILOT);
        write(dir.path(), "/opt/two.conf", PILOT);
        let env = ContainersConfEnv {
            containers_conf: Some("/opt/one.conf".into()),
            containers_conf_override: Some("/opt/two.conf".into()),
            ..user_env()
        };
        let found: Vec<String> = containers_conf_devices(&host, &env)
            .into_iter()
            .map(|c| c.file)
            .collect();
        assert_eq!(found, ["/opt/one.conf", "/opt/two.conf"]);
        // Several files: each one is named, in Podman's order.
        let (dir, host) = conf_host();
        write(dir.path(), "/etc/containers/containers.conf", PILOT);
        write(dir.path(), "/home/agent/.config/containers/containers.conf", PILOT);
        let found: Vec<String> = containers_conf_devices(&host, &user_env())
            .into_iter()
            .map(|c| c.file)
            .collect();
        assert_eq!(
            found,
            [
                "/etc/containers/containers.conf",
                "/home/agent/.config/containers/containers.conf"
            ]
        );
    }

    /// SI-H2-23: a `containers.conf` without a `devices` default is fine, and one the agent cannot understand fails
    /// closed: it cannot tell that no device is given to every job.
    #[test]
    fn files_without_a_default_pass_and_unreadable_ones_fail_closed() {
        let (dir, host) = conf_host();
        // Nothing at all.
        assert!(containers_conf_devices(&host, &user_env()).is_empty());
        // Ordinary settings, an empty list, another table's `devices`, a drop-in that is not `*.conf`.
        write(
            dir.path(),
            "/etc/containers/containers.conf",
            "[containers]\nlog_driver = \"journald\"\npids_limit = 4096\n[engine]\nruntime = \"crun\"\n",
        );
        write(
            dir.path(),
            "/etc/containers/containers.conf.d/a.conf",
            "[containers]\ndevices = []\n",
        );
        write(
            dir.path(),
            "/etc/containers/containers.conf.d/b.conf",
            "[engine]\ndevices = [\"x\"]\n",
        );
        write(dir.path(), "/etc/containers/containers.conf.d/c.conf.bak", PILOT);
        write(
            dir.path(),
            "/home/agent/.config/containers/containers.conf",
            "[containers]\ndevices = [{append = true}]\n",
        );
        assert_eq!(containers_conf_devices(&host, &user_env()), []);
        // A list with an option table and a device: the device counts.
        write(
            dir.path(),
            "/home/agent/.config/containers/containers.conf",
            "[containers]\ndevices = [\"/dev/fuse\", {append = true}]\n",
        );
        let found = containers_conf_devices(&host, &user_env());
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].devices, ["/dev/fuse"]);
        // Not TOML, or a `devices` that is not a list: the agent cannot tell, so the node is not ready.
        for text in ["[containers\ndevices = [", "[containers]\ndevices = \"/dev/kvm\"\n"] {
            write(dir.path(), "/home/agent/.config/containers/containers.conf", text);
            let found = containers_conf_devices(&host, &user_env());
            assert_eq!(found.len(), 1, "{text:?}");
            assert!(
                found[0].unreadable.is_some() && found[0].devices.is_empty(),
                "{found:?}"
            );
            let problems = containers_conf_problems(&found);
            assert_eq!(problems[0].code, "containers_conf_devices");
            assert!(
                problems[0].detail.contains("cannot be checked"),
                "{}",
                problems[0].detail
            );
            // The file's text is never quoted.
            assert!(!problems[0].detail.contains("devices = ["), "{}", problems[0].detail);
        }

        // FL-01 review P3 1: Podman's TOML decoder matches table and key names without regard to case, so this check
        // does too. Every spelling counts, and a second spelling of the table next to a harmless one is found.
        for text in [
            "[Containers]\nDevices = [\"/dev/fuse\"]\n",
            "[CONTAINERS]\ndevices = [\"/dev/fuse\"]\n",
            "[containers]\nDEVICES = [\"/dev/fuse\"]\n",
            "[containers]\npids_limit = 1\n[Containers]\ndevices = [\"/dev/fuse\"]\n",
        ] {
            write(dir.path(), "/home/agent/.config/containers/containers.conf", text);
            let found = containers_conf_devices(&host, &user_env());
            assert_eq!(found.len(), 1, "{text:?}");
            assert_eq!(found[0].devices, ["/dev/fuse"], "{text:?}");
        }
        write(
            dir.path(),
            "/home/agent/.config/containers/containers.conf",
            "[Containers]\nDevices = 1\n",
        );
        let found = containers_conf_devices(&host, &user_env());
        assert!(found.len() == 1 && found[0].unreadable.is_some(), "{found:?}");
        fs::remove_file(dir.path().join("home/agent/.config/containers/containers.conf")).unwrap();
        assert_eq!(containers_conf_devices(&host, &user_env()), []);
    }

    /// FL-01 review P3 1: a drop-in directory that cannot be listed completely fails closed, as an unreadable file
    /// does: a `*.conf` file hidden from the listing could hold a `devices` default. The directory is named.
    #[test]
    fn a_drop_in_directory_that_cannot_be_listed_completely_fails_closed() {
        use std::os::unix::ffi::OsStrExt as _;
        let drop_ins = "/etc/containers/containers.conf.d";
        let is_unreadable_dir = |found: &[ConfDevices]| {
            found.len() == 1
                && found[0].file == drop_ins
                && found[0].devices.is_empty()
                && found[0].unreadable.is_some()
        };
        // Not a directory.
        let (dir, host) = conf_host();
        write(dir.path(), drop_ins, "");
        let found = containers_conf_devices(&host, &user_env());
        assert!(is_unreadable_dir(&found), "{found:?}");
        let problems = containers_conf_problems(&found);
        assert!(problems[0].detail.contains(drop_ins), "{}", problems[0].detail);
        assert!(
            problems[0].detail.contains("cannot be checked"),
            "{}",
            problems[0].detail
        );
        // A name that is not UTF-8.
        let (dir, host) = conf_host();
        write(dir.path(), &format!("{drop_ins}/a.conf"), "");
        fs::write(
            dir.path()
                .join(&drop_ins[1..])
                .join(std::ffi::OsStr::from_bytes(b"\xff.conf")),
            PILOT,
        )
        .unwrap();
        let found = containers_conf_devices(&host, &user_env());
        assert!(is_unreadable_dir(&found), "{found:?}");
        // More entries than are read: exactly the limit is read in full, one more is not.
        let (dir, host) = conf_host();
        for i in 0..MAX_DROP_INS {
            write(dir.path(), &format!("{drop_ins}/{i:03}.conf"), "");
        }
        assert_eq!(containers_conf_devices(&host, &user_env()), []);
        // The last file in name order, which a listing cut before sorting could miss.
        write(dir.path(), &format!("{drop_ins}/zzz.conf"), PILOT);
        let found = containers_conf_devices(&host, &user_env());
        assert!(is_unreadable_dir(&found), "{found:?}");
        // A missing directory is still nothing at all.
        let (_dir, host) = conf_host();
        assert_eq!(containers_conf_devices(&host, &user_env()), []);
    }

    /// FL-01 review P3 2: however many files set a default, the problems stay within the inventory's limit, so the
    /// node is reported not ready instead of the inventory being refused (and the last one kept). Up to the cap each
    /// file is its own problem; past it, the first files are named and one more problem counts the rest.
    #[test]
    fn the_containers_conf_problems_are_capped() {
        let conf = |i: usize| ConfDevices {
            file: format!("/etc/containers/containers.conf.d/{i:03}.conf"),
            devices: vec!["/dev/fuse".into()],
            unreadable: None,
        };
        let files = |n: usize| (0..n).map(conf).collect::<Vec<_>>();
        let at_cap = containers_conf_problems(&files(MAX_CONF_PROBLEMS));
        assert_eq!(at_cap.len(), MAX_CONF_PROBLEMS);
        assert!(at_cap.iter().all(|p| p.code == "containers_conf_devices"));
        assert!(at_cap.iter().all(|p| !p.detail.contains("more files")));
        for n in [MAX_CONF_PROBLEMS + 1, 300] {
            let problems = containers_conf_problems(&files(n));
            assert_eq!(problems.len(), MAX_CONF_PROBLEMS, "{n}");
            assert!(problems.iter().all(|p| p.code == "containers_conf_devices"));
            let last = problems.last().unwrap();
            let more = n - (MAX_CONF_PROBLEMS - 1);
            assert!(
                last.detail.contains(&format!("and {more} more files")),
                "{}",
                last.detail
            );
            assert!(
                problems[MAX_CONF_PROBLEMS - 2]
                    .detail
                    .contains(&conf(MAX_CONF_PROBLEMS - 2).file)
            );
        }
    }
}
