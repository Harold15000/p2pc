// SPDX-License-Identifier: Apache-2.0

//! After first run: what the app changes on this PC's node and on its hub once it is set up (H2 §8.4, §8.8, §9.6).
//!
//! - [`Setup::change_share`]: a share change (§8.4), `p2pc-agent share set` again, with the switches of §8.10;
//! - [`Setup::switch_to_available_memory`]: the one-time switch of a PC set up before live capacity (§8.10);
//! - [`Setup::web_access`] and [`Setup::change_web_access`]: the Settings field of §9.6 item 3, on the hub PC;
//! - [`Setup::rejoin`]: "Join again" on the hub PC (§8.8 `node_removed`).
//!
//! Each takes the flow's one slot, like a step of first run. Whether the app's state permits the action is the
//! caller's question (`core::Core::reserve`), which also keeps the controls and the status poll out of the way.

use serde::Serialize;

use super::*;

/// What Settings shows about the web app's address and the hub's relays (§9.6 item 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WebAccessView {
    /// `[devices] web_app_origin` as this app wrote it. `None` for a cloud made before the app wrote one.
    pub web_app_origin: Option<String>,
    /// `[iroh] relays` as this app wrote them.
    pub relays: Vec<String>,
    /// The web app this release was built for, when the build names one.
    pub official_origin: Option<String>,
    /// The address is this release's own. Any other is "Not verified: self-built copy" (§9.6 item 2).
    pub official: bool,
    /// Why the change was refused, in fixed words.
    pub error: Option<String>,
}

impl Setup {
    /// The web access this app wrote into the hub's config.
    pub fn web_access(&self) -> Result<WebAccessView, CommandError> {
        let hub = hub_of(&self.record()?)?;
        Ok(view_of(hub.web_access.as_ref(), &self.release, None))
    }

    /// The origin "Verify web app" fetches from (§9.6 item 2): the configured one, when this app wrote one into this
    /// PC's hub. `None` otherwise: the release's own web app is the one to check.
    pub fn configured_web_origin(&self) -> Option<String> {
        let record = self.record().ok()?;
        hub_of(&record).ok()?.web_access.map(|access| access.web_app_origin)
    }

    /// The Settings field (§9.6 item 3): a new origin for pairing QR codes, with the hub's relay list. The list is
    /// checked with the hub's relay rules first. Then `server.toml` is written, the hub's address (which names its
    /// relays) is read from it, and the node is restarted so that the hub reads its config. Keys are bound to the
    /// origin: phones pair again after a change of the origin.
    ///
    /// `setup.json` takes the new pair and address only once the restart has succeeded, because the app's device
    /// connection dials the hub at the recorded address. When a step after the write fails, the old pair goes back
    /// into `server.toml`: the hub then still runs with it, or it was stopped and starts with it, and either way it is
    /// at the recorded address. Saving the pair again does it all again.
    ///
    /// A pair that breaks the rules is not an error of the command: the view says why, with what is in force.
    pub fn change_web_access(&self, origin: &str, relays: &[String]) -> Result<WebAccessView, CommandError> {
        let _op = self.begin()?;
        let hub = hub_of(&self.record()?)?;
        let access = match web_access::checked(origin, relays, &self.release) {
            Ok(access) => access,
            Err(refused) => {
                return Ok(view_of(
                    hub.web_access.as_ref(),
                    &self.release,
                    Some(refused.to_string()),
                ));
            }
        };
        if hub.web_access.as_ref() == Some(&access) {
            return Ok(view_of(Some(&access), &self.release, None));
        }
        self.host.set_web_access(&access).map_err(|_| CommandError::Failed)?;
        let restarted = self
            .host
            .hub_address()
            .and_then(|address| self.host.restart_node().map(|()| address));
        let Ok(address) = restarted else {
            // A cloud made before the app wrote a pair has none to put back, and a write that fails leaves the new
            // pair there. Nothing is recorded either way, so that saving the pair again does it all again.
            if let Some(old) = &hub.web_access {
                let _ = self.host.set_web_access(old);
            }
            return Err(CommandError::Failed);
        };
        self.commit(|r| {
            if let Some(hub) = r.hub.as_mut() {
                hub.web_access = Some(access.clone());
                hub.server_address = Some(address);
            }
        })?;
        Ok(view_of(Some(&access), &self.release, None))
    }

    /// A share change after first run (§8.4): `p2pc-agent share set` with the new values. CPU, RAM and the GPU are
    /// checked as in first run. The disk share may be kept or lowered: a larger one needs the disk arithmetic of
    /// §8.2, which is defined for first run only. The switches of §8.10 go in the same command, and only to an agent
    /// with live capacity (`live_capacity`, from its status now: the image may have changed since first run).
    pub fn change_share(&self, request: ShareRequest, live_capacity: bool) -> Result<ShareRecord, CommandError> {
        let _op = self.begin()?;
        let record = self.record()?;
        record.finished().ok_or(CommandError::NotAllowed)?;
        let (Some(node), Some(current)) = (record.node.as_ref(), record.share) else {
            return Err(CommandError::NotAllowed);
        };
        let cpu_ok = (1..=node.cpu_cores).contains(&request.cpu);
        let memory_ok = (MIN_MEMORY_MB..=node.memory_mb).contains(&request.memory_mb);
        let gpu_ok = !request.gpu || node.gpu_offerable;
        let disk_ok = (disk::MIN_SHARE_GIB..=current.share_gib).contains(&request.share_gib);
        let switches_ok = !request.has_live_switches() || live_capacity;
        if !(cpu_ok && memory_ok && gpu_ok && disk_ok && switches_ok) {
            return Err(CommandError::InvalidArgument);
        }
        let split = disk::split(request.share_gib);
        let share = ShareRecord {
            cpu: request.cpu,
            memory_mb: request.memory_mb,
            gpu: request.gpu,
            share_gib: request.share_gib,
            disk_mb: split.disk_mb,
            volumes_mb: split.volumes_mb,
            // A switch left out stays as the agent has it: what was sent before is still what is in force.
            memory_mode: request.memory_mode.or(current.memory_mode),
            on_battery: request.on_battery.or(current.on_battery),
        };
        let sent = ShareRecord {
            memory_mode: request.memory_mode,
            on_battery: request.on_battery,
            ..share
        };
        self.host.apply_share(&sent).map_err(|_| CommandError::Failed)?;
        // The hub's blob quota is step 4's, from the share of that time: a smaller share leaves it its room.
        self.commit(|r| r.share = Some(share))?;
        Ok(share)
    }

    /// The one-time switch of §8.10 "Desktop app": on a PC set up before live capacity, `p2pc-agent share set --memory
    /// available`, which keeps `memory_mb` as the cap; then the recorded share says so. Whether it is due is
    /// [`crate::live::MemoryUpgrade`]'s question, and the caller holds the app's slot.
    pub fn switch_to_available_memory(&self) -> Result<(), CommandError> {
        let _op = self.begin()?;
        let record = self.record()?;
        record.finished().ok_or(CommandError::NotAllowed)?;
        record.share.ok_or(CommandError::NotAllowed)?;
        self.host
            .set_memory_mode(MemoryMode::Available)
            .map_err(|_| CommandError::Failed)?;
        self.commit(|r| {
            if let Some(share) = r.share.as_mut() {
                share.memory_mode = Some(MemoryMode::Available);
            }
        })
    }

    /// "Join again" on the hub PC (§8.8 `node_removed`): a `pre_approved` token from this PC's own hub, the agent
    /// joined again with it through stdin, then the node restarted so that the agent runs enrolled (the supervisor
    /// starts an agent that was removed only in a new run).
    pub fn rejoin(&self) -> Result<(), CommandError> {
        let _op = self.begin()?;
        hub_of(&self.record()?)?;
        let token = self
            .hub
            .mint_join_token(&JoinTokenRequest::OWN_NODE)
            .map_err(|e| match e {
                HubError::NotAvailable => CommandError::NotAvailable,
                _ => CommandError::Failed,
            })?;
        match self.host.rejoin_agent(&token) {
            JoinResult::Joined => {}
            JoinResult::AlreadyEnrolled | JoinResult::Rejected | JoinResult::Failed { .. } => {
                return Err(CommandError::Failed);
            }
        }
        self.host.restart_node().map_err(|_| CommandError::Failed)
    }
}

/// The hub's record, on the hub PC once first run has finished. Not allowed anywhere else: a PC that joined a cloud
/// has no hub to configure, and first run is not done with one it is still making.
fn hub_of(record: &SetupRecord) -> Result<HubRecord, CommandError> {
    if record.finished() != Some(Role::Hub) {
        return Err(CommandError::NotAllowed);
    }
    record.hub.clone().ok_or(CommandError::NotAllowed)
}

/// The view of `access` for a build with `release`.
fn view_of(access: Option<&WebAccess>, release: &Release, error: Option<String>) -> WebAccessView {
    WebAccessView {
        web_app_origin: access.map(|a| a.web_app_origin.clone()),
        relays: access.map(|a| a.relays.clone()).unwrap_or_default(),
        official_origin: release.web_origin.clone(),
        official: access.is_some_and(|a| release.web_origin.as_deref() == Some(a.web_app_origin.as_str())),
        error,
    }
}
