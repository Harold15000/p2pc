// SPDX-License-Identifier: Apache-2.0

//! The "Join my cloud" screen of a PC that joins another PC's cloud (H2 §5.4 steps 2-8, and its "Fallback: invite
//! text").
//!
//! - [`agent_node_id`]: the local agent's NodeId, which the invite carries and the join token will be bound to.
//! - [`Offer`]: where this release's invites point: its web app's origin and the relays of the listener.
//! - [`open`]: a new invite, served by a relay-only [`Listener`] until it expires, is used or is cancelled.
//! - [`Joining`]: what the screen shows, from the QR code through the approval phrase to the hub phrase and "Join", or
//!   from a pasted invite to the node phrase and "Start sharing". It hands the join token out once, and closes the
//!   listener when the invite is used, replaced or cancelled.
//!
//! The three check phrases are those of §5.4 and §5.5 (SI-H2-16): the approval phrase after `InviteReveal`, the hub
//! phrase with "Join", and the node phrase before "Start sharing".

use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use iroh::{RelayUrl, SecretKey};
use p2pc_proto::auth::{JoinToken, MAX_RELAY_URL_LEN, MAX_RELAYS};
use p2pc_proto::invite::{Invite, ListenerNonce, approval_phrase, node_phrase};
use p2pc_proto::pair::EndpointKey;
use p2pc_wsl::runner::{Host, in_distro};
use serde::Serialize;
use serde_json::Value;
use time::OffsetDateTime;
use url::Url;

use super::failure::JoinFailure;
use super::listener::{Closed, Heard, Limits, Listener, bind};
use super::rules::{Opened, Rules};
use crate::node::agent::{STATUS_COMMAND, STATUS_TIMEOUT};
use crate::setup::flow::{QrView, qr_of};
use crate::setup::host;
use crate::update::release::Release;
use crate::update::web::normalize_origin;

/// The local agent's NodeId (§5.4 step 2): `iroh_node_id` in `p2pc-agent status --json`. The agent creates its key at
/// first start, before it is in any cloud (H1 §5 "Node identity").
pub fn agent_node_id(host: Host<'_>) -> Result<EndpointKey, JoinFailure> {
    let unreadable = JoinFailure::AgentUnreadable;
    let out = host
        .run_wsl(&in_distro(&STATUS_COMMAND).timeout(STATUS_TIMEOUT))
        .map_err(|_| unreadable)?;
    if !out.success() {
        return Err(unreadable);
    }
    let status: Value = serde_json::from_str(&out.stdout_text()).map_err(|_| unreadable)?;
    status
        .get("iroh_node_id")
        .and_then(Value::as_str)
        .and_then(|id| id.parse().ok())
        .ok_or(unreadable)
}

/// Where this release's invites point (§5.4 step 2): the web app's origin, whose `/invite` page the QR code opens on
/// the phone, and the relays the listener is reached through, which the invite names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    origin: Url,
    relays: Vec<Url>,
}

impl Offer {
    /// An `https` web app origin, and 1 to 8 relay URLs as an invite carries them (`http` or `https`, a host, no
    /// credentials, H1's rule for join tokens). Anything else is [`JoinFailure::NotAvailable`].
    pub fn new(origin: &str, relays: &[String]) -> Result<Self, JoinFailure> {
        let unusable = JoinFailure::NotAvailable;
        let origin = normalize_origin(origin)
            .and_then(|o| Url::parse(&o).ok())
            .ok_or(unusable)?;
        if relays.is_empty() || relays.len() > MAX_RELAYS {
            return Err(unusable);
        }
        let relays = relays
            .iter()
            .map(|r| Url::parse(r).ok().filter(relay_ok))
            .collect::<Option<Vec<_>>>()
            .ok_or(unusable)?;
        Ok(Self { origin, relays })
    }

    /// This release's: its web app, and the relay list its hubs use (§10.2, §10.3). A build that names no web app
    /// makes no invite.
    pub fn of_release(release: &Release) -> Result<Self, JoinFailure> {
        let origin = release.web_origin.as_deref().ok_or(JoinFailure::NotAvailable)?;
        Self::new(origin, &release.hub_relays())
    }

    /// The relays, for the listener's endpoint.
    fn relay_urls(&self) -> Vec<RelayUrl> {
        self.relays.iter().cloned().map(RelayUrl::from).collect()
    }
}

/// A relay URL as an invite carries it.
fn relay_ok(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
        && url.host_str().is_some_and(|host| !host.is_empty())
        && url.username().is_empty()
        && url.password().is_none()
        && url.as_str().len() <= MAX_RELAY_URL_LEN
}

/// An invite and what only this PC knows of it: the listener nonce, kept in memory only (§5.4 step 2).
pub struct Invitation {
    invite: Invite,
    nonce: ListenerNonce,
    /// The address the QR code encodes: `https://<web app origin>/invite#p2pc_inv_…`.
    link: Url,
}

impl fmt::Debug for Invitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The invite's own `Debug` hides its code; the nonce and the link (which holds the code) are left out.
        f.debug_struct("Invitation")
            .field("invite", &self.invite)
            .finish_non_exhaustive()
    }
}

impl Invitation {
    /// A new invite for the listener `listener` and the agent `agent` (§5.4 step 2): a fresh code, and a fresh
    /// listener nonce whose commitment the invite carries. It expires 15 minutes after `now`.
    pub fn new(
        listener: EndpointKey,
        agent: EndpointKey,
        offer: &Offer,
        now: OffsetDateTime,
    ) -> Result<Self, JoinFailure> {
        let nonce = ListenerNonce::generate();
        let invite = Invite::generate(listener, agent, offer.relays.clone(), &nonce, now)
            .map_err(|_| JoinFailure::NotAvailable)?;
        let link = invite.link(&offer.origin).map_err(|_| JoinFailure::NotAvailable)?;
        Ok(Self { invite, nonce, link })
    }

    #[cfg(test)]
    fn from_parts(invite: Invite, nonce: ListenerNonce, offer: &Offer) -> Self {
        let link = invite.link(&offer.origin).expect("a link");
        Self { invite, nonce, link }
    }

    /// How long the listener of this invite lives from `now`: until the invite expires.
    pub fn lifetime(&self, now: OffsetDateTime) -> Duration {
        Duration::try_from(self.invite.expires_at - now).unwrap_or(Duration::ZERO)
    }
}

/// A new invite of `agent`, served on `runtime` by a relay-only listener with a fresh key until the invite expires,
/// is used or is cancelled (§5.4 steps 1-2).
pub async fn open(
    agent: EndpointKey,
    offer: &Offer,
    runtime: &tokio::runtime::Handle,
) -> Result<(Invitation, Listener), JoinFailure> {
    let secret = SecretKey::generate();
    let listener = EndpointKey::from_bytes(*secret.public().as_bytes());
    let invitation = Invitation::new(listener, agent, offer, OffsetDateTime::now_utc())?;
    let endpoint = bind(secret, offer.relay_urls())
        .await
        .map_err(|_| JoinFailure::ListenerFailed)?;
    let rules = Rules::new(invitation.invite.clone(), invitation.nonce.clone());
    let lifetime = invitation.lifetime(OffsetDateTime::now_utc());
    let served = Listener::serve(runtime, endpoint, rules, Limits::SPEC, lifetime);
    Ok((invitation, served))
}

/// What the screen asks of the listener that serves its invite ([`Listener`]; a fake in tests).
pub trait Serving: Send + Sync {
    /// What it has heard so far.
    fn heard(&self) -> Heard;
    /// The join token the phone handed over, once.
    fn take_join_token(&self) -> Option<JoinToken>;
    /// Closes it.
    fn close(&self);
}

impl Serving for Listener {
    fn heard(&self) -> Heard {
        Listener::heard(self)
    }

    fn take_join_token(&self) -> Option<JoinToken> {
        Listener::take_join_token(self)
    }

    fn close(&self) {
        Listener::close(self);
    }
}

/// What the screen shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// No invite: "Join my cloud" has not started, or was cancelled.
    Idle,
    /// The invite is being made.
    Starting,
    /// The QR code, until the phone opens the invite.
    Waiting,
    /// The phone opened the invite: the approval phrase, "Your hub PC will show these words" (§5.4 step 4).
    Opened,
    /// The phone handed over the join token: the hub phrase, the hub's name and "Join" (§5.4 step 7).
    Handed,
    /// The phone handed over a join token for another cloud: "This invite is for another cloud: do not join".
    HubMismatch,
    /// The invite expired before it was used.
    Expired,
    /// The invite was closed before it was used.
    Stopped,
    /// The agent joins, or the node starts.
    Joining,
    /// The PC joined with a pasted invite: its node phrase, and "Start sharing" before the node takes leases.
    Confirm,
    /// The PC joined, and its node started.
    Done,
    /// The join did not happen: [`JoinView::error`] says why.
    Failed,
}

/// A failure, in fixed words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FailureView {
    pub code: JoinFailure,
    pub message: &'static str,
}

impl FailureView {
    fn of(code: JoinFailure) -> Self {
        Self {
            code,
            message: code.message(),
        }
    }
}

/// The screen, for the window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JoinView {
    pub phase: Phase,
    /// The QR code: [`Phase::Waiting`] only.
    pub qr: Option<QrView>,
    /// [`Phase::Opened`] only.
    pub approval_phrase: Option<String>,
    /// [`Phase::Handed`] only.
    pub hub_phrase: Option<String>,
    /// The hub's name as the phone sent it, when it has one: [`Phase::Handed`] only.
    pub hub_name: Option<String>,
    /// [`Phase::Confirm`] only, when the agent's NodeId is known.
    pub node_phrase: Option<String>,
    /// [`Phase::Failed`], or [`Phase::Confirm`] after the node did not start.
    pub error: Option<FailureView>,
}

impl JoinView {
    fn of(phase: Phase) -> Self {
        Self {
            phase,
            qr: None,
            approval_phrase: None,
            hub_phrase: None,
            hub_name: None,
            node_phrase: None,
            error: None,
        }
    }
}

/// Which invite a [`Joining::begin`] makes: one that was cancelled or replaced meanwhile is never shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ticket(u64);

/// How the join or the start that runs ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settled {
    /// It did not happen. After "Start sharing", the PC has still joined: "Start sharing" stays.
    Failed(JoinFailure),
    /// A pasted invite joined the agent; its node waits for "Start sharing". `node` is the agent's NodeId when it
    /// could be read: its node phrase is shown (§5.5).
    Joined { node: Option<EndpointKey> },
    /// The PC joined, and its node did not start: "Start sharing" again.
    NotStarted,
    /// The PC joined, and its node started.
    Done,
}

/// The "Join my cloud" screen, and the one invite it serves.
#[derive(Default)]
pub struct Joining {
    screen: Mutex<Screen>,
}

impl fmt::Debug for Joining {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // What it holds (an invite's nonce, a join token) stays out of logs, and its lock is not taken here.
        f.debug_struct("Joining").finish_non_exhaustive()
    }
}

#[derive(Default)]
struct Screen {
    stage: Stage,
    /// Counts every invite asked for, cancelled or replaced: the ticket of the latest.
    round: u64,
}

#[derive(Default)]
enum Stage {
    #[default]
    Idle,
    Starting,
    Serving(Box<Served>),
    /// `node`: the agent's NodeId, when known. `joined`: the agent has joined and the node is being started.
    Joining {
        node: Option<EndpointKey>,
        joined: bool,
    },
    Confirm {
        node: Option<EndpointKey>,
        failure: Option<JoinFailure>,
    },
    Done,
    Failed(JoinFailure),
}

/// An invite shown, and the listener that serves it.
struct Served {
    invitation: Invitation,
    serving: Box<dyn Serving>,
    qr: QrView,
}

impl Screen {
    /// Leaves the current stage for `stage`: an invite shown closes, and one being made will not be shown.
    fn leave_for(&mut self, stage: Stage) -> Ticket {
        if let Stage::Serving(served) = &self.stage {
            served.serving.close();
        }
        self.round += 1;
        self.stage = stage;
        Ticket(self.round)
    }

    /// The invite of `ticket` is the one being made.
    fn makes(&self, ticket: Ticket) -> bool {
        matches!(self.stage, Stage::Starting) && ticket == Ticket(self.round)
    }

    /// A join runs, or the PC has joined and waits for "Start sharing": nothing but that goes on.
    fn joins(&self) -> bool {
        matches!(self.stage, Stage::Joining { .. } | Stage::Confirm { .. })
    }
}

/// The screen's phase while an invite is shown, from what its listener has heard.
fn phase_of(heard: &Heard) -> Phase {
    let handed = heard.opened.is_some() && heard.hub_name.is_some();
    match heard.closed {
        Some(Closed::HubMismatch) => Phase::HubMismatch,
        Some(Closed::Expired) => Phase::Expired,
        Some(Closed::Cancelled) => Phase::Stopped,
        Some(Closed::Used) if !handed => Phase::Stopped,
        _ if handed => Phase::Handed,
        _ if heard.opened.is_some() => Phase::Opened,
        _ => Phase::Waiting,
    }
}

impl Served {
    fn show_in(&self, view: &mut JoinView) {
        let heard = self.serving.heard();
        view.phase = phase_of(&heard);
        match (view.phase, heard.opened) {
            (Phase::Waiting, _) => view.qr = Some(self.qr.clone()),
            (Phase::Opened, Some(opened)) => view.approval_phrase = Some(self.approval_words(&opened)),
            (Phase::Handed, Some(opened)) => {
                view.hub_phrase = Some(self.hub_words(&opened));
                view.hub_name = heard.hub_name.filter(|name| !name.trim().is_empty());
            }
            _ => {}
        }
    }

    /// The approval phrase (§5.4 step 4): `BLAKE3("p2pc-join-request-v2" || hub NodeId || agent NodeId || listener
    /// nonce || hub nonce)`, with the hub NodeId and the hub nonce of the accepted `InviteOpen`.
    fn approval_words(&self, opened: &Opened) -> String {
        let invite = &self.invitation.invite;
        approval_phrase(&opened.hub, &invite.agent, &self.invitation.nonce, &opened.hub_nonce).to_string()
    }

    /// The hub phrase (§5.4 step 7): `BLAKE3("p2pc-invite-v1" || hub NodeId || listener NodeId || code)`, with the
    /// hub NodeId of the accepted `InviteOpen`, which the join token was checked against.
    fn hub_words(&self, opened: &Opened) -> String {
        self.invitation.invite.hub_phrase(&opened.hub).to_string()
    }
}

/// A pasted invite text: a join token (H1), with the spaces and the line breaks a copy brings around it. An expired
/// one is refused here, as the hub would refuse it.
fn pasted_token(text: &str, now: OffsetDateTime) -> Result<host::JoinToken, JoinFailure> {
    let token = JoinToken::decode(text.trim()).map_err(|_| JoinFailure::InvalidInvite)?;
    if token.is_expired(now) {
        return Err(JoinFailure::Rejected);
    }
    token
        .encode()
        .map(host::JoinToken::new)
        .map_err(|_| JoinFailure::InvalidInvite)
}

impl Joining {
    fn screen(&self) -> MutexGuard<'_, Screen> {
        self.screen.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the screen shows now.
    pub fn view(&self) -> JoinView {
        let screen = self.screen();
        match &screen.stage {
            Stage::Idle => JoinView::of(Phase::Idle),
            Stage::Starting => JoinView::of(Phase::Starting),
            Stage::Serving(served) => {
                let mut view = JoinView::of(Phase::Waiting);
                served.show_in(&mut view);
                view
            }
            Stage::Joining { .. } => JoinView::of(Phase::Joining),
            Stage::Confirm { node, failure } => JoinView {
                node_phrase: node.map(|node| node_phrase(&node).to_string()),
                error: failure.map(FailureView::of),
                ..JoinView::of(Phase::Confirm)
            },
            Stage::Done => JoinView::of(Phase::Done),
            Stage::Failed(failure) => JoinView {
                error: Some(FailureView::of(*failure)),
                ..JoinView::of(Phase::Failed)
            },
        }
    }

    /// Starts making a new invite; the one shown, if any, closes. Refused while one is being made, while a join runs
    /// and once the PC has joined and waits for "Start sharing".
    pub fn begin(&self) -> Result<Ticket, JoinFailure> {
        let mut screen = self.screen();
        if matches!(screen.stage, Stage::Starting) || screen.joins() {
            return Err(JoinFailure::NotAllowed);
        }
        Ok(screen.leave_for(Stage::Starting))
    }

    /// Shows the invite made for `ticket`, served by `serving`. One whose making was cancelled or replaced is not
    /// shown, and its listener closes at once (`false`).
    pub fn show(&self, ticket: Ticket, invitation: Invitation, serving: Box<dyn Serving>) -> bool {
        let mut screen = self.screen();
        if !screen.makes(ticket) {
            serving.close();
            return false;
        }
        let Some(qr) = qr_of(invitation.link.as_str()) else {
            serving.close();
            screen.stage = Stage::Failed(JoinFailure::NotAvailable);
            return false;
        };
        screen.stage = Stage::Serving(Box::new(Served {
            invitation,
            serving,
            qr,
        }));
        true
    }

    /// The invite for `ticket` could not be made. Ignored when it was cancelled or replaced meanwhile.
    pub fn not_made(&self, ticket: Ticket, failure: JoinFailure) {
        let mut screen = self.screen();
        if screen.makes(ticket) {
            screen.stage = Stage::Failed(failure);
        }
    }

    /// "Cancel", or the window closed: the invite shown closes, and one being made will not be shown. A join that
    /// runs, or a PC that has joined and waits for "Start sharing", stays as it is.
    pub fn cancel(&self) {
        let mut screen = self.screen();
        if !screen.joins() {
            screen.leave_for(Stage::Idle);
        }
    }

    /// "Join" (§5.4 step 8): the join token the phone handed over, once, and only while the hub phrase is shown; the
    /// listener closes. The screen shows the join running until [`Joining::settle`].
    pub fn take_token(&self) -> Result<host::JoinToken, JoinFailure> {
        let mut screen = self.screen();
        let (token, agent) = match &screen.stage {
            Stage::Serving(served) if phase_of(&served.serving.heard()) == Phase::Handed => {
                (served.serving.take_join_token(), served.invitation.invite.agent)
            }
            _ => return Err(JoinFailure::NotAllowed),
        };
        match token.and_then(|token| token.encode().ok()) {
            Some(text) => {
                screen.leave_for(Stage::Joining {
                    node: Some(agent),
                    joined: false,
                });
                Ok(host::JoinToken::new(text))
            }
            None => {
                screen.leave_for(Stage::Failed(JoinFailure::JoinFailed));
                Err(JoinFailure::JoinFailed)
            }
        }
    }

    /// "Paste invite" (§5.4 "Fallback: invite text"): the pasted join token, checked, for the agent to join with. The
    /// invite shown, or the one being made, closes.
    pub fn paste(&self, text: &str, now: OffsetDateTime) -> Result<host::JoinToken, JoinFailure> {
        let mut screen = self.screen();
        if screen.joins() {
            return Err(JoinFailure::NotAllowed);
        }
        match pasted_token(text, now) {
            Ok(token) => {
                screen.leave_for(Stage::Joining {
                    node: None,
                    joined: false,
                });
                Ok(token)
            }
            Err(failure) => {
                screen.leave_for(Stage::Failed(failure));
                Err(failure)
            }
        }
    }

    /// "Start sharing": the PC joined, and the owner confirms that its node may take leases (§5.4 "Fallback").
    pub fn start_sharing(&self) -> Result<(), JoinFailure> {
        let mut screen = self.screen();
        let Stage::Confirm { node, .. } = &screen.stage else {
            return Err(JoinFailure::NotAllowed);
        };
        screen.stage = Stage::Joining {
            node: *node,
            joined: true,
        };
        Ok(())
    }

    /// How the join or the start that runs ended. Ignored when none runs.
    pub fn settle(&self, settled: Settled) {
        let mut screen = self.screen();
        let Stage::Joining { node, joined } = &screen.stage else {
            return;
        };
        let (node, joined) = (*node, *joined);
        screen.stage = match settled {
            Settled::Failed(failure) if joined => Stage::Confirm {
                node,
                failure: Some(failure),
            },
            Settled::Failed(failure) => Stage::Failed(failure),
            Settled::Joined { node: read } => Stage::Confirm {
                node: read.or(node),
                failure: None,
            },
            Settled::NotStarted => Stage::Confirm {
                node,
                failure: Some(JoinFailure::NotStarted),
            },
            Settled::Done => Stage::Done,
        };
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
