// SPDX-License-Identifier: Apache-2.0

//! The invite listener (H2 §5.4 steps 1, 4 and 6; §6.2): a fresh iroh key, ALPN `p2pc/invite/1` only, relay-only.
//!
//! [`bind`] builds its endpoint through `p2pc-net` with `direct_addresses = "none"`: no IP transport at all, so the
//! process binds no UDP socket for it and the phone reaches it through the relays only (§4.3 "Listening", ADR-016).
//! [`Listener::serve`] takes the exchanges of one join on it, under the §6.2 limits ([`Limits::SPEC`]) and the rules
//! of [`super::rules`], and closes the endpoint when the invite is used, refused for another hub, expired or
//! cancelled.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use iroh::endpoint::{Connection, Incoming};
use iroh::{Endpoint, RelayUrl, SecretKey};
use p2pc_net::{BindError, BindSpec, PeerLimits};
use p2pc_proto::PROTOCOL_ALPN_INVITE;
use p2pc_proto::auth::JoinToken;
use p2pc_proto::invite::{
    INVITE_DEADLINE, INVITE_MAX_CONNECTIONS, INVITE_MAX_FRAME_LEN, INVITE_MAX_PENDING, InviteRequest,
};
use p2pc_proto::net::DirectAddresses;
use p2pc_proto::pair::EndpointKey;
use p2pc_proto::protocol::{decode_frame, read_frame_bytes, write_frame};
use time::OffsetDateTime;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, timeout, timeout_at};

use super::rules::{Ended, Opened, Outcome, Rules};

/// How long an answer, the last thing on its connection, may take to arrive before the connection closes.
const FINAL_ANSWER_GRACE: Duration = Duration::from_secs(2);

/// How long closing the endpoint may take.
const CLOSE_LIMIT: Duration = Duration::from_secs(3);

/// What a phone may send before the listener reads it: one stream, room for one frame (R-17).
pub const PEER_LIMITS: PeerLimits = PeerLimits {
    bidi_streams: 1,
    stream_window: 8 * 1024,
    connection_window: 8 * 1024,
};

/// The listener's limits (§6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Connections at once, from before the handshake to the close.
    pub connections: usize,
    /// Exchanges being decided and answered at once.
    pub pending: usize,
    /// How long a connection has for its handshake and its one message.
    pub deadline: Duration,
    /// The largest frame, in bytes.
    pub max_frame: u32,
}

impl Limits {
    /// The numbers of §6.2.
    pub const SPEC: Limits = Limits {
        connections: INVITE_MAX_CONNECTIONS,
        pending: INVITE_MAX_PENDING,
        deadline: INVITE_DEADLINE,
        max_frame: INVITE_MAX_FRAME_LEN,
    };
}

/// Binds the invite listener's endpoint with `secret`: ALPN `p2pc/invite/1` only, reachable through `relays` only.
///
/// The addresses are those of `direct_addresses = "none"`: none, so `p2pc-net` gives the endpoint no IP transport and
/// it binds no UDP socket (§5.4 step 1). No relay is refused ([`BindError::Unreachable`]): nothing could reach it.
pub async fn bind(secret: SecretKey, relays: Vec<RelayUrl>) -> Result<Endpoint, BindError> {
    let spec = BindSpec {
        relay_mode: p2pc_net::relay_mode(relays),
        addrs: p2pc_net::current_selection(&DirectAddresses::None).await,
        port: 0,
        alpns: vec![PROTOCOL_ALPN_INVITE.to_vec()],
        limits: Some(PEER_LIMITS),
    };
    p2pc_net::bind_endpoint(secret, &spec).await
}

/// Why the listener closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closed {
    /// The bound phone handed over a join token for the hub it named.
    Used,
    /// The bound phone handed over a join token for another hub: "This invite is for another cloud: do not join".
    HubMismatch,
    /// The invite expired before it was used.
    Expired,
    /// It was cancelled, or its endpoint went away.
    Cancelled,
}

/// What the listener has heard so far.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Heard {
    /// The accepted `InviteOpen`, once there is one: the approval phrase can be shown.
    pub opened: Option<Opened>,
    /// The hub's name from the accepted `Invite`, once there is one: the "Join" screen can be shown. Its join token
    /// is taken with [`Listener::take_join_token`].
    pub hub_name: Option<String>,
    /// Why the listener closed, once its endpoint is closed.
    pub closed: Option<Closed>,
}

/// What the listener's tasks share.
#[derive(Debug)]
struct Shared {
    rules: Mutex<Rules>,
    heard: watch::Sender<Heard>,
    ends: mpsc::Sender<Closed>,
    connections: Arc<Semaphore>,
    pending: Arc<Semaphore>,
    limits: Limits,
}

impl Shared {
    fn rules(&self) -> MutexGuard<'_, Rules> {
        self.rules.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What `request` from `node` gets now, and how the join ended if this answer ended it. What the listener heard
    /// is published before the answer goes out.
    fn answer(&self, node: &EndpointKey, request: InviteRequest) -> (Outcome, Option<Ended>) {
        let mut rules = self.rules();
        let before = rules.ended();
        let outcome = rules.answer(node, request, std::time::Instant::now(), OffsetDateTime::now_utc());
        let ended = rules.ended().filter(|_| before.is_none());
        let opened = rules.opened();
        let hub_name = rules.handed().map(|handed| handed.hub_name.clone());
        drop(rules);
        // Neither goes back to `None`: the join token may have been taken since.
        self.heard.send_if_modified(|heard| {
            let mut changed = false;
            if opened.is_some() && heard.opened != opened {
                heard.opened = opened;
                changed = true;
            }
            if hub_name.is_some() && heard.hub_name != hub_name {
                heard.hub_name = hub_name;
                changed = true;
            }
            changed
        });
        (outcome, ended)
    }

    fn end(&self, why: Closed) {
        // A full queue already holds an end: the first one counts.
        let _ = self.ends.try_send(why);
    }
}

impl From<Ended> for Closed {
    fn from(ended: Ended) -> Self {
        match ended {
            Ended::Used => Closed::Used,
            Ended::HubMismatch => Closed::HubMismatch,
        }
    }
}

/// A listener serving one invite. Dropping it cancels it.
#[derive(Debug)]
pub struct Listener {
    node_id: EndpointKey,
    shared: Arc<Shared>,
}

impl Listener {
    /// Serves `rules` on `endpoint`, on `runtime`, for at most `lifetime` (until the invite's expiry).
    pub fn serve(
        runtime: &tokio::runtime::Handle,
        endpoint: Endpoint,
        rules: Rules,
        limits: Limits,
        lifetime: Duration,
    ) -> Self {
        let (heard, _) = watch::channel(Heard::default());
        let (ends, ends_rx) = mpsc::channel(4);
        let shared = Arc::new(Shared {
            rules: Mutex::new(rules),
            heard,
            ends,
            connections: Arc::new(Semaphore::new(limits.connections)),
            pending: Arc::new(Semaphore::new(limits.pending)),
            limits,
        });
        let accepting = runtime.spawn(accept(endpoint.clone(), Arc::clone(&shared)));
        runtime.spawn(keep(
            endpoint.clone(),
            Arc::clone(&shared),
            ends_rx,
            accepting,
            lifetime,
        ));
        Self {
            node_id: EndpointKey::from_bytes(*endpoint.id().as_bytes()),
            shared,
        }
    }

    /// The listener's NodeId: the one of the QR.
    pub fn node_id(&self) -> EndpointKey {
        self.node_id
    }

    /// What it has heard so far.
    pub fn heard(&self) -> Heard {
        self.shared.heard.borrow().clone()
    }

    /// The join token of the accepted `Invite`, once: whoever takes it joins with it.
    pub fn take_join_token(&self) -> Option<JoinToken> {
        self.shared.rules().take_handed().map(|handed| handed.join_token)
    }

    /// Cancels it: it takes no connection any more and closes its endpoint.
    pub fn close(&self) {
        self.shared.end(Closed::Cancelled);
    }

    /// Waits until its endpoint is closed, and says why.
    pub async fn closed(&self) -> Closed {
        let mut heard = self.shared.heard.subscribe();
        match heard.wait_for(|h| h.closed.is_some()).await {
            Ok(heard) => heard.closed.unwrap_or(Closed::Cancelled),
            Err(_) => Closed::Cancelled,
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.close();
    }
}

/// Keeps the listener until its join ends, its invite expires or it is cancelled; then it takes no connection any
/// more, and its endpoint closes.
async fn keep(
    endpoint: Endpoint,
    shared: Arc<Shared>,
    mut ends: mpsc::Receiver<Closed>,
    accepting: JoinHandle<()>,
    lifetime: Duration,
) {
    let why = match timeout(lifetime, ends.recv()).await {
        Ok(Some(why)) => why,
        Ok(None) => Closed::Cancelled,
        Err(_) => Closed::Expired,
    };
    // The exchanges still running end with it: the one that ended the join is over before its end is sent.
    accepting.abort();
    let _ = accepting.await;
    let _ = timeout(CLOSE_LIMIT, endpoint.close()).await;
    shared.heard.send_modify(|heard| heard.closed = Some(why));
}

/// Takes the connections, each in an exchange of its own, within the connection limit.
async fn accept(endpoint: Endpoint, shared: Arc<Shared>) {
    // Dropped with this task: its exchanges end with it.
    let mut exchanges = JoinSet::new();
    while let Some(incoming) = endpoint.accept().await {
        while exchanges.try_join_next().is_some() {}
        match Arc::clone(&shared.connections).try_acquire_owned() {
            Ok(slot) => {
                exchanges.spawn(exchange(incoming, slot, Arc::clone(&shared)));
            }
            // §6.2: beyond the connection limit a new connection closes with no detail.
            Err(_) => incoming.refuse(),
        }
    }
    // The endpoint closed under the listener.
    shared.end(Closed::Cancelled);
}

/// One connection, from its handshake to its close: at most one message and one answer.
async fn exchange(incoming: Incoming, slot: OwnedSemaphorePermit, shared: Arc<Shared>) {
    let deadline = Instant::now() + shared.limits.deadline;
    let Ok(Ok(conn)) = timeout_at(deadline, incoming).await else {
        return;
    };
    let ended = talk(&conn, &shared, deadline).await;
    // The slot is free before the phone sees the close.
    drop(slot);
    conn.close(0u32.into(), b"");
    if let Some(ended) = ended {
        shared.end(ended.into());
    }
}

/// The one exchange of `conn`, within `deadline`. Returns how the join ended, if this exchange ended it.
async fn talk(conn: &Connection, shared: &Shared, deadline: Instant) -> Option<Ended> {
    let node = EndpointKey::from_bytes(*conn.remote_id().as_bytes());
    // §6.2: a NodeId over its own failure limit is refused when it connects.
    if !shared.rules().admits(&node, std::time::Instant::now()) {
        return None;
    }
    let read = async {
        let (send, mut recv) = conn.accept_bi().await.ok()?;
        // Refused on its length prefix if it is longer than the limit, before anything is allocated.
        let body = read_frame_bytes(&mut recv, shared.limits.max_frame).await.ok()??;
        Some((send, body))
    };
    let (mut send, body) = timeout_at(deadline, read).await.ok()??;
    // §6.2: at most this many exchanges decided and answered at once. A slow peer never holds one: its bytes are read
    // before.
    let pending = Arc::clone(&shared.pending).try_acquire_owned().ok()?;
    let (outcome, ended) = match decode_frame::<InviteRequest>(&body) {
        Ok(request) => shared.answer(&node, request),
        Err(_) => {
            shared.rules().malformed(&node, std::time::Instant::now());
            (Outcome::Close, None)
        }
    };
    if let Outcome::Answer(answer) = outcome
        && let Ok(Ok(())) = timeout_at(deadline, write_frame(&mut send, &answer)).await
    {
        let _ = send.finish();
        drop(pending);
        // The answer is the last thing on this connection: it gets a moment to arrive before the close.
        let _ = timeout(FINAL_ANSWER_GRACE, send.stopped()).await;
    }
    ended
}

#[cfg(test)]
#[path = "listener_tests.rs"]
mod tests;
