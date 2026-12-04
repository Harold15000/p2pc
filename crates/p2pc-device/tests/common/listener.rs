// SPDX-License-Identifier: Apache-2.0

//! Test support: an in-process invite listener, the new PC's side of `p2pc/invite/1` (H2 §5.4, §6.2).
//!
//! It is an iroh endpoint on loopback with relays disabled. It follows the rules of §6.2 that the phone's side
//! depends on: it binds itself to the first phone that opens it with the valid code, answers a repeated `InviteOpen`
//! with the same values the same way, refuses every other phone and every other value with `already_open`, takes an
//! `Invite` only from the phone it is bound to and only with a join token for the hub of the `InviteOpen`, and
//! accepts no connection after that. A test can script what single connections get instead.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::endpoint::Connection;
use iroh::{Endpoint, SecretKey};
use p2pc_device::invite::JoinParams;
use p2pc_proto::PROTOCOL_ALPN_INVITE;
use p2pc_proto::auth::JoinToken;
use p2pc_proto::invite::{
    HubNonce, INVITE_MAX_FRAME_LEN, Invite, InviteErrorCode, InviteRequest, InviteResponse, ListenerNonce,
    join_token_names_hub,
};
use p2pc_proto::pair::EndpointKey;
use p2pc_proto::protocol::{read_frame_with_limit, write_frame};
use time::OffsetDateTime;

use super::{loopback_endpoint, node_id, test_relay};

/// How long the fake listener waits for the phone to take its answer before it closes.
const FINAL_MESSAGE_GRACE: Duration = Duration::from_secs(2);

/// What the fake listener does with one connection.
#[derive(Debug, Clone)]
pub enum ListenerStep {
    /// Follows §6.2.
    Behave,
    /// Closes the connection at once with no detail, as a listener over its connection limits does.
    CloseNoDetail,
    /// Reads the message and never answers.
    Silent,
    /// Reads the message and answers with these raw bytes instead of a frame.
    Raw(Vec<u8>),
    /// Reads the message and answers with this one, whatever §6.2 says.
    Answer(InviteResponse),
}

/// One message the fake listener received.
#[derive(Debug, Clone)]
pub struct SeenInvite {
    /// The NodeId that connected.
    pub node_id: EndpointKey,
    /// The message, or `None` when the frame did not decode.
    pub request: Option<InviteRequest>,
}

/// What the listener keeps of the `InviteOpen` it accepted (§5.4 step 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// The phone it is bound to.
    pub phone: EndpointKey,
    /// The hub the phone named.
    pub hub: EndpointKey,
    /// The hub nonce of the join request.
    pub hub_nonce: HubNonce,
}

/// What the listener got with the `Invite` it accepted (§5.4 step 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handed {
    /// The join token.
    pub join_token: JoinToken,
    /// The hub's name, for the "Join" screen.
    pub hub_name: String,
}

struct Shared {
    invite: Invite,
    nonce: ListenerNonce,
    script: Mutex<VecDeque<ListenerStep>>,
    seen: Mutex<Vec<SeenInvite>>,
    connections: AtomicUsize,
    opened: Mutex<Option<Opened>>,
    handed: Mutex<Option<Handed>>,
}

impl Shared {
    /// The next scripted step. With nothing scripted the listener follows §6.2.
    fn next_step(&self) -> ListenerStep {
        self.script
            .lock()
            .expect("lock")
            .pop_front()
            .unwrap_or(ListenerStep::Behave)
    }

    /// The listener's own answer to `request` from `phone` (§6.2).
    fn answer(&self, phone: EndpointKey, request: &InviteRequest) -> InviteResponse {
        let refuse = |code| InviteResponse::InviteError { code };
        let mut opened = self.opened.lock().expect("lock");
        if opened.as_ref().is_some_and(|opened| opened.phone != phone) {
            return refuse(InviteErrorCode::AlreadyOpen);
        }
        match request {
            InviteRequest::InviteOpen {
                code,
                hub_node_id,
                hub_nonce,
            } => {
                if !code.ct_eq(&self.invite.code) {
                    return refuse(InviteErrorCode::InvalidCode);
                }
                let asked = Opened {
                    phone,
                    hub: *hub_node_id,
                    hub_nonce: *hub_nonce,
                };
                match &*opened {
                    Some(kept) if *kept != asked => return refuse(InviteErrorCode::AlreadyOpen),
                    Some(_) => {}
                    None => *opened = Some(asked),
                }
                InviteResponse::InviteReveal {
                    listener_nonce: self.nonce.clone(),
                }
            }
            InviteRequest::Invite {
                code,
                join_token,
                hub_name,
            } => {
                let Some(kept) = &*opened else {
                    return refuse(InviteErrorCode::InvalidCode);
                };
                if !code.ct_eq(&self.invite.code) {
                    return refuse(InviteErrorCode::InvalidCode);
                }
                if !join_token_names_hub(join_token, &kept.hub) {
                    return refuse(InviteErrorCode::HubMismatch);
                }
                *self.handed.lock().expect("lock") = Some(Handed {
                    join_token: join_token.clone(),
                    hub_name: hub_name.clone(),
                });
                InviteResponse::InviteAck {}
            }
            InviteRequest::Unknown => InviteResponse::unsupported_message(),
        }
    }
}

/// A running fake invite listener. It stops when dropped.
pub struct FakeListener {
    endpoint: Endpoint,
    shared: Arc<Shared>,
    accept: tokio::task::JoinHandle<()>,
}

impl Drop for FakeListener {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

impl FakeListener {
    /// Starts the listener of a PC that wants to join, with a fresh invite that is valid for 15 minutes from now.
    pub async fn start() -> Self {
        let endpoint = loopback_endpoint(SecretKey::generate(), vec![PROTOCOL_ALPN_INVITE.to_vec()]).await;
        let agent = EndpointKey::from_bytes(*SecretKey::generate().public().as_bytes());
        let nonce = ListenerNonce::generate();
        let invite = Invite::generate(
            node_id(&endpoint),
            agent,
            vec![test_relay()],
            &nonce,
            OffsetDateTime::now_utc(),
        )
        .expect("a valid test invite");
        let shared = Arc::new(Shared {
            invite,
            nonce,
            script: Mutex::default(),
            seen: Mutex::default(),
            connections: AtomicUsize::new(0),
            opened: Mutex::default(),
            handed: Mutex::default(),
        });
        let accept = tokio::spawn(accept_loop(endpoint.clone(), Arc::clone(&shared)));
        Self {
            endpoint,
            shared,
            accept,
        }
    }

    /// The invite that the PC shows as a QR code.
    pub fn invite(&self) -> Invite {
        self.shared.invite.clone()
    }

    /// The listener's loopback sockets: the direct addresses a test phone needs, since there is no relay.
    pub fn direct_addrs(&self) -> Vec<SocketAddr> {
        self.endpoint.bound_sockets()
    }

    /// What a phone that scanned the QR code joins with: the invite, plus the loopback sockets that stand in for
    /// the relay in the tests.
    pub fn params(&self) -> JoinParams {
        JoinParams::new(self.invite()).with_direct_addrs(self.direct_addrs())
    }

    /// The nonce the listener keeps until it reveals it.
    pub fn nonce(&self) -> ListenerNonce {
        self.shared.nonce.clone()
    }

    /// Scripts the next connections, in order. After them the listener follows §6.2 again.
    pub fn script(&self, steps: impl IntoIterator<Item = ListenerStep>) {
        *self.shared.script.lock().expect("lock") = steps.into_iter().collect();
    }

    /// Every message received so far, oldest first.
    pub fn seen(&self) -> Vec<SeenInvite> {
        self.shared.seen.lock().expect("lock").clone()
    }

    /// How many connections were accepted.
    pub fn connections(&self) -> usize {
        self.shared.connections.load(Ordering::SeqCst)
    }

    /// The `InviteOpen` the listener accepted, if any.
    pub fn opened(&self) -> Option<Opened> {
        self.shared.opened.lock().expect("lock").clone()
    }

    /// The join token and the hub name the listener accepted, if any.
    pub fn handed(&self) -> Option<Handed> {
        self.shared.handed.lock().expect("lock").clone()
    }

    /// Stops the listener and closes its endpoint: from then on nothing answers on its addresses.
    pub async fn shutdown(self) {
        self.accept.abort();
        self.endpoint.close().await;
    }
}

async fn accept_loop(endpoint: Endpoint, shared: Arc<Shared>) {
    while let Some(incoming) = endpoint.accept().await {
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            let Ok(conn) = incoming.await else { return };
            serve(conn, &shared).await;
        });
    }
}

/// One connection: one message and one answer (§6.2).
async fn serve(conn: Connection, shared: &Shared) {
    shared.connections.fetch_add(1, Ordering::SeqCst);
    let step = shared.next_step();
    // After its first accepted `Invite` the listener accepts no new connection.
    let done = matches!(step, ListenerStep::Behave) && shared.handed.lock().expect("lock").is_some();
    if done || matches!(step, ListenerStep::CloseNoDetail) {
        conn.close(0u32.into(), b"");
        return;
    }
    let Ok((mut send, mut recv)) = conn.accept_bi().await else {
        return;
    };
    let request = read_frame_with_limit::<InviteRequest, _>(&mut recv, INVITE_MAX_FRAME_LEN)
        .await
        .ok()
        .flatten();
    let phone = EndpointKey::from_bytes(*conn.remote_id().as_bytes());
    shared.seen.lock().expect("lock").push(SeenInvite {
        node_id: phone,
        request: request.clone(),
    });
    match step {
        ListenerStep::Behave => {
            // A frame that does not decode or breaks a limit gets no answer.
            let Some(request) = request.filter(|request| request.validate().is_ok()) else {
                conn.close(0u32.into(), b"");
                return;
            };
            let _ = write_frame(&mut send, &shared.answer(phone, &request)).await;
        }
        ListenerStep::Answer(response) => {
            let _ = write_frame(&mut send, &response).await;
        }
        ListenerStep::Raw(bytes) => {
            let _ = send.write_all(&bytes).await;
        }
        ListenerStep::Silent => {
            // Keep the stream open until the phone gives up.
            conn.closed().await;
            return;
        }
        ListenerStep::CloseNoDetail => return,
    }
    let _ = send.finish();
    let _ = tokio::time::timeout(FINAL_MESSAGE_GRACE, send.stopped()).await;
    conn.close(0u32.into(), b"");
}
