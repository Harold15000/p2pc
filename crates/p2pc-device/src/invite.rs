// SPDX-License-Identifier: Apache-2.0

//! The invite client: the phone's side of a phone-assisted join (H2 §5.4, §6.2).
//!
//! A PC that wants to join the cloud shows an invite as a QR code. A paired phone scans it and takes the join through
//! four steps, each a method of [`AssistedJoin`]:
//!
//! 1. [`AssistedJoin::request`] relays the invite to the hub as a **join request** (§5.4 step 3). The request carries
//!    no secret and gives the phone nothing yet.
//! 2. [`AssistedJoin::reveal`] exchanges the nonces (step 4): it opens the invite on the new PC with the hub's NodeId
//!    and the hub's nonce (`InviteOpen` on `p2pc/invite/1`, from the device's own endpoint), and passes the listener
//!    nonce that the PC reveals on to the hub. From then on the hub PC shows the request, with its approval phrase.
//! 3. [`AssistedJoin::approved`] waits until the owner approves the request on the hub PC (step 6).
//! 4. [`AssistedJoin::deliver`] fetches the join token, which the hub hands out once, and hands it to the new PC
//!    (`Invite`, step 6).
//!
//! The phone shows [`AssistedJoin::hub_phrase`], which the new PC shows too (step 7): the owner taps "Join" on the PC
//! only if the words match.
//!
//! A step that failed can be called again, and it does not repeat what already worked: the listener nonce is asked
//! of the new PC once and the join token of the hub once. A phone that gives up calls [`AssistedJoin::withdraw`], so
//! that the request does not hold one of the device's two open requests until it expires.
//!
//! The hub decides everything: this module keeps no rule of its own about the state of a request, and reports the
//! hub's refusals as they are.

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::header::{CONTENT_TYPE, HeaderValue};
use hyper::{Method, Request, Uri};
use iroh::EndpointAddr;
use n0_future::time::{Instant, sleep};
use p2pc_proto::PROTOCOL_ALPN_INVITE;
use p2pc_proto::api::{
    CreateJoinRequest, H2ErrorCode, JoinRequestCreated, JoinRequestInfo, JoinRequestState, JoinRequestToken,
};
use p2pc_proto::auth::JoinToken;
use p2pc_proto::ids::JoinRequestId;
use p2pc_proto::invite::{
    CheckPhrase, HubNonce, INVITE_DEADLINE, INVITE_MAX_FRAME_LEN, INVITE_TTL, Invite, InviteErrorCode, InviteRequest,
    InviteResponse, ListenerNonce,
};
use p2pc_proto::pair::EndpointKey;
use serde::Serialize;

use crate::ask::{AskError, AskLimits, ask};
use crate::backoff::retry_delay;
use crate::device::{DeviceClient, DeviceError, Response};
use crate::hub::peer_addr;

/// How long one attempt may take to reach the new PC. A relayed handshake takes well under a second (E9); this
/// bounds a PC whose listener is gone.
pub const INVITE_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// The wait before a step asks the new PC again. It doubles after each further failure.
pub const INVITE_RETRY_BASE: Duration = Duration::from_millis(250);

/// The longest wait between two attempts to reach the new PC.
pub const INVITE_RETRY_MAX: Duration = Duration::from_secs(5);

/// How long after its start a step may still ask the new PC again.
pub const INVITE_RETRY_LIMIT: Duration = Duration::from_secs(60);

/// How often [`AssistedJoin::approved`] asks the hub for the state of the request.
pub const JOIN_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// How long after a join request was made it can still be approved: the hub refuses to approve it, and to mint its
/// token, 15 minutes after its creation (§5.4 steps 5 and 6).
pub const JOIN_APPROVAL_LIMIT: Duration = INVITE_TTL.unsigned_abs();

/// The route of the join requests (§7.3).
const JOIN_REQUESTS: &str = "/v1/nodes/join-requests";

/// The most that an answer of the join request routes may take.
const ANSWER_LIMIT: usize = 64 * 1024;

/// What the phone joins a PC with: the invite of its QR code (§5.4 step 2).
#[derive(Debug, Clone)]
pub struct JoinParams {
    invite: Invite,
    direct_addrs: Vec<SocketAddr>,
}

impl JoinParams {
    /// A join through `invite`, decoded from the QR code.
    #[must_use]
    pub fn new(invite: Invite) -> Self {
        Self {
            invite,
            direct_addrs: Vec::new(),
        }
    }

    /// Adds socket addresses of the new PC's listener to try directly, next to the invite's relays. A phone has
    /// none, and the listener is relay-only (§5.4 step 1): the tests use it.
    #[must_use]
    pub fn with_direct_addrs(mut self, addrs: impl IntoIterator<Item = SocketAddr>) -> Self {
        self.direct_addrs.extend(addrs);
        self
    }
}

/// The time limits of a phone-assisted join.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinOptions {
    /// How long one attempt may take to reach the new PC.
    pub connect_timeout: Duration,
    /// How long an exchange with the new PC may take once connected: the protocol's 10 s (§6.2).
    pub exchange_deadline: Duration,
    /// The wait before a step asks the new PC again. It doubles after each further failure.
    pub retry_base: Duration,
    /// The longest wait between two attempts to reach the new PC.
    pub retry_max: Duration,
    /// How long after its start a step may still ask the new PC again. Zero is one attempt.
    pub retry_limit: Duration,
    /// How often [`AssistedJoin::approved`] asks the hub for the state of the request.
    pub poll_interval: Duration,
    /// How long after the join request was made [`AssistedJoin::approved`] may still wait.
    pub approval_limit: Duration,
}

impl Default for JoinOptions {
    fn default() -> Self {
        Self {
            connect_timeout: INVITE_CONNECT_TIMEOUT,
            exchange_deadline: INVITE_DEADLINE,
            retry_base: INVITE_RETRY_BASE,
            retry_max: INVITE_RETRY_MAX,
            retry_limit: INVITE_RETRY_LIMIT,
            poll_interval: JOIN_POLL_INTERVAL,
            approval_limit: JOIN_APPROVAL_LIMIT,
        }
    }
}

/// Why a step of a phone-assisted join failed. No variant carries the invite's code, a nonce or the join token.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum JoinError {
    /// The invite, or what the hub gave for the new PC, breaks a limit of §5.4 or §6.2. It was not sent.
    #[error("invalid {field}: {reason}")]
    InvalidInput {
        /// Which input.
        field: &'static str,
        /// What is wrong with it.
        reason: &'static str,
    },
    /// A call of the hub failed, or the hub refused it: `403` without the `nodes:invite` scope,
    /// `422 invalid_join_request`, `429 too_many_join_requests`, `409 join_request_closed`.
    #[error(transparent)]
    Hub(#[from] DeviceError),
    /// The join request cannot go on from the state the hub reports: `rejected` on the hub PC or by a nonce that
    /// does not match the invite, `expired`, `delivered` to an earlier call whose answer was lost, or
    /// `awaiting_reveal` when the approval is waited for before [`AssistedJoin::reveal`].
    #[error("the join request is {}", state_name(*.0))]
    Request(JoinRequestState),
    /// The new PC refused. `already_open`: it is talking to another phone, and the owner starts again on the PC.
    /// `hub_mismatch`: the join token is for another cloud, and the PC does not join.
    #[error("the new PC refused the invite: {0}")]
    Refused(InviteErrorCode),
    /// The new PC did not answer within the exchange's deadline.
    #[error("the new PC did not answer in time")]
    Timeout,
    /// The new PC could not be reached, or it closed the connection with no detail (it does when it is over its
    /// limits, and after it has taken a join token, §6.2).
    #[error("the new PC could not be reached: {0}")]
    Unreachable(String),
    /// The new PC's answer was not a valid message of `p2pc/invite/1`.
    #[error("the new PC's answer was not valid: {0}")]
    Protocol(&'static str),
}

impl From<AskError> for JoinError {
    fn from(error: AskError) -> Self {
        match error {
            AskError::Unreachable(reason) => Self::Unreachable(reason),
            AskError::Timeout => Self::Timeout,
            AskError::Protocol(what) => Self::Protocol(what),
        }
    }
}

/// The state of a join request as the API writes it.
fn state_name(state: JoinRequestState) -> &'static str {
    match state {
        JoinRequestState::AwaitingReveal => "awaiting_reveal",
        JoinRequestState::Pending => "pending",
        JoinRequestState::Approved => "approved",
        JoinRequestState::Rejected => "rejected",
        JoinRequestState::Expired => "expired",
        JoinRequestState::Delivered => "delivered",
    }
}

/// The body of `POST /v1/nodes/join-requests/{id}/reveal`.
#[derive(Serialize)]
struct Reveal<'a> {
    listener_nonce: &'a ListenerNonce,
}

/// A phone-assisted join of one PC: the join request on the hub, and what the phone holds for it.
///
/// It keeps the listener nonce and the join token in memory only, for as long as a step may need them again.
pub struct AssistedJoin {
    client: DeviceClient,
    options: JoinOptions,
    invite: Invite,
    listener: EndpointAddr,
    hub: EndpointKey,
    hub_name: String,
    id: JoinRequestId,
    hub_nonce: HubNonce,
    /// When the request was sent to the hub: the hub's 15 minutes began no earlier.
    made: Instant,
    listener_nonce: Option<ListenerNonce>,
    revealed: bool,
    join_token: Option<JoinToken>,
    delivered: bool,
}

impl AssistedJoin {
    /// Relays the invite to the hub of `client` as a join request (§5.4 step 3). The device needs the `nodes:invite`
    /// scope, which the default phone profile has.
    ///
    /// The invite is checked first: one that cannot be dialled is never sent. The hub decides about its expiry with
    /// its own clock (`422 invalid_join_request`). Nothing is sent to the new PC yet.
    pub async fn request(client: &DeviceClient, params: JoinParams, options: JoinOptions) -> Result<Self, JoinError> {
        let JoinParams { invite, direct_addrs } = params;
        let (Some(listener), Ok(_)) = (
            peer_addr(&invite.listener, &invite.relays, &direct_addrs),
            invite.encode(),
        ) else {
            return Err(JoinError::InvalidInput {
                field: "invite",
                reason: "not a valid invite",
            });
        };
        let info = client.connect().await?;
        let hub = client.hub().node_id;
        let body = CreateJoinRequest {
            listener_node_id: invite.listener.to_string(),
            iroh_node_id: invite.agent.to_string(),
            invite_expires_at: invite.expires_at,
            listener_commitment: invite.commitment.to_string(),
        };
        let made = Instant::now();
        let created: JoinRequestCreated = call(client, Method::POST, JOIN_REQUESTS, Some(&body))
            .await?
            .json(ANSWER_LIMIT)
            .await?;
        let hub_nonce = serde_json::from_value::<HubNonce>(serde_json::Value::String(created.hub_nonce))
            .map_err(|_| DeviceError::Protocol("the hub's nonce is not 32 bytes of lowercase hex".to_string()))?;
        Ok(Self {
            client: client.clone(),
            options,
            invite,
            listener,
            hub,
            // A hub that was never named has no name to show, as in its answer to a pairing.
            hub_name: info.hub_name.unwrap_or_default(),
            id: created.id,
            hub_nonce,
            made,
            listener_nonce: None,
            revealed: false,
            join_token: None,
            delivered: false,
        })
    }

    /// The ID of the join request on the hub.
    #[must_use]
    pub fn id(&self) -> JoinRequestId {
        self.id
    }

    /// The hub phrase (§5.4 step 7): 6 words that the phone and the new PC both show. The owner taps "Join" on the
    /// PC only if they match.
    #[must_use]
    pub fn hub_phrase(&self) -> CheckPhrase {
        self.invite.hub_phrase(&self.hub)
    }

    /// Exchanges the nonces (§5.4 step 4): opens the invite on the new PC, which binds itself to this phone and
    /// reveals its nonce, and gives that nonce to the hub. The request is then `pending`, and the phone tells the
    /// owner to approve the new PC in the app on the hub PC.
    ///
    /// The new PC is asked again while it cannot be reached, within the retry limit: it answers a repeated
    /// `InviteOpen` of the same phone with the same values the same way (§6.2). A refusal is final.
    ///
    /// Calling it again after a failure is safe. A nonce that the new PC already revealed is not asked again, and a
    /// reveal that reached the hub although its answer was lost counts as done.
    pub async fn reveal(&mut self) -> Result<(), JoinError> {
        if self.revealed {
            return Ok(());
        }
        let listener_nonce = match &self.listener_nonce {
            Some(nonce) => nonce.clone(),
            None => {
                let open = InviteRequest::InviteOpen {
                    code: self.invite.code.clone(),
                    hub_node_id: self.hub,
                    hub_nonce: self.hub_nonce,
                };
                let InviteResponse::InviteReveal { listener_nonce } = self.ask(&open).await? else {
                    return Err(JoinError::Protocol("not an answer to InviteOpen"));
                };
                self.listener_nonce.insert(listener_nonce).clone()
            }
        };
        let path = format!("{JOIN_REQUESTS}/{}/reveal", self.id);
        let body = Reveal {
            listener_nonce: &listener_nonce,
        };
        match call(&self.client, Method::POST, &path, Some(&body)).await {
            Ok(response) => drain(response).await,
            Err(DeviceError::Api { status: 409, code, .. }) if code == H2ErrorCode::JoinRequestClosed.as_str() => {
                // The hub takes one reveal only. It refuses the repeat of one that arrived, a nonce that does not
                // match the invite, and a request that is too old: the state of the request tells which.
                match self.state().await? {
                    JoinRequestState::Pending | JoinRequestState::Approved => {}
                    // Not revealed and refused: the request was made 15 minutes ago or more.
                    JoinRequestState::AwaitingReveal => return Err(JoinError::Request(JoinRequestState::Expired)),
                    state => return Err(JoinError::Request(state)),
                }
            }
            Err(error) => return Err(error.into()),
        }
        self.revealed = true;
        Ok(())
    }

    /// Waits until the hub PC approves the request (§5.4 steps 5 and 6), asking the hub every `poll_interval`.
    ///
    /// The wait goes on while the hub cannot be reached, and ends with [`JoinError::Request`] when the request is
    /// rejected, has expired, or is too old to be approved (`approval_limit` after it was made).
    pub async fn approved(&self) -> Result<(), JoinError> {
        loop {
            match self.state().await {
                Ok(JoinRequestState::Approved) => return Ok(()),
                Ok(JoinRequestState::Pending) => {}
                Ok(state) => return Err(JoinError::Request(state)),
                // The device client dials again by itself; the wait has its own limit.
                Err(DeviceError::Unreachable(_) | DeviceError::Timeout(_) | DeviceError::Busy) => {}
                Err(error) => return Err(error.into()),
            }
            if self.made.elapsed().saturating_add(self.options.poll_interval) >= self.options.approval_limit {
                return Err(JoinError::Request(JoinRequestState::Expired));
            }
            sleep(self.options.poll_interval).await;
        }
    }

    /// Fetches the join token of the approved request and hands it to the new PC with the hub's name (§5.4 step 6).
    ///
    /// The hub mints the token for this device only and returns it once, so the phone keeps it until the new PC has
    /// taken it: calling this again after a failure sends the same token. A call before the approval is the hub's
    /// refusal (`409 join_request_closed`).
    ///
    /// The new PC accepts no connection after it has taken a token (§6.2). So when its answer is lost on the way, a
    /// further attempt cannot reach it, and this ends with [`JoinError::Unreachable`] although the PC has the token:
    /// the PC's own screen tells.
    pub async fn deliver(&mut self) -> Result<(), JoinError> {
        if self.delivered {
            return Ok(());
        }
        let join_token = match &self.join_token {
            Some(token) => token.clone(),
            None => {
                let path = format!("{JOIN_REQUESTS}/{}/token", self.id);
                let answer: JoinRequestToken = call(&self.client, Method::POST, &path, None::<&()>)
                    .await?
                    .json(ANSWER_LIMIT)
                    .await?;
                self.join_token.insert(answer.join_token).clone()
            }
        };
        let invite = InviteRequest::Invite {
            code: self.invite.code.clone(),
            join_token,
            hub_name: self.hub_name.clone(),
        };
        // The listener checks the same and reads frames of 4 KiB at most: a message it must refuse is not sent.
        invite.validate().map_err(|violation| JoinError::InvalidInput {
            field: violation.field,
            reason: violation.reason,
        })?;
        let fits = serde_json::to_vec(&invite)
            .is_ok_and(|frame| u32::try_from(frame.len()).is_ok_and(|len| len <= INVITE_MAX_FRAME_LEN));
        if !fits {
            return Err(JoinError::InvalidInput {
                field: "join_token",
                reason: "the message is over the frame limit of the invite protocol",
            });
        }
        let answer = self.ask(&invite).await;
        if matches!(answer, Err(JoinError::Refused(_))) {
            // The new PC will not take this token: there is nothing left to do with it.
            self.join_token = None;
        }
        let InviteResponse::InviteAck {} = answer? else {
            return Err(JoinError::Protocol("not an answer to Invite"));
        };
        self.join_token = None;
        self.delivered = true;
        Ok(())
    }

    /// Withdraws the join request on the hub (§7.3): nothing is minted for it, and it no longer counts as one of
    /// the device's open requests. The hub refuses it for a request that is approved, delivered or expired
    /// (`409 join_request_closed`).
    pub async fn withdraw(&self) -> Result<(), JoinError> {
        let path = format!("{JOIN_REQUESTS}/{}", self.id);
        let response = call(&self.client, Method::DELETE, &path, None::<&()>).await?;
        drain(response).await;
        Ok(())
    }

    /// The state of the request on the hub.
    async fn state(&self) -> Result<JoinRequestState, DeviceError> {
        let path = format!("{JOIN_REQUESTS}/{}", self.id);
        let info: JoinRequestInfo = call(&self.client, Method::GET, &path, None::<&()>)
            .await?
            .json(ANSWER_LIMIT)
            .await?;
        Ok(info.state)
    }

    /// One exchange with the new PC's listener, tried again while the listener cannot be reached. A refusal and an
    /// answer that is not valid are final.
    async fn ask(&self, request: &InviteRequest) -> Result<InviteResponse, JoinError> {
        let limits = AskLimits {
            connect_timeout: self.options.connect_timeout,
            deadline: self.options.exchange_deadline,
            max_frame: INVITE_MAX_FRAME_LEN,
        };
        let started = Instant::now();
        let mut failures: u32 = 0;
        let answer: InviteResponse = loop {
            let endpoint = self.client.endpoint();
            let error = match ask(endpoint, self.listener.clone(), PROTOCOL_ALPN_INVITE, request, limits).await {
                Ok(answer) => break answer,
                Err(error @ AskError::Protocol(_)) => return Err(error.into()),
                Err(error) => error,
            };
            failures = failures.saturating_add(1);
            let delay = retry_delay(self.options.retry_base, self.options.retry_max, failures);
            if started.elapsed().saturating_add(delay) >= self.options.retry_limit {
                return Err(error.into());
            }
            tracing::debug!(failures, delay_ms = delay.as_millis(), %error, "the new PC gave no answer; asking again");
            sleep(delay).await;
        };
        answer
            .validate()
            .map_err(|_| JoinError::Protocol("a field of the answer is over its limit"))?;
        match answer {
            InviteResponse::InviteError { code } => Err(JoinError::Refused(code)),
            answer => Ok(answer),
        }
    }
}

impl fmt::Debug for AssistedJoin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssistedJoin")
            .field("id", &self.id)
            .field("hub", &self.hub)
            .field("listener", &self.invite.listener)
            .field("revealed", &self.revealed)
            .field("delivered", &self.delivered)
            .finish_non_exhaustive()
    }
}

/// One call of the hub's API: `body` as JSON, and the answer once the hub accepted the call.
async fn call<B: Serialize>(
    client: &DeviceClient,
    method: Method,
    path: &str,
    body: Option<&B>,
) -> Result<Response, DeviceError> {
    let uri = Uri::try_from(path).map_err(|_| DeviceError::InvalidRequest("the path is not valid"))?;
    let json = match body {
        Some(body) => serde_json::to_vec(body).map_err(|_| DeviceError::InvalidRequest("the body is not JSON"))?,
        None => Vec::new(),
    };
    let mut request = Request::new(Full::new(Bytes::from(json)));
    *request.method_mut() = method;
    *request.uri_mut() = uri;
    if body.is_some() {
        request
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    }
    client.request(request).await?.error_for_status().await
}

/// Reads an answer whose content is not needed to its end, so that its stream closes in order.
async fn drain(response: Response) {
    // The hub accepted the call: what its answer says beyond that changes nothing.
    let _ = response.bytes(ANSWER_LIMIT).await;
}
