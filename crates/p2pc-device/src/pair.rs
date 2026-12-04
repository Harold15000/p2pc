// SPDX-License-Identifier: Apache-2.0

//! The pairing client: the device side of `p2pc/pair/1` (H2 §5.3).
//!
//! The caller creates the device key, **stores it**, and binds an endpoint with it before it calls this module
//! (§5.3 step 1). One exchange: the device dials the hub named by the ticket, opens one stream, sends `Pair` and
//! reads one answer; the hub then closes the connection.

use std::net::SocketAddr;
use std::time::Duration;

use iroh::Endpoint;
use iroh::endpoint::Connection;
use n0_future::time::timeout;
use p2pc_proto::PROTOCOL_ALPN_PAIR;
use p2pc_proto::api::Scope;
use p2pc_proto::ids::AccountId;
use p2pc_proto::pair::{PAIR_DEADLINE, PAIR_MAX_FRAME_LEN, PairErrorCode, PairRequest, PairResponse, PairingTicket};
use p2pc_proto::protocol::{FrameError, read_frame_with_limit, write_frame};

use crate::hub::HubAddr;

/// How long one attempt may take to reach the hub. A relayed handshake takes well under a second (E9); this bounds
/// a hub that is off.
pub const PAIR_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// What the device sends to pair (§5.3 step 2).
#[derive(Debug, Clone)]
pub struct PairParams {
    ticket: PairingTicket,
    label: String,
    platform: String,
    direct_addrs: Vec<SocketAddr>,
}

impl PairParams {
    /// Pairing with `ticket` (from the QR code) as a device named `label` (at most 128 bytes) on `platform` (a
    /// short hint such as `"iOS Safari"`, at most 64 bytes).
    pub fn new(ticket: PairingTicket, label: impl Into<String>, platform: impl Into<String>) -> Self {
        Self {
            ticket,
            label: label.into(),
            platform: platform.into(),
            direct_addrs: Vec::new(),
        }
    }

    /// Adds socket addresses of the hub to try directly, next to the ticket's relays. A phone has none.
    #[must_use]
    pub fn with_direct_addrs(mut self, addrs: impl IntoIterator<Item = SocketAddr>) -> Self {
        self.direct_addrs.extend(addrs);
        self
    }

    /// The hub this pairing dials: the ticket's NodeId and relays, plus the direct addresses.
    #[must_use]
    pub fn hub(&self) -> HubAddr {
        HubAddr::new(self.ticket.hub, self.ticket.relays.clone()).with_direct_addrs(self.direct_addrs.iter().copied())
    }
}

/// The time limits of a pairing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairOptions {
    /// How long one attempt may take to reach the hub.
    pub connect_timeout: Duration,
    /// How long the exchange may take once connected: the protocol's 10 s (§5.3).
    pub exchange_deadline: Duration,
}

impl Default for PairOptions {
    fn default() -> Self {
        Self {
            connect_timeout: PAIR_CONNECT_TIMEOUT,
            exchange_deadline: PAIR_DEADLINE,
        }
    }
}

/// A successful pairing (§5.3 steps 3 and 4). Nothing in it is secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paired {
    /// The device's ID on the hub.
    pub device_id: String,
    /// The hub's name, for the device's screens.
    pub hub_name: String,
    /// The account the device belongs to.
    pub account_id: AccountId,
    /// What the device may do.
    pub scopes: Vec<Scope>,
    /// The hub's version (semver).
    pub server_version: String,
    /// The hub's REST API version.
    pub api_version: u32,
    /// The hub to store and to dial on `p2pc/device/1` from now on: the NodeId and relays of the ticket.
    pub hub: HubAddr,
}

/// Why a pairing failed. No variant carries the ticket.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PairError {
    /// The ticket, the label or the platform breaks a limit of §5.3 step 2. Nothing was sent.
    #[error("invalid {field}: {reason}")]
    InvalidInput {
        /// Which input.
        field: &'static str,
        /// What is wrong with it.
        reason: &'static str,
    },
    /// The hub refused. `invalid_ticket` is its one answer for an unknown, expired, revoked or used ticket.
    #[error("the hub refused the pairing: {0}")]
    Refused(PairErrorCode),
    /// The hub did not answer within the exchange's deadline.
    #[error("the hub did not answer in time")]
    Timeout,
    /// The hub could not be reached, or it closed the connection with no detail (it does when it is over its
    /// limits, §5.3).
    #[error("the hub could not be reached: {0}")]
    Unreachable(String),
    /// The hub's answer was not a valid message of `p2pc/pair/1`.
    #[error("the hub's answer was not valid: {0}")]
    Protocol(&'static str),
}

/// One pairing attempt: dial, `Pair`, one answer. Every step has a time limit.
///
/// The inputs are checked first, so a label, a platform or a ticket that the hub would refuse is never sent.
pub async fn pair_once(endpoint: &Endpoint, params: &PairParams, options: &PairOptions) -> Result<Paired, PairError> {
    let request = PairRequest::Pair {
        ticket: params.ticket.clone(),
        label: params.label.clone(),
        platform: params.platform.clone(),
    };
    request.validate().map_err(|v| PairError::InvalidInput {
        field: v.field,
        reason: v.reason,
    })?;
    let hub = params.hub();
    let (Ok(addr), Ok(_)) = (hub.endpoint_addr(), params.ticket.encode()) else {
        return Err(PairError::InvalidInput {
            field: "ticket",
            reason: "not a valid pairing ticket",
        });
    };
    let conn = match timeout(options.connect_timeout, endpoint.connect(addr, PROTOCOL_ALPN_PAIR)).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(e)) => return Err(PairError::Unreachable(e.to_string())),
        Err(_) => return Err(PairError::Unreachable("the connection attempt timed out".to_string())),
    };
    let answer = timeout(options.exchange_deadline, exchange(&conn, &request)).await;
    // One exchange per connection: the hub closes it too.
    conn.close(0u32.into(), b"");
    let answer = answer.map_err(|_| PairError::Timeout)??;
    answer
        .validate()
        .map_err(|_| PairError::Protocol("a field of the answer is over its limit"))?;
    match answer {
        PairResponse::Paired {
            device_id,
            hub_name,
            account_id,
            scopes,
            server_version,
            api_version,
        } => Ok(Paired {
            device_id,
            hub_name,
            account_id,
            scopes,
            server_version,
            api_version,
            hub,
        }),
        PairResponse::PairError { code } => Err(PairError::Refused(code)),
        PairResponse::Error { .. } | PairResponse::Unknown => Err(PairError::Protocol("not an answer to Pair")),
    }
}

/// Sends `request` on a new stream and reads the one answer.
async fn exchange(conn: &Connection, request: &PairRequest) -> Result<PairResponse, PairError> {
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| PairError::Unreachable(e.to_string()))?;
    write_frame(&mut send, request)
        .await
        .map_err(|e| PairError::Unreachable(e.to_string()))?;
    let _ = send.finish();
    match read_frame_with_limit::<PairResponse, _>(&mut recv, PAIR_MAX_FRAME_LEN).await {
        Ok(Some(answer)) => Ok(answer),
        // A hub over its limits closes with no answer (§5.3).
        Ok(None) => Err(PairError::Unreachable(
            "the hub closed the stream with no answer".to_string(),
        )),
        Err(e @ (FrameError::Io(_) | FrameError::Truncated)) => Err(PairError::Unreachable(e.to_string())),
        Err(FrameError::TooLarge { .. }) => Err(PairError::Protocol("the answer is over the frame limit")),
        Err(FrameError::InvalidUtf8 | FrameError::InvalidJson { .. } | FrameError::Encode) => {
            Err(PairError::Protocol("the answer did not decode"))
        }
    }
}
