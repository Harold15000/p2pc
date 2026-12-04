// SPDX-License-Identifier: Apache-2.0

//! One message and one answer on a connection of its own: the shape of `p2pc/pair/1` and `p2pc/invite/1` (H2 §6.2).

use std::time::Duration;

use iroh::endpoint::Connection;
use iroh::{Endpoint, EndpointAddr};
use n0_future::time::timeout;
use p2pc_proto::protocol::{FrameError, read_frame_with_limit, write_frame};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// Why an exchange gave no answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum AskError {
    /// The peer could not be reached, or it closed the connection with no answer (it does when it is over its
    /// limits).
    #[error("{0}")]
    Unreachable(String),
    /// The peer did not answer within the deadline.
    #[error("no answer in time")]
    Timeout,
    /// The answer was not a valid message of the protocol.
    #[error("{0}")]
    Protocol(&'static str),
}

/// The limits of one exchange.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AskLimits {
    /// How long the dial may take.
    pub(crate) connect_timeout: Duration,
    /// How long the exchange may take once connected.
    pub(crate) deadline: Duration,
    /// The largest answer, in bytes.
    pub(crate) max_frame: u32,
}

/// Dials `addr` on `alpn`, sends `request` on a new stream, reads the one answer and closes the connection. Every
/// step has a time limit.
pub(crate) async fn ask<Q, A>(
    endpoint: &Endpoint,
    addr: EndpointAddr,
    alpn: &[u8],
    request: &Q,
    limits: AskLimits,
) -> Result<A, AskError>
where
    Q: Serialize + ?Sized,
    A: DeserializeOwned,
{
    let conn = match timeout(limits.connect_timeout, endpoint.connect(addr, alpn)).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(e)) => return Err(AskError::Unreachable(e.to_string())),
        Err(_) => return Err(AskError::Unreachable("the connection attempt timed out".to_string())),
    };
    let answer = timeout(limits.deadline, exchange(&conn, request, limits.max_frame)).await;
    // One exchange per connection: the peer closes it too.
    conn.close(0u32.into(), b"");
    answer.map_err(|_| AskError::Timeout)?
}

/// Sends `request` on a new stream and reads the one answer.
async fn exchange<Q, A>(conn: &Connection, request: &Q, max_frame: u32) -> Result<A, AskError>
where
    Q: Serialize + ?Sized,
    A: DeserializeOwned,
{
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| AskError::Unreachable(e.to_string()))?;
    write_frame(&mut send, request).await.map_err(|e| match e {
        FrameError::Io(_) | FrameError::Truncated => AskError::Unreachable(e.to_string()),
        // Not the peer's doing, and no later attempt can change it.
        _ => AskError::Protocol("the message does not make a frame"),
    })?;
    let _ = send.finish();
    match read_frame_with_limit::<A, _>(&mut recv, max_frame).await {
        Ok(Some(answer)) => Ok(answer),
        // A peer over its limits closes with no answer (§5.3, §6.2).
        Ok(None) => Err(AskError::Unreachable(
            "the stream was closed with no answer".to_string(),
        )),
        Err(e @ (FrameError::Io(_) | FrameError::Truncated)) => Err(AskError::Unreachable(e.to_string())),
        Err(FrameError::TooLarge { .. }) => Err(AskError::Protocol("the answer is over the frame limit")),
        Err(FrameError::InvalidUtf8 | FrameError::InvalidJson { .. } | FrameError::Encode) => {
            Err(AskError::Protocol("the answer did not decode"))
        }
    }
}
