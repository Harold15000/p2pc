// SPDX-License-Identifier: Apache-2.0

//! The response to a request made over a device stream.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::{HeaderMap, StatusCode};
use iroh::endpoint::Connection;
use n0_future::task::AbortOnDropHandle;
use n0_future::time::timeout;
use p2pc_proto::api::Problem;
use serde::de::DeserializeOwned;

use crate::device::{DeviceError, stream_failure};
use crate::io::FaultSlot;

/// The most that an error body of the hub may hold.
const PROBLEM_LIMIT: usize = 64 * 1024;

/// A response of the hub: its status and headers, and a body still to be read.
#[derive(Debug)]
pub struct Response {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) body: ResponseBody,
}

impl Response {
    /// The response of an exchange, once its headers are in.
    pub(crate) fn new(response: hyper::Response<Incoming>, exchange: Exchange) -> Self {
        let (parts, incoming) = response.into_parts();
        Self {
            status: parts.status,
            headers: parts.headers,
            body: ResponseBody { incoming, exchange },
        }
    }

    /// The status code.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// The headers.
    #[must_use]
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// The body, to read piece by piece.
    #[must_use]
    pub fn into_body(self) -> ResponseBody {
        self.body
    }

    /// The whole body. A body over `limit` bytes is refused with [`DeviceError::TooLarge`].
    pub async fn bytes(self, limit: usize) -> Result<Bytes, DeviceError> {
        self.body.collect(limit).await
    }

    /// Turns an answer that is not a success (`2xx`) into [`DeviceError::Api`], with the `code` and the `detail` of
    /// the hub's error body (`application/problem+json`).
    pub async fn error_for_status(self) -> Result<Self, DeviceError> {
        if self.status.is_success() {
            return Ok(self);
        }
        let status = self.status.as_u16();
        // The body only explains the status: if it cannot be read, the status alone stands.
        let (code, detail) = self
            .json::<Problem>(PROBLEM_LIMIT)
            .await
            .map(|problem| (problem.code, problem.detail))
            .unwrap_or_default();
        Err(DeviceError::Api { status, code, detail })
    }

    /// The whole body, at most `limit` bytes, parsed as JSON.
    pub async fn json<T: DeserializeOwned>(self, limit: usize) -> Result<T, DeviceError> {
        let bytes = self.bytes(limit).await?;
        // The parser's own message can quote the document, which may hold a secret: only where it failed is kept.
        serde_json::from_slice(&bytes).map_err(|e| {
            DeviceError::Protocol(format!(
                "the answer is not the expected JSON (line {}, column {})",
                e.line(),
                e.column()
            ))
        })
    }
}

/// What keeps an exchange going, and what explains its failure.
pub(crate) struct Exchange {
    pub(crate) conn: Connection,
    pub(crate) fault: Arc<FaultSlot>,
    /// How long the reader of the body waits for its next piece.
    pub(crate) idle: Duration,
    /// The task that moves the bytes of the stream. It ends with the exchange.
    pub(crate) _driver: AbortOnDropHandle<()>,
}

/// The body of a [`Response`].
///
/// It holds the stream of its exchange until it is read to its end or dropped; dropping it early abandons the rest.
pub struct ResponseBody {
    pub(crate) incoming: Incoming,
    pub(crate) exchange: Exchange,
}

impl ResponseBody {
    /// The next piece of the body, or `None` at its end.
    ///
    /// A wait over the idle limit of the client ends with [`DeviceError::Timeout`]: the hub ends a streaming answer
    /// that has nothing to send after 60 s (H1 §10), so a body that is silent for longer has stalled.
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, DeviceError> {
        loop {
            let Ok(frame) = timeout(self.exchange.idle, self.incoming.frame()).await else {
                return Err(DeviceError::Timeout("the hub sent nothing more in time"));
            };
            match frame {
                None => return Ok(None),
                Some(Ok(frame)) => {
                    // Trailers carry nothing the API uses.
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        return Ok(Some(data));
                    }
                }
                Some(Err(error)) => {
                    return Err(stream_failure(&self.exchange.conn, &self.exchange.fault, &error));
                }
            }
        }
    }

    /// The whole body. A body over `limit` bytes is refused with [`DeviceError::TooLarge`], and nothing beyond the
    /// limit is kept in memory. Every piece is waited for as in [`ResponseBody::chunk`].
    pub async fn collect(mut self, limit: usize) -> Result<Bytes, DeviceError> {
        let mut body = BytesMut::new();
        while let Some(chunk) = self.chunk().await? {
            if chunk.len() > limit.saturating_sub(body.len()) {
                return Err(DeviceError::TooLarge { limit });
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body.freeze())
    }
}

impl fmt::Debug for ResponseBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseBody").finish_non_exhaustive()
    }
}
