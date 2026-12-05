// SPDX-License-Identifier: Apache-2.0

//! One exchange with the hub's REST API, behind [`HubTransport`].
//!
//! The calls of [`super::api`] are written against this trait, so they are tested with a scripted transport; the real
//! one, [`super::link::DeviceLink`], runs each exchange on a stream of the app's device connection (`p2pc/device/1`,
//! H2 §6.3) and is tested against a hub on loopback.

use std::fmt;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::setup::hub::HubError;

/// The HTTP methods the app uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Patch,
    Delete,
}

impl Method {
    /// The method's name on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
            Method::Patch => "PATCH",
            Method::Delete => "DELETE",
        }
    }
}

/// A request of the app to its hub. No request of the app carries a secret: the device is authenticated by its key
/// (§6.3), never by a header or a body.
#[derive(Clone, PartialEq, Eq)]
pub struct HubRequest {
    pub method: Method,
    /// The path and the query, for example `/v1/nodes?limit=100`.
    pub path: String,
    /// A JSON body.
    pub body: Option<Vec<u8>>,
    /// How long the whole exchange may take, the dial of a new connection included.
    pub timeout: Duration,
    /// The most bytes of the answer's body that are kept; a longer answer is an error.
    pub limit: usize,
}

impl fmt::Debug for HubRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubRequest")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("body_len", &self.body.as_ref().map(Vec::len))
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// The hub's answer: its status and its whole body.
///
/// The body can hold a secret (a join token, a pairing ticket): it is wiped when dropped, and `Debug` shows only its
/// length (SI-H2-1).
#[derive(Clone, PartialEq, Eq)]
pub struct HubResponse {
    pub status: u16,
    pub body: Zeroizing<Vec<u8>>,
}

impl HubResponse {
    /// An answer with `status` and `body`.
    pub fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            body: Zeroizing::new(body.into()),
        }
    }

    /// Whether the status is a success (`2xx`).
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

impl fmt::Debug for HubResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubResponse")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Sends one request to the hub and waits for its whole answer. Blocking: the app calls it from a blocking thread.
///
/// An answer with an error status is an `Ok`: the caller decides what the status means. An `Err` says that there was
/// no answer.
pub trait HubTransport: Send + Sync {
    fn send(&self, request: &HubRequest) -> Result<HubResponse, HubError>;

    /// Ends the connection, if there is one: the hub was stopped, or the app is done with it. The next request
    /// connects again. Nothing to do for a transport without a connection.
    fn close(&self) {}
}

impl<T: HubTransport + ?Sized> HubTransport for std::sync::Arc<T> {
    fn send(&self, request: &HubRequest) -> Result<HubResponse, HubError> {
        (**self).send(request)
    }

    fn close(&self) {
        (**self).close();
    }
}

/// The transport of a build or a PC without a device connection: there is no hub to talk to.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoTransport;

impl HubTransport for NoTransport {
    fn send(&self, _: &HubRequest) -> Result<HubResponse, HubError> {
        Err(HubError::NotAvailable)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    #[test]
    fn closing_reaches_the_transport_behind_a_shared_handle() {
        struct Counting(AtomicU32);
        impl HubTransport for Counting {
            fn send(&self, _: &HubRequest) -> Result<HubResponse, HubError> {
                Err(HubError::NotAvailable)
            }
            fn close(&self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let counting = Arc::new(Counting(AtomicU32::new(0)));
        // The app shares one transport as `Arc<dyn HubTransport>`.
        let shared: Arc<dyn HubTransport> = counting.clone();
        shared.close();
        assert_eq!(counting.0.load(Ordering::SeqCst), 1);
        // A transport without a connection has nothing to close.
        NoTransport.close();
    }

    #[test]
    fn an_answer_never_shows_its_body() {
        let answer = HubResponse::new(201, br#"{"join_token":"p2pc_join_EXAMPLEONLY"}"#.to_vec()); // gitleaks:allow
        let shown = format!("{answer:?}");
        assert!(!shown.contains("p2pc_join_"), "{shown}");
        assert!(shown.contains("201"), "{shown}");
        assert!(answer.is_success());
        assert!(!HubResponse::new(404, Vec::new()).is_success());
        assert!(!HubResponse::new(199, Vec::new()).is_success());
        assert!(!HubResponse::new(300, Vec::new()).is_success());
    }

    #[test]
    fn a_pc_without_a_device_connection_has_no_hub() {
        let request = HubRequest {
            method: Method::Get,
            path: "/v1/server".to_owned(),
            body: None,
            timeout: Duration::from_secs(1),
            limit: 1024,
        };
        assert_eq!(NoTransport.send(&request), Err(HubError::NotAvailable));
        assert_eq!(
            [Method::Get, Method::Post, Method::Patch, Method::Delete].map(Method::as_str),
            ["GET", "POST", "PATCH", "DELETE"]
        );
    }
}
