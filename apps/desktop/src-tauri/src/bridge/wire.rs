// SPDX-License-Identifier: Apache-2.0

//! What crosses between the window's transport (`apps/web/src/transport/tauri.ts`) and `p2pc-device`.
//!
//! The values are the WebAssembly binding's (`crates/p2pc-device-wasm/src/convert.rs`, which `wasm.ts` reads), so that
//! the web app reads both transports the same way: a failure is a one-word `code` and never a message (the hub's words
//! stay here), a hub is its NodeId and relays, a status is one word. Only the shapes differ where Tauri's IPC does
//! better: headers are `[name, value]` pairs, and bytes travel as raw IPC bodies.

use std::str::FromStr;

use bytes::Bytes;
use http_body_util::Full;
use hyper::header::{CONTENT_LENGTH, HeaderMap, HeaderName, HeaderValue, TRANSFER_ENCODING};
use hyper::http::request::Builder;
use hyper::{Method, Request};
use iroh::Endpoint;
use p2pc_device::HubAddr;
use p2pc_device::device::{DeviceError, Status};
use p2pc_device::invite::JoinError;
use p2pc_proto::api::{JoinRequestState, ServerInfo};
use p2pc_proto::invite::{CheckPhrase, Invite, InviteErrorCode};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use super::body::{PipedBody, piped};
use crate::setup::hub::HubError;

/// The largest piece of bytes one call takes: a write to a service port, a piece of an upload. The transport cuts a
/// longer write into pieces; an upload's pieces are 256 KiB (`apps/web/src/upload/blob.ts`).
pub const MAX_PIECE: usize = 1024 * 1024;

/// The largest body of a request. The API's requests are small JSON; a file goes up as an upload, piece by piece.
pub const MAX_REQUEST_BODY: usize = 1024 * 1024;

/// The IPC header of a raw call that names its session.
pub const SESSION_HEADER: &str = "p2pc-session";

/// The IPC header of a raw call that names its port or upload.
pub const HANDLE_HEADER: &str = "p2pc-handle";

/// A failure, as the web app reads it: a one-word `code`, and for `api` the HTTP status and the API's error code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Failure {
    code: &'static str,
    /// For `api`: the HTTP status.
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    /// For `api`: the `code` of the hub's error body.
    #[serde(skip_serializing_if = "Option::is_none")]
    api_code: Option<String>,
}

impl Failure {
    /// A failure without fields.
    pub const fn new(code: &'static str) -> Self {
        Self {
            code,
            status: None,
            api_code: None,
        }
    }

    /// Its one-word code.
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// `invalid_request`: a call the window made that cannot be one.
    pub const fn invalid_request() -> Self {
        Self::new("invalid_request")
    }

    /// `closed`: what the call names was let go of (or never was), or the window's session ended.
    pub const fn closed() -> Self {
        Self::new("closed")
    }
}

impl From<&DeviceError> for Failure {
    fn from(error: &DeviceError) -> Self {
        match error {
            DeviceError::NotPaired => Self::new("not_paired"),
            DeviceError::Closed => Self::closed(),
            DeviceError::InvalidRequest(_) => Self::invalid_request(),
            DeviceError::RequestBody => Self::new("request_body"),
            DeviceError::InvalidHub => Self::new("invalid_hub"),
            DeviceError::Unreachable(_) => Self::new("unreachable"),
            DeviceError::Busy => Self::new("busy"),
            DeviceError::Timeout(_) => Self::new("timeout"),
            DeviceError::Protocol(_) => Self::new("protocol"),
            // The hub's `detail` stays out, and its `code` crosses only if it is one.
            DeviceError::Api { status, code, .. } => Self {
                status: Some(*status),
                api_code: Some(api_code(code)),
                ..Self::new("api")
            },
            DeviceError::TooLarge { .. } => Self::new("too_large"),
            _ => Self::new("other"),
        }
    }
}

/// Why the app's own device connection could not be had, before any request: no hub or no device key (a PC that made
/// no cloud has no device to speak as), or an endpoint that could not be bound.
impl From<HubError> for Failure {
    fn from(error: HubError) -> Self {
        match error {
            HubError::NotAvailable | HubError::NotPaired => Self::new("not_paired"),
            HubError::Unreachable => Self::new("unreachable"),
            HubError::Refused(status) => Self {
                status: Some(status),
                ..Self::new("api")
            },
            HubError::BadAnswer => Self::new("protocol"),
        }
    }
}

/// The hub's error `code` if it is one (`^[a-z0-9_]{1,64}$`), else `other`: a hostile hub writes that text.
fn api_code(code: &str) -> String {
    let is_code = (1..=64).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    String::from(if is_code { code } else { "other" })
}

/// Why a step of a phone-assisted join failed (§5.4): `hub` is a call of the hub, with the failure of that call, and
/// the other codes are the new PC's or the join's own. Like [`JoinError`], it never carries the invite's code, a nonce
/// or the join token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JoinFailure {
    code: &'static str,
    /// For `invalid_input`: which input.
    #[serde(skip_serializing_if = "Option::is_none")]
    field: Option<&'static str>,
    /// For `request`: the state of the join request on the hub, from which it cannot go on.
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<JoinRequestState>,
    /// For `refused`: the new PC's reason.
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<InviteErrorCode>,
    /// For `hub`: why the call failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    hub: Option<Failure>,
}

impl JoinFailure {
    /// A failure without fields.
    pub const fn new(code: &'static str) -> Self {
        Self {
            code,
            field: None,
            state: None,
            reason: None,
            hub: None,
        }
    }

    /// `invalid_input` of `field`.
    pub const fn invalid_input(field: &'static str) -> Self {
        Self {
            code: "invalid_input",
            field: Some(field),
            state: None,
            reason: None,
            hub: None,
        }
    }

    /// A call of the hub that failed, or a failure of the device connection itself: the web app reads it as the
    /// failure that any request would give.
    pub fn hub(failure: Failure) -> Self {
        Self {
            hub: Some(failure),
            ..Self::new("hub")
        }
    }
}

impl From<&JoinError> for JoinFailure {
    fn from(error: &JoinError) -> Self {
        match error {
            JoinError::InvalidInput { field, .. } => Self::invalid_input(field),
            JoinError::Hub(error) => Self::hub(Failure::from(error)),
            JoinError::Request(state) => Self {
                state: Some(*state),
                ..Self::new("request")
            },
            JoinError::Refused(reason) => Self {
                reason: Some(*reason),
                ..Self::new("refused")
            },
            // p2pc-device asks the new PC again after both, within its limit; the last attempt may end on either.
            JoinError::Timeout | JoinError::Unreachable(_) => Self::new("unreachable"),
            JoinError::Protocol(_) => Self::new("protocol"),
            _ => Self::new("other"),
        }
    }
}

/// A step of a join after its request (§5.4 steps 4 to 6), and the withdrawal of its request (§7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinStep {
    /// Exchanges the nonces with the new PC and gives the hub the PC's (step 4).
    Reveal,
    /// Waits until the hub PC approved the request (steps 5 and 6).
    Approved,
    /// Fetches the join token and hands it to the new PC (step 6).
    Deliver,
    /// Withdraws the request on the hub. It works after the join was closed.
    Withdraw,
}

/// The invite of a new PC's QR code (§5.4 step 2), without the link around it. The text is wiped: it holds the
/// invite's code, a secret until the new PC has used it.
pub fn decode_invite(text: String) -> Result<Invite, JoinFailure> {
    let text = Zeroizing::new(text);
    Invite::decode(&text).map_err(|_| JoinFailure::invalid_input("invite"))
}

/// The six words of a check phrase, as the web app shows them.
pub fn phrase_words(phrase: &CheckPhrase) -> Vec<String> {
    phrase.words().iter().map(|&word| word.to_owned()).collect()
}

/// A hub as the web app keeps it. Its direct addresses stay out: the web app does not dial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HubJson {
    pub node_id: String,
    pub relays: Vec<String>,
}

impl From<&HubAddr> for HubJson {
    fn from(hub: &HubAddr) -> Self {
        Self {
            node_id: hub.node_id.to_string(),
            relays: hub.relays.iter().map(|url| url.as_str().to_owned()).collect(),
        }
    }
}

/// A status as the web app names it.
pub const fn status_name(status: Status) -> &'static str {
    match status {
        Status::Disconnected => "disconnected",
        Status::Connected => "connected",
        Status::NotPaired => "not_paired",
        Status::Closed => "closed",
    }
}

/// A status the web app passed back; one it cannot have had reads as `disconnected`.
pub fn status_of(name: &str) -> Status {
    match name {
        "connected" => Status::Connected,
        "not_paired" => Status::NotPaired,
        "closed" => Status::Closed,
        _ => Status::Disconnected,
    }
}

/// The relay the app's endpoint is connected to (its home relay), if any.
pub fn relay_of(endpoint: &Endpoint) -> Option<String> {
    endpoint.addr().relay_urls().next().map(ToString::to_string)
}

/// A new window session (`device_open`): the connection as it is now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Opened {
    pub session: u64,
    pub status: &'static str,
    pub hub: HubJson,
    pub relay: Option<String>,
}

/// The hub's answer to `GET /v1/server` on the live connection (`device_connect`), and the connection as it is then:
/// every connection refreshes the hub's relays (§10.2).
#[derive(Debug, Clone, Serialize)]
pub struct Connected {
    pub server: ServerInfo,
    pub status: &'static str,
    pub hub: HubJson,
    pub relay: Option<String>,
}

/// The head of the hub's answer to a request or an upload; its body is read through `response`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Answer {
    pub response: u64,
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

/// A join request the hub made (`device_join`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Joined {
    pub join: u64,
    /// The id of the join request on the hub.
    pub id: String,
    /// The hub phrase (§5.4 step 7).
    pub hub_phrase: Vec<String>,
}

/// One request as the window describes it: a path with its query (the connection decides which hub it reaches).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Call {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: Option<Vec<u8>>,
}

/// The head of a request: its path, and its headers. p2pc-device checks the rest.
fn request_head(method: Method, path: &str, headers: &[(String, String)]) -> Result<Builder, Failure> {
    if !path.starts_with('/') {
        return Err(Failure::invalid_request());
    }
    let mut request = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| Failure::invalid_request())?;
        let value = HeaderValue::from_str(value).map_err(|_| Failure::invalid_request())?;
        request = request.header(name, value);
    }
    Ok(request)
}

/// The request the window described, with its whole body (at most [`MAX_REQUEST_BODY`]).
pub fn http_request(call: Call) -> Result<Request<Full<Bytes>>, Failure> {
    let method = Method::from_bytes(call.method.as_bytes()).map_err(|_| Failure::invalid_request())?;
    let body = call.body.unwrap_or_default();
    if body.len() > MAX_REQUEST_BODY {
        return Err(Failure::invalid_request());
    }
    request_head(method, &call.path, &call.headers)?
        .body(Full::new(Bytes::from(body)))
        .map_err(|_| Failure::invalid_request())
}

/// An upload as the window describes it (H2 §7.5): a `POST` to `path` whose body of `length` bytes, a decimal number
/// (a file may be longer than a JavaScript number holds exactly), the window then writes piece by piece.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct UploadStart {
    pub path: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    pub length: String,
}

/// The request of an upload, and the sender of its body's pieces. `Content-Length` is set here from the length (the
/// hub refuses an upload without one), so a header of the window that says how long the body is, or how it is
/// encoded, is refused.
pub(crate) fn upload_request(start: &UploadStart) -> Result<(mpsc::Sender<Bytes>, Request<PipedBody>), Failure> {
    let length = &start.length;
    // Digits only: `u64::from_str` alone would take a sign.
    if length.is_empty() || !length.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Failure::invalid_request());
    }
    let length = u64::from_str(length).map_err(|_| Failure::invalid_request())?;
    let request = request_head(Method::POST, &start.path, &start.headers)?;
    let sized = request
        .headers_ref()
        .is_some_and(|headers| headers.contains_key(CONTENT_LENGTH) || headers.contains_key(TRANSFER_ENCODING));
    if sized {
        return Err(Failure::invalid_request());
    }
    let (pieces, body) = piped(length);
    let request = request
        .header(CONTENT_LENGTH, HeaderValue::from(length))
        .body(body)
        .map_err(|_| Failure::invalid_request())?;
    Ok((pieces, request))
}

/// Response headers as `[name, value]` pairs; a value that is not UTF-8 is read lossily.
pub fn header_pairs(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect()
}

/// The session and the handle that a raw call names in its IPC headers ([`SESSION_HEADER`], [`HANDLE_HEADER`]).
pub fn raw_ids(headers: &HeaderMap) -> Result<(u64, u64), Failure> {
    Ok((id_header(headers, SESSION_HEADER)?, id_header(headers, HANDLE_HEADER)?))
}

fn id_header(headers: &HeaderMap, name: &str) -> Result<u64, Failure> {
    let mut values = headers.get_all(name).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return Err(Failure::invalid_request());
    };
    let text = value.to_str().map_err(|_| Failure::invalid_request())?;
    // Digits only, as the transport writes an id.
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Failure::invalid_request());
    }
    u64::from_str(text).map_err(|_| Failure::invalid_request())
}

/// A piece of a raw call: its bytes, at most [`MAX_PIECE`]. A longer one is refused before it is copied.
pub fn raw_piece(bytes: &[u8]) -> Result<Vec<u8>, Failure> {
    if bytes.len() > MAX_PIECE {
        return Err(Failure::invalid_request());
    }
    Ok(bytes.to_vec())
}

/// A piece that came as JSON: Tauri's IPC sends a raw body as an array of numbers when the webview could not use its
/// custom protocol.
pub fn json_piece(value: &serde_json::Value) -> Result<Vec<u8>, Failure> {
    let serde_json::Value::Array(numbers) = value else {
        return Err(Failure::invalid_request());
    };
    if numbers.len() > MAX_PIECE {
        return Err(Failure::invalid_request());
    }
    numbers
        .iter()
        .map(|number| {
            number
                .as_u64()
                .and_then(|n| u8::try_from(n).ok())
                .ok_or_else(Failure::invalid_request)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use hyper::header::{HeaderMap, HeaderValue};
    use p2pc_device::device::{DeviceError, Status};
    use p2pc_device::invite::JoinError;
    use p2pc_proto::api::JoinRequestState;
    use p2pc_proto::invite::InviteErrorCode;
    use p2pc_proto::pair::EndpointKey;
    use serde_json::json;

    use super::*;

    fn json_of(value: &impl Serialize) -> serde_json::Value {
        serde_json::to_value(value).expect("json")
    }

    #[test]
    fn device_failures_are_one_word_and_never_the_hub_s_words() {
        let cases = [
            (DeviceError::NotPaired, json!({"code": "not_paired"})),
            (DeviceError::Closed, json!({"code": "closed"})),
            (
                DeviceError::InvalidRequest("a path"),
                json!({"code": "invalid_request"}),
            ),
            (DeviceError::RequestBody, json!({"code": "request_body"})),
            (DeviceError::InvalidHub, json!({"code": "invalid_hub"})),
            (
                DeviceError::Unreachable("no route".into()),
                json!({"code": "unreachable"}),
            ),
            (DeviceError::Busy, json!({"code": "busy"})),
            (DeviceError::Timeout("the answer"), json!({"code": "timeout"})),
            (DeviceError::Protocol("not HTTP".into()), json!({"code": "protocol"})),
            (DeviceError::TooLarge { limit: 10 }, json!({"code": "too_large"})),
            (
                DeviceError::Api {
                    status: 409,
                    code: "last_admin_device".into(),
                    detail: Some("words of the hub".into()),
                },
                json!({"code": "api", "status": 409, "api_code": "last_admin_device"}),
            ),
            // A code that is not one is the hub's text: it does not cross.
            (
                DeviceError::Api {
                    status: 500,
                    code: "<script>".into(),
                    detail: None,
                },
                json!({"code": "api", "status": 500, "api_code": "other"}),
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(json_of(&Failure::from(&error)), expected, "{error:?}");
        }
        assert_eq!(api_code(&"a".repeat(64)), "a".repeat(64));
        assert_eq!(api_code(&"a".repeat(65)), "other");
        assert_eq!(api_code(""), "other");
    }

    #[test]
    fn a_pc_without_a_device_connection_is_not_paired() {
        assert_eq!(Failure::from(HubError::NotAvailable).code(), "not_paired");
        assert_eq!(Failure::from(HubError::NotPaired).code(), "not_paired");
        assert_eq!(Failure::from(HubError::Unreachable).code(), "unreachable");
        assert_eq!(Failure::from(HubError::BadAnswer).code(), "protocol");
        assert_eq!(
            json_of(&Failure::from(HubError::Refused(503))),
            json!({"code": "api", "status": 503})
        );
    }

    #[test]
    fn join_failures_say_which_side_failed_and_never_what_was_sent() {
        let cases = [
            (
                JoinError::InvalidInput {
                    field: "invite",
                    reason: "not a valid invite",
                },
                json!({"code": "invalid_input", "field": "invite"}),
            ),
            (
                JoinError::Hub(DeviceError::Api {
                    status: 422,
                    code: "invalid_join_request".into(),
                    detail: Some("words of the hub".into()),
                }),
                json!({"code": "hub", "hub": {"code": "api", "status": 422, "api_code": "invalid_join_request"}}),
            ),
            (
                JoinError::Request(JoinRequestState::Rejected),
                json!({"code": "request", "state": "rejected"}),
            ),
            (
                JoinError::Refused(InviteErrorCode::HubMismatch),
                json!({"code": "refused", "reason": "hub_mismatch"}),
            ),
            (JoinError::Timeout, json!({"code": "unreachable"})),
            (JoinError::Unreachable("gone".into()), json!({"code": "unreachable"})),
            (JoinError::Protocol("not the protocol"), json!({"code": "protocol"})),
        ];
        for (error, expected) in cases {
            assert_eq!(json_of(&JoinFailure::from(&error)), expected, "{error:?}");
        }
        assert_eq!(
            json_of(&JoinFailure::hub(Failure::new("busy"))),
            json!({"code": "hub", "hub": {"code": "busy"}})
        );
    }

    #[test]
    fn a_text_that_is_not_an_invite_is_invalid_input() {
        for broken in ["", "p2pc_inv_broken", "https://app.example.com/invite#p2pc_inv_x"] {
            assert_eq!(
                decode_invite(broken.to_owned()).map(|_| ()),
                Err(JoinFailure::invalid_input("invite")),
                "{broken}"
            );
        }
    }

    #[test]
    fn join_steps_are_named_as_the_transport_names_them() {
        for (name, step) in [
            ("reveal", JoinStep::Reveal),
            ("approved", JoinStep::Approved),
            ("deliver", JoinStep::Deliver),
            ("withdraw", JoinStep::Withdraw),
        ] {
            assert_eq!(serde_json::from_value::<JoinStep>(json!(name)).expect(name), step);
        }
        assert!(serde_json::from_value::<JoinStep>(json!("approve")).is_err());
    }

    #[test]
    fn statuses_are_named_and_an_unknown_name_is_disconnected() {
        for status in [
            Status::Disconnected,
            Status::Connected,
            Status::NotPaired,
            Status::Closed,
        ] {
            assert_eq!(status_of(status_name(status)), status);
        }
        assert_eq!(status_of("dreaming"), Status::Disconnected);
    }

    #[test]
    fn a_hub_crosses_as_its_node_id_and_relays() {
        let key = "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6"; // gitleaks:allow
        let hub = HubAddr::new(
            EndpointKey::from_str(key).expect("a key"),
            vec![url::Url::parse("https://relay.example.invalid/").expect("a url")],
        );
        assert_eq!(
            json_of(&HubJson::from(&hub)),
            json!({"node_id": key, "relays": ["https://relay.example.invalid/"]})
        );
    }

    fn call(method: &str, path: &str, headers: &[(&str, &str)], body: Option<Vec<u8>>) -> Call {
        Call {
            method: method.into(),
            path: path.into(),
            headers: headers
                .iter()
                .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
                .collect(),
            body,
        }
    }

    #[test]
    fn a_request_is_made_as_the_window_described_it() {
        let request = http_request(call(
            "POST",
            "/v1/jobs?kind=service",
            &[("x-a", "b")],
            Some(b"{}".to_vec()),
        ))
        .expect("a request");
        assert_eq!(request.method(), Method::POST);
        assert_eq!(request.uri(), "/v1/jobs?kind=service");
        assert_eq!(request.headers().get("x-a"), Some(&HeaderValue::from_static("b")));
        let window: Call = serde_json::from_value(json!({"method": "GET", "path": "/v1/server"})).expect("a call");
        assert_eq!(window, call("GET", "/v1/server", &[], None));
    }

    #[test]
    fn a_request_that_cannot_be_made_is_invalid() {
        for broken in [
            call("GET", "v1/server", &[], None),
            call("GET", "https://elsewhere.example.invalid/v1/server", &[], None),
            call("G T", "/v1/server", &[], None),
            call("GET", "/v1/server", &[("bad name", "b")], None),
            call("GET", "/v1/server", &[("x-a", "line\nbreak")], None),
            call("POST", "/v1/jobs", &[], Some(vec![0; MAX_REQUEST_BODY + 1])),
        ] {
            assert_eq!(
                http_request(broken.clone()).map(|_| ()),
                Err(Failure::invalid_request()),
                "{broken:?}"
            );
        }
        assert!(http_request(call("POST", "/v1/jobs", &[], Some(vec![0; MAX_REQUEST_BODY]))).is_ok());
    }

    fn start(path: &str, headers: &[(&str, &str)], length: &str) -> UploadStart {
        UploadStart {
            path: path.into(),
            headers: headers
                .iter()
                .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
                .collect(),
            length: length.into(),
        }
    }

    #[test]
    fn an_upload_announces_its_length_and_refuses_one_the_window_sets() {
        let (_pieces, request) =
            upload_request(&start("/v1/blobs", &[("x-p2pc-sha256", "ab")], "5000000000")).expect("an upload");
        assert_eq!(request.method(), Method::POST);
        assert_eq!(
            request.headers().get(CONTENT_LENGTH),
            Some(&HeaderValue::from_static("5000000000"))
        );
        for broken in [
            start("/v1/blobs", &[], ""),
            start("/v1/blobs", &[], "-1"),
            start("/v1/blobs", &[], "+5"),
            start("/v1/blobs", &[], "1.5"),
            start("/v1/blobs", &[], " 5"),
            start("/v1/blobs", &[], "99999999999999999999"),
            start("/v1/blobs", &[("content-length", "5")], "5"),
            start("/v1/blobs", &[("Transfer-Encoding", "chunked")], "5"),
            start("blobs", &[], "5"),
        ] {
            assert_eq!(
                upload_request(&broken).map(|_| ()).err(),
                Some(Failure::invalid_request()),
                "{broken:?}"
            );
        }
    }

    #[test]
    fn response_headers_are_pairs_and_read_lossily() {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        headers.insert("x-bytes", HeaderValue::from_bytes(b"a\xffb").expect("a value"));
        assert_eq!(
            header_pairs(&headers),
            [
                ("content-type".to_owned(), "application/json".to_owned()),
                ("x-bytes".to_owned(), "a\u{fffd}b".to_owned()),
            ]
        );
    }

    fn ids(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(*name, HeaderValue::from_static(value));
        }
        headers
    }

    #[test]
    fn a_raw_call_names_its_session_and_handle_in_its_headers() {
        assert_eq!(
            raw_ids(&ids(&[("p2pc-session", "3"), ("p2pc-handle", "41")])),
            Ok((3, 41))
        );
        for broken in [
            ids(&[("p2pc-session", "3")]),
            ids(&[("p2pc-handle", "41")]),
            ids(&[("p2pc-session", "-3"), ("p2pc-handle", "41")]),
            ids(&[("p2pc-session", "3"), ("p2pc-handle", "4 1")]),
            ids(&[("p2pc-session", ""), ("p2pc-handle", "41")]),
            ids(&[("p2pc-session", "99999999999999999999"), ("p2pc-handle", "41")]),
            ids(&[("p2pc-session", "3"), ("p2pc-session", "4"), ("p2pc-handle", "41")]),
        ] {
            assert_eq!(raw_ids(&broken), Err(Failure::invalid_request()), "{broken:?}");
        }
    }

    #[test]
    fn a_piece_is_raw_bytes_or_their_json_numbers_and_has_a_limit() {
        assert_eq!(raw_piece(&[1, 2]), Ok(vec![1, 2]));
        assert_eq!(raw_piece(&vec![0; MAX_PIECE + 1]), Err(Failure::invalid_request()));
        assert_eq!(json_piece(&json!([0, 255, 7])), Ok(vec![0, 255, 7]));
        for broken in [json!([256]), json!([-1]), json!([1.5]), json!("AQI="), json!({"0": 1})] {
            assert_eq!(json_piece(&broken), Err(Failure::invalid_request()), "{broken}");
        }
        assert_eq!(
            json_piece(&serde_json::Value::Array(vec![json!(0); MAX_PIECE + 1])),
            Err(Failure::invalid_request())
        );
    }
}
