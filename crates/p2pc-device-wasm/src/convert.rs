// SPDX-License-Identifier: Apache-2.0

//! What crosses between JavaScript and `p2pc-device`, kept apart from `wasm-bindgen` so that it is tested natively.

use std::str::FromStr;

use bytes::Bytes;
use http_body_util::Full;
use hyper::header::{CONTENT_LENGTH, HeaderName, HeaderValue, TRANSFER_ENCODING};
use hyper::http::request::Builder;
use hyper::{HeaderMap, Method, Request};
use iroh::{RelayMode, RelayUrl};
use p2pc_device::HubAddr;
use p2pc_device::device::{DeviceError, Status};
use p2pc_device::invite::JoinError;
use p2pc_device::pair::{PairError, Paired};
use p2pc_proto::api::{JoinRequestState, Scope, ServerInfo};
use p2pc_proto::ids::AccountId;
use p2pc_proto::invite::{CheckPhrase, Invite, InviteErrorCode};
use p2pc_proto::pair::{EndpointKey, PairErrorCode, PairingTicket};
use serde::Serialize;
use tokio::sync::mpsc;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::upload::{PipedBody, piped};

/// A failure, as the web app reads it (`apps/web/src/transport/wasm.ts`): a one-word `code`, and for some codes a
/// field. It never carries a message: those could hold the hub's words, and the web app words its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Failure {
    code: &'static str,
    /// For `invalid_input`: which input.
    #[serde(skip_serializing_if = "Option::is_none")]
    field: Option<&'static str>,
    /// For `api`: the HTTP status.
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    /// For `api`: the `code` of the hub's error body.
    #[serde(skip_serializing_if = "Option::is_none")]
    api_code: Option<String>,
}

impl Failure {
    pub(crate) const fn new(code: &'static str) -> Self {
        Self {
            code,
            field: None,
            status: None,
            api_code: None,
        }
    }

    /// `invalid_input` of `field`.
    pub(crate) const fn invalid_input(field: &'static str) -> Self {
        Self {
            code: "invalid_input",
            field: Some(field),
            status: None,
            api_code: None,
        }
    }

    pub(crate) fn to_json(&self) -> String {
        // Words and a number only, so it cannot fail; if it ever did, the web app would read an unknown failure.
        serde_json::to_string(self).unwrap_or_else(|_| String::from(r#"{"code":"other"}"#))
    }
}

impl From<&PairError> for Failure {
    fn from(error: &PairError) -> Self {
        match error {
            PairError::InvalidInput { field, .. } => Self::invalid_input(field),
            PairError::Refused(PairErrorCode::InvalidTicket) => Self::new("invalid_ticket"),
            PairError::Refused(PairErrorCode::RateLimited) => Self::new("rate_limited"),
            PairError::Refused(PairErrorCode::HubTooOld) => Self::new("hub_too_old"),
            PairError::Expired => Self::new("expired"),
            // p2pc-device retries both while the ticket is valid; the last attempt may still end on either.
            PairError::Timeout | PairError::Unreachable(_) => Self::new("unreachable"),
            // A refusal this build does not know, or an answer that is not the protocol.
            _ => Self::new("protocol"),
        }
    }
}

impl From<&DeviceError> for Failure {
    fn from(error: &DeviceError) -> Self {
        match error {
            DeviceError::NotPaired => Self::new("not_paired"),
            DeviceError::Closed => Self::new("closed"),
            DeviceError::InvalidRequest(_) => Self::new("invalid_request"),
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

/// The hub's error `code` if it is one (`^[a-z0-9_]{1,64}$`), else `other`: a hostile hub writes that text.
fn api_code(code: &str) -> String {
    let is_code = (1..=64).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    String::from(if is_code { code } else { "other" })
}

/// Why a step of a phone-assisted join failed (§5.4), as the web app reads it (`joinFailureOf` in `wasm.ts`). It says
/// which side failed: `hub` is a call of the hub, with the failure of that call, and the other codes are the new PC's
/// or the join's own. Like [`JoinError`], it never carries the invite's code, a nonce or the join token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct JoinFailure {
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
    pub(crate) const fn new(code: &'static str) -> Self {
        Self {
            code,
            field: None,
            state: None,
            reason: None,
            hub: None,
        }
    }

    /// `invalid_input` of `field`.
    pub(crate) const fn invalid_input(field: &'static str) -> Self {
        Self {
            code: "invalid_input",
            field: Some(field),
            state: None,
            reason: None,
            hub: None,
        }
    }

    pub(crate) fn to_json(&self) -> String {
        // Words and a number only, so it cannot fail; if it ever did, the web app would read an unknown failure.
        serde_json::to_string(self).unwrap_or_else(|_| String::from(r#"{"code":"other"}"#))
    }
}

impl From<&JoinError> for JoinFailure {
    fn from(error: &JoinError) -> Self {
        match error {
            JoinError::InvalidInput { field, .. } => Self::invalid_input(field),
            JoinError::Hub(error) => Self {
                hub: Some(Failure::from(error)),
                ..Self::new("hub")
            },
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

/// How a step of a join ended, for the web app. `None` is a step that the closing of the join cut short.
pub(crate) fn join_step(ended: Option<Result<(), JoinError>>) -> Result<(), JoinFailure> {
    match ended {
        Some(result) => result.map_err(|error| JoinFailure::from(&error)),
        None => Err(JoinFailure::new("closed")),
    }
}

/// The invite of a new PC's QR code (§5.4 step 2), without the link around it. The text is wiped: it holds the
/// invite's code, a secret until the new PC has used it.
pub(crate) fn decode_invite(text: String) -> Result<Invite, JoinFailure> {
    let text = Zeroizing::new(text);
    Invite::decode(&text).map_err(|_| JoinFailure::invalid_input("invite"))
}

/// The six words of a check phrase, as the web app shows them.
pub(crate) fn phrase_words(phrase: &CheckPhrase) -> Vec<String> {
    phrase.words().iter().map(|&word| word.to_owned()).collect()
}

/// [`Paired`] as the web app reads it (`pairedOf` in `wasm.ts`).
#[derive(Serialize)]
struct PairedJson<'a> {
    device_id: &'a str,
    hub_name: &'a str,
    account_id: &'a AccountId,
    scopes: &'a [Scope],
    server_version: &'a str,
    api_version: u32,
    hub: HubJson,
}

/// [`HubAddr`] as the web app stores it (`hubOf` in `wasm.ts`). Its direct addresses stay out: a browser cannot dial
/// them.
#[derive(Serialize)]
struct HubJson {
    node_id: String,
    relays: Vec<String>,
}

impl From<&HubAddr> for HubJson {
    fn from(hub: &HubAddr) -> Self {
        Self {
            node_id: hub.node_id.to_string(),
            relays: hub.relays.iter().map(|url| url.as_str().to_owned()).collect(),
        }
    }
}

fn json(value: &impl Serialize) -> Result<String, Failure> {
    serde_json::to_string(value).map_err(|_| Failure::new("protocol"))
}

/// The hub's `Paired`, as the web app stores it.
pub(crate) fn paired_json(paired: &Paired) -> Result<String, Failure> {
    json(&PairedJson {
        device_id: &paired.device_id,
        hub_name: &paired.hub_name,
        account_id: &paired.account_id,
        scopes: &paired.scopes,
        server_version: &paired.server_version,
        api_version: paired.api_version,
        hub: HubJson::from(&paired.hub),
    })
}

/// A hub address, as the web app stores it.
pub(crate) fn hub_json(hub: &HubAddr) -> Result<String, Failure> {
    json(&HubJson::from(hub))
}

/// The hub's answer to `GET /v1/server`, in the API's JSON.
pub(crate) fn server_info_json(info: &ServerInfo) -> Result<String, Failure> {
    json(info)
}

/// A stored hub address: its NodeId in lowercase hex and its `http(s)` relay URLs.
pub(crate) fn hub_addr(node_id: &str, relays: &[String]) -> Result<HubAddr, Failure> {
    let invalid = || Failure::new("invalid_hub");
    let node_id = EndpointKey::from_str(node_id).map_err(|_| invalid())?;
    let relays = relays
        .iter()
        .map(|relay| {
            Url::parse(relay)
                .ok()
                .filter(|url| matches!(url.scheme(), "https" | "http"))
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(invalid)?;
    Ok(HubAddr::new(node_id, relays))
}

/// The relay map of the device's endpoint: exactly the hub's relays, and none at all without them (never iroh's
/// public defaults by accident).
pub(crate) fn relay_mode(relays: &[Url]) -> RelayMode {
    if relays.is_empty() {
        RelayMode::Disabled
    } else {
        RelayMode::custom(relays.iter().cloned().map(RelayUrl::from))
    }
}

/// The device key from the bytes the web app passed; the passed copy is wiped. `None` unless it is 32 bytes.
pub(crate) fn key_bytes(mut bytes: Vec<u8>) -> Option<Zeroizing<[u8; 32]>> {
    let key = <[u8; 32]>::try_from(bytes.as_slice()).ok().map(Zeroizing::new);
    bytes.zeroize();
    key
}

/// The pairing ticket; the text is wiped, since the ticket is a secret until the hub consumes it.
pub(crate) fn decode_ticket(text: String) -> Result<PairingTicket, Failure> {
    let text = Zeroizing::new(text);
    PairingTicket::decode(&text).map_err(|_| Failure::invalid_input("ticket"))
}

/// The head of a request the web app described: a path with its query (the connection decides which hub it
/// reaches), and `headers` as names and values in turn. p2pc-device checks the rest.
fn request_head(method: Method, path: &str, headers: &[String]) -> Result<Builder, Failure> {
    let invalid = || Failure::new("invalid_request");
    let (headers, odd) = headers.as_chunks::<2>();
    if !path.starts_with('/') || !odd.is_empty() {
        return Err(invalid());
    }
    let mut request = Request::builder().method(method).uri(path);
    for [name, value] in headers {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| invalid())?;
        let value = HeaderValue::from_str(value).map_err(|_| invalid())?;
        request = request.header(name, value);
    }
    Ok(request)
}

/// The request the web app described, with its whole body.
pub(crate) fn http_request(
    method: &str,
    path: &str,
    headers: &[String],
    body: Option<Vec<u8>>,
) -> Result<Request<Full<Bytes>>, Failure> {
    let invalid = || Failure::new("invalid_request");
    let method = Method::from_bytes(method.as_bytes()).map_err(|_| invalid())?;
    request_head(method, path, headers)?
        .body(Full::new(Bytes::from(body.unwrap_or_default())))
        .map_err(|_| invalid())
}

/// The request of an upload (H2 §7.5): a `POST` to `path` whose body of `length` bytes is sent piece by piece
/// through the sender. `length` is a decimal number, as the web app writes a file's size: a file may be longer than
/// the module's memory. `Content-Length` is set here from it (the hub refuses an upload without one), so a header of
/// the web app that says how long the body is, or how it is encoded, is refused.
pub(crate) fn upload_request(
    path: &str,
    headers: &[String],
    length: &str,
) -> Result<(mpsc::Sender<Bytes>, Request<PipedBody>), Failure> {
    let invalid = || Failure::new("invalid_request");
    // Digits only: `u64::from_str` alone would take a sign.
    if length.is_empty() || !length.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    let length = u64::from_str(length).map_err(|_| invalid())?;
    let request = request_head(Method::POST, path, headers)?;
    let sized = request
        .headers_ref()
        .is_some_and(|headers| headers.contains_key(CONTENT_LENGTH) || headers.contains_key(TRANSFER_ENCODING));
    if sized {
        return Err(invalid());
    }
    let (pieces, body) = piped(length);
    let request = request
        .header(CONTENT_LENGTH, HeaderValue::from(length))
        .body(body)
        .map_err(|_| invalid())?;
    Ok((pieces, request))
}

/// Response headers as names and values in turn; a value that is not UTF-8 is read lossily.
pub(crate) fn header_list(headers: &HeaderMap) -> Vec<String> {
    headers
        .iter()
        .flat_map(|(name, value)| {
            [
                name.as_str().to_owned(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            ]
        })
        .collect()
}

pub(crate) const fn status_name(status: Status) -> &'static str {
    match status {
        Status::Disconnected => "disconnected",
        Status::Connected => "connected",
        Status::NotPaired => "not_paired",
        Status::Closed => "closed",
    }
}

/// A status the web app passed back; one it cannot have had reads as `disconnected`.
pub(crate) fn status_of(name: &str) -> Status {
    match name {
        "connected" => Status::Connected,
        "not_paired" => Status::NotPaired,
        "closed" => Status::Closed,
        _ => Status::Disconnected,
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use hyper::Method;
    use hyper::body::Body;
    use hyper::header::HeaderValue;
    use iroh::RelayUrl;
    use p2pc_proto::api::{JoinRequestState, Scope};
    use p2pc_proto::auth::ServerAddress;
    use p2pc_proto::ids::AccountId;
    use p2pc_proto::invite::{InviteCode, InviteErrorCode, ListenerCommitment};
    use p2pc_proto::pair::{EndpointKey, PairErrorCode};
    use serde_json::{Value, json};
    use time::OffsetDateTime;

    use super::*;

    const HUB: &str = "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6";
    const RELAY: &str = "https://relay.example.com/";

    fn parsed(text: &str) -> Value {
        serde_json::from_str(text).expect("valid JSON")
    }

    fn hub() -> HubAddr {
        HubAddr::new(EndpointKey::from_str(HUB).unwrap(), vec![Url::parse(RELAY).unwrap()])
    }

    #[test]
    fn pair_failures_have_the_codes_the_web_app_reads() {
        let cases = [
            (
                PairError::InvalidInput {
                    field: "label",
                    reason: "too long",
                },
                json!({"code": "invalid_input", "field": "label"}),
            ),
            (
                PairError::Refused(PairErrorCode::InvalidTicket),
                json!({"code": "invalid_ticket"}),
            ),
            (
                PairError::Refused(PairErrorCode::RateLimited),
                json!({"code": "rate_limited"}),
            ),
            (
                PairError::Refused(PairErrorCode::HubTooOld),
                json!({"code": "hub_too_old"}),
            ),
            (PairError::Refused(PairErrorCode::Unknown), json!({"code": "protocol"})),
            (PairError::Expired, json!({"code": "expired"})),
            (PairError::Timeout, json!({"code": "unreachable"})),
            (
                PairError::Unreachable("the relay is down".into()),
                json!({"code": "unreachable"}),
            ),
            (PairError::Protocol("not an answer"), json!({"code": "protocol"})),
        ];
        for (error, expected) in cases {
            assert_eq!(parsed(&Failure::from(&error).to_json()), expected, "{error:?}");
        }
    }

    #[test]
    fn device_failures_have_the_test_clients_names_and_no_words_of_the_hub() {
        let cases = [
            (DeviceError::NotPaired, json!({"code": "not_paired"})),
            (DeviceError::Closed, json!({"code": "closed"})),
            (
                DeviceError::InvalidRequest("no path"),
                json!({"code": "invalid_request"}),
            ),
            (DeviceError::RequestBody, json!({"code": "request_body"})),
            (DeviceError::InvalidHub, json!({"code": "invalid_hub"})),
            (DeviceError::Unreachable("lost".into()), json!({"code": "unreachable"})),
            (DeviceError::Busy, json!({"code": "busy"})),
            (DeviceError::Timeout("response"), json!({"code": "timeout"})),
            (DeviceError::Protocol("not HTTP".into()), json!({"code": "protocol"})),
            (
                DeviceError::Api {
                    status: 409,
                    code: "last_admin_device".into(),
                    detail: Some("words of the hub".into()),
                },
                json!({"code": "api", "status": 409, "api_code": "last_admin_device"}),
            ),
            (DeviceError::TooLarge { limit: 10 }, json!({"code": "too_large"})),
        ];
        for (error, expected) in cases {
            assert_eq!(parsed(&Failure::from(&error).to_json()), expected, "{error:?}");
        }
    }

    #[test]
    fn the_hubs_api_code_crosses_only_if_it_is_a_code() {
        let crossed = |code: &str| {
            let error = DeviceError::Api {
                status: 400,
                code: code.into(),
                detail: None,
            };
            parsed(&Failure::from(&error).to_json())["api_code"].clone()
        };
        let longest = "a".repeat(64);
        for code in ["not_found", "last_admin_device", "e2", &longest] {
            assert_eq!(crossed(code), json!(code), "{code}");
        }
        let too_long = "a".repeat(65);
        for code in [
            "",
            "Not_Found",
            "not-found",
            "not found",
            "<b>x</b>",
            "código",
            &too_long,
        ] {
            assert_eq!(crossed(code), json!("other"), "{code}");
        }
    }

    #[test]
    fn paired_is_json_in_the_api_field_names() {
        let paired = Paired {
            device_id: "dev_1".into(),
            hub_name: "Home".into(),
            account_id: AccountId::from_str("acc_01ARZ3NDEKTSV4RRFFQ69G5FAV").unwrap(),
            scopes: vec![Scope::TemplatesLaunch, Scope::BlobsWrite],
            server_version: "0.2.0".into(),
            api_version: 2,
            hub: hub(),
        };
        assert_eq!(
            parsed(&paired_json(&paired).unwrap()),
            json!({
                "device_id": "dev_1",
                "hub_name": "Home",
                "account_id": "acc_01ARZ3NDEKTSV4RRFFQ69G5FAV",
                "scopes": ["templates:launch", "blobs:write"],
                "server_version": "0.2.0",
                "api_version": 2,
                "hub": {"node_id": HUB, "relays": [RELAY]},
            })
        );
    }

    #[test]
    fn the_hubs_server_info_crosses_in_the_apis_json() {
        let mut info = ServerInfo::new(ServerAddress::new(HUB, vec![Url::parse(RELAY).unwrap()]), "0.2.0");
        info.api_version = 2;
        info.hub_name = Some("Home".into());
        let json = parsed(&server_info_json(&info).unwrap());
        assert_eq!(json["node_id"], HUB);
        assert_eq!(json["relays"], json!([RELAY]));
        assert_eq!(json["version"], "0.2.0");
        assert_eq!(json["api_version"], 2);
        assert_eq!(json["hub_name"], "Home");
        assert_eq!(serde_json::from_value::<ServerInfo>(json).unwrap(), info);
    }

    #[test]
    fn hub_addresses_cross_both_ways() {
        assert_eq!(hub_addr(HUB, &[RELAY.to_owned()]), Ok(hub()));
        assert_eq!(
            parsed(&hub_json(&hub()).unwrap()),
            json!({"node_id": HUB, "relays": [RELAY]})
        );
        let invalid = Err(Failure::new("invalid_hub"));
        assert_eq!(hub_addr("not hex", &[]), invalid);
        assert_eq!(hub_addr(&HUB.to_uppercase(), &[]), invalid);
        assert_eq!(hub_addr(HUB, &["ftp://relay.example.com/".to_owned()]), invalid);
        assert_eq!(hub_addr(HUB, &["not a URL".to_owned()]), invalid);
    }

    #[test]
    fn the_relay_map_is_exactly_the_hubs_relays() {
        assert_eq!(relay_mode(&[]), RelayMode::Disabled);
        let url = Url::parse(RELAY).unwrap();
        assert_eq!(
            relay_mode(std::slice::from_ref(&url)),
            RelayMode::custom([RelayUrl::from(url)])
        );
    }

    #[test]
    fn the_device_key_is_32_bytes() {
        assert_eq!(key_bytes(vec![7; 32]).map(|key| *key), Some([7; 32]));
        assert_eq!(key_bytes(vec![7; 31]), None);
        assert_eq!(key_bytes(vec![7; 33]), None);
        assert_eq!(key_bytes(Vec::new()), None);
    }

    #[test]
    fn a_ticket_is_decoded_and_a_broken_one_is_invalid_input() {
        let ticket = PairingTicket {
            hub: EndpointKey::from_str(HUB).unwrap(),
            relays: vec![Url::parse(RELAY).unwrap()],
            code: [7; 16],
            expires_at: OffsetDateTime::from_unix_timestamp(1_900_000_000).unwrap(),
        };
        assert_eq!(decode_ticket(ticket.encode().unwrap()), Ok(ticket));
        assert_eq!(
            decode_ticket("p2pc_pair_broken".to_owned()).map(|_| ()),
            Err(Failure::invalid_input("ticket"))
        );
    }

    /// The invite that `apps/web/src/invite/invite.test.ts` decodes too, so that the two decoders agree on the format.
    /// Its NodeIds are public test vectors of Ed25519, and its code and commitment are fixed bytes.
    const INVITE: &str = "p2pc_inv_pmrhmir2gewce3bchirdgyrwmezdoytdmnswentbgqzginrsmezwcodegazgcntggbsdomzwguztemjvg43tczdfgi2dgyjwgnqwgmbuhbqtcodcgu4wiyjshercyitbei5cezbxgvqtsobqge4deyrrgbqwen3egu2geztfmqzwgojwgqydom3bgbswkmjxgjtdgzdbme3demzsgvqwmmbsgfqtmodgg4ydonjrgfqselbcoirduwzcnb2hi4dthixs64tfnrqxsltfpbqw24dmmuxgg33nf4rf2lbcmmrduitbgrshc33cpfugcndeofxwe6lime2gi4lpmj4wqyjueiwce3jchirdaojqheydsmbzga4taojqheydsmbzga4taojqheydsmbzga4taojqheydsmbzga4taojqheydsmbzga4taojqheydsmbzga4taojqhercyitfei5dcojqgaydambqgayh2"; // gitleaks:allow
    const LISTENER: &str = "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"; // gitleaks:allow
    const AGENT: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"; // gitleaks:allow

    fn invite() -> Invite {
        Invite {
            listener: EndpointKey::from_str(LISTENER).unwrap(),
            agent: EndpointKey::from_str(AGENT).unwrap(),
            relays: vec![Url::parse(RELAY).unwrap()],
            code: InviteCode::from_bytes([7; 16]),
            commitment: ListenerCommitment::from_bytes([9; 32]),
            expires_at: OffsetDateTime::from_unix_timestamp(1_900_000_000).unwrap(),
        }
    }

    #[test]
    fn an_invite_is_decoded_and_a_broken_one_is_invalid_input() {
        assert_eq!(invite().encode().unwrap(), INVITE, "the vector the web app shares");
        assert_eq!(decode_invite(INVITE.to_owned()), Ok(invite()));
        let refused = Err(JoinFailure::invalid_input("invite"));
        for broken in [
            String::new(),
            "p2pc_inv_broken".to_owned(),
            // The QR's link is the web app's to take apart: the binding takes the invite itself.
            format!("https://app.example.com/invite#{INVITE}"),
            INVITE.to_uppercase(),
            INVITE.replacen("p2pc_inv_", "p2pc_pair_", 1),
            format!("{INVITE} "),
        ] {
            assert_eq!(decode_invite(broken.clone()).map(|_| ()), refused, "{broken}");
        }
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
                JoinError::Hub(DeviceError::Api {
                    status: 409,
                    code: "<b>join_request_closed</b>".into(),
                    detail: None,
                }),
                json!({"code": "hub", "hub": {"code": "api", "status": 409, "api_code": "other"}}),
            ),
            (
                JoinError::Hub(DeviceError::NotPaired),
                json!({"code": "hub", "hub": {"code": "not_paired"}}),
            ),
            (
                JoinError::Hub(DeviceError::Unreachable("lost".into())),
                json!({"code": "hub", "hub": {"code": "unreachable"}}),
            ),
            (
                JoinError::Hub(DeviceError::Protocol("the hub's nonce is not 32 bytes".into())),
                json!({"code": "hub", "hub": {"code": "protocol"}}),
            ),
            (
                JoinError::Request(JoinRequestState::Rejected),
                json!({"code": "request", "state": "rejected"}),
            ),
            (
                JoinError::Refused(InviteErrorCode::AlreadyOpen),
                json!({"code": "refused", "reason": "already_open"}),
            ),
            // p2pc-device asks the new PC again after both, within its limit; the last attempt may end on either.
            (JoinError::Timeout, json!({"code": "unreachable"})),
            (
                JoinError::Unreachable("the relay is down".into()),
                json!({"code": "unreachable"}),
            ),
            (
                JoinError::Protocol("not an answer to InviteOpen"),
                json!({"code": "protocol"}),
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(parsed(&JoinFailure::from(&error).to_json()), expected, "{error:?}");
        }
    }

    #[test]
    fn the_state_of_a_join_request_and_the_new_pcs_reason_cross_in_the_specs_words() {
        let states = [
            (JoinRequestState::AwaitingReveal, "awaiting_reveal"),
            (JoinRequestState::Pending, "pending"),
            (JoinRequestState::Approved, "approved"),
            (JoinRequestState::Rejected, "rejected"),
            (JoinRequestState::Expired, "expired"),
            (JoinRequestState::Delivered, "delivered"),
        ];
        for (state, name) in states {
            assert_eq!(
                parsed(&JoinFailure::from(&JoinError::Request(state)).to_json()),
                json!({"code": "request", "state": name})
            );
        }
        let reasons = [
            (InviteErrorCode::InvalidCode, "invalid_code"),
            (InviteErrorCode::Expired, "expired"),
            (InviteErrorCode::AlreadyOpen, "already_open"),
            (InviteErrorCode::HubMismatch, "hub_mismatch"),
            // A reason of a newer app: the web app words it as a refusal it does not know.
            (InviteErrorCode::Unknown, "unknown"),
        ];
        for (reason, name) in reasons {
            assert_eq!(
                parsed(&JoinFailure::from(&JoinError::Refused(reason)).to_json()),
                json!({"code": "refused", "reason": name})
            );
        }
    }

    #[test]
    fn a_step_that_the_closing_of_the_join_cut_short_is_closed() {
        assert_eq!(join_step(Some(Ok(()))), Ok(()));
        assert_eq!(
            join_step(Some(Err(JoinError::Request(JoinRequestState::Expired)))),
            Err(JoinFailure::from(&JoinError::Request(JoinRequestState::Expired)))
        );
        let closed = join_step(None).unwrap_err();
        assert_eq!(parsed(&closed.to_json()), json!({"code": "closed"}));
    }

    #[test]
    fn the_hub_phrase_crosses_as_its_six_words() {
        let hub = EndpointKey::from_str(HUB).unwrap();
        let words = phrase_words(&invite().hub_phrase(&hub));
        assert_eq!(words.len(), 6);
        assert_eq!(words.join(" "), invite().hub_phrase(&hub).to_string());
        assert!(
            words
                .iter()
                .all(|word| !word.is_empty() && word.bytes().all(|b| b.is_ascii_lowercase())),
            "{words:?}"
        );
    }

    #[test]
    fn a_request_is_built_from_the_web_apps_parts() {
        let headers = ["content-type", "application/json", "x-a", "1"].map(String::from);
        let request = http_request("POST", "/v1/jobs?kind=service", &headers, Some(b"{}".to_vec())).unwrap();
        assert_eq!(request.method(), Method::POST);
        assert_eq!(request.uri(), "/v1/jobs?kind=service");
        assert_eq!(request.headers()["content-type"], "application/json");
        assert_eq!(request.headers()["x-a"], "1");
        assert_eq!(request.body().size_hint().exact(), Some(2));
        assert_eq!(
            http_request("GET", "/v1/server", &[], None)
                .unwrap()
                .body()
                .size_hint()
                .exact(),
            Some(0)
        );

        let invalid = Err(Failure::new("invalid_request"));
        assert_eq!(http_request("NOT A METHOD", "/", &[], None).map(|_| ()), invalid);
        assert_eq!(http_request("GET", "not a path at all", &[], None).map(|_| ()), invalid);
        assert_eq!(http_request("GET", "/", &["odd".to_owned()], None).map(|_| ()), invalid);
        assert_eq!(
            http_request("GET", "/", &["bad name".to_owned(), "v".to_owned()], None).map(|_| ()),
            invalid
        );
        assert_eq!(
            http_request("GET", "/", &["x".to_owned(), "bad\nvalue".to_owned()], None).map(|_| ()),
            invalid
        );
    }

    #[test]
    fn an_upload_is_a_post_of_the_announced_length() {
        let headers = ["x-p2pc-sha256", "ab", "content-type", "application/octet-stream"].map(String::from);
        let (_pieces, request) = upload_request("/v1/blobs", &headers, "1048576").unwrap();
        assert_eq!(request.method(), Method::POST);
        assert_eq!(request.uri(), "/v1/blobs");
        assert_eq!(request.headers()["content-length"], "1048576");
        assert_eq!(request.headers()["x-p2pc-sha256"], "ab");
        assert_eq!(request.headers()["content-type"], "application/octet-stream");
        assert_eq!(request.body().size_hint().exact(), Some(1_048_576));
        // A length is not bound by the module's memory, which holds 4 GiB at most.
        let (_pieces, large) = upload_request("/v1/blobs", &[], "8589934592").unwrap();
        assert_eq!(large.headers()["content-length"], "8589934592");
        assert_eq!(large.body().size_hint().exact(), Some(8_589_934_592));
    }

    #[test]
    fn an_upload_that_cannot_be_made_is_an_invalid_request() {
        let invalid = Err(Failure::new("invalid_request"));
        for length in ["", "-1", "+5", "1.5", "1e3", " 5", "5 ", "0x10", "18446744073709551616"] {
            assert_eq!(
                upload_request("/v1/blobs", &[], length).map(|_| ()),
                invalid,
                "{length:?}"
            );
        }
        assert_eq!(upload_request("v1/blobs", &[], "1").map(|_| ()), invalid);
        assert_eq!(
            upload_request("/v1/blobs", &["odd".to_owned()], "1").map(|_| ()),
            invalid
        );
        // The length is the announced one and the body is not chunked: the hub needs `Content-Length` (§7.5).
        for name in ["content-length", "Content-Length", "transfer-encoding"] {
            let headers = [name.to_owned(), "5".to_owned()];
            assert_eq!(
                upload_request("/v1/blobs", &headers, "5").map(|_| ()),
                invalid,
                "{name}"
            );
        }
    }

    #[test]
    fn response_headers_cross_as_names_and_values_in_turn() {
        let mut headers = HeaderMap::new();
        headers.append("content-type", HeaderValue::from_static("text/plain"));
        headers.append("x-many", HeaderValue::from_static("a"));
        headers.append("x-many", HeaderValue::from_static("b"));
        headers.append("x-bytes", HeaderValue::from_bytes(b"caf\xe9").unwrap());
        let lossy = format!("caf{}", char::REPLACEMENT_CHARACTER);
        assert_eq!(
            header_list(&headers),
            [
                "content-type",
                "text/plain",
                "x-many",
                "a",
                "x-many",
                "b",
                "x-bytes",
                lossy.as_str()
            ]
        );
    }

    #[test]
    fn statuses_have_one_word_names() {
        for status in [
            Status::Disconnected,
            Status::Connected,
            Status::NotPaired,
            Status::Closed,
        ] {
            assert_eq!(status_of(status_name(status)), status);
        }
        assert_eq!(status_name(Status::NotPaired), "not_paired");
        assert_eq!(status_of("dreaming"), Status::Disconnected);
    }
}
