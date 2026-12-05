// SPDX-License-Identifier: Apache-2.0

//! The hub's REST calls the app makes, over a [`HubTransport`].
//!
//! The hub PC's app is the owner device, an `admin` principal (H2 §5.3). [`HubClient`] is every call it makes:
//!
//! - first run (§8.2 steps 4 and 5, [`HubApi`]): `PATCH /v1/server`, `POST /v1/nodes/join-tokens`,
//!   `POST /v1/devices/pairing-tickets`, `DELETE /v1/devices/pairing-tickets/{id}`, `GET /v1/devices/pairing-tickets`,
//!   `GET /v1/devices`, and `DELETE /v1/devices/{id}` for step 5's "Not you? Revoke" (§5.3 step 5);
//! - the uninstaller (§8.7 step 1, [`HubNodes`]): `GET /v1/nodes`, `DELETE /v1/nodes/{id}`;
//! - the template bundle's delivery (§14.1): `GET /v1/templates`, for the version the hub serves;
//! - "Stop sharing this PC" on the hub PC (§8.4): `GET /v1/jobs` and `POST /v1/jobs/{id}/cancel` for the jobs on this
//!   PC's node.
//!
//! Requests are the wire types of `p2pc-proto` where it has one. From an answer the app reads only the fields it
//! uses, so a hub that is newer than the app (the distro is upgraded on its own schedule, §14.2) and adds a field or
//! an enum value still answers it. A list is read page by page, with a bound on the pages.
//!
//! Secrets (a join token, a pairing ticket's URL) go from the answer's bytes, which are wiped, into a wiping type, and
//! nowhere else: no log line, no error text (hard rule 5, SI-H2-1).

use std::time::Duration;

use p2pc_proto::api::UpdateServer;
use p2pc_proto::auth::JOIN_TOKEN_PREFIX;
use p2pc_wsl::runner::Pause;
use serde::de::{DeserializeOwned, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use zeroize::Zeroizing;

use crate::node::control::HubSide;
use crate::setup::host::JoinToken;
use crate::setup::hub::{
    HubApi, HubError, JoinTokenRequest, PairedDevice, PairingTicket, PairingTicketRequest, TicketUse,
};
use crate::uninstall::{HUB_DELETE_BUDGET, HubNodes};

use super::transport::{HubRequest, HubResponse, HubTransport, Method};

/// How long one call may take, the dial of a new connection included.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(20);

/// How long `PATCH /v1/server` waits for a hub that was just started (§8.2 step 4): the task starts the distro, the
/// distro starts the hub, and the hub reaches its relay.
pub const HUB_START_WAIT: Duration = Duration::from_secs(120);

/// The pause between two tries while the hub starts.
pub const HUB_START_RETRY: Duration = Duration::from_secs(2);

/// The most bytes of a small answer (one object).
pub const ANSWER_LIMIT: usize = 256 * 1024;

/// The most bytes of one page of a list.
pub const PAGE_BYTES_LIMIT: usize = 4 * 1024 * 1024;

/// The items asked for per page (the hub's maximum is 100).
pub const PAGE_ITEMS: u32 = 100;

/// The items asked for per page of jobs: a job is larger than a node or a device.
pub const JOB_PAGE_ITEMS: u32 = 50;

/// The most pages read of one list. A hub that keeps naming a next page is not followed for ever.
pub const MAX_PAGES: usize = 50;

/// How long all the pages of one list may take together.
pub const LIST_BUDGET: Duration = Duration::from_secs(60);

/// The longest id that goes into a path. The hub's ids are a short prefix and a 26-character ULID.
const MAX_ID_LEN: usize = 64;

/// The job states of a job that is on a node: leased to it, or running on it.
const ON_A_NODE: [&str; 2] = ["assigned", "running"];

/// Whether `id` can be one segment of a path, or one value of a query, as it is: the hub's ids are ASCII letters,
/// digits and `_`. Anything else is refused before a request is made, so an id never changes which resource a request
/// names.
fn path_safe(id: &str) -> bool {
    (1..=MAX_ID_LEN).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn json_body<B: Serialize>(body: &B) -> Result<Vec<u8>, HubError> {
    // The app's own request types: this cannot fail, and if it did there would be nothing to send.
    serde_json::to_vec(body).map_err(|_| HubError::BadAnswer)
}

/// The answer's body as `A`. The error never carries the body's text (it can be a secret).
///
/// Every answer the app reads is a JSON object, and only an object is read as one: serde's derive would also read a
/// struct from an array, field by field in order.
fn read<A: DeserializeOwned>(answer: &HubResponse) -> Result<A, HubError> {
    let first = answer
        .body
        .iter()
        .find(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | b'\r'));
    if first != Some(&b'{') {
        return Err(HubError::BadAnswer);
    }
    serde_json::from_slice(&answer.body).map_err(|_| HubError::BadAnswer)
}

/// A secret string of an answer, in a wiping type from the moment it is read.
struct Secret(Zeroizing<String>);

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|text| Secret(Zeroizing::new(text)))
    }
}

/// One page of a list (`p2pc-proto`'s `Page`), with only what [`Row`] reads of each item.
#[derive(Deserialize)]
struct Page {
    items: Vec<Row>,
    #[serde(default)]
    next_cursor: Option<String>,
}

/// One item of a list, with only what the app reads of a node, a device, a pairing ticket or a job: its id; of a
/// device, the platform hint; of a ticket, the device it paired; of both, whether it was revoked.
struct Row {
    id: String,
    platform: Option<String>,
    device_id: Option<String>,
    revoked: bool,
}

impl<'de> Deserialize<'de> for Row {
    /// From a JSON object only (see [`read`]).
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Object;

        impl<'de> Visitor<'de> for Object {
            type Value = Row;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object with an id")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Row, A::Error> {
                let mut id = None;
                let mut platform = None;
                let mut device_id = None;
                let mut revoked = false;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "id" => id = Some(map.next_value::<String>()?),
                        "platform" => platform = map.next_value::<Option<String>>()?,
                        "device_id" => device_id = map.next_value::<Option<String>>()?,
                        "revoked_at" => revoked = map.next_value::<Option<IgnoredAny>>()?.is_some(),
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(Row {
                    id: id.ok_or_else(|| serde::de::Error::missing_field("id"))?,
                    platform,
                    device_id,
                    revoked,
                })
            }
        }

        deserializer.deserialize_map(Object)
    }
}

/// The hub's REST API as the app uses it.
#[derive(Debug)]
pub struct HubClient<T, P> {
    transport: T,
    pause: P,
}

impl<T: HubTransport, P: Pause + Send + Sync> HubClient<T, P> {
    /// A client over `transport`; `pause` is the clock of the bounded wait for a starting hub.
    pub fn new(transport: T, pause: P) -> Self {
        Self { transport, pause }
    }

    /// Ends the connection to the hub, if there is one. The next call connects again.
    pub fn close(&self) {
        self.transport.close();
    }

    /// One exchange. An error status is [`HubError::Refused`].
    fn call(
        &self,
        method: Method,
        path: String,
        body: Option<Vec<u8>>,
        timeout: Duration,
        limit: usize,
    ) -> Result<HubResponse, HubError> {
        let answer = self.transport.send(&HubRequest {
            method,
            path,
            body,
            timeout,
            limit,
        })?;
        if answer.is_success() {
            Ok(answer)
        } else {
            Err(HubError::Refused(answer.status))
        }
    }

    /// Every item of the list at `first` (a path with its query), page by page: at most [`MAX_PAGES`] pages, and at
    /// most `budget` for all of them together. A list that runs out of time is [`HubError::Unreachable`]: half a
    /// list is not an answer.
    fn list(&self, first: &str, budget: Duration) -> Result<Vec<Row>, HubError> {
        let started = self.pause.now();
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let left = budget.saturating_sub(self.pause.now().saturating_sub(started));
            if left.is_zero() {
                return Err(HubError::Unreachable);
            }
            let path = match &cursor {
                None => first.to_owned(),
                Some(cursor) => {
                    let cursor: String = url::form_urlencoded::byte_serialize(cursor.as_bytes()).collect();
                    format!("{first}&cursor={cursor}")
                }
            };
            let answer = self.call(Method::Get, path, None, left.min(CALL_TIMEOUT), PAGE_BYTES_LIMIT)?;
            let page: Page = read(&answer)?;
            all.extend(page.items);
            match page.next_cursor.filter(|next| !next.is_empty()) {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        Ok(all)
    }

    /// The version of the template bundle the hub serves (`GET /v1/templates`), `None` when it serves none.
    pub fn served_bundle(&self) -> Result<Option<u64>, HubError> {
        #[derive(Deserialize)]
        struct Served {
            #[serde(default)]
            bundle_version: Option<u64>,
        }
        let answer = self.call(
            Method::Get,
            "/v1/templates".to_owned(),
            None,
            CALL_TIMEOUT,
            PAGE_BYTES_LIMIT,
        )?;
        Ok(read::<Served>(&answer)?.bundle_version)
    }

    /// The ids of every node of the cloud (`GET /v1/nodes`), within `budget` for all the pages together.
    pub fn node_ids(&self, budget: Duration) -> Result<Vec<String>, HubError> {
        let rows = self.list(&format!("/v1/nodes?limit={PAGE_ITEMS}"), budget)?;
        Ok(rows.into_iter().map(|row| row.id).collect())
    }

    /// `DELETE /v1/nodes/{id}`, within `timeout`.
    pub fn delete_node(&self, id: &str, timeout: Duration) -> Result<(), HubError> {
        if !path_safe(id) {
            return Err(HubError::BadAnswer);
        }
        self.call(Method::Delete, format!("/v1/nodes/{id}"), None, timeout, ANSWER_LIMIT)
            .map(|_| ())
    }

    /// Cancels the jobs that are leased to, or run on, the node `node_id` (§8.4 "Stop sharing this PC"). Returns how
    /// many the hub cancelled. A job that ended in the meantime is not an error.
    pub fn cancel_jobs_on(&self, node_id: &str) -> Result<usize, HubError> {
        if !path_safe(node_id) {
            return Err(HubError::BadAnswer);
        }
        let mut jobs: Vec<String> = Vec::new();
        for status in ON_A_NODE {
            let rows = self.list(
                &format!("/v1/jobs?limit={JOB_PAGE_ITEMS}&node_id={node_id}&status={status}"),
                LIST_BUDGET,
            )?;
            for row in rows {
                // A job that started between the two lists is in both.
                if !jobs.contains(&row.id) {
                    jobs.push(row.id);
                }
            }
        }
        let mut cancelled = 0;
        for job in &jobs {
            if !path_safe(job) {
                return Err(HubError::BadAnswer);
            }
            match self.call(
                Method::Post,
                format!("/v1/jobs/{job}/cancel"),
                None,
                CALL_TIMEOUT,
                ANSWER_LIMIT,
            ) {
                Ok(_) => cancelled += 1,
                // It ended in the meantime (or is no longer this principal's to see): nothing left to cancel.
                Err(HubError::Refused(404 | 409)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(cancelled)
    }
}

impl<T: HubTransport, P: Pause + Send + Sync> HubApi for HubClient<T, P> {
    fn set_hub_name(&self, name: &str) -> Result<(), HubError> {
        let body = json_body(&UpdateServer {
            hub_name: name.to_owned(),
        })?;
        let started = self.pause.now();
        loop {
            match self.call(
                Method::Patch,
                "/v1/server".to_owned(),
                Some(body.clone()),
                CALL_TIMEOUT,
                ANSWER_LIMIT,
            ) {
                Ok(_) => return Ok(()),
                // The hub was started a moment ago (§8.2 step 4): it may not be at its relay yet.
                Err(HubError::Unreachable) => {
                    let waited = self.pause.now().saturating_sub(started);
                    if waited + HUB_START_RETRY > HUB_START_WAIT {
                        return Err(HubError::Unreachable);
                    }
                    self.pause.sleep(HUB_START_RETRY);
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn mint_join_token(&self, request: &JoinTokenRequest) -> Result<JoinToken, HubError> {
        #[derive(Deserialize)]
        struct Minted {
            join_token: Secret,
        }
        let answer = self.call(
            Method::Post,
            "/v1/nodes/join-tokens".to_owned(),
            Some(json_body(request)?),
            CALL_TIMEOUT,
            ANSWER_LIMIT,
        )?;
        let Secret(mut token) = read::<Minted>(&answer)?.join_token;
        // Only a join token ever reaches the agent's stdin: the prefix, then its text, with nothing a line reader
        // would split.
        let is_token = token
            .strip_prefix(JOIN_TOKEN_PREFIX)
            .is_some_and(|code| !code.is_empty() && code.bytes().all(|b| b.is_ascii_graphic()));
        if !is_token {
            return Err(HubError::BadAnswer);
        }
        // Moved, not copied: the text has one home, and that one is wiped.
        Ok(JoinToken::new(std::mem::take(&mut *token)))
    }

    fn create_pairing_ticket(&self, request: &PairingTicketRequest) -> Result<PairingTicket, HubError> {
        // The answer's `ticket` is the same secret as the URL's fragment: it is not read.
        #[derive(Deserialize)]
        struct Created {
            id: String,
            url: Secret,
            expires_at: String,
        }
        let answer = self.call(
            Method::Post,
            "/v1/devices/pairing-tickets".to_owned(),
            Some(json_body(request)?),
            CALL_TIMEOUT,
            ANSWER_LIMIT,
        )?;
        let created: Created = read(&answer)?;
        let Secret(url) = created.url;
        if !path_safe(&created.id) || url.is_empty() {
            return Err(HubError::BadAnswer);
        }
        Ok(PairingTicket {
            id: created.id,
            url,
            expires_at: created.expires_at,
        })
    }

    fn revoke_pairing_ticket(&self, id: &str) -> Result<(), HubError> {
        if !path_safe(id) {
            return Err(HubError::BadAnswer);
        }
        self.call(
            Method::Delete,
            format!("/v1/devices/pairing-tickets/{id}"),
            None,
            CALL_TIMEOUT,
            ANSWER_LIMIT,
        )
        .map(|_| ())
    }

    fn pairing_tickets(&self) -> Result<Vec<TicketUse>, HubError> {
        let rows = self.list(&format!("/v1/devices/pairing-tickets?limit={PAGE_ITEMS}"), LIST_BUDGET)?;
        Ok(rows
            .into_iter()
            .map(|row| TicketUse {
                id: row.id,
                device_id: row.device_id,
                revoked: row.revoked,
            })
            .collect())
    }

    fn devices(&self) -> Result<Vec<PairedDevice>, HubError> {
        let rows = self.list(&format!("/v1/devices?limit={PAGE_ITEMS}"), LIST_BUDGET)?;
        Ok(rows
            .into_iter()
            .filter(|row| !row.revoked)
            .map(|row| PairedDevice {
                id: row.id,
                platform: row.platform.unwrap_or_default(),
            })
            .collect())
    }

    fn revoke_device(&self, id: &str) -> Result<(), HubError> {
        if !path_safe(id) {
            return Err(HubError::BadAnswer);
        }
        self.call(
            Method::Delete,
            format!("/v1/devices/{id}"),
            None,
            CALL_TIMEOUT,
            ANSWER_LIMIT,
        )
        .map(|_| ())
    }
}

impl<T: HubTransport, P: Pause + Send + Sync> HubSide for HubClient<T, P> {
    fn cancel_jobs_on(&self, node_id: &str) -> Result<usize, HubError> {
        HubClient::cancel_jobs_on(self, node_id)
    }

    fn close(&self) {
        HubClient::close(self);
    }
}

impl<T: HubTransport, P: Pause + Send + Sync> HubNodes for HubClient<T, P> {
    fn node_ids(&self) -> Result<Vec<String>, String> {
        // Step 1's budget is for everything it does (§8.7): the list never takes more than that.
        HubClient::node_ids(self, HUB_DELETE_BUDGET).map_err(|e| e.to_string())
    }

    fn delete_node(&self, id: &str, timeout: Duration) -> Result<(), String> {
        HubClient::delete_node(self, id, timeout).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
#[path = "api_tests.rs"]
mod tests;
