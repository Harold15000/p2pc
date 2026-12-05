// SPDX-License-Identifier: Apache-2.0

//! What the invite listener takes and what each message gets (H2 §6.2, §5.4 steps 4 and 6), as plain data: no I/O and
//! no clock of its own. The listener asks [`Rules::admits`] when a connection arrives and [`Rules::answer`] for its one
//! message, with the time.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use p2pc_proto::auth::JoinToken;
use p2pc_proto::invite::{
    HubNonce, INVITE_FAILURES_PER_NODE_PER_MINUTE, Invite, InviteCode, InviteErrorCode, InviteRequest, InviteResponse,
    ListenerNonce, join_token_names_hub,
};
use p2pc_proto::pair::{AGGREGATE_FAILURE_CAP_PER_MINUTE, EndpointKey};
use time::OffsetDateTime;

/// The window of every failure count: one minute.
const WINDOW: Duration = Duration::from_secs(60);

/// The most NodeIds whose failures are remembered at once. Beyond it, a new NodeId evicts the one first seen in the
/// window: NodeIds cost nothing to make, and the connection caps are what bound an attacker (§5.3).
pub const MAX_TRACKED_NODES: usize = 4096;

/// What the listener keeps of the `InviteOpen` it accepted (§5.4 step 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opened {
    /// The phone it is bound to.
    pub phone: EndpointKey,
    /// The hub the phone named: the join token must name it.
    pub hub: EndpointKey,
    /// The hub nonce of the join request.
    pub hub_nonce: HubNonce,
}

/// What the listener got with the `Invite` it accepted (§5.4 step 6). `Debug` hides the token's secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handed {
    /// The join token, for `p2pc-agent join -`.
    pub join_token: JoinToken,
    /// The hub's name, for the "Join" screen.
    pub hub_name: String,
}

/// What one message gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// This answer; then the connection closes.
    Answer(InviteResponse),
    /// The connection closes with no detail.
    Close,
}

/// How the listener's join ended: it takes no connection any more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// The bound phone handed over a join token for the hub it named.
    Used,
    /// The bound phone handed over a join token for another hub.
    HubMismatch,
}

/// Failures counted in fixed one-minute windows, as the hub counts those of its own pre-auth ALPNs: per NodeId, for
/// the refusal when a NodeId connects (§6.2), and in total, for the aggregate failure cap (§5.3). Neither ever refuses
/// a valid message: the total only decides whether a failure gets a detailed answer.
#[derive(Debug, Default)]
struct Failures {
    /// When the current window began; `None` before the first count.
    window: Option<Instant>,
    per_node: HashMap<EndpointKey, u32>,
    /// The keys of `per_node`, first seen first.
    order: VecDeque<EndpointKey>,
    total: u32,
}

impl Failures {
    fn roll(&mut self, now: Instant) {
        let current = self
            .window
            .is_some_and(|start| now.saturating_duration_since(start) < WINDOW);
        if !current {
            self.window = Some(now);
            self.per_node.clear();
            self.order.clear();
            self.total = 0;
        }
    }

    /// Whether `node` is within its own limit at `now`.
    fn node_allows(&mut self, node: &EndpointKey, now: Instant) -> bool {
        self.roll(now);
        self.per_node.get(node).copied().unwrap_or(0) < INVITE_FAILURES_PER_NODE_PER_MINUTE
    }

    /// Counts a failure at `now`, against `node` if it is one of the failures a NodeId is limited on, and returns
    /// whether it may get a detailed answer: only while the listener is within the aggregate failure cap.
    fn count(&mut self, node: Option<&EndpointKey>, now: Instant) -> bool {
        self.roll(now);
        let answered = self.total < AGGREGATE_FAILURE_CAP_PER_MINUTE;
        self.total = self.total.saturating_add(1);
        if let Some(node) = node {
            if let Some(count) = self.per_node.get_mut(node) {
                *count = count.saturating_add(1);
            } else {
                if self.per_node.len() >= MAX_TRACKED_NODES
                    && let Some(oldest) = self.order.pop_front()
                {
                    self.per_node.remove(&oldest);
                }
                self.per_node.insert(*node, 1);
                self.order.push_back(*node);
            }
        }
        answered
    }
}

/// The listener's rules for one invite.
#[derive(Debug)]
pub struct Rules {
    invite: Invite,
    nonce: ListenerNonce,
    opened: Option<Opened>,
    handed: Option<Handed>,
    ended: Option<Ended>,
    failures: Failures,
}

impl Rules {
    /// The rules of `invite`, whose QR commits to `nonce`.
    pub fn new(invite: Invite, nonce: ListenerNonce) -> Self {
        Self {
            invite,
            nonce,
            opened: None,
            handed: None,
            ended: None,
            failures: Failures::default(),
        }
    }

    /// Whether a connection from `node` is taken at `now`: never once the join ended (§6.2: no new connection after
    /// the accepted `Invite`), nor from a NodeId over its own failure limit.
    pub fn admits(&mut self, node: &EndpointKey, now: Instant) -> bool {
        self.ended.is_none() && self.failures.node_allows(node, now)
    }

    /// What `request`, the one message of a connection from `node`, gets at `now` (`wall`: the clock of the invite's
    /// expiry). The order of the checks is §6.2's: once bound, any other NodeId gets `already_open` whatever it sent.
    pub fn answer(
        &mut self,
        node: &EndpointKey,
        request: InviteRequest,
        now: Instant,
        wall: OffsetDateTime,
    ) -> Outcome {
        if self.ended.is_some() {
            return Outcome::Close;
        }
        if request.validate().is_err() {
            // It breaks the protocol's own limits: counted against the NodeId, never answered.
            self.failures.count(Some(node), now);
            return Outcome::Close;
        }
        if self.opened.is_some_and(|opened| opened.phone != *node) {
            return self.fail(None, InviteErrorCode::AlreadyOpen, now);
        }
        match request {
            // H1 §6: an unknown `type` gets `unsupported_message`, counted like a failure of its NodeId.
            InviteRequest::Unknown => self.failed(Some(node), InviteResponse::unsupported_message(), now),
            _ if self.invite.is_expired(wall) => self.fail(None, InviteErrorCode::Expired, now),
            InviteRequest::InviteOpen {
                code,
                hub_node_id,
                hub_nonce,
            } => self.open(node, &code, hub_node_id, hub_nonce, now),
            InviteRequest::Invite {
                code,
                join_token,
                hub_name,
            } => self.hand_over(node, &code, join_token, hub_name, now),
        }
    }

    /// §5.4 step 4: the first `InviteOpen` with the valid code binds the listener to its NodeId.
    fn open(
        &mut self,
        node: &EndpointKey,
        code: &InviteCode,
        hub: EndpointKey,
        hub_nonce: HubNonce,
        now: Instant,
    ) -> Outcome {
        if !code.ct_eq(&self.invite.code) {
            return self.fail(Some(node), InviteErrorCode::InvalidCode, now);
        }
        let asked = Opened {
            phone: *node,
            hub,
            hub_nonce,
        };
        match self.opened {
            None => self.opened = Some(asked),
            Some(opened) if opened == asked => {}
            Some(_) => return self.fail(None, InviteErrorCode::AlreadyOpen, now),
        }
        Outcome::Answer(InviteResponse::InviteReveal {
            listener_nonce: self.nonce.clone(),
        })
    }

    /// §5.4 step 6: the bound phone hands over a join token for the hub it named, once.
    fn hand_over(
        &mut self,
        node: &EndpointKey,
        code: &InviteCode,
        join_token: JoinToken,
        hub_name: String,
        now: Instant,
    ) -> Outcome {
        let Some(opened) = self.opened else {
            return self.fail(Some(node), InviteErrorCode::InvalidCode, now);
        };
        if !code.ct_eq(&self.invite.code) {
            return self.fail(Some(node), InviteErrorCode::InvalidCode, now);
        }
        if !join_token_names_hub(&join_token, &opened.hub) {
            // The token is dropped here: nothing can join with it, and the join ends ("This invite is for another
            // cloud: do not join").
            self.ended = Some(Ended::HubMismatch);
            return self.fail(None, InviteErrorCode::HubMismatch, now);
        }
        self.handed = Some(Handed { join_token, hub_name });
        self.ended = Some(Ended::Used);
        Outcome::Answer(InviteResponse::InviteAck {})
    }

    fn fail(&mut self, counted: Option<&EndpointKey>, code: InviteErrorCode, now: Instant) -> Outcome {
        self.failed(counted, InviteResponse::InviteError { code }, now)
    }

    fn failed(&mut self, counted: Option<&EndpointKey>, answer: InviteResponse, now: Instant) -> Outcome {
        if self.failures.count(counted, now) {
            Outcome::Answer(answer)
        } else {
            Outcome::Close
        }
    }

    /// A frame from `node` that did not decode: counted against the NodeId, never answered.
    pub fn malformed(&mut self, node: &EndpointKey, now: Instant) {
        self.failures.count(Some(node), now);
    }

    /// The accepted `InviteOpen`, once there is one.
    pub fn opened(&self) -> Option<Opened> {
        self.opened
    }

    /// The accepted `Invite`, once there is one, until it is taken.
    pub fn handed(&self) -> Option<&Handed> {
        self.handed.as_ref()
    }

    /// Takes the accepted `Invite` out, once. The join stays ended.
    pub fn take_handed(&mut self) -> Option<Handed> {
        self.handed.take()
    }

    /// How the join ended, once it did.
    pub fn ended(&self) -> Option<Ended> {
        self.ended
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use p2pc_proto::invite::{INVITE_TTL, InviteCode, InviteErrorCode};
    use p2pc_proto::pair::MAX_HUB_NAME_LEN;
    use url::Url;

    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);

    fn key(byte: u8) -> EndpointKey {
        EndpointKey::from_bytes([byte; 32])
    }

    /// The `n`th of many NodeIds that are none of the ones [`key`] makes.
    fn stranger(n: u32) -> EndpointKey {
        let mut bytes = [0xa5; 32];
        bytes[..4].copy_from_slice(&n.to_be_bytes());
        EndpointKey::from_bytes(bytes)
    }

    fn relay() -> Url {
        Url::parse("https://relay.example.invalid/").unwrap()
    }

    /// The hub the owner's phone is paired with, the phone, and a second phone.
    const HUB: u8 = 0x11;
    const PHONE: u8 = 0x21;
    const OTHER_PHONE: u8 = 0x22;

    struct Case {
        rules: Rules,
        invite: Invite,
        nonce: ListenerNonce,
        t0: Instant,
        wall: OffsetDateTime,
    }

    fn case() -> Case {
        let wall = OffsetDateTime::now_utc();
        let nonce = ListenerNonce::generate();
        let invite = Invite::generate(key(0x31), key(0x32), vec![relay()], &nonce, wall).unwrap();
        Case {
            rules: Rules::new(invite.clone(), nonce.clone()),
            invite,
            nonce,
            t0: Instant::now(),
            wall,
        }
    }

    fn token_for(hub: EndpointKey) -> JoinToken {
        JoinToken::generate(hub.to_string(), vec![relay()], INVITE_TTL, OffsetDateTime::now_utc()).unwrap()
    }

    fn open(code: &InviteCode, hub: u8, hub_nonce: u8) -> InviteRequest {
        InviteRequest::InviteOpen {
            code: code.clone(),
            hub_node_id: key(hub),
            hub_nonce: HubNonce::from_bytes([hub_nonce; 32]),
        }
    }

    fn invite_msg(code: &InviteCode, token: JoinToken) -> InviteRequest {
        InviteRequest::Invite {
            code: code.clone(),
            join_token: token,
            hub_name: "My cloud".to_owned(),
        }
    }

    fn wrong_code() -> InviteCode {
        InviteCode::from_bytes([0xee; 16])
    }

    fn refused(code: InviteErrorCode) -> Outcome {
        Outcome::Answer(InviteResponse::InviteError { code })
    }

    impl Case {
        fn ask(&mut self, from: u8, request: InviteRequest) -> Outcome {
            self.ask_at(&key(from), request, self.t0)
        }

        fn ask_at(&mut self, from: &EndpointKey, request: InviteRequest, now: Instant) -> Outcome {
            self.rules.answer(from, request, now, self.wall)
        }

        fn admits(&mut self, from: u8) -> bool {
            self.rules.admits(&key(from), self.t0)
        }

        fn reveal(&self) -> Outcome {
            Outcome::Answer(InviteResponse::InviteReveal {
                listener_nonce: self.nonce.clone(),
            })
        }

        fn code(&self) -> InviteCode {
            self.invite.code.clone()
        }

        /// The owner's phone opens the invite for `HUB`.
        fn opened_by_the_phone(mut self) -> Self {
            let code = self.code();
            assert_eq!(self.ask(PHONE, open(&code, HUB, 1)), self.reveal());
            self
        }
    }

    #[test]
    fn the_first_invite_open_with_the_valid_code_binds_the_listener_and_reveals_the_nonce() {
        let mut c = case();
        assert_eq!(c.rules.opened(), None);
        let code = c.code();
        assert_eq!(c.ask(PHONE, open(&code, HUB, 1)), c.reveal());
        assert_eq!(
            c.rules.opened(),
            Some(Opened {
                phone: key(PHONE),
                hub: key(HUB),
                hub_nonce: HubNonce::from_bytes([1; 32]),
            })
        );
        assert_eq!(c.rules.ended(), None);
    }

    #[test]
    fn a_repeated_invite_open_with_the_same_values_gets_the_same_reveal() {
        let mut c = case().opened_by_the_phone();
        let code = c.code();
        for _ in 0..3 {
            assert_eq!(c.ask(PHONE, open(&code, HUB, 1)), c.reveal());
        }
        assert_eq!(
            c.rules.opened().map(|o| o.hub_nonce),
            Some(HubNonce::from_bytes([1; 32]))
        );
    }

    /// SI-H2-16: a repeated `InviteOpen` with another hub nonce (or another hub) gets `already_open`, and the values
    /// kept are the first ones.
    #[test]
    fn a_repeated_invite_open_with_other_values_gets_already_open() {
        let mut c = case().opened_by_the_phone();
        let code = c.code();
        assert_eq!(c.ask(PHONE, open(&code, HUB, 2)), refused(InviteErrorCode::AlreadyOpen));
        assert_eq!(
            c.ask(PHONE, open(&code, 0x12, 1)),
            refused(InviteErrorCode::AlreadyOpen)
        );
        let kept = c.rules.opened().unwrap();
        assert_eq!((kept.hub, kept.hub_nonce), (key(HUB), HubNonce::from_bytes([1; 32])));
    }

    /// SI-H2-16: once bound, a second phone's `InviteOpen` and `Invite` get `already_open`, whatever they carry.
    #[test]
    fn once_bound_every_message_from_another_phone_gets_already_open() {
        let mut c = case().opened_by_the_phone();
        let code = c.code();
        assert_eq!(
            c.ask(OTHER_PHONE, open(&code, HUB, 1)),
            refused(InviteErrorCode::AlreadyOpen)
        );
        assert_eq!(
            c.ask(OTHER_PHONE, invite_msg(&code, token_for(key(HUB)))),
            refused(InviteErrorCode::AlreadyOpen)
        );
        assert_eq!(
            c.ask(OTHER_PHONE, open(&wrong_code(), HUB, 1)),
            refused(InviteErrorCode::AlreadyOpen)
        );
        assert_eq!(
            c.ask(OTHER_PHONE, InviteRequest::Unknown),
            refused(InviteErrorCode::AlreadyOpen)
        );
        assert_eq!(c.rules.opened().map(|o| o.phone), Some(key(PHONE)));
        assert!(c.rules.handed().is_none());
    }

    /// SI-H2-16: an `Invite` before any `InviteOpen` gets `invalid_code`, even with the valid code, and binds nothing.
    #[test]
    fn an_invite_before_any_invite_open_gets_invalid_code() {
        let mut c = case();
        let code = c.code();
        assert_eq!(
            c.ask(PHONE, invite_msg(&code, token_for(key(HUB)))),
            refused(InviteErrorCode::InvalidCode)
        );
        assert_eq!(c.rules.opened(), None);
        assert!(c.rules.handed().is_none());
        // The phone can still open it.
        assert_eq!(c.ask(PHONE, open(&code, HUB, 1)), c.reveal());
    }

    #[test]
    fn a_wrong_code_gets_invalid_code_and_binds_nothing() {
        let mut c = case();
        assert_eq!(
            c.ask(PHONE, open(&wrong_code(), HUB, 1)),
            refused(InviteErrorCode::InvalidCode)
        );
        assert_eq!(c.rules.opened(), None);
        let mut c = c.opened_by_the_phone();
        assert_eq!(
            c.ask(PHONE, invite_msg(&wrong_code(), token_for(key(HUB)))),
            refused(InviteErrorCode::InvalidCode)
        );
        assert!(c.rules.handed().is_none());
    }

    /// SI-H2-16: an `Invite` whose join token names another hub than the `InviteOpen` gets `hub_mismatch`, and its
    /// token is not kept: nothing can join with it. The join ends there.
    #[test]
    fn an_invite_whose_token_names_another_hub_gets_hub_mismatch_and_is_not_kept() {
        let mut c = case().opened_by_the_phone();
        let code = c.code();
        assert_eq!(
            c.ask(PHONE, invite_msg(&code, token_for(key(0x12)))),
            refused(InviteErrorCode::HubMismatch)
        );
        assert!(c.rules.handed().is_none());
        assert_eq!(c.rules.ended(), Some(Ended::HubMismatch));
        // No connection is taken any more, and nothing more is answered.
        assert!(!c.admits(PHONE));
        assert_eq!(c.ask(PHONE, invite_msg(&code, token_for(key(HUB)))), Outcome::Close);
        assert!(c.rules.handed().is_none());
    }

    #[test]
    fn the_bound_phone_s_invite_for_its_hub_is_acked_and_kept_and_ends_the_listener() {
        let mut c = case().opened_by_the_phone();
        let code = c.code();
        let token = token_for(key(HUB));
        assert_eq!(
            c.ask(PHONE, invite_msg(&code, token.clone())),
            Outcome::Answer(InviteResponse::InviteAck {})
        );
        assert_eq!(
            c.rules.handed(),
            Some(&Handed {
                join_token: token,
                hub_name: "My cloud".to_owned(),
            })
        );
        assert_eq!(c.rules.ended(), Some(Ended::Used));
        // §6.2: after its first accepted `Invite` the listener takes no new connection, from anyone.
        assert!(!c.admits(PHONE));
        assert!(!c.admits(OTHER_PHONE));
    }

    #[test]
    fn the_handed_over_token_is_taken_once_and_the_join_stays_ended() {
        let mut c = case().opened_by_the_phone();
        let code = c.code();
        let token = token_for(key(HUB));
        c.ask(PHONE, invite_msg(&code, token.clone()));
        assert_eq!(c.rules.take_handed().map(|h| h.join_token), Some(token));
        assert_eq!(c.rules.take_handed(), None);
        assert_eq!(c.rules.ended(), Some(Ended::Used));
        assert!(!c.admits(PHONE));
    }

    /// The code is single use: a second `Invite` that was already on its way (its connection was taken before the
    /// first one was accepted) changes nothing.
    #[test]
    fn a_second_invite_after_the_accepted_one_changes_nothing() {
        let mut c = case().opened_by_the_phone();
        let code = c.code();
        let token = token_for(key(HUB));
        c.ask(PHONE, invite_msg(&code, token.clone()));
        assert_eq!(c.ask(PHONE, invite_msg(&code, token_for(key(HUB)))), Outcome::Close);
        assert_eq!(c.rules.handed().map(|h| &h.join_token), Some(&token));
    }

    #[test]
    fn an_unknown_message_gets_unsupported_message() {
        let mut c = case();
        assert_eq!(
            c.ask(PHONE, InviteRequest::Unknown),
            Outcome::Answer(InviteResponse::unsupported_message())
        );
        assert_eq!(c.rules.opened(), None);
    }

    #[test]
    fn an_expired_invite_gets_expired_and_binds_nothing() {
        let mut c = case();
        let code = c.code();
        c.wall = c.invite.expires_at;
        assert_eq!(c.ask(PHONE, open(&code, HUB, 1)), refused(InviteErrorCode::Expired));
        assert_eq!(c.rules.opened(), None);
    }

    /// A message that breaks the protocol's own limits is never answered, and it counts against its NodeId.
    #[test]
    fn an_invite_with_a_hub_name_beyond_the_limits_is_not_answered_and_not_kept() {
        let mut c = case().opened_by_the_phone();
        let code = c.code();
        for hub_name in ["x".repeat(MAX_HUB_NAME_LEN + 1), "My\u{202e}cloud".to_owned()] {
            let request = InviteRequest::Invite {
                code: code.clone(),
                join_token: token_for(key(HUB)),
                hub_name,
            };
            assert_eq!(c.ask(PHONE, request), Outcome::Close);
        }
        assert!(c.rules.handed().is_none());
        assert_eq!(c.rules.ended(), None);
        assert_eq!(c.rules.failures.per_node.get(&key(PHONE)), Some(&2));
    }

    /// §6.2: `invalid_code` failures are counted per NodeId, 5 a minute; a NodeId over its limit is refused when it
    /// connects. Only its own failures count.
    #[test]
    fn invalid_code_failures_are_counted_per_node_id_five_a_minute() {
        let mut c = case();
        let (t0, phone) = (c.t0, key(PHONE));
        for i in 0..5 {
            assert!(c.rules.admits(&phone, t0 + Duration::from_secs(i)));
            c.ask_at(&phone, open(&wrong_code(), HUB, 1), t0 + Duration::from_secs(i));
        }
        assert!(!c.rules.admits(&phone, t0 + Duration::from_secs(5)));
        assert!(c.rules.admits(&key(OTHER_PHONE), t0 + Duration::from_secs(5)));
        // The minute of those failures ends one minute after the first one.
        assert!(!c.rules.admits(&phone, t0 + MINUTE - Duration::from_millis(1)));
        assert!(c.rules.admits(&phone, t0 + MINUTE));
    }

    /// As on the hub's pre-auth ALPNs, frames that do not decode and unknown message types count like failures, so a
    /// NodeId cannot send them without limit.
    #[test]
    fn frames_that_do_not_decode_and_unknown_messages_count_against_their_node_id() {
        let mut c = case();
        for _ in 0..5 {
            c.rules.malformed(&key(PHONE), c.t0);
            c.ask(OTHER_PHONE, InviteRequest::Unknown);
        }
        assert!(!c.admits(PHONE));
        assert!(!c.admits(OTHER_PHONE));
        assert!(c.rules.admits(&stranger(0), c.t0));
    }

    /// The owner's phone, refused because another phone opened the invite first, keeps being told so: `already_open`
    /// is not a failure of its own.
    #[test]
    fn already_open_does_not_count_against_the_node_id_that_gets_it() {
        let mut c = case().opened_by_the_phone();
        let code = c.code();
        for _ in 0..10 {
            assert!(c.admits(OTHER_PHONE));
            assert_eq!(
                c.ask(OTHER_PHONE, open(&code, HUB, 1)),
                refused(InviteErrorCode::AlreadyOpen)
            );
        }
    }

    /// §5.3, §6.2: beyond 60 failures a minute in all, a failure gets no answer, only a close with no detail; in the
    /// next minute failures are answered again.
    #[test]
    fn beyond_the_aggregate_cap_a_failure_gets_no_answer() {
        let mut c = case();
        let t0 = c.t0;
        for n in 0..60 {
            assert_eq!(
                c.ask_at(&stranger(n), open(&wrong_code(), HUB, 1), t0),
                refused(InviteErrorCode::InvalidCode),
                "failure {n}"
            );
        }
        assert_eq!(c.ask_at(&stranger(60), open(&wrong_code(), HUB, 1), t0), Outcome::Close);
        assert_eq!(c.ask_at(&stranger(61), InviteRequest::Unknown, t0), Outcome::Close);
        assert_eq!(
            c.ask_at(&stranger(62), open(&wrong_code(), HUB, 1), t0 + MINUTE),
            refused(InviteErrorCode::InvalidCode)
        );
    }

    /// SI-H2-17: with every failure counter over its limit from other NodeIds, a valid `InviteOpen` from a fresh
    /// NodeId still gets its `InviteReveal`, and the bound phone's valid `Invite` its `InviteAck`.
    #[test]
    fn failures_of_other_node_ids_never_refuse_a_valid_message() {
        let mut c = case();
        let (t0, phone, code) = (c.t0, key(PHONE), c.code());
        for n in 0..100 {
            c.ask_at(&stranger(n), open(&wrong_code(), HUB, 1), t0);
        }
        assert!(c.rules.admits(&phone, t0));
        assert_eq!(c.ask_at(&phone, open(&code, HUB, 1), t0), c.reveal());
        for n in 100..200 {
            c.ask_at(&stranger(n), open(&code, HUB, 1), t0);
        }
        assert!(c.rules.admits(&phone, t0));
        assert_eq!(
            c.ask_at(&phone, invite_msg(&code, token_for(key(HUB))), t0),
            Outcome::Answer(InviteResponse::InviteAck {})
        );
    }

    /// The failure counters remember a bounded number of NodeIds, and a new one evicts the oldest.
    #[test]
    fn the_failure_counters_remember_a_bounded_number_of_node_ids() {
        let mut c = case();
        let t0 = c.t0;
        for _ in 0..5 {
            c.rules.malformed(&stranger(0), t0);
        }
        assert!(!c.rules.admits(&stranger(0), t0));
        let many = u32::try_from(MAX_TRACKED_NODES).unwrap();
        for n in 1..=many {
            c.rules.malformed(&stranger(n), t0);
        }
        assert_eq!(c.rules.failures.per_node.len(), MAX_TRACKED_NODES);
        assert!(c.rules.admits(&stranger(0), t0));
    }
}
