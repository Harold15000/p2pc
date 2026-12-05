// SPDX-License-Identifier: AGPL-3.0-only

//! The server's iroh endpoint (spec §10).
//!
//! The §10 plumbing (no port mapping, no address lookup, one socket per selected address, the interface snapshot
//! and the debounced network watcher) is `p2pc-net`'s, shared with the agent (T05b review, P2-3). This module adds
//! what is the server's own: its identity and relays, the ALPNs it accepts ([`accepted_alpns`]), and the options read
//! from `server.toml`.
//!
//! - **What it accepts** (hard rule 4, H2 §10.5): `p2pc/agent/1`, `p2pc/http/1` and `p2pc/device/1` always, each
//!   behind a join token, an API key or a paired NodeId, and `p2pc/pair/1` only while a pairing ticket is open. The
//!   list is the TLS ALPN list, so a connection that offers anything else fails its handshake before any message.
//! - **What a peer may send before it is known** (R-17): the QUIC limits of [`UNAUTHENTICATED`], granted at the
//!   handshake: no unidirectional stream, a few bidirectional ones and a small window for the whole connection. Each
//!   handler widens its connection once it has checked the peer (`p2pc_net::widen`): an agent after its `Join` or
//!   `Hello` ([`AGENT_STREAMS`], and [`AGENT_WINDOW`], room for those and for the port streams the hub opens toward
//!   it), a device after its check (the window of its stream budget), a tunnel connection once admitted (a window of
//!   two streams, as it has no credential of its own). A device or a tunnel connection gets twice the streams of its
//!   cap, so that a stream beyond the cap is still refused at once rather than left waiting for QUIC credit.
//!   `p2pc/pair/1` keeps them: its one `Pair` is at most 4 KiB.
//! - The public address that the relay observes (QUIC address discovery) is still advertised: it is the
//!   default route's own address as seen from the internet.
//! - **Network changes** (T05 review, carry-over 6): when [`p2pc_net::watch_network`] reports a new selection (the
//!   server started before its network was up, a DHCP change), the gateway binds a new endpoint on the new addresses
//!   and closes the old one ([`super::Gateway`]); agents reconnect within seconds.

use std::fmt;
use std::net::IpAddr;

use iroh::{Endpoint, EndpointId, RelayMode, RelayUrl, SecretKey};
use p2pc_net::{BindSpec, PeerLimits};
use p2pc_proto::api::ServerInfo;
use p2pc_proto::auth::ServerAddress;
use p2pc_proto::net::{DirectAddresses, IfAddr, SelectedAddr, select_addresses};
use p2pc_proto::protocol::MAX_PORT_STREAMS_PER_CONNECTION;
use p2pc_proto::{PROTOCOL_ALPN_AGENT, PROTOCOL_ALPN_DEVICE, PROTOCOL_ALPN_HTTP, PROTOCOL_ALPN_PAIR};
use url::Url;

pub use p2pc_net::BindError as EndpointError;
pub use p2pc_net::{host_interfaces, interfaces_from};

use crate::config::Config;

/// The server's iroh identity and relays: what join tokens, the server address and `GET /v1/server` describe.
#[derive(Clone)]
pub struct ServerIdentity {
    secret_key: SecretKey,
    relays: Vec<Url>,
}

impl fmt::Debug for ServerIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerIdentity")
            .field("node_id", &self.node_id().to_string())
            .field("relays", &self.relays.iter().map(Url::as_str).collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// The relay URLs for `iroh.relays`: the configured ones, or n0's public relays when the list is empty.
#[must_use]
pub fn effective_relays(configured: &[String]) -> Vec<Url> {
    if configured.is_empty() {
        let urls: Vec<RelayUrl> = RelayMode::Default.relay_map().urls();
        urls.iter().map(|u| Url::clone(u)).collect()
    } else {
        configured.iter().filter_map(|r| Url::parse(r).ok()).collect()
    }
}

impl ServerIdentity {
    /// The identity for a key and the configured relays (empty means n0's public relays).
    #[must_use]
    pub fn new(secret_key: SecretKey, configured_relays: &[String]) -> Self {
        Self {
            secret_key,
            relays: effective_relays(configured_relays),
        }
    }

    /// The secret key, for binding the endpoint. Never log it.
    #[must_use]
    pub fn secret_key(&self) -> &SecretKey {
        &self.secret_key
    }

    /// The server's NodeId.
    #[must_use]
    pub fn node_id(&self) -> EndpointId {
        self.secret_key.public()
    }

    /// The relay URLs (the hints of join tokens and of the server address).
    #[must_use]
    pub fn relays(&self) -> &[Url] {
        &self.relays
    }

    /// The relay mode for the endpoint.
    #[must_use]
    pub fn relay_mode(&self) -> RelayMode {
        RelayMode::custom(self.relays.iter().cloned().map(RelayUrl::from))
    }

    /// The server address `p2pc_srv_…` (§10).
    #[must_use]
    pub fn address(&self) -> ServerAddress {
        ServerAddress::new(self.node_id().to_string(), self.relays.clone())
    }

    /// The endpoint's part of `GET /v1/server`: address and version, with the H1 defaults for the rest
    /// ([`crate::nodes_api::server_info`] fills the H2 fields).
    #[must_use]
    pub fn info(&self) -> ServerInfo {
        ServerInfo::new(self.address(), env!("CARGO_PKG_VERSION"))
    }
}

/// How to bind the endpoint: relays and the IP sockets.
#[derive(Debug, Clone)]
pub struct EndpointOptions {
    /// Relay servers. `RelayMode::Disabled` in tests.
    pub relay_mode: RelayMode,
    /// One IP socket per address (port 0: the OS picks). Empty means relay only.
    pub bind: Vec<SelectedAddr>,
    /// Port of every IP socket (0: the OS picks one per socket).
    pub port: u16,
    /// The `direct_addresses` policy to apply again when the network changes; `None` never re-selects (tests, and
    /// `"none"`, which selects nothing anyway).
    pub reselect: Option<DirectAddresses>,
}

impl EndpointOptions {
    /// The options `server.toml` asks for: the configured relays, and the addresses `direct_addresses` selects from
    /// the current interfaces.
    pub async fn from_config(config: &Config, identity: &ServerIdentity) -> Self {
        let bind = match config.iroh.direct_addresses {
            DirectAddresses::None => Vec::new(),
            _ => {
                let (interfaces, default_route) = host_interfaces().await;
                let selected = select_addresses(&interfaces, default_route.as_deref(), &config.iroh.direct_addresses);
                if selected.is_empty() {
                    tracing::warn!(
                        policy = ?config.iroh.direct_addresses,
                        default_route = ?default_route,
                        "iroh.direct_addresses selected no local address: the endpoint is relay-only until the \
                         network changes"
                    );
                }
                selected
            }
        };
        let reselect =
            (config.iroh.direct_addresses != DirectAddresses::None).then(|| config.iroh.direct_addresses.clone());
        Self {
            relay_mode: identity.relay_mode(),
            bind,
            port: 0,
            reselect,
        }
    }

    /// Loopback only, no relays: for in-process tests.
    #[must_use]
    pub fn loopback_without_relays() -> Self {
        Self {
            relay_mode: RelayMode::Disabled,
            bind: vec![SelectedAddr::new(
                IfAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 8),
                "lo",
            )],
            port: 0,
            reselect: None,
        }
    }
}

/// The ALPNs the hub's endpoint accepts (H2 §10.5), and nothing else: `p2pc/agent/1`, `p2pc/http/1` and
/// `p2pc/device/1`, plus `p2pc/pair/1` only when `pair_open` (a pairing ticket is open). Without it a `p2pc/pair/1`
/// connection fails its TLS handshake before any message.
#[must_use]
pub fn accepted_alpns(pair_open: bool) -> Vec<Vec<u8>> {
    let mut alpns = vec![
        PROTOCOL_ALPN_AGENT.to_vec(),
        PROTOCOL_ALPN_HTTP.to_vec(),
        PROTOCOL_ALPN_DEVICE.to_vec(),
    ];
    if pair_open {
        alpns.push(PROTOCOL_ALPN_PAIR.to_vec());
    }
    alpns
}

/// What the hub's endpoint grants every peer at the handshake, before it knows who the peer is (R-17, H2 §10.5):
///
/// - **4 bidirectional streams and no unidirectional one.** An exchange before a credential takes one stream (a
///   `Join` or a `Hello`, a `Pair`), and a device none before its check.
/// - **64 KiB unread across the connection**: all that an unknown peer can make the hub keep, on however many streams.
///   It is the largest first message of a NodeId that is not enrolled (`PRE_JOIN_MAX_FRAME_LEN`); that message, and
///   an enrolled node's larger `Hello`, still arrive whole, since the hub reads them as they come.
/// - **512 KiB unread per stream**, for the endpoint's whole life, since QUIC cannot widen it for one connection:
///   under the library's 1.25 MB, and still about 40 Mbit/s per stream at a 100 ms round trip.
///
/// Each handler widens its connection once it has checked the peer ([`p2pc_net::widen`]): an agent after its `Join`
/// or `Hello`, a device after its check, a tunnel connection once admitted (each of its requests then carries a key).
pub const UNAUTHENTICATED: PeerLimits = PeerLimits {
    bidi_streams: 4,
    stream_window: 512 * 1024,
    connection_window: 64 * 1024,
};

/// The streams of a known agent's connection, once its `Join` or `Hello` went through: its control stream, its uploads
/// and its blob fetches (H2 §6.1: 8 at once), with room for streams that are still closing, so that the control
/// stream and uploads can always open (§6.1 "Limits").
pub const AGENT_STREAMS: u32 = 32;

/// The window of a known agent's connection: room for every stream on it to hold its own window at once, so that no
/// stream waits for another one to be read. Those are the agent's own ([`AGENT_STREAMS`]) and the `PortOpen` streams
/// the hub opens toward it (H2 §6.1: at most [`MAX_PORT_STREAMS_PER_CONNECTION`]), which hold what the hub cannot pass
/// on to a client that stopped reading: without room for them, 32 such clients would fill the window, and the control
/// stream, heartbeats and lease messages with it, would wait behind them. noq-proto announces new credit only once an
/// eighth of the window is due, so the window is a seventh more than the streams' windows: its other seven eighths
/// are theirs. What the agent can make the hub keep is still those windows: 288 streams of 512 KiB, 144 MiB.
pub const AGENT_WINDOW: u32 = {
    let streams = UNAUTHENTICATED.window_of(AGENT_STREAMS + MAX_PORT_STREAMS_PER_CONNECTION as u32);
    streams + streams / 7
};

/// Binds the server's endpoint: `p2pc_net::bind_endpoint` with the ALPNs the server always accepts
/// ([`accepted_alpns`] with no pairing ticket open), exactly the IP sockets of `options`, and what every peer is
/// granted before it is known ([`UNAUTHENTICATED`]). The gateway adds `p2pc/pair/1` while a ticket is open
/// (`Endpoint::set_alpns`).
pub async fn bind(secret_key: SecretKey, options: &EndpointOptions) -> Result<Endpoint, EndpointError> {
    let spec = BindSpec {
        relay_mode: options.relay_mode.clone(),
        addrs: options.bind.clone(),
        port: options.port,
        alpns: accepted_alpns(false),
        limits: Some(UNAUTHENTICATED),
    };
    p2pc_net::bind_endpoint(secret_key, &spec).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_relays_mean_the_n0_defaults_and_others_are_kept() {
        let defaults = effective_relays(&[]);
        assert!(!defaults.is_empty());
        assert!(defaults.iter().all(|u| u.scheme() == "https"));
        let custom = effective_relays(&["https://relay.example.invalid/".to_string()]);
        assert_eq!(custom, vec![Url::parse("https://relay.example.invalid/").unwrap()]);
    }

    #[test]
    fn identity_info_and_address_agree() {
        let id = ServerIdentity::new(SecretKey::generate(), &["https://relay.example.invalid/".to_string()]);
        let info = id.info();
        assert_eq!(info.node_id, id.node_id().to_string());
        assert_eq!(info.node_id.len(), 64);
        assert_eq!(info.relays, ["https://relay.example.invalid/"]);
        assert_eq!(
            ServerAddress::parse(&info.address.encode().unwrap()).unwrap(),
            id.address()
        );
        assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
        // Debug never shows the secret key.
        let hex = data_encoding::HEXLOWER.encode(&id.secret_key().to_bytes());
        assert!(!format!("{id:?}").contains(&hex));
    }

    /// Hard rule 4, H2 §10.5: the accepted ALPNs are exactly the listed ones, and `p2pc/pair/1` only with a ticket
    /// open. `p2pc/invite/1` is never the hub's.
    #[test]
    fn the_accepted_alpns_are_exactly_the_ones_of_10_5() {
        let closed = accepted_alpns(false);
        assert_eq!(
            closed,
            [&b"p2pc/agent/1"[..], b"p2pc/http/1", b"p2pc/device/1"].map(<[u8]>::to_vec)
        );
        let open = accepted_alpns(true);
        assert_eq!(open[..3], closed[..]);
        assert_eq!(open[3..], [b"p2pc/pair/1".to_vec()]);
        assert!(!open.contains(&p2pc_proto::PROTOCOL_ALPN_INVITE.to_vec()));
    }

    #[tokio::test]
    async fn an_endpoint_with_nothing_to_reach_it_by_is_refused() {
        let opts = EndpointOptions {
            relay_mode: RelayMode::Disabled,
            bind: vec![],
            port: 0,
            reselect: None,
        };
        assert!(matches!(
            bind(SecretKey::generate(), &opts).await,
            Err(EndpointError::Unreachable)
        ));
    }

    /// Polls `fut` once: its output if it is ready without hearing from the peer.
    fn now<F: Future>(fut: F) -> Option<F::Output> {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match std::pin::pin!(fut).poll(&mut cx) {
            std::task::Poll::Ready(out) => Some(out),
            std::task::Poll::Pending => None,
        }
    }

    /// Writes to `send` until the peer's flow control stops it, without waiting for the peer: what it granted.
    fn fill(send: &mut iroh::endpoint::SendStream) -> usize {
        let chunk = [0u8; 1024];
        let mut sent = 0;
        while let Some(written) = now(send.write(&chunk)) {
            sent += written.unwrap();
        }
        sent
    }

    /// R-17 (S-1 of the H2 security pass), H2 §10.5: what the hub's endpoint grants a peer it does not know, read on
    /// the peer's side of a `p2pc/agent/1` connection that nothing serves (so nothing is read): no unidirectional
    /// stream, the streams of [`UNAUTHENTICATED`] and its window for the whole connection. Widened as a handler widens
    /// a known peer's connection, each stream still holds only the endpoint's window per stream.
    #[tokio::test]
    async fn an_unknown_peer_is_granted_the_unauthenticated_limits() {
        let hub = bind(SecretKey::generate(), &EndpointOptions::loopback_without_relays())
            .await
            .unwrap();
        let client_spec = BindSpec {
            relay_mode: RelayMode::Disabled,
            addrs: EndpointOptions::loopback_without_relays().bind,
            port: 0,
            alpns: Vec::new(),
            limits: None,
        };
        let client = p2pc_net::bind_endpoint(SecretKey::generate(), &client_spec)
            .await
            .unwrap();
        let addr = iroh::EndpointAddr::new(hub.id()).with_ip_addr(hub.bound_sockets()[0]);
        let both = async {
            tokio::join!(client.connect(addr, PROTOCOL_ALPN_AGENT), async {
                hub.accept().await.unwrap().await
            })
        };
        let (conn, theirs) = tokio::time::timeout(std::time::Duration::from_secs(10), both)
            .await
            .unwrap();
        let (conn, theirs) = (conn.unwrap(), theirs.unwrap());

        assert!(now(conn.open_uni()).is_none(), "a unidirectional stream");
        let mut streams: Vec<_> = (0..UNAUTHENTICATED.bidi_streams)
            .map(|_| now(conn.open_bi()).expect("a granted stream").unwrap())
            .collect();
        assert!(now(conn.open_bi()).is_none(), "a stream over the limit");
        // Nothing is read: the first stream takes the window of the connection, which is smaller than a stream's.
        let sent: Vec<usize> = streams.iter_mut().map(|(send, _)| fill(send)).collect();
        let (connection, stream) = (
            UNAUTHENTICATED.connection_window as usize,
            UNAUTHENTICATED.stream_window as usize,
        );
        assert_eq!(sent, [connection, 0, 0, 0]);

        // Widened to two streams' windows: the first stream fills its own window and no more, the second its own.
        p2pc_net::widen(&theirs, UNAUTHENTICATED.bidi_streams, UNAUTHENTICATED.window_of(2));
        let rest = vec![0u8; stream - connection];
        tokio::time::timeout(std::time::Duration::from_secs(10), streams[0].0.write_all(&rest))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fill(&mut streams[0].0), 0, "the first stream is at its window");
        assert_eq!(fill(&mut streams[1].0), stream, "the second stream");
        assert_eq!(fill(&mut streams[2].0), 0, "the connection is at its window");
    }

    /// Bound to loopback only, the endpoint advertises exactly that address: no other interface, no bridge.
    #[tokio::test]
    async fn a_loopback_endpoint_advertises_only_loopback() {
        let ep = bind(SecretKey::generate(), &EndpointOptions::loopback_without_relays())
            .await
            .unwrap();
        let bound = ep.bound_sockets();
        assert!(!bound.is_empty());
        assert!(bound.iter().all(|a| a.ip().is_loopback()), "{bound:?}");
        // Wait until iroh has gathered its direct addresses, so the check below is not vacuous.
        let mut watch = ep.watch_addr();
        let addr = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let addr = iroh::Watcher::get(&mut watch);
                if addr.ip_addrs().next().is_some() {
                    return addr;
                }
                let _ = iroh::Watcher::updated(&mut watch).await;
            }
        })
        .await
        .unwrap();
        assert!(addr.ip_addrs().all(|a| a.ip().is_loopback()), "{addr:?}");
        assert_eq!(addr.relay_urls().count(), 0);
        ep.close().await;
    }
}
