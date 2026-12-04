// SPDX-License-Identifier: Apache-2.0

//! Where the hub is (H2 §5.3 step 4).

use std::net::SocketAddr;

use iroh::{EndpointAddr, EndpointId, RelayUrl};
use p2pc_proto::pair::EndpointKey;
use url::Url;

/// The hub a device dials: what a paired device stores (§5.3 step 4) and refreshes (§10.2).
///
/// Nothing in it is secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubAddr {
    /// The hub's iroh NodeId. The device pins it: iroh's handshake fails with any other key.
    pub node_id: EndpointKey,
    /// The hub's relay URLs, from the pairing ticket and then from `GET /v1/server`.
    pub relays: Vec<Url>,
    /// Socket addresses to try directly. Empty for a phone, which is relay-only (§10.1); the desktop app on the hub
    /// PC and the tests use it.
    pub direct_addrs: Vec<SocketAddr>,
}

/// The hub's NodeId is not a valid Ed25519 public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the hub's NodeId is not a valid public key")]
pub struct InvalidHubKey;

impl HubAddr {
    /// A hub reached through `relays`.
    #[must_use]
    pub fn new(node_id: EndpointKey, relays: Vec<Url>) -> Self {
        Self {
            node_id,
            relays,
            direct_addrs: Vec::new(),
        }
    }

    /// Adds socket addresses to try directly.
    #[must_use]
    pub fn with_direct_addrs(mut self, addrs: impl IntoIterator<Item = SocketAddr>) -> Self {
        self.direct_addrs.extend(addrs);
        self
    }

    /// The address iroh dials.
    pub(crate) fn endpoint_addr(&self) -> Result<EndpointAddr, InvalidHubKey> {
        peer_addr(&self.node_id, &self.relays, &self.direct_addrs).ok_or(InvalidHubKey)
    }
}

/// The address iroh dials for the peer `node_id`, or `None` when that is not a valid Ed25519 public key.
pub(crate) fn peer_addr(node_id: &EndpointKey, relays: &[Url], direct_addrs: &[SocketAddr]) -> Option<EndpointAddr> {
    let id = EndpointId::from_bytes(node_id.as_bytes()).ok()?;
    let mut addr = EndpointAddr::new(id);
    for relay in relays {
        addr = addr.with_relay_url(RelayUrl::from(relay.clone()));
    }
    for direct in direct_addrs {
        addr = addr.with_ip_addr(*direct);
    }
    Some(addr)
}
