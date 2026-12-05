// SPDX-License-Identifier: Apache-2.0

//! The app's own device connection to its hub (H2 §6.3, §8.4, §8.9).
//!
//! On the hub PC the app is the owner device: `p2pc-server init --owner-device` registered the public half of its
//! device key (`keystore`), so the hub accepts its connections on `p2pc/device/1` as an `admin` principal. Every
//! exchange is one HTTP/1.1 request of the hub's REST API on a stream of that connection; the app stores no API key.
//!
//! - [`transport`]: one exchange, behind a trait;
//! - [`api`]: the calls the app makes, written against that trait;
//! - [`link`]: the real transport, over `p2pc-device`, with the key from the key store and the hub's address from
//!   `setup.json`.

pub mod api;
pub mod link;
pub mod transport;

pub use api::HubClient;
pub use link::{DeviceLink, LinkSource, StoredSource};
pub use transport::{HubRequest, HubResponse, HubTransport, Method, NoTransport};
