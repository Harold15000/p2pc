// SPDX-License-Identifier: Apache-2.0

//! P2PC device client (H2 desktop app spec, §4.1).
//!
//! One code base, compiled natively (desktop app) and to WebAssembly (web app): pairing and invite clients
//! (`p2pc/pair/1`, `p2pc/invite/1`), the device connection (`p2pc/device/1`), HTTP/1.1 over its streams and
//! `open_port` (§7.4). No tokio networking and no filesystem.

pub mod device;
pub mod invite;
pub mod pair;

mod ask;
mod backoff;
mod clock;
mod hub;
mod io;
mod key;
mod port;
mod response;

pub use clock::{Clock, SystemClock};
pub use hub::{HubAddr, InvalidHubKey};
pub use key::DeviceKey;
