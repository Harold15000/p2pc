// SPDX-License-Identifier: Apache-2.0

//! The web app's binding to `p2pc-device` (H2 spec §9.1), for `wasm-bindgen`.
//!
//! Its one caller is `apps/web/src/transport/wasm.ts`, which checks everything that comes back. Bytes cross as
//! `Uint8Array`; the hub's answers cross as JSON in the API's own field names; every failure is a rejection with
//! `{"code": …}` JSON ([`convert::Failure`]), never the hub's words or a key. Nothing here logs.
//!
//! The device's endpoint is relay-only, with the hub's relays as its relay map: a browser has no other transport,
//! and the page's CSP lets it reach only the relays of the build (§9.5).
//!
//! It compiles natively too, for the workspace's lints and the tests of the conversions; only a browser runs it.

mod closing;
mod convert;
mod js;
