// SPDX-License-Identifier: Apache-2.0

//! The web app's binding to `p2pc-device` (H2 spec §9.1), for `wasm-bindgen`.
//!
//! Its one caller is `apps/web/src/transport/wasm.ts`, which checks everything that comes back. Bytes cross as
//! `Uint8Array`; the hub's answers cross as JSON in the API's own field names; every failure is a rejection with
//! `{"code": …}` JSON ([`convert::Failure`], and [`convert::JoinFailure`] for a phone-assisted join), never the
//! hub's words or a key. Nothing here logs.
//!
//! A phone-assisted join (§5.4) runs in here from its join request to the hand-over of the join token: the web app
//! passes the invite and asks for each step, and it never holds the listener nonce or the join token.
//!
//! An upload (§7.5) passes through piece by piece ([`upload`]): the web app reads a file in pieces and hands each
//! one over when the request has room for it, so that the module never holds a whole file.
//!
//! The device's endpoint is relay-only, with the hub's relays as its relay map: a browser has no other transport,
//! and the page's CSP lets it reach only the relays of the build (§9.5).
//!
//! It compiles natively too, for the workspace's lints and the tests of the conversions; only a browser runs it.

mod closing;
mod convert;
mod js;
mod upload;
