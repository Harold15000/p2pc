// SPDX-License-Identifier: Apache-2.0

//! The `device_*` commands (feature `app`): the window's transport, `apps/web/src/transport/tauri.ts`, over the
//! [`Bridge`]. Each one reads its arguments, which Tauri checks against their types, and hands them to the bridge,
//! which decides.
//!
//! The commands that carry bytes are raw. A write's piece is the IPC body, with its session and its port or upload in
//! the IPC headers ([`wire::SESSION_HEADER`], [`wire::HANDLE_HEADER`]); a read's bytes are the raw answer, empty at the
//! end. Everything else is JSON, and a failure is a [`Failure`] or, for a join, a [`JoinFailure`].

use tauri::State;
use tauri::ipc::{InvokeBody, Request, Response};

use super::Bridge;
use super::wire::{self, Answer, Call, Connected, Failure, JoinFailure, JoinStep, Joined, Opened, UploadStart};

/// The session and the port or upload that a raw call names, and its piece.
fn raw_call(request: &Request<'_>) -> Result<(u64, u64, Vec<u8>), Failure> {
    let (session, handle) = wire::raw_ids(request.headers())?;
    let piece = match request.body() {
        InvokeBody::Raw(bytes) => wire::raw_piece(bytes)?,
        // The webview could not use the IPC's custom protocol: the piece came as JSON numbers.
        InvokeBody::Json(value) => wire::json_piece(value)?,
    };
    Ok((session, handle, piece))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn device_open(bridge: State<'_, Bridge>) -> Result<Opened, Failure> {
    bridge.open().await
}

#[tauri::command(rename_all = "snake_case")]
pub fn device_close(bridge: State<'_, Bridge>, session: u64) {
    bridge.close(session);
}

#[tauri::command(rename_all = "snake_case")]
pub async fn device_connect(bridge: State<'_, Bridge>, session: u64) -> Result<Connected, Failure> {
    bridge.connect(session).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn device_status_changed(
    bridge: State<'_, Bridge>,
    session: u64,
    current: String,
) -> Result<&'static str, Failure> {
    bridge.status_changed(session, &current).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn device_request(bridge: State<'_, Bridge>, session: u64, call: Call) -> Result<Answer, Failure> {
    bridge.request(session, call).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn device_body_chunk(bridge: State<'_, Bridge>, session: u64, response: u64) -> Result<Response, Failure> {
    bridge.chunk(session, response).await.map(Response::new)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn device_body_bytes(
    bridge: State<'_, Bridge>,
    session: u64,
    response: u64,
    limit: usize,
) -> Result<Response, Failure> {
    bridge.bytes(session, response, limit).await.map(Response::new)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn device_port_open(
    bridge: State<'_, Bridge>,
    session: u64,
    job_id: String,
    port: u16,
    wait_ready: bool,
) -> Result<u64, Failure> {
    bridge.open_port(session, &job_id, port, wait_ready).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn device_port_read(bridge: State<'_, Bridge>, session: u64, port: u64) -> Result<Response, Failure> {
    bridge.port_read(session, port).await.map(Response::new)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn device_port_write(bridge: State<'_, Bridge>, request: Request<'_>) -> Result<(), Failure> {
    let (session, port, piece) = raw_call(&request)?;
    bridge.port_write(session, port, piece).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn device_port_shutdown(bridge: State<'_, Bridge>, session: u64, port: u64) -> Result<(), Failure> {
    bridge.port_shutdown(session, port).await
}

#[tauri::command(rename_all = "snake_case")]
pub fn device_port_close(bridge: State<'_, Bridge>, session: u64, port: u64) {
    bridge.port_close(session, port);
}

#[tauri::command(rename_all = "snake_case")]
pub async fn device_upload_start(bridge: State<'_, Bridge>, session: u64, start: UploadStart) -> Result<u64, Failure> {
    bridge.upload_start(session, start).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn device_upload_write(bridge: State<'_, Bridge>, request: Request<'_>) -> Result<bool, Failure> {
    let (session, upload, piece) = raw_call(&request)?;
    bridge.upload_write(session, upload, piece).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn device_upload_answer(bridge: State<'_, Bridge>, session: u64, upload: u64) -> Result<Answer, Failure> {
    bridge.upload_answer(session, upload).await
}

#[tauri::command(rename_all = "snake_case")]
pub fn device_upload_abort(bridge: State<'_, Bridge>, session: u64, upload: u64) {
    bridge.upload_abort(session, upload);
}

#[tauri::command(rename_all = "snake_case")]
pub async fn device_join(bridge: State<'_, Bridge>, session: u64, invite: String) -> Result<Joined, JoinFailure> {
    bridge.join(session, invite).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn device_join_step(
    bridge: State<'_, Bridge>,
    session: u64,
    join: u64,
    step: JoinStep,
) -> Result<(), JoinFailure> {
    bridge.join_step(session, join, step).await
}

#[tauri::command(rename_all = "snake_case")]
pub fn device_join_close(bridge: State<'_, Bridge>, session: u64, join: u64) {
    bridge.join_close(session, join);
}
