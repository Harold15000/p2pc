// SPDX-License-Identifier: Apache-2.0

//! One bidirectional iroh stream as the I/O of a hyper connection.
//!
//! hyper-util's adapter for tokio I/O needs tokio's networking, which a browser does not have, so this is the crate's
//! own: it reads and writes the iroh stream directly, the same natively and in WebAssembly.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use hyper::rt::{Read, ReadBufCursor, Write};
use iroh::endpoint::{ConnectionError, ReadError, RecvStream, SendStream, VarInt, WriteError};

/// Bytes read from the stream in one go. hyper hands over memory that is not initialised; reading into this buffer
/// first and copying needs no `unsafe`.
const READ_BUFFER: usize = 16 * 1024;

/// Why a stream failed below HTTP. hyper reports such a failure only as "an I/O error", so the stream keeps the
/// reason for the request that owns it.
#[derive(Debug, Clone)]
pub(crate) enum Fault {
    /// The hub reset the stream, or told the device to stop sending on it, with this code.
    Reset(u64),
    /// The connection ended.
    ConnectionLost(ConnectionError),
}

/// Where a stream leaves its [`Fault`]. The first one stays: what follows is its consequence.
#[derive(Debug, Default)]
pub(crate) struct FaultSlot(Mutex<Option<Fault>>);

impl FaultSlot {
    fn record(&self, fault: Fault) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert(fault);
    }

    /// The fault of the stream, if it had one.
    pub(crate) fn get(&self) -> Option<Fault> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

/// One bidirectional stream of a `p2pc/device/1` connection.
pub(crate) struct StreamIo {
    send: SendStream,
    recv: RecvStream,
    fault: Arc<FaultSlot>,
    buffer: Box<[u8]>,
    /// Whether the sending side was closed in order: the exchange ran to its end.
    finished: bool,
}

impl StreamIo {
    /// The stream, which leaves the reason of a failure in `fault`.
    pub(crate) fn new(send: SendStream, recv: RecvStream, fault: Arc<FaultSlot>) -> Self {
        Self {
            send,
            recv,
            fault,
            buffer: vec![0; READ_BUFFER].into_boxed_slice(),
            finished: false,
        }
    }
}

impl Drop for StreamIo {
    fn drop(&mut self) {
        if !self.finished {
            // An exchange that was given up must not look like a complete one to the hub. Dropping the receiving
            // side tells the hub to stop sending.
            let _ = self.send.reset(VarInt::from_u32(0));
        }
    }
}

impl Read for StreamIo {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, mut buf: ReadBufCursor<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let want = buf.remaining().min(this.buffer.len());
        if want == 0 {
            return Poll::Ready(Ok(()));
        }
        match this.recv.poll_read(cx, &mut this.buffer[..want]) {
            Poll::Ready(Ok(read)) => {
                buf.put_slice(&this.buffer[..read]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                match &error {
                    ReadError::Reset(code) => this.fault.record(Fault::Reset(code.into_inner())),
                    ReadError::ConnectionLost(lost) => this.fault.record(Fault::ConnectionLost(lost.clone())),
                    _ => {}
                }
                Poll::Ready(Err(error.into()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Write for StreamIo {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.send).poll_write(cx, buf) {
            Poll::Ready(Ok(written)) => Poll::Ready(Ok(written)),
            Poll::Ready(Err(error)) => {
                match &error {
                    WriteError::Stopped(code) => this.fault.record(Fault::Reset(code.into_inner())),
                    WriteError::ConnectionLost(lost) => this.fault.record(Fault::ConnectionLost(lost.clone())),
                    _ => {}
                }
                Poll::Ready(Err(error.into()))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The stream sends what it is given: there is nothing to flush.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.finished = true;
        // A stream that the hub already stopped has nothing left to close.
        let _ = this.send.finish();
        Poll::Ready(Ok(()))
    }
}

impl std::fmt::Debug for StreamIo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamIo")
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}
