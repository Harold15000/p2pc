// SPDX-License-Identifier: Apache-2.0

//! One bidirectional iroh stream as the I/O of a hyper connection.
//!
//! hyper-util's adapter for tokio I/O needs tokio's networking, which a browser does not have, so this is the crate's
//! own: it reads and writes the iroh stream directly, the same natively and in WebAssembly.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::rt::{Read, ReadBufCursor, Write};
use iroh::endpoint::{ConnectionError, ReadError, RecvStream, SendStream, VarInt, WriteError};
use n0_future::time::{Instant, Sleep, sleep_until};
use tokio::sync::OwnedSemaphorePermit;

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
    /// No byte moved in either direction for as long as the [`StallLimit`] allows.
    Stalled,
    /// The body of the request failed: the exchange was given up.
    RequestBody,
}

/// Where a stream leaves its [`Fault`]. The first one stays: what follows is its consequence.
#[derive(Debug, Default)]
pub(crate) struct FaultSlot(Mutex<Option<Fault>>);

impl FaultSlot {
    /// Records `fault`, unless the stream already has one.
    pub(crate) fn record(&self, fault: Fault) {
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

/// How long a stream may go without a byte in either direction while its exchange waits for one. The exchange lifts
/// the limit once the response's headers are in: from then on the reader of the body sets the pace.
#[derive(Debug)]
pub(crate) struct StallLimit(AtomicU64);

impl StallLimit {
    /// No limit.
    const NONE: u64 = u64::MAX;

    /// A limit of a day or more is no limit: a browser's timer cannot wait much longer than that.
    const LONGEST: Duration = Duration::from_secs(24 * 60 * 60);

    /// A limit of `limit`, to the millisecond.
    pub(crate) fn new(limit: Duration) -> Arc<Self> {
        let millis = if limit < Self::LONGEST {
            u64::try_from(limit.as_millis()).unwrap_or(Self::NONE)
        } else {
            Self::NONE
        };
        Arc::new(Self(AtomicU64::new(millis)))
    }

    /// Lifts the limit.
    pub(crate) fn lift(&self) {
        self.0.store(Self::NONE, Ordering::Release);
    }

    fn get(&self) -> Option<Duration> {
        match self.0.load(Ordering::Acquire) {
            Self::NONE => None,
            millis => Some(Duration::from_millis(millis)),
        }
    }
}

/// One bidirectional stream of a `p2pc/device/1` connection.
pub(crate) struct StreamIo {
    pub(crate) send: SendStream,
    pub(crate) recv: RecvStream,
    fault: Arc<FaultSlot>,
    limit: Arc<StallLimit>,
    /// When a byte last moved.
    moved: Instant,
    /// Wakes the exchange when the stream will have been still for too long. Made the first time the stream waits.
    timer: Option<Pin<Box<Sleep>>>,
    buffer: Box<[u8]>,
    /// Whether the sending side was closed in order: the exchange ran to its end.
    finished: bool,
    /// The stream's share of the device's streams. It is the last field, so it is given back once the stream itself
    /// is gone.
    _permit: OwnedSemaphorePermit,
}

impl StreamIo {
    /// The stream. It fails once no byte has moved for as long as `limit` allows, and leaves the reason of a failure
    /// in `fault`. It holds `permit` for as long as it lives.
    pub(crate) fn new(
        (send, recv): (SendStream, RecvStream),
        fault: Arc<FaultSlot>,
        limit: Arc<StallLimit>,
        permit: OwnedSemaphorePermit,
    ) -> Self {
        Self {
            send,
            recv,
            fault,
            limit,
            moved: Instant::now(),
            timer: None,
            buffer: vec![0; READ_BUFFER].into_boxed_slice(),
            finished: false,
            _permit: permit,
        }
    }

    /// Closes the sending side in order: the hub reads the end of the stream.
    pub(crate) fn finish(&mut self) {
        self.finished = true;
        // A stream that the hub already stopped has nothing left to close.
        let _ = self.send.finish();
    }

    /// Called when the stream has nothing to give or can take nothing: whether it has been still for too long. If
    /// not, the task is woken when it will have been.
    fn poll_stalled(&mut self, cx: &mut Context<'_>) -> bool {
        // A limit that cannot be added to the clock is no limit.
        let Some(deadline) = self.limit.get().and_then(|limit| self.moved.checked_add(limit)) else {
            return false;
        };
        loop {
            if Instant::now() >= deadline {
                self.fault.record(Fault::Stalled);
                return true;
            }
            let timer = self.timer.get_or_insert_with(|| Box::pin(sleep_until(deadline)));
            // The deadline moves with every byte. A browser's timer may also fire a little early: then it is set
            // again for what is left.
            if timer.deadline() != deadline || timer.is_elapsed() {
                timer.as_mut().reset(deadline);
            }
            if timer.as_mut().poll(cx).is_pending() {
                return false;
            }
        }
    }
}

/// The error of a stream that was still for too long. The exchange reads the reason from the [`FaultSlot`].
fn stalled() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "no byte moved on the stream in time")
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
                this.moved = Instant::now();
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
            Poll::Pending if this.poll_stalled(cx) => Poll::Ready(Err(stalled())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Write for StreamIo {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.send).poll_write(cx, buf) {
            Poll::Ready(Ok(written)) => {
                this.moved = Instant::now();
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(error)) => {
                match &error {
                    WriteError::Stopped(code) => this.fault.record(Fault::Reset(code.into_inner())),
                    WriteError::ConnectionLost(lost) => this.fault.record(Fault::ConnectionLost(lost.clone())),
                    _ => {}
                }
                Poll::Ready(Err(error.into()))
            }
            Poll::Pending if this.poll_stalled(cx) => Poll::Ready(Err(stalled())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The stream sends what it is given: there is nothing to flush.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().finish();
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
