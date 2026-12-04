// SPDX-License-Identifier: Apache-2.0

//! A port of a service as a duplex stream (H2 §7.4).

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use iroh::endpoint::{ConnectionError, ReadError, WriteError};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::device::connection_failure;
use crate::io::StreamIo;

/// A connection to a port of a service: raw bytes both ways (§7.4). [`DeviceClient::open_port`] opens it.
///
/// It reads and writes as any tokio stream. `shutdown` closes the sending side in order, so that the service reads
/// the end of its input, and reading goes on until the service closes its side too. Dropping the stream without it
/// abandons the connection.
///
/// When the device connection ends under the stream, the error of the read or write holds the reason as a
/// [`DeviceError`]: `NotPaired` after a revocation (`error.get_ref()` and a downcast give it).
///
/// [`DeviceClient::open_port`]: crate::device::DeviceClient::open_port
/// [`DeviceError`]: crate::device::DeviceError
pub struct PortStream {
    io: StreamIo,
    /// What arrived together with the hub's answer: the first bytes of the port.
    first: Bytes,
}

impl PortStream {
    /// The stream of a request that the hub answered with `101`, and what was read after that answer.
    pub(crate) fn new(io: StreamIo, first: Bytes) -> Self {
        Self { io, first }
    }
}

/// The end of the device connection as the error of a read or write, with its reason inside.
fn lost(reason: &ConnectionError) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, connection_failure(reason))
}

impl AsyncRead for PortStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.first.is_empty() {
            let take = this.first.len().min(buf.remaining());
            buf.put_slice(&this.first.split_to(take));
            return Poll::Ready(Ok(()));
        }
        let space = buf.initialize_unfilled();
        if space.is_empty() {
            return Poll::Ready(Ok(()));
        }
        match this.io.recv.poll_read(cx, space) {
            Poll::Ready(Ok(read)) => {
                buf.advance(read);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(ReadError::ConnectionLost(reason))) => Poll::Ready(Err(lost(&reason))),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error.into())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for PortStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.io.send).poll_write(cx, data) {
            Poll::Ready(Ok(written)) => Poll::Ready(Ok(written)),
            Poll::Ready(Err(WriteError::ConnectionLost(reason))) => Poll::Ready(Err(lost(&reason))),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error.into())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The stream sends what it is given: there is nothing to flush.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().io.finish();
        Poll::Ready(Ok(()))
    }
}

impl fmt::Debug for PortStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortStream").finish_non_exhaustive()
    }
}
