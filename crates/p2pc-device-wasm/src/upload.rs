// SPDX-License-Identifier: Apache-2.0

//! The body of an upload (H2 §7.5). The web app hands a blob over piece by piece, and the request sends each piece
//! as it comes: a large file is never in the module's memory at once, which matters because that memory only grows.
//! The body ends at the length the request announced, and fails if the web app stops before it or goes past it.

use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use hyper::body::{Body, Frame, SizeHint};
use tokio::sync::mpsc;

/// How many pieces wait between the web app and the request. The web app's next piece waits for room, so the
/// request sets the pace and the web app's count of what it handed over is what the hub was sent, give or take this.
pub(crate) const PIECES_WAITING: usize = 2;

/// Why the body of an upload failed. p2pc-device reports the request as `DeviceError::RequestBody`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyError {
    /// The web app gave the upload up, or let go of it, before the announced length was out.
    Ended,
    /// The web app handed over more bytes than the request announced.
    TooLong,
}

impl fmt::Display for BodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ended => "the upload ended before its announced length",
            Self::TooLong => "the upload went past its announced length",
        })
    }
}

impl std::error::Error for BodyError {}

/// A request body of exactly `length` bytes, and the sender of its pieces.
pub(crate) fn piped(length: u64) -> (mpsc::Sender<Bytes>, PipedBody) {
    let (sender, pieces) = mpsc::channel(PIECES_WAITING);
    let mut body = PipedBody {
        pieces,
        remaining: length,
    };
    body.close_if_full();
    (sender, body)
}

/// The body of an upload: the pieces the web app sends, up to the announced length.
#[derive(Debug)]
pub(crate) struct PipedBody {
    pieces: mpsc::Receiver<Bytes>,
    /// The bytes still to come.
    remaining: u64,
}

impl PipedBody {
    /// Once the announced length is out the body takes no more pieces: a sender learns it at once.
    fn close_if_full(&mut self) {
        if self.remaining == 0 {
            self.pieces.close();
        }
    }
}

impl Body for PipedBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        loop {
            if self.remaining == 0 {
                return Poll::Ready(None);
            }
            let piece = match self.pieces.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Some(Err(BodyError::Ended))),
                Poll::Ready(Some(piece)) => piece,
            };
            if piece.is_empty() {
                continue;
            }
            // A piece longer than a `u64` counts is longer than any length that is left.
            let len = u64::try_from(piece.len()).unwrap_or(u64::MAX);
            if len > self.remaining {
                self.pieces.close();
                return Poll::Ready(Some(Err(BodyError::TooLong)));
            }
            self.remaining -= len;
            self.close_if_full();
            return Poll::Ready(Some(Ok(Frame::data(piece))));
        }
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use http_body_util::BodyExt;
    use hyper::body::Body;
    use tokio::sync::mpsc::error::TrySendError;

    use super::{BodyError, PIECES_WAITING, PipedBody, piped};

    /// The next piece of `body`: its bytes, its failure, or `None` at its end.
    async fn next(body: &mut PipedBody) -> Option<Result<Bytes, BodyError>> {
        let frame = body.frame().await?;
        Some(frame.map(|frame| frame.into_data().unwrap_or_default()))
    }

    #[tokio::test]
    async fn the_pieces_come_out_in_order_and_the_body_ends_at_its_length() {
        let (sender, mut body) = piped(5);
        assert_eq!(body.size_hint().exact(), Some(5));
        assert!(!body.is_end_stream());
        assert!(sender.send(Bytes::from_static(b"abc")).await.is_ok());
        assert!(sender.send(Bytes::from_static(b"de")).await.is_ok());

        assert_eq!(next(&mut body).await, Some(Ok(Bytes::from_static(b"abc"))));
        assert_eq!(body.size_hint().exact(), Some(2));
        assert_eq!(next(&mut body).await, Some(Ok(Bytes::from_static(b"de"))));
        assert_eq!(body.size_hint().exact(), Some(0));
        assert!(body.is_end_stream());
        // The end does not wait for the sender to go away.
        assert_eq!(next(&mut body).await, None);
        drop(sender);
        assert_eq!(next(&mut body).await, None);
    }

    #[tokio::test]
    async fn an_upload_that_is_given_up_before_its_length_fails() {
        let (sender, mut body) = piped(5);
        assert!(sender.send(Bytes::from_static(b"abc")).await.is_ok());
        drop(sender);
        assert_eq!(next(&mut body).await, Some(Ok(Bytes::from_static(b"abc"))));
        // A short body must not read as a whole one: the hub would otherwise wait for the rest.
        assert_eq!(next(&mut body).await, Some(Err(BodyError::Ended)));
    }

    #[tokio::test]
    async fn a_piece_past_the_announced_length_fails() {
        let (sender, mut body) = piped(4);
        assert!(sender.send(Bytes::from_static(b"abc")).await.is_ok());
        assert!(sender.send(Bytes::from_static(b"de")).await.is_ok());
        assert_eq!(next(&mut body).await, Some(Ok(Bytes::from_static(b"abc"))));
        assert_eq!(next(&mut body).await, Some(Err(BodyError::TooLong)));
        assert!(sender.is_closed());
    }

    #[tokio::test]
    async fn a_body_that_is_out_takes_no_more_pieces() {
        let (sender, mut body) = piped(3);
        assert!(sender.send(Bytes::from_static(b"abc")).await.is_ok());
        assert_eq!(next(&mut body).await, Some(Ok(Bytes::from_static(b"abc"))));
        assert!(sender.send(Bytes::from_static(b"d")).await.is_err());
    }

    #[tokio::test]
    async fn an_empty_body_ends_at_once_and_takes_no_piece() {
        let (sender, mut body) = piped(0);
        assert!(body.is_end_stream());
        assert_eq!(body.size_hint().exact(), Some(0));
        assert!(sender.send(Bytes::from_static(b"a")).await.is_err());
        assert_eq!(next(&mut body).await, None);
    }

    #[tokio::test]
    async fn an_empty_piece_is_not_a_piece() {
        let (sender, mut body) = piped(2);
        assert!(sender.send(Bytes::new()).await.is_ok());
        assert!(sender.send(Bytes::from_static(b"ab")).await.is_ok());
        assert_eq!(next(&mut body).await, Some(Ok(Bytes::from_static(b"ab"))));
        assert_eq!(next(&mut body).await, None);
    }

    #[tokio::test]
    async fn the_sender_waits_for_the_request_to_take_a_piece() {
        let (sender, mut body) = piped(1024);
        for _ in 0..PIECES_WAITING {
            assert!(sender.try_send(Bytes::from_static(b"a")).is_ok());
        }
        // No room: the web app's `write` waits here, so it cannot run ahead of what the hub was sent.
        assert!(matches!(
            sender.try_send(Bytes::from_static(b"a")),
            Err(TrySendError::Full(_))
        ));
        assert_eq!(next(&mut body).await, Some(Ok(Bytes::from_static(b"a"))));
        assert!(sender.try_send(Bytes::from_static(b"a")).is_ok());
    }
}
