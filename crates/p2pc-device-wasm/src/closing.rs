// SPDX-License-Identifier: Apache-2.0

//! Ending what waits on a service port, or on a step of a join, once the web app closes it.

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::Poll;

use tokio::sync::watch;

/// Runs `op` until it finishes (`Some`) or `closed` turns true (`None`). A port or a join that is already closed runs
/// nothing, and so does one whose sender is gone.
pub(crate) async fn unless_closed<T>(closed: &watch::Receiver<bool>, op: impl Future<Output = T>) -> Option<T> {
    let mut closed = closed.clone();
    let mut ended = pin!(async move {
        // An error means the sender is gone, and the port with it.
        let _ = closed.wait_for(|&flag| flag).await;
    });
    let mut op = pin!(op);
    poll_fn(|cx| {
        if ended.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        op.as_mut().poll(cx).map(Some)
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::future::{pending, poll_fn, ready};
    use std::pin::pin;
    use std::task::Poll;

    use tokio::sync::watch;

    use super::unless_closed;

    #[tokio::test]
    async fn an_operation_that_finishes_gives_its_value() {
        let (_closed, receiver) = watch::channel(false);
        assert_eq!(unless_closed(&receiver, ready(5)).await, Some(5));
    }

    #[tokio::test]
    async fn closing_ends_an_operation_that_waits() {
        let (closed, receiver) = watch::channel(false);
        let mut op = pin!(unless_closed(&receiver, pending::<()>()));
        let waiting = poll_fn(|cx| Poll::Ready(op.as_mut().poll(cx).is_pending())).await;
        assert!(waiting);
        closed.send_replace(true);
        assert_eq!(op.await, None);
    }

    #[tokio::test]
    async fn a_closed_port_runs_nothing() {
        let (closed, receiver) = watch::channel(false);
        closed.send_replace(true);
        assert_eq!(unless_closed(&receiver, ready(5)).await, None);
        drop(closed);
        let (closed, receiver) = watch::channel(false);
        drop(closed);
        assert_eq!(unless_closed(&receiver, pending::<()>()).await, None);
    }
}
