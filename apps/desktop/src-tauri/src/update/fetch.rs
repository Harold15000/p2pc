// SPDX-License-Identifier: Apache-2.0

//! Bounded HTTPS GETs for the update checks (§9.6, §14.1), behind [`Fetch`] so that every check is tested with a fake.
//!
//! The real one, [`HttpsGet`], is `p2pc-wsl`'s fetcher: HTTPS only, rustls with the OS certificate store, a 30 s
//! connect and a 60 s read timeout, and no identifier beyond the app's user agent (§14.1: "carrying no identifier").
//! Every body is capped: a hostile host cannot make the app read without end. And every GET made through one
//! [`HttpsGet`] shares one overall [`Deadline`] (R-12): a GET is not sent once it has passed, and a body stops being
//! read when it passes, so an origin that sends a byte now and then, or lists many files, cannot hold a check for
//! longer than its limit (plus, at most, one read timeout already running).

use std::io::Read;
use std::time::Duration;

use p2pc_wsl::image::{DEADLINE_PASSED, Deadline, DeadlineRead, HttpFetcher, RangeFetch};

/// Why a GET gave no body.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    /// The server answered 404 or 410: there is no such file.
    #[error("not found")]
    NotFound,
    /// Any other status than 200.
    #[error("HTTP status {0}")]
    Status(u16),
    /// The body is larger than the cap.
    #[error("larger than {0} bytes")]
    TooLarge(u64),
    /// The request did not complete (DNS, TLS, timeout, a broken connection, the overall deadline).
    #[error("network error: {0}")]
    Network(String),
}

/// A bounded GET.
pub trait Fetch: Send + Sync {
    /// The body of `url`, at most `max_bytes` long.
    fn get(&self, url: &str, max_bytes: u64) -> Result<Vec<u8>, FetchError>;
}

/// The real [`Fetch`]: GETs over a [`RangeFetch`] (`p2pc-wsl`'s [`HttpFetcher`]; a fake transport in tests), all under
/// one [`Deadline`]. Blocking: call it from a blocking thread.
#[derive(Debug)]
pub struct HttpsGet<F = HttpFetcher> {
    transport: F,
    deadline: Deadline,
}

impl HttpsGet {
    /// An HTTPS-only client whose GETs all end within `limit` from now.
    pub fn within(limit: Duration) -> Result<Self, FetchError> {
        let deadline = Deadline::after(limit);
        let transport = HttpFetcher::new()
            .map_err(|e| FetchError::Network(e.to_string()))?
            // The fetcher also shortens its own timeout near the deadline, so a stalled read ends there too.
            .with_deadline(deadline.clone());
        Ok(Self::over(transport, deadline))
    }
}

impl<F> HttpsGet<F> {
    /// GETs over `transport`, until `deadline`.
    pub fn over(transport: F, deadline: Deadline) -> Self {
        Self { transport, deadline }
    }
}

/// Reads at most `max_bytes` of a body; one byte more is [`FetchError::TooLarge`].
pub fn read_capped(body: &mut dyn Read, max_bytes: u64) -> Result<Vec<u8>, FetchError> {
    let mut out = Vec::new();
    body.take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| FetchError::Network(e.to_string()))?;
    if out.len() as u64 > max_bytes {
        return Err(FetchError::TooLarge(max_bytes));
    }
    Ok(out)
}

impl<F: RangeFetch + Send + Sync> Fetch for HttpsGet<F> {
    fn get(&self, url: &str, max_bytes: u64) -> Result<Vec<u8>, FetchError> {
        // Between GETs: once the deadline has passed, nothing more is asked for.
        if self.deadline.passed() {
            return Err(FetchError::Network(DEADLINE_PASSED.to_owned()));
        }
        let resp = self.transport.fetch(url, 0).map_err(FetchError::Network)?;
        match resp.status {
            200 => {}
            404 | 410 => return Err(FetchError::NotFound),
            s => return Err(FetchError::Status(s)),
        }
        if resp.content_length.is_some_and(|n| n > max_bytes) {
            return Err(FetchError::TooLarge(max_bytes));
        }
        // Between reads: a body that keeps coming is cut at the deadline.
        let mut body = DeadlineRead::new(resp.body, self.deadline.clone());
        read_capped(&mut body, max_bytes)
    }
}

#[cfg(test)]
pub(crate) mod fake {
    //! Fakes: a [`Fetch`] with canned bodies by URL, and a slow origin ([`RangeFetch`]) on a clock of its own.

    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use p2pc_wsl::image::{Clock, FetchResponse};

    use super::*;

    #[derive(Default)]
    pub(crate) struct FakeFetch {
        bodies: Mutex<HashMap<String, Result<Vec<u8>, FetchError>>>,
        requests: Mutex<Vec<String>>,
    }

    impl FakeFetch {
        pub(crate) fn serve(&self, url: &str, body: impl Into<Vec<u8>>) -> &Self {
            self.bodies.lock().unwrap().insert(url.to_owned(), Ok(body.into()));
            self
        }

        pub(crate) fn fail(&self, url: &str, err: FetchError) -> &Self {
            self.bodies.lock().unwrap().insert(url.to_owned(), Err(err));
            self
        }

        pub(crate) fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl Fetch for FakeFetch {
        fn get(&self, url: &str, max_bytes: u64) -> Result<Vec<u8>, FetchError> {
            self.requests.lock().unwrap().push(url.to_owned());
            let body = self
                .bodies
                .lock()
                .unwrap()
                .get(url)
                .cloned()
                .unwrap_or(Err(FetchError::NotFound))?;
            read_capped(&mut body.as_slice(), max_bytes)
        }
    }

    /// An origin whose bodies arrive one byte per read, each read taking `per_read` on the origin's own clock
    /// ([`SlowOrigin::clock`]), which nothing else moves. Unknown URLs are 404. Clones share everything.
    #[derive(Clone)]
    pub(crate) struct SlowOrigin {
        start: Instant,
        elapsed_s: Arc<AtomicU64>,
        bodies: Arc<Mutex<SlowBodies>>,
        requests: Arc<Mutex<Vec<String>>>,
    }

    /// Each URL's body and the time one read of it takes.
    type SlowBodies = HashMap<String, (Vec<u8>, Duration)>;

    impl SlowOrigin {
        pub(crate) fn new() -> Self {
            Self {
                start: Instant::now(),
                elapsed_s: Arc::new(AtomicU64::new(0)),
                bodies: Arc::new(Mutex::new(HashMap::new())),
                requests: Arc::new(Mutex::new(Vec::new())),
            }
        }

        pub(crate) fn serve(&self, url: &str, body: impl Into<Vec<u8>>, per_read: Duration) -> &Self {
            self.bodies
                .lock()
                .unwrap()
                .insert(url.to_owned(), (body.into(), per_read));
            self
        }

        /// The time as this origin's reads have moved it.
        pub(crate) fn clock(&self) -> Clock {
            let (start, elapsed) = (self.start, Arc::clone(&self.elapsed_s));
            Arc::new(move || start + Duration::from_secs(elapsed.load(Ordering::SeqCst)))
        }

        pub(crate) fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }
    }

    struct SlowBody {
        data: Vec<u8>,
        pos: usize,
        per_read: Duration,
        elapsed_s: Arc<AtomicU64>,
    }

    impl Read for SlowBody {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.elapsed_s.fetch_add(self.per_read.as_secs(), Ordering::SeqCst);
            match (self.data.get(self.pos), buf.first_mut()) {
                (Some(b), Some(slot)) => {
                    *slot = *b;
                    self.pos += 1;
                    Ok(1)
                }
                _ => Ok(0),
            }
        }
    }

    impl RangeFetch for SlowOrigin {
        fn fetch(&self, url: &str, _offset: u64) -> Result<FetchResponse, String> {
            self.requests.lock().unwrap().push(url.to_owned());
            let Some((data, per_read)) = self.bodies.lock().unwrap().get(url).cloned() else {
                return Ok(FetchResponse {
                    status: 404,
                    content_range: None,
                    content_length: Some(0),
                    body: Box::new(std::io::empty()),
                });
            };
            Ok(FetchResponse {
                status: 200,
                content_range: None,
                // Not announced: the body is read to its end.
                content_length: None,
                body: Box::new(SlowBody {
                    data,
                    pos: 0,
                    per_read,
                    elapsed_s: Arc::clone(&self.elapsed_s),
                }),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::SlowOrigin;
    use super::*;

    const URL: &str = "https://app.example.invalid/web-manifest.json";
    const MINUTE: Duration = Duration::from_secs(60);

    #[test]
    fn a_body_over_the_cap_is_refused_without_reading_further() {
        let mut endless = std::io::repeat(b'x');
        assert_eq!(read_capped(&mut endless, 10), Err(FetchError::TooLarge(10)));
        assert_eq!(read_capped(&mut &b"0123456789"[..], 10).unwrap().len(), 10);
    }

    /// R-12 (S-7): a body that arrives a byte a minute is cut at the deadline, not read for hours.
    #[test]
    fn a_slow_body_is_stopped_at_the_deadline() {
        let origin = SlowOrigin::new();
        origin.serve(URL, vec![b'x'; 100], MINUTE);
        let deadline = Deadline::with_clock(10 * MINUTE, origin.clock());
        let get = HttpsGet::over(origin, deadline);
        match get.get(URL, 1 << 20) {
            Err(FetchError::Network(why)) => assert!(why.contains(DEADLINE_PASSED), "{why}"),
            other => panic!("{other:?}"),
        }
        // The same body, fast, is read whole.
        let origin = SlowOrigin::new();
        origin.serve(URL, vec![b'x'; 100], Duration::ZERO);
        let deadline = Deadline::with_clock(10 * MINUTE, origin.clock());
        assert_eq!(HttpsGet::over(origin, deadline).get(URL, 1 << 20).unwrap().len(), 100);
    }

    #[test]
    fn no_get_is_sent_after_the_deadline() {
        let origin = SlowOrigin::new();
        origin.serve(URL, b"{}".to_vec(), Duration::ZERO);
        let get = HttpsGet::over(origin.clone(), Deadline::with_clock(Duration::ZERO, origin.clock()));
        assert_eq!(
            get.get(URL, 1 << 20),
            Err(FetchError::Network(DEADLINE_PASSED.to_owned()))
        );
        assert!(origin.requests().is_empty(), "nothing was sent");
    }
}
