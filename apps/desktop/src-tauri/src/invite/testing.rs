// SPDX-License-Identifier: Apache-2.0

//! What the tests of this module share: a runtime, and a "relay" on loopback that never answers.

use std::net::{Ipv4Addr, TcpListener};
use std::sync::mpsc;
use std::time::Duration;

use iroh::RelayUrl;

/// The longest one step may take: on loopback a dial and an exchange take milliseconds.
pub(crate) const STEP: Duration = Duration::from_secs(20);

pub(crate) fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime")
}

/// A "relay" on loopback: it accepts TCP connections and never answers. An endpoint bound with it dials it, which
/// shows that the endpoint is up, and nothing leaves the machine.
pub(crate) struct BlackHole {
    pub(crate) url: RelayUrl,
    accepted: mpsc::Receiver<()>,
}

impl BlackHole {
    pub(crate) fn start() -> Self {
        let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a loopback TCP listener");
        let url = format!("http://{}/", socket.local_addr().expect("its address"))
            .parse()
            .expect("a relay URL");
        let (accepted_tx, accepted) = mpsc::channel();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = socket.accept() {
                let _ = accepted_tx.send(());
                // Held, unanswered, until the endpoint lets go of it.
                let _ = std::io::copy(&mut stream, &mut std::io::sink());
            }
        });
        Self { url, accepted }
    }

    pub(crate) fn dialled(&self) {
        self.accepted.recv_timeout(STEP).expect("the endpoint dials its relay");
    }
}
