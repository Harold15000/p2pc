// SPDX-License-Identifier: Apache-2.0

//! The hard rule of H2 §5.4 for the invite listener, seen from the operating system: it never has an IP transport, so
//! binding it gives the process no UDP socket. Linux only, where a process's sockets can be listed
//! (`/proc/self/fd`, `/proc/self/net/udp`). It is the only test of this binary: another test's sockets would be
//! counted.
//!
//! Its relay is a TCP listener on loopback that never answers: the endpoint dials it, which shows that the endpoint is
//! up when its sockets are counted, and nothing leaves the machine.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket};
use std::sync::mpsc;
use std::time::Duration;

use iroh::{RelayMode, RelayUrl, SecretKey};
use p2pc_net::BindSpec;
use p2pc_proto::net::{IfAddr, SelectedAddr};

/// The longest a step may take: on loopback, milliseconds.
const STEP: Duration = Duration::from_secs(20);

/// The inodes of the UDP sockets this process holds: those of its file descriptors that the kernel's UDP tables
/// list.
fn udp_sockets() -> HashSet<u64> {
    let held: HashSet<u64> = std::fs::read_dir("/proc/self/fd")
        .expect("the process's file descriptors")
        .filter_map(|entry| {
            let target = std::fs::read_link(entry.ok()?.path()).ok()?;
            let inode = target.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?;
            inode.parse().ok()
        })
        .collect();
    let mut udp = HashSet::new();
    for table in ["/proc/self/net/udp", "/proc/self/net/udp6"] {
        // A table that is not there (no IPv6) lists nothing.
        let Ok(text) = std::fs::read_to_string(table) else {
            continue;
        };
        // Columns: sl, local_address, rem_address, st, tx_queue:rx_queue, tr:tm->when, retrnsmt, uid, timeout, inode.
        let inodes = text
            .lines()
            .skip(1)
            .filter_map(|line| line.split_whitespace().nth(9)?.parse::<u64>().ok());
        udp.extend(inodes.filter(|inode| held.contains(inode)));
    }
    udp
}

/// A "relay" on loopback: it accepts TCP connections and never answers.
struct BlackHole {
    url: RelayUrl,
    accepted: mpsc::Receiver<()>,
}

impl BlackHole {
    fn start() -> Self {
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

    fn dialled(&self) {
        self.accepted.recv_timeout(STEP).expect("the endpoint dials its relay");
    }
}

#[test]
fn binding_the_invite_listener_gives_the_process_no_udp_socket() {
    // The count sees a UDP socket of this process.
    let baseline = udp_sockets();
    let control = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a loopback UDP socket");
    assert_eq!(udp_sockets().len(), baseline.len() + 1, "the count sees a UDP socket");
    drop(control);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime");
    let before = udp_sockets();
    let relay = BlackHole::start();
    let listener = runtime
        .block_on(p2pc_desktop::invite::listener::bind(
            SecretKey::generate(),
            vec![relay.url.clone()],
        ))
        .expect("the invite listener is bound");
    relay.dialled();
    assert_eq!(
        udp_sockets(),
        before,
        "the invite listener gave the process no UDP socket"
    );
    assert_eq!(listener.addr().ip_addrs().count(), 0, "it reports no direct address");
    assert!(listener.bound_sockets().is_empty(), "it is bound to no IP socket");

    // The same count sees an iroh endpoint that has an IP transport.
    let spec = BindSpec {
        relay_mode: RelayMode::Disabled,
        addrs: vec![SelectedAddr::new(IfAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8), "lo")],
        port: 0,
        alpns: Vec::new(),
        limits: None,
    };
    let direct = runtime
        .block_on(p2pc_net::bind_endpoint(SecretKey::generate(), &spec))
        .expect("an endpoint on loopback");
    assert!(
        udp_sockets().len() > before.len(),
        "the count sees an endpoint with an IP transport"
    );

    runtime.block_on(async {
        let _ = tokio::time::timeout(STEP, listener.close()).await;
        let _ = tokio::time::timeout(STEP, direct.close()).await;
    });
}
