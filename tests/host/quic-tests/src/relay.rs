// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `rpcquic` between two `rpcsrv` stand-ins: each UDP socket writes to its relay and reads what the peer sent.
//! Every socket is bound once and held, so no port is free between choosing and using it; the tests wait for the
//! connection to come up and for the frames, and `CEILING` only bounds a failure.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use azos_quic::relay::{self, Relay};
use azos_quic::{Identity, Role, Settings};

const LO: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const CEILING: Duration = Duration::from_secs(120);
const RESEND: Duration = Duration::from_millis(300);

fn bound() -> UdpSocket {
    UdpSocket::bind(SocketAddr::new(LO, 0)).unwrap()
}

fn udp() -> UdpSocket {
    let s = bound();
    s.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
    s
}

type Frames = BTreeSet<Vec<u8>>;

struct Node {
    rpcsrv: UdpSocket,
    relay_at: SocketAddr,
    up: Receiver<()>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<std::io::Result<()>>>,
}

impl Node {
    fn start(role: Role, quic: UdpSocket) -> Node {
        let rpcsrv = udp();
        let local = udp();
        let relay_at = local.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let r = Relay {
            local,
            rpcsrv: rpcsrv.local_addr().unwrap(),
            quic,
            role,
            // An idle timeout a loaded host cannot starve: a connection that drops mid-test only slows `deliver` down.
            settings: Settings { idle_timeout: Duration::from_secs(10), redial: Duration::from_millis(100), queue: 64, streams: 64 },
        };
        let (tx, up) = mpsc::channel();
        let flag = stop.clone();
        let thread = Some(std::thread::spawn(move || {
            relay::run(r, &flag, |line| {
                if line == "connection up" {
                    let _ = tx.send(());
                }
            })
        }));
        Node { rpcsrv, relay_at, up, stop, thread }
    }

    fn wait_up(&self) {
        self.up.recv_timeout(CEILING).expect("the QUIC connection never came up");
    }

    /// Adds what arrives to `got` until it holds `want` or `pace` has passed.
    fn read_into(&self, got: &mut Frames, want: &Frames, pace: Duration) {
        let end = Instant::now() + pace;
        let mut buf = [0u8; 2048];
        while !want.is_subset(got) && Instant::now() < end {
            if let Ok((len, from)) = self.rpcsrv.recv_from(&mut buf) {
                // Loopback ports are the whole host's: another test's datagram may land here, and counts for nothing.
                if from == self.relay_at {
                    got.insert(buf[..len].to_vec());
                }
            }
        }
    }

    fn stop(&mut self) -> std::io::Result<()> {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap()
    }
}

/// Both relays up: the listener holds its QUIC socket from before the dialer learns its address.
fn pair() -> (Node, Node) {
    let qb = bound();
    let remote = qb.local_addr().unwrap();
    let b = Node::start(Role::Listen { peer: LO, identity: Identity::generate().unwrap() }, qb);
    let a = Node::start(Role::Dial { remote }, bound());
    a.wait_up();
    b.wait_up();
    (a, b)
}

/// Resends what has not arrived until the far stand-in has every frame (a frame the engine refused is a lost datagram), and
/// answers all it got, so a frame nobody sent shows.
fn deliver(from: &Node, to: &Node, frames: &Frames) -> Frames {
    let end = Instant::now() + CEILING;
    let mut got = Frames::new();
    while !frames.is_subset(&got) {
        assert!(Instant::now() < end, "frames still missing: {} of {}", frames.difference(&got).count(), frames.len());
        for f in frames.difference(&got) {
            from.rpcsrv.send_to(f, from.relay_at).unwrap();
        }
        to.read_into(&mut got, frames, RESEND);
    }
    got
}

fn one(frame: &[u8]) -> Frames {
    [frame.to_vec()].into()
}

#[test]
fn frames_cross_the_relays_both_ways() {
    let (mut a, mut b) = pair();
    let up: Frames = (0..20u8).map(|i| vec![i; 1 + i as usize * 59]).collect();
    let down: Frames = (0..20u8).map(|i| vec![0x80 | i; 1200 - i as usize]).collect();
    assert_eq!(deliver(&a, &b, &up), up);
    assert_eq!(deliver(&b, &a, &down), down);
    a.stop().unwrap();
    b.stop().unwrap();
}

/// A relay that took frames from anyone on the loopback would be a way into the connection for every other program on the
/// node. The stranger's datagrams reach the relay's socket before two frames of `rpcsrv` that follow them, so once those have
/// crossed, a relayed stranger frame would have crossed too. Mutant: `canary-relay-anyone`.
#[test]
fn a_datagram_from_a_socket_that_is_not_rpcsrv_is_not_relayed() {
    let (mut a, mut b) = pair();
    assert_eq!(deliver(&a, &b, &one(b"probe")), one(b"probe"), "positive control: the connection relays");
    let stranger = udp();
    for _ in 0..5 {
        stranger.send_to(b"from a stranger", a.relay_at).unwrap();
    }
    for marker in [&b"after the stranger"[..], b"after the stranger, again"] {
        assert_eq!(deliver(&a, &b, &one(marker)), one(marker), "a stranger's datagram crossed the relay");
    }
    a.stop().unwrap();
    b.stop().unwrap();
}

/// The address `rpcsrv` and the relay name each other by is this host's, toward the peer; loopback is never assumed.
#[test]
fn own_ip_is_the_address_toward_the_peer() {
    assert_eq!(relay::own_ip(SocketAddr::new(LO, 9)).unwrap(), LO);
}
