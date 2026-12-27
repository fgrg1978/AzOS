// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Frames are sealed by the RPC session (Noise IK, keys the topology pins) before they reach the relay, so it can drop, delay, or repeat one and cannot read or forge it.
//! When the QUIC connection is lost the relay cannot tell `rpcsrv` (a datagram that is not a frame is dropped by the engine), so the engine's own probes break the session. Telling the engine at once would take the QUIC stack into `rpcsrv`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::pump::{Event, Pump, Role, Settings, FRAME_MAX};

pub struct Relay {
    /// The socket `rpcsrv` sends its frames to (bound on this host's own address).
    pub local: UdpSocket,
    /// The only address frames are accepted from and handed to: `rpcsrv`'s socket.
    pub rpcsrv: SocketAddr,
    /// The socket of the QUIC endpoint toward the peer.
    pub quic: UdpSocket,
    pub role: Role,
    pub settings: Settings,
}

/// This host's address on the way to `toward`; unspecified (`0.0.0.0`) while the stack has none yet (no lease).
/// A UDP socket connected to `toward` names it without sending anything. `rpcsrv` and the relay address each other at this address.
pub fn own_ip(toward: SocketAddr) -> io::Result<IpAddr> {
    let probe = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))?;
    probe.connect(toward)?;
    Ok(probe.local_addr()?.ip())
}

pub fn run(relay: Relay, stop: &AtomicBool, mut log: impl FnMut(&str)) -> io::Result<()> {
    let Relay { local, rpcsrv, quic, role, settings } = relay;
    let (mut pump, sender) = Pump::on(quic, role, settings)?;
    log(&format!("QUIC endpoint at {}", pump.local_addr()?));
    local.set_read_timeout(Some(Duration::from_millis(50)))?;
    let local = &local;
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut buf = [0u8; FRAME_MAX + 1];
            while !stop.load(Ordering::Relaxed) {
                if let Ok((n, from)) = local.recv_from(&mut buf) {
                    if (from == rpcsrv || cfg!(feature = "canary-relay-anyone")) && n <= FRAME_MAX {
                        // A refused frame is a lost datagram, which the engine resends.
                        let _ = sender.send(&buf[..n]);
                    }
                }
            }
        });
        let mut result = Ok(());
        while !stop.load(Ordering::Relaxed) {
            if let Err(e) = pump.drive(Duration::from_millis(1)) {
                result = Err(e);
                break;
            }
            while let Some(ev) = pump.pop() {
                match ev {
                    Event::Frame(f) => {
                        let _ = local.send_to(&f, rpcsrv);
                    }
                    Event::Up => log("connection up"),
                    Event::Down => log("connection lost"),
                }
            }
        }
        // Stop the reader too, whatever ended the loop.
        stop.store(true, Ordering::Relaxed);
        pump.close();
        result
    })
}
