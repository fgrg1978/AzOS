// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The socket stays owned by the handshake until both parties have authenticated.

use super::{redial, Io, Stream};
use crate::keys::{dh_words, NodeDh};
use azos_libsys as sys;
use sys::dev::LinkKeyCall;

pub struct Peer {
    link: u32,
    entropy: u32,
    pin: [u8; 32],
}

impl Peer {
    pub fn from_topology(node: u32) -> Result<Self, &'static str> {
        let link = sys::dev::lookup(sys::dev::key::LINK_KEY, 0).ok_or("linkkey unavailable")?;
        let words =
            sys::dev::value(sys::dev::LinkKeyClient::new(sys::dev::Ep(link)).peer_pk(node)).map_err(|code| {
                if code == sys::dev::outcome::NO_RESOURCE {
                    "signed peer pin unavailable"
                } else {
                    "peer pin lookup refused"
                }
            })?;
        let pin = core::array::from_fn(|i| words[i / 8].to_le_bytes()[i % 8]);
        let entropy = sys::dev::lookup(sys::dev::key::ENTROPY, 0).ok_or("entropy unavailable")?;
        Ok(Self { link, entropy, pin })
    }

    pub fn dial(&self, ip: [u8; 4], port: u16, service: &[u8]) -> Option<Stream<Socket>> {
        let sock = Socket(u32::try_from(sys::socket_typed(sys::SocketKind::TCP4, None)).ok()?);
        if sys::connect_typed(sock.0, &sys::SockAddr::v4(ip, port), sys::NO_DEADLINE) < 0 {
            return None;
        }
        // This image's own key: a compromised daemon holds no Diffie-Hellman with the board's link key.
        let local = NodeDh::acquire(|peer: &[u8; 32]| {
            dh_words(peer, |w| sys::dev::value(sys::dev::LinkKeyClient::new(sys::dev::Ep(self.link)).node_dh(w)))
        })
        .ok()?;
        let mut eph = [0; 32];
        sys::dev::entropy_read(self.entropy, &mut eph).ok()?;
        Stream::connect(sock, local, &self.pin, service, &mut eph)
    }

    /// Dials with exponential backoff and runs `session` on every link, forever.
    pub fn serve(&self, ip: [u8; 4], port: u16, service: &[u8], session: impl FnMut(&mut Stream<Socket>)) -> ! {
        redial(|| self.dial(ip, port, service), sys::sleep, session)
    }
}

pub struct Socket(u32);

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = sys::close_typed(self.0);
    }
}

fn transfer(len: usize, mut step: impl FnMut(usize) -> isize) -> Option<()> {
    let mut at = 0;
    let mut waits = 0;
    while at < len {
        let n = usize::try_from(step(at)).ok()?;
        if n == 0 {
            if waits == 200 {
                return None;
            }
            sys::sleep(1);
            waits += 1;
        } else {
            waits = 0;
        }
        at += n;
    }
    Some(())
}

impl Io for Socket {
    fn write_all(&mut self, data: &[u8]) -> Option<()> {
        transfer(data.len(), |at| sys::send_typed(self.0, &data[at..]))
    }
    fn read_exact(&mut self, data: &mut [u8]) -> Option<()> {
        transfer(data.len(), |at| sys::recv_typed(self.0, &mut data[at..]))
    }
    fn read(&mut self, data: &mut [u8]) -> Option<usize> {
        usize::try_from(sys::recv_typed(self.0, data)).ok()
    }
}
