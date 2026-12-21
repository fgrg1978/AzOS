// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Internal service streams use fixed, empty-payload IK messages, then ordered
//! records with a two-byte big-endian ciphertext length (also the AEAD associated data).

use azos_crypto::chachapoly::TAG_LEN;
use azos_crypto::ct::secure_zero;
use azos_crypto::noise::{HandshakeState, Pattern, StaticDh, Transport};

#[cfg(feature = "peer-socket")]
pub mod socket;

pub const BLOCK: usize = 1024;
/// First wait between redials, ms; also the pause after a session ends.
pub const REDIAL_MIN_MS: u64 = 250;
/// Longest wait between redials, ms.
pub const REDIAL_MAX_MS: u64 = 5_000;
/// Pause after an idle read, ms.
pub const IDLE_MS: u64 = 1;
pub const MCP: &[u8] = b"azos-mcp/1";
pub const ZENOH: &[u8] = b"azos-zenoh/1";

pub trait Io {
    fn write_all(&mut self, data: &[u8]) -> Option<()>;
    fn read_exact(&mut self, data: &mut [u8]) -> Option<()>;
    /// Nonblocking. Zero indicates an idle stream.
    fn read(&mut self, data: &mut [u8]) -> Option<usize>;
}

/// A dotted quad with exactly four parts.
pub fn ipv4(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut it = s.split('.');
    for o in out.iter_mut() {
        *o = it.next().filter(|p| p.bytes().all(|b| b.is_ascii_digit()))?.parse().ok()?;
    }
    it.next().is_none().then_some(out)
}

/// Dials with exponential backoff and runs `session` on every link, forever. The link is closed before the pause that follows its session.
pub fn redial<L>(
    mut dial: impl FnMut() -> Option<L>,
    mut sleep: impl FnMut(u64),
    mut session: impl FnMut(&mut L),
) -> ! {
    let mut wait = REDIAL_MIN_MS;
    loop {
        let Some(mut link) = dial() else {
            sleep(wait);
            wait = (wait * 2).min(REDIAL_MAX_MS);
            continue;
        };
        wait = REDIAL_MIN_MS;
        session(&mut link);
        drop(link);
        sleep(wait);
    }
}

/// Where a daemon puts its framed reply bytes; false means the link is lost.
pub trait Link {
    fn send(&mut self, bytes: &[u8]) -> bool;
}

impl<I: Io> Link for Stream<I> {
    fn send(&mut self, bytes: &[u8]) -> bool {
        Stream::send(self, bytes).is_some()
    }
}

pub struct Stream<I> {
    io: I,
    keys: Option<Transport>,
}

impl<I: Io> Stream<I> {
    pub fn connect(
        mut io: I,
        local: impl StaticDh,
        pin: &[u8; 32],
        service: &[u8],
        eph: &mut [u8; 32],
    ) -> Option<Self> {
        let mut hello = [0; 96];
        let first = HandshakeState::initiator_with(Pattern::Ik, local, Some(pin), service)
            .ok()
            .and_then(|mut hs| (hs.write_message(eph, &[], &mut hello).ok()? == hello.len()).then_some(hs));
        secure_zero(eph);
        let mut hs = first?;
        // Host-suite mutation of the actual dial boundary.
        #[cfg(all(feature = "mcpd-plain-canary", not(feature = "peer-socket")))]
        if service == MCP {
            return Some(Self { io, keys: None });
        }
        io.write_all(&hello)?;
        let mut answer = [0; 48];
        io.read_exact(&mut answer)?;
        hs.read_message(&answer, &mut []).ok()?;
        Some(Self { io, keys: Some(hs.finish().ok()?) })
    }

    pub fn send(&mut self, data: &[u8]) -> Option<()> {
        #[cfg(all(feature = "mcpd-plain-canary", not(feature = "peer-socket")))]
        if self.keys.is_none() {
            return self.io.write_all(data);
        }
        // Reinstall the keys only after the whole write. A partial write loses framing.
        let mut keys = self.keys.take()?;
        let mut frame = [0; 2 + BLOCK + TAG_LEN];
        for chunk in data.chunks(BLOCK) {
            let end = 2 + chunk.len();
            let header = ((chunk.len() + TAG_LEN) as u16).to_be_bytes();
            frame[..2].copy_from_slice(&header);
            frame[2..end].copy_from_slice(chunk);
            let tag = keys.send.encrypt(&header, &mut frame[2..end]).ok()?;
            frame[end..end + TAG_LEN].copy_from_slice(&tag);
            self.io.write_all(&frame[..end + TAG_LEN])?;
        }
        self.keys = Some(keys);
        Some(())
    }

    pub fn recv(&mut self, plain: &mut [u8; BLOCK]) -> Option<usize> {
        #[cfg(all(feature = "mcpd-plain-canary", not(feature = "peer-socket")))]
        if self.keys.is_none() {
            return self.io.read(plain);
        }
        let mut keys = self.keys.take()?;
        let mut header = [0; 2];
        let got = self.io.read(&mut header)?;
        let mut len = 0;
        if got > 0 {
            self.io.read_exact(header.get_mut(got..)?)?;
            len = usize::from(u16::from_be_bytes(header)).checked_sub(TAG_LEN)?;
            if len == 0 {
                return None;
            }
            let body = plain.get_mut(..len)?;
            self.io.read_exact(body)?;
            let mut tag = [0; TAG_LEN];
            self.io.read_exact(&mut tag)?;
            keys.recv.decrypt(&header, body, &tag).ok()?;
        }
        self.keys = Some(keys);
        Some(len)
    }

    /// Feeds every record to `on` (an empty slice on an idle read) until the link fails or `on` returns false.
    pub fn pump(&mut self, mut sleep: impl FnMut(u64), mut on: impl FnMut(&mut Self, &[u8]) -> bool) {
        let mut buf = [0u8; BLOCK];
        loop {
            let Some(n) = self.recv(&mut buf) else { return };
            if !on(self, &buf[..n]) {
                return;
            }
            if n == 0 {
                sleep(IDLE_MS);
            }
        }
    }
}
