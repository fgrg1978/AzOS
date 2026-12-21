// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Noise IK session setup and replay-protected sealed transport.

use azos_crypto::chachapoly::TAG_LEN;
use azos_crypto::ct::{ct_eq, secure_zero};
use azos_crypto::hkdf::hmac_sha256;
use azos_crypto::noise::{CipherState, HandshakeState, Pattern, StaticDh, Transport, DH_LEN};
use azos_crypto::x25519::x25519_pubkey;

use crate::wire::{put_header, Header, HEADER_BYTES, TAG_BYTES};
use crate::NodeId;

const _: () = assert!(TAG_LEN == TAG_BYTES);

/// Smallest Noise IK first message.
pub const HELLO_MIN: usize = DH_LEN + DH_LEN + TAG_LEN + TAG_LEN;

/// Overhead on a Noise IK answer: the ephemeral key and its tag.
pub const ACK_OVERHEAD: usize = DH_LEN + TAG_LEN;

/// Public half of a static key. This is the topology's `noise_pk` for the node.
pub fn static_public_key(sk: &[u8; DH_LEN]) -> [u8; DH_LEN] {
    x25519_pubkey(sk)
}

/// Bind both node ids, the dialer's epoch, and the nonce into the handshake.
pub fn prologue(dialer: NodeId, answerer: NodeId, epoch: u32, nonce: u64) -> [u8; 30] {
    let mut p = [0u8; 30];
    p[..10].copy_from_slice(b"azos-rpc/2");
    p[10..14].copy_from_slice(&dialer.to_le_bytes());
    p[14..18].copy_from_slice(&answerer.to_le_bytes());
    let epoch = if cfg!(feature = "rpc-epoch-bit-canary") { epoch & !crate::EPOCH_ORDERED } else { epoch };
    p[18..22].copy_from_slice(&epoch.to_le_bytes());
    p[22..30].copy_from_slice(&nonce.to_le_bytes());
    p
}

/// Dialer's first message, and the handshake state that goes with it.
/// Pure in its inputs, so the same call rebuilds that state when the answer arrives.
pub fn dial<S: StaticDh>(
    s: S,
    answerer_pk: &[u8; DH_LEN],
    prologue: &[u8],
    eph: &[u8; DH_LEN],
    payload: &[u8],
    out: &mut [u8],
) -> Option<(HandshakeState<S>, usize)> {
    let mut hs = HandshakeState::initiator_with(Pattern::Ik, s, Some(answerer_pk), prologue).ok()?;
    let n = hs.write_message(eph, payload, out).ok()?;
    Some((hs, n))
}

/// Read the first message, require static key `dialer_pk`, write the answer, and split.
/// `None` when the message is bad or the key is not `dialer_pk`.
pub fn answer<S: StaticDh>(
    s: S,
    dialer_pk: &[u8; DH_LEN],
    prologue: &[u8],
    hello: &[u8],
    eph: &[u8; DH_LEN],
    reply: &[u8],
    ack: &mut [u8],
    payload: &mut [u8; 64],
) -> Option<(Channel, usize, usize)> {
    let mut hs = HandshakeState::responder_with(Pattern::Ik, s, prologue).ok()?;
    let n = hs.read_message(hello, payload).ok()?;
    // IK shows the dialer holds some static key. The topology says which one it has to be.
    if !hs.remote_static().is_some_and(|rs| ct_eq(rs, dialer_pk)) {
        return None;
    }
    let len = hs.write_message(eph, reply, ack).ok()?;
    let t = hs.finish().ok()?;
    ct_eq(&t.remote_static, dialer_pk).then(|| (Channel::from_transport(t), len, n))
}

/// Open the answer. The dialer is the one that reads it.
pub fn finish_dial<S: StaticDh>(
    mut hs: HandshakeState<S>,
    answerer_pk: &[u8; DH_LEN],
    ack: &[u8],
    payload: &mut [u8; 64],
) -> Option<(Channel, usize)> {
    let n = hs.read_message(ack, payload).ok()?;
    let t = hs.finish().ok()?;
    ct_eq(&t.remote_static, answerer_pk).then(|| (Channel::from_transport(t), n))
}

/// Replay window over the highest counter and the 63 counters before it.
#[derive(Clone, Copy)]
pub struct Window {
    /// A packet has been accepted. Counter 0 is a real counter, so it cannot double as "empty".
    any: bool,
    high: u64,
    /// Bit `i` set means counter `high - i` was already seen.
    seen: u64,
}

impl Window {
    const fn new() -> Window {
        Window { any: false, high: 0, seen: 0 }
    }

    fn fresh(&self, ctr: u64) -> bool {
        if !self.any || ctr > self.high {
            return true;
        }
        let d = self.high - ctr;
        d < 64 && self.seen & (1 << d) == 0
    }

    fn accept(&mut self, ctr: u64) {
        if !self.any {
            *self = Window { any: true, high: ctr, seen: 1 };
        } else if ctr > self.high {
            let shift = ctr - self.high;
            self.seen = if shift >= 64 { 0 } else { self.seen << shift };
            self.seen |= 1;
            self.high = ctr;
        } else {
            self.seen |= 1 << (self.high - ctr);
        }
    }
}

/// Both directions of one session. Stays all zeros until a handshake fills it,
/// so a `static` channel adds no bytes to the image.
pub struct Channel {
    send: CipherState,
    recv: CipherState,
    win: Window,
    /// MAC key for warrant chains (`wire::Token`). Taken from the handshake. Never sent.
    /// No rekey here. A later rekey has to derive a new `mac` from the new chaining key in that same step.
    mac: [u8; 32],
}

impl Channel {
    /// No keys yet. [`Channel::seal`] and [`Channel::open`] both refuse.
    pub const fn idle() -> Channel {
        Channel { send: CipherState::empty(), recv: CipherState::empty(), win: Window::new(), mac: [0; 32] }
    }

    fn from_transport(mut t: Transport) -> Channel {
        let mut exporter = t.take_exporter();
        let mac = hmac_sha256(&exporter, &[b"azos-rpc session mac key v1"]);
        secure_zero(&mut exporter);
        // `Transport` wipes its exporter on drop. The cipher states are swapped out so that drop still runs.
        let send = core::mem::replace(&mut t.send, CipherState::empty());
        let recv = core::mem::replace(&mut t.recv, CipherState::empty());
        Channel { send, recv, win: Window::new(), mac }
    }

    /// Seal `plain` under header `h` into `out`. `h.ctr` is filled in here.
    /// Frame length, or `None` if `out` is short or the keys are spent.
    pub fn seal(&mut self, h: &mut Header, plain: &[u8], out: &mut [u8]) -> Option<usize> {
        let n = HEADER_BYTES + plain.len();
        if out.len() < n + TAG_BYTES {
            return None;
        }
        h.ctr = self.send.nonce();
        put_header(h, out);
        let (head, body) = out.split_at_mut(HEADER_BYTES);
        body[..plain.len()].copy_from_slice(plain);
        let tag = self.send.encrypt(head, &mut body[..plain.len()]).ok()?;
        body[plain.len()..plain.len() + TAG_BYTES].copy_from_slice(&tag);
        Some(n + TAG_BYTES)
    }

    /// Open sealed `frame` into `out`. Body length, or `None` for a repeated counter, a bad tag, or a short buffer.
    /// The counter is recorded only after the tag checks.
    pub fn open(&mut self, h: &Header, frame: &[u8], out: &mut [u8]) -> Option<usize> {
        let sealed = frame.get(HEADER_BYTES..)?;
        let n = sealed.len().checked_sub(TAG_BYTES)?;
        if out.len() < n || !self.win.fresh(h.ctr) {
            return None;
        }
        out[..n].copy_from_slice(&sealed[..n]);
        let mut tag = [0u8; TAG_BYTES];
        tag.copy_from_slice(&sealed[n..]);
        self.recv.set_nonce(h.ctr);
        self.recv.decrypt(&frame[..HEADER_BYTES], &mut out[..n], &tag).ok()?;
        self.win.accept(h.ctr);
        Some(n)
    }

    /// Session MAC key. `None` until the channel has keys.
    pub fn mac_key(&self) -> Option<&[u8; 32]> {
        self.send.has_key().then_some(&self.mac)
    }

    /// Drop the keys and the replay window.
    pub fn clear(&mut self) {
        *self = Channel::idle();
    }
}

impl Drop for Channel {
    /// Cipher states wipe themselves. The MAC key is wiped here.
    fn drop(&mut self) {
        secure_zero(&mut self.mac);
    }
}

/// Zero a secret the caller still holds.
pub fn wipe(k: &mut [u8; 32]) {
    secure_zero(k);
}
