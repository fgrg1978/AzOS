// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One session's sealed channel, and the Noise IK handshake that opens it.
//!
//! The dialer sends its static key encrypted to the answerer's pinned `noise_pk`;
//! the answerer accepts only the key its topology pins for the stated node id.
//! The prologue mixes both node ids, the dialer's epoch and its nonce into the
//! transcript, so an edited header fails the handshake. The transport takes the
//! nonce from the header's `ctr` and refuses a counter it has seen, or that fell
//! out of a 64-packet window, before it decrypts.

use azos_crypto::chachapoly::TAG_LEN;
use azos_crypto::ct::{ct_eq, secure_zero};
use azos_crypto::hkdf::hmac_sha256;
use azos_crypto::noise::{CipherState, HandshakeState, Pattern, Transport, DH_LEN};
use azos_crypto::x25519::x25519_pubkey;

use crate::wire::{put_header, Header, HEADER_BYTES, TAG_BYTES};
use crate::NodeId;

const _: () = assert!(TAG_LEN == TAG_BYTES);

/// Fewest bytes of a Noise IK first message. A shorter Hello cannot be one, and costs no key agreement to say so.
pub const HELLO_MIN: usize = DH_LEN + DH_LEN + TAG_LEN + TAG_LEN;

/// Bytes of a Noise IK answer around its payload: the ephemeral key and the tag.
pub const ACK_OVERHEAD: usize = DH_LEN + TAG_LEN;

/// Public half of a static key: the topology's `noise_pk` for the node.
pub fn static_public_key(sk: &[u8; DH_LEN]) -> [u8; DH_LEN] {
    x25519_pubkey(sk)
}

/// Prologue: protocol, both node ids, the dialer's epoch and nonce. Built from the Hello header, so a header changed in flight fails the handshake.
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

/// Dialer's first message. A pure function of its inputs, so the same call rebuilds the state when the answer arrives.
pub fn dial(
    sk: &[u8; DH_LEN],
    answerer_pk: &[u8; DH_LEN],
    prologue: &[u8],
    eph: &[u8; DH_LEN],
    payload: &[u8],
    out: &mut [u8],
) -> Option<(HandshakeState, usize)> {
    let mut hs = HandshakeState::initiator(Pattern::Ik, sk, Some(answerer_pk), prologue).ok()?;
    let n = hs.write_message(eph, payload, out).ok()?;
    Some((hs, n))
}

/// Read the first message, require static key `dialer_pk`, write the answer and split.
/// Returns the channel and the lengths of `ack` and of the dialer's `payload`; `None` if the message or the key is wrong.
pub fn answer(
    sk: &[u8; DH_LEN],
    dialer_pk: &[u8; DH_LEN],
    prologue: &[u8],
    hello: &[u8],
    eph: &[u8; DH_LEN],
    reply: &[u8],
    ack: &mut [u8],
    payload: &mut [u8; 64],
) -> Option<(Channel, usize, usize)> {
    let mut hs = HandshakeState::responder(Pattern::Ik, sk, prologue).ok()?;
    let n = hs.read_message(hello, payload).ok()?;
    // IK proves the dialer holds *a* key; the topology says which one it must be.
    if !hs.remote_static().is_some_and(|rs| ct_eq(rs, dialer_pk)) {
        return None;
    }
    let len = hs.write_message(eph, reply, ack).ok()?;
    let t = hs.finish().ok()?;
    ct_eq(&t.remote_static, dialer_pk).then(|| (Channel::from_transport(t), len, n))
}

/// Open the answer. The dialer reads it.
pub fn finish_dial(
    mut hs: HandshakeState,
    answerer_pk: &[u8; DH_LEN],
    ack: &[u8],
    payload: &mut [u8; 64],
) -> Option<(Channel, usize)> {
    let n = hs.read_message(ack, payload).ok()?;
    let t = hs.finish().ok()?;
    ct_eq(&t.remote_static, answerer_pk).then(|| (Channel::from_transport(t), n))
}

/// Packet counters seen: the highest, and the 64 below it.
#[derive(Clone, Copy)]
pub struct Window {
    /// Whether any packet has been accepted (counter 0 is valid).
    any: bool,
    high: u64,
    /// Bit `i` set: counter `high - i` was seen.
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

/// Both directions of a session. All zeros until a handshake fills it, so a `static` costs no image bytes.
pub struct Channel {
    send: CipherState,
    recv: CipherState,
    win: Window,
    /// MAC key for warrant chains (`wire::Token`), from the handshake, never on the wire.
    /// No rekey here: a later one must derive a new `mac` from the new chaining material in the same step.
    mac: [u8; 32],
}

impl Channel {
    /// No keys: [`Channel::seal`] and [`Channel::open`] refuse.
    pub const fn idle() -> Channel {
        Channel { send: CipherState::empty(), recv: CipherState::empty(), win: Window::new(), mac: [0; 32] }
    }

    fn from_transport(mut t: Transport) -> Channel {
        let mut exporter = t.take_exporter();
        let mac = hmac_sha256(&exporter, &[b"azos-rpc session mac key v1"]);
        secure_zero(&mut exporter);
        // `Transport` wipes its exporter on drop, so the cipher states are swapped out rather than moved.
        let send = core::mem::replace(&mut t.send, CipherState::empty());
        let recv = core::mem::replace(&mut t.recv, CipherState::empty());
        Channel { send, recv, win: Window::new(), mac }
    }

    /// Seal `plain` under header `h` (`ctr` is set here) into `out`. The frame's length, or `None` if `out` is short or the keys are spent.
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

    /// Open sealed `frame` into `out`: the body length, or `None` for a seen counter, a bad tag, or a short buffer. The counter is recorded only when the frame authenticates.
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

    /// The session's MAC key; `None` while the channel has no keys.
    pub fn mac_key(&self) -> Option<&[u8; 32]> {
        self.send.has_key().then_some(&self.mac)
    }

    /// Forget the keys.
    pub fn clear(&mut self) {
        *self = Channel::idle();
    }
}

impl Drop for Channel {
    /// Cipher states wipe themselves; the MAC key is wiped here.
    fn drop(&mut self) {
        secure_zero(&mut self.mac);
    }
}

/// Zero a copy of a secret.
pub fn wipe(k: &mut [u8; 32]) {
    secure_zero(k);
}
