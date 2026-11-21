// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! IDL messages in frames. A [`MsgDesc`] crosses as it is, except a deadline and
//! a capability `expiry_ns` (time remaining; the receiver anchors both on its own
//! clock, and 0 means none) and a MemObj, whose pages follow the entry and are
//! re-minted. The sender's object is consumed. Any other capability is refused.
//! The sender's handle names the entry and opens nothing remotely.
//!
//! Sealed frames authenticate the header and encrypt the fragment (16-byte tag).
//! `ctr` is the Noise nonce; [`crate::chan`] refuses a replay. Hello, HelloAck
//! and CookieReply are unsealed, ending in mac1/mac2 or the ack mac
//! ([`crate::cookie`]), zeros when the sender makes none.
//!
//! ```text
//! frame = header (48) + body fragment + tag (16)
//! body  = n_words u8, n_caps u8, reserved u16 (0)
//!         words: n_words * u64
//!         caps:  n_caps * 16 (handle u32, mode u8, pad u8, rights u16, expiry u64)
//!         data:  per cap, len u32 then len bytes
//! ```
//!
//! Little-endian. A body larger than [`FRAG_BODY`] is fragmented; one lost fragment loses the message.

use azos_abi::ipc_msg::{CapDesc, MsgDesc, MSG_CAPS_MAX, MSG_VERSION, MSG_WORDS_MAX};
use azos_crypto::ct::ct_eq;
use azos_crypto::hkdf::hmac_sha256;

/// The first two bytes of a frame ("RZ").
pub const MAGIC: u16 = 0x5A52;
/// The format's major, the version byte of every frame.
pub const VERSION: u8 = 1;
/// Minor of the format. A frame carries the major only; a reader skips what it does not know.
pub const VERSION_MINOR: u8 = 1;
/// Largest frame, header included: one UDP datagram inside an Ethernet frame, with room to spare.
pub const FRAME_MAX: usize = 1200;
/// Bytes of the frame header.
pub const HEADER_BYTES: usize = 48;
/// Bytes of the tag that ends a sealed fragment (the ChaCha20-Poly1305 tag).
pub const TAG_BYTES: usize = 16;
/// Bytes of message body in a full fragment.
pub const FRAG_BODY: usize = FRAME_MAX - HEADER_BYTES - TAG_BYTES;
/// Largest body of a Hello (Noise message, mac1, mac2), a HelloAck or a CookieReply.
pub const HELLO_MAX: usize = 176;
/// Bytes of mac1, after a Hello's Noise message.
pub const MAC1_BYTES: usize = 16;
/// Bytes of mac2, the last of a Hello's body.
pub const MAC2_BYTES: usize = 16;
/// Bytes of the ack mac, the last of a HelloAck's body.
pub const ACK_MAC_BYTES: usize = 16;
/// Largest message body: a descriptor and 16 KiB of MemObj.
pub const MSG_CAP: usize = 16 * 1024 + 1024;
/// Fragments of the largest message.
pub const FRAGS_MAX: usize = MSG_CAP.div_ceil(FRAG_BODY);
const _: () = assert!(FRAGS_MAX <= 32, "Asm tracks fragments in a u32");

/// What a frame is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// First Noise IK message, with the interface ids this node will serve the peer's class.
    Hello = 1,
    /// Second Noise IK message: the session id and the interface ids the answerer will serve.
    HelloAck = 2,
    /// A call.
    Req = 3,
    /// Its answer.
    Rep = 4,
    /// Liveness probe.
    Ping = 5,
    /// Its answer.
    Pong = 6,
    /// The sender ends the session: the receiver breaks it.
    Bye = 7,
    /// Authority over one interface was withdrawn. The receiver revokes what descends from it and answers [`Kind::RevokeAck`]. `seq` is the notice; the body is the interface id.
    Revoke = 8,
    /// The receiver ran revocation `seq` (body: interface id). From this ack on, that authority has no effect there.
    RevokeAck = 9,
    /// Cookie for a Hello the receiver would not run a key agreement for ([`crate::cookie`]). `seq` is the Hello's nonce.
    CookieReply = 10,
}

impl Kind {
    fn from_u8(b: u8) -> Option<Kind> {
        Some(match b {
            1 => Kind::Hello,
            2 => Kind::HelloAck,
            3 => Kind::Req,
            4 => Kind::Rep,
            5 => Kind::Ping,
            6 => Kind::Pong,
            7 => Kind::Bye,
            8 => Kind::Revoke,
            9 => Kind::RevokeAck,
            10 => Kind::CookieReply,
            _ => return None,
        })
    }
}

/// A frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub kind: Kind,
    /// The session (0 in a [`Kind::Hello`]).
    pub session: u32,
    /// A call's number (a [`Kind::Rep`] repeats it); a Hello's nonce; a Ping's probe number.
    pub seq: u64,
    /// Nanoseconds the caller has left for a request (0 = no deadline).
    pub remaining_ns: u64,
    /// The sender's node id.
    pub node: u32,
    /// Sender's boot epoch. A new one under the same node id means the old sessions are gone.
    pub epoch: u32,
    /// The clock class `remaining_ns` is on (`ClockId` raw value; 0 = MONO).
    pub clock: u32,
    /// This fragment's index.
    pub frag_idx: u16,
    /// Fragments of the message (at least 1).
    pub frag_cnt: u16,
    /// Packet counter of a sealed frame: the Noise nonce, never repeated under a session's keys. 0 in a Hello.
    pub ctr: u64,
}

impl Header {
    /// A single-fragment header of `kind` for `session` from `node`.
    pub const fn new(kind: Kind, session: u32, seq: u64, node: u32, epoch: u32) -> Header {
        Header { kind, session, seq, remaining_ns: 0, node, epoch, clock: 0, frag_idx: 0, frag_cnt: 1, ctr: 0 }
    }
}

/// Write `h` at the start of `out`.
pub fn put_header(h: &Header, out: &mut [u8]) {
    out[0..2].copy_from_slice(&MAGIC.to_le_bytes());
    out[2] = VERSION;
    out[3] = h.kind as u8;
    out[4..8].copy_from_slice(&h.session.to_le_bytes());
    out[8..16].copy_from_slice(&h.seq.to_le_bytes());
    out[16..24].copy_from_slice(&h.remaining_ns.to_le_bytes());
    out[24..28].copy_from_slice(&h.node.to_le_bytes());
    out[28..32].copy_from_slice(&h.epoch.to_le_bytes());
    out[32..36].copy_from_slice(&h.clock.to_le_bytes());
    out[36..38].copy_from_slice(&h.frag_idx.to_le_bytes());
    out[38..40].copy_from_slice(&h.frag_cnt.to_le_bytes());
    out[40..48].copy_from_slice(&h.ctr.to_le_bytes());
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}
fn u64_at(b: &[u8], at: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(a)
}

/// Does a frame of `kind` belong to the handshake (not sealed)?
pub const fn is_hello(kind: Kind) -> bool {
    matches!(kind, Kind::Hello | Kind::HelloAck | Kind::CookieReply)
}

/// Header and the bytes after it (sealed fragment, or the handshake message).
/// `None`, and drop it, for a bad magic, version or kind, a fragmented or overlong handshake,
/// a sealed fragment with no room for its tag, an index outside its count, a short non-final
/// fragment, or one that would end past [`MSG_CAP`].
pub fn get_header(frame: &[u8]) -> Option<(Header, &[u8])> {
    if frame.len() < HEADER_BYTES || frame.len() > FRAME_MAX {
        return None;
    }
    if u16_at(frame, 0) != MAGIC || frame[2] != VERSION {
        return None;
    }
    let h = Header {
        kind: Kind::from_u8(frame[3])?,
        session: u32_at(frame, 4),
        seq: u64_at(frame, 8),
        remaining_ns: u64_at(frame, 16),
        node: u32_at(frame, 24),
        epoch: u32_at(frame, 28),
        clock: u32_at(frame, 32),
        frag_idx: u16_at(frame, 36),
        frag_cnt: u16_at(frame, 38),
        ctr: u64_at(frame, 40),
    };
    let rest = &frame[HEADER_BYTES..];
    if h.frag_cnt == 0 || h.frag_cnt as usize > FRAGS_MAX || h.frag_idx >= h.frag_cnt {
        return None;
    }
    if is_hello(h.kind) {
        return (h.frag_cnt == 1 && rest.len() <= HELLO_MAX).then_some((h, rest));
    }
    let Some(plain) = rest.len().checked_sub(TAG_BYTES) else { return None };
    if h.frag_idx + 1 < h.frag_cnt && plain != FRAG_BODY {
        return None;
    }
    // The last fragment of `FRAGS_MAX` may be short. One that would end past `MSG_CAP` is not this format.
    if h.frag_idx as usize * FRAG_BODY + plain > MSG_CAP {
        return None;
    }
    Some((h, rest))
}

/// Fragments a body of `len` bytes takes (an empty body is one empty fragment).
pub const fn frags_for(len: usize) -> usize {
    if len == 0 { 1 } else { len.div_ceil(FRAG_BODY) }
}

/// Append the descriptor part of `d` to `out` at `*at`. `None` when it does not fit.
pub fn put_desc(d: &MsgDesc, out: &mut [u8], at: &mut usize) -> Option<()> {
    let (nw, nc) = (d.n_words as usize, d.n_caps as usize);
    if nw > MSG_WORDS_MAX || nc > MSG_CAPS_MAX {
        return None;
    }
    let need = 4 + nw * 8 + nc * 16;
    let o = out.get_mut(*at..*at + need)?;
    o[0] = d.n_words;
    o[1] = d.n_caps;
    o[2] = 0;
    o[3] = 0;
    let mut p = 4;
    for w in &d.words[..nw] {
        o[p..p + 8].copy_from_slice(&w.to_le_bytes());
        p += 8;
    }
    for c in &d.caps[..nc] {
        o[p..p + 4].copy_from_slice(&c.handle.to_le_bytes());
        o[p + 4] = c.mode;
        o[p + 5] = c._pad;
        o[p + 6..p + 8].copy_from_slice(&c.rights.to_le_bytes());
        o[p + 8..p + 16].copy_from_slice(&c.expiry_ns.to_le_bytes());
        p += 16;
    }
    *at += need;
    Some(())
}

/// Descriptor at `*at`. `None` unless the counts fit the ABI, the reserved half-word is 0 and every pad is 0.
pub fn get_desc(body: &[u8], at: &mut usize) -> Option<MsgDesc> {
    let b = body.get(*at..)?;
    if b.len() < 4 || b[2] != 0 || b[3] != 0 {
        return None;
    }
    let (nw, nc) = (b[0] as usize, b[1] as usize);
    if nw > MSG_WORDS_MAX || nc > MSG_CAPS_MAX || b.len() < 4 + nw * 8 + nc * 16 {
        return None;
    }
    let mut d = MsgDesc { version: MSG_VERSION, n_words: nw as u8, n_caps: nc as u8, ..MsgDesc::default() };
    let mut p = 4;
    for w in d.words.iter_mut().take(nw) {
        *w = u64_at(b, p);
        p += 8;
    }
    for c in d.caps.iter_mut().take(nc) {
        if b[p + 5] != 0 {
            return None;
        }
        *c = CapDesc {
            handle: u32_at(b, p),
            mode: b[p + 4],
            _pad: 0,
            rights: u16_at(b, p + 6),
            expiry_ns: u64_at(b, p + 8),
        };
        p += 16;
    }
    *at += p;
    Some(d)
}

/// Read one capability's data at `*at`.
pub fn get_data<'a>(body: &'a [u8], at: &mut usize) -> Option<&'a [u8]> {
    let b = body.get(*at..)?;
    if b.len() < 4 {
        return None;
    }
    let len = u32_at(b, 0) as usize;
    let d = b.get(4..4usize.checked_add(len)?)?;
    *at += 4 + len;
    Some(d)
}

/// Caveat kinds a token may carry: the kernel's own numbers (`caveat` in `crates/core/caps/src/cap.rs`).
/// 0 is no caveat. A kind not listed is refused wherever a token is built or read.
pub mod cav {
    /// `arg`: nanoseconds left when the frame is sent. Clocks differ, so this is never absolute; the receiver anchors it.
    pub const EXPIRY: u8 = 1;
    /// `arg`: uses left.
    pub const QUOTA: u8 = 2;
    /// `arg`: the node the warrant is valid on, checked against the receiver's own id.
    pub const NODE: u8 = 3;
    /// `arg`: a mask of the op classes the warrant may be invoked with.
    pub const OP_MASK: u8 = 4;
    /// `arg`: a receipt the use must leave. Reserved by the kernel.
    pub const RECEIPT: u8 = 5;
    /// `arg`: label bits a one-shot warrant strips. Local only; a server refuses a token that carries one.
    pub const DECLASSIFY: u8 = 6;
    /// Reserved, carried to the kernel, which refuses a use (no evaluator).
    pub const CONFIRM: u8 = 7;

    /// Is `kind` one the kernel knows?
    pub const fn known(kind: u8) -> bool {
        matches!(kind, EXPIRY | QUOTA | NODE | OP_MASK | RECEIPT | DECLASSIFY | CONFIRM)
    }
}

/// Most caveats a token carries (the kernel's `CAVEATS_MAX`).
pub const CAVEATS_MAX: usize = 4;
/// Bytes of the HMAC at the end of a token.
pub const SIG_BYTES: usize = 32;
/// Longest token: issuer, interface, count, a full caveat list, the signature.
pub const TOKEN_MAX: usize = 10 + CAVEATS_MAX * 9 + SIG_BYTES;

/// One condition on the use of a warrant.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Caveat {
    pub kind: u8,
    pub arg: u64,
}

impl Caveat {
    pub const fn new(kind: u8, arg: u64) -> Caveat {
        Caveat { kind, arg }
    }
}

/// Why a caveat cannot be added to a token.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TokenError {
    /// The list already holds [`CAVEATS_MAX`].
    Full,
    /// A kind the kernel does not know.
    UnknownKind,
}

/// A warrant on the wire: issuer, interface and caveats, chained by HMAC-SHA256.
///
/// ```text
/// sig0 = HMAC(session key, "azos-rpc warrant/1" || session u32 || issuer u32 || iface u32)
/// sigN = HMAC(sig(N-1), kind u8 || arg u64)
/// token = issuer u32, iface u32, n u8, reserved u8 (0), n * (kind u8, arg u64), sigN (32)
/// ```
///
/// Only a session-key holder starts a chain. A holder can append a caveat and
/// cannot shorten or edit one. `sig0` binds the session and the issuer, so a
/// token does not verify in another session or reflected from the other end.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Token {
    /// The node that started the chain.
    pub issuer: u32,
    /// The interface id the warrant is for.
    pub iface: u32,
    n: u8,
    list: [Caveat; CAVEATS_MAX],
    sig: [u8; SIG_BYTES],
}

const CAV_NONE: Caveat = Caveat { kind: 0, arg: 0 };

fn chain_root(key: &[u8; 32], session: u32, issuer: u32, iface: u32) -> [u8; SIG_BYTES] {
    hmac_sha256(key, &[b"azos-rpc warrant/1", &session.to_le_bytes(), &issuer.to_le_bytes(), &iface.to_le_bytes()])
}

fn chain_step(sig: &[u8; SIG_BYTES], c: &Caveat) -> [u8; SIG_BYTES] {
    hmac_sha256(sig, &[&[c.kind], &c.arg.to_le_bytes()])
}

impl Token {
    /// A token with no caveat, started by `issuer` under `key` for `session`.
    pub fn mint(key: &[u8; 32], session: u32, issuer: u32, iface: u32) -> Token {
        Token { issuer, iface, n: 0, list: [CAV_NONE; CAVEATS_MAX], sig: chain_root(key, session, issuer, iface) }
    }

    /// The caveats, in the order they were added.
    pub fn caveats(&self) -> &[Caveat] {
        &self.list[..self.n as usize]
    }

    /// Append `c`. Needs no key: this is the one operation a holder has.
    pub fn attenuate(&mut self, c: Caveat) -> Result<(), TokenError> {
        if !cav::known(c.kind) {
            return Err(TokenError::UnknownKind);
        }
        if self.n as usize >= CAVEATS_MAX {
            return Err(TokenError::Full);
        }
        self.sig = chain_step(&self.sig, &c);
        self.list[self.n as usize] = c;
        self.n += 1;
        Ok(())
    }

    /// Signature after each caveat, in order, valid up to the caveat count.
    /// Attenuation only appends, so every narrower copy shares these prefixes. The signature after a caveat names it and everything before it.
    pub fn prefix_sigs(&self, key: &[u8; 32], session: u32) -> [[u8; SIG_BYTES]; CAVEATS_MAX] {
        let mut out = [[0u8; SIG_BYTES]; CAVEATS_MAX];
        let mut sig = chain_root(key, session, self.issuer, self.iface);
        for (o, c) in out.iter_mut().zip(self.caveats()) {
            sig = chain_step(&sig, c);
            *o = sig;
        }
        out
    }

    /// Whether `sig` is what the issuer and the caveats chain to under `key` for `session`. Constant time in the signature.
    pub fn verify(&self, key: &[u8; 32], session: u32) -> bool {
        let mut sig = chain_root(key, session, self.issuer, self.iface);
        for c in self.caveats() {
            sig = chain_step(&sig, c);
        }
        ct_eq(&sig, &self.sig)
    }
}

/// Append `t` to `out` at `*at`. `None` when it does not fit.
pub fn put_token(t: &Token, out: &mut [u8], at: &mut usize) -> Option<()> {
    let n = t.n as usize;
    let need = 10 + n * 9 + SIG_BYTES;
    let o = out.get_mut(*at..*at + need)?;
    o[0..4].copy_from_slice(&t.issuer.to_le_bytes());
    o[4..8].copy_from_slice(&t.iface.to_le_bytes());
    o[8] = t.n;
    o[9] = 0;
    let mut p = 10;
    for c in t.caveats() {
        o[p] = c.kind;
        o[p + 1..p + 9].copy_from_slice(&c.arg.to_le_bytes());
        p += 9;
    }
    o[p..p + SIG_BYTES].copy_from_slice(&t.sig);
    *at += need;
    Some(())
}

/// Token at `*at`. `None` unless the count is within [`CAVEATS_MAX`], the reserved byte is 0 and every kind is known. Not verification: [`Token::verify`] checks the chain.
pub fn get_token(body: &[u8], at: &mut usize) -> Option<Token> {
    let b = body.get(*at..)?;
    if b.len() < 10 || b[9] != 0 {
        return None;
    }
    let n = b[8] as usize;
    let need = 10 + n * 9 + SIG_BYTES;
    if n > CAVEATS_MAX || b.len() < need {
        return None;
    }
    let mut t = Token {
        issuer: u32_at(b, 0),
        iface: u32_at(b, 4),
        n: n as u8,
        list: [CAV_NONE; CAVEATS_MAX],
        sig: [0; SIG_BYTES],
    };
    let mut p = 10;
    for slot in t.list.iter_mut().take(n) {
        if !cav::known(b[p]) {
            return None;
        }
        *slot = Caveat { kind: b[p], arg: u64_at(b, p + 1) };
        p += 9;
    }
    t.sig.copy_from_slice(&b[p..p + SIG_BYTES]);
    *at += need;
    Some(t)
}

/// Messages assembled at once: a request and a reply can cross in opposite directions.
pub const ASM_SLOTS: usize = 2;

struct Slot {
    used: bool,
    node: u32,
    session: u32,
    seq: u64,
    cnt: u16,
    mask: u32,
    last_len: usize,
    /// First fragment's header. `None` is all zeros (`Kind` has no zero), so an idle assembler costs no image bytes.
    head: Option<Header>,
    buf: [u8; MSG_CAP],
}

/// Fragments of one message, named by (kind, sender, session, seq). A fragment that fits no slot replaces the oldest, so a loss costs that message only.
pub struct Asm {
    slots: [Slot; ASM_SLOTS],
    next: usize,
}

const EMPTY_HEADER: Header = Header::new(Kind::Ping, 0, 0, 0, 0);

impl Asm {
    /// Nothing in progress.
    pub const fn new() -> Asm {
        const S: Slot = Slot {
            used: false,
            node: 0,
            session: 0,
            seq: 0,
            cnt: 0,
            mask: 0,
            last_len: 0,
            head: None,
            buf: [0; MSG_CAP],
        };
        Asm { slots: [S, S], next: 0 }
    }

    /// Take one fragment. `Some(slot)` when the message is complete ([`Asm::message`], then [`Asm::done`]).
    pub fn push(&mut self, h: &Header, frag: &[u8]) -> Option<usize> {
        let (cnt, idx) = (h.frag_cnt as usize, h.frag_idx as usize);
        let i = self.pick(h);
        let s = &mut self.slots[i];
        if !s.used {
            s.used = true;
            s.node = h.node;
            s.session = h.session;
            s.seq = h.seq;
            s.cnt = h.frag_cnt;
            s.mask = 0;
            s.last_len = 0;
            s.head = Some(*h);
        }
        if s.cnt != h.frag_cnt {
            // Same name, another fragment count: not this message.
            s.used = false;
            return None;
        }
        // `get_header` keeps a fragment inside `MSG_CAP`. A caller that skipped it is refused, not panicked.
        let Some(dst) = s.buf.get_mut(idx * FRAG_BODY..idx * FRAG_BODY + frag.len()) else {
            s.used = false;
            return None;
        };
        dst.copy_from_slice(frag);
        s.mask |= 1 << idx;
        if idx + 1 == cnt {
            s.last_len = frag.len();
        }
        let full = if cnt == 32 { u32::MAX } else { (1u32 << cnt) - 1 };
        (s.mask == full).then_some(i)
    }

    /// Slot for `h`: the one already assembling it, else a free one, else the oldest (replaced).
    fn pick(&mut self, h: &Header) -> usize {
        if let Some(i) = self.slots.iter().position(|s| {
            s.used && s.head.is_some_and(|f| f.kind == h.kind) && s.node == h.node && s.session == h.session && s.seq == h.seq
        }) {
            return i;
        }
        if let Some(i) = self.slots.iter().position(|s| !s.used) {
            return i;
        }
        let i = self.next;
        self.next = (self.next + 1) % ASM_SLOTS;
        self.slots[i].used = false;
        i
    }

    /// The completed message in `slot`: its first header and its body.
    pub fn message(&self, slot: usize) -> (Header, &[u8]) {
        let s = &self.slots[slot];
        let len = (s.cnt as usize - 1) * FRAG_BODY + s.last_len;
        (s.head.unwrap_or(EMPTY_HEADER), &s.buf[..len])
    }

    /// Release `slot`.
    pub fn done(&mut self, slot: usize) {
        self.slots[slot].used = false;
    }
}
