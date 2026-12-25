// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The words, the capability entries and the marks of a [`MsgDesc`] cross. A field that says something of the data and
//! that no mark carries makes [`put_desc`] refuse the message: it is never left out in silence. A deadline and a capability
//! `expiry_ns` travel as time remaining. The receiver anchors both on its own clock. 0 means none.
//! A MemObj's pages follow the entry and are minted again on the far side. The sender's object
//! is consumed. Any other capability is refused. An entry carries its own position, never the sender's handle: a handle is a word of the sender's table and opens nothing remotely.
//!
//! A sealed frame authenticates the header and encrypts the fragment (16-byte tag). `ctr` is the
//! Noise nonce. [`crate::chan`] refuses a replay. Hello, HelloAck, and CookieReply stay unsealed.
//! They end in mac1/mac2, or in the ack mac ([`crate::cookie`]). The mac is zeros when the sender makes none.
//!
//! ```text
//! frame = header (48) + body fragment + tag (16)
//! body  = n_words u8, n_caps u8, marks u16 (`mark`)
//!         label u32, when `mark::LABEL` is set
//!         words: n_words * u64
//!         caps:  n_caps * 16 (ordinal u32, mode u8, pad u8, rights u16, expiry u64)
//!         data:  per cap, len u32 then len bytes
//! ```
//!
//! Little-endian. Bytes past the last object make the body malformed. A body larger than [`FRAG_BODY`] is split across frames. Lose one fragment and the message is gone.

use azos_abi::ipc_msg::{
    CapDesc, MsgDesc, LABEL_KNOWN, MSG_BADGED, MSG_CAPS_MAX, MSG_KEEP, MSG_LATE, MSG_MORE, MSG_VERSION, MSG_WORDS_MAX,
};
use azos_crypto::ct::ct_eq;
use azos_crypto::hkdf::hmac_sha256;

/// First two bytes of a frame ("RZ").
pub const MAGIC: u16 = 0x5A52;
pub const VERSION: u8 = 2;
/// Minor of the format. A frame carries the major only: a reader refuses a body with a mark it does not serve.
pub const VERSION_MINOR: u8 = 3;
/// Largest frame, header included. One UDP datagram inside an Ethernet frame, with room left over.
pub const FRAME_MAX: usize = 1200;
pub const HEADER_BYTES: usize = 48;
/// Tag on a sealed fragment, in bytes. ChaCha20-Poly1305.
pub const TAG_BYTES: usize = 16;
pub const FRAG_BODY: usize = FRAME_MAX - HEADER_BYTES - TAG_BYTES;
/// Largest body of a Hello (Noise message, mac1, mac2), a HelloAck, or a CookieReply.
pub const HELLO_MAX: usize = 176;
/// mac1, in bytes. It sits right after a Hello's Noise message.
pub const MAC1_BYTES: usize = 16;
/// mac2, in bytes. Last field of a Hello body.
pub const MAC2_BYTES: usize = 16;
/// Ack mac, in bytes. Last field of a HelloAck body.
pub const ACK_MAC_BYTES: usize = 16;
/// Largest message body. A descriptor plus 16 KiB of MemObj.
pub const MSG_CAP: usize = 16 * 1024 + 1024;
pub const FRAGS_MAX: usize = MSG_CAP.div_ceil(FRAG_BODY);
const _: () = assert!(FRAGS_MAX <= 32, "Asm tracks fragments in a u32");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// First Noise IK message. Carries the interface ids this node will serve the peer's class.
    Hello = 1,
    /// Second Noise IK message. The session id, and the interface ids the answerer will serve.
    HelloAck = 2,
    Req = 3,
    Rep = 4,
    Ping = 5,
    Pong = 6,
    /// The sender is done with the session. The receiver breaks it.
    Bye = 7,
    /// Authority over one interface was withdrawn. The receiver revokes what descends from it and answers [`Kind::RevokeAck`].
    /// `seq` is the notice. The body is the interface id.
    Revoke = 8,
    /// The receiver finished revocation `seq` (body: interface id). From this ack on, that authority does nothing there.
    RevokeAck = 9,
    /// Cookie for a Hello the receiver will not run a key agreement on ([`crate::cookie`]). `seq` is that Hello's nonce.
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub kind: Kind,
    /// Session id. 0 in a [`Kind::Hello`].
    pub session: u32,
    /// A call's number (a [`Kind::Rep`] repeats it), a Hello's nonce, or the probe number on a Ping.
    pub seq: u64,
    /// Nanoseconds the caller still has for this request. 0 means no deadline.
    pub remaining_ns: u64,
    pub node: u32,
    /// Sender's boot epoch. A new value under the same node id means the old sessions are gone.
    pub epoch: u32,
    /// Clock class `remaining_ns` is measured on. Raw `ClockId`. 0 is MONO.
    pub clock: u32,
    pub frag_idx: u16,
    /// How many fragments the message has. At least 1.
    pub frag_cnt: u16,
    /// Packet counter of a sealed frame. The Noise nonce, never reused under one session's keys. 0 in a Hello.
    pub ctr: u64,
}

impl Header {
    /// One-fragment header of `kind`, for `session`, from `node`.
    pub const fn new(kind: Kind, session: u32, seq: u64, node: u32, epoch: u32) -> Header {
        Header { kind, session, seq, remaining_ns: 0, node, epoch, clock: 0, frag_idx: 0, frag_cnt: 1, ctr: 0 }
    }
}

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

/// Handshake frame. Those are not sealed.
pub const fn is_hello(kind: Kind) -> bool {
    matches!(kind, Kind::Hello | Kind::HelloAck | Kind::CookieReply)
}

/// Header, and the bytes after it (a sealed fragment, or the handshake message).
/// `None` means drop the frame: bad magic, version, or kind; a fragmented or overlong handshake;
/// a sealed fragment with no room for its tag; an index past its count; a short non-final fragment;
/// or bytes that would end past [`MSG_CAP`].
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
    // The last fragment of a `FRAGS_MAX` message may be short. One that would run past `MSG_CAP` is not this format.
    if h.frag_idx as usize * FRAG_BODY + plain > MSG_CAP {
        return None;
    }
    Some((h, rest))
}

/// Fragments needed for `len` bytes. An empty body is still one empty fragment.
pub const fn frags_for(len: usize) -> usize {
    if len == 0 { 1 } else { len.div_ceil(FRAG_BODY) }
}

/// The marks of a body: which fields besides the words and the entries it carries. The fields follow in the order of the bits.
pub mod mark {
    /// `MsgDesc::label`, a nonzero `u32`.
    pub const LABEL: u16 = 1 << 0;
    /// Kept: `MsgDesc::label_wide`. Data that stays on its machine (`azos_abi::reserved::LABEL_WIDE_STAYS`) has no mark: it is refused.
    pub const LABEL_WIDE: u16 = 1 << 1;
    /// Kept: how far the effect of a call got (`azos_abi::reserved::MSG_OUTCOME_MASK`).
    pub const OUTCOME: u16 = 1 << 2;
    /// Kept: `MsgDesc::origin`, a number of the sender's node and boot.
    pub const ORIGIN: u16 = 1 << 3;
    /// Kept: the request number (`azos_abi::ipc_msg::MsgDesc::request`), a number of the sender's node and boot.
    pub const REQUEST: u16 = 1 << 4;
    /// What this version writes and reads.
    pub const SERVED: u16 = LABEL;
}

/// Flags that speak of one node's own delivery and end there.
const LOCAL_FLAGS: u32 = MSG_KEEP | MSG_BADGED | MSG_MORE | MSG_LATE;

/// Whether a body can carry all that `d` says of its data. Every field is named, so a new one does not build until it is judged here.
fn crosses(d: &MsgDesc) -> bool {
    let MsgDesc {
        version: _, n_words: _, n_caps: _, reply_caps: _, _pad: _, flags, badge: _, deadline: _, clock_id: _, label, origin, label_wide,
        request, endpoint: _, words: _, caps: _,
    } = *d;
    flags & !LOCAL_FLAGS == 0 && label & !LABEL_KNOWN == 0 && origin == 0 && label_wide == 0 && request == 0
}

/// Write the descriptor half of `d` at `*at`. `None` when it does not fit, or says of its data what no mark carries.
pub fn put_desc(d: &MsgDesc, out: &mut [u8], at: &mut usize) -> Option<()> {
    let (nw, nc) = (d.n_words as usize, d.n_caps as usize);
    if nw > MSG_WORDS_MAX || nc > MSG_CAPS_MAX || !crosses(d) {
        return None;
    }
    let (marks, mut p) = if d.label != 0 { (mark::LABEL, 8) } else { (0, 4) };
    let need = p + nw * 8 + nc * 16;
    let o = out.get_mut(*at..*at + need)?;
    o[0] = d.n_words;
    o[1] = d.n_caps;
    o[2..4].copy_from_slice(&marks.to_le_bytes());
    if marks & mark::LABEL != 0 {
        o[4..8].copy_from_slice(&d.label.to_le_bytes());
    }
    for w in &d.words[..nw] {
        o[p..p + 8].copy_from_slice(&w.to_le_bytes());
        p += 8;
    }
    for (i, c) in d.caps[..nc].iter().enumerate() {
        o[p..p + 4].copy_from_slice(&(i as u32).to_le_bytes());
        o[p + 4] = c.mode;
        o[p + 5] = c._pad;
        o[p + 6..p + 8].copy_from_slice(&c.rights.to_le_bytes());
        o[p + 8..p + 16].copy_from_slice(&c.expiry_ns.to_le_bytes());
        p += 16;
    }
    *at += need;
    Some(())
}

/// Descriptor at `*at`. `None` unless the counts fit the ABI, every mark is served, the label is known, every pad is 0 and every entry names its own position. An entry's `handle` is that position.
pub fn get_desc(body: &[u8], at: &mut usize) -> Option<MsgDesc> {
    let b = body.get(*at..)?;
    if b.len() < 4 {
        return None;
    }
    let (nw, nc, marks) = (b[0] as usize, b[1] as usize, u16_at(b, 2));
    if marks & !mark::SERVED != 0 {
        return None;
    }
    let mut p = if marks & mark::LABEL != 0 { 8 } else { 4 };
    if nw > MSG_WORDS_MAX || nc > MSG_CAPS_MAX || b.len() < p + nw * 8 + nc * 16 {
        return None;
    }
    let label = if marks & mark::LABEL != 0 { u32_at(b, 4) } else { 0 };
    if label & !LABEL_KNOWN != 0 || (label == 0 && marks & mark::LABEL != 0) {
        return None;
    }
    let mut d = MsgDesc { version: MSG_VERSION, n_words: nw as u8, n_caps: nc as u8, label, ..MsgDesc::default() };
    for w in d.words.iter_mut().take(nw) {
        *w = u64_at(b, p);
        p += 8;
    }
    for (i, c) in d.caps.iter_mut().take(nc).enumerate() {
        if b[p + 5] != 0 || u32_at(b, p) as usize != i {
            return None;
        }
        *c = CapDesc {
            handle: u64::from(u32_at(b, p)),
            mode: b[p + 4],
            _pad: 0,
            rights: u16_at(b, p + 6),
            _pad2: 0,
            expiry_ns: u64_at(b, p + 8),
        };
        p += 16;
    }
    *at += p;
    Some(d)
}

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

/// Whether the pages of `n` objects, from `at`, are exactly the rest of `body`.
pub fn data_ends(body: &[u8], mut at: usize, n: usize) -> bool {
    (0..n).all(|_| get_data(body, &mut at).is_some()) && at == body.len()
}

/// Caveat kinds a token may carry: the numbers are `azos_abi::cap::caveat`'s, the one table. 0 is not a
/// caveat. A kind not listed in [`known`](cav::known) is refused wherever a token is built or read.
/// On the wire `EXPIRY` is the nanoseconds left when the frame is sent (clocks differ: the receiver
/// anchors it), `NODE` is checked against the receiver's own id, `RECEIPT` is a receipt the use
/// has to leave behind, and `DECLASSIFY` is local only (a server refuses a token that carries one).
/// `CONFIRM` is carried through to the kernel, which refuses a use: there is no evaluator.
pub mod cav {
    pub use azos_abi::cap::caveat::{
        CEILING, CONFIRM, DECLASSIFY, EXPIRY, METHOD_MASK, NET, NODE, OP_MASK, PLAN, QUOTA, RANGE, RECEIPT, WINDOW,
    };

    /// Whether a token may carry this kind on the wire.
    pub const fn known(kind: u8) -> bool {
        azos_abi::cap::caveat::known(kind) && kind != WINDOW
    }
}

/// Most caveats one token carries: the kernel's.
pub use azos_abi::cap::caveat::CAVEATS_MAX;
/// HMAC at the end of a token, in bytes.
pub const SIG_BYTES: usize = 32;
/// Longest token: issuer, interface, count, a full caveat list, then the signature.
pub const TOKEN_MAX: usize = 10 + CAVEATS_MAX * 9 + SIG_BYTES;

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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TokenError {
    Full,
    UnknownKind,
    LocalOnly,
}

fn check_wire_kind(kind: u8) -> Result<(), TokenError> {
    match kind {
        cav::WINDOW => Err(TokenError::LocalOnly),
        k if cav::known(k) => Ok(()),
        _ => Err(TokenError::UnknownKind),
    }
}

/// HMAC-SHA256 chain. Only a holder of the session key can start one. A holder may append a caveat, and cannot shorten or edit one.
/// `sig0` binds the session and the issuer. The token fails in another session, and it fails if the other end reflects it.
/// ```text
/// sig0 = HMAC(session key, "azos-rpc warrant/1" || session u32 || issuer u32 || iface u32)
/// sigN = HMAC(sig(N-1), kind u8 || arg u64)
/// token = issuer u32, iface u32, n u8, reserved u8 (0), n * (kind u8, arg u64), sigN (32)
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Token {
    /// Node that started the chain.
    pub issuer: u32,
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
    /// A token with no caveat yet, started by `issuer` under `key` for `session`.
    pub fn mint(key: &[u8; 32], session: u32, issuer: u32, iface: u32) -> Token {
        Token { issuer, iface, n: 0, list: [CAV_NONE; CAVEATS_MAX], sig: chain_root(key, session, issuer, iface) }
    }

    /// Caveats, in the order they were added.
    pub fn caveats(&self) -> &[Caveat] {
        &self.list[..self.n as usize]
    }

    /// Append `c`. No key required. Appending is the only operation a holder has.
    pub fn attenuate(&mut self, c: Caveat) -> Result<(), TokenError> {
        check_wire_kind(c.kind)?;
        if self.n as usize >= CAVEATS_MAX {
            return Err(TokenError::Full);
        }
        self.sig = chain_step(&self.sig, &c);
        self.list[self.n as usize] = c;
        self.n += 1;
        Ok(())
    }

    /// Signature after each caveat, in order, up through the caveat count.
    /// Attenuation only appends, so every narrower copy shares these prefixes.
    /// The signature after a caveat names that caveat and everything before it.
    pub fn prefix_sigs(&self, key: &[u8; 32], session: u32) -> [[u8; SIG_BYTES]; CAVEATS_MAX] {
        let mut out = [[0u8; SIG_BYTES]; CAVEATS_MAX];
        let mut sig = chain_root(key, session, self.issuer, self.iface);
        for (o, c) in out.iter_mut().zip(self.caveats()) {
            sig = chain_step(&sig, c);
            *o = sig;
        }
        out
    }

    /// Whether `sig` matches the chain of the issuer and the caveats under `key`, for `session`.
    /// The compare is constant time.
    pub fn verify(&self, key: &[u8; 32], session: u32) -> bool {
        let mut sig = chain_root(key, session, self.issuer, self.iface);
        for c in self.caveats() {
            sig = chain_step(&sig, c);
        }
        ct_eq(&sig, &self.sig)
    }
}

/// Write `t` at `*at`. `None` when it does not fit.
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

/// Token at `*at`. `None` unless the count is within [`CAVEATS_MAX`], the reserved byte is 0, and every kind is allowed on the wire.
/// Parsing stops there. [`Token::verify`] checks the chain.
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

/// Messages assembled at once. A request and a reply can be in flight in opposite directions.
pub const ASM_SLOTS: usize = 2;

struct Slot {
    used: bool,
    node: u32,
    session: u32,
    seq: u64,
    cnt: u16,
    mask: u32,
    last_len: usize,
    /// Header from the first fragment. `None` is all zeros (`Kind` has no zero), so an idle assembler adds no image bytes.
    head: Option<Header>,
    buf: [u8; MSG_CAP],
}

/// Fragments of one message, named by kind, sender, session, and seq.
/// A fragment that fits no slot replaces the oldest assembly, so a loss costs only that message.
pub struct Asm {
    slots: [Slot; ASM_SLOTS],
    next: usize,
}

const EMPTY_HEADER: Header = Header::new(Kind::Ping, 0, 0, 0, 0);

impl Asm {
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

    /// Take one fragment. `Some(slot)` once the message is whole. Read it with [`Asm::message`], then [`Asm::done`].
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
            // Same name, different fragment count. Not this message.
            s.used = false;
            return None;
        }
        // `get_header` keeps a fragment inside `MSG_CAP`. A caller that skipped that check is refused. The bounds check does not panic.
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

    /// Slot for `h`. The one already building it, or a free one, or the oldest, which is replaced.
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

    /// Finished message in `slot`: the first header, then the body.
    pub fn message(&self, slot: usize) -> (Header, &[u8]) {
        let s = &self.slots[slot];
        let len = (s.cnt as usize - 1) * FRAG_BODY + s.last_len;
        (s.head.unwrap_or(EMPTY_HEADER), &s.buf[..len])
    }

    pub fn done(&mut self, slot: usize) {
        self.slots[slot].used = false;
    }
}
