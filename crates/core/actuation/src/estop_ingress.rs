// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The AZES v1 frame of the e-stop ingress (Kconfig `ESTOP_INGRESS`), parsed
//! and judged without touching anything: `step` returns an [`Action`] and the
//! caller acts on it. Nothing here calls the latch, so no input can release
//! it; a RELEASE frame yields at most a [`Release`] candidate whose Ed25519
//! warrant (`AZOS-RELEASE-v3`, over the arming the frame names) the caller
//! still has to verify and hand to the one release rule of `estop.rs`.
//!
//! No allocation, no recursion, no loop over an attacker-chosen length: every
//! loop is over the fixed bytes of one frame.

use azos_crypto::ct::ct_eq;
use azos_crypto::hkdf::hmac_sha256;
use azos_crypto::sha256::sha256;

pub const MAGIC: [u8; 2] = *b"AE";
/// The frame format's major, its version byte.
pub const VERSION: u8 = 1;
/// The frame format's minor: the additions since its major (a frame carries
/// the major only).
pub const VERSION_MINOR: u8 = 0;
pub const KIND_STOP: u8 = 1;
pub const KIND_HEARTBEAT: u8 = 2;
pub const KIND_RELEASE: u8 = 3;
/// STOP and HEARTBEAT.
pub const SHORT_LEN: usize = 48;
/// RELEASE: the arming at its full 64 bits, the nonce, the held source the
/// warrant releases past (0 none), three reserved bytes, the signature.
pub const RELEASE_LEN: usize = 120;
/// The robot's STATUS: the short frame's fields and the 64-bit arming.
pub const STATUS_LEN: usize = 56;
pub const TAG_LEN: usize = 16;
pub const SIG_LEN: usize = 64;
pub const DEVICE_ID_BYTES: usize = 16;
pub const KEY_BYTES: usize = 32;
/// The domain separation of the frame tag.
pub const TAG_CONTEXT: &[u8] = b"AZOS-ESTOP-v1";

const OFF_KIND: usize = 3;
const OFF_DEV: usize = 4;
const OFF_BOOT: usize = 8;
const OFF_SEQ: usize = 12;
const OFF_CTX: usize = 20;
const OFF_REASON: usize = 24;
const OFF_RSV: usize = 25;
/// The end of a short frame's body: its tag follows.
const SHORT_BODY: usize = SHORT_LEN - TAG_LEN;
const OFF_ARMING: usize = 20;
const OFF_NONCE: usize = 28;
const OFF_PAST: usize = 36;
const OFF_SIG: usize = 40;
const OFF_STATUS_ARMING: usize = 32;

const _: () = assert!(DEVICE_ID_BYTES == crate::estop::RELEASE_DEVICE_ID_BYTES);

/// The exact length of a frame of `kind`.
pub const fn len_of(kind: u8) -> Option<usize> {
    match kind {
        KIND_STOP | KIND_HEARTBEAT => Some(SHORT_LEN),
        KIND_RELEASE => Some(RELEASE_LEN),
        _ => None,
    }
}

/// Why a frame was dropped.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Why {
    Magic,
    Version,
    Kind,
    Length,
    Reserved,
    Device,
    Boot,
    Replay,
    /// The pass already spent its MAC verifications.
    Budget,
    BadTag,
    StaleChallenge,
    StaleArming,
    NonceAtFloor,
}

/// A release warrant that passed the frame's gates. It is not a release: the
/// Ed25519 signature over the release message is still unchecked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Release {
    pub arming: u64,
    /// The action code of the held source the warrant releases past while it
    /// is no longer evaluated, 0 for none (the signed message's kind byte).
    pub past: u8,
    pub nonce: u64,
    pub sig: [u8; SIG_LEN],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Stop { reason: u8 },
    Heartbeat,
    ReleaseCandidate(Release),
    Drop(Why),
}

/// What the caller knows about the latch, read before the step.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct View {
    /// The arming the latch is in (`estop::arming_of`).
    pub arming: u64,
    /// The release nonce floor; a warrant must carry a larger one.
    pub nonce_floor: u64,
}

#[derive(Clone, Copy)]
enum Kind {
    Stop,
    Heartbeat,
    Release,
}

struct Frame<'a> {
    kind: Kind,
    dev: [u8; 4],
    boot: u32,
    seq: u64,
    ctx: u32,
    arming: u64,
    past: u8,
    reason: u8,
    nonce: u64,
    sig: &'a [u8],
    body: &'a [u8],
    tag: &'a [u8],
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn be64(b: &[u8], at: usize) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[at..at + 8]);
    u64::from_be_bytes(w)
}

/// Total over every byte string: the structure of one frame, nothing else.
fn parse(buf: &[u8]) -> Result<Frame<'_>, Why> {
    if buf.len() < OFF_KIND + 1 {
        return Err(Why::Length);
    }
    if buf[..2] != MAGIC {
        return Err(Why::Magic);
    }
    if buf[2] != VERSION {
        return Err(Why::Version);
    }
    let kind = match buf[OFF_KIND] {
        KIND_STOP => Kind::Stop,
        KIND_HEARTBEAT => Kind::Heartbeat,
        KIND_RELEASE => Kind::Release,
        _ => return Err(Why::Kind),
    };
    let need = match len_of(buf[OFF_KIND]) {
        Some(n) => n,
        None => return Err(Why::Kind),
    };
    let length_ok = if cfg!(feature = "estop-ingress-length-canary") { buf.len() >= need } else { buf.len() == need };
    if !length_ok {
        return Err(Why::Length);
    }
    let body_len = need - TAG_LEN;
    let mut dev = [0u8; 4];
    dev.copy_from_slice(&buf[OFF_DEV..OFF_DEV + 4]);
    let release = matches!(kind, Kind::Release);
    let reason = if release { 0 } else { buf[OFF_REASON] };
    if release && buf[OFF_PAST + 1..OFF_SIG].iter().any(|&b| b != 0) && !cfg!(feature = "estop-ingress-reserved-canary") {
        return Err(Why::Reserved);
    }
    if !release {
        let heartbeat_reason = matches!(kind, Kind::Heartbeat) && reason != 0;
        let rsv_set = buf[OFF_RSV..SHORT_BODY].iter().any(|&b| b != 0);
        let strict = !cfg!(feature = "estop-ingress-reserved-canary");
        if strict && (heartbeat_reason || rsv_set) {
            return Err(Why::Reserved);
        }
    }
    Ok(Frame {
        kind,
        dev,
        boot: be32(buf, OFF_BOOT),
        seq: be64(buf, OFF_SEQ),
        ctx: if release { 0 } else { be32(buf, OFF_CTX) },
        arming: if release { be64(buf, OFF_ARMING) } else { 0 },
        past: if release { buf[OFF_PAST] } else { 0 },
        reason,
        nonce: if release { be64(buf, OFF_NONCE) } else { 0 },
        sig: if release { &buf[OFF_SIG..OFF_SIG + SIG_LEN] } else { &[] },
        body: &buf[..body_len],
        tag: &buf[body_len..need],
    })
}

/// The 4-byte filter a frame names its robot with: a cheap filter, not
/// security (the full id is inside the tag).
pub fn device_tag(device: &[u8; DEVICE_ID_BYTES]) -> [u8; 4] {
    let d = sha256(device);
    [d[0], d[1], d[2], d[3]]
}

/// The receiving end of one robot's stop key.
pub struct Ingress {
    key: [u8; KEY_BYTES],
    device: [u8; DEVICE_ID_BYTES],
    dev: [u8; 4],
    boot: u32,
    seq_floor: u64,
    challenge: Option<u32>,
    prev_challenge: Option<u32>,
    mac_budget: u32,
    mac_left: u32,
    tx_seq: u64,
}

impl Ingress {
    /// `mac_budget` is the tag verifications one pass may spend; 0 is refused.
    pub fn new(key: [u8; KEY_BYTES], device: [u8; DEVICE_ID_BYTES], boot: u32, mac_budget: u32) -> Option<Self> {
        if mac_budget == 0 {
            return None;
        }
        Some(Self {
            key,
            device,
            dev: device_tag(&device),
            boot,
            seq_floor: 0,
            challenge: None,
            prev_challenge: None,
            mac_budget,
            mac_left: mac_budget,
            tx_seq: 0,
        })
    }

    /// A new pass over the frames received: the MAC budget is whole again.
    pub fn begin_pass(&mut self) {
        self.mac_left = self.mac_budget;
    }

    /// Tag verifications spent in this pass.
    pub fn macs_spent(&self) -> u32 {
        self.mac_budget - self.mac_left
    }

    /// The highest `seq` of a frame whose tag verified.
    pub fn seq_floor(&self) -> u64 {
        self.seq_floor
    }

    /// The boot id this robot announces and every frame must carry.
    pub fn boot(&self) -> u32 {
        self.boot
    }

    /// The challenge a heartbeat must echo now (the previous one is still taken).
    pub fn challenge(&self) -> Option<u32> {
        self.challenge
    }

    /// The robot announces a new challenge; the last one stays acceptable.
    pub fn rotate_challenge(&mut self, challenge: u32) {
        self.prev_challenge = self.challenge;
        self.challenge = Some(challenge);
    }

    fn tag_ok(&self, f: &Frame<'_>) -> bool {
        if cfg!(feature = "estop-ingress-no-mac-canary") {
            return true;
        }
        let full = hmac_sha256(&self.key, &[TAG_CONTEXT, &self.device, f.body]);
        ct_eq(&full[..TAG_LEN], f.tag)
    }

    /// Judge one received frame. State changes only on a frame whose tag
    /// verified: the sequence floor moves to its `seq`.
    pub fn step(&mut self, frame: &[u8], view: &View) -> Action {
        let f = match parse(frame) {
            Ok(f) => f,
            Err(why) => return Action::Drop(why),
        };
        if f.dev != self.dev && !cfg!(feature = "estop-ingress-no-device-canary") {
            return Action::Drop(Why::Device);
        }
        if f.boot != self.boot && !cfg!(feature = "estop-ingress-no-boot-canary") {
            return Action::Drop(Why::Boot);
        }
        let replay = f.seq <= self.seq_floor && !cfg!(feature = "estop-ingress-replay-canary");
        if replay {
            return Action::Drop(Why::Replay);
        }
        if self.mac_left == 0 && !cfg!(feature = "estop-ingress-no-budget-canary") {
            return Action::Drop(Why::Budget);
        }
        self.mac_left = self.mac_left.saturating_sub(1);
        if cfg!(feature = "estop-ingress-floor-before-mac-canary") {
            self.seq_floor = self.seq_floor.max(f.seq);
        }
        if !self.tag_ok(&f) {
            return Action::Drop(Why::BadTag);
        }
        self.seq_floor = self.seq_floor.max(f.seq);
        match f.kind {
            Kind::Stop => Action::Stop { reason: f.reason },
            Kind::Heartbeat => {
                let fresh = self.challenge == Some(f.ctx) || self.prev_challenge == Some(f.ctx);
                if fresh || cfg!(feature = "estop-ingress-stale-challenge-canary") {
                    Action::Heartbeat
                } else {
                    Action::Drop(Why::StaleChallenge)
                }
            }
            Kind::Release => {
                if f.arming != view.arming && !cfg!(feature = "estop-ingress-no-arming-canary") {
                    return Action::Drop(Why::StaleArming);
                }
                if f.nonce <= view.nonce_floor && !cfg!(feature = "estop-ingress-nonce-floor-canary") {
                    return Action::Drop(Why::NonceAtFloor);
                }
                let mut sig = [0u8; SIG_LEN];
                sig.copy_from_slice(f.sig);
                Action::ReleaseCandidate(Release { arming: f.arming, past: f.past, nonce: f.nonce, sig })
            }
        }
    }
}

impl Ingress {
    /// The robot's STATUS frame: how the station learns the boot id, the
    /// challenge its heartbeats must echo and the arming a release must name.
    /// The short frame's first 32 bytes, with kind [`KIND_STATUS`] (never
    /// accepted as input), its own counter, the challenge as `ctx`, the
    /// [`status`] flags at the reason byte and after it the held sources
    /// asserted and those no longer evaluated (bit `i`: `estop::Held` `i`),
    /// which a warrant may name; then the 64-bit arming and the tag.
    pub fn status(&mut self, arming: u64, flags: u8, held: (u8, u8)) -> [u8; STATUS_LEN] {
        self.tx_seq += 1;
        let mut f = [0u8; STATUS_LEN];
        f[..2].copy_from_slice(&MAGIC);
        f[2] = VERSION;
        f[OFF_KIND] = KIND_STATUS;
        f[OFF_DEV..OFF_DEV + 4].copy_from_slice(&self.dev);
        f[OFF_BOOT..OFF_BOOT + 4].copy_from_slice(&self.boot.to_be_bytes());
        f[OFF_SEQ..OFF_SEQ + 8].copy_from_slice(&self.tx_seq.to_be_bytes());
        let challenge = if cfg!(feature = "estop-status-challenge-canary") { 0 } else { self.challenge.unwrap_or(0) };
        f[OFF_CTX..OFF_CTX + 4].copy_from_slice(&challenge.to_be_bytes());
        f[OFF_REASON] = flags;
        f[OFF_RSV] = held.0;
        f[OFF_RSV + 1] = held.1;
        f[OFF_STATUS_ARMING..OFF_STATUS_ARMING + 8].copy_from_slice(&arming.to_be_bytes());
        let body = STATUS_LEN - TAG_LEN;
        let full = hmac_sha256(&self.key, &[TAG_CONTEXT, &self.device, &f[..body]]);
        f[body..].copy_from_slice(&full[..TAG_LEN]);
        f
    }
}

/// The robot -> station frame kind. `parse` refuses it, so a STATUS reflected
/// back at the robot is not a frame of the operator's.
pub const KIND_STATUS: u8 = 0x81;

/// The flags byte of a STATUS frame.
pub mod status {
    pub const LATCHED: u8 = 1;
    pub const DEADMAN_ARMED: u8 = 2;
    pub const DEADMAN_FIRED: u8 = 4;
}

/// The HKDF salt of the stop key, derived from a keystore root with the
/// robot's device id as the info. No keystore handle is derived under it, so
/// no ring-3 holder of `keys` can name the stop key.
pub const KEY_CONTEXT: &[u8] = b"AZOS-ESTOP-KEY-v1";

/// Bytes the serial line keeps between two reads.
pub const LINE_BYTES: usize = 256;

/// AZES frames out of a byte stream (the UART line): the head is moved to the
/// next magic, a frame is offered once all of its bytes are in, and the
/// caller consumes it whole when its tag verified or one byte otherwise, so a
/// magic inside a forged frame cannot hide a real one behind it. Every loop
/// is bounded by [`LINE_BYTES`].
pub struct Assembler {
    buf: [u8; LINE_BYTES],
    len: usize,
}

impl Default for Assembler {
    fn default() -> Self {
        Self::new()
    }
}

impl Assembler {
    pub const fn new() -> Self {
        Self { buf: [0; LINE_BYTES], len: 0 }
    }

    /// The free tail, to read the line straight into; then [`Self::commit`].
    pub fn room(&mut self) -> &mut [u8] {
        &mut self.buf[self.len..]
    }

    pub fn commit(&mut self, n: usize) {
        self.len = (self.len + n).min(LINE_BYTES);
    }

    /// Copy what fits of `bytes`; how many were taken.
    pub fn push(&mut self, bytes: &[u8]) -> usize {
        let n = bytes.len().min(LINE_BYTES - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
        self.len += n;
        n
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Done with the frame of `len` bytes [`Self::frame`] offered: consumed
    /// whole when its tag verified, else one byte, so a frame whose tail holds
    /// the start of a real one does not swallow it.
    pub fn settle(&mut self, len: usize, verified: bool) {
        let whole = verified || cfg!(feature = "estop-line-skip-whole-canary");
        self.consume(if whole { len } else { 1 });
    }

    /// Drop the first `n` bytes.
    pub fn consume(&mut self, n: usize) {
        let n = n.min(self.len);
        self.buf.copy_within(n..self.len, 0);
        self.len -= n;
    }

    /// Drop the bytes before the next magic (a lone first magic byte at the
    /// end is kept: the rest of it may come with the next read).
    fn skip_to_magic(&mut self) {
        let mut at = 0;
        while at < self.len {
            if self.buf[at] == MAGIC[0] && (at + 1 == self.len || self.buf[at + 1] == MAGIC[1]) {
                break;
            }
            at += 1;
        }
        self.consume(at);
    }

    /// The whole frame at the head, after the bytes before the next magic are
    /// dropped; `None` while it is not all in.
    pub fn frame(&mut self) -> Option<&[u8]> {
        // Each turn drops at least one byte or leaves.
        let need = loop {
            self.skip_to_magic();
            if self.len <= OFF_KIND {
                return None;
            }
            match len_of(self.buf[OFF_KIND]) {
                Some(need) if self.len >= need => break need,
                Some(_) => return None,
                None => self.consume(1),
            }
        };
        Some(&self.buf[..need])
    }
}

/// What a frame must carry to take a receive slot: the device tag, the boot
/// id and a counter above the last verified one ([`Ingress::filter`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Filter {
    pub dev: [u8; 4],
    pub boot: u32,
    pub seq_floor: u64,
}

impl Ingress {
    /// The checks a frame passes before it takes a slot, as of now.
    pub fn filter(&self) -> Filter {
        Filter { dev: self.dev, boot: self.boot, seq_floor: self.seq_floor }
    }
}

/// The checks [`Ingress::step`] runs before the tag, alone: magic, version,
/// kind, exact length, reserved bytes, device tag, boot id, a counter above
/// the floor. No key, no hash: the transports run it on every frame.
pub fn prefilter(frame: &[u8], f: &Filter) -> Result<(), Why> {
    if cfg!(feature = "estop-ingress-no-push-filter-canary") {
        return Ok(());
    }
    let p = parse(frame)?;
    if p.dev != f.dev {
        return Err(Why::Device);
    }
    if p.boot != f.boot {
        return Err(Why::Boot);
    }
    if p.seq <= f.seq_floor {
        return Err(Why::Replay);
    }
    Ok(())
}

/// Is `frame` a STOP by its kind byte? The cheap look a pass takes to judge
/// stops before the rest of its frames.
pub fn is_stop(frame: &[u8]) -> bool {
    frame.len() > OFF_KIND && frame[..2] == MAGIC && frame[OFF_KIND] == KIND_STOP
}

/// What the verified sender's slot keeps when two of its frames meet there: a
/// STOP over anything, a RELEASE over a heartbeat (the station's heartbeats
/// keep coming while it sends the release), the newest of a rank.
fn rank(frame: &[u8]) -> u8 {
    match frame.get(OFF_KIND) {
        _ if is_stop(frame) => 2,
        Some(&KIND_RELEASE) if !cfg!(feature = "estop-ingress-release-displaced-canary") => 1,
        _ => 0,
    }
}

fn seq_of(frame: &[u8]) -> u64 {
    frame.get(OFF_SEQ..OFF_SEQ + 8).map_or(0, |b| be64(b, 0))
}

/// One received frame and where it came from (`S`, the transport's own).
#[derive(Clone, Copy)]
pub struct Received<S: Copy> {
    pub src: S,
    len: u8,
    buf: [u8; RELEASE_LEN],
}

impl<S: Copy> Received<S> {
    fn of(src: S, payload: &[u8]) -> Self {
        let mut r = Self { src, len: payload.len() as u8, buf: [0; RELEASE_LEN] };
        r.buf[..payload.len()].copy_from_slice(payload);
        r
    }

    pub fn frame(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }
}

/// Refusals a transport counted since the last pass, by code, with the
/// counter of the first one's frame.
#[derive(Clone, Copy)]
pub struct Drops {
    counts: [u32; refusal::CODES],
    detail: [u64; refusal::CODES],
}

impl Drops {
    const fn new() -> Self {
        Self { counts: [0; refusal::CODES], detail: [0; refusal::CODES] }
    }

    fn note(&mut self, code: u8, detail: u64) {
        if let Some(c) = self.counts.get_mut(code as usize) {
            if *c == 0 {
                self.detail[code as usize] = detail;
            }
            *c = c.saturating_add(1);
        }
    }

    /// `(code, how many, the first one's detail)` of every code counted.
    pub fn iter(&self) -> impl Iterator<Item = (u8, u32, u64)> + '_ {
        (0..refusal::CODES).filter(|&c| self.counts[c] != 0).map(|c| (c as u8, self.counts[c], self.detail[c]))
    }

    pub fn count(&self, code: u8) -> u32 {
        self.counts.get(code as usize).copied().unwrap_or(0)
    }
}

/// What a pass takes out of one [`Inbox`]: the verified sender's frame first,
/// then the STOPs, then the rest.
pub struct Taken<S: Copy, const N: usize> {
    frames: [Option<Received<S>>; N],
    peer: Option<Received<S>>,
    pub drops: Drops,
}

impl<S: Copy, const N: usize> Taken<S, N> {
    pub fn frames(&self) -> impl Iterator<Item = &Received<S>> + '_ {
        self.peer.iter().chain(self.frames.iter().flatten())
    }
}

/// One transport's frames since the last pass: `N` shared slots and one for
/// the sender whose tag last verified. A frame takes a slot only once it
/// passed [`prefilter`] against the [`Filter`] the pass published, so junk
/// never does; a STOP on full slots takes the place of a frame of another
/// kind; the verified sender's newest frame keeps its own slot (a STOP there
/// is not displaced by another kind, nor a RELEASE by a heartbeat: the frame
/// it does not displace takes a shared slot). Everything refused is counted by
/// code.
/// The pass judges at most `N + 1` frames of it, each with its tag.
#[derive(Clone, Copy)]
pub struct Inbox<S: Copy + PartialEq, const N: usize> {
    slots: [Option<Received<S>>; N],
    n: usize,
    peer_slot: Option<Received<S>>,
    peer: Option<S>,
    filter: Option<Filter>,
    drops: Drops,
}

impl<S: Copy + PartialEq, const N: usize> Default for Inbox<S, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: Copy + PartialEq, const N: usize> Inbox<S, N> {
    /// The most frames one pass takes out of it.
    pub const FRAMES_PER_PASS: usize = N + 1;

    /// Takes nothing until the pass publishes a [`Filter`]: no key, no slot.
    pub const fn new() -> Self {
        Self { slots: [None; N], n: 0, peer_slot: None, peer: None, filter: None, drops: Drops::new() }
    }

    /// What the next frames are held to, and who verified last.
    pub fn publish(&mut self, filter: Option<Filter>, peer: Option<S>) {
        self.filter = filter;
        self.peer = peer;
    }

    pub fn push(&mut self, src: S, payload: &[u8]) {
        if payload.len() > RELEASE_LEN {
            self.drops.note(why_code(Why::Length), 0);
            return;
        }
        let Some(filter) = self.filter else {
            self.drops.note(refusal::NO_KEY, 0);
            return;
        };
        if let Err(why) = prefilter(payload, &filter) {
            self.drops.note(why_code(why), seq_of(payload));
            return;
        }
        let r = Received::of(src, payload);
        let stop = is_stop(payload);
        if self.peer == Some(src) && !cfg!(feature = "estop-ingress-no-peer-slot-canary") {
            let held = self.peer_slot.as_ref().map_or(0, |h| rank(h.frame()));
            if rank(payload) >= held {
                if self.peer_slot.replace(r).is_some() {
                    self.drops.note(refusal::RING_FULL, seq_of(payload));
                }
                return;
            }
        }
        if self.n < N {
            self.slots[self.n] = Some(r);
            self.n += 1;
            return;
        }
        self.drops.note(refusal::RING_FULL, seq_of(payload));
        if stop && !cfg!(feature = "estop-ingress-arrival-order-canary") {
            if let Some(slot) = self.slots.iter_mut().find(|s| s.as_ref().is_some_and(|r| !is_stop(r.frame()))) {
                *slot = Some(r);
            }
        }
    }

    /// Everything since the last pass, and the inbox is empty again.
    pub fn take(&mut self) -> Taken<S, N> {
        let n = core::mem::take(&mut self.n);
        let mut frames = [None; N];
        if cfg!(feature = "estop-ingress-arrival-order-canary") {
            frames[..n].copy_from_slice(&self.slots[..n]);
        } else {
            let mut k = 0;
            for want_stop in [true, false] {
                for s in self.slots[..n].iter().flatten().filter(|s| is_stop(s.frame()) == want_stop) {
                    frames[k] = Some(*s);
                    k += 1;
                }
            }
        }
        self.slots = [None; N];
        Taken { frames, peer: self.peer_slot.take(), drops: core::mem::replace(&mut self.drops, Drops::new()) }
    }
}

/// One [`Inbox`] per transport (`transport() - 1`), so a flood on one cannot
/// take the slots of another.
#[derive(Clone, Copy)]
pub struct Lanes<S: Copy + PartialEq, const N: usize, const L: usize> {
    lanes: [Inbox<S, N>; L],
}

impl<S: Source + PartialEq, const N: usize, const L: usize> Default for Lanes<S, N, L> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: Source + PartialEq, const N: usize, const L: usize> Lanes<S, N, L> {
    /// The most frames one pass takes out of all of them.
    pub const FRAMES_PER_PASS: usize = (N + 1) * L;

    pub const fn new() -> Self {
        Self { lanes: [Inbox::new(); L] }
    }

    /// A transport without a lane drops the frame.
    pub fn push(&mut self, src: S, payload: &[u8]) {
        let i = if cfg!(feature = "estop-ingress-one-lane-canary") { 0 } else { (src.transport() as usize).wrapping_sub(1) };
        if let Some(lane) = self.lanes.get_mut(i) {
            lane.push(src, payload);
        }
    }

    pub fn lane(&mut self, i: usize) -> &mut Inbox<S, N> {
        &mut self.lanes[i]
    }
}

/// The dead-man: armed by a heartbeat that answered a current challenge,
/// fired by silence longer than its timeout. It fires once and stays disarmed
/// until the next such heartbeat, so a link that comes back arms it again.
pub struct Deadman {
    timeout: u64,
    last: Option<u64>,
}

impl Deadman {
    /// `timeout` in the caller's ticks.
    pub const fn new(timeout: u64) -> Self {
        Self { timeout, last: None }
    }

    pub fn feed(&mut self, now: u64) {
        self.last = Some(now);
    }

    pub fn armed(&self) -> bool {
        self.last.is_some()
    }

    /// True once when the silence since the last heartbeat passed the timeout.
    pub fn expired(&mut self, now: u64) -> bool {
        if cfg!(feature = "estop-deadman-off-canary") {
            return false;
        }
        match self.last {
            Some(t) if now.saturating_sub(t) > self.timeout => {
                self.last = None;
                true
            }
            _ => false,
        }
    }
}

/// At most one Ed25519 verification per `gap` ticks: a tag-valid flood of
/// releases (a stolen stop key) cannot hold the task in signature checks.
pub struct ReleaseGap {
    gap: u64,
    last: Option<u64>,
}

impl ReleaseGap {
    pub const fn new(gap: u64) -> Self {
        Self { gap, last: None }
    }

    /// May a verification run at `now`? Taking it starts the next gap.
    pub fn take(&mut self, now: u64) -> bool {
        let free = match self.last {
            Some(t) => now.saturating_sub(t) >= self.gap || cfg!(feature = "estop-ingress-release-gap-canary"),
            None => true,
        };
        if free {
            self.last = Some(now);
        }
        free
    }
}

/// Why the ingress refused something, as `Rule::EstopIngress` records it:
/// the frame's [`Why`] (1..=13), then what the kernel refused after the step.
pub mod refusal {
    /// A second release inside the gap, or in the same pass as another.
    pub const RELEASE_GAP: u8 = 14;
    pub const RELEASE_NOT_LATCHED: u8 = 15;
    /// The operator's warrant did not verify (the record's `ordinal` is the
    /// cause, `estop::ReleaseDenial::code`).
    pub const RELEASE_DENIED: u8 = 16;
    /// The latch was not armed at the warrant's arming when the rule ran: a
    /// stop landed while the warrant was verified.
    pub const RELEASE_RACED: u8 = 17;
    pub const RING_FULL: u8 = 18;
    pub const NO_KEY: u8 = 19;
    /// A RELEASE frame on a build without Kconfig `ESTOP_INGRESS_RELEASE`.
    pub const RELEASE_OFF: u8 = 20;
    /// The key is there and the entropy pool gave no boot id yet.
    pub const NO_ENTROPY: u8 = 21;
    /// Not a refusal: the warrant released the latch (an `Admit` record).
    pub const RELEASED: u8 = 22;
    /// A held source still asserted its condition: the latch took the next
    /// arming instead (the record's `ordinal` is that source's action code).
    pub const RELEASE_RELATCHED: u8 = 23;
    /// The warrant names a held source this kernel has none of.
    pub const RELEASE_UNKNOWN_SOURCE: u8 = 24;
    /// Codes [`super::DropLog`] counts.
    pub const CODES: usize = 25;

    /// The refusals of a RELEASE frame whose tag verified: each one is a
    /// record, not only the 1st, 10th, 100th...
    pub const fn of_a_release(code: u8) -> bool {
        matches!(code, 12 | 13 | RELEASE_GAP | RELEASE_NOT_LATCHED | RELEASE_OFF)
    }
}

/// The record code of a dropped frame.
pub const fn why_code(w: Why) -> u8 {
    match w {
        Why::Magic => 1,
        Why::Version => 2,
        Why::Kind => 3,
        Why::Length => 4,
        Why::Reserved => 5,
        Why::Device => 6,
        Why::Boot => 7,
        Why::Replay => 8,
        Why::Budget => 9,
        Why::BadTag => 10,
        Why::StaleChallenge => 11,
        Why::StaleArming => 12,
        Why::NonceAtFloor => 13,
    }
}

/// Refusals counted by code since boot, and the records they are owed: the
/// 1st, 10th, 100th... of each code, with its ordinal, so a flood costs a
/// handful of records and the record still says how large it was. A marker
/// waits until [`Self::flush`] has room for it, so none is lost to a pass
/// that reached more of them than it writes.
pub struct DropLog {
    counts: [u32; refusal::CODES],
    /// The next marker of each code, 0 past the last one a `u32` holds.
    next: [u32; refusal::CODES],
    /// Transport and detail of the refusal that reached `next`, until written.
    pending: [Option<(u32, u64)>; refusal::CODES],
    last: [(u32, u64); refusal::CODES],
    cursor: usize,
}

impl Default for DropLog {
    fn default() -> Self {
        Self::new()
    }
}

impl DropLog {
    pub const fn new() -> Self {
        Self {
            counts: [0; refusal::CODES],
            next: [1; refusal::CODES],
            pending: [None; refusal::CODES],
            last: [(0, 0); refusal::CODES],
            cursor: 0,
        }
    }

    /// Count `n` refusals of `code` on `transport`: how many there were before them.
    pub fn note_n(&mut self, code: u8, transport: u32, n: u32, detail: u64) -> u32 {
        let c = code as usize;
        let Some(count) = self.counts.get_mut(c) else { return u32::MAX };
        let prior = *count;
        *count = count.saturating_add(n);
        self.last[c] = (transport, detail);
        if self.pending[c].is_none() && self.next[c] != 0 && *count >= self.next[c] {
            self.pending[c] = Some((transport, detail));
        }
        prior
    }

    pub fn count(&self, code: u8) -> u32 {
        self.counts.get(code as usize).copied().unwrap_or(0)
    }

    /// Hand out the markers reached and not yet written, as many as `out`
    /// holds, the codes taken in turn: how many.
    pub fn flush(&mut self, out: &mut [Record]) -> usize {
        let mut k = 0;
        let mut step = 0;
        while step < refusal::CODES && k < out.len() {
            let c = (self.cursor + step) % refusal::CODES;
            step += 1;
            let Some((transport, detail)) = self.pending[c] else { continue };
            out[k] = Record { transport, why: c as u8, ordinal: self.next[c], detail };
            k += 1;
            self.next[c] = self.next[c].checked_mul(10).unwrap_or(0);
            self.pending[c] = (self.next[c] != 0 && self.counts[c] >= self.next[c]).then_some(self.last[c]);
        }
        self.cursor = (self.cursor + step) % refusal::CODES;
        if cfg!(feature = "estop-ingress-record-cap-canary") {
            self.pending = [None; refusal::CODES];
        }
        k
    }
}

/// Where a received frame came from, as far as the pass needs it.
pub trait Source: Copy {
    /// The record's subject: 1 Ethernet, 2 UDP, 3 the serial line.
    fn transport(&self) -> u32;
}

/// One `Rule::EstopIngress` record for the caller to write.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Record {
    pub transport: u32,
    pub why: u8,
    /// How many of `why` since boot, this one included.
    pub ordinal: u32,
    /// The frame's counter, the release's nonce, or 0.
    pub detail: u64,
}

/// The records one pass hands out at most, of each kind.
pub const PASS_RECORDS: usize = 8;

const NO_RECORD: Record = Record { transport: 0, why: 0, ordinal: 0, detail: 0 };

/// What a pass decided, for the caller to act on once its locks are dropped.
pub struct Verdicts<S: Copy> {
    /// The first verified STOP and its reason byte.
    pub stop: Option<(S, u8)>,
    /// The one release candidate of the pass, for the caller to verify and
    /// hand to the release rule ([`Judge`]).
    pub release: Option<(S, Release)>,
    /// The markers owed (the 1st, 10th, 100th... of each code).
    pub records: [Record; PASS_RECORDS],
    pub nrec: usize,
    /// The refusals of verified RELEASE frames that are not a marker, each
    /// one a record of its own ([`refusal::of_a_release`]); past
    /// [`PASS_RECORDS`] in one pass they are counted in `more_refused`.
    pub refused: [Record; PASS_RECORDS],
    pub nrefused: usize,
    pub more_refused: u32,
}

impl<S: Copy> Verdicts<S> {
    pub const fn new() -> Self {
        Self {
            stop: None,
            release: None,
            records: [NO_RECORD; PASS_RECORDS],
            nrec: 0,
            refused: [NO_RECORD; PASS_RECORDS],
            nrefused: 0,
            more_refused: 0,
        }
    }

    pub fn records(&self) -> &[Record] {
        &self.records[..self.nrec]
    }

    pub fn refused(&self) -> &[Record] {
        &self.refused[..self.nrefused]
    }
}

impl<S: Copy> Default for Verdicts<S> {
    fn default() -> Self {
        Self::new()
    }
}

/// Is the `n`th refusal of a code one of the markers (1, 10, 100...)?
const fn is_marker(n: u32) -> bool {
    let mut m = 1u32;
    loop {
        if n == m {
            return true;
        }
        match m.checked_mul(10) {
            Some(next) if next <= n => m = next,
            _ => return false,
        }
    }
}

/// The judgement a pass runs over its [`Ingress`]'s actions: the dead-man its
/// heartbeats feed, the release gap, and the refusals counted and picked for
/// the record.
///
/// A RELEASE frame whose tag verified, under the current arming and above the
/// nonce floor, on a latched robot, with Kconfig `ESTOP_INGRESS_RELEASE`, and
/// the first of its pass outside the release gap, goes out as the pass's
/// [`Verdicts::release`]. The tag only gates the Ed25519 verification: the
/// warrant (`AZOS-RELEASE-v3`) signs the arming itself, so a holder of the
/// stop key cannot move an honest signature to another arming.
pub struct Judge {
    pub deadman: Deadman,
    gap: ReleaseGap,
    drops: DropLog,
}

impl Judge {
    /// `deadman_timeout` and `release_gap` in the caller's ticks.
    pub const fn new(deadman_timeout: u64, release_gap: u64) -> Self {
        Self { deadman: Deadman::new(deadman_timeout), gap: ReleaseGap::new(release_gap), drops: DropLog::new() }
    }

    pub fn drops(&self) -> &DropLog {
        &self.drops
    }

    /// Count one refusal; the 1st, 10th, 100th... of a code is owed a record.
    pub fn refuse(&mut self, transport: u32, code: u8, detail: u64) {
        self.drops.note_n(code, transport, 1, detail);
    }

    /// [`Self::refuse`] a verified RELEASE frame: one that is not a marker is
    /// a record of the pass's own.
    fn refuse_release<S: Copy>(&mut self, transport: u32, code: u8, nonce: u64, out: &mut Verdicts<S>) {
        let n = self.drops.note_n(code, transport, 1, nonce).saturating_add(1);
        if is_marker(n) || cfg!(feature = "estop-ingress-release-metered-canary") {
            return;
        }
        match out.refused.get_mut(out.nrefused) {
            Some(slot) => {
                *slot = Record { transport, why: code, ordinal: n, detail: nonce };
                out.nrefused += 1;
            }
            None => out.more_refused = out.more_refused.saturating_add(1),
        }
    }

    /// Count what a transport refused since the last pass, one note per
    /// code; what came before the ingress was armed counts as `unarmed`
    /// ([`refusal::NO_KEY`] or [`refusal::NO_ENTROPY`]).
    pub fn refuse_drops(&mut self, transport: u32, drops: &Drops, unarmed: u8) {
        for (code, n, detail) in drops.iter() {
            let code = if code == refusal::NO_KEY { unarmed } else { code };
            self.drops.note_n(code, transport, n, detail);
        }
    }

    /// The records owed, as many as a pass writes.
    pub fn flush<S: Copy>(&mut self, out: &mut Verdicts<S>) {
        out.nrec = self.drops.flush(&mut out.records);
    }

    /// Judge one frame from `src`; `true` when its tag verified.
    #[allow(clippy::too_many_arguments)]
    pub fn judge<S: Source>(&mut self, ing: &mut Ingress, src: S, frame: &[u8], view: &View, latched: bool, now: u64,
                            out: &mut Verdicts<S>) -> bool {
        let t = src.transport();
        match ing.step(frame, view) {
            Action::Stop { reason } => {
                out.stop.get_or_insert((src, reason));
                true
            }
            Action::Heartbeat => {
                self.deadman.feed(now);
                true
            }
            Action::ReleaseCandidate(r) => {
                let on = cfg!(feature = "estop-ingress-release") || cfg!(feature = "estop-ingress-release-off-canary");
                if !latched {
                    self.refuse_release(t, refusal::RELEASE_NOT_LATCHED, r.nonce, out);
                } else if !on {
                    self.refuse_release(t, refusal::RELEASE_OFF, r.nonce, out);
                } else if out.release.is_some() || !self.gap.take(now) {
                    self.refuse_release(t, refusal::RELEASE_GAP, r.nonce, out);
                } else {
                    out.release = Some((src, r));
                }
                true
            }
            Action::Drop(why) => {
                let code = why_code(why);
                if refusal::of_a_release(code) && frame.get(OFF_KIND) == Some(&KIND_RELEASE) {
                    let nonce = frame.get(OFF_NONCE..OFF_NONCE + 8).map_or(0, |b| be64(b, 0));
                    self.refuse_release(t, code, nonce, out);
                } else {
                    self.refuse(t, code, seq_of(frame));
                }
                false
            }
        }
    }
}

// Bounded proofs (`cargo kani`, tests/host/estop-ingress-tests). HMAC-SHA256 is
// replaced by a function the prover picks freely (`kani_stub` of that crate,
// which keeps what it saw): each proof then holds for every tag function, and
// what it checks about the stub's call (key, device, body) is what ties the
// verdict to the frame's own bytes.
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    use crate::kani_stub::{hmac_stub, reset, seen};

    fn ingress() -> Ingress {
        let mac_budget: u32 = kani::any();
        kani::assume(mac_budget > 0);
        let mac_left: u32 = kani::any();
        kani::assume(mac_left <= mac_budget);
        Ingress {
            key: kani::any(),
            device: kani::any(),
            dev: kani::any(),
            boot: kani::any(),
            seq_floor: kani::any(),
            challenge: kani::any(),
            prev_challenge: kani::any(),
            mac_budget,
            mac_left,
            tx_seq: kani::any(),
        }
    }

    fn view() -> View {
        View { arming: kani::any(), nonce_floor: kani::any() }
    }

    /// The tag check the step ran, as the stub saw it: one call, over this
    /// ingress's key and device and this frame's bytes before the tag, and the
    /// frame's tag is the stub's answer.
    fn tag_was_verified(ing: &Ingress, frame: &[u8]) -> bool {
        let need = match frame.get(OFF_KIND).and_then(|&k| len_of(k)) {
            Some(n) if n == frame.len() => n,
            _ => return false,
        };
        let body = need - TAG_LEN;
        let s = seen();
        s.calls == 1
            && s.shape
            && s.key == ing.key
            && s.device == ing.device
            && s.body_len == body
            && s.body[..body] == frame[..body]
            && frame[body..] == s.out[..TAG_LEN]
    }

    fn seq_of(frame: &[u8]) -> u64 {
        be64(frame, OFF_SEQ)
    }

    /// `parse` is total over every byte string up to the largest a transport
    /// buffer holds, and what it accepts has the exact length of its kind.
    #[kani::proof]
    #[kani::unwind(10)]
    fn parse_is_total_over_a_fixed_buffer() {
        let buf: [u8; 208] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= buf.len());
        let frame = &buf[..n];
        if let Ok(f) = parse(frame) {
            let need = len_of(frame[OFF_KIND]).unwrap();
            assert!(n == need);
            assert!(f.body.len() + f.tag.len() == need);
            assert!(f.tag.len() == TAG_LEN);
            assert!(matches!(f.kind, Kind::Release) == (frame[OFF_KIND] == KIND_RELEASE));
            assert!(f.sig.len() == if matches!(f.kind, Kind::Release) { SIG_LEN } else { 0 });
        }
    }

    /// `step` is total over every frame up to 208 bytes and any state.
    #[kani::proof]
    #[kani::unwind(120)]
    #[kani::stub(hmac_sha256, hmac_stub)]
    fn step_is_total_over_a_fixed_buffer() {
        let buf: [u8; 208] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= buf.len());
        let mut ing = ingress();
        reset();
        let _ = ing.step(&buf[..n], &view());
        assert!(ing.mac_left <= ing.mac_budget);
    }

    /// No `Stop` (and no heartbeat, no release candidate) unless the frame's
    /// tag was checked against its own bytes and matched.
    #[kani::proof]
    #[kani::unwind(120)]
    #[kani::stub(hmac_sha256, hmac_stub)]
    fn no_stop_without_a_verified_tag() {
        let buf: [u8; RELEASE_LEN] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= buf.len());
        let frame = &buf[..n];
        let mut ing = ingress();
        reset();
        match ing.step(frame, &view()) {
            Action::Stop { .. } => {
                assert!(n > OFF_KIND && frame[OFF_KIND] == KIND_STOP);
                assert!(tag_was_verified(&ing, frame));
            }
            Action::Heartbeat => {
                assert!(n > OFF_KIND && frame[OFF_KIND] == KIND_HEARTBEAT);
                assert!(tag_was_verified(&ing, frame));
            }
            Action::ReleaseCandidate(_) => assert!(tag_was_verified(&ing, frame)),
            Action::Drop(_) => {}
        }
    }

    /// The sequence floor never goes down, and moves only to the `seq` of a
    /// frame whose tag verified and which was above it.
    #[kani::proof]
    #[kani::unwind(120)]
    #[kani::stub(hmac_sha256, hmac_stub)]
    fn the_sequence_floor_moves_only_after_a_verified_tag() {
        let buf: [u8; RELEASE_LEN] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= buf.len());
        let frame = &buf[..n];
        let mut ing = ingress();
        let before = ing.seq_floor;
        reset();
        let _ = ing.step(frame, &view());
        assert!(ing.seq_floor >= before);
        if ing.seq_floor != before {
            assert!(tag_was_verified(&ing, frame));
            assert!(ing.seq_floor == seq_of(frame));
            assert!(ing.seq_floor > before);
        }
    }

    /// The step never releases: a RELEASE frame yields at most a candidate for
    /// the signature check, and only under a verified tag, the current arming
    /// and a nonce above the floor; every other kind yields none. `Action` has
    /// no variant that clears the latch (the match below is exhaustive).
    #[kani::proof]
    #[kani::unwind(120)]
    #[kani::stub(hmac_sha256, hmac_stub)]
    fn the_step_never_releases() {
        let buf: [u8; RELEASE_LEN] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= buf.len());
        let frame = &buf[..n];
        let v = view();
        let mut ing = ingress();
        reset();
        match ing.step(frame, &v) {
            Action::ReleaseCandidate(r) => {
                assert!(n == RELEASE_LEN && frame[OFF_KIND] == KIND_RELEASE);
                assert!(tag_was_verified(&ing, frame));
                assert!(r.arming == v.arming && be64(frame, OFF_ARMING) == v.arming);
                assert!(r.nonce > v.nonce_floor && be64(frame, OFF_NONCE) == r.nonce);
                assert!(r.sig[..] == frame[OFF_SIG..OFF_SIG + SIG_LEN]);
            }
            Action::Stop { .. } | Action::Heartbeat => {
                assert!(n >= OFF_KIND + 1 && frame[OFF_KIND] != KIND_RELEASE);
            }
            Action::Drop(_) => {}
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    struct Via(u32);

    impl Source for Via {
        fn transport(&self) -> u32 {
            self.0
        }
    }

    /// The pass hands out a release only for a RELEASE frame its step made a
    /// candidate of (the harness above), on a latched robot, with Kconfig
    /// `ESTOP_INGRESS_RELEASE`, outside the release gap, and at most one per
    /// pass; with the option off, never.
    #[kani::proof]
    #[kani::unwind(120)]
    #[kani::stub(hmac_sha256, hmac_stub)]
    fn the_judge_hands_out_a_release_only_latched_with_the_option_and_once_per_gap() {
        let buf: [u8; RELEASE_LEN] = kani::any();
        let v = view();
        let latched: bool = kani::any();
        let gap: u64 = kani::any();
        let last: Option<u64> = kani::any();
        let now: u64 = kani::any();
        let mut j = Judge::new(kani::any(), gap);
        j.gap.last = last;
        let mut ing = ingress();
        let mut out = Verdicts::new();
        let had: bool = kani::any();
        if had {
            out.release = Some((Via(1), Release { arming: kani::any(), past: kani::any(), nonce: kani::any(), sig: [0; SIG_LEN] }));
        }
        reset();
        j.judge(&mut ing, Via(2), &buf, &v, latched, now, &mut out);
        match out.release {
            Some((Via(2), r)) => {
                assert!(cfg!(feature = "estop-ingress-release"));
                assert!(latched && !had);
                assert!(last.map_or(true, |t| now.saturating_sub(t) >= gap));
                assert!(tag_was_verified(&ing, &buf) && buf[OFF_KIND] == KIND_RELEASE);
                assert!(r.arming == v.arming && r.nonce > v.nonce_floor);
                assert!(r.arming == be64(&buf, OFF_ARMING) && r.sig[..] == buf[OFF_SIG..OFF_SIG + SIG_LEN]);
                assert!(r.past == buf[OFF_PAST]);
            }
            Some(_) => assert!(had),
            None => {}
        }
    }
}
