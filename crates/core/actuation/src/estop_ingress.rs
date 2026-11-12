// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The AZES v1 frame of the e-stop ingress (Kconfig `ESTOP_INGRESS`), parsed
//! and judged without touching anything: `step` returns an [`Action`] and the
//! caller acts on it. Nothing here calls the latch, so no input can release
//! it; a RELEASE frame yields at most a [`Release`] candidate whose Ed25519
//! warrant the caller still has to verify through the operator release.
//!
//! No allocation, no recursion, no loop over an attacker-chosen length: every
//! loop is over the fixed bytes of one frame.

use azos_crypto::ct::ct_eq;
use azos_crypto::hkdf::hmac_sha256;
use azos_crypto::sha256::sha256;

pub const MAGIC: [u8; 2] = *b"AE";
pub const VERSION: u8 = 1;
pub const KIND_STOP: u8 = 1;
pub const KIND_HEARTBEAT: u8 = 2;
pub const KIND_RELEASE: u8 = 3;
/// STOP and HEARTBEAT.
pub const SHORT_LEN: usize = 48;
pub const RELEASE_LEN: usize = 112;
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
const OFF_NONCE: usize = 24;
const OFF_SIG: usize = 32;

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
    pub arming: u32,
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
    /// The arming counter the latch is in.
    pub arming: u32,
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
    if !release {
        let heartbeat_reason = matches!(kind, Kind::Heartbeat) && reason != 0;
        let rsv_set = buf[OFF_RSV..OFF_SIG].iter().any(|&b| b != 0);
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
        ctx: be32(buf, OFF_CTX),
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
                if f.ctx != view.arming && !cfg!(feature = "estop-ingress-no-arming-canary") {
                    return Action::Drop(Why::StaleArming);
                }
                if f.nonce <= view.nonce_floor && !cfg!(feature = "estop-ingress-nonce-floor-canary") {
                    return Action::Drop(Why::NonceAtFloor);
                }
                let mut sig = [0u8; SIG_LEN];
                sig.copy_from_slice(f.sig);
                Action::ReleaseCandidate(Release { arming: f.ctx, nonce: f.nonce, sig })
            }
        }
    }
}

// Bounded proofs (`cargo kani`, tests/host/estop-ingress-tests). HMAC-SHA256 is
// replaced by a function the prover picks freely: each proof then holds for
// every tag function, and what it checks about the stub's call (key, device,
// body) is what ties the verdict to the frame's own bytes.
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    static mut CALLS: u32 = 0;
    static mut OUT: [u8; KEY_BYTES] = [0; KEY_BYTES];
    static mut SEEN_KEY: [u8; KEY_BYTES] = [0; KEY_BYTES];
    static mut SEEN_DEVICE: [u8; DEVICE_ID_BYTES] = [0; DEVICE_ID_BYTES];
    static mut SEEN_BODY: [u8; RELEASE_LEN] = [0; RELEASE_LEN];
    static mut SEEN_BODY_LEN: usize = 0;
    static mut SEEN_SHAPE: bool = false;

    fn hmac_stub(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        let out: [u8; 32] = kani::any();
        // SAFETY: the proofs run one thread.
        unsafe {
            CALLS += 1;
            OUT = out;
            SEEN_SHAPE = key.len() == KEY_BYTES
                && parts.len() == 3
                && parts[0] == TAG_CONTEXT
                && parts[1].len() == DEVICE_ID_BYTES
                && parts[2].len() <= RELEASE_LEN;
            if SEEN_SHAPE {
                core::ptr::copy_nonoverlapping(key.as_ptr(), core::ptr::addr_of_mut!(SEEN_KEY) as *mut u8, KEY_BYTES);
                core::ptr::copy_nonoverlapping(
                    parts[1].as_ptr(),
                    core::ptr::addr_of_mut!(SEEN_DEVICE) as *mut u8,
                    DEVICE_ID_BYTES,
                );
                SEEN_BODY_LEN = parts[2].len();
                core::ptr::copy_nonoverlapping(
                    parts[2].as_ptr(),
                    core::ptr::addr_of_mut!(SEEN_BODY) as *mut u8,
                    parts[2].len(),
                );
            }
        }
        out
    }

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
        // SAFETY: the proofs run one thread.
        let (calls, shape, key, device, seen_len, seen_body, out) =
            unsafe { (CALLS, SEEN_SHAPE, SEEN_KEY, SEEN_DEVICE, SEEN_BODY_LEN, SEEN_BODY, OUT) };
        calls == 1
            && shape
            && key == ing.key
            && device == ing.device
            && seen_len == body
            && seen_body[..body] == frame[..body]
            && frame[body..] == out[..TAG_LEN]
    }

    fn seq_of(frame: &[u8]) -> u64 {
        be64(frame, OFF_SEQ)
    }

    fn reset() {
        // SAFETY: the proofs run one thread.
        unsafe { CALLS = 0 }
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
    #[kani::unwind(100)]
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
    #[kani::unwind(100)]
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
    #[kani::unwind(100)]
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
    #[kani::unwind(100)]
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
                assert!(r.arming == v.arming && be32(frame, OFF_CTX) == v.arming);
                assert!(r.nonce > v.nonce_floor && be64(frame, OFF_NONCE) == r.nonce);
                assert!(r.sig[..] == frame[OFF_SIG..OFF_SIG + SIG_LEN]);
            }
            Action::Stop { .. } | Action::Heartbeat => {
                assert!(n >= OFF_KIND + 1 && frame[OFF_KIND] != KIND_RELEASE);
            }
            Action::Drop(_) => {}
        }
    }
}
