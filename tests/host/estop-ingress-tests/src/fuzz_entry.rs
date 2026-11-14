// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Entry of `tests/fuzz/estop-ingress-fuzz` (`estop_ingress`) and its replay in
//! this suite: `Ingress::step` under a fixed key, device and boot, over a
//! stream of frames chosen by the fuzzer.
//!
//! Input: records `[ctl, len, bytes...]`, at most [`MAX_FRAMES`], each frame at
//! most [`MAX_FRAME`] bytes. `ctl` shapes the frame so the fuzzer reaches the
//! states behind the filters: bit 0 writes the magic, version, device tag and
//! boot of this robot, bit 1 writes a correct tag over a frame whose length
//! is its kind's, bit 2 starts a new pass, bit 3 announces the frame's context
//! word as the challenge, bit 4 picks the release view's arming (the frame's
//! own or 7), bits 5-6 its nonce floor (10, the frame's nonce less one, or its
//! nonce), bit 7 says the latch holds. Every frame also goes through a
//! [`Judge`] on a twin of the ingress, 600 ticks after the one before, with a
//! release gap of 1000.
//!
//! The oracle is written here from the frame layout, not from the module: a tag
//! computed with the same key, the device and boot compared as bytes. It checks
//! per step that
//!  - no `Stop`, `Heartbeat` or `ReleaseCandidate` comes out of a frame without
//!    a valid tag, this robot's device tag and boot, and a `seq` above the floor;
//!  - a `ReleaseCandidate` is a RELEASE frame under the view's arming and a
//!    nonce above its floor, and nothing else is one (there is no release);
//!  - the sequence floor moves only on a frame whose tag verified, and only up;
//!  - a frame that is not a whole frame of this robot spends no tag verification, and a pass
//!    never spends more than its budget;
//!  - the pass hands out a release exactly when the step made a candidate, the
//!    latch holds, Kconfig `ESTOP_INGRESS_RELEASE` is on, the gap has passed
//!    since the last one handed out and none was this pass, and then it is
//!    that candidate;
//! and a panic anywhere is a finding. The loop is bounded by construction.

use crate::estop_ingress::*;
use azos_crypto::hkdf::hmac_sha256;

pub const MAX_FRAMES: usize = 24;
pub const MAX_FRAME: usize = 160;
pub const KEY: [u8; KEY_BYTES] = [0x5a; KEY_BYTES];
pub const DEVICE: [u8; DEVICE_ID_BYTES] = *b"azos-robot-00001";
pub const BOOT: u32 = 0xB007_0001;
pub const BUDGET: u32 = 4;
pub const ARMING: u64 = 7;
pub const NONCE_FLOOR: u64 = 10;
pub const RELEASE_GAP: u64 = 1_000;
const TICKS_PER_FRAME: u64 = 600;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Src;

impl Source for Src {
    fn transport(&self) -> u32 {
        1
    }
}

fn tag16(body: &[u8]) -> [u8; TAG_LEN] {
    let full = hmac_sha256(&KEY, &[TAG_CONTEXT, &DEVICE, body]);
    let mut t = [0u8; TAG_LEN];
    t.copy_from_slice(&full[..TAG_LEN]);
    t
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().unwrap())
}

fn be64(b: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(b[at..at + 8].try_into().unwrap())
}

/// The frame is of a kind and the exact length of that kind, and carries the
/// tag of the key over its bytes before the tag.
fn tag_valid(f: &[u8]) -> bool {
    match f.get(3).and_then(|&k| len_of(k)) {
        Some(n) if n == f.len() => f[n - TAG_LEN..] == tag16(&f[..n - TAG_LEN]),
        _ => false,
    }
}

fn ours(f: &[u8]) -> bool {
    f.len() >= 12 && f[..2] == MAGIC && f[2] == VERSION && f[4..8] == device_tag(&DEVICE) && be32(f, 8) == BOOT
}

/// Which actions an input produced.
#[derive(Default, Clone, Copy)]
pub struct Reached {
    pub stop: bool,
    pub heartbeat: bool,
    pub release_candidate: bool,
    pub release: bool,
}

/// A whole frame of this robot, with its reserved bytes clear and a `seq` above
/// the floor: the step has no reason left to refuse it before the tag check.
fn reaches_the_tag_check(f: &[u8], floor: u64) -> bool {
    let whole = f.get(3).and_then(|&k| len_of(k)) == Some(f.len());
    if !(whole && ours(f) && be64(f, 12) > floor) {
        return false;
    }
    match f[3] {
        KIND_RELEASE => f[37..40].iter().all(|&b| b == 0),
        kind => f[25..32].iter().all(|&b| b == 0) && (kind == KIND_STOP || f[24] == 0),
    }
}

pub fn estop_ingress(data: &[u8]) -> Reached {
    let mut reached = Reached::default();
    let mut ing = Ingress::new(KEY, DEVICE, BOOT, BUDGET).unwrap();
    let mut twin = Ingress::new(KEY, DEVICE, BOOT, BUDGET).unwrap();
    let mut judge = Judge::new(u64::MAX, RELEASE_GAP);
    let mut out = Verdicts::<Src>::new();
    let mut last_release: Option<u64> = None;
    let mut at = 0;
    let mut steps = 0usize;
    let mut spent_in_pass = 0u32;
    let (mut challenge, mut prev_challenge) = (None, None);
    while at + 2 <= data.len() && steps < MAX_FRAMES {
        let (ctl, len) = (data[at], (data[at + 1] as usize).min(MAX_FRAME));
        let end = (at + 2 + len).min(data.len());
        let mut f = data[at + 2..end].to_vec();
        at = end;
        steps += 1;

        if ctl & 1 != 0 && f.len() >= 12 {
            f[..2].copy_from_slice(&MAGIC);
            f[2] = VERSION;
            f[4..8].copy_from_slice(&device_tag(&DEVICE));
            f[8..12].copy_from_slice(&BOOT.to_be_bytes());
        }
        if ctl & 2 != 0 {
            if let Some(n) = f.get(3).and_then(|&k| len_of(k)) {
                f.resize(n, 0);
                let t = tag16(&f[..n - TAG_LEN]);
                f[n - TAG_LEN..].copy_from_slice(&t);
            }
        }
        if ctl & 4 != 0 {
            ing.begin_pass();
            twin.begin_pass();
            out = Verdicts::new();
            spent_in_pass = 0;
        }
        if ctl & 8 != 0 && f.len() >= 24 {
            ing.rotate_challenge(be32(&f, 20));
            twin.rotate_challenge(be32(&f, 20));
            prev_challenge = challenge;
            challenge = Some(be32(&f, 20));
        }
        let release_like = f.len() >= 36;
        let view = View {
            arming: if ctl & 0x10 != 0 && f.len() >= 28 { be64(&f, 20) } else { ARMING },
            nonce_floor: match (ctl >> 5) & 3 {
                1 if release_like => be64(&f, 28).wrapping_sub(1),
                2 if release_like => be64(&f, 28),
                _ => NONCE_FLOOR,
            },
        };
        let latched = ctl & 0x80 != 0;
        let now = steps as u64 * TICKS_PER_FRAME;

        let floor = ing.seq_floor();
        let macs = ing.macs_spent();
        let act = ing.step(&f, &view);
        let had = out.release.is_some();
        judge.judge(&mut twin, Src, &f, &view, latched, now, &mut out);
        let spent = ing.macs_spent() - macs;
        let spent_in_pass_before = spent_in_pass;
        let valid = tag_valid(&f);
        let accepted = valid && reaches_the_tag_check(&f, floor);

        assert!(spent <= 1, "one frame spent {spent} tag verifications");
        spent_in_pass += spent;
        assert!(spent_in_pass <= BUDGET && ing.macs_spent() <= BUDGET, "a pass spent past its budget");
        assert!(ing.seq_floor() >= floor, "the sequence floor went down");
        if ing.seq_floor() != floor {
            assert!(valid && ours(&f), "the sequence floor moved on a frame that did not verify");
            assert_eq!(ing.seq_floor(), be64(&f, 12));
        }
        if reaches_the_tag_check(&f, floor) {
            if spent_in_pass_before < BUDGET {
                assert_eq!(spent, 1, "a frame past the filters was not checked within the budget");
            } else {
                assert!(spent == 0 && act == Action::Drop(Why::Budget), "a frame was checked past the pass budget");
            }
        }
        if !ours(&f) || f.get(3).and_then(|&k| len_of(k)) != Some(f.len()) {
            assert_eq!(spent, 0, "a frame that is not this robot's whole frame cost a tag verification");
        }
        match act {
            Action::Stop { .. } => {
                reached.stop = true;
                assert!(accepted && f[3] == KIND_STOP, "a stop without a valid tag for this robot");
            }
            Action::Heartbeat => {
                reached.heartbeat = true;
                assert!(accepted && f[3] == KIND_HEARTBEAT, "a heartbeat without a valid tag for this robot");
                assert!(
                    [challenge, prev_challenge].contains(&Some(be32(&f, 20))),
                    "a heartbeat answered a challenge that is not current"
                );
            }
            Action::ReleaseCandidate(r) => {
                reached.release_candidate = true;
                assert!(accepted && f[3] == KIND_RELEASE, "a release candidate without a valid tag for this robot");
                assert!(r.arming == view.arming && r.nonce > view.nonce_floor);
                assert_eq!(r.arming, be64(&f, 20));
                assert_eq!(r.nonce, be64(&f, 28));
                assert_eq!(r.past, f[36]);
                assert_eq!(r.sig[..], f[40..104]);
            }
            Action::Drop(_) => {}
        }
        let gap_free = last_release.map_or(true, |t| now - t >= RELEASE_GAP);
        let due = matches!(act, Action::ReleaseCandidate(_))
            && latched
            && cfg!(feature = "estop-ingress-release")
            && gap_free
            && !had;
        if due {
            reached.release = true;
            last_release = Some(now);
            assert!(matches!((act, out.release), (Action::ReleaseCandidate(c), Some((_, r))) if r == c),
                    "a candidate that was due did not go out as itself");
        } else if !had {
            assert!(out.release.is_none(), "a release went out that was not due");
        }
    }
    assert!(steps <= MAX_FRAMES);
    reached
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn inputs() -> Vec<(String, Vec<u8>)> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/estop-ingress-fuzz");
        let mut v = Vec::new();
        for set in ["corpus", "regressions"] {
            let Ok(rd) = std::fs::read_dir(root.join(set).join("estop_ingress")) else { continue };
            for e in rd.filter_map(|e| e.ok()).filter(|e| e.path().is_file()) {
                v.push((e.path().display().to_string(), std::fs::read(e.path()).unwrap()));
            }
        }
        v.sort();
        v
    }

    /// Every checked-in input runs clean; an empty set is a failure, not a pass.
    #[test]
    fn the_checked_in_inputs_replay_clean() {
        let all = inputs();
        assert!(all.len() >= 8, "only {} checked-in inputs", all.len());
        for (name, bytes) in &all {
            let r = std::panic::catch_unwind(|| {
                estop_ingress(bytes);
            });
            assert!(r.is_ok(), "replay input that failed: {name}");
        }
    }

    /// The seeds reach the states the oracle guards: a stop, a heartbeat, a
    /// release candidate and (with Kconfig `ESTOP_INGRESS_RELEASE`) a release
    /// handed out are each produced by some input, so the asserts above are
    /// exercised and not vacuous.
    #[test]
    fn the_seeds_reach_a_stop_a_heartbeat_and_a_release_candidate() {
        let (mut stop, mut hb, mut cand, mut rel) = (false, false, false, false);
        for (_, bytes) in inputs() {
            let r = estop_ingress(&bytes);
            (stop, hb, cand, rel) = (stop | r.stop, hb | r.heartbeat, cand | r.release_candidate, rel | r.release);
        }
        assert!(stop && hb && cand, "stop {stop}, heartbeat {hb}, release candidate {cand}");
        assert_eq!(rel, cfg!(feature = "estop-ingress-release"), "a release handed out: {rel}");
    }
}
