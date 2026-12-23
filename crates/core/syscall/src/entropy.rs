// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 read of the kernel entropy pool. Unseeded is refused on every build: `fill` writes nothing, and there is no counter-derived fallback. The answer is `NOT_READY` until `feed` seeds the pool.
//! `feed` needs `WRITE`. Words count toward a seed only when Kconfig `ENTROPY_RING3_FEED` is `credit`. The first feed of a boot is said on the console.
//! The first refusal of a boot is recorded durably (`SAFETY_ENTROPY_UNSEEDED_REFUSED`, and `[ENTROPY] REFUSED: ring-3 read` on the console). Later refusals only count.
//! A missing fill hook fails closed, the same answer as an unseeded pool.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use azos_abi::cap::CapPerms;
use azos_crypto::seed_policy::{verdict, Posture, Use, Verdict};
use azos_devif::entropy::{DRAW_WORDS, FEED_WORDS};
use azos_devif::{outcome, Out};
use azos_sync::SpinLock;

use crate::khost::Caller;

const DRAW_BYTES: usize = DRAW_WORDS * 8;

/// An empty buffer probes readiness. A nonempty draw returns the strength of the supplied bytes.
static ENTROPY_FILL_HOOK: SpinLock<Option<fn(&mut [u8]) -> bool>> = SpinLock::new(None);

/// Records the first unseeded refusal of a boot. Called with the caller's TID.
static ENTROPY_REFUSED_RECORDER: SpinLock<Option<fn(u32)>> = SpinLock::new(None);

/// Mixes bytes a ring-3 source fed in. The second argument is its TID. Credited as Kconfig `ENTROPY_RING3_FEED` says.
static ENTROPY_MIX_HOOK: SpinLock<Option<fn(&[u8], u32)>> = SpinLock::new(None);

static REFUSAL_RECORDED: AtomicBool = AtomicBool::new(false);

static REFUSALS: AtomicU32 = AtomicU32::new(0);

/// Install the pool reader, the refusal recorder and the mixer. Once at boot, after the pool has been seeded or failed to seed.
pub fn set_entropy_hooks(fill: fn(&mut [u8]) -> bool, refused: fn(u32), mix: fn(&[u8], u32)) {
    *ENTROPY_FILL_HOOK.lock() = Some(fill);
    *ENTROPY_REFUSED_RECORDER.lock() = Some(refused);
    *ENTROPY_MIX_HOOK.lock() = Some(mix);
}

/// The installed facade writes the whole buffer and reports the strength of that draw.
pub(crate) fn kernel_fill_hook() -> Option<fn(&mut [u8]) -> bool> {
    *ENTROPY_FILL_HOOK.lock()
}

/// A secret use draws only when the profile's policy allows it with the pool as it is. A refusal is counted and the first of a boot is recorded.
/// `tid` is the asking task, 0 for the kernel itself.
pub(crate) fn fill_for(what: Use, tid: u32, buf: &mut [u8]) -> bool {
    fill_with(Posture::from_fail_closed(azos_limits::ENTROPY_UNSEEDED_FAIL_CLOSED), what, tid, buf)
}

pub(crate) fn fill_with(posture: Posture, what: Use, tid: u32, buf: &mut [u8]) -> bool {
    let Some(fill) = kernel_fill_hook() else {
        note_unseeded_refusal(tid);
        return false;
    };
    if verdict(posture, fill(&mut []), what) != Verdict::Allowed {
        note_unseeded_refusal(tid);
        return false;
    }
    fill(buf)
}

/// Unseeded refusals this boot (the recorded first one included).
pub fn entropy_refusals() -> u32 {
    REFUSALS.load(Ordering::Relaxed)
}

#[cfg(test)]
pub fn __entropy_clear_for_tests() {
    *ENTROPY_FILL_HOOK.lock() = None;
    *ENTROPY_REFUSED_RECORDER.lock() = None;
    *ENTROPY_MIX_HOOK.lock() = None;
    REFUSAL_RECORDED.store(false, Ordering::Relaxed);
    REFUSALS.store(0, Ordering::Relaxed);
}

fn note_unseeded_refusal(tid: u32) {
    REFUSALS.fetch_add(1, Ordering::Relaxed);
    if REFUSAL_RECORDED.swap(true, Ordering::AcqRel) {
        return;
    }
    let rec = *ENTROPY_REFUSED_RECORDER.lock();
    if let Some(f) = rec {
        f(tid);
    }
}

/// Overwrite `buf` with zeros in a way the optimiser may not drop.
fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned `&mut u8`.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

pub struct Server(pub Caller);

impl azos_devif::Entropy for Server {
    /// `READ` first, so a missing right learns nothing about the pool (one denial record). Then the range. Unseeded or no hook is `NOT_READY` with nothing written; otherwise generator output.
    fn draw(&mut self, words: u32) -> Out<[u64; DRAW_WORDS]> {
        if !self.0.allows(CapPerms::READ) {
            self.0.deny(CapPerms::READ);
            return Out::err(outcome::DENIED);
        }
        if words == 0 || words as usize > DRAW_WORDS {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        let len = words as usize * 8;
        let mut buf = [0u8; DRAW_BYTES];
        if !fill_for(Use::Transport, self.0.tid, &mut buf[..len]) {
            wipe(&mut buf);
            return Out::err(outcome::NOT_READY);
        }
        let mut out = [0u64; DRAW_WORDS];
        for (o, c) in out.iter_mut().zip(buf[..len].chunks_exact(8)) {
            *o = u64::from_le_bytes(c.try_into().unwrap_or([0; 8]));
        }
        wipe(&mut buf);
        Out::ok(out)
    }

    /// `WRITE` first (a denial record on refusal), then the range. Words go to the pool, credited. No mixer is `NOT_READY`, nothing mixed.
    fn feed(&mut self, words: [u64; FEED_WORDS], n: u32) -> Out<()> {
        if !self.0.allows(CapPerms::WRITE) {
            self.0.deny(CapPerms::WRITE);
            return Out::err(outcome::DENIED);
        }
        if n == 0 || n as usize > FEED_WORDS {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        let Some(mix) = *ENTROPY_MIX_HOOK.lock() else { return Out::err(outcome::NOT_READY) };
        let mut buf = [0u8; FEED_WORDS * 8];
        for (c, w) in buf.chunks_exact_mut(8).zip(words.iter()) {
            c.copy_from_slice(&w.to_le_bytes());
        }
        mix(&buf[..n as usize * 8], self.0.tid);
        wipe(&mut buf);
        Out::ok(())
    }
}

