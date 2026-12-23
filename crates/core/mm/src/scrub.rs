// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Two periodic reads of RAM, both bounded by a frame budget per call and run by the reclaim task, never on a real-time CPU.
//! The immutable check needs no ECC: the frames of a kept program image (`image_frames`) never change after the load that verified them, so
//! they are registered with the SHA-256 of their contents. A frame that no longer matches is retired, its image is no longer [`intact`], and the
//! next start of that program reads and verifies the file again.
//! The patrol reads every managed frame once per period so an ECC controller reports what it finds; without an error source it does nothing.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use azos_arch::mmu::PAGE_SIZE;
use azos_crypto::sha256::Sha256;
use azos_sync::SpinLock;

use crate::addr::PhysAddr;
use crate::cow_table::{page_addref, page_decref};
use crate::frame::{F_PINNED, F_RESERVED, F_RETIRED};
use crate::pmm;
use crate::retire::{retire, Cause};

const IMMUTABLE_MAX: usize = azos_limits::MM_IMMUTABLE_MAX as usize;

#[derive(Clone, Copy)]
struct Entry {
    owner: usize,
    phys: usize,
    digest: [u8; 32],
    /// It no longer matched. The row stays until its owner forgets it.
    bad: bool,
}

struct Table {
    rows: [Option<Entry>; IMMUTABLE_MAX],
    cursor: usize,
}

static IMMUTABLE: SpinLock<Table> = SpinLock::new(Table { rows: [None; IMMUTABLE_MAX], cursor: 0 });

/// Register the frame at `phys` of `owner` (its record frame) with the hash of its page. The owner calls [`forget_immutable`] before it gives a
/// frame back. `false`: not a managed frame, already registered for this owner, or the table is full.
pub fn register_immutable(owner: usize, phys: usize, digest: [u8; 32]) -> bool {
    if phys % PAGE_SIZE != 0 || pmm::frame_state(phys).is_none() {
        return false;
    }
    let mut t = IMMUTABLE.lock();
    if t.rows.iter().flatten().any(|e| (e.owner, e.phys) == (owner, phys)) {
        return false;
    }
    let Some(slot) = t.rows.iter_mut().find(|r| r.is_none()) else { return false };
    *slot = Some(Entry { owner, phys, digest, bad: false });
    true
}

/// Hash the frame as it is now and register it. `false` with nothing hashed when no pass would read it: no room, or `MM_SCRUB_FRAMES` 0.
pub(crate) fn watch(owner: usize, phys: usize) -> bool {
    if azos_limits::MM_SCRUB_FRAMES == 0 || IMMUTABLE.lock().rows.iter().all(Option::is_some) {
        return false;
    }
    register_immutable(owner, phys, page_hash(phys))
}

/// Forget every frame of `owner`.
pub fn forget_immutable(owner: usize) {
    for r in IMMUTABLE.lock().rows.iter_mut() {
        if r.is_some_and(|e| e.owner == owner) {
            *r = None;
        }
    }
}

/// No frame of `owner` was found changed. A changed one says no here whether or not the retirement cap let it go out of service.
pub fn intact(owner: usize) -> bool {
    !IMMUTABLE.lock().rows.iter().flatten().any(|e| e.bad && e.owner == owner)
}

fn page_hash(phys: usize) -> [u8; 32] {
    let mut h = Sha256::new();
    let (mut words, mut bytes) = ([0u64; 32], [0u8; 256]);
    for off in (0..PAGE_SIZE).step_by(bytes.len()) {
        pmm::peek(phys, off, &mut words);
        for (b, w) in bytes.chunks_exact_mut(8).zip(words) {
            b.copy_from_slice(&w.to_ne_bytes());
        }
        h.update(&bytes);
    }
    h.finalize()
}

/// Check up to `max` registered frames from where the last call stopped. A frame that differs is retired, its owner stops being [`intact`], and
/// `on_mismatch` gets it once. Returns how many were checked.
///
/// Canary `scrub-skip-canary`: nothing is checked.
pub fn check_immutable(max: usize, mut on_mismatch: impl FnMut(usize)) -> usize {
    if cfg!(feature = "scrub-skip-canary") {
        return 0;
    }
    let mut checked = 0;
    let mut remaining = IMMUTABLE_MAX;
    while checked < max && remaining > 0 {
        let (i, e) = {
            let mut t = IMMUTABLE.lock();
            let n = t.rows.len();
            let Some(offset) = (0..remaining).find(|&k| t.rows[(t.cursor + k) % n].is_some_and(|e| !e.bad)) else { return checked };
            let i = (t.cursor + offset) % n;
            remaining -= offset + 1;
            t.cursor = (i + 1) % n;
            let Some(e) = t.rows[i] else { continue };
            // A registered frame is still its owner's here. The reference keeps it, and every writer copying, while the hash runs unlocked.
            if page_addref(e.phys).is_err() { continue; }
            (i, e)
        };
        checked += 1;
        if page_hash(e.phys) != e.digest {
            if let Some(r) = IMMUTABLE.lock().rows[i].as_mut().filter(|r| (r.owner, r.phys) == (e.owner, e.phys)) {
                r.bad = true;
            }
            retire(e.phys, Cause::Immutable);
            on_mismatch(e.phys);
        }
        if page_decref(e.phys) {
            pmm::free_page(PhysAddr::new(e.phys));
        }
    }
    checked
}

static SOURCE: AtomicBool = AtomicBool::new(false);
static CURSOR: AtomicUsize = AtomicUsize::new(0);
static PASSES: AtomicUsize = AtomicUsize::new(0);

/// An ISA's error source (machine-check, RAS or an ECC controller's report) exists. Until then the patrol reads nothing.
pub fn set_error_source(present: bool) {
    SOURCE.store(present, Ordering::Release);
}

/// Complete patrol passes over the managed RAM.
pub fn passes() -> usize {
    PASSES.load(Ordering::Relaxed)
}

/// Read up to `budget` managed frames from where the last call stopped, handing each to `visit` after the read, and count a pass when the end is reached (the call stops there, so a frame is read once per pass). Reserved, pinned and retired frames are skipped. Returns the frames read.
pub fn patrol_with(budget: usize, mut visit: impl FnMut(usize)) -> usize {
    if !SOURCE.load(Ordering::Acquire) {
        return 0;
    }
    let (base, bytes) = pmm::managed_range();
    let frames = bytes / PAGE_SIZE;
    if frames == 0 {
        return 0;
    }
    let mut read = 0;
    let mut at = CURSOR.load(Ordering::Relaxed) % frames;
    for _ in 0..budget.min(frames) {
        let phys = base + at * PAGE_SIZE;
        if pmm::frame_state(phys).is_some_and(|f| f & (F_RESERVED | F_PINNED | F_RETIRED) == 0) {
            pmm::peek(phys, 0, &mut [0]);
            visit(phys);
            read += 1;
        }
        at += 1;
        if at == frames {
            at = 0;
            PASSES.fetch_add(1, Ordering::Relaxed);
            break;
        }
    }
    CURSOR.store(at, Ordering::Relaxed);
    read
}

/// One call of the periodic task.
pub fn step(on_mismatch: impl FnMut(usize)) {
    let _ = check_immutable(azos_limits::MM_SCRUB_FRAMES as usize, on_mismatch);
    let _ = patrol_with(azos_limits::MM_SCRUB_FRAMES as usize, |_| {});
}

/// Forget the patrol and the table. Host tests.
#[cfg(not(target_os = "none"))]
pub fn __reset_for_tests() {
    SOURCE.store(false, Ordering::Relaxed);
    CURSOR.store(0, Ordering::Relaxed);
    PASSES.store(0, Ordering::Relaxed);
    let mut t = IMMUTABLE.lock();
    t.rows = [None; IMMUTABLE_MAX];
    t.cursor = 0;
}
