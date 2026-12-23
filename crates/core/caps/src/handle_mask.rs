// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The mask over the handle words a Domain holds (`CAP_HANDLE_MASK`): it catches a word used in the wrong Domain; the
//! table decides what a word may do.

#[cfg(target_os = "none")]
use core::sync::atomic::AtomicBool;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use azos_abi::cap::{HandleMask, CAP_NULL};
#[cfg(target_os = "none")]
use azos_decision::{Guard, Verdict};
use azos_sched::task::MAX_TASKS;

use super::{domain_key_of, read_slot, slot_owner, still_owned};
use crate::cap::CapHandle;

/// The mask of the Domain in each table slot: its key in the high half, the mask in the low one. A cell with
/// another key is a previous Domain's, so a mask never outlives its Domain. 0: none drawn yet.
static HANDLE_MASKS: [AtomicU64; MAX_TASKS] = [const { AtomicU64::new(0) }; MAX_TASKS];

const _: () = assert!(HandleMask::SEAL_REGION <= u32::MAX as u64);

const fn mask_cell(key: u32, mask: HandleMask) -> u64 {
    (key as u64) << 32 | mask.bits()
}

#[inline(always)]
fn cell_mask(cell: u64, key: u32) -> Option<HandleMask> {
    (cell >> 32 == u64::from(key)).then(|| HandleMask::from_key(cell))
}

/// `NONE` for a TID with no live Domain, or one that could not pay for its table: it holds nothing a word could name.
#[inline]
fn mask_for_tid(tid: u32) -> HandleMask {
    if !azos_limits::CAP_HANDLE_MASK {
        return HandleMask::NONE;
    }
    let key = domain_key_of(tid);
    HANDLE_MASKS
        .get(azos_sched::domain::index(key))
        .and_then(|c| cell_mask(c.load(Ordering::Acquire), key))
        .unwrap_or_else(|| first_mask(tid))
}

/// Draw the mask of `tid`'s Domain, once however many harts ask.
#[cold]
#[inline(never)]
fn first_mask(tid: u32) -> HandleMask {
    let Some((table, key)) = slot_owner(tid) else { return HandleMask::NONE };
    loop {
        // The cell before the owner: a mask a later Domain stored here implies its claim is seen, and is not overwritten.
        let cell = HANDLE_MASKS[table].load(Ordering::Acquire);
        if let Some(mask) = cell_mask(cell, key) {
            return mask;
        }
        if !still_owned(table, key) {
            return HandleMask::NONE;
        }
        let mask = fresh_mask();
        if HANDLE_MASKS[table].compare_exchange(cell, mask_cell(key, mask), Ordering::AcqRel, Ordering::Acquire).is_ok() {
            return mask;
        }
    }
}

/// Give `to`'s Domain, which has run no instruction, the mask of `from`'s. A fork child finds its parent's handle
/// words in the memory it copied, and a swapped-in server takes over the old one's table; no kernel pass can reseal
/// words ring 3 keeps. Both already know every word the mask covers.
pub fn inherit_handle_mask(from: u32, to: u32) {
    if !azos_limits::CAP_HANDLE_MASK || cfg!(feature = "handle-mask-not-inherited-canary") {
        return;
    }
    let mask = mask_for_tid(from);
    if mask == HandleMask::NONE {
        return;
    }
    if let Some((table, key)) = slot_owner(to) {
        HANDLE_MASKS[table].store(mask_cell(key, mask), Ordering::Release);
    }
}

/// The next word sealed for `tid`'s Domain draws a mask. An exec keeps the table and the Domain, not the mask: a word
/// the old image or a fork relative holds names nothing in the new image.
pub fn forget_handle_mask(tid: u32) {
    if azos_limits::CAP_HANDLE_MASK && !cfg!(feature = "handle-mask-kept-canary") {
        if let Some(((table, key), _)) = read_slot(tid) {
            // A recycled table may already contain the next Domain's mask.
            let _ = HANDLE_MASKS[table].fetch_update(Ordering::AcqRel, Ordering::Acquire, |cell| {
                cell_mask(cell, key).map(|_| 0)
            });
        }
    }
}

pub(super) fn forget_mask_of(table: usize) {
    if azos_limits::CAP_HANDLE_MASK && !cfg!(feature = "handle-mask-kept-canary") {
        HANDLE_MASKS[table].store(0, Ordering::Release);
    }
}

/// Open a user handle in the Domain whose table will resolve it.
#[inline]
pub fn open_handle(tid: u32, w: u64) -> Option<CapHandle> {
    // Let the typed resolver record the denial for the null token as before.
    if w == 0 {
        return Some(CAP_NULL);
    }
    CapHandle::open(w, mask_for_tid(tid))
}

/// Seal a kernel handle for the Domain that will receive the word.
#[inline]
pub fn seal_handle(tid: u32, h: CapHandle) -> u64 {
    if h.is_null() {
        return 0;
    }
    h.seal(mask_for_tid(tid))
}

/// A nonzero mask from `seed` and `n`. SplitMix64's finalizer spreads neighbouring numbers over the layout.
#[inline]
pub fn mask_of(seed: u64, n: u32) -> HandleMask {
    let mut x = seed.wrapping_add(u64::from(n).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    let mask = HandleMask::from_key(x ^ (x >> 31));
    if mask.bits() == 0 { HandleMask::from_key(1) } else { mask }
}

/// A mask of its own for one Domain: drawn from the generator, or with `CAP_HANDLE_MASK_SEED` (and on the host) the
/// next of a repeatable sequence.
fn fresh_mask() -> HandleMask {
    static DRAWN: AtomicU32 = AtomicU32::new(1);
    let seed = azos_limits::CAP_HANDLE_MASK_SEED as u64;
    #[cfg(target_os = "none")]
    if seed == 0 {
        return random_mask();
    }
    mask_of(seed, DRAWN.fetch_add(1, Ordering::Relaxed))
}

/// The ISA number a hardening record carries, as the kernel's other fallback records do; `u64::MAX` until the kernel says it.
#[cfg(target_os = "none")]
static ISA_CODE: AtomicU64 = AtomicU64::new(u64::MAX);

/// Called once at boot, before the first handle leaves the kernel.
#[cfg(target_os = "none")]
pub fn set_isa_code(code: u64) {
    ISA_CODE.store(code, Ordering::Relaxed);
}

/// Never `NONE`: before the pool is seeded the mask still refuses another Domain's words, but can be guessed. That is
/// recorded once a boot, and a Domain or an exec that starts after the seed draws a strong one.
#[cfg(target_os = "none")]
fn random_mask() -> HandleMask {
    static NOTED: AtomicBool = AtomicBool::new(false);
    let mut bytes = [0; 8];
    let seeded = azos_crypto::rng::fill_any(&mut bytes);
    let mut key = u64::from_le_bytes(bytes);
    if !seeded {
        key ^= crate::cap::clock_ns();
        if !NOTED.swap(true, Ordering::Relaxed) {
            azos_decision::record_fallback(Guard::HandleMaskUnseeded, Verdict::Refuse, [ISA_CODE.load(Ordering::Relaxed), 0, 0]);
        }
    }
    mask_of(key, 0)
}
