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
use azos_sync::spinlock::SpinLock;

use super::{domain_key_of, read_slot, slot_owner, still_owned};
use crate::cap::CapHandle;

/// The mask of the Domain in each table slot, and the key of that Domain. A cell with another key is a previous
/// Domain's, so a mask never outlives its Domain. Key 0: none drawn yet. The key is taken away before the mask changes and given
/// after, so whoever reads the same key on both sides of the mask has that Domain's.
struct MaskCell {
    key: AtomicU32,
    mask: AtomicU64,
}

static HANDLE_MASKS: [MaskCell; MAX_TASKS] = [const { MaskCell { key: AtomicU32::new(0), mask: AtomicU64::new(0) } }; MAX_TASKS];
/// Held by who changes a cell. A leaf: nothing is locked under it.
static CHANGING: SpinLock<()> = SpinLock::new(());

impl MaskCell {
    #[inline(always)]
    fn of(&self, key: u32) -> Option<HandleMask> {
        if self.key.load(Ordering::Acquire) != key {
            return None;
        }
        let mask = self.mask.load(Ordering::Acquire);
        (self.key.load(Ordering::Relaxed) == key).then(|| HandleMask::from_key(mask))
    }

    /// Caller holds [`CHANGING`].
    fn put(&self, key: u32, mask: HandleMask) {
        self.key.store(0, Ordering::Relaxed);
        self.mask.store(mask.bits(), Ordering::Release);
        self.key.store(key, Ordering::Release);
    }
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
        .and_then(|c| c.of(key))
        .unwrap_or_else(|| first_mask(tid))
}

/// Draw the mask of `tid`'s Domain, once however many harts ask.
#[cold]
#[inline(never)]
fn first_mask(tid: u32) -> HandleMask {
    let Some((table, key)) = slot_owner(tid) else { return HandleMask::NONE };
    let drawn = fresh_mask();
    let _g = CHANGING.lock_irqsave();
    if let Some(mask) = HANDLE_MASKS[table].of(key) {
        return mask;
    }
    // Asked under the lock: a later Domain that took the table draws after this, over whatever is stored here.
    if !still_owned(table, key) {
        return HandleMask::NONE;
    }
    HANDLE_MASKS[table].put(key, drawn);
    drawn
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
        let _g = CHANGING.lock_irqsave();
        HANDLE_MASKS[table].put(key, mask);
    }
}

/// The next word sealed for `tid`'s Domain draws a mask. An exec keeps the table and the Domain, not the mask: a word
/// the old image or a fork relative holds names nothing in the new image.
pub fn forget_handle_mask(tid: u32) {
    if azos_limits::CAP_HANDLE_MASK && !cfg!(feature = "handle-mask-kept-canary") {
        if let Some(((table, key), _)) = read_slot(tid) {
            // A recycled table may already contain the next Domain's mask.
            let _g = CHANGING.lock_irqsave();
            if HANDLE_MASKS[table].of(key).is_some() {
                HANDLE_MASKS[table].put(0, HandleMask::NONE);
            }
        }
    }
}

pub(super) fn forget_mask_of(table: usize) {
    if azos_limits::CAP_HANDLE_MASK && !cfg!(feature = "handle-mask-kept-canary") {
        let _g = CHANGING.lock_irqsave();
        HANDLE_MASKS[table].put(0, HandleMask::NONE);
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
    #[cfg(feature = "driver-swap")]
    let _ = crate::cap::told::note(tid, h);
    h.seal(mask_for_tid(tid))
}

/// The capability `find` finds in the table of `tid`, for a handle it is about to be told: with Kconfig `DRIVER_SWAP` the other server of
/// a live update does not take it along meanwhile.
#[inline]
pub fn found<E>(tid: u32, find: impl Fn() -> Result<CapHandle, E>) -> Result<CapHandle, E> {
    #[cfg(feature = "driver-swap")]
    {
        crate::cap::told::found(tid, find)
    }
    #[cfg(not(feature = "driver-swap"))]
    {
        let _ = tid;
        find()
    }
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
