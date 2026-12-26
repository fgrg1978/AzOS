// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Thread registry, and the keyed thread-local storage `std` uses.
//!
//! Keyed, not segment-based. The image has no `PT_TLS`, so the thread pointer holds no
//! segment. The running thread's block is found from its stack pointer, in a registry
//! of stack ranges: one range per live thread `crate::thread` started, and the range
//! of the main stack. A stack pointer outside every range belongs to a thread this
//! layer did not start: it has no block and no cache.
//! One registry per process, at most [`MAX_THREADS`] entries.
//!
//! A thread this layer started or adopted also carries the address of its own cell in
//! its thread pointer ([`Registry::tp_of`]), and [`Registry::key_get_tp`] answers from
//! that in constant time. The thread pointer is a shortcut: a value that is not one of
//! this registry's cells is not believed, and the stack pointer decides.
//!
//! A key carries a generation. The value handed out is `generation << 8 | (index + 1)`,
//! and that generation moves when the key is destroyed. A stored value keeps the
//! generation it was set under, so a leftover is never visible to the key that reuses
//! the index: no stale `get`, and the new key's destructor does not run on the old
//! value. Destroying a key does not run destructors for values still held under it (POSIX).
//!
//! Nothing here traps. The stack pointer is a parameter and the block allocator is
//! passed in, so `tests/host/stdrt-tests` drives this on the host.

use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicUsize, Ordering};

/// Registry capacity, and so the most live threads of a program on this SDK: a create past it is `Again`, whatever the kernel allows (Kconfig `GROUP_THREADS_MAX`).
pub const MAX_THREADS: usize = 32;
/// The parallelism `std` reports on a machine with these CPUs online: at most half the threads a process may have,
/// since a program starts that many workers beside its own threads. 0 only for an empty mask.
pub fn parallelism(online: &[u64]) -> usize {
    let cpus: u32 = online.iter().map(|w| w.count_ones()).sum();
    (cpus as usize).min(MAX_THREADS / 2)
}

/// How many keys one process can create.
pub const KEYS_MAX: usize = 128;
/// Destructor rounds at thread exit before giving up on a value that keeps
/// recreating itself. This is the POSIX bound.
pub const DTOR_ROUNDS: usize = 4;

/// Destructor for one key's value.
pub type Dtor = unsafe extern "C" fn(*mut u8);

/// One thread's values. Each slot holds a pointer and the generation of the key
/// it was set under. Generation 0 means never set.
pub struct Block {
    vals: [AtomicPtr<u8>; KEYS_MAX],
    gens: [AtomicU32; KEYS_MAX],
}

/// Bytes of a [`Block`]. The allocator is asked for this many, and handed them back.
pub const BLOCK_SIZE: usize = core::mem::size_of::<Block>();
const BLOCK_ALIGN: usize = core::mem::align_of::<Block>();

struct Slot {
    lo: AtomicUsize,
    hi: AtomicUsize,
    tls: AtomicPtr<Block>,
}

const SLOT_SIZE: usize = core::mem::size_of::<Slot>();
const TLS_AT: usize = core::mem::offset_of!(Slot, tls);

const EMPTY_SLOT: Slot = Slot { lo: AtomicUsize::new(0), hi: AtomicUsize::new(0), tls: AtomicPtr::new(ptr::null_mut()) };

/// The registry, the key table, and the block allocator.
pub struct Registry {
    slots: [Slot; MAX_THREADS],
    main: AtomicPtr<Block>,
    main_lo: AtomicUsize,
    main_hi: AtomicUsize,
    key_used: [AtomicBool; KEYS_MAX],
    /// Destructor stored as a usize, 0 for none, so the table stays atomic.
    key_dtor: [AtomicUsize; KEYS_MAX],
    /// Moves when the key is destroyed. Stable for as long as the key is live.
    key_gen: [AtomicU32; KEYS_MAX],
    alloc: fn(usize, usize) -> *mut u8,
    free: unsafe fn(*mut u8, usize),
}

fn split(k: usize) -> Option<(usize, u32)> {
    let i = (k & 0xff).checked_sub(1)?;
    if i < KEYS_MAX {
        Some((i, (k >> 8) as u32))
    } else {
        None
    }
}

impl Registry {
    /// An empty registry. Blocks come from `alloc(size, align)` and go back through `free(ptr, size)`.
    ///
    /// # Safety
    /// `alloc` answers null, or a block of that size and alignment that nothing else uses until `free` takes it back.
    pub const unsafe fn new(alloc: fn(usize, usize) -> *mut u8, free: unsafe fn(*mut u8, usize)) -> Registry {
        Registry {
            slots: [EMPTY_SLOT; MAX_THREADS],
            main: AtomicPtr::new(ptr::null_mut()),
            main_lo: AtomicUsize::new(0),
            main_hi: AtomicUsize::new(0),
            key_used: [const { AtomicBool::new(false) }; KEYS_MAX],
            key_dtor: [const { AtomicUsize::new(0) }; KEYS_MAX],
            key_gen: [const { AtomicU32::new(0) }; KEYS_MAX],
            alloc,
            free,
        }
    }

    /// Claim a slot for the stack `[base, base + len)`. `None` when every slot is taken.
    pub fn claim(&self, base: usize, len: usize) -> Option<usize> {
        for (i, s) in self.slots.iter().enumerate() {
            if s.lo.compare_exchange(0, base, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
                s.tls.store(ptr::null_mut(), Ordering::Release);
                s.hi.store(base + len, Ordering::Release);
                return Some(i);
            }
        }
        None
    }

    /// Give slot `i` back. `hi` is cleared first. A claim takes `lo`, so a claim
    /// cannot lose its `hi` to a release that is still running.
    pub fn release(&self, i: usize) {
        self.slots[i].hi.store(0, Ordering::Release);
        self.slots[i].lo.store(0, Ordering::Release);
    }

    /// The main thread's stack, `[lo, hi)`. Until it is set no stack pointer is the main thread's.
    pub fn set_main(&self, lo: usize, hi: usize) {
        self.main_lo.store(lo, Ordering::Release);
        self.main_hi.store(hi, Ordering::Release);
    }

    /// Cell for the block of the thread whose stack pointer is `sp`; `None` for a stack this registry does not know.
    ///
    /// `lo` and `hi` are separate words, so a reader can pair the `lo` of a thread
    /// that already released the slot with the `hi` of the next claim. That range
    /// covers neither stack. `lo` is read again after `hi`. It moves on every release
    /// and every claim, and a moved `lo` is not a match.
    fn cell(&self, sp: usize) -> Option<&AtomicPtr<Block>> {
        for s in self.slots.iter() {
            let lo = s.lo.load(Ordering::Acquire);
            if lo == 0 || sp < lo {
                continue;
            }
            let hi = s.hi.load(Ordering::Acquire);
            if sp < hi && s.lo.load(Ordering::Acquire) == lo {
                return Some(&s.tls);
            }
        }
        let (lo, hi) = (self.main_lo.load(Ordering::Acquire), self.main_hi.load(Ordering::Acquire));
        if cfg!(feature = "tls-foreign-main-canary") {
            return Some(&self.main);
        }
        (sp >= lo && sp < hi).then_some(&self.main)
    }

    /// Whether the thread at `sp` is the main thread or one this registry holds a slot for.
    pub fn knows(&self, sp: usize) -> bool {
        self.cell(sp).is_some()
    }

    /// The value for a thread pointer: the address of the cell of slot `slot`, or of the main thread's with `None`.
    pub fn tp_of(&self, slot: Option<usize>) -> usize {
        match slot {
            Some(i) => ptr::addr_of!(self.slots[i].tls) as usize,
            None => ptr::addr_of!(self.main) as usize,
        }
    }

    fn cell_at_tp(&self, tp: usize) -> Option<&AtomicPtr<Block>> {
        if tp == ptr::addr_of!(self.main) as usize {
            return Some(&self.main);
        }
        let off = tp.wrapping_sub(self.slots.as_ptr() as usize);
        (off < MAX_THREADS * SLOT_SIZE && (cfg!(feature = "tls-tp-unchecked-canary") || off % SLOT_SIZE == TLS_AT)).then(|| &self.slots[off / SLOT_SIZE].tls)
    }

    /// Whether `tp` is one of this registry's cells.
    pub fn owns_tp(&self, tp: usize) -> bool {
        self.cell_at_tp(tp).is_some()
    }

    fn block_in(&self, cell: &AtomicPtr<Block>, create: bool) -> *mut Block {
        let b = cell.load(Ordering::Acquire);
        if !b.is_null() || !create {
            return b;
        }
        let n = (self.alloc)(BLOCK_SIZE, BLOCK_ALIGN) as *mut Block;
        if !n.is_null() {
            // SAFETY: fresh memory of the right size and alignment; all-zero
            // is a valid `Block` (null pointers, generation 0).
            unsafe { ptr::write_bytes(n, 0, 1) };
        }
        cell.store(n, Ordering::Release);
        n
    }

    /// A fresh key, or `None` once [`KEYS_MAX`] are in use.
    pub fn key_create(&self, dtor: Option<Dtor>) -> Option<usize> {
        for (i, u) in self.key_used.iter().enumerate() {
            if u.compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
                self.key_dtor[i].store(dtor.map_or(0, |d| d as usize), Ordering::Release);
                let g = self.key_gen[i].load(Ordering::Acquire);
                return Some((g as usize) << 8 | (i + 1));
            }
        }
        None
    }

    /// Free key `k`. Values still held are not destroyed, and nothing reads them
    /// again. The generation moves before the destructor is cleared, so an old
    /// value is never paired with the next owner's destructor.
    pub fn key_destroy(&self, k: usize) {
        let Some((i, g)) = split(k) else { return };
        if !self.key_used[i].load(Ordering::Acquire) || self.key_gen[i].load(Ordering::Acquire) != g {
            return;
        }
        self.key_gen[i].fetch_add(1, Ordering::AcqRel);
        self.key_dtor[i].store(0, Ordering::Release);
        self.key_used[i].store(false, Ordering::Release);
    }

    fn live(&self, i: usize, g: u32) -> bool {
        self.key_used[i].load(Ordering::Acquire) && self.key_gen[i].load(Ordering::Acquire) == g
    }

    /// Value of the thread at `sp` under `k`. Null if never set, if `k` is not live, or if `sp` is a stack this registry does not know.
    pub fn key_get(&self, sp: usize, k: usize) -> *mut u8 {
        self.get_in(self.cell(sp), k)
    }

    /// [`Registry::key_get`] for the thread whose thread pointer is `tp` (a cell of this registry; anything else answers null).
    pub fn key_get_tp(&self, tp: usize, k: usize) -> *mut u8 {
        self.get_in(self.cell_at_tp(tp), k)
    }

    fn get_in(&self, cell: Option<&AtomicPtr<Block>>, k: usize) -> *mut u8 {
        let Some((i, g)) = split(k) else { return ptr::null_mut() };
        let Some(cell) = cell else { return ptr::null_mut() };
        let b = self.block_in(cell, false);
        if b.is_null() || !self.live(i, g) {
            return ptr::null_mut();
        }
        // SAFETY: the block is the caller thread's own and lives until its
        // exit.
        unsafe {
            if (*b).gens[i].load(Ordering::Relaxed) != g {
                return ptr::null_mut();
            }
            (*b).vals[i].load(Ordering::Relaxed)
        }
    }

    /// Set the value of the thread at `sp` under `k`. `false` if the block could
    /// not be allocated, if `k` is not live, or if `sp` is a stack this registry does not know.
    /// A value left under a destroyed key at this index is overwritten, not destroyed.
    pub fn key_set(&self, sp: usize, k: usize, v: *mut u8) -> bool {
        self.set_in(self.cell(sp), k, v)
    }

    /// [`Registry::key_set`] for the thread whose thread pointer is `tp`.
    pub fn key_set_tp(&self, tp: usize, k: usize, v: *mut u8) -> bool {
        self.set_in(self.cell_at_tp(tp), k, v)
    }

    fn set_in(&self, cell: Option<&AtomicPtr<Block>>, k: usize, v: *mut u8) -> bool {
        let Some((i, g)) = split(k) else { return false };
        let Some(cell) = cell else { return false };
        if !self.live(i, g) {
            return false;
        }
        let b = self.block_in(cell, true);
        if b.is_null() {
            return false;
        }
        // SAFETY: as in `get_in`.
        unsafe {
            (*b).vals[i].store(v, Ordering::Relaxed);
            (*b).gens[i].store(g, Ordering::Relaxed);
        }
        true
    }

    /// Run destructors for the thread at `sp`, then free its block. A value whose
    /// key is gone, or has been reused, is dropped with no destructor.
    pub fn run_dtors(&self, sp: usize) {
        let Some(cell) = self.cell(sp) else { return };
        let b = cell.load(Ordering::Acquire);
        if b.is_null() {
            return;
        }
        for _ in 0..DTOR_ROUNDS {
            let mut ran = false;
            for i in 0..KEYS_MAX {
                // SAFETY: the block is the caller thread's own.
                let (v, vg) = unsafe {
                    ((*b).vals[i].swap(ptr::null_mut(), Ordering::Relaxed), (*b).gens[i].load(Ordering::Relaxed))
                };
                if v.is_null() || !self.live(i, vg) {
                    continue;
                }
                let d = self.key_dtor[i].load(Ordering::Acquire);
                if d != 0 {
                    // SAFETY: the destructor was stored by `key_create` as a
                    // `Dtor`, for the generation `vg` this value belongs to.
                    unsafe { core::mem::transmute::<usize, Dtor>(d)(v) };
                    ran = true;
                }
            }
            if !ran {
                break;
            }
        }
        // A destructor can store values again. One that keeps recreating its value
        // past the bound leaks that value. The block is freed either way.
        cell.store(ptr::null_mut(), Ordering::Release);
        // SAFETY: `alloc` made the block with this size, and the cell that named it is clear.
        unsafe { (self.free)(b as *mut u8, BLOCK_SIZE) };
    }
}
