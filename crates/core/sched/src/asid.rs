// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One ASID per address space per generation (`TLB_RETAIN`). A rollover makes every hart flush once before it runs a reused ASID.
//! The ASID lives in `tlb_gen::SPACES`, keyed by the root frame, not on the thread. A thread still running across the rollover keeps the old ASID until it switches, and a scoped shootdown flushes that hart in full.

use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};

use azos_arch::{ArchPlatform, Cpu, Interrupts, ARCH};
use azos_arch_api::tlb_gen;

use crate::task::Task;

pub const RETAIN: bool = azos_limits::TLB_RETAIN;

/// 0 means the hardware has no ASID bits. Boot may narrow this, never widen it past `ASID_BITS`.
static ASID_MAX: AtomicU16 = AtomicU16::new(asid_max_for_bits(azos_limits::ASID_BITS as u32));

/// ASID 0 is the kernel root, so allocation starts at 1. Under [`LOCK`].
static NEXT_ASID: AtomicU16 = AtomicU16::new(1);

/// Starts at 1. `tlb_gen::STALE` is 0.
static GEN: AtomicU32 = AtomicU32::new(1);

static ASID_ROLLOVERS: AtomicU32 = AtomicU32::new(0);

/// Interrupts stay masked. The switch path takes this with them already off, so a preempted holder would spin forever on its own hart.
static LOCK: AtomicBool = AtomicBool::new(false);

const NSLOTS: usize = if RETAIN { 1usize << azos_limits::ASID_BITS } else { 1 };

static SLOT_WORD: [AtomicU64; NSLOTS] = [const { AtomicU64::new(0) }; NSLOTS];
/// 0 means this ASID was never handed out.
static SLOT_GEN: [AtomicU32; NSLOTS] = [const { AtomicU32::new(0) }; NSLOTS];

/// Runtime canary `asid-rollover-noflush`: a generation change does not flush.
pub static CANARY_NO_ROLLOVER_FLUSH: AtomicBool = AtomicBool::new(false);

const fn asid_max_for_bits(bits: u32) -> u16 {
    if bits == 0 { 0 } else if bits >= 16 { u16::MAX } else { ((1u32 << bits) - 1) as u16 }
}

/// Boot only, before the first user task. Never widens past `ASID_BITS`.
pub fn set_hw_asid_bits(bits: u32) -> u16 {
    let max = asid_max_for_bits(bits.min(azos_limits::ASID_BITS as u32));
    ASID_MAX.store(max, Ordering::Relaxed);
    max
}

pub fn asid_rollovers() -> u32 {
    ASID_ROLLOVERS.load(Ordering::Relaxed)
}

pub fn generation() -> u32 {
    GEN.load(Ordering::Acquire)
}

#[inline]
pub fn retaining() -> bool {
    RETAIN && ASID_MAX.load(Ordering::Relaxed) != 0
}

fn lock() -> azos_arch_api::InterruptState {
    let irq = ARCH.disable_all();
    while LOCK.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
    irq
}

fn unlock(irq: azos_arch_api::InterruptState) {
    LOCK.store(false, Ordering::Release);
    ARCH.restore(irq);
}

/// Under [`LOCK`]. The per-space table empties before the generation bump, so a reader of the new generation sees an empty table.
fn rollover_locked() {
    if tlb_gen::SPACE_RECORD {
        tlb_gen::SPACES.reset(GEN.load(Ordering::Relaxed).wrapping_add(1));
    }
    GEN.fetch_add(1, Ordering::AcqRel);
    ASID_ROLLOVERS.fetch_add(1, Ordering::Relaxed);
    NEXT_ASID.store(1, Ordering::Relaxed);
}

fn record_slot(a: u16, word: usize) {
    if RETAIN && (a as usize) < NSLOTS {
        // Word first, generation with Release, so `owns` cannot see the new generation on the old word.
        SLOT_WORD[a as usize].store(word as u64, Ordering::Relaxed);
        SLOT_GEN[a as usize].store(GEN.load(Ordering::Relaxed), Ordering::Release);
    }
}

/// Runtime canary `asid-per-thread`: a re-tag takes a fresh ASID per thread.
pub static CANARY_ASID_PER_THREAD: AtomicBool = AtomicBool::new(false);

/// `key` 0 means no address space. `adopt` reuses the space's ASID this generation. A full table rolls over.
fn alloc(key: usize, adopt: bool, word_of: impl Fn(u16) -> usize) -> usize {
    let max = ASID_MAX.load(Ordering::Relaxed);
    if max == 0 {
        return word_of(0);
    }
    let irq = lock();
    let rec = tlb_gen::SPACE_RECORD && key != 0;
    if rec && adopt && !CANARY_ASID_PER_THREAD.load(Ordering::Relaxed) {
        let a = tlb_gen::SPACES.asid_of(key);
        if a != 0 {
            let word = word_of(a);
            record_slot(a, word);
            unlock(irq);
            return word;
        }
    }
    let mut a = NEXT_ASID.load(Ordering::Relaxed);
    if a == 0 || a > max {
        rollover_locked();
        a = 1;
    }
    if rec && !tlb_gen::SPACES.assign(key, a) {
        // A full table would leave the space with no record, or with two ASIDs. Roll over and empty it.
        rollover_locked();
        a = 1;
        let _ = tlb_gen::SPACES.assign(key, a);
    }
    NEXT_ASID.store(a.wrapping_add(1), Ordering::Relaxed);
    let word = word_of(a);
    record_slot(a, word);
    unlock(irq);
    word
}

pub fn asid_max() -> u16 {
    ASID_MAX.load(Ordering::Relaxed)
}

/// Kconfig `KTEST` only. The next allocation rolls the generation over.
#[cfg(feature = "ktest")]
pub fn force_rollover_next() {
    let irq = lock();
    NEXT_ASID.store(0, Ordering::Relaxed);
    unlock(irq);
}

pub fn new_root_word(root_phys: usize) -> usize {
    alloc(root_phys >> 12, false, |a| ARCH.user_root_word(root_phys, a))
}

/// Keeps `word` while it still owns its ASID this generation. Otherwise re-tags to the space's ASID.
pub fn switch_word(word: usize) -> usize {
    let a = ARCH.user_root_asid(word);
    if owns(a, word, GEN.load(Ordering::Acquire)) {
        return word;
    }
    alloc(ARCH.user_root_frame(word), true, |na| ARCH.user_root_with_asid(word, na))
}

/// No owner is recorded. The space re-tags at its first switch-in.
pub fn alloc_asid() -> u16 {
    let out = core::cell::Cell::new(0u16);
    alloc(0, false, |a| {
        out.set(a);
        0
    });
    out.get()
}

#[inline]
fn owns(a: u16, word: usize, g: u32) -> bool {
    let i = a as usize;
    i < NSLOTS
        && SLOT_GEN[i].load(Ordering::Acquire) == g
        && SLOT_WORD[i].load(Ordering::Relaxed) == word as u64
}

/// Leaves the hart tracked, so a scoped shootdown before the next switch does not fall back to every ASID. Returns the word installed.
pub fn install_exec_root(word: usize) -> usize {
    let tracked = retaining()
        && word != 0
        && word as u64 != crate::kernel_task_satp()
        && ARCH.user_root_asid(word) != 0;
    // Exec runs with interrupts on. The hart id and the root write have to name the same hart.
    let irq = ARCH.disable_all();
    let w = if tracked {
        let h = ARCH.hart_id();
        let mut w = word;
        let mut g = GEN.load(Ordering::Acquire);
        if !owns(ARCH.user_root_asid(w), w, g) {
            w = switch_word(w);
            g = generation();
            crate::scheduler::set_current_task_satp(w as u64);
        }
        // Note the hart before install. Install flushes this hart and drops it from the scheme.
        tlb_gen::note_ran(ARCH.tlb_space_key(w), h);
        ARCH.install_user_root_local(w);
        ARCH.publish_user_root(w);
        if tlb_gen::enter_installed(h, g) {
            ARCH.flush_tlb_all_contexts_local();
        }
        w
    } else {
        // Publish-before-write is inside the arch install. aarch64 shoots down by broadcast and publishes nothing.
        ARCH.install_user_root_local(word);
        word
    };
    ARCH.restore(irq);
    w
}

/// Values of `tlb_gen::AZOS_TLB_SWITCH_FLUSH`.
const KEEP: u64 = 0;
const ON_CHANGE: u64 = 1;
const ALWAYS: u64 = 2;

/// Hot path: the memo still names this word, generation, and hart, so publish and swap the generation. Anything else goes to [`prepare_switch_slow`].
///
/// # Safety
/// `next` is a live task the caller is about to switch to.
#[inline(always)]
pub unsafe fn prepare_switch(next: *mut Task) {
    // A64_PAUTH_PROC_KEYS: keys for the next EL0 return. Empty on every other ISA. Callers set `next` current first.
    crate::pac::switch_in();
    // RV_SSQOSID tag. Independent of the TLB scheme, so it runs even when `TLB_RETAIN` is off.
    qos_switch_in(&*next);
    tp_switch_in(&*next);
    if !RETAIN {
        // Every writer of the flush word is under `TLB_RETAIN`, so it stays "flush when the root changes".
        return;
    }
    // percpu-hint: the switch path: interrupts are off
    let h = ARCH.hart_id();
    let t = &*next;
    let word = t.task_satp;
    let g = GEN.load(Ordering::Acquire);
    if word == t.tlb_memo_word
        && g == t.tlb_memo_gen
        && h < tlb_gen::HARTS
        && (t.tlb_memo_harts >> h) & 1 != 0
    {
        // Publish, with its fence, before reading the hart's generation.
        ARCH.publish_user_root(word as usize);
        let prev = tlb_gen::enter(h, g);
        if prev == g {
            tlb_gen::set_switch_flush_word(h, KEEP);
            return;
        }
        enter_flush(h, prev);
        return;
    }
    prepare_switch_slow(next, h);
}

#[inline(always)]
pub(crate) fn qos_switch_in(next: &Task) {
    if ARCH.qos_max_partition() == 0 {
        return;
    }
    qos_retag(next);
}

/// Interrupts are masked, so the CPU id is this hart's.
#[inline(never)]
fn qos_retag(next: &Task) {
    let want = crate::domain::partition_of(next.domain());
    // percpu-hint: the switch path: interrupts are off
    crate::qos::TAGS.retag(crate::smp::current_cpu_id(), want, |p| ARCH.set_qos_tag(p));
}

#[inline(always)]
fn tp_switch_in(next: &Task) {
    if !crate::timeprot::armed() {
        return;
    }
    tp_protect(next.domain());
}

#[inline(never)]
fn tp_protect(to: crate::domain::Key) {
    use crate::timeprot::{self as tp, Held};
    let held = Held {
        group: crate::domain::tp_group(to),
        partition: crate::domain::partition_of(to),
        isolated: crate::domain::isolated(to),
    };
    // percpu-hint: the switch path: interrupts are off
    let Some(from) = tp::LAST.enter(crate::smp::current_cpu_id(), held) else { return };
    let ticks = tp::pad_ticks(tp::PAD_NS, ARCH.timer_freq());
    let ran = tp::protect(from, held, ticks, || ARCH.now_ticks(), |m| ARCH.time_protect(m));
    tp::record_once(to, from, held, ran);
}

#[inline(never)]
fn enter_flush(h: usize, prev: u32) {
    let mut flush = true;
    if prev != tlb_gen::STALE && CANARY_NO_ROLLOVER_FLUSH.load(Ordering::Relaxed) {
        // The canary skips the rollover flush only. A stale hart still flushes.
        flush = false;
    }
    if flush {
        // x86_64: all PCIDs. A no-op where the switch flush already covers every ASID.
        ARCH.flush_tlb_all_contexts_local();
    }
    tlb_gen::set_switch_flush_word(h, if flush { ALWAYS } else { KEEP });
}

#[inline(never)]
unsafe fn prepare_switch_slow(next: *mut Task, h: usize) {
    if !retaining() {
        tlb_gen::set_switch_flush_word(h, ON_CHANGE);
        return;
    }
    let mut word = (*next).task_satp as usize;
    let a = ARCH.user_root_asid(word);
    if word == 0 || word as u64 == crate::kernel_task_satp() {
        // Kernel root, ASID 0. Nothing a user ASID can collide with.
        tlb_gen::set_switch_flush_word(h, KEEP);
        return;
    }
    if a == 0 {
        // No ASID: outside the scheme. Flush, and do not let a scoped shootdown trust this hart.
        tlb_gen::mark_untracked(h);
        tlb_gen::set_switch_flush_word(h, ALWAYS);
        return;
    }
    let mut g = GEN.load(Ordering::Acquire);
    if !owns(a, word, g) {
        word = switch_word(word);
        (*next).task_satp = word as u64;
        g = generation();
        // A rollover between `alloc` and here only forces a flush and a later re-tag. The memo requires the word to own its ASID in `g`.
    }
    // Note the hart before the publish fence. A shooter that misses the record still sees the published root, or this walk sees the shooter's store.
    let noted = tlb_gen::note_ran(ARCH.tlb_space_key(word), h);
    // Publish before reading the hart generation. A shooter that misses the publish has already marked this hart stale. aarch64 broadcasts and publishes nothing.
    ARCH.publish_user_root(word);
    let prev = tlb_gen::enter(h, g);
    if prev == g {
        tlb_gen::set_switch_flush_word(h, KEEP);
    } else {
        enter_flush(h, prev);
    }
    // Memo only what stays true until generation `g` ends.
    if noted && h < tlb_gen::HARTS && owns(ARCH.user_root_asid(word), word, g) {
        let t = &mut *next;
        if t.tlb_memo_word != word as u64 || t.tlb_memo_gen != g {
            t.tlb_memo_word = word as u64;
            t.tlb_memo_gen = g;
            t.tlb_memo_harts = 0;
        }
        t.tlb_memo_harts |= 1u64 << h;
    }
}
