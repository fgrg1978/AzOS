// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// `do_schedule` runs with interrupts disabled. Ready-queue ops take `CPU_LOCKS[cpu]` for one operation and never across `context_switch`. They skip `POOL_LOCK`: they touch priority and queue membership, not slot allocation.
/// `POOL_LOCK` covers `TASKS[]`, `TASK_VALID[]` and `NEXT_TID` during creation. `rebalance_from_offline_cpus` is boot-only, before any task is dispatched.

use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
// Interrupt state goes through `azos_arch::ARCH`.
use azos_arch::Interrupts;
use crate::task::{
    Task, TaskContext, TaskState, CtxReg, MAX_TASKS, STACK_SIZE,
    NUM_PRIORITIES, is_rt_priority,
    WaitReason, SyscallFilter, TaskInit, TASK_NAME_CAPACITY,
    CpuLoad, EnqueueOutcome, enqueue_decision, pick_cpu_by_load,
};
use crate::smp::{current_cpu_id, NUM_ONLINE_CPUS};
use crate::sc::Step;
use crate::topo::{self, Claim, CorePick, Level};
use wcet_macro::wcet;
use azos_crypto::seeded_word::SeededWord;

/// Size of every per-CPU array. Must not sit below `MAX_HARTS`: the boot hart is whoever wins `boot_lock`, and `PER_CPU` is indexed by `current_cpu_id()` with no clamp. On the VF2 (S7 as 0, U74s as 1..4) a boot hart of 4 against a 4-entry array resets the board. `kernel_main` also clamps the DTB count with `min(MAX_CPUS, info.num_cpus)`.
pub const MAX_CPUS: usize = azos_percpu::NR_CPUS;

// `cpu_affinity` is an `i8` (-1 = any), `hart_set` is one `u64`, and the resident histogram packs a CPU under `CPU_MASK`.
const _: () = assert!(MAX_CPUS <= i8::MAX as usize + 1, "cpu_affinity is an i8");
const _: () = assert!(MAX_CPUS <= crate::smp::hart_set::HART_MASK_BITS, "hart_set's liveness mask is a u64");

/// One past the highest CPU this boot can run. A CPU at or past it has no per-CPU area. Possible CPUs are `0..ncpu()`.
#[inline(always)]
pub(crate) fn ncpu() -> usize {
    azos_percpu::nr_cpu_ids()
}

/// Resident-placement histogram, O(`NUM_PRIORITIES`).
#[path = "../resident_histogram.rs"]
pub mod resident_histogram;

/// Fast-IPC same-hart direct switch ([`ipc_wake_then_block`]).
#[path = "../ipc_direct.rs"]
pub mod ipc_direct;

/// Per-hart RT-band budget and EDF + CBS.
#[path = "../rt.rs"]
pub mod rt;

/// Dispatch classes, stop > DL > RT > fair > idle, and the per-task scheduling context.
#[path = "../classes.rs"]
pub mod classes;

/// Fair run queue: EEVDF over the fair levels' ready lists.
#[path = "../fairq.rs"]
pub mod fairq;

/// Fair-class load balance (`SCHED_BALANCE`).
mod balance;

/// Utilisation signals and the energy model (`energy`).
#[cfg(feature = "energy")]
#[path = "../energy.rs"]
pub mod energy;

const _: () = assert!(
    ipc_direct::BITMAP_BUCKETS == crate::task::NUM_PRIORITIES,
    "ipc_direct::BITMAP_BUCKETS drifted from task::NUM_PRIORITIES",
);

// The histogram keeps its own `MAX_CPUS`. This fails the build if the two diverge.
const _: () = assert!(
    resident_histogram::MAX_CPUS == MAX_CPUS,
    "resident_histogram::MAX_CPUS drifted from scheduler::MAX_CPUS",
);

/// What `find_best_cpu` consults instead of scanning `MAX_TASKS` when `sched-o1-placement` is on.
#[cfg(feature = "sched-o1-placement")]
static RESIDENT_HIST: resident_histogram::ResidentHistogram =
    resident_histogram::ResidentHistogram::new();

/// `resident_histogram::key` of the slot. `NONE` for a free slot or a zombie. Swapped, never stored, so each key is credited once and debited once.
#[cfg(feature = "sched-o1-placement")]
static HIST_KEY: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(0) }; MAX_TASKS];

/// `cpu_affinity` when pinned, else `context.tp`: the queue every wake keeps it on, not where it runs now.
#[cfg(feature = "sched-o1-placement")]
#[inline]
fn resident_home(task: &Task) -> usize {
    if let Some(p) = task.pinned() {
        p.min(ncpu() - 1)
    } else {
        (task.context.tp as usize).min(ncpu() - 1)
    }
}

/// `TASK_VALID` and not `Zombie`, the same filter `find_best_cpu_scan` applies.
#[cfg(feature = "sched-o1-placement")]
#[inline]
unsafe fn hist_key_of(idx: usize) -> u32 {
    if !TASK_VALID[idx].load(Ordering::Relaxed) {
        return resident_histogram::key::NONE;
    }
    let t = &TASKS[idx];
    let state = t.state();
    if state == TaskState::Zombie {
        return resident_histogram::key::NONE;
    }
    resident_histogram::key::pack(
        resident_home(t),
        prio_bucket(t.priority.load(Ordering::Relaxed)),
        crate::task::resident_competes(state),
    )
}

/// Delta from the last accounted key, after a write to `state_word`, `priority`, `cpu_affinity`, `context.tp` or `TASK_VALID`. A concurrent write stays stale until the next re-account.
/// A compare-exchange in the recorded word would close that window. It measured +42/+62 instructions on ipc-roundtrip (aarch64/riscv64) and did not change the drift audit's count, so it is not applied.
#[cfg(feature = "sched-o1-placement")]
#[inline]
unsafe fn hist_reaccount(idx: usize) {
    if idx >= MAX_TASKS {
        return;
    }
    let new = hist_key_of(idx);
    let old = HIST_KEY[idx].swap(new, Ordering::Relaxed);
    RESIDENT_HIST.apply(old, new);
}

/// Fast-IPC hand-off: waker `Running` to `Blocked`, woken `Blocked` to `Running`. The histogram is touched only when the two deltas do not cancel.
/// The usual case stays inline. Out of line it cost the hand-off a call and its register saves.
#[cfg_attr(not(feature = "sched-ipc-affinity"), allow(dead_code, reason = "used only with sched-ipc-affinity"))]
#[cfg(feature = "sched-o1-placement")]
#[inline(always)]
unsafe fn hist_reaccount_pair(a: usize, b: usize) {
    if a >= MAX_TASKS || b >= MAX_TASKS {
        return;
    }
    // Usual case, from the recorded keys (`ipc_direct::handoff_swaps`): store them crosswise. Compare-exchange, so a concurrent re-account fails the CAS and takes the full path. If only `b` fails, `a`'s new key is applied alone.
    let (oa, ob) = (HIST_KEY[a].load(Ordering::Relaxed), HIST_KEY[b].load(Ordering::Relaxed));
    if ipc_direct::handoff_swaps(oa, ob)
        && HIST_KEY[a].compare_exchange(oa, ob, Ordering::Relaxed, Ordering::Relaxed).is_ok()
    {
        if HIST_KEY[b].compare_exchange(ob, oa, Ordering::Relaxed, Ordering::Relaxed).is_err() {
            // SAFETY: `b < MAX_TASKS`, checked above.
            unsafe { hist_pair_b_moved(oa, ob, b) };
        }
        return;
    }
    // SAFETY: both checked above.
    unsafe { hist_reaccount_pair_full(a, b) };
}

/// [`hist_reaccount_pair`]'s crosswise store landed for `a` but `b` was
/// re-accounted meanwhile: apply `a`'s new key alone, re-account `b`.
#[cfg_attr(not(feature = "sched-ipc-affinity"), allow(dead_code, reason = "used only with sched-ipc-affinity"))]
#[cfg(feature = "sched-o1-placement")]
#[inline(never)]
unsafe fn hist_pair_b_moved(oa: u32, ob: u32, b: usize) {
    RESIDENT_HIST.apply(oa, ob);
    hist_reaccount(b);
}

/// [`hist_reaccount_pair`] when the keys are not the hand-off's swap: both
/// re-accounted, the histogram touched unless the two deltas cancel.
#[cfg_attr(not(feature = "sched-ipc-affinity"), allow(dead_code, reason = "used only with sched-ipc-affinity"))]
#[cfg(feature = "sched-o1-placement")]
#[inline(never)]
unsafe fn hist_reaccount_pair_full(a: usize, b: usize) {
    let (na, nb) = (hist_key_of(a), hist_key_of(b));
    let oa = HIST_KEY[a].swap(na, Ordering::Relaxed);
    let ob = HIST_KEY[b].swap(nb, Ordering::Relaxed);
    if ipc_direct::pair_cancels(oa, ob, na, nb) {
        return;
    }
    RESIDENT_HIST.apply(oa, na);
    RESIDENT_HIST.apply(ob, nb);
}

#[cfg_attr(not(feature = "sched-ipc-affinity"), allow(dead_code, reason = "used only with sched-ipc-affinity"))]
#[cfg(not(feature = "sched-o1-placement"))]
#[inline(always)]
unsafe fn hist_reaccount_pair(_a: usize, _b: usize) {}

/// No reader, so the call sites compile to nothing.
#[cfg(not(feature = "sched-o1-placement"))]
#[inline(always)]
unsafe fn hist_reaccount(_idx: usize) {}

/// A name that fills the array has no NUL. This is the fallback length.
const TASK_NAME_MAX_LEN: usize = TASK_NAME_CAPACITY - 1;

pub use crate::asid::{alloc_asid, asid_rollovers, set_hw_asid_bits};

/// Written at task create. Checked by `stack_canary_check()`.
/// The canary until `set_stack_canary` installs the boot draw. `stack_canary()` is the value in force.
pub const STACK_CANARY: u64 = 0xDEAD_BEEF_CAFE_1234;

/// The canary in force. Starts at `STACK_CANARY`; an unseeded boot draw is redrawn once the pool seeds.
static STACK_CANARY_WORD: SeededWord = SeededWord::new(STACK_CANARY);

/// Latched by the first `set_stack_canary` call, accepted or refused.
static STACK_CANARY_LOCKED: AtomicBool = AtomicBool::new(false);

/// The stack canary in force.
pub fn stack_canary() -> u64 {
    STACK_CANARY_WORD.get()
}

/// Install the boot draw of the stack canary. First call, nonzero, no live slot.
///
/// The first call latches either way, and the scan is not atomic with `task_create`.
/// Zero is an unwritten stack bottom. An unseeded `value` is redrawn by [`reseed_stack_canary`].
pub fn set_stack_canary(value: u64, seeded: bool) -> bool {
    if STACK_CANARY_LOCKED.swap(true, Ordering::AcqRel) || value == 0 {
        return false;
    }
    unsafe {
        for i in 0..MAX_TASKS {
            if TASK_VALID[i].load(Ordering::Acquire) {
                return false;
            }
        }
    }
    STACK_CANARY_WORD.set(value, seeded);
    true
}

/// Redraw an unseeded canary once the pool seeds, and rewrite each live stack bottom that still holds the old one.
/// A bottom already overwritten is left as found. One atomic load once the canary is seeded.
pub(crate) fn reseed_stack_canary() -> bool {
    if !STACK_CANARY_WORD.provisional() || !azos_crypto::rng::seeded() {
        return false;
    }
    let mut b = [0u8; 8];
    // The generator takes its own lock: drawn before POOL_LOCK, never under it.
    let drawn = azos_crypto::rng::fill(&mut b);
    let value = u64::from_le_bytes(b);
    azos_crypto::ct::secure_zero(&mut b);
    if !drawn {
        return false;
    }
    let _pool = PoolGuard::acquire();
    STACK_CANARY_WORD.replace(value, |old, new| {
        if !GUARD_PAGES_ACTIVE.load(Ordering::Acquire) {
            visit_stack_bottoms(|bottom| (bottom == old).then_some(new));
        }
    })
}

/// `f(bottom word)` for every valid slot, storing `Some(word)` back; returns the slots visited.
/// Only while guard pages are off: with them on, the bottom word is unmapped.
fn visit_stack_bottoms(mut f: impl FnMut(u64) -> Option<u64>) -> usize {
    let mut total = 0usize;
    for i in 0..MAX_TASKS {
        // SAFETY: a valid slot's stack is mapped; a stack is freed only after its slot is invalid.
        unsafe {
            if TASK_VALID[i].load(Ordering::Relaxed) {
                total += 1;
                let bottom = KSTACK[i].load(Ordering::Relaxed) as *mut u64;
                if let Some(word) = f(bottom.read_volatile()) {
                    bottom.write_volatile(word);
                }
            }
        }
    }
    total
}

/// 24-bit fingerprint of the canary in force: SHA-256, top 24 bits. Collision 1 in 2^24.
/// Distinct canaries print distinct fingerprints. 2^40 candidates remain per fingerprint.
pub fn stack_canary_fingerprint() -> u32 {
    let mut h = azos_crypto::sha256::Sha256::new();
    h.update(b"AZOS-CANARY-FP-V1");
    h.update(&stack_canary().to_le_bytes());
    let d = h.finalize();
    u32::from_be_bytes([0, d[0], d[1], d[2]])
}

/// Guard pages replaced the canary, so `task_create` writes nothing.
/// `stack_canary_check` does not compare it.
pub fn stack_guard_pages_active() -> bool {
    GUARD_PAGES_ACTIVE.load(Ordering::Acquire)
}

mod table;
use table::TASKS;

/// Retained: pages never return to the page allocator.
/// Canary `task-cross-type-canary`: tasks come from a cache of another type.
#[cfg(not(feature = "task-cross-type-canary"))]
static TASK_CACHE: azos_mm::cache::Cache<Task> = azos_mm::cache::Cache::retained();
#[cfg(feature = "task-cross-type-canary")]
static UNTYPED_TASKS: azos_mm::cache::Cache<[u64; core::mem::size_of::<Task>().div_ceil(8)]> =
    azos_mm::cache::Cache::retained();

#[cfg(not(feature = "task-cross-type-canary"))]
fn task_source() -> *mut Task { TASK_CACHE.alloc_zeroed() }
#[cfg(feature = "task-cross-type-canary")]
fn task_source() -> *mut Task { UNTYPED_TASKS.alloc_zeroed().cast() }

/// Boot, once, before the first task, when `azos_mm::cache::PRELOAD` is set.
pub fn preload_tasks() -> bool {
    #[cfg(not(feature = "task-cross-type-canary"))]
    {
        if azos_mm::cache::PRELOAD { TASK_CACHE.preload(MAX_TASKS) } else { true }
    }
    #[cfg(feature = "task-cross-type-canary")]
    {
        true
    }
}

pub fn tasks_sealed() -> bool {
    #[cfg(not(feature = "task-cross-type-canary"))]
    {
        TASK_CACHE.is_sealed()
    }
    #[cfg(feature = "task-cross-type-canary")]
    {
        UNTYPED_TASKS.is_sealed()
    }
}

/// Address of slot `idx`'s task, `None` if never used. Exit and reuse keep the same task.
pub fn task_addr(idx: usize) -> Option<usize> {
    TASKS.addr(idx)
}

/// Whether `addr` (from [`task_addr`]) is a task-cache object. The cross-type canary makes this false.
pub fn task_from_task_cache(addr: usize) -> bool {
    #[cfg(not(feature = "task-cross-type-canary"))]
    {
        // SAFETY: `addr` is a task's (`task_addr`), which lies in a cache block.
        unsafe { TASK_CACHE.owns(addr) }
    }
    #[cfg(feature = "task-cross-type-canary")]
    {
        let _ = addr;
        false
    }
}

/// Which slots are in use. `Relaxed`: writers already hold `POOL_LOCK`, and readers scan with no lock. A plain `bool` racing a write is undefined.
/// A standalone fence synchronises only through an atomic on the same memory. The release fence orders `tid = 0` before `store(true)`, and a reader that observes `true` pairs its acquire fence with that release.
/// `tid` is still a plain `u32`, so the first probe can race a reallocation. Same `lb`/`sb` on RV64, no new fence or AMO.
static mut TASK_VALID: [AtomicBool; MAX_TASKS] =
    [const { AtomicBool::new(false) }; MAX_TASKS];

/// Lowest mapped byte of the kernel stack, 0 if none. Written under `POOL_LOCK` at create and reap.
pub(crate) static KSTACK: [AtomicUsize; MAX_TASKS] = [const { AtomicUsize::new(0) }; MAX_TASKS];
const _: () = assert!(STACK_SIZE == azos_mm::kstack::SIZE);

/// RISC-V requires the stack pointer 16-byte aligned.
const STACK_ALIGN_BYTES: usize = 16;

/// ABI-aligned top, before any prologue decrements SP.
fn task_stack_top(stack_idx: usize) -> usize {
    let top = KSTACK[stack_idx].load(Ordering::Relaxed) + STACK_SIZE;
    top & !(STACK_ALIGN_BYTES - 1)
}

static mut NEXT_TID: u32 = 1;

/// Set once `NEXT_TID` has wrapped. Until then `alloc_tid` skips the liveness check. After the wrap a candidate can repeat a live TID.
static TID_HAS_WRAPPED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Candidate search for [`alloc_tid`].
#[path = "../tid_alloc.rs"]
pub mod tid_alloc;
const _: () = assert!(tid_alloc::TID_LAST < azos_sync::kmutex::word::BOOT_OWNER);

/// Next TID. Skips 0. After the first wrap, skips any candidate `idx_for_tid` still resolves. At most `MAX_TASKS` TIDs are live, so `MAX_TASKS + 1` candidates always include a free one.
/// With `overflow-checks = true` a bare `+= 1` would panic at the wrap.
///
/// # Safety
/// Caller holds `POOL_LOCK` with interrupts disabled.
unsafe fn alloc_tid() -> u32 {
    let candidate = if TID_HAS_WRAPPED.load(Ordering::Relaxed) {
        tid_alloc::first_free(NEXT_TID, MAX_TASKS + 1, |t| idx_for_tid(t).is_some())
    } else {
        NEXT_TID
    };
    let next = tid_alloc::next_after(candidate);
    if next == 1 {
        TID_HAS_WRAPPED.store(true, Ordering::Relaxed);
    }
    NEXT_TID = next;
    candidate
}

/// Hint: slot of `tid % TID_SLOT_LEN`. Every lookup re-checks `TASK_VALID[slot] && TASKS[slot].tid() == tid` and scans on a miss.
/// Four times `MAX_TASKS`, rounded up to a power of two. Two live TIDs share a cell only when they differ by a multiple of that. The scan writes the cell back, so the older task pays once.
const TID_SLOT_LEN: usize = MAX_TASKS.next_power_of_two() * 4;
const _: () = assert!(MAX_TASKS < u16::MAX as usize, "TID_SLOT stores slot indices as u16");
static TID_SLOT: [AtomicU16; TID_SLOT_LEN] = [const { AtomicU16::new(u16::MAX) }; TID_SLOT_LEN];

/// Covers `TASKS`, `TASK_VALID`, and `NEXT_TID`.
static POOL_LOCK: AtomicBool = AtomicBool::new(false);

/// `Relaxed` so [`ring_claim_audit`] can read from the timer ISR without `CPU_LOCKS[cpu]` (taking it deadlocks). A plain field racing a store is undefined. On RV64 `Relaxed` is `ld`/`sd`: no fence, no AMO. Never `fetch_add`. Mutators hoist `head`/`count` because the compiler will not.
/// Intrusive lists through [`RQ_LINKS`]. A walk stops at `count`, at `MAX_TASKS`, and at an out-of-range link, so a raced audit read cannot loop.
pub(crate) type PrioQueue = crate::ready_list::ReadyList;

/// Slot `i`'s place in the one ready queue that holds it. A slot is queued on at most one CPU. Written under that CPU's lock. Sized by the task table.
pub(crate) static RQ_LINKS: [crate::ready_list::Link; MAX_TASKS] = [const { crate::ready_list::Link::new() }; MAX_TASKS];

// Slots are stored as `u32` and read sign-extended (`ready_list::rd`).
const _: () = assert!(MAX_TASKS < i32::MAX as usize, "ready-list links are u32 slots, read sign-extended");

/// `current_idx == usize::MAX` means no task. `ready_bitmap` bit `i` means level `i` is non-empty. `trailing_zeros` is the highest priority.
/// `ready_bitmap` and `current_idx` are `Relaxed`: the tick and `current_snapshot` read them off the owning hart without `CPU_LOCKS`. A stale value is acceptable there.
/// `align(32)` keeps `&PER_CPU[cpu]` one `slli 0x5`. At 24 bytes the index becomes `slli`/`slli`/`add`.
#[repr(align(32))]
struct PerCpuSched {
    current_idx:  AtomicUsize,
    ready_bitmap: AtomicU32,
    /// Address of the current task's `syscall_filter`, or 0. Written only with `current_idx` in [`set_current_task`], and by [`set_current_trap_reflection`] for the task running here. `seccomp-tests` rejects any other `current_idx.store(`.
    current_filter: AtomicUsize,
}

const EMPTY_CPU: PerCpuSched = PerCpuSched {
    current_idx:  AtomicUsize::new(usize::MAX),
    ready_bitmap: AtomicU32::new(0),
    current_filter: AtomicUsize::new(0),
};

/// Stores `next_idx` and that slot's filter address together. Past the pool the filter is null, and [`current_syscall_verdict`] reads that as `Allow`.
/// Both `context_switch` sites call this immediately before the switch, and only for this hart, so `Relaxed` matches the read in `current_syscall_verdict`. `prev_gone`: the task left has exited, so write nothing of it.
///
/// # Safety
/// Caller may touch `PER_CPU[cpu]`, and `cpu` is a real hart index.
#[inline]
unsafe fn set_current_task(cpu: usize, next_idx: usize, prev_gone: bool) {
    unsafe {
        let filter = if next_idx < MAX_TASKS {
            if azos_limits::PERSONALITY_LINUX {
                // Filter address, or 0 when traps are foreign. One load instead of the address arithmetic.
                FILTER_WORD[next_idx].load(Ordering::Relaxed)
            } else {
                core::ptr::addr_of!(TASKS[next_idx].syscall_filter) as usize
            }
        } else {
            0
        };
        let prev = PER_CPU[cpu].current_idx.load(Ordering::Relaxed);
        // Every task's thread pointer follows it (aarch64 TPIDR_EL0, x86_64 FS base; riscv64 `tp` lives in the trap frame).
        crate::fp::switch_thread_pointer(cpu, prev, next_idx);
        // Incoming thread's open I/O ports. Nothing on an ISA with no port space.
        crate::ioport::switch(cpu, next_idx);
        // riscv64: save a Linux task's live F/D state as it leaves, and load the arriver's if it has used the file.
        if crate::fp::SWITCH_STATE && next_idx < MAX_TASKS {
            crate::fp::switch(cpu, !prev_gone, next_idx, TASKS[next_idx].tid());
        }
        classes::on_switch(cpu, prev, next_idx);
        // EEVDF charges the task that stops and stamps the one that starts. Every dispatch path comes through here.
        fairq::on_switch(prev, next_idx);
        PER_CPU[cpu].current_idx.store(next_idx, Ordering::Relaxed);
        PER_CPU[cpu].current_filter.store(filter, Ordering::Relaxed);
    }
}

/// Run `read` with this hart's id and interrupts masked.
/// `current_cpu_id()` then `PER_CPU[cpu]` is two steps. A tick between them migrates the task, and the second read belongs to the first hart. A slot stays the task's after the mask lifts. A hart id is only this instant.
/// Three instructions: riscv64 `csrrci`, `andi`, `csrs`. aarch64 `mrs`, `msr DAIFSet`, `msr DAIF`.
#[inline(always)]
pub(crate) fn on_this_hart<R>(read: impl FnOnce(usize) -> R) -> R {
    // Gate canary `percpu-accessor-race-canary`: no mask, the old two steps.
    #[cfg(not(feature = "percpu-accessor-race-canary"))]
    let t = azos_mm::kheap::irq_off();
    let cpu = current_cpu_id();
    #[cfg(feature = "cpuid-probe")]
    crate::cpuid_probe::note_accessor(cpu);
    #[cfg(feature = "ktest")]
    accessor_audit::note(cpu);
    let r = read(cpu);
    #[cfg(not(feature = "percpu-accessor-race-canary"))]
    azos_mm::kheap::irq_restore(t);
    r
}

/// This hart and its current slot (`usize::MAX`: none), from one [`on_this_hart`] window.
#[inline(always)]
pub(crate) fn here() -> (usize, usize) {
    on_this_hart(|cpu| (cpu, table::CPU_SCHED[cpu].current_idx.load(Ordering::Relaxed)))
}

/// Slot of the task on this hart, `usize::MAX` when none.
#[inline(always)]
pub(crate) fn my_idx() -> usize {
    here().1
}

/// Filter address, or 0 while traps are foreign (in-kernel Linux personality, or between `SYS_FOREIGN_RESUME` and the next reflected trap). An unfilled slot reads 0, and that branch answers from the slot, so a missing write costs time.
static FILTER_WORD: [AtomicUsize; MAX_TASKS] = [const { AtomicUsize::new(0) }; MAX_TASKS];

/// 0 when the task's calls go to its personality.
pub(crate) fn filter_word_of(idx: usize) -> usize {
    FILTER_WORD.get(idx).map_or(0, |w| w.load(Ordering::Relaxed))
}

/// Publish slot `idx`'s word ([`FILTER_WORD`]) from its `abi`. Called where a
/// slot is filled, before it is runnable.
fn publish_filter_word(idx: usize) {
    if idx >= MAX_TASKS {
        return;
    }
    // A new occupant has not been signalled.
    #[cfg(feature = "personality-linux")]
    signal::clear_slot_signalled(idx);
    // A new occupant has registered no foreign entry and has nothing pending.
    #[cfg(feature = "personality-foreign")]
    crate::foreign::clear_slot(idx);
    // Filled under `POOL_LOCK` (or restored before publish). Only the address and one byte are read.
    let word = if TASKS[idx].abi == crate::task::ABI_LINUX && !cfg!(feature = "linux-abi-tag-canary") {
        0
    } else {
        core::ptr::addr_of!(TASKS[idx].syscall_filter) as usize
    };
    FILTER_WORD[idx].store(word, Ordering::Relaxed);
}

/// `reflected`: syscall word becomes 0 and the next trap is reflected. Otherwise the word is the filter address.
/// The other writer of `current_filter`. Writes the slot word and this CPU's copy together, interrupts off, so a migration cannot split them.
#[cfg(feature = "personality-foreign")]
pub(crate) fn set_current_trap_reflection(reflected: bool) {
    let irqs = azos_arch::ARCH.disable_all();
    if let Some(idx) = current_slot() {
        let cpu = current_cpu_id();
        // SAFETY: the current task's own slot, read for its address.
        let word = if reflected {
            0
        } else {
            core::ptr::addr_of!(TASKS[idx].syscall_filter) as usize
        };
        FILTER_WORD[idx].store(word, Ordering::Relaxed);
        // SAFETY: this CPU's own entry, interrupts off.
        unsafe { PER_CPU[cpu].current_filter.store(word, Ordering::Relaxed) };
    }
    azos_arch::ARCH.restore(irqs);
}

static mut PER_CPU: [PerCpuSched; MAX_CPUS] = [const { EMPTY_CPU }; MAX_CPUS];

/// Split from `PerCpuSched`. Beside `current_idx` the struct was 17,168 B on qemu and `&raw PER_CPU[cpu]` was a `mul` (`tools/bench/vsbench_compare.sh VSBENCH_ICOUNT=1`). At 16 B the index is a shift.
/// `NUM_PRIORITIES` list heads per CPU. Links live in [`RQ_LINKS`]. Boot-allocated for the possible CPUs. All-zero is the empty list. Wakeups enqueue on another CPU's queue.
pub(crate) static PER_CPU_QUEUES: azos_percpu::PerCpuRemote<[PrioQueue; NUM_PRIORITIES]> =
    // SAFETY: a `ReadyList` is atomics only; all-zero is the empty list.
    unsafe { azos_percpu::PerCpuRemote::zeroed() };

/// `cpu` must be below [`ncpu`]. Past it the area is `azos_percpu::POISON` and the access faults.
#[inline(always)]
pub(crate) fn cpu_queues(cpu: usize) -> &'static [PrioQueue; NUM_PRIORITIES] {
    // SAFETY: attached at boot, before any task exists, for every CPU below
    // `ncpu()`, and never freed; a `PrioQueue` is atomics, shared by `&`.
    unsafe { &*PER_CPU_QUEUES.ptr(cpu) }
}

/// Separate from `PerCpuSched` so that struct stays small. Length is `MAX_CPUS`, same as `PER_CPU`: a literal 4 compiled, then indexed out of bounds when `MAX_CPUS` grew.
/// Innermost scheduler lock. Order is donation lock, then `CPU_LOCKS[cpu]`.
/// Words, not `AtomicBool`: RV64 has no sub-word AMO, so a byte CAS was a masked `amoor.w` (nine instructions). A word is one `amoswap.w.aq` and one store. Two per switch.
static CPU_LOCKS: [AtomicU32; MAX_CPUS] =
    [const { AtomicU32::new(0) }; MAX_CPUS];

unsafe extern "C" {
    /// Null `old` restores `new` only. That is the first task.
    fn context_switch(old: *mut Task, new: *mut Task);
}

/// Disables interrupts before spinning on `POOL_LOCK`. A tick while the holder runs could dispatch a task that then spins here forever: same-hart deadlock. A caller that already disabled interrupts is restored to that state.
struct PoolGuard {
    prev_sstatus: azos_arch::InterruptState,
}

impl PoolGuard {
    fn acquire() -> Self {
        let prev_sstatus = azos_arch::ARCH.disable_all();

        while POOL_LOCK
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        PoolGuard { prev_sstatus }
    }
}

impl Drop for PoolGuard {
    fn drop(&mut self) {
        POOL_LOCK.store(false, Ordering::Release);
        azos_arch::ARCH.restore(self.prev_sstatus);
    }
}

/// Disables interrupts before the spin. Releases the lock, then restores interrupts, so a pending IRQ sees the lock free.
/// The only way to take `CPU_LOCKS`. A plain spin on the same lock deadlocks: the IRQ would spin for the holder it preempted. `do_schedule` runs from task context and from the timer ISR.
struct CpuLockGuard {
    cpu: usize,
    prev_sstatus: azos_arch::InterruptState,
}

impl CpuLockGuard {
    fn acquire(cpu: usize) -> Self {
        let prev_sstatus = azos_arch::ARCH.disable_all();

        cpu_lock_spin(cpu);
        CpuLockGuard { cpu, prev_sstatus }
    }
}

impl Drop for CpuLockGuard {
    fn drop(&mut self) {
        CPU_LOCKS[self.cpu].store(0, Ordering::Release);
        azos_arch::ARCH.restore(self.prev_sstatus);
    }
}

/// Test-and-set, then spin on a plain load, so waiters send no AMO traffic.
#[inline(always)]
fn cpu_lock_spin(cpu: usize) {
    while CPU_LOCKS[cpu].swap(1, Ordering::Acquire) != 0 {
        while CPU_LOCKS[cpu].load(Ordering::Relaxed) != 0 {
            core::hint::spin_loop();
        }
    }
}

/// `CPU_LOCKS[cpu]` when interrupts are already masked. Skips the save and restore [`CpuLockGuard`] does, twice per switch.
struct CpuLockIrqsOff {
    cpu: usize,
}

impl CpuLockIrqsOff {
    #[inline(always)]
    fn acquire(cpu: usize) -> Self {
        cpu_lock_spin(cpu);
        CpuLockIrqsOff { cpu }
    }
}

impl Drop for CpuLockIrqsOff {
    #[inline(always)]
    fn drop(&mut self) {
        CPU_LOCKS[self.cpu].store(0, Ordering::Release);
    }
}

#[inline]
fn prio_bucket(priority: u32) -> usize {
    (priority as usize).min(NUM_PRIORITIES - 1)
}

/// Caller holds `CPU_LOCKS[cpu]`. `false`: this call added nothing. Only `Full` can drop work.
unsafe fn cpu_enqueue(cpu: usize, idx: usize) -> bool {
    cpu_enqueue_as(cpu, idx, false)
}

/// `requeue`: `idx` was just running, or a pick put back, and keeps its fair-order place.
unsafe fn cpu_enqueue_as(cpu: usize, idx: usize, requeue: bool) -> bool {
    let task = task_mut(idx);
    let prio = prio_bucket(task.priority.load(Ordering::Relaxed));
    // `CPU_LOCKS[cpu]` covers one CPU. Two wakers can pick different CPUs (`state` flips without `POOL_LOCK`, `wake_target_cpu` is approximate). A load-then-store lets both append. The swap is the arbitration.
    let already = task.queued.swap(true, Ordering::AcqRel);
    // One load. The atomic will not stay in a register across `enqueue_decision`.
    let q = &cpu_queues(cpu)[prio];
    let count = q.count();

    match enqueue_decision(already, count, MAX_TASKS) {
        // Still queued by the winner. Leave the claim.
        // Measured on ring-3 ipctest `-smp 4`: `wake_expired_timers` in every hart's timer ISR, and `try_wake_task` has nothing between `state != Blocked` and `state = Ready`. Refusals were already queued.
        EnqueueOutcome::AlreadyQueued => false,
        EnqueueOutcome::Full => {
            // Won the claim and cannot honour it. Release, or the task can never be enqueued again.
            task.queued.store(false, Ordering::Release);
            // Stays Ready and unqueued. The next wake enqueues it. Overwriting a live entry would drop another task.
            enqueue_full_report(cpu, prio, count, task.tid());
            false
        }
        EnqueueOutcome::Append => {
            // `&`, not `&mut`: `ring_claim_audit` shares these bytes from another hart's timer ISR.
            // `count` was loaded under this lock. Plain stores, no AMO.
            #[cfg(feature = "ktest")]
            ktest_enqueue_window(idx);
            if (fairq::is_fair(prio as u32) || cfg!(feature = "eevdf-place-reread-canary"))
                && !fairq::place(cpu, idx, requeue, prio)
            {
                task.queued.store(false, Ordering::Release);
                return false;
            }
            q.push_back(&RQ_LINKS, idx, count);
            let bm = &PER_CPU[cpu].ready_bitmap;
            bm.store(bm.load(Ordering::Relaxed) | (1 << prio), Ordering::Relaxed);
            true
        }
    }
}

/// Out of line. Formatting this inline gave every enqueue a frame and six saved registers.
#[cold]
#[inline(never)]
fn enqueue_full_report(cpu: usize, prio: usize, count: usize, tid: u32) {
    azos_records::kerr!(
        "[SCHED] BUG: ready queue cpu{} prio{} full ({} entries) — task {} not enqueued",
        cpu, prio, count, tid,
    );
}

unsafe fn cpu_dequeue(cpu: usize) -> Option<usize> {
    cpu_dequeue_as::<true>(cpu)
}

/// [`cpu_dequeue`]; `WITH_RUNNING`: the running task competes, so `None` can
/// mean it is the best. A drain passes false: `None` means the queue is empty.
unsafe fn cpu_dequeue_as<const WITH_RUNNING: bool>(cpu: usize) -> Option<usize> {
    let bm = &PER_CPU[cpu].ready_bitmap;
    let bitmap = bm.load(Ordering::Relaxed);
    // Levels the list pop may take. Fair levels drop out when the EEVDF pick found only reservations.
    let mut pickable = bitmap;
    if bitmap == 0 {
        return None;
    }
    // Most urgent level is fair: one EEVDF queue, and the running task is a candidate, so the pick is not the list head.
    if bitmap & rt::LEVELS_BAND == 0 && bitmap & rt::LEVELS_NONBAND != 0 {
        match fairq::take(cpu, WITH_RUNNING) {
            fairq::Fair::Task(idx) => return Some(idx),
            // The running task is still the best.
            fairq::Fair::Keep => return None,
            // Only reservations at these levels.
            fairq::Fair::Empty => {
                pickable &= !rt::LEVELS_NONBAND;
                if pickable == 0 {
                    return None;
                }
            }
        }
    }
    let prio = pickable.trailing_zeros() as usize;
    if prio >= NUM_PRIORITIES {
        return None; // A `u32` bitmap cannot set a bit past 31. Keeps the index in range.
    }
    // `&`, not `&mut`: the audit shares these bytes from another hart's timer ISR.
    let q = &cpu_queues(cpu)[prio];
    let count = q.count();
    if count == 0 {
        // Bitmap says occupied, list says empty. `count -= 1` underflows, and `overflow-checks = true` resets the board.
        bm.store(bitmap & !(1 << prio), Ordering::Relaxed);
        return None;
    }
    let Some(idx) = q.pop_front(&RQ_LINKS, count) else {
        // Head link out of range: the list reset itself to empty.
        bm.store(bitmap & !(1 << prio), Ordering::Relaxed);
        return None;
    };
    let count = count - 1;
    if count == 0 {
        // The lock is held, so this is the value just loaded. A reload is no safer against `boost_ready_task` / `restore_ready_task`: `&=` is not an atomic RMW. Those two need the lock.
        bm.store(bitmap & !(1 << prio), Ordering::Relaxed);
    }
    // The only pop, so the only place `queued` is released. Left set, the task can never be enqueued again.
    if idx < MAX_TASKS {
        task_mut(idx).queued.store(false, Ordering::Release);
    }
    Some(idx)
}

/// SMT siblings plus itself, or 0 when core scheduling is off or `cpu` has no sibling.
#[inline(always)]
fn core_smt(cpu: usize) -> topo::Mask {
    if !azos_limits::SCHED_CORE {
        return 0;
    }
    let m = topo::mask(Level::Smt, cpu);
    if m.count_ones() > 1 { m } else { 0 }
}

/// Domain of `idx`, strong for the band and for a reservation. Idle claims nothing.
unsafe fn core_claim_of(cpu: usize, idx: usize) -> Claim {
    let t = task_ref(idx);
    let prio = t.priority.load(Ordering::Relaxed);
    if prio == crate::task::IDLE_PRIORITY {
        return Claim::IDLE;
    }
    Claim::task(t.domain(), is_rt_priority(prio) || rt::reserved_here(cpu, idx))
}

/// Nonzero. `topo::CoreSched` rejects a zero clock.
#[inline(always)]
fn core_now() -> u64 {
    azos_time::now() | 1
}

/// `SCHED_CORE_PATIENCE_US` in timer counts.
const CORE_PATIENCE: u64 =
    azos_time::TIMER_FREQ * azos_limits::SCHED_CORE_PATIENCE_US / 1_000_000;

/// On a core-scheduled hart, only when `cur` and `ti` hold the same claim. The hand-off skips the pick that admits a claim.
#[inline(always)]
unsafe fn core_direct_ok(cpu: usize, cur: usize, ti: usize) -> bool {
    core_smt(cpu) == 0 || core_claim_of(cpu, cur) == core_claim_of(cpu, ti)
}

/// `start` records the first task's claim. Nothing can be refused yet, so it is not asked.
unsafe fn core_started(cpu: usize, idx: usize) {
    let smt = core_smt(cpu);
    if smt != 0 {
        topo::CORE.force(smt, cpu, core_claim_of(cpu, idx));
    }
}

/// Idle task of `cpu`, off its queue. Absent while it is running.
unsafe fn cpu_take_idle(cpu: usize) -> Option<usize> {
    let _g = CpuLockIrqsOff::acquire(cpu);
    let prio = crate::task::IDLE_PRIORITY as usize;
    let bm = &PER_CPU[cpu].ready_bitmap;
    let q = &cpu_queues(cpu)[prio];
    let count = q.count();
    if count == 0 {
        return None;
    }
    let idx = q.pop_front(&RQ_LINKS, count);
    if idx.is_none() || count == 1 {
        bm.store(bm.load(Ordering::Relaxed) & !(1 << prio), Ordering::Relaxed);
    }
    let idx = idx?;
    if idx < MAX_TASKS {
        task_mut(idx).queued.store(false, Ordering::Release);
    }
    Some(idx)
}

/// Takes `CPU_LOCKS[cpu]` and drops it before return, so it is never held across `context_switch`.
unsafe fn cpu_dequeue_locked(cpu: usize) -> Option<usize> {
    let _g = CpuLockGuard::acquire(cpu);
    cpu_dequeue(cpu)
}

/// Next task off `cpu`'s queue. The running task does not compete.
unsafe fn cpu_drain_locked(cpu: usize) -> Option<usize> {
    let _g = CpuLockGuard::acquire(cpu);
    cpu_dequeue_as::<false>(cpu)
}

/// Own hart, interrupts already masked. No `sstatus` save, and no doorbell: this hart is awake.
#[inline(always)]
unsafe fn cpu_requeue_self(cpu: usize, idx: usize) -> bool {
    let _g = CpuLockIrqsOff::acquire(cpu);
    cpu_enqueue_as(cpu, idx, true)
}

/// Takes `CPU_LOCKS[cpu]` for the enqueue only.
unsafe fn cpu_enqueue_locked(cpu: usize, idx: usize) -> bool {
    let appended = {
        let _g = CpuLockGuard::acquire(cpu);
        cpu_enqueue(cpu, idx)
    };
    ring_doorbell(cpu, idx, appended);
    restart_local_tick(cpu, appended);
    appended
}

#[inline]
fn restart_local_tick(cpu: usize, appended: bool) {
    // A remote CPU restarts in the doorbell handler.
    if azos_limits::NOHZ_FULL && appended && cpu == current_cpu_id() {
        azos_time::tick_restart();
    }
}

// The stop is decided in the tick, not in `do_schedule`: an RT task with nothing better returns from `schedule()` without reaching it. Sleepers and RT instants compare against the stop deadline (`timebase::arm_if_earlier`), never rounded to it.

/// `isolcpus` under NOHZ_FULL.
static NOHZ_CPUS: AtomicU64 = AtomicU64::new(0);

/// Task the last tick saw alone, and for how many ticks (`nohz::pack`). Written only by that CPU's tick.
static NOHZ_SEEN: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// RCU first: user mode must count as quiescent before any tick may stop.
pub(crate) fn nohz_publish(mask: u64) {
    azos_sync::qsbr::set_isolated_cpus(mask);
    if !azos_limits::NOHZ_FULL {
        return;
    }
    azos_sync::qsbr::set_tickless_cpus(mask);
    NOHZ_CPUS.store(mask, Ordering::Release);
    if mask != 0 {
        azos_time::set_tick_stop_hook(nohz_tick_hook);
    }
}

/// From the tick handler, interrupts off.
fn nohz_tick_hook() -> bool {
    use azos_time::nohz;
    let cpu = current_cpu_id();
    if !nohz::in_mask(NOHZ_CPUS.load(Ordering::Acquire), cpu) {
        return false;
    }
    let Some(seen) = NOHZ_SEEN.get(cpu) else { return false };
    // SAFETY: the tables are static; a tick reads the interrupted task as
    // `current_task_vdso_facts` does, and a stale answer only delays or
    // hastens a stop that the next tick revises.
    let (tid, lone) = unsafe {
        let idx = PER_CPU[cpu].current_idx.load(Ordering::Relaxed);
        if idx >= MAX_TASKS {
            (0, false)
        } else {
            let t = task_ref(idx);
            let c = nohz::Cpu {
                isolated: true,
                running_rt: nohz::running_rt(
                    t.state() == TaskState::Running,
                    t.priority.load(Ordering::Relaxed),
                    crate::task::RT_PRIORITY_THRESHOLD,
                ),
                other_ready: nohz::others_ready(
                    PER_CPU[cpu].ready_bitmap.load(Ordering::Relaxed),
                    crate::task::IDLE_PRIORITY,
                ),
                wake_pending: !crate::wake_list::is_empty(&REMOTE_WAKE_HEAD[cpu]),
            };
            (t.tid(), nohz::lone_rt(c))
        }
    };
    let (now_seen, stop) = nohz::observe(nohz::unpack(seen.load(Ordering::Relaxed)), tid, lone);
    seen.store(nohz::pack(now_seen), Ordering::Relaxed);
    stop
}

/// Runtime canary `wake-no-ipi`: a wake of the CPU [`wake_ipi_probe`] names rings no doorbell. Only that CPU, and only while the probe holds it.
static CANARY_WAKE_NO_IPI: AtomicBool = AtomicBool::new(false);
static WAKE_IPI_PROBE_CPU: AtomicUsize = AtomicUsize::new(usize::MAX);

/// ktest: the CPU whose doorbell the canary withholds (`None`: none).
#[cfg(feature = "ktest")]
pub fn wake_ipi_probe(cpu: Option<usize>) {
    WAKE_IPI_PROBE_CPU.store(cpu.unwrap_or(usize::MAX), Ordering::Relaxed);
}

/// Arm [`CANARY_WAKE_NO_IPI`].
pub fn canary_wake_no_ipi() {
    CANARY_WAKE_NO_IPI.store(true, Ordering::Relaxed);
}

/// Doorbell shared with the deferred remote wake.
#[inline(always)]
unsafe fn ring_doorbell(cpu: usize, idx: usize, appended: bool) {
    let _ = idx;

    // Idle is `wfi`, and the tick is programmed at the next real deadline, so an idle hart can sleep arbitrarily long. A remote Ready task does not run until something wakes that hart.
    // No doorbell for this hart (it is awake) or for a refused enqueue (nothing new). A hart that never came up returns an SBI error, ignored. `cpu` is the logical id (`tp`).
    if appended && cpu != current_cpu_id() && !(azos_limits::CANARY_RUNTIME && CANARY_WAKE_NO_IPI.load(Ordering::Relaxed) && WAKE_IPI_PROBE_CPU.load(Ordering::Relaxed) == cpu) {
        // Placed onto a CPU that has since stopped. One load, on a path about to send an IPI.
        if azos_limits::CPU_HOTPLUG && crate::smp::cpu_is_stopped(cpu) && stopped_cpu_wake(cpu) {
            return;
        }
        #[cfg(target_arch = "riscv64")]
        let rc = azos_arch::firmware::send_ipi(cpu);
        // aarch64: GICv3 SGI (`ICC_SGI1R_EL1`) has no completion status. `0` means the write was issued.
        #[cfg(not(target_arch = "riscv64"))]
        let rc: isize = {
            use azos_arch::Interrupts;
            azos_arch::ARCH.send_ipi(cpu);
            0
        };
        let _ = rc;
        #[cfg(feature = "ipc-census")]
        {
            wakelat::rang(idx);
            wakelat::ipi_sent(rc != 0);
        }
    }
}

// Another CPU's queue is tried once. If the lock is held, the slot goes on `wake_list` and the doorbell's interrupt arm queues it. Measured (riscv64 `-icount`, rt7): 0-2 times a boot, every `try_wake_task` stage under 3 us.

/// `wake_list::NIL` when empty.
static REMOTE_WAKE_HEAD: [AtomicU32; MAX_CPUS] =
    [const { AtomicU32::new(crate::wake_list::NIL) }; MAX_CPUS];
/// Link while the slot waits on a deferred list.
static REMOTE_WAKE_NEXT: [AtomicU32; MAX_TASKS] =
    [const { AtomicU32::new(crate::wake_list::NIL) }; MAX_TASKS];
/// Deferred, drained, and dropped because the slot was no longer valid.
static REMOTE_WAKE_DEFERRED: AtomicU32 = AtomicU32::new(0);
static REMOTE_WAKE_DRAINED: AtomicU32 = AtomicU32::new(0);
static REMOTE_WAKE_STALE: AtomicU32 = AtomicU32::new(0);

/// (deferred, drained, stale) since boot.
pub fn remote_wake_counts() -> (u32, u32, u32) {
    (
        REMOTE_WAKE_DEFERRED.load(Ordering::Relaxed),
        REMOTE_WAKE_DRAINED.load(Ordering::Relaxed),
        REMOTE_WAKE_STALE.load(Ordering::Relaxed),
    )
}

/// `Some(appended)` when the lock was free and the deferred list empty. `None`: the caller must defer. The list is tested and drained under the same lock, so a direct wake cannot pass a deferred one.
/// Past the online prefix the path stays direct: nothing runs `do_schedule` to drain, and `rebalance_from_offline_cpus` only rescues what is already queued.
#[inline(always)]
unsafe fn remote_wake_try(cpu: usize, idx: usize) -> Option<bool> {
    if cpu >= NUM_ONLINE_CPUS.load(Ordering::Relaxed) {
        return Some(cpu_enqueue_locked(cpu, idx));
    }
    let prev = azos_arch::ARCH.disable_all();
    if CPU_LOCKS[cpu].swap(1, Ordering::Acquire) != 0 {
        azos_arch::ARCH.restore(prev);
        return None;
    }
    if !crate::wake_list::is_empty(&REMOTE_WAKE_HEAD[cpu]) {
        CPU_LOCKS[cpu].store(0, Ordering::Release);
        azos_arch::ARCH.restore(prev);
        return None;
    }
    let appended = cpu_enqueue(cpu, idx);
    CPU_LOCKS[cpu].store(0, Ordering::Release);
    azos_arch::ARCH.restore(prev);
    ring_doorbell(cpu, idx, appended);
    Some(appended)
}

/// Oldest first, from the doorbell's interrupt arm. Not at `do_schedule` entry: every switch would pay it. Every push rings the doorbell, which ends `wfi`. One relaxed load when empty.
#[inline(always)]
unsafe fn remote_wake_drain_on(cpu: usize) {
    if azos_limits::SCHED_REMOTE_WAKE_DEFER
        && !crate::wake_list::is_empty(&REMOTE_WAKE_HEAD[cpu])
    {
        remote_wake_drain_slow(cpu);
    }
}

/// [`remote_wake_drain_on`] for the calling CPU.
pub fn drain_remote_wakes() {
    // A doorbell means a task was queued here, or is about to be. An RT task that keeps the CPU returns from `schedule()` without `do_schedule`, and the RT budget is charged only by a tick.
    if azos_limits::NOHZ_FULL {
        azos_time::tick_restart();
    }
    unsafe { remote_wake_drain_on(current_cpu_id()) }
}

/// From `cpu` itself, interrupts off. Its doorbell will not be taken before it stops.
pub(crate) unsafe fn remote_wake_drain_here(cpu: usize) {
    remote_wake_drain_on(cpu);
}

#[inline(never)]
unsafe fn remote_wake_drain_slow(cpu: usize) {
    let valid = |i: usize| i < MAX_TASKS && TASK_VALID[i].load(Ordering::Relaxed);
    let _g = CpuLockGuard::acquire(cpu);
    let n = crate::wake_list::drain(&REMOTE_WAKE_HEAD[cpu], &REMOTE_WAKE_NEXT, |i| {
        if !valid(i) {
            REMOTE_WAKE_STALE.fetch_add(1, Ordering::Relaxed);
        } else if !cpu_enqueue(cpu, i) {
            WAKE_ENQ_REFUSED.fetch_add(1, Ordering::Relaxed);
        }
    });
    REMOTE_WAKE_DRAINED.fetch_add(n as u32, Ordering::Relaxed);
}

/// `false`: the queue refused the enqueue. Callers count that as `WAKE_ENQ_REFUSED`.
#[inline]
unsafe fn wake_enqueue_locked(cpu: usize, idx: usize) -> bool {
    let appended = enqueue_remote_aware(cpu, idx);

    if azos_trace::sched_on() {
        azos_trace::raw::sched_wakeup(task_ref(idx).tid(), cpu as u32, current_task_tid());
    }
    appended
}

/// `true` when queued, or deferred and therefore certain to be.
#[inline(always)]
unsafe fn enqueue_remote_aware(cpu: usize, idx: usize) -> bool {
    #[cfg(feature = "ktest")]
    if KTEST_PLACED_DEFER.load(Ordering::Relaxed) && KTEST_PLACED_TID.load(Ordering::Relaxed) == task_ref(idx).tid() {
        defer_remote_wake(cpu, idx);
        return true;
    }
    // Another CPU's queue is never spun on. A held lock defers. This CPU stays direct.
    if azos_limits::SCHED_REMOTE_WAKE_DEFER && cpu != current_cpu_id() {
        match remote_wake_try(cpu, idx) {
            Some(appended) => appended,
            None => {
                defer_remote_wake(cpu, idx);
                // The drain counts a refusal.
                true
            }
        }
    } else {
        cpu_enqueue_locked(cpu, idx)
    }
}

/// Task woken under a placement the test chose.
#[cfg(feature = "ktest")]
static KTEST_PLACED_TID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[cfg(feature = "ktest")]
static KTEST_PLACED_CPU: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[cfg(feature = "ktest")]
static KTEST_PLACED_DEFER: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The fence pairs with `drain_stopped_cpu`: the drain sees the push, or the doorbell sees `cpu` stopped.
#[cold]
unsafe fn defer_remote_wake(cpu: usize, idx: usize) {
    crate::wake_list::push(&REMOTE_WAKE_HEAD[cpu], &REMOTE_WAKE_NEXT, idx);
    REMOTE_WAKE_DEFERRED.fetch_add(1, Ordering::Relaxed);
    core::sync::atomic::fence(Ordering::SeqCst);
    ring_doorbell(cpu, idx, true);
}

/// Move what a stopped `cpu` still held. Whether anything moved.
#[cold]
#[inline(never)]
unsafe fn stopped_cpu_wake(cpu: usize) -> bool {
    if azos_limits::CANARY_RUNTIME && CANARY_STOPPED_WAKE_STAYS.load(Ordering::Relaxed) {
        return false;
    }
    drain_stopped_cpu(cpu);
    true
}

/// Runtime canary `hotplug-stale-wake-stays`: [`stopped_cpu_wake`] moves nothing.
static CANARY_STOPPED_WAKE_STAYS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// See [`CANARY_STOPPED_WAKE_STAYS`].
pub fn canary_stopped_wake_stays() {
    CANARY_STOPPED_WAKE_STAYS.store(true, Ordering::Relaxed);
}

/// Times the `context_saving` gate handed the task back at its deadline.
/// Must stay zero. Non-zero means a save was still outstanding for over a millisecond (the IPC wedge). Always compiled, so a board failure is visible.
pub static SPIN_GATE_EXPIRED: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

pub fn spin_gate_expired() -> u32 {
    SPIN_GATE_EXPIRED.load(Ordering::Relaxed)
}

// One 64-bit word per 64 slots: one word at 64 slots, 64 words at 4096.
#[path = "../slot_bitmap.rs"]
mod slot_bitmap;

/// Words in the audit's slot bitmaps.
const SLOT_WORDS: usize = slot_bitmap::words_for(MAX_TASKS);

const _: () = assert!(
    slot_bitmap::SlotBitmap::<SLOT_WORDS>::capacity() >= MAX_TASKS,
    "ring_claim_audit's slot bitmap must hold a bit for every task slot (MAX_TASKS)",
);

/// Previous sample's `claim_no_entry` set. Persistence is two consecutive samples.
static PREV_CLAIM_NO_ENTRY: [core::sync::atomic::AtomicU64; SLOT_WORDS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; SLOT_WORDS];

/// `(claim_no_entry, entry_no_claim, duplicate_entries, persistent)`, counts of slots. The census treats `Ready && !queued` as healthy, so a claim with no list entry is invisible there.
/// Runs from the timer ISR without `CPU_LOCKS`: taking one deadlocks against a hart interrupted while holding it. One sample can disagree for a few instructions. `persistent` is two consecutive samples.
/// The walk is `ReadyList::iter`, bounded by `count` and `MAX_TASKS`, every link range-checked. A raced value is never used in arithmetic. `panic = "abort"` inside the timer ISR resets the board.
/// `Relaxed` makes each read legal and is `ld`/`sd` on RV64. It is not a snapshot. A seqlock would deadlock: the timer ISR can land on the writing hart between the two `fetch_add`s.
/// `t.name` stays a plain `[u8; 32]` because the callers need a contiguous `&[u8]`. `t.tid` stays a plain `u32`: it is the sentinel payload (`tid` zeroed, fence, then publish), and a stale match let an owner-mismatch wipe hit the wrong capability table.
pub fn ring_claim_audit() -> (u32, u32, u32, u32) {
    // On the stack: every hart's timer interrupt can run this at once. 8 B at 64 slots, 512 B at 4096. Kernel stacks are 32 KiB on RV64, 16 on embedded.
    let mut present = slot_bitmap::SlotBitmap::<SLOT_WORDS>::new();
    let mut dup: u32 = 0;
    unsafe {
        for cpu in 0..ncpu() {
            // The first tick can land before `setup_per_cpu_areas`. An unattached CPU holds POISON (`0xdeadc0de00000000`).
            if !PER_CPU_QUEUES.attached(cpu) {
                continue;
            }
            for prio in 0..NUM_PRIORITIES {
                let q = &cpu_queues(cpu)[prio];
                // No lock. Bounded by `count` and `MAX_TASKS`. A raced list ends early or shows a stale slot. The two-sample filter absorbs that.
                for idx in q.iter(&RQ_LINKS) {
                    if idx < MAX_TASKS && present.insert(idx) {
                        dup += 1;
                    }
                }
            }
        }

        // One word of 64 slots at a time. A clean tick restarts that slot's two-sample count. Concurrent audits can tear a multi-word sample. The filter absorbs that. At 64 slots there is one word.
        let counts = slot_bitmap::claim_pass(
            &present,
            MAX_TASKS,
            |i| {
                if i < MAX_TASKS && TASK_VALID[i].load(Ordering::Relaxed) {
                    Some(TASKS[i].queued.load(Ordering::Acquire))
                } else {
                    None
                }
            },
            |w, mask| match PREV_CLAIM_NO_ENTRY.get(w) {
                Some(prev) => prev.swap(mask, Ordering::Relaxed),
                None => 0,
            },
            crate::task::claim_audit_persistent,
            |i| {
                if i >= MAX_TASKS { return; }
                let t = &TASKS[i];
                let len = t.name.iter().position(|&b| b == 0)
                    .unwrap_or(TASK_NAME_MAX_LEN);
                let name = core::str::from_utf8(&t.name[..len]).unwrap_or("<?>");
                azos_records::kprintln!(
                    "[SCHED] CLAIM-NO-ENTRY tid={} name={} state={:?} prio={} \
                     — claims a queue slot that no ring holds, twice running",
                    t.tid(), name, t.state(), t.priority.load(Ordering::Relaxed),
                );
            },
        );

        (counts.claim_no_entry, counts.entry_no_claim, dup, counts.persistent)
    }
}

/// Caller holds `POOL_LOCK`. `tid` is cleared to 0 (a value `NEXT_TID` never issues) before `TASK_VALID` publishes the slot. RVWMO reorders plain stores, so the Release fence is what orders that clear. A stale TID match wiped the new task's capability table.
unsafe fn alloc_slot() -> Option<usize> {
    for i in 0..MAX_TASKS {
        if !TASK_VALID[i].load(Ordering::Relaxed) {
            if TASKS.ensure(i).is_none() {
                return None;
            }
            task_mut(i).set_tid(0);
            // Previous occupant's "exiting" bit. Same Release fence as the tid clear, before `TASK_VALID` publishes the slot.
            TASK_EXITING[i].store(false, Ordering::Relaxed);
            DOMAIN_DEPART[i].store(DEPART_NONE, Ordering::Relaxed);
            SUBREAPER[i].store(false, Ordering::Relaxed);
            EXIT_REPARENTS[i].store(false, Ordering::Relaxed);
            // A forced stop the previous occupant left counted is settled.
            stop_policy::forced_clear(&FORCED_ACCT[i], &FORCED_PENDING);
            core::sync::atomic::fence(Ordering::Release);
            TASK_VALID[i].store(true, Ordering::Relaxed);
            return Some(i);
        }
    }
    None
}

/// # Safety
/// `idx < MAX_TASKS`, and the caller owns every non-atomic field it writes: it runs as the slot's task, or holds `POOL_LOCK` or the slot's CPU lock. Atomic-only users take [`task_ref`].
unsafe fn task_mut(idx: usize) -> &'static mut Task {
    unsafe { &mut *TASKS.get_mut(idx) }
}

/// Scores who lives on a hart, not who is runnable this instant. `rt-motor` and `flight-ctrl` are periodic, so a queue sample calls their hart idle and then strands the child behind them.
/// Order is `(rt_blocking, blocking, total)`. `total` only breaks ties: fifty same-priority tasks still dispatch a newcomer, one higher-priority resident never does.
/// Home is `cpu_affinity` when pinned, else `context.tp`. `exclude` is the task being placed (`usize::MAX` for none).
/// From the timer ISR (`#[wcet(30_us)]` on `schedule`). At most `MAX_TASKS` slots, two cache lines each (`context.tp` at 120, `state`/`priority`/`cpu_affinity` at 132..145). A stale sample misplaces once.
/// `NUM_ONLINE_CPUS` is Acquire against the SeqCst stores around `wake_harts`, so a hart that never started is not scored as idle. Kept when `sched-o1-placement` is on so `ipc-census` can cross-check the histogram.
#[cfg_attr(
    all(feature = "sched-o1-placement", not(feature = "ipc-census")),
    allow(dead_code, reason = "read only by the ipc-census cross-check")
)]
unsafe fn find_best_cpu_scan(prio: u32, exclude: usize, num_online: usize) -> [CpuLoad; MAX_CPUS] {
    let bucket = prio_bucket(prio);
    let mut loads = [CpuLoad { rt_blocking: 0, blocking: 0, total: 0 }; MAX_CPUS];
    for i in 0..MAX_TASKS {
        if i == exclude || !TASK_VALID[i].load(Ordering::Relaxed) {
            continue;
        }
        let t = &TASKS[i];
        // A zombie will not contend again.
        if t.state() == TaskState::Zombie {
            continue;
        }
        let home = if let Some(p) = t.pinned() {
            p.min(ncpu() - 1)
        } else {
            (t.context.tp as usize).min(ncpu() - 1)
        };
        if home >= num_online {
            continue;
        }
        // One load. The compiler will not CSE an atomic, and this runs under `#[wcet(30_us)]`.
        let t_prio = t.priority.load(Ordering::Relaxed);
        let (rt, blk, tot) = crate::task::resident_load_contribution(
            t.state(),
            prio_bucket(t_prio),
            is_rt_priority(t_prio),
            bucket,
        );
        loads[home].total       = loads[home].total.saturating_add(tot);
        loads[home].blocking    = loads[home].blocking.saturating_add(blk);
        loads[home].rt_blocking = loads[home].rt_blocking.saturating_add(rt);
    }
    loads
}

/// Runtime canary `asym-rt-place-flat`: placement ignores capacity.
#[cfg(feature = "ktest")]
static CANARY_RT_PLACE_FLAT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Runtime canary `asym-place-small`: placement wants the smallest CPU, which the
/// misfit move then undoes, every period.
#[cfg(feature = "ktest")]
static CANARY_PLACE_SMALL: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// See [`CANARY_PLACE_SMALL`].
#[cfg(feature = "ktest")]
pub fn canary_place_small() {
    CANARY_PLACE_SMALL.store(true, Ordering::Relaxed);
}
/// See [`CANARY_RT_PLACE_FLAT`].
#[cfg(feature = "ktest")]
pub fn canary_rt_place_flat() {
    CANARY_RT_PLACE_FLAT.store(true, Ordering::Relaxed);
}

/// Ktest: where placement sends a real-time task when only `a` and `b` are free.
#[cfg(feature = "ktest")]
pub fn ktest_rt_pick_between(a: usize, b: usize) -> usize {
    let online = NUM_ONLINE_CPUS.load(Ordering::Acquire).min(MAX_CPUS);
    let mut loads = [CpuLoad { blocking: 0, rt_blocking: 0, total: 1 }; MAX_CPUS];
    loads[a].total = 0;
    loads[b].total = 0;
    pick_for(&loads[..online])
}

/// Ktest: where placement sends a task of priority `prio` now, on real loads.
#[cfg(feature = "ktest")]
pub fn ktest_place_now(prio: u32) -> usize {
    unsafe { find_best_cpu(prio, usize::MAX) }
}

/// The CPU placement picks from `loads`: where CPUs differ in capacity, the
/// biggest of the equally loaded ones. A real-time task needs it; a fair one too,
/// or it would wake on a small CPU only for the misfit move to take it back.
fn pick_for(loads: &[CpuLoad]) -> usize {
    #[cfg(feature = "ktest")]
    if CANARY_RT_PLACE_FLAT.load(Ordering::Relaxed) {
        return pick_cpu_by_load(loads);
    }
    #[cfg(feature = "ktest")]
    if CANARY_PLACE_SMALL.load(Ordering::Relaxed) {
        return (0..loads.len()).rev().min_by_key(|&c| topo::capacity(c)).unwrap_or(0);
    }
    if topo::ASYM {
        crate::task::pick_cpu_biggest_of_free(loads, topo::capacity, topo::rank)
    } else {
        pick_cpu_by_load(loads)
    }
}

#[cfg(not(feature = "sched-o1-placement"))]
unsafe fn find_best_cpu(prio: u32, exclude: usize) -> usize {
    let num_online = NUM_ONLINE_CPUS.load(Ordering::Acquire).min(MAX_CPUS);
    if num_online <= 1 {
        return 0;
    }
    let loads = find_best_cpu_scan(prio, exclude, num_online);
    pick_for(&loads[..num_online])
}

/// `ipc-census` cross-check of the histogram against `find_best_cpu_scan`,
/// run on every placement query: how many queries were checked, how many
/// disagreed on any online CPU's score, and how many of those changed the
/// CPU picked. A wiring bug drifts the histogram permanently, so it shows
/// as a mismatch on nearly every query after the first; a query racing a
/// transition on another hart shows as a rare one.
#[cfg(all(feature = "sched-o1-placement", feature = "ipc-census"))]
#[path = "../hist_check.rs"]
pub mod hist_check;

/// U02-3 task 3a: `find_best_cpu` via the O(`NUM_PRIORITIES`) histogram
/// instead of the O(`MAX_TASKS`) scan above. `exclude`'s recorded key is
/// subtracted (`load_excluding`) — the histogram equivalent of the scan's
/// `if i == exclude { continue }`.
#[cfg(feature = "sched-o1-placement")]
unsafe fn find_best_cpu(prio: u32, exclude: usize) -> usize {
    let num_online = NUM_ONLINE_CPUS.load(Ordering::Acquire).min(MAX_CPUS);
    if num_online <= 1 {
        return 0;
    }
    let bucket = prio_bucket(prio);
    let excluded_key = if exclude < MAX_TASKS {
        HIST_KEY[exclude].load(Ordering::Relaxed)
    } else {
        resident_histogram::key::NONE
    };
    let rt_threshold = crate::task::RT_PRIORITY_THRESHOLD as usize;
    let mut loads = [CpuLoad { rt_blocking: 0, blocking: 0, total: 0 }; MAX_CPUS];
    for (cpu, slot) in loads.iter_mut().enumerate().take(num_online) {
        *slot = RESIDENT_HIST.load_excluding(cpu, bucket, rt_threshold, &[excluded_key]);
    }
    let pick = pick_for(&loads[..num_online]);

    #[cfg(feature = "ipc-census")]
    {
        use hist_check::{CHECKS, MISMATCH, PICK_DIFF};
        let n = CHECKS.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let scanned = find_best_cpu_scan(prio, exclude, num_online);
        if scanned[..num_online] != loads[..num_online] {
            let m = MISMATCH.fetch_add(1, Ordering::Relaxed);
            if hist_check::any_stale_key() {
                hist_check::MISMATCH_STALE_KEY.fetch_add(1, Ordering::Relaxed);
            } else {
                hist_check::MISMATCH_NO_STALE_KEY.fetch_add(1, Ordering::Relaxed);
            }
            if pick_for(&scanned[..num_online]) != pick {
                PICK_DIFF.fetch_add(1, Ordering::Relaxed);
            }
            // First mismatch only, in detail (this runs from the tick ISR:
            // an unbounded print would make the console the bottleneck).
            if m == 0 {
                if let Some(c) = (0..num_online).find(|&c| scanned[c] != loads[c]) {
                    azos_records::kprintln!(
                        "[SCHED] HISTOGRAM_MISMATCH first: prio={} exclude={} xkey={:#x} \
                         cpu={} hist=({},{},{}) scan=({},{},{})",
                        prio, exclude, excluded_key, c,
                        loads[c].rt_blocking, loads[c].blocking, loads[c].total,
                        scanned[c].rt_blocking, scanned[c].blocking, scanned[c].total,
                    );
                }
            }
        }
        // Running tally at powers of two from 64 on: a bounded number of
        // lines, and the rate is readable from any one of them.
        if n >= 64 && n.is_power_of_two() {
            azos_records::kprintln!(
                "[SCHED] hist-check checks={} mismatches={} pick_diff={} stale_key={} \
                 no_stale_key={} drift={} audits={}",
                n, MISMATCH.load(Ordering::Relaxed), PICK_DIFF.load(Ordering::Relaxed),
                hist_check::MISMATCH_STALE_KEY.load(Ordering::Relaxed),
                hist_check::MISMATCH_NO_STALE_KEY.load(Ordering::Relaxed),
                hist_check::DRIFT.load(Ordering::Relaxed),
                hist_check::AUDITS.load(Ordering::Relaxed),
            );
        }
    }

    pick
}

/// `affinity >= 0` is that hart. Otherwise where `prio` will actually run.
unsafe fn pick_target_cpu(affinity: i8, prio: u32, exclude: usize) -> usize {
    if affinity >= 0 {
        // An out-of-range affinity must not index `CPU_LOCKS` or `PER_CPU`. `panic = "abort"` resets the board.
        (affinity as usize).min(ncpu() - 1)
    } else {
        find_best_cpu(prio, exclude)
    }
}

/// # Safety
/// Called from assembly, C ABI, no register arguments. `tp` is the current hart id.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn task_entry_wrapper() {
    let cpu = current_cpu_id();
    let idx = PER_CPU[cpu].current_idx.load(Ordering::Relaxed);

    finish_switch(task_mut(idx) as *mut Task);

    // Hardware clears SIE on interrupt entry. This path arrived through `context_switch`, not `sret`, so SIE would stay off.
    azos_arch::ARCH.enable_all();

    let entry_fn: fn(usize) = core::mem::transmute(task_mut(idx).entry_fn);
    let arg = task_mut(idx).entry_arg;
    entry_fn(arg);


    task_exit();
}

unsafe fn do_schedule(why: SwitchReason) {
    // Read here, interrupts off. A caller that saved `cpu` and then blocked in `group_exit` can resume on another hart and would otherwise switch the old hart's queue.
    let cpu = current_cpu_id();
    #[cfg(feature = "exit-stale-hart-canary")]
    let cpu = stale_hart_canary::take(cpu);
    #[cfg(feature = "ctx-probe")]
    {
        ctx_probe::check_running(ctx_probe::ENTRY);
        if azos_arch::Interrupts::interrupts_enabled(&azos_arch::ARCH) {
            ctx_probe::fail(ctx_probe::ENTRY, cpu, PER_CPU[cpu].current_idx.load(Ordering::Relaxed), usize::MAX, "irqs_on_at_entry", 0);
        }
    }
    #[cfg(feature = "ipc-census")]
    {
        unswitched::bump(&unswitched::CALLS);
        let ci = PER_CPU[cpu].current_idx.load(Ordering::Relaxed);
        if ci < MAX_TASKS { SCHED_BY_TASK[ci].fetch_add(1, Ordering::Relaxed); }
    }
    // Charge a running fair task to now. A yield moves its deadline a slice on.
    fairq::begin(cpu, matches!(why, SwitchReason::Voluntary));
    // A CPU left with idle takes work from another before it picks.
    fairq::balance_idle(cpu, PER_CPU[cpu].current_idx.load(Ordering::Relaxed));
    // Band exhausted, or the reservation throttled: yield even to a worse priority.
    let mut rt_force = false;
    // The tick found the running task too big for this CPU. It leaves even if only idle remains. One flag load when every CPU is alike.
    let misfit_to = if topo::ASYM && topo::differs() {
        fairq::misfit_take(cpu, PER_CPU[cpu].current_idx.load(Ordering::Relaxed), matches!(why, SwitchReason::Voluntary))
    } else {
        None
    };
    if misfit_to.is_some() {
        rt_force = true;
    }
    // A sibling that reserved the core for another Domain displaces this hart onto its idle task.
    let smt = core_smt(cpu);
    let core_idle = if smt != 0 && topo::CORE.must_yield(smt, cpu, core_now()) {
        cpu_take_idle(cpu)
    } else {
        None
    };
    // The running task competes unless a misfit sends it away. `Keep` is what an empty queue returns. RT state is charged once, before the walk.
    let active = rt::active(cpu);
    let prev_competes = misfit_to.is_none();
    if active && core_idle.is_none() {
        rt::pick_begin(cpu, PER_CPU[cpu].current_idx.load(Ordering::Relaxed));
    }
    let next_idx = {
        let picked = if core_idle.is_some() {
            core_idle
        } else {
            match classes::pick(cpu, PER_CPU[cpu].current_idx.load(Ordering::Relaxed), prev_competes, active) {
                Step::Run { idx, force } => { rt_force |= force; Some(idx) }
                Step::Keep | Step::Pass => None,
            }
        };
        match picked {
            Some(idx) => idx,
            // True for the timer tick. `block_current` returns to ring 3 with this task already `Blocked`.
            None => {
                #[cfg(feature = "ipc-census")]
                unsafe {
                    unswitched::bump(if current_is_blocked(cpu) {
                        &unswitched::QUEUE_EMPTY_BLOCKED
                    } else { &unswitched::QUEUE_EMPTY_OK });
                }
                tickless_rearm_if_idle(cpu);
                clear_saving_on_no_switch(cpu);
                return;
            }
        }
    };

    crate::swcensus::picked();
    let old_idx = PER_CPU[cpu].current_idx.load(Ordering::Relaxed);
    // One bounds check for the switch. Raw pointers: `next` and `old` may alias until the self-pick test, and the zombie arm frees `old`. Deferring `old_t` measured worse on both ISAs.
    let next_t: *mut Task = task_mut(next_idx);
    let old_t: *mut Task = if old_idx != usize::MAX {
        task_mut(old_idx) as *mut Task
    } else {
        core::ptr::null_mut()
    };

    if next_idx == old_idx {
        // The pick already popped the entry and cleared `queued`. The outgoing re-enqueue only matches `Running`, and this task is `Ready`, so skipping the put-back leaves it Ready on no queue and on no hart.
        // Put back anything but `Blocked` or `Zombie`. `== Running` skips this `Ready` task. A `Blocked` task put back is dequeued again, matches itself, and loops (measured 12906 iterations).
        match (*next_t).state() {
            TaskState::Blocked | TaskState::Zombie => {}
            _ => {
                if !cpu_requeue_self(cpu, next_idx) {
                    SCHED_ENQ_REFUSED.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        #[cfg(feature = "ipc-census")]
        {
            wakelat::measure(next_idx);
            unswitched::bump(if current_is_blocked(cpu) {
                &unswitched::SELF_PICK_BLOCKED
            } else { &unswitched::SELF_PICK_OK });
        }

        // Idle's `wfi`/`task_yield` loop lands here. A lone non-idle task self-picks too, so the timer write is gated on `IDLE_PRIORITY`. The dequeue already proved nothing better was ready.
        if (*next_t).priority.load(Ordering::Relaxed) == crate::task::IDLE_PRIORITY {
            azos_time::set_next_tick_tickless(
                cpu as u32, nearest_timer_deadline(), true,
            );
            rt::rearm(cpu);
        }

        clear_saving_on_no_switch(cpu);
        return;
    }

    // A candidate that does not fit the siblings' Domains goes back, and the next best is taken. The running task is not kept when RT forces it off, or when a sibling is displaced.
    let (mut next_idx, mut next_t) = if smt != 0 {
        let old_runs = !rt_force
            && core_idle.is_none()
            && old_idx < MAX_TASKS
            && (*old_t).state() == TaskState::Running;
        let old_prio = if old_runs { (*old_t).priority.load(Ordering::Relaxed) } else { 0 };
        let mut stash = [usize::MAX; azos_limits::SCHED_CORE_SCAN as usize];
        let pick = topo::core_pick(
            &topo::CORE,
            &CorePick {
                smt,
                cpu,
                now: core_now(),
                patience: CORE_PATIENCE,
                old_runs,
                old_idle: old_runs && old_prio == crate::task::IDLE_PRIORITY,
            },
            next_idx,
            &mut stash,
            |i| core_claim_of(cpu, i),
            || match classes::pick(cpu, old_idx, prev_competes, active) {
                Step::Run { idx, .. } => Some(idx),
                Step::Keep | Step::Pass => None,
            },
            // Never a task the running one outranks.
            |_| false,
            || cpu_take_idle(cpu),
        );
        for &i in &stash[..pick.stashed] {
            if !cpu_requeue_self(cpu, i) {
                SCHED_ENQ_REFUSED.fetch_add(1, Ordering::Relaxed);
            }
        }
        let mut sib = pick.kick;
        while sib != 0 {
            kick_hart(sib.trailing_zeros() as usize);
            sib &= sib - 1;
        }
        match pick.run {
            Some(i) => (i, task_mut(i) as *mut Task),
            None => {
                clear_saving_on_no_switch(cpu);
                return;
            }
        }
    } else {
        (next_idx, next_t)
    };

    let mut next = &mut *next_t;
    // `context_saving`: the save in `context_switch.S` has not finished. Before `old` is touched, so a give-up leaves the task running, not Ready in a queue.
    {
        // Wall-clock, not a spin count: a count is a different amount of time on QEMU, the VF2 and the K1. 1 ms (`SCHED_SAVING_GATE_US`) is ~100x the save tail and under a 100 Hz tick. The CLINT is read once per 256 spins. A `Blocked` task keeps the flag set, so an unbounded wait would hang the hart.
        let expired = next.context_saving.load(Ordering::Acquire)
            && !wait_context_saved(next);
        if expired {
            // Restoring an unfinished save is the corruption this gate exists to prevent. The stuck task goes back Ready. The next candidate runs.
            match redraw_past_stuck(cpu, old_idx, smt != 0, &mut rt_force, next_idx, prev_competes, active) {
                Some(j) => {
                    next_idx = j;
                    next_t = task_mut(j);
                    next = &mut *next_t;
                }
                None => {
                    clear_saving_on_no_switch(cpu);
                    return;
                }
            }
        }
    }
    crate::swcensus::gated();

    // A zombie is not saved. Its slot is freed after the switch, so nothing here may write it.
    let mut old_slot_freed = false;
    // `next` frees this zombie's slot when it resumes.
    let mut old_zombie = false;
    if old_idx != usize::MAX {
        let old = &mut *old_t;
        if old.state() == TaskState::Running {
            // In transit before the ready queue can hand it out.
            old.context_saving.store(true, Ordering::Relaxed);
            old.set_state(TaskState::Ready);
            old.ready_site.store(
                crate::task::ready_site::at(crate::task::ready_site::PREEMPT, cpu),
                Ordering::Relaxed,
            );
            // `Ready` is already published. A refusal leaves it on no queue.
            match misfit_to {
                Some(to) => fairq::misfit_send(cpu, old_idx, to),
                None => {
                    if !cpu_requeue_self(cpu, old_idx) {
                        SCHED_ENQ_REFUSED.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        } else if old.state() == TaskState::Zombie {
            // Freed once this hart is off the stack (`finish_switch`).
            // Gate canary only: free it here and hold the hart on that stack for 2 ms.
            // A hand-out inside the hold panics by name. Waiting for a fault made the canary a race: aarch64 `-smp 2` stayed up in 2 of 3 quiet boots (gate 8cd61b5a).
            if cfg!(feature = "reap-window-canary") {
                reap_zombie_on_switch(old_idx);
                let until = azos_time::now() + azos_time::TIMER_FREQ / 500;
                while azos_time::now() < until {
                    if TASK_VALID[old_idx].load(Ordering::Acquire) {
                        panic!("reap-window-canary: slot {} handed to a new task while its hart still runs on its stack", old_idx);
                    }
                    core::hint::spin_loop();
                }
            } else {
                // The reservation leaves now. `rt::on_switch_prio` must not see it. `reap_zombie_on_switch` repeats this.
                rt::release(old_idx);
                old_zombie = true;
            }
            old_slot_freed = true;
        } else if old.state() == TaskState::Blocked {
            // A fair task that blocks keeps its lag.
            fairq::sleep(cpu, old_idx);
            // A stamp that landed while this task ran past an unswitched block is a delivered wake. Parking with it loses the wake. Convert to Ready. `context_saving` is already set, so a dequeue waits for the save. The CAS races the stampers.
            loop {
                use crate::task::sched_word::{moved, WAKE_STAMP};
                let curw = old.state_word.load(Ordering::Acquire);
                if curw & WAKE_STAMP == 0
                    || crate::task::sched_word::state_of(curw) != TaskState::Blocked
                {
                    break;
                }
                if old.state_word.compare_exchange_weak(
                    curw, moved(curw, TaskState::Ready),
                    Ordering::AcqRel, Ordering::Relaxed,
                ).is_ok() {
                    hist_reaccount(old_idx);
                    old.wait_reason.store(WaitReason::None);
                    old.ready_site.store(
                        crate::task::ready_site::at(crate::task::ready_site::KC24_RESCUE, cpu),
                        Ordering::Relaxed,
                    );
                    // `Ready` is already published. A refusal strands the task on no queue.
                    if !cpu_enqueue_locked(cpu, old_idx) {
                        SCHED_ENQ_REFUSED.fetch_add(1, Ordering::Relaxed);
                    } else {
                        // This hart already picked `next`. Idle then `wfi`s at `u64::MAX` and never looks at the queue. A doorbell pending across the switch makes that `wfi` return. vsbench spawn+wait: autorun `Ready` on hart 3, every hart in `wfi`.
                        kick_hart(cpu);
                        KC24_RESCUE_KICKS.fetch_add(1, Ordering::Relaxed);
                    }
                    break;
                }
            }
        }
    }

    crate::swcensus::requeued();
    #[cfg(feature = "ipc-census")]
    wakelat::measure(next_idx);
    next.set_state(TaskState::Running);
    set_current_task(cpu, next_idx, old_slot_freed);
    // Home CPU for wake and balance. A store while the previous hart was still saving is overwritten by `sd tp, CTX_TP`. The gate has seen that save finish. No switch loads this into the hart's `tp`.
    next.context.tp = cpu as CtxReg;
    if old_zombie {
        next.reap_on_resume = old_idx + 1;
    }

    // NULL skips the save (`beqz a0, restore_new_task`). The slot is already claimable, and the save would write 128 bytes plus the `context_saving` clear into a slot `task_create` may be filling. This hart is still on the zombie's stack until the new sp loads. With NULL the call does not return.
    let old_ptr = if old_idx != usize::MAX && !old_slot_freed {
        old_t
    } else {
        // First run, the idle hand-off after exit, or a freed zombie slot.
        core::ptr::null_mut()
    };

    #[cfg(feature = "ipc-census")]
    unswitched::bump(&unswitched::SWITCHED);

    // Always compiled. A stale depth would leave the incoming hart permanently non-preemptible. Leaking one critical section beats wedging the hart. `start()` is the other call site and runs before any task exists.
    if azos_sync::preempt::disabled() {
        preempt_audit::bump(&preempt_audit::SWITCH_WHILE_ATOMIC);
        azos_sync::preempt::force_zero_depth();
    }

    // The one place a task loses the CPU. A yield that finds nothing better never reaches here. Only the running hart writes these. `SCHED_SWITCH_COUNTERS` is off in the embedded profile.
    if azos_limits::SCHED_SWITCH_COUNTERS && !old_ptr.is_null() {
        let old = &*old_ptr;
        match why {
            SwitchReason::Voluntary => &old.switches_voluntary,
            SwitchReason::Preempted => &old.switches_preempted,
        }
        .fetch_add(1, Ordering::Relaxed);
    }

    // Both sides of the idle boundary. Leaving idle must restore the quantum clamp: the timer may still sit at the sparse idle cap, and RR stays off until it fires. A real-to-real switch pays no timer write.
    let next_prio = next.priority.load(Ordering::Relaxed);
    {
        let next_is_idle = next_prio == crate::task::IDLE_PRIORITY;
        let old_was_idle = old_idx != usize::MAX
            && (*old_t).priority.load(Ordering::Relaxed) == crate::task::IDLE_PRIORITY;
        // Leaving the task the tick stopped for. The next tick may stop again.
        if next_is_idle || old_was_idle
            || (azos_limits::NOHZ_FULL && azos_time::tick_stopped())
        {
            azos_time::set_next_tick_tickless(
                cpu as u32, nearest_timer_deadline(), next_is_idle,
            );
        }
    }

    // After the tickless write, so that write cannot move the comparator past the next enforcement instant.
    rt::on_switch_prio(cpu, next_idx);

    // The outgoing task stops and `next` starts accruing
    // utilisation (a freed or first-run `old` has no signal to close).
    #[cfg(feature = "energy")]
    energy::on_switch(cpu, if old_ptr.is_null() { usize::MAX } else { old_idx }, next_idx);

    crate::swcensus::before_switch(next_idx);
    #[cfg(feature = "ctx-probe")]
    {
        ctx_probe::check_dispatch(ctx_probe::DISPATCH, cpu, next_idx);
        // The hart is still on the outgoing task's stack.
        let on = ctx_probe::stack_slot_of(ctx_probe::sp_now());
        if old_idx != usize::MAX && on != usize::MAX && on != old_idx {
            ctx_probe::fail(ctx_probe::TAIL, cpu, old_idx, on, "tail_not_on_old_stack", ctx_probe::sp_now());
        }
    }
    // The sched class's switch record (Kconfig
    // `KTRACE_CLASS_SCHED`; no instruction when compiled out).
    if azos_trace::sched_on() {
        let (prev, prev_state) = if old_ptr.is_null() { (0, 0) } else { ((*old_ptr).tid(), (*old_ptr).state() as u32) };
        azos_trace::raw::sched_switch(prev, next.tid(), prev_state, why as u32);
    }
    // Lockdep (Kconfig LOCKDEP): this CPU's held locks go with `old`
    // and `next`'s come back. An exiting task (no saved context, or a
    // zombie) must hold none. No instruction with lockdep off.
    if azos_sync::lockdep::ON {
        let keep = !old_ptr.is_null() && (*old_ptr).state() != TaskState::Zombie;
        azos_sync::lockdep::switch(if keep { Some(old_idx) } else { None }, next_idx);
    }
    // QSBR (Kconfig RCU_QSBR): a context switch is a quiescent state.
    // One store; nothing with the option off.
    azos_sync::qsbr::switch();
    // re-tag `next`'s ASID if a rollover took it; set the flush word.
    crate::asid::prepare_switch(next as *mut Task);
    context_switch(old_ptr, next as *mut Task);
    // Returns here when the old task is rescheduled: `old_t` is this task.
    finish_switch(old_t);
    crate::swcensus::after_switch();
}

/// A new thread-group member in slot `idx` runs on its creator's address
/// space: the same root and translation word, nothing reset (the budget and
/// the break stay the leader's, `proc_slot`).
pub(crate) fn set_task_thread_info(idx: usize, task_satp: u64, aspace: Option<azos_mm::aspace::SpaceRef>) {
    unsafe {
        if idx < MAX_TASKS && TASK_VALID[idx].load(Ordering::Relaxed) {
            (*TASKS.get_mut(idx)).task_satp = task_satp;
            (*TASKS.get_mut(idx)).aspace.set(aspace);
            (*TASKS.get_mut(idx)).user_brk = 0;
            (*TASKS.get_mut(idx)).user_mmap_low = 0;
        }
    }
}

/// Rewrite the current task's translation word only (exec's re-tag in
/// `asid::install_exec_root`: same root, the space's ASID).
pub(crate) fn set_current_task_satp(task_satp: u64) {
    let idx = my_idx();
    unsafe {
        if idx != usize::MAX {
            (*TASKS.get_mut(idx)).task_satp = task_satp;
        }
    }
}

/// Update the task_satp, address space and user_brk of the current task (and
/// start its mmap cursor over: a new address space has handed nothing out).
/// Called by exec_user after a new user page table has been built.
pub fn set_current_user_info(task_satp: u64, aspace: Option<azos_mm::aspace::SpaceRef>, brk: u64) {
    let idx = my_idx();
    unsafe {
        if idx != usize::MAX {
            (*TASKS.get_mut(idx)).task_satp = task_satp;
            (*TASKS.get_mut(idx)).aspace.set(aspace);
            (*TASKS.get_mut(idx)).user_brk  = brk;
            (*TASKS.get_mut(idx)).user_mmap_low = 0;
            // A new image starts from nothing: new PAC keys (installed by
            // `take_current_task_exec_slots` when the hand-off is consumed).
            crate::pac::draw(idx);
            // Both writers mean "this task now has that page table". The caller charges the image, stack and tables through `mm_install_frames`.
            crate::domain::reset_budget(TASKS[idx].domain());
        }
    }
}

/// Returns the previous base priority. The task is running, so no bucket moves. Interrupts are off across the two stores. A donation in progress keeps the boosted `priority`. Only `base_priority` changes.
pub fn set_current_sched_params(priority: u32, class_raw: u8) -> u32 {
    let sstatus = azos_arch::ARCH.disable_all();
    let cpu = current_cpu_id();
    let mut before = priority;
    let mut changed = usize::MAX;
    unsafe {
        let idx = PER_CPU[cpu].current_idx.load(Ordering::Relaxed);
        if idx < MAX_TASKS {
            changed = idx;
            let task = task_mut(idx);
            before = task.base_priority.load(Ordering::Relaxed);
            task.sched_class_raw = class_raw;
            classes::on_row_class(idx, class_raw);
            task.base_priority.store(priority, Ordering::Relaxed);
            classes::on_base_priority(idx, priority);
            if task.donation_count.load(Ordering::Relaxed) == 0 {
                task.priority.store(priority, Ordering::Relaxed);
                hist_reaccount(idx);
            }
        }
    }
    azos_arch::ARCH.restore(sstatus);
    // A wait-graph boost is re-applied over the new base.
    classes::pi_attr_changed(changed);
    before
}

/// `(base priority, sched_class_raw)`. A fork child inherits both.
pub fn current_sched_params() -> (u32, u8) {
    let idx = my_idx();
    unsafe {
        if idx >= MAX_TASKS {
            return (crate::DEFAULT_PRIORITY, crate::task::DEFAULT_SCHED_CLASS_RAW);
        }
        let task = task_ref(idx);
        (task.base_priority.load(Ordering::Relaxed), task.sched_class_raw)
    }
}

/// Class discriminant of a live `tid`.
pub fn task_class_raw(tid: u32) -> Option<u8> {
    unsafe { idx_for_tid(tid).map(|i| task_ref(i).sched_class_raw) }
}

/// `mem = "locked"`, a real-time thread, or a task holding a deadline reservation or a declared real-time budget at any priority.
/// Reclaim leaves that memory alone. Canary `pin-reserved-canary`: a reservation does not pin.
pub fn thread_pins_memory(tid: u32) -> bool {
    idx_for_tid(tid).is_some_and(|idx| {
        crate::domain::mem_locked(task_domain(idx)) || (!cfg!(feature = "pin-reserved-canary") && rt::booked_anywhere(idx))
    }) || thread_is_realtime(tid)
}

/// Does live `tid` hold a deadline reservation or a declared real-time budget, a promise a wait on a fair-class server voids?
pub fn thread_has_guarantee(tid: u32) -> bool {
    idx_for_tid(tid).is_some_and(rt::booked_anywhere)
}

/// TID of a live task in Domain `key` that [`thread_pins_memory`] covers. The pin outlives the thread that took the reference.
pub fn domain_pinning_task(key: crate::domain::Key) -> Option<u32> {
    if key == crate::domain::NONE {
        return None;
    }
    (0..MAX_TASKS)
        // SAFETY: reads of the slot table, as `idx_for_tid`'s scan makes them;
        // a slot freed meanwhile answers a TID that names no task, or 0.
        .filter(|&i| unsafe { TASK_VALID[i].load(Ordering::Acquire) } && task_domain(i) == key)
        .map(|i| TASKS[i].tid())
        .find(|&tid| tid != 0 && thread_pins_memory(tid))
}

/// A real-time class, or a base priority in the real-time band. A priority-inheritance boost and a donated context come and go without an admission, so they do not pin pages.
/// Canary `pin-effective-priority-canary`: the boosted priority is read.
pub fn thread_is_realtime(tid: u32) -> bool {
    if idx_for_tid(tid).is_none() {
        return false;
    }
    let prio = if cfg!(feature = "pin-effective-priority-canary") { task_priority(tid) } else { task_base_priority(tid) };
    task_class_raw(tid).and_then(crate::class::SchedClass::from_raw).is_some_and(crate::class::SchedClass::is_realtime)
        || prio.is_some_and(crate::task::is_rt_priority)
}

/// Address space of a live `tid`. It may end before the caller locks it.
pub fn task_aspace(tid: u32) -> Option<azos_mm::aspace::SpaceRef> {
    unsafe { idx_for_tid(tid).and_then(|i| task_ref(i).aspace.get()) }
}

/// `addr == 0` reads. Anything else stores. The value is returned either way.
pub fn update_user_brk(addr: u64) -> u64 {
    update_group_word(addr, |t| &mut t.user_brk)
}

/// `addr == 0` reads (0: nothing handed out). Anything else stores.
pub fn update_user_mmap_low(addr: u64) -> u64 {
    update_group_word(addr, |t| &mut t.user_mmap_low)
}

/// One break and one mmap cursor per group, on the leader's slot.
fn update_group_word(addr: u64, pick: fn(&mut Task) -> &mut u64) -> u64 {
    let idx = my_idx();
    unsafe {
        if idx == usize::MAX { return 0; }
        let w = pick(task_mut(proc_slot(idx)));
        if addr != 0 {
            *w = addr;
        }
        *w
    }
}

/// Fork copies the parent's break and cursor. Spawn starts at cursor 0.
pub fn set_task_user_info(idx: usize, task_satp: u64, aspace: Option<azos_mm::aspace::SpaceRef>, brk: u64, mmap_low: u64) {
    unsafe {
        if idx < MAX_TASKS && TASK_VALID[idx].load(Ordering::Relaxed) {
            (*TASKS.get_mut(idx)).task_satp = task_satp;
            (*TASKS.get_mut(idx)).aspace.set(aspace);
            (*TASKS.get_mut(idx)).user_brk  = brk;
            (*TASKS.get_mut(idx)).user_mmap_low = mmap_low;
            // Both writers mean "this task now has that page table". The caller charges what the new space already holds through `set_task_mem`. A new Domain holds no object yet.
            crate::domain::reset_budget_fresh(TASKS[idx].domain());
        }
    }
}

/// Payload first, then the `Release` flag. `expected_tid` under `POOL_LOCK`: a delayed parent must not publish another task's entry, or that child `sret`s into the wrong address space. `false`: the child is gone, nothing written.
pub fn set_task_fork_ctx(
    idx: usize,
    expected_tid: u32,
    entry: u64,
    user_sp: u64,
    satp: u64,
    regs: &crate::task::UserRegs,
) -> bool {
    publish_fork_ctx(idx, expected_tid, ChildStart::Unheld, entry, user_sp, satp, regs)
}

enum ChildStart {
    Unheld,
    Spawn,
    Cancel(StopReason),
}

fn publish_fork_ctx(
    idx: usize, tid: u32, start: ChildStart, entry: u64, user_sp: u64, satp: u64, regs: &crate::task::UserRegs,
) -> bool {
    // A native caller neither stores nor restores the clobbered registers, so an earlier trap's values would leak into the child. The child starts with them zero. A Linux frame is copied whole.
    let clear = azos_limits::SYSCALL_LEAN_ENTRY && !current_is_foreign();
    finish_child(idx, tid, start, |task| {
        task.fork_entry   = entry;
        task.fork_user_sp = user_sp;
        task.fork_satp    = satp;
        // Written before the publish flag. The child reads it under the same Acquire.
        task.fork_regs    = *regs;
        if clear {
            clear_syscall_clobbers(&mut task.fork_regs);
        }
        task.fork_ctx_ready.store(true, Ordering::Release);
    })
}

fn finish_child(idx: usize, tid: u32, start: ChildStart, prepare: impl FnOnce(&mut Task)) -> bool {
    let held = !matches!(start, ChildStart::Unheld);
    // SAFETY: the pool lock pins the checked identity during context publication.
    // Only the creator can enqueue a Held child, and the queue lock covers first dispatch.
    unsafe {
        {
            let _pool = PoolGuard::acquire();
            if !slot_holds(idx, tid) || (TASKS[idx].state() == TaskState::Held) != held {
                return false;
            }
            if held && PARENT_TID[idx].load(Ordering::Relaxed) != current_task_tid() {
                return false;
            }
            prepare(task_mut(idx));
        }
        match start {
            ChildStart::Unheld => return true,
            ChildStart::Cancel(reason) if !task_stop(tid, true, reason) => return false,
            _ => {}
        }
        let t = &TASKS[idx];
        let cpu = pick_target_cpu(t.affinity(), t.priority.load(Ordering::Relaxed), idx);
        {
            let _q = CpuLockGuard::acquire(cpu);
            task_mut(idx).context.tp = cpu as CtxReg;
            if !cpu_enqueue(cpu, idx) {
                return false;
            }
            // A dying thread has nobody to reap this unpublished child.
            if matches!(start, ChildStart::Cancel(StopReason::PARENT_ENDED)) {
                PARENT_TID[idx].store(0, Ordering::Relaxed);
            }
            TASKS[idx].set_state(TaskState::Ready);
            hist_reaccount(idx);
        }
        ring_doorbell(cpu, idx, true);
        restart_local_tick(cpu, true);
    }
    view_note(idx);
    true
}

/// Registers a native syscall clobbers and `SYSCALL_LEAN_ENTRY` never stores.
#[inline]
fn clear_syscall_clobbers(r: &mut crate::task::UserRegs) {
    azos_arch::ArchPlatform::fork_regs_clear_clobbers(&azos_arch::ARCH, r);
}

/// `Acquire` pairs with [`set_task_fork_ctx`]'s `Release`. `None`: the parent has not published yet.
/// By value, onto the kernel stack. The restore runs after `csrw satp`, and the kernel `.bss` is not something this path may assume is mapped. The stack is: `csrw sscratch, sp` already relies on that. 256 bytes, once per fork.
pub fn take_current_task_fork_ctx() -> Option<(u64, u64, u64, crate::task::UserRegs)> {
    let idx = my_idx();
    unsafe {
        if idx == usize::MAX { return None; }
        let task = task_mut(idx);
        if !task.fork_ctx_ready.swap(false, Ordering::Acquire) {
            return None;
        }
        // Fork and spawn share this register restore.
        crate::pac::install_current();
        Some((task.fork_entry, task.fork_user_sp, task.fork_satp, task.fork_regs))
    }
}

/// Payload first, `Release` flag last. No pool lock: the writer is the current task, and the only reader is that same task later in this trap.
pub(crate) fn set_current_task_exec_slots(
    entry: u64,
    user_sp: u64,
    sstatus: u64,
    satp: u64,
    seed_word: u64,
    old: Option<azos_mm::aspace::SpaceRef>,
) {
    let idx = my_idx();
    unsafe {
        if idx == usize::MAX { return; }
        let task = task_mut(idx);
        task.exec_entry   = entry;
        task.exec_user_sp = user_sp;
        task.exec_sstatus = sstatus;
        task.exec_satp    = satp;
        task.exec_seed    = seed_word;
        task.exec_old_space.set(old);
        if !task.exec_ctx_ready.swap(true, Ordering::Release) {
            EXEC_HANDOFFS.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// One load on every syscall return instead of the per-task lookup (13 instructions). Written only when the per-task flag actually flips. A count left high only sends a syscall to the per-task test.
pub(crate) static EXEC_HANDOFFS: AtomicU32 = AtomicU32::new(0);

/// A plain load. The publisher is this task earlier in this trap, so `false` means nothing was published. A racing reuse leaves the slow path's swap answering `None`.
#[inline(always)]
pub(crate) fn current_task_exec_ctx_pending() -> bool {
    if EXEC_HANDOFFS.load(Ordering::Relaxed) == 0 {
        return false;
    }
    let idx = my_idx();
    unsafe {
        if idx == usize::MAX { return false; }
        (*core::ptr::addr_of!(TASKS[idx].exec_ctx_ready)).load(Ordering::Relaxed)
    }
}

/// `(entry, user_sp, sstatus, satp, seed word, old space)`. `Acquire` pairs with the publish. The satp switch and the old-space destroy live in `process::take_current_task_exec_ctx`.
pub(crate) fn take_current_task_exec_slots() -> Option<(u64, u64, u64, u64, u64, Option<azos_mm::aspace::SpaceRef>)> {
    let idx = my_idx();
    unsafe {
        if idx == usize::MAX { return None; }
        let task = task_mut(idx);
        if !task.exec_ctx_ready.swap(false, Ordering::Acquire) {
            return None;
        }
        EXEC_HANDOFFS.fetch_sub(1, Ordering::Relaxed);

        crate::pac::install_current();
        Some((
            task.exec_entry,
            task.exec_user_sp,
            task.exec_sstatus,
            task.exec_satp,
            task.exec_seed,
            task.exec_old_space.take(),
        ))
    }
}

/// Serialises `donation_count` and `priority`. Held across the CPU lock, so the order is donation lock then `CPU_LOCKS`.
static DONATION_LOCKS: [AtomicBool; MAX_TASKS] = {
    const F: AtomicBool = AtomicBool::new(false);
    [F; MAX_TASKS]
};

/// Remove a specific task `idx` from its current ready bucket, if present.
/// Returns `true` if it was found and removed.
unsafe fn cpu_remove(cpu: usize, idx: usize) -> bool {
    cpu_remove_at(cpu, idx, prio_bucket(task_ref(idx).priority.load(Ordering::Relaxed)))
}

/// [`cpu_remove`] from the list of bucket `prio`, whatever `priority` says now.
#[inline(always)]
unsafe fn cpu_remove_at(cpu: usize, idx: usize, prio: usize) -> bool {
    // `&`, not `&mut` — see `cpu_dequeue`.
    let q = &cpu_queues(cpu)[prio];
    let removed = q.remove(&RQ_LINKS, idx);
    let found = removed.is_some();
    if let Some(k) = removed {
        if k == 0 {
            let bm = &PER_CPU[cpu].ready_bitmap;
            bm.store(bm.load(Ordering::Relaxed) & !(1 << prio), Ordering::Relaxed);
        }
        #[cfg(feature = "ktest")]
        if !cfg!(feature = "eevdf-late-unlink-canary") {
            ktest_late_waker_window(cpu, idx);
        }
        // the task no longer occupies a queue slot, so release the
        // invariant — otherwise the re-enqueue at its new priority (the whole
        // point of this call) is refused as a duplicate and the task is lost.
        // Last, because the store hands the node to whichever hart claims the
        // task next, under another CPU's lock, and unlinking needs it as it is.
        if cfg!(feature = "eevdf-late-unlink-canary") {
            task_mut(idx).queued.store(false, Ordering::Release);
            #[cfg(feature = "ktest")]
            ktest_late_waker_window(cpu, idx);
        }
        if fairq::is_fair(prio as u32) {
            fairq::unlink(cpu, idx);
        }
        if !cfg!(feature = "eevdf-late-unlink-canary") {
            task_mut(idx).queued.store(false, Ordering::Release);
        }
    }
    found
}

/// Remove `idx` from whichever CPU's ready queue holds it, under that CPU's
/// lock. Returns the CPU it came off, or `None` if it was in no queue.
///
/// **Scan unit 4 finding: the priority-donation pair was the one live
/// `CPU_LOCKS` bypass, and it had the wrong CPU as well as no lock.**
/// `boost_ready_task` and `restore_ready_task` called the RAW `cpu_remove` /
/// `cpu_enqueue` on `current_cpu_id()` — the *donor's* hart, not the boosted
/// task's. Two defects for the price of one:
///
///  1. **Unlocked.** Those two mutate the ring buffer, its head/tail/count and
///     the ready bitmap. Another hart inside `cpu_dequeue_locked` on the same
///     queue is a torn run queue.
///  2. **Wrong queue.** An unpinned task sits in whichever hart enqueued it. On
///     any other hart, `cpu_remove(donor_cpu, idx)` simply misses — and then the
///     code wrote `priority` anyway and skipped the re-enqueue. The task is left
///     queued in ANOTHER CPU's bucket keyed by its OLD priority while its
///     `priority` field says something else. `cpu_remove` derives the bucket
///     from `priority`, so the next removal looks in the wrong bucket and
///     misses too: the task is stuck in a queue nothing can take it out of.
///     That is worse than the inversion the donation exists to prevent.
///
/// A search, because `cpu_affinity` says where a task *may* run, not where it
/// *is*, and only the holder of a queue's lock may trust its answer. Four harts, one lock at a time,
/// acquired and dropped before the next — no nesting, so no new ordering
/// obligation. And the callers hold no other lock, which is what keeps this from
/// becoming the first edge in a lock graph that has none.
unsafe fn cpu_remove_anywhere(idx: usize) -> Option<usize> {
    for cpu in 0..ncpu() {
        let _g = CpuLockGuard::acquire(cpu);
        if cpu_remove(cpu, idx) {
            // It leaves the fair order keeping its lag (a priority change,
            // a move to the hart its reservation was admitted on).
            fairq::left(cpu, idx);
            return Some(cpu);
        }
    }
    None
}

/// The task `idx` linked under bucket `old` while its priority was changed, off
/// whichever CPU's list holds it. See `TaskDonation::apply_prio`.
#[cold]
#[inline(never)]
unsafe fn cpu_remove_stale(idx: usize, old: usize) -> Option<usize> {
    for cpu in 0..ncpu() {
        let _g = CpuLockGuard::acquire(cpu);
        if cpu_remove_at(cpu, idx, old) {
            fairq::left(cpu, idx);
            return Some(cpu);
        }
    }
    None
}

/// Ktest: the slot whose next removal meets a delayed duplicate waker, plus 1.
#[cfg(feature = "ktest")]
static KTEST_LATE_WAKER: AtomicUsize = AtomicUsize::new(0);

/// The waker that lost the K-C12 race arrives, on another CPU, while `cpu`'s
/// removal of `idx` is in progress.
#[cfg(feature = "ktest")]
unsafe fn ktest_late_waker_window(cpu: usize, idx: usize) {
    if KTEST_LATE_WAKER.load(Ordering::Relaxed) == idx + 1 {
        KTEST_LATE_WAKER.store(0, Ordering::Relaxed);
        let other = (cpu + 1) % ncpu();
        let _g = CpuLockGuard::acquire(other);
        if cpu_enqueue(other, idx) {
            cpu_remove(other, idx);
        }
    }
}

/// Ktest: slot + 1 and the priority that lands between an enqueue's read of
/// `priority` and its link.
#[cfg(feature = "ktest")]
static KTEST_ENQUEUE_PRIO: [AtomicUsize; 2] = [const { AtomicUsize::new(0) }; 2];

#[cfg(feature = "ktest")]
unsafe fn ktest_enqueue_window(idx: usize) {
    if KTEST_ENQUEUE_PRIO[0].load(Ordering::Relaxed) == idx + 1 {
        KTEST_ENQUEUE_PRIO[0].store(0, Ordering::Relaxed);
        task_mut(idx).priority.store(KTEST_ENQUEUE_PRIO[1].load(Ordering::Relaxed) as u32, Ordering::Relaxed);
        hist_reaccount(idx);
    }
}

/// Ktest `fair_unlink_keeps_the_claim`: wake parked `tid`, pinned to this CPU
/// (the caller masked interrupts, so nothing dispatches it), and remove it with
/// a duplicate waker inside the window. Puts the task back either way.
#[cfg(feature = "ktest")]
pub fn ktest_late_waker(tid: u32) -> Result<(), &'static str> {
    let idx = idx_for_tid(tid).ok_or("no such task")?;
    let cpu = current_cpu_id();
    let refused = fairq::tree_stats().refused;
    wq_wake_by_tid(tid);
    KTEST_LATE_WAKER.store(idx + 1, Ordering::Relaxed);
    let found = unsafe {
        let _g = CpuLockGuard::acquire(cpu);
        cpu_remove(cpu, idx)
    };
    KTEST_LATE_WAKER.store(0, Ordering::Relaxed);
    let trees = fairq::ktest_lists(cpu).and(fairq::ktest_lists((cpu + 1) % ncpu()));
    let refused = fairq::tree_stats().refused != refused;
    unsafe {
        let _g = CpuLockGuard::acquire(cpu);
        cpu_enqueue(cpu, idx);
    }
    trees?;
    if !found {
        return Err("the woken task was not in its CPU's list");
    }
    if refused {
        return Err("a late waker reached a node still linked on another CPU");
    }
    Ok(())
}

/// Ktest `fair_enqueue_reads_one_priority`: parked `tid`, a band priority, its
/// wake reading it and a restore to the fair one before the wake links the task.
/// A band list holds no node. Puts the task back either way.
#[cfg(feature = "ktest")]
pub fn ktest_restore_during_enqueue(tid: u32, band: u32) -> Result<(), &'static str> {
    let idx = idx_for_tid(tid).ok_or("no such task")?;
    let cpu = current_cpu_id();
    unsafe {
        let task = task_mut(idx);
        let fair = task.priority.load(Ordering::Relaxed);
        task.priority.store(band, Ordering::Relaxed);
        hist_reaccount(idx);
        KTEST_ENQUEUE_PRIO[1].store(fair as usize, Ordering::Relaxed);
        KTEST_ENQUEUE_PRIO[0].store(idx + 1, Ordering::Relaxed);
        wq_wake_by_tid(tid);
        KTEST_ENQUEUE_PRIO[0].store(0, Ordering::Relaxed);
        let linked = fairq::ktest_linked(idx);
        let lists = fairq::ktest_lists(cpu);
        let _g = CpuLockGuard::acquire(cpu);
        let found = cpu_remove_at(cpu, idx, prio_bucket(band));
        fairq::unlink(cpu, idx);
        cpu_enqueue(cpu, idx);
        lists?;
        if !found {
            return Err("the task was not in the list of the priority its enqueue read");
        }
        if linked {
            return Err("a task on a band list has a node in the fair tree");
        }
    }
    Ok(())
}

/// Every task the fair pick gives on `cpu` now, the lock held, with no running
/// candidate if the caller is not fair; `seen` hears each, and each goes back.
#[cfg(feature = "ktest")]
unsafe fn ktest_take_all(cpu: usize, mut seen: impl FnMut(usize)) {
    let mut stash = [usize::MAX; 64];
    let mut n = 0;
    while n < stash.len() {
        let fairq::Fair::Task(i) = fairq::take(cpu, false) else { break };
        seen(i);
        stash[n] = i;
        n += 1;
    }
    for &i in &stash[..n] {
        cpu_enqueue_as(cpu, i, true);
    }
}

/// Ktest `fair_take_recovers_a_stale_node`: woken `tid` loses its list entry and
/// its claim and keeps its node, as a task refused elsewhere does. The pick drops
/// the node once and the task runs. Puts the task back either way.
#[cfg(feature = "ktest")]
pub fn ktest_take_stale(tid: u32) -> Result<(), &'static str> {
    let idx = idx_for_tid(tid).ok_or("no such task")?;
    let cpu = current_cpu_id();
    wq_wake_by_tid(tid);
    unsafe {
        let _g = CpuLockGuard::acquire(cpu);
        let task = task_mut(idx);
        let prio = prio_bucket(task.priority.load(Ordering::Relaxed));
        if cpu_queues(cpu)[prio].remove(&RQ_LINKS, idx) == Some(0) {
            let bm = &PER_CPU[cpu].ready_bitmap;
            bm.store(bm.load(Ordering::Relaxed) & !(1 << prio), Ordering::Relaxed);
        }
        task.queued.store(false, Ordering::Release);
        let before = fairq::tree_stats().recovered;
        let mut taken = 0;
        ktest_take_all(cpu, |i| taken += (i == idx) as u32);
        let recovered = fairq::tree_stats().recovered - before;
        if !task.queued.load(Ordering::Acquire) {
            fairq::unlink(cpu, idx);
            cpu_enqueue(cpu, idx);
        }
        if recovered != 1 {
            return Err("a node the lists do not back was not dropped, once");
        }
        if taken != 1 {
            return Err("the task of a dropped node did not come back to the pick");
        }
    }
    Ok(())
}

/// Ktest `fair_take_leaves_a_reservation`: woken `tid` becomes a reservation of
/// this CPU while queued, the window of an admission. The fair pick does not run
/// it and drops its node; it stays on its list. Puts the task back either way.
#[cfg(feature = "ktest")]
pub fn ktest_take_reserved(tid: u32) -> Result<(), &'static str> {
    let idx = idx_for_tid(tid).ok_or("no such task")?;
    let cpu = current_cpu_id();
    wq_wake_by_tid(tid);
    unsafe {
        let _g = CpuLockGuard::acquire(cpu);
        if !rt::ktest_mark_reserved(cpu, idx, true) {
            return Err("no free reservation slot");
        }
        let mut taken = false;
        ktest_take_all(cpu, |i| taken |= i == idx);
        let linked = fairq::ktest_linked(idx);
        rt::ktest_mark_reserved(cpu, idx, false);
        // Off the list (and the tree) and on again, a fair task as before.
        cpu_remove(cpu, idx);
        cpu_enqueue(cpu, idx);
        if taken {
            return Err("the fair pick ran a task reserved on this CPU");
        }
        if linked {
            return Err("a reservation kept its node after a pick found it");
        }
    }
    Ok(())
}

/// Node operations refused since boot.
#[cfg(feature = "ktest")]
pub fn ktest_tree_refused() -> u32 {
    fairq::tree_stats().refused
}

#[cfg(feature = "ktest")]
static KTEST_RING3_SLOT: AtomicUsize = AtomicUsize::new(usize::MAX);

azos_common::ro_hook! {
    /// Where a floored boost is recorded (the kernel installs a flight-recorder
    /// writer: `SAFETY_TOPO_CLASS_REFUSED`, site `SITE_DONATION_FLOOR`). This
    /// crate does not depend on the recorder, the arrangement `topo_sched` uses.
    static PI_FLOOR_RECORDER: fn(u32);
}

/// The TID whose floored boost slot `i` last recorded: one record per target
/// task, not per boost — a kernel RT client calling a ring-3 driver in a loop
/// would otherwise write the recorder on every call.
static FLOOR_RECORDED_TID: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(0) }; MAX_TASKS];

/// Whether guard pages have been set up (after vmm paging is enabled).
static GUARD_PAGES_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Set up guard pages for all task stacks.
///
/// Set up the kernel stack window (`azos_mm::kstack`): every task's stack
/// is mapped there below an unmapped guard, so an overflow faults instead of
/// corrupting silently. After `vmm::enable_paging()` and before the first
/// task. `guard_too` (runtime canary `stack-guard-skip`) maps the guards as
/// well. False: the window could not be set up, and no task can be made.
pub fn setup_stack_guard_pages(guard_too: bool) -> bool {
    let ok = azos_mm::kstack::init(guard_too);
    GUARD_PAGES_ACTIVE.store(ok && !guard_too, Ordering::Release);
    ok
}

/// Read back whether every live task's guard is unmapped, from a fresh
/// page-table walk rather than the cached `GUARD_PAGES_ACTIVE` flag.
/// Returns `(unmapped, total)`, `total` being the live tasks with a stack.
pub fn stack_guard_readback() -> (usize, usize) {
    let kpt = azos_mm::vmm::kernel_pagetable();
    let (mut unmapped, mut total) = (0usize, 0usize);
    for i in 0..MAX_TASKS {
        let base = KSTACK[i].load(Ordering::Relaxed);
        if base == 0 { continue; }
        total += 1;
        if azos_mm::vmm::translate(kpt, base - 1).is_none() {
            unmapped += 1;
        }
    }
    (unmapped, total)
}

/// An address in the guard below task slot `idx`'s stack, or below the
/// window's first stack when that slot has none: what a fault probe touches.
pub fn stack_guard_addr(idx: usize) -> usize {
    match KSTACK[idx].load(Ordering::Relaxed) {
        0 => azos_mm::kstack::first_guard(),
        b => b - 1,
    }
}

/// `(intact, total)`. Guard pages skip the compare: a fault is the check.
/// `intact` counts slots where the canary in force (`stack_canary()`) is still at the bottom.
pub fn stack_canary_check() -> (usize, usize) {
    if GUARD_PAGES_ACTIVE.load(Ordering::Acquire) {
        // `(total, total)`: a fault is the check, so the watchdog reads this as intact.
        let mut total = 0usize;
        unsafe {
            for i in 0..MAX_TASKS {
                if TASK_VALID[i].load(Ordering::Relaxed) { total += 1; }
            }
        }
        return (total, total);
    }
    STACK_CANARY_WORD.read(|canary| {
        let mut ok = 0usize;
        let total = visit_stack_bottoms(|bottom| {
            ok += (bottom == canary) as usize;
            None
        });
        (ok, total)
    })
}

mod wake;
mod ipc_fast;
pub(crate) mod held;
#[cfg(feature = "ktest")]
pub use held::ktest_spawn_held;
mod lifecycle;
mod budget;
mod donation;
#[cfg(feature = "ktest")]
pub mod accessor_audit;
pub use wake::*;
pub use ipc_fast::*;
pub use lifecycle::*;
pub use budget::*;
pub use donation::*;

/// Where IPC hand-off wakes landed relative to the waker. Tallies print at powers of two. The counters count with or without `sched-ipc-affinity`.
#[cfg(feature = "ipc-census")]
#[path = "../ipc_placement.rs"]
pub mod ipc_placement;

/// Visits only slots a waker stamped while they were still switching away.
/// `Blocked + WAKE_STAMP` is made only in `sched_word::wake_transition`'s `!saved` arm. The tick `swap(0)`s each word before looking. A mark after the take waits for the next tick (Release mark, Acquire take).
/// Under `ipc-census` a full sweep then counts stamps no mark named (`reap_pending::UNMARKED`).
#[cfg(feature = "sched-reap-event")]
#[path = "../reap_pending.rs"]
mod reap_pending;

/// Doorbells this hart rang for itself from the Blocked arm of `do_schedule`.
pub static KC24_RESCUE_KICKS: AtomicU32 = AtomicU32::new(0);

/// Stays pending until taken, including on the calling hart.
fn kick_hart(cpu: usize) {
    // riscv64: SBI IPI, error ignored. aarch64: SGI 0.
    azos_arch::Interrupts::send_ipi(&azos_arch::ARCH, cpu);
}

/// `spurious-irq` rings an unsolicited doorbell. `timer-wake` returns a clock `CHAOS_TIMER_DELAY_US` behind, so a sleeper in that window wakes on a later sweep. Off: `now_ticks`.
#[inline(always)]
pub(crate) fn chaos_sweep_now(now_ticks: u64) -> u64 {
    if azos_chaos::fire(azos_chaos::Point::SpuriousIrq) {
        chaos_spurious_ipi();
    }
    if azos_chaos::fire(azos_chaos::Point::TimerWake) {
        let per_us = (azos_time::TIMER_FREQ / 1_000_000).max(1);
        let behind = azos_limits::CHAOS_TIMER_DELAY_US * per_us;
        set_chaos_behind(behind);
        now_ticks.saturating_sub(behind)
    } else {
        if azos_chaos::ON {
            set_chaos_behind(0);
        }
        now_ticks
    }
}

/// Timer ticks the last sweep ran behind. Arming the already-past deadline would refire at once and starve a SpinLock holder until the clock caught up.
static CHAOS_BEHIND: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

fn set_chaos_behind(ticks: u64) {
    if let Some(slot) = CHAOS_BEHIND.get(current_cpu_id()) {
        slot.store(ticks, Ordering::Relaxed);
    }
}

/// CHAOS off: `deadline`, and this compiles to that.
#[inline(always)]
pub(crate) fn chaos_deadline(deadline: u64) -> u64 {
    // Canary `chaos-storm-canary`: the deadline as it was, and the injected
    // delay is an interrupt storm.
    if !azos_chaos::ON || cfg!(feature = "chaos-storm-canary") {
        return deadline;
    }
    deadline.saturating_add(CHAOS_BEHIND.get(current_cpu_id()).map_or(0, |s| s.load(Ordering::Relaxed)))
}

/// Next online CPU, nothing queued, so the interrupt has no cause. Only when the point fires.
#[cold]
pub(crate) fn chaos_spurious_ipi() {
    let n = NUM_ONLINE_CPUS.load(Ordering::Acquire).min(MAX_CPUS);
    if n > 1 {
        kick_hart((current_cpu_id() + 1) % n);
    }
}


/// Armed only after the commit CAS leaves the task `Blocked` on `WaitReason::Timer`. An entry popped before that finds `NotBlocked` and the sleep is lost.
/// A sleeper still `Blocked` because `context_saving` let the wake only stamp it is re-armed under the lock. A deadline read before the lock was overwritten by a later sleep (rt-motor and imu, `-smp 4`, heap on). A forgotten entry also drops out of `nearest_timer_deadline` (333 such sleepers in one census boot).
/// `peek_live` pops a slot no longer asleep, and moves one asleep on a different deadline. The lock is a leaf and masks interrupts. It is taken from the tick ISR and from `block_current`.
#[path = "../timer_sleepers.rs"]
pub mod timer_sleepers;

// The freezer of a system suspend: tasks of frozen rows stop at their return
// to user mode.
#[path = "../freezer.rs"]
pub mod freezer;


/// # Safety
/// No mutable reference to the same slot is live.
#[inline(always)]
unsafe fn task_ref(idx: usize) -> &'static Task {
    &TASKS[idx]
}

/// Always compiled. A counter behind `ipc-census` cannot report a board failure.
#[path = "../preempt_audit.rs"]
pub mod preempt_audit;
