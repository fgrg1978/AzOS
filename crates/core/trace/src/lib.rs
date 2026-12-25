// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]

//! The kernel owns the shared trace region and hands out mappings through `Cap<Trace>`.
//! Each CPU is the only producer on its ring. The ring-3 reader is the only consumer.
//! Interrupts stay masked while a record is written, so a tracepoint cannot nest.
//! CSR, DAIF, and RFLAGS are touched directly, so the tracer does not trip `LAT_TRACE`.

use azos_abi::trace::*;
use azos_rings::region::trace::{entries_fit, region_bytes, region_init, TraceGeometry, TraceProducer, TraceRecord, POLICY_DROP, POLICY_OVERWRITE, TS_CYCLES, TS_TIMEBASE};
use azos_rings::region::SharedMap;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

/// Same bound as the scheduler, and no higher than the ABI ceiling `TRACE_MAX_CPUS`.
/// A CPU at or past this bound never records.
pub const MAX_CPUS: usize = azos_limits::NR_CPUS;
const _: () = assert!(MAX_CPUS <= azos_rings::region::trace::TRACE_MAX_CPUS as usize, "NR_CPUS exceeds the trace region's ring bound");

/// True when `KTRACE` compiled the tracer in.
pub const ENABLED: bool = azos_limits::KTRACE;

/// Patched-branch tracepoints (`KTRACE_STATIC_KEYS`).
pub const STATIC_KEYS: bool = ENABLED && azos_limits::KTRACE_STATIC_KEYS;

pub mod jump;
pub mod prof;

/// Classes compiled in, as a bitmask.
pub const CLASSES: u32 = if !ENABLED {
    0
} else {
    (azos_limits::KTRACE_CLASS_SCHED as u32) << TRACE_CLASS_SCHED
        | (azos_limits::KTRACE_CLASS_IRQ as u32) << TRACE_CLASS_IRQ
        | (azos_limits::KTRACE_CLASS_SYSCALL as u32) << TRACE_CLASS_SYSCALL
        | (azos_limits::KTRACE_CLASS_IPC as u32) << TRACE_CLASS_IPC
        | (azos_limits::KTRACE_CLASS_FAULT as u32) << TRACE_CLASS_FAULT
        | (azos_limits::KTRACE_CLASS_PROC as u32) << TRACE_CLASS_PROC
        | (azos_limits::KTRACE_CLASS_LAT as u32) << TRACE_CLASS_LAT
        | (azos_limits::PROFILER as u32) << TRACE_CLASS_PROF
};

/// Ring policy from Kconfig: overwrite, otherwise drop.
pub const OVERWRITE: bool = azos_limits::KTRACE_POLICY_OVERWRITE;
/// Timestamp source from Kconfig: the cycle counter, otherwise the timebase.
pub const TS_IS_CYCLES: bool = azos_limits::KTRACE_TS_CYCLES;
/// Records per CPU ring. Boot may halve this so the region fits.
pub const RING_ENTRIES: u32 = azos_limits::KTRACE_RING_ENTRIES as u32;
/// Class mask installed at boot, already cut down to [`CLASSES`].
pub const BOOT_MASK: u32 = azos_limits::KTRACE_BOOT_MASK as u32 & CLASSES;

const _: () = assert!(!ENABLED || RING_ENTRIES.is_power_of_two(), "KTRACE_RING_ENTRIES must be a power of two");
const _: () = assert!(TRACE_CLASSES <= 32);

#[repr(C, align(64))]
struct Producer(UnsafeCell<TraceProducer<'static>>);
// SAFETY: slot `i` is only touched by CPU `i` with its interrupts masked
// (`record`), or by `install` before any other CPU can record.
unsafe impl Sync for Producer {}

/// Per-CPU producers. The owning CPU writes. Statistics and panic dumps read racily.
static CPUS: azos_percpu::PerCpuRemote<Producer> =
    // SAFETY: all-zero bytes are `Producer(UnsafeCell::new(TraceProducer::empty()))`.
    unsafe { azos_percpu::PerCpuRemote::zeroed() };

/// Hands each per-CPU variable to `setup_per_cpu_areas`.
pub fn for_each_percpu_var(f: &mut dyn FnMut(&'static dyn azos_percpu::PerCpuVar)) {
    if ENABLED {
        f(&CPUS);
    }
}

#[inline(always)]
fn producer(cpu: usize) -> Option<&'static Producer> {
    // SAFETY: an attached slot lives as long as the kernel.
    CPUS.attached(cpu).then(|| unsafe { &*CPUS.ptr(cpu) })
}

/// Separate cache line. Every tracepoint reads the mask, and only `set_mask` writes it.
#[repr(C, align(64))]
struct Mask(AtomicU32);
static MASK: Mask = Mask(AtomicU32::new(0));

/// Kernel address of the region once installed. `NCPU` and `ENTRIES` sit beside it.
static REGION: AtomicUsize = AtomicUsize::new(0);
static NCPU: AtomicU32 = AtomicU32::new(0);
static ENTRIES: AtomicU32 = AtomicU32::new(0);


#[cfg(target_arch = "riscv64")]
mod isa {
    #[inline(always)]
    pub fn irq_save() -> usize {
        let s: usize;
        // SIE is bit 1 of sstatus.
        unsafe { core::arch::asm!("csrrci {0}, sstatus, 2", out(reg) s, options(nostack)) };
        s
    }
    #[inline(always)]
    pub fn irq_restore(s: usize) {
        if s & 2 != 0 {
            unsafe { core::arch::asm!("csrsi sstatus, 2", options(nostack)) };
        }
    }
    #[inline(always)]
    pub fn cpu() -> usize {
        let id: usize;
        unsafe { core::arch::asm!("mv {0}, tp", out(reg) id, options(nomem, nostack, preserves_flags)) };
        id
    }
    #[inline(always)]
    pub fn ts() -> u64 {
        let t: u64;
        if super::TS_IS_CYCLES {
            unsafe { core::arch::asm!("rdcycle {0}", out(reg) t, options(nomem, nostack)) };
        } else {
            unsafe { core::arch::asm!("rdtime {0}", out(reg) t, options(nomem, nostack)) };
        }
        t
    }
    /// Relaxed load the compiler cannot hoist, so the syscall path does not spill a callee-saved register.
    #[inline(always)]
    pub fn mask_now() -> u32 {
        let m: u32;
        unsafe {
            core::arch::asm!(
                "1: auipc {m}, %pcrel_hi({mask})",
                "lw {m}, %pcrel_lo(1b)({m})",
                m = out(reg) m, mask = sym super::MASK,
                options(nostack, readonly, preserves_flags),
            )
        };
        m
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod isa {
    #[inline(always)]
    pub fn irq_save() -> usize {
        let s: usize;
        unsafe { core::arch::asm!("mrs {0}, daif", "msr daifset, #2", out(reg) s, options(nostack)) };
        s
    }
    #[inline(always)]
    pub fn irq_restore(s: usize) {
        unsafe { core::arch::asm!("msr daif, {0}", in(reg) s, options(nostack)) };
    }
    #[inline(always)]
    pub fn cpu() -> usize {
        let id: usize;
        unsafe { core::arch::asm!("mrs {0}, TPIDR_EL1", out(reg) id, options(nomem, nostack, preserves_flags)) };
        id
    }
    #[inline(always)]
    pub fn ts() -> u64 {
        let t: u64;
        if super::TS_IS_CYCLES {
            unsafe { core::arch::asm!("mrs {0}, PMCCNTR_EL0", out(reg) t, options(nomem, nostack)) };
        } else {
            unsafe { core::arch::asm!("mrs {0}, CNTVCT_EL0", out(reg) t, options(nomem, nostack)) };
        }
        t
    }
    /// Same load as riscv64 `mask_now`: the compiler must not hoist it or spill.
    #[inline(always)]
    pub fn mask_now() -> u32 {
        let m: u32;
        unsafe {
            core::arch::asm!(
                "adrp {a}, {mask}",
                "ldr {m:w}, [{a}, :lo12:{mask}]",
                a = out(reg) _, m = out(reg) m, mask = sym super::MASK,
                options(nostack, readonly, preserves_flags),
            )
        };
        m
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod isa {
    /// `IF`, bit 9 of RFLAGS.
    const IF: usize = 1 << 9;
    #[inline(always)]
    pub fn irq_save() -> usize {
        let f: usize;
        // Not `nomem`: the record's stores must stay between the two halves.
        unsafe { core::arch::asm!("pushfq", "pop {0}", "cli", out(reg) f) };
        f
    }
    #[inline(always)]
    pub fn irq_restore(s: usize) {
        if s & IF != 0 {
            unsafe { core::arch::asm!("sti", options(nostack)) };
        }
    }
    use azos_arch::ARCH;
    use azos_arch_api::{Cpu, Pmu};
    /// Dense CPU id from `Cpu::hart_id`, stored at `%gs:0`.
    #[inline(always)]
    pub fn cpu() -> usize {
        ARCH.hart_id()
    }
    /// Cycle counter, or the TSC scaled to `TIMER_FREQ` so the reader can convert it.
    #[inline(always)]
    pub fn ts() -> u64 {
        if super::TS_IS_CYCLES {
            ARCH.cycles()
        } else {
            ARCH.now_ticks_inline()
        }
    }
    /// Asm load, as on riscv64, so this stays a relaxed read with no spill.
    #[inline(always)]
    pub fn mask_now() -> u32 {
        let m: u32;
        unsafe {
            core::arch::asm!(
                "mov {m:e}, dword ptr [rip + {mask}]",
                m = out(reg) m, mask = sym super::MASK,
                options(nostack, readonly, preserves_flags),
            )
        };
        m
    }
}

/// A kernel cannot use the host stubs. They would record on CPU 0 at time 0 and leave interrupts on.
#[cfg(all(target_os = "none", not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64"))))]
compile_error!("azos_trace: no tracer primitives (mod isa) for this kernel ISA");

/// Host tests: ring 0, time 0, and no CPU state.
#[cfg(not(any(target_arch = "riscv64", target_os = "none")))]
mod isa {
    pub fn irq_save() -> usize { 0 }
    pub fn irq_restore(_s: usize) {}
    pub fn cpu() -> usize { 0 }
    pub fn ts() -> u64 { 0 }
    pub fn mask_now() -> u32 {
        super::MASK.0.load(core::sync::atomic::Ordering::Relaxed)
    }
}


/// Call once at boot, while only the boot CPU runs.
/// `map` holds `region_bytes(ncpu, entries)` bytes. It need not be zeroed.
pub fn install(map: SharedMap<'static>, ncpu: u32, entries: u32, ts_hz: u64) {
    let policy = if OVERWRITE { POLICY_OVERWRITE } else { POLICY_DROP };
    if !ENABLED || ncpu == 0 || ncpu as usize > MAX_CPUS || !entries_fit(entries, policy) {
        return;
    }
    let (src, hz) = (
        if TS_IS_CYCLES { TS_CYCLES } else { TS_TIMEBASE },
        if TS_IS_CYCLES { 0 } else { ts_hz },
    );
    region_init(map, ncpu, entries, policy, hz, src, CLASSES);
    for cpu in 0..ncpu {
        // SAFETY: no CPU records before the mask below is set, and only
        // the boot CPU runs.
        if let (Some(slot), Some(p)) = (producer(cpu as usize), TraceProducer::attach(map, cpu, entries)) {
            unsafe { *slot.0.get() = p };
        }
    }
    NCPU.store(ncpu, Ordering::Relaxed);
    ENTRIES.store(entries, Ordering::Relaxed);
    REGION.store(map.base(), Ordering::Release);
    set_mask(BOOT_MASK);
}

/// The region, ring count, and entries per ring, after `install`.
pub fn region() -> Option<(SharedMap<'static>, u32, u32)> {
    // 0 until `install`, and no map has a null base.
    let base = REGION.load(Ordering::Acquire);
    let (ncpu, entries) = (NCPU.load(Ordering::Relaxed), ENTRIES.load(Ordering::Relaxed));
    // SAFETY: `install` was given these bytes for good, and stored the base last.
    let map = unsafe { SharedMap::from_mapping(base, region_bytes(ncpu, entries)) }?;
    Some((map, ncpu, entries))
}

/// Classes enabled right now.
pub fn mask() -> u32 {
    MASK.0.load(Ordering::Relaxed)
}

/// Previous mask. Uncompiled classes are dropped. Nothing is recorded until [`install`].
pub fn set_mask(m: u32) -> u32 {
    let head = region().and_then(|(map, ..)| map.words());
    let m = if head.is_none() { 0 } else { m & CLASSES };
    let prev = MASK.0.swap(m, Ordering::AcqRel);
    if let Some(head) = head {
        TraceGeometry::set_mask(head, m, isa::ts());
    }
    prev
}


/// An uncompiled class becomes constant false, with no instructions left. A compiled class tests the live mask.
#[inline(always)]
pub fn on(class: u32, compiled: bool) -> bool {
    ENABLED && compiled && isa::mask_now() & (1 << class) != 0
}

/// The caller tests `on` first. Masking IRQs is what keeps this CPU's writer out of a nested tracepoint.
/// Out of line, and not `#[cold]`, so the hot caller keeps its shape.
#[inline(never)]
pub fn record(event: u16, a0: u32, a1: u32, a2: u32, a3: u32) {
    let s = isa::irq_save();
    if let Some(slot) = producer(isa::cpu()) {
        // SAFETY: this CPU's own producer, with its interrupts masked.
        let p = unsafe { &mut *slot.0.get() };
        if p.is_live() {
            let ts = isa::ts();
            // The shared tail is reloaded only when the cached tail says the ring is full.
            p.push::<OVERWRITE>(ts, event, [a0, a1, a2, a3]);
        }
    }
    isa::irq_restore(s);
}

/// `cpu`'s producer, to read. This races that CPU: a word read is old or new, and a record mid-rewrite is skipped.
fn look(cpu: usize) -> Option<&'static TraceProducer<'static>> {
    // SAFETY: read-only, and any value of its words is a valid one.
    producer(cpu).map(|slot| unsafe { &*slot.0.get() })
}

/// The last `n` records, oldest first, ignoring the reader's tail.
/// This races a live CPU ([`look`]).
pub fn for_each_recent(cpu: usize, n: u32, mut f: impl FnMut(&TraceRecord)) {
    let Some(p) = look(cpu).filter(|p| p.is_live()) else { return };
    let head = p.head();
    let n = n.min(ENTRIES.load(Ordering::Relaxed)).min(head);
    for i in head.wrapping_sub(n)..head {
        if let Some(r) = p.peek(i) {
            f(&r);
        }
    }
}

/// `(records written, drops)` for `cpu`. Racy against that CPU's producer.
pub fn cpu_stats(cpu: usize) -> (u32, u32) {
    look(cpu).map_or((0, 0), |p| (p.head(), p.drops()))
}


/// One-instruction class branch, plus its `.azos_keys` entry.
/// Patching the branch to a NOP falls through and returns false.
// arch-only: patched-branch static keys exist per ISA; an ISA without them
// keeps KTRACE_STATIC_KEYS off and tests the mask.
#[cfg(any(target_arch = "riscv64", all(any(target_arch = "aarch64", target_arch = "x86_64"), target_os = "none")))]
mod keys {
    #[cfg(target_arch = "riscv64")]
    macro_rules! branch {
        ($class:expr) => {{
            // SAFETY: one instruction and a table entry; the label block is
            // the mask test, correct whichever word the site holds.
            unsafe {
                core::arch::asm!(
                    // The patcher swaps one aligned 32-bit word, so this must not relax into `c.j`.
                    ".option push",
                    ".option norelax",
                    ".option norvc",
                    ".balign 4",
                    "2: jal zero, {on}",
                    ".option pop",
                    ".pushsection .azos_keys, \"a\"",
                    ".balign 8",
                    ".8byte 2b",
                    ".8byte {on}",
                    ".4byte {class}",
                    ".4byte {kind}",
                    ".popsection",
                    on = label { return $crate::isa::mask_now() & (1 << $class) != 0; },
                    class = const $class,
                    kind = const $crate::jump::KIND_RV_JAL,
                    options(nostack),
                );
            }
            false
        }};
    }
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    macro_rules! branch {
        ($class:expr) => {{
            // SAFETY: as riscv64's.
            unsafe {
                core::arch::asm!(
                    "2: b {on}",
                    ".pushsection .azos_keys, \"a\"",
                    ".balign 8",
                    ".8byte 2b",
                    ".8byte {on}",
                    ".4byte {class}",
                    ".4byte {kind}",
                    ".popsection",
                    on = label { return $crate::isa::mask_now() & (1 << $class) != 0; },
                    class = const $class,
                    kind = const $crate::jump::KIND_A64_B,
                    options(nostack, preserves_flags),
                );
            }
            false
        }};
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    macro_rules! branch {
        ($class:expr) => {{
            // SAFETY: as riscv64's.
            unsafe {
                core::arch::asm!(
                    // Five bytes wide, so the assembler must not shrink this to `jmp rel8`.
                    "2: .byte 0xe9",
                    ".4byte {on} - 3f",
                    "3:",
                    ".pushsection .azos_keys, \"a\"",
                    ".balign 8",
                    ".8byte 2b",
                    ".8byte {on}",
                    ".4byte {class}",
                    ".4byte {kind}",
                    ".popsection",
                    on = label { return $crate::isa::mask_now() & (1 << $class) != 0; },
                    class = const $class,
                    kind = const $crate::jump::KIND_X86_JMP,
                    options(nostack, preserves_flags),
                );
            }
            false
        }};
    }
    pub(crate) use branch;
}

/// Every static-key site the kernel linked. Empty on the host.
pub fn key_sites() -> &'static [jump::KeySite] {
    #[cfg(target_os = "none")]
    {
        unsafe extern "C" {
            static __azos_keys_start: jump::KeySite;
            static __azos_keys_end: jump::KeySite;
        }
        // SAFETY: the linker scripts bracket `.azos_keys` with these two
        // symbols; the section holds whole 24-byte entries.
        unsafe {
            let s = &raw const __azos_keys_start;
            let e = &raw const __azos_keys_end;
            let n = (e as usize - s as usize) / core::mem::size_of::<jump::KeySite>();
            core::slice::from_raw_parts(s, n)
        }
    }
    #[cfg(not(target_os = "none"))]
    {
        &[]
    }
}


macro_rules! class_on {
    ($fn:ident, $class:expr, $kconfig:ident) => {
        /// Test this before building expensive arguments. An uncompiled class is constant false.
        /// With static keys: a NOP while the class is masked, or a branch to the mask test while it is on.
        #[inline(always)]
        pub fn $fn() -> bool {
            if !(ENABLED && azos_limits::$kconfig) {
                return false;
            }
            // arch-only: static keys (see `mod keys`).
            #[cfg(any(target_arch = "riscv64", all(any(target_arch = "aarch64", target_arch = "x86_64"), target_os = "none")))]
            if STATIC_KEYS {
                return keys::branch!($class);
            }
            on($class, true)
        }
    };
}
class_on!(sched_on, TRACE_CLASS_SCHED, KTRACE_CLASS_SCHED);
class_on!(irq_on, TRACE_CLASS_IRQ, KTRACE_CLASS_IRQ);
class_on!(syscall_on, TRACE_CLASS_SYSCALL, KTRACE_CLASS_SYSCALL);
class_on!(ipc_on, TRACE_CLASS_IPC, KTRACE_CLASS_IPC);
class_on!(fault_on, TRACE_CLASS_FAULT, KTRACE_CLASS_FAULT);
class_on!(proc_on, TRACE_CLASS_PROC, KTRACE_CLASS_PROC);
class_on!(lat_on, TRACE_CLASS_LAT, KTRACE_CLASS_LAT);
class_on!(prof_on, TRACE_CLASS_PROF, PROFILER);

/// A context switch on this CPU.
#[inline(always)]
pub fn sched_switch(prev: u32, next: u32, prev_state: u32, reason: u32) {
    if sched_on() {
        raw::sched_switch(prev, next, prev_state, reason);
    }
}

/// A sleeping task made runnable.
#[inline(always)]
pub fn sched_wakeup(tid: u32, target_cpu: u32, waker: u32) {
    if sched_on() {
        raw::sched_wakeup(tid, target_cpu, waker);
    }
}

/// An interrupt's dispatch begins.
#[inline(always)]
pub fn irq_entry(irq: u32) {
    if irq_on() {
        raw::irq_entry(irq);
    }
}

/// An interrupt's dispatch ends.
#[inline(always)]
pub fn irq_exit(irq: u32) {
    if irq_on() {
        raw::irq_exit(irq);
    }
}

/// A syscall enters the kernel.
#[inline(always)]
pub fn sys_enter(nr: u32, tid: u32, a0: u64, a1: u64) {
    if syscall_on() {
        raw::sys_enter(nr, tid, a0, a1);
    }
}

/// A syscall returns.
#[inline(always)]
pub fn sys_exit(nr: u32, tid: u32, ret: i64) {
    if syscall_on() {
        raw::sys_exit(nr, tid, ret);
    }
}

/// A seccomp denial.
#[inline(always)]
pub fn sys_deny(nr: u32, tid: u32) {
    if syscall_on() {
        raw::sys_deny(nr, tid);
    }
}

/// A fast-IPC call.
#[inline(always)]
pub fn ipc_call(caller: u32, server: u32, label: u32) {
    if ipc_on() {
        raw::ipc_call(caller, server, label);
    }
}

/// A fast-IPC reply.
#[inline(always)]
pub fn ipc_reply(server: u32, caller: u32, status: u32) {
    if ipc_on() {
        raw::ipc_reply(server, caller, status);
    }
}

/// A page fault.
#[inline(always)]
pub fn page_fault(addr: u64, cause: u32, tid: u32) {
    if fault_on() {
        raw::page_fault(addr, cause, tid);
    }
}

/// A task created.
#[inline(always)]
pub fn proc_spawn(child: u32, parent: u32) {
    if proc_on() {
        raw::proc_spawn(child, parent);
    }
}

/// A task exits.
#[inline(always)]
pub fn proc_exit(tid: u32, code: i32) {
    if proc_on() {
        raw::proc_exit(tid, code);
    }
}

/// Signal delivered to a Linux task. `action` is 0 if discarded, 1 for a handler, 2 if the task was terminated.
#[inline(always)]
pub fn proc_signal(tid: u32, signo: u32, sender: u32, action: u32) {
    if proc_on() {
        raw::proc_signal(tid, signo, sender, action);
    }
}

/// Longest masked stretch. `preempt` is false when interrupts were masked, true when preemption was off.
#[inline(always)]
pub fn lat_window(preempt: bool, ticks: u64, open_site: usize, close_site: usize) {
    if lat_on() {
        raw::lat_window(preempt, ticks, open_site, close_site);
    }
}

/// Interrupt entry now. Exit runs when this value is dropped.
pub struct IrqScope(u32);

impl IrqScope {
    /// Open a scope for interrupt `irq`.
    #[inline(always)]
    pub fn enter(irq: u32) -> IrqScope {
        irq_entry(irq);
        IrqScope(irq)
    }
}

impl Drop for IrqScope {
    #[inline(always)]
    fn drop(&mut self) {
        irq_exit(self.0);
    }
}


/// Tracepoints for callers that already called `*_on()`.
pub mod raw {
    use super::*;

    /// A context switch on this CPU.
    #[inline(always)]
    pub fn sched_switch(prev: u32, next: u32, prev_state: u32, reason: u32) {
        record(TRACE_EV_SCHED_SWITCH, prev, next, prev_state, reason);
    }

    /// A sleeping task made runnable.
    #[inline(always)]
    pub fn sched_wakeup(tid: u32, target_cpu: u32, waker: u32) {
        record(TRACE_EV_SCHED_WAKEUP, tid, target_cpu, waker, 0);
    }

    /// An interrupt's dispatch begins.
    #[inline(always)]
    pub fn irq_entry(irq: u32) {
        record(TRACE_EV_IRQ_ENTRY, irq, 0, 0, 0);
    }

    /// An interrupt's dispatch ends.
    #[inline(always)]
    pub fn irq_exit(irq: u32) {
        record(TRACE_EV_IRQ_EXIT, irq, 0, 0, 0);
    }

    /// A syscall enters the kernel.
    #[inline(always)]
    pub fn sys_enter(nr: u32, tid: u32, a0: u64, a1: u64) {
        record(TRACE_EV_SYS_ENTER, nr, tid, a0 as u32, a1 as u32);
    }

    /// A syscall returns.
    #[inline(always)]
    pub fn sys_exit(nr: u32, tid: u32, ret: i64) {
        record(TRACE_EV_SYS_EXIT, nr, tid, ret as u32, (ret >> 32) as u32);
    }

    /// A seccomp denial.
    #[inline(always)]
    pub fn sys_deny(nr: u32, tid: u32) {
        record(TRACE_EV_SYS_DENY, nr, tid, 0, 0);
    }

    /// A fast-IPC call.
    #[inline(always)]
    pub fn ipc_call(caller: u32, server: u32, label: u32) {
        record(TRACE_EV_IPC_CALL, caller, server, label, TRACE_IPC_FLOW_NONE);
    }

    /// A fast-IPC reply.
    #[inline(always)]
    pub fn ipc_reply(server: u32, caller: u32, status: u32) {
        record(TRACE_EV_IPC_REPLY, server, caller, status, TRACE_IPC_FLOW_NONE);
    }

    /// A page fault.
    #[inline(always)]
    pub fn page_fault(addr: u64, cause: u32, tid: u32) {
        record(TRACE_EV_PAGE_FAULT, addr as u32, (addr >> 32) as u32, cause, tid);
    }

    /// A task created.
    #[inline(always)]
    pub fn proc_spawn(child: u32, parent: u32) {
        record(TRACE_EV_PROC_SPAWN, child, parent, 0, 0);
    }

    /// A task exits.
    #[inline(always)]
    pub fn proc_exit(tid: u32, code: i32) {
        record(TRACE_EV_PROC_EXIT, tid, code as u32, 0, 0);
    }

    /// Signal delivered to a Linux task. `action` is 0 if discarded, 1 for a handler, 2 if the task was terminated.
    #[inline(always)]
    pub fn proc_signal(tid: u32, signo: u32, sender: u32, action: u32) {
        record(TRACE_EV_PROC_SIGNAL, tid, signo, sender, action);
    }

    /// Longest masked stretch. `preempt` is false when interrupts were masked, true when preemption was off.
    #[inline(always)]
    pub fn lat_window(preempt: bool, ticks: u64, open_site: usize, close_site: usize) {
        let ev = if preempt { TRACE_EV_LAT_PREEMPTOFF } else { TRACE_EV_LAT_IRQSOFF };
        record(ev, ticks as u32, (ticks >> 32) as u32, open_site as u32, close_site as u32);
    }
}
