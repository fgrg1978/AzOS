// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// vDSO — Virtual Dynamic Shared Object.
///
/// A single read-only physical page is shared into every user process, at the
/// address its startup block names.  The kernel writes monotonic timing
/// data to this page under a seqlock; user-space reads it without issuing an
/// ecall, eliminating syscall overhead for the most common time queries.
///
/// ## Seqlock protocol
/// Writer (kernel, timer ISR — see `vdso_update()` for how concurrent
/// writers from multiple harts are serialized):
///   1. seq += 1  →  odd   (write in progress)
///   2. store data fields
///   3. seq += 1  →  even  (data stable)
///
/// Reader (user-space via libsys):
///   loop:
///     seq1 = load seq;  if seq1 is odd → spin
///     read data fields
///     seq2 = load seq;  if seq2 != seq1 → retry
///     // data is consistent
///
/// A classic seqlock only tolerates a SINGLE writer. On SMP, the timer ISR
/// fires on every hart, so `vdso_update()` claims the right to write with a
/// compare-exchange on `seq` itself before touching any data field — see the
/// doc comment on `vdso_update()` for why that (rather than gating on hart
/// identity, or a lock) is the correct and cheapest way to serialize writers
/// here.

use azos_arch::{ArchPlatform as _, Interrupts as _};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use azos_arch::PAGE_SIZE;
use crate::pmm;
use azos_abi::vdso::VDSO_FLAG_RDTIME_NATIVE;

// ---------------------------------------------------------------------------
// Layout constants
// ---------------------------------------------------------------------------

/// Where the kernel maps the vDSO page in every process. A program learns it from
/// its startup block, never from this constant. See `azos_abi::vdso` for why the
/// value is `0x2000_0000` and not the kernel's RAM/MMIO identity-mapped
/// range on any supported board.
pub use azos_abi::vdso::VDSO_USER_BASE;

/// Magic value stored at the start of the vDSO page.
pub const VDSO_MAGIC: u32 = 0x5644_534F; // "VDSO"

/// Kernel version encoded as (major << 16 | minor << 8 | patch).
pub const VDSO_KERNEL_VERSION: u32 = (0 << 16) | (1 << 8) | 0; // 0.1.0

// ---------------------------------------------------------------------------
// VdsoData — layout of the vDSO page (first `VDSO_DATA_END` bytes)
// ---------------------------------------------------------------------------

/// Data written by the kernel into the vDSO page.
///
/// # Safety
/// This struct is placed at a physical address returned by `pmm::alloc_page`.
/// All fields are accessed through raw pointers with volatile semantics.
/// The seqlock (seq field) guards consistency.
#[repr(C, align(8))]
pub struct VdsoData {
    /// VDSO_MAGIC — lets userspace verify the page is mapped correctly.
    pub magic: AtomicU32,
    /// Kernel version (major.minor.patch packed into u32).
    pub kernel_version: AtomicU32,
    /// Seqlock counter.  Even = data stable, odd = write in progress.
    pub seq: AtomicU32,
    /// Facts about this machine that ring 3 needs to choose a path
    /// (`azos_abi::vdso::VDSO_FLAG_*`). riscv64 sets the native bit when the boot
    /// hart's trap-probe of the `time` CSR passes (`azos_arch::cpu::time_readable`);
    /// a read OpenSBI emulates in M-mode counts, since `DOMAIN_UPTIME` would read
    /// the same CSR after its own trap.
    ///
    /// Written **once**, by [`vdso_set_flags`] during boot, before any user
    /// task runs, outside the seqlock like `timebase_hz`. The one later
    /// change is [`vdso_drop_counter`]: x86_64 clears the bit when the TSC is
    /// demoted.
    pub flags: AtomicU32,
    /// Monotonic tick counter (incremented every timer IRQ).
    pub uptime_ticks: AtomicU64,
    /// Milliseconds since boot.
    pub uptime_ms: AtomicU64,
    /// Frequency of the RISC-V `time` counter, in Hz. **0 = not published.**
    ///
    /// **Why this and not an already-cooked time value.** `uptime_ticks` and
    /// `uptime_ms` are refreshed by the timer ISR, so their granularity is the
    /// tick period: at 100 Hz, **10 milliseconds**. Reading that page costs
    /// 28 ns and hands back a number that may be 10 ms stale — for a control
    /// loop at 40 Hz, with 25 ms windows, that is not a clock.
    ///
    /// Linux solves this by publishing the conversion parameters and letting
    /// the program read the hardware counter itself: its
    /// `__vdso_clock_gettime` gives exact nanoseconds for 406 ns. With the
    /// frequency here, a program issues `rdtime` — a user instruction,
    /// `scounteren.TM` is already enabled — and converts, keeping the accuracy
    /// without the trap.
    ///
    /// Written **once** in `vdso_init` and never changed, so it sits outside
    /// the seqlock deliberately: a reader never needs to retry for it.
    pub timebase_hz: AtomicU64,
    /// CPU capabilities ring 3 may use (`azos_abi::vdso::HWCAP_*`), the
    /// AT_HWCAP analogue. Written once by [`vdso_set_hwcap`] during boot,
    /// before the first user task; outside the seqlock like `flags`.
    pub hwcap: AtomicU64,
    /// The counter scale, under the generation of `clock`. Written by
    /// [`vdso_set_counter_scale`]; all zero (ring 3 asks the kernel) until then.
    pub counter: azos_abi::time::CounterWords,
    /// The second capability word (`azos_abi::vdso::VDSO_HWCAP2_OFFSET`),
    /// the AT_HWCAP2 analogue: where an ISA's bits go once its first word
    /// fills. Reserved: no ISA defines a bit in it yet, so it stays 0 from
    /// the page's zero-fill.
    pub hwcap2: AtomicU64,
    /// The page's layout version (`azos_abi::vdso::VDSO_LAYOUT_VERSION`).
    /// Written once by [`vdso_init`], before the first user task; outside
    /// the seqlock like `flags` and `hwcap`.
    pub layout_version: AtomicU32,
    /// The native ABI version this kernel implements (`azos_abi::ABI_VERSION`),
    /// at `azos_abi::vdso::VDSO_ABI_VERSION_OFFSET`. Written once by
    /// [`vdso_init`], outside the seqlock.
    pub abi_version: AtomicU32,
    /// The real, TAI and boot offsets (`azos_abi::time::ClockOffsets`) under
    /// their own seqlock generation, at `azos_abi::vdso::VDSO_CLOCK_WORDS_OFFSET`.
    /// Not covered by `seq` above: that word belongs to the per-tick update.
    /// Zero (every clock reads as the monotonic one) until the clock
    /// discipline sets it ([`vdso_step_wall`]). Written through `clock_rate` only.
    pub clock: azos_abi::time::ClockWords,
    pub rng_gen: AtomicU64,
    pub rng_flags: AtomicU32,
    /// The kernel's page size at `azos_abi::vdso::VDSO_PAGE_SIZE_OFFSET`, written once by [`vdso_init`].
    pub page_size: AtomicU32,
    /// The rate, its base instant and the step count, at
    /// `azos_abi::vdso::VDSO_CLOCK2_OFFSET`; its generation covers `clock` too.
    pub clock_rate: azos_abi::time::ClockRateWords,
    /// CPUs of this machine ([`vdso_publish_cpus`]), then where the online mask sits in the page and its bytes.
    pub ncpu: AtomicU32,
    pub online_mask_at: AtomicU32,
    pub online_mask_len: AtomicU32,
    _pad: u32,
    /// The online CPUs, under `seq`; words past `online_mask_len` stay 0.
    pub online_mask: [AtomicU64; azos_abi::vdso::VDSO_ONLINE_MASK_MAX / 8],
}

// libsys reads the page by raw offset (`crates/core/libsys/src/lib.rs`,
// `vdso_read_u32` / `vdso_read_u64`), so the layout is ABI. A field moved here
// fails the build instead of handing ring 3 the wrong eight bytes.
const _: () = {
    assert!(core::mem::offset_of!(VdsoData, magic) == 0);
    assert!(core::mem::offset_of!(VdsoData, kernel_version) == 4);
    assert!(core::mem::offset_of!(VdsoData, seq) == azos_abi::vdso::VDSO_SEQ_OFFSET);
    assert!(core::mem::offset_of!(VdsoData, flags) == azos_abi::vdso::VDSO_FLAGS_OFFSET);
    assert!(core::mem::offset_of!(VdsoData, uptime_ticks) == 16);
    assert!(core::mem::offset_of!(VdsoData, uptime_ms) == 24);
    assert!(core::mem::offset_of!(VdsoData, timebase_hz) == 32);
    assert!(core::mem::offset_of!(VdsoData, hwcap) == azos_abi::vdso::VDSO_HWCAP_OFFSET);
    assert!(core::mem::offset_of!(VdsoData, counter) == azos_abi::vdso::VDSO_COUNTER_BASE_OFFSET);
    assert!(core::mem::offset_of!(VdsoData, hwcap2) == azos_abi::vdso::VDSO_HWCAP2_OFFSET);
    assert!(core::mem::offset_of!(VdsoData, layout_version) == azos_abi::vdso::VDSO_LAYOUT_VERSION_OFFSET);
    assert!(core::mem::offset_of!(VdsoData, abi_version) == azos_abi::vdso::VDSO_ABI_VERSION_OFFSET);
    assert!(core::mem::offset_of!(VdsoData, clock) == azos_abi::vdso::VDSO_CLOCK_WORDS_OFFSET);
    assert!(core::mem::offset_of!(VdsoData, rng_gen) == azos_abi::vdso::VDSO_RNG_GEN_OFFSET);
    assert!(core::mem::offset_of!(VdsoData, rng_flags) == azos_abi::vdso::VDSO_RNG_FLAGS_OFFSET);
    assert!(core::mem::offset_of!(VdsoData, page_size) == azos_abi::vdso::VDSO_PAGE_SIZE_OFFSET);
    assert!(core::mem::offset_of!(VdsoData, clock_rate) == azos_abi::vdso::VDSO_CLOCK2_OFFSET);
    assert!(core::mem::offset_of!(VdsoData, ncpu) == azos_abi::vdso::VDSO_NCPU_OFFSET);
    assert!(core::mem::offset_of!(VdsoData, online_mask_at) == azos_abi::vdso::VDSO_ONLINE_MASK_AT_OFFSET);
    assert!(core::mem::offset_of!(VdsoData, online_mask_len) == azos_abi::vdso::VDSO_ONLINE_MASK_LEN_OFFSET);
    assert!(core::mem::offset_of!(VdsoData, _pad) == azos_abi::vdso::VDSO_ONLINE_MASK_LEN_OFFSET + 4);
    assert!(core::mem::offset_of!(VdsoData, online_mask) == azos_abi::vdso::VDSO_ONLINE_MASK_AT);
    assert!(azos_percpu::MASK_WORDS * 8 <= azos_abi::vdso::VDSO_ONLINE_MASK_MAX);
    assert!(core::mem::size_of::<VdsoData>() == azos_abi::vdso::VDSO_DATA_END);
    assert!(core::mem::size_of::<VdsoData>() <= PAGE_SIZE);
};

// ---------------------------------------------------------------------------
// Kernel-side state
// ---------------------------------------------------------------------------

/// Physical address of the vDSO page (0 = not initialised).
static VDSO_PHYS: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// Kernel API
// ---------------------------------------------------------------------------

/// Allocate and initialise the vDSO page.  Called once during boot.
/// Publishes the counter frequency. Separate from [`vdso_update`] because it
/// is invariant: writing it every tick would be work for nothing.
pub fn vdso_set_timebase(hz: u64) {
    let Some(data) = page() else { return };
    data.timebase_hz.store(hz, Ordering::Release);
}

/// Set `flags` in [`VdsoData::flags`], keeping the bits already set. Called
/// during boot, after [`vdso_init`] and before the first user task; a later
/// call would change a fact a running reader has already acted on.
pub fn vdso_set_flags(flags: u32) {
    let Some(data) = page() else { return };
    data.flags.fetch_or(flags, Ordering::Release);
}

/// The counter ring 3 read is no longer the clock (x86_64's TSC watchdog): the
/// native bit and the counter scale go in one generation of the clock words, so
/// a reader of either asks the kernel from its next read on.
pub fn vdso_drop_counter() {
    let Some(p) = page() else { return };
    let irq = azos_arch::ARCH.disable_all();
    p.clock.update(|offsets| {
        p.counter.set(0, 0, 0);
        p.flags.fetch_and(!VDSO_FLAG_RDTIME_NATIVE, Ordering::Release);
        offsets
    });
    azos_arch::ARCH.restore(irq);
}

/// Publish [`VdsoData::hwcap`]. Called once during boot, after
/// [`vdso_init`] and before the first user task.
pub fn vdso_set_hwcap(hwcap: u64) {
    let Some(data) = page() else { return };
    data.hwcap.store(hwcap, Ordering::Release);
}

/// Drop from the published `hwcap` what `mine` does not have. The new word if
/// that changed it.
pub fn vdso_narrow_hwcap(mine: u64) -> Option<u64> {
    let data = page()?;
    let was = data.hwcap.fetch_and(mine, Ordering::AcqRel);
    (was & !mine != 0).then_some(was & mine)
}

/// The published `hwcap` word, 0 before [`vdso_init`].
pub fn vdso_hwcap() -> u64 {
    let Some(data) = page() else { return 0 };
    data.hwcap.load(Ordering::Acquire)
}

/// Publish the counter scale ([`VdsoData::counter`]) inside one generation of
/// the clock words, which its readers check. Interrupts masked, as for any
/// writer of those words.
pub fn vdso_set_counter_scale(counter_base: u64, ticks_base: u64, mult: u64) {
    if let Some(p) = page() {
        p.clock.update(|offsets| {
            p.counter.set(counter_base, ticks_base, mult);
            offsets
        });
    }
}

/// The page, or `None` before [`vdso_init`] (and on a board where the page
/// could not be allocated).
fn page() -> Option<&'static VdsoData> {
    let phys = VDSO_PHYS.load(Ordering::Relaxed) as usize;
    (phys != 0).then(|| page_at(phys))
}

/// `T` is [`VdsoData`] or [`VdsoTaskPage`], all atomics, at the start of its page.
fn page_at<T>(phys: usize) -> &'static T {
    const { assert!(core::mem::size_of::<T>() <= PAGE_SIZE && core::mem::align_of::<T>() <= PAGE_SIZE) };
    // SAFETY: a frame this module allocated for a `T` and never frees.
    unsafe { &*(crate::addr::phys_to_virt(phys) as *const T) }
}

/// Called at page initialization and under the pool lock on each subsequent reseed.
pub fn vdso_set_rng(generation: u64, ready: bool) {
    if let Some(p) = page() {
        p.rng_gen.store(generation, Ordering::Release);
        p.rng_flags.store(if ready { azos_abi::vdso::VDSO_RNG_READY } else { 0 }, Ordering::Release);
    }
}

#[cfg(any(feature = "ktest", not(target_os = "none")))]
pub fn rng_state() -> Option<(u64, bool)> {
    let p = page()?;
    let ready = p.rng_flags.load(Ordering::Acquire) & azos_abi::vdso::VDSO_RNG_READY != 0;
    Some((p.rng_gen.load(Ordering::Acquire), ready))
}

/// The published real, TAI and boot offsets; all zero before the page exists.
/// The kernel's own readers (the Linux personality's `clock_gettime`, the
/// decision records' stamp) go through this, the same reader ring 3 runs.
pub fn clock_offsets() -> azos_abi::time::ClockOffsets {
    page().map_or(azos_abi::time::ClockOffsets::ZERO, |p| p.clock_rate.read(&p.clock))
}

/// The wall clock now runs `rate_ppb` faster than the monotonic one. `mono` is read
/// with the clock words claimed, so no reader sees a counter newer than the
/// rebase instant under the old rate. REAL and TAI are continuous across the
/// change; the boot offset is untouched. From the timer interrupt or a sample,
/// on whichever hart holds the discipline.
pub fn vdso_set_rate(mono: impl FnOnce() -> u64, rate_ppb: i64) {
    let Some(p) = page() else { return };
    let irq = azos_arch::ARCH.disable_all();
    p.clock_rate.update(&p.clock, |o| o.rebased(mono(), rate_ppb));
    azos_arch::ARCH.restore(irq);
}

/// The machine slept `ns` nanoseconds that the monotonic clock did not count
/// (system suspend with the counter stopped): the boot clock gains them, so
/// `CLOCK_BOOTTIME` reads the monotonic time plus every sleep. The real and TAI
/// offsets are untouched: the wall clock is set by a time source, not by
/// sleeping. Saturating; called with the machine resumed, from task context.
pub fn vdso_add_suspended(ns: u64) {
    let Some(p) = page() else { return };
    let irq = azos_arch::ARCH.disable_all();
    p.clock_rate.update(&p.clock, |o| azos_abi::time::ClockOffsets { boot: o.boot.saturating_add(ns), ..o });
    azos_arch::ARCH.restore(irq);
}

/// The wall clock steps by `delta_ns` (negative: back) and runs `rate_ppb` faster
/// than the monotonic one from there: the discipline's jump at boot or over its
/// threshold, or with a `delta_ns` of 0 a rate change that also re-derives TAI.
/// `mono` is the monotonic time the delta was measured at (a step) or the live
/// counter (a refresh); it is read with the clock words claimed. TAI comes from
/// the new real offset and the TAI-UTC table `leaps` (the topology's `[clock]`
/// row as `(utc_secs, tai_offset)`, oldest first). The real offset saturates at
/// 0. The boot offset is kept. A step with `delta_ns != 0`, or a leap second that
/// passed, bumps the step generation.
pub fn vdso_step_wall(
    mono: impl FnOnce() -> u64,
    delta_ns: i64,
    rate_ppb: i64,
    leaps: impl IntoIterator<Item = (u64, u16)>,
) {
    let Some(p) = page() else { return };
    let irq = azos_arch::ARCH.disable_all();
    p.clock_rate.update(&p.clock, |o| o.stepped(mono(), delta_ns, rate_ppb, leaps));
    azos_arch::ARCH.restore(irq);
}

/// Publish the machine's CPU count and the CPUs online now. Called once the possible set is fixed, and after each CPU
/// comes online or goes.
pub fn vdso_publish_cpus() {
    store_cpus(azos_percpu::possible().weight(), || *azos_percpu::online().words());
}

/// `online` is read with the page claimed, so of two changes published at once the later claim carries both. Unlike a
/// tick's update this one is never dropped: it waits for the writer it meets, which holds the page with interrupts
/// masked for a few stores.
fn store_cpus<const W: usize>(ncpu: usize, online: impl FnOnce() -> [u64; W]) {
    use azos_abi::vdso::{VDSO_ONLINE_MASK_AT, VDSO_ONLINE_MASK_MAX};
    const { assert!(W * 8 <= VDSO_ONLINE_MASK_MAX) };
    let Some(data) = page() else { return };
    let irq = azos_arch::ARCH.disable_all();
    let seq = loop {
        let s = data.seq.load(Ordering::Relaxed);
        if s & 1 == 0 && data.seq.compare_exchange_weak(s, s.wrapping_add(1), Ordering::Acquire, Ordering::Relaxed).is_ok() {
            break s;
        }
        core::hint::spin_loop();
    };
    data.ncpu.store(ncpu as u32, Ordering::Release);
    data.online_mask_at.store(VDSO_ONLINE_MASK_AT as u32, Ordering::Release);
    data.online_mask_len.store((W * 8) as u32, Ordering::Release);
    for (cell, word) in data.online_mask.iter().zip(online()) {
        cell.store(word, Ordering::Release);
    }
    data.seq.store(seq.wrapping_add(2), Ordering::Release);
    azos_arch::ARCH.restore(irq);
}

/// Host tests: publish a machine of `W * 64` CPUs whatever `NR_CPUS` is.
#[cfg(not(target_os = "none"))]
pub fn shim_publish_cpus<const W: usize>(ncpu: usize, online: [u64; W]) {
    store_cpus(ncpu, || online);
}

pub fn vdso_init() {
    if let Ok(page) = pmm::alloc_page() {
        let phys = page.as_usize();

        // Zero the page first.  Also redundant with `pmm::alloc_page`'s own
        // zero-fill (the `cbo.zero` dispatcher, same as the other
        // sites in this crate), but this call runs once per boot, not on a
        // hot path, so it stays as defense-in-depth rather than being
        // removed as dead work.
        pmm::zero_frame(page);

        // Write the magic and version (seq = 0 = stable, no data yet).
        let data: &VdsoData = page_at(phys);
        data.magic.store(VDSO_MAGIC, Ordering::Release);
        data.kernel_version.store(VDSO_KERNEL_VERSION, Ordering::Release);
        // Once, here, before any user task exists; `hwcap2` stays 0.
        data.layout_version.store(azos_abi::vdso::VDSO_LAYOUT_VERSION, Ordering::Release);
        data.abi_version.store(azos_abi::ABI_VERSION, Ordering::Release);
        data.page_size.store(PAGE_SIZE as u32, Ordering::Release);

        VDSO_PHYS.store(phys as u64, Ordering::Release);
    }
}

/// Host tests: the page and every task's page are gone. The arena reset puts their frames back in the
/// allocator, where another test gets one as an ordinary page and writes into
/// the clock words (a clock sample then spins on an odd generation); a test
/// that needs the page calls [`vdso_init`] again.
#[cfg(not(target_os = "none"))]
pub fn shim_forget_page() {
    VDSO_PHYS.store(0, Ordering::Relaxed);
    for slot in &TASK_PAGES {
        slot.owner.store(0, Ordering::Relaxed);
        slot.va.store(0, Ordering::Relaxed);
        slot.phys.store(0, Ordering::Relaxed);
    }
}

/// Return the physical address of the vDSO page, or 0 if not initialised.
pub fn vdso_phys() -> usize {
    VDSO_PHYS.load(Ordering::Acquire) as usize
}

pub use azos_abi::vdso::VDSO_CODE_VA;

/// Where the riscv64 Linux sigreturn trampoline sits in every user address
/// space: inside the code page. riscv64 musl has no `SA_RESTORER`, so a Linux
/// signal handler returns to this address (`ra`) and its two instructions
/// issue `rt_sigreturn`. aarch64 musl passes its own restorer.
pub const SIGTRAMP_USER_VA: usize = VDSO_CODE_VA + SIGTRAMP_OFFSET;

/// The trampoline's place in the code page, past every native entry: the Linux
/// personality's, so it is a fact of the kernel and not of the native page.
const SIGTRAMP_OFFSET: usize = 0x800;
const _: () = assert!(azos_abi::vdso::VDSO_SYSCALL_ENTRIES * azos_abi::vdso::VDSO_SYSCALL_STRIDE <= SIGTRAMP_OFFSET && SIGTRAMP_OFFSET + 8 <= 0x1000);

static CODE_PHYS: AtomicU64 = AtomicU64::new(0);

/// Fill the code page once, at boot, before any user task: every native
/// syscall entry and, on riscv64, the Linux trampoline `sigtramp`.
pub fn code_page_init(sigtramp: &[u32]) {
    use azos_abi::vdso::{VDSO_SYSCALL_ENTRIES, VDSO_SYSCALL_STRIDE};
    if CODE_PHYS.load(Ordering::Relaxed) != 0 {
        return;
    }
    let Ok(mut page) = pmm::NewFrames::zeroed(1) else { return };
    let entry = azos_arch::ARCH.vdso_syscall_entry();
    let bytes = page.bytes();
    bytes.fill(entry.fill);
    let code = &entry.code[..entry.code.len().min(VDSO_SYSCALL_STRIDE)];
    for at in bytes.chunks_exact_mut(VDSO_SYSCALL_STRIDE).take(VDSO_SYSCALL_ENTRIES) {
        at[..code.len()].copy_from_slice(code);
    }
    // riscv64 musl has no `SA_RESTORER`; aarch64's passes its own.
    let sigtramp = if cfg!(target_arch = "riscv64") { sigtramp } else { &[] };
    for (at, w) in bytes[SIGTRAMP_OFFSET..].chunks_exact_mut(4).zip(sigtramp) {
        at.copy_from_slice(&w.to_ne_bytes());
    }
    page.clean_code();
    let phys = page.hand_over().as_usize();
    crate::shoot::code();
    CODE_PHYS.store(phys as u64, Ordering::Release);
}

/// Kconfig SYSCALL_VDSO_ONLY: does `[start, end)` touch the code page of a
/// vDSO whose data page is at `base`, which no task may unmap (its address is
/// where native traps are taken from)? Gate canary `vdso-code-unmap-canary`: never.
pub fn code_page_pinned(base: usize, start: usize, end: usize) -> bool {
    let code = base.wrapping_add(azos_abi::vdso::VDSO_CODE_OFFSET);
    azos_limits::SYSCALL_VDSO_ONLY && !cfg!(feature = "vdso-code-unmap-canary")
        && start < code.wrapping_add(PAGE_SIZE) && end > code
}

/// Kconfig SYSCALL_VDSO_ONLY: is a leaf on `frame` the code page, wherever it
/// is mapped? Gate canary `vdso-code-unmap-canary`: never.
pub fn code_frame_pinned(frame: usize) -> bool {
    azos_limits::SYSCALL_VDSO_ONLY && !cfg!(feature = "vdso-code-unmap-canary")
        && frame != 0 && frame == code_page_phys()
}

static SLOTS: azos_sync::SpinLock<azos_abi::vdso::VdsoSlots> = azos_sync::SpinLock::new(azos_abi::vdso::VdsoSlots::new());

/// Draws a slot refused before the vDSO stays at its fixed base.
const PLACE_TRIES: usize = 4;

/// Before the kernel identity-maps the device window `[base, base + size)`:
/// `false` refuses it, because a vDSO already sits in one of its 2 MiB slots
/// and the window would reach that process's page table over it.
pub fn claim_device_window(base: usize, size: usize) -> bool {
    SLOTS.lock().claim_device(base, size)
}

/// A moved vDSO's base for a new address space from the keyed draw `word`:
/// the slot `vacant` (the space has room for both pages there) accepts, held
/// from now on against device windows. `None` when no slot is free or
/// [`PLACE_TRIES`] slots were refused. Also the free slots counted for the draw.
pub fn place_moved(word: u64, vacant: &mut dyn FnMut(usize) -> bool) -> (Option<usize>, u32) {
    let mut s = SLOTS.lock();
    let free = s.free().count_ones();
    for _ in 0..PLACE_TRIES {
        let Some(i) = s.pick(word) else { break };
        let base = azos_abi::vdso::window_slot_base(i);
        if vacant(base) {
            s.place(i);
            return (Some(base), free);
        }
        s.refuse(i);
    }
    (None, free)
}

/// The code page's frame, 0 before [`code_page_init`] (or when it found no
/// memory).
pub fn code_page_phys() -> usize {
    CODE_PHYS.load(Ordering::Acquire) as usize
}


/// Update the vDSO timing data.  Called from the timer ISR — on every hart
/// in an SMP kernel, since each hart takes its own periodic timer interrupt.
///
/// Uses the seqlock write protocol: increment seq to odd, write, increment
/// to even.  This protocol is only sound with a SINGLE writer: two harts
/// racing the seq increment/store sequence can interleave and leave seq (and
/// the data fields) in an incoherent state that no reader-side retry can
/// detect.
///
/// Serializing writers by hart identity (e.g. "only hart 0 updates") was
/// considered and rejected: it would depend on `tp`/`hart_id()` correctly
/// identifying the running hart at the point this function is called from
/// deep inside the timer ISR. That is NOT a safe assumption in this kernel —
/// `crates/core/sched/src/task.rs` saves/restores `tp` as part of task context
/// (`CTX_TP`) so `current_cpu_id()` survives ordinary context switches, but
/// the EDF scheduler can migrate a task to a different physical hart, and the
/// migrated task's restored `tp` then reflects the hart it last ran on, not
/// the one it is running on now (tracked separately, at the
/// `context_switch.S:83` save). A hart whose
/// current task carries a stale `tp == 0` would wrongly believe itself to be
/// the sole writer, silently reopening the exact multi-writer race this
/// function exists to close — worse than not fixing the bug at all, because
/// the failure would be workload-dependent and invisible in easy testing.
///
/// Instead, writers are serialized without needing any hart identity: the
/// seqlock's own `seq` counter doubles as a claim ticket via
/// compare-exchange. A hart only proceeds to write if it wins the CAS that
/// flips `seq` from even to odd; every other hart (or a spurious re-entrant
/// call — see below) that loses the race, or sees `seq` already odd, simply
/// drops this tick's update and returns. That is harmless: the vDSO page is
/// refreshed again on the very next tick, by whichever hart gets there first
/// — there is no requirement that every tick be published, only that
/// published data is always internally consistent. This also protects
/// against IRQ-context re-entrancy on a single hart (e.g. a nested timer
/// interrupt while a write is still open): the odd-`seq` check makes a
/// reentrant call a no-op instead of corrupting an in-flight write.
///
/// Cost: one uncontended `compare_exchange` per timer tick on the common
/// path (no contention: SMP harts rarely race the exact same tick), which is
/// cheaper than an IRQ-safe lock (`SpinLock::lock_irqsave()` in
/// `crates/core/sync/src/spinlock.rs`) held across the write on every hart, every
/// tick, given this runs inside a WCET-budgeted ISR.
#[inline]
pub fn vdso_update(uptime_ticks: u64, uptime_ms: u64) {
    // Several CPUs may call this at once. The CAS below lets one of them write the fields.
    let Some(data) = page() else { return };

    // Seqlock: claim the write by CAS'ing seq from even to even+1 (odd).
    // If seq is already odd, someone else's write is in flight — drop this
    // tick. If the CAS loses the race, someone else claimed it first —
    // drop this tick too. Either way the page is refreshed on the next tick.
    // Interrupts masked from the claim to the release. The
    // write was written for the timer ISR, where they already are; since
    // Idle also calls this, with interrupts ON. A tick
    // between claim and release preempted idle with `seq` odd, and every
    // ring-3 reader (`vdso_now_ns`, `vdso_read_u64`: retry while odd) then
    // spun on it. On idle's own hart the spinning reader outranks idle, so
    // idle never ran to release it: a hang (abitest's `children_of`
    // deadline loop, hart 3 at its `seq` re-read, 1 in 10-20 loaded boots).
    let irq = azos_arch::ARCH.disable_all();
    let seq = data.seq.load(Ordering::Acquire);
    if seq & 1 != 0 {
        azos_arch::ARCH.restore(irq);
        return;
    }
    if data
        .seq
        .compare_exchange(seq, seq.wrapping_add(1), Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        azos_arch::ARCH.restore(irq);
        return;
    }
    // `vdso-write-window` (gate row only): hold the write open for a while,
    // so an interrupt inside it, were it allowed, is all but certain.
    #[cfg(feature = "vdso-write-window")]
    for _ in 0..200_000u32 {
        core::hint::spin_loop();
    }

    // We won the claim: we are now the sole writer. The successful CAS used
    // Acquire ordering, so these stores cannot be hoisted above it.
    //
    // **Verified true, and the more important half of the
    // proof lives elsewhere.** This claim is only about program order on
    // this hart: Acquire on the CAS's success ordering is exactly the
    // language guarantee that no later memory op in this function can be
    // reordered before it, so it holds independent of what the reader does.
    // What makes the seqlock as a whole correct on RVWMO is the READER side,
    // and that reader is a hand-rolled seqlock, not the former `azos_sync::SeqLock` (since deleted) —
    // the type that had a missing-acquire-fence bug fixed this same week.
    // `crates/core/libsys/src/lib.rs`'s `vdso_read_u64` (~line 182) reads `seq`
    // and the data field with plain `read_volatile`, not through an atomic
    // load, and brackets them with two standalone `fence(Ordering::Acquire)`
    // calls instead — the first stops the data read from being hoisted
    // before the `seq` read, the second stops the closing `seq` re-read from
    // being hoisted before the data read, matching the classic
    // read-seq/read-data/read-seq-again seqlock shape. It was checked as
    // part of this audit and found structurally sound, but it is a second,
    // independently-written implementation of the same primitive that
    // already had one RVWMO bug in this tree — it deserves the same
    // scrutiny `seqlock.rs` got, on its own, rather than inheriting a clean
    // bill of health from this comment.
    //
    // `uptime_ticks`/`uptime_ms` were sampled by the CALLER (kernel/src/entry/riscv64/irq.rs, before
    // this hart necessarily won the race above) from two different sources —
    // a global `TICK_COUNT.fetch_add()` and `rdtime` respectively, read at
    // two different instants — so a hart that stalled between its own
    // sampling and winning a later CAS can carry a sample that is older in
    // one field but not necessarily the other. Publishing a sample that
    // regresses either field would walk the page's documented "monotonic"
    // data backwards for every user-space reader. Require the new sample to
    // dominate in BOTH fields before publishing; otherwise drop this tick's
    // update entirely (the seqlock still closes normally so no reader
    // spins) — the next tick that produces a fully-newer sample refreshes
    // the page. Both loads are Relaxed: we are the sole writer at this
    // point (we hold the claim), so no other write can race these reads.
    let published_ticks = data.uptime_ticks.load(Ordering::Relaxed);
    let published_ms = data.uptime_ms.load(Ordering::Relaxed);
    if uptime_ticks >= published_ticks && uptime_ms >= published_ms {
        data.uptime_ticks.store(uptime_ticks, Ordering::Release);
        data.uptime_ms.store(uptime_ms, Ordering::Release);
    }

    // Seqlock: close write (seq → even). Release ordering makes whichever
    // stores above ran visible to any reader whose seqlock retry-read
    // observes this new value (paired with the reader's Acquire fences in
    // `crates/core/libsys/src/lib.rs`).
    data.seq.store(seq.wrapping_add(2), Ordering::Release);
    azos_arch::ARCH.restore(irq);
}

// ===========================================================================
// Per-task page: the caller's own counters and its granted sensors
// (`DOMAIN_VDSO_MAP` 594 and the `Sensor` interface's `bind_vdso`)
// ===========================================================================
//
// ## Why a second page, and why it is not at a fixed address
//
// The page above is ONE frame mapped into every process: anything written
// there is read by everyone. A task's CPU time, its switch counts and its
// sensor readings are not everyone's, so they live in a page of their own —
// one frame per task-pool slot, mapped only into the task that asked for it.
//
// It is mapped on request (`DOMAIN_VDSO_MAP`) as a physical range of the
// caller's address space, placed in its mmap area, not at a fixed address at
// exec. A range that does not say a fork shares it stays out of the child (so a
// child never reads its parent's counters through an inherited PTE), and the
// space's end clears its leaf without freeing the frame (so the kernel keeps
// owning this one).
//
// ## Scope: which task, which sensors
//
// * The page belongs to one task-pool SLOT and records its owner TID. The
//   publisher writes only when the task running on the hart IS the owner, and
//   a new owner of the slot gets the frame zeroed before its TID is published
//   (`task_page_claim`), so a task never sees its predecessor's numbers.
// * A sensor slot is published only if its bit is set in `sensor_mask`.
//   `Sensor::bind_vdso` sets the bit for the sensor a `sensor` endpoint with
//   `READ` names in the caller's own table — the same check a `Sensor::read`
//   makes — and keeps the handle. Every publication asks the table for that
//   handle again: once it is gone, the bit and the slot are cleared. No bit,
//   no data: the page of a task holding no sensor capability carries none.
//
// ## Freshness
//
// The publisher runs from the timer interrupt, for the task current on that
// hart (`task_page_publish`). A task reads its page only while it runs, and
// while it runs the page is refreshed at every timer interrupt on its hart,
// so the staleness bound is one tick period of its OWN run time (10 ms at the
// default 100 Hz), plus the time since it was last switched in on a fresh
// run. Every value is stamped (`last_sample`, per-sensor `stamp`) so a reader
// can check. Each sensor slot also carries `acq_ns`, when the VALUE was
// acquired, which is what a staleness check needs. A tick that finds the
// sample the slot already holds leaves the slot alone.
//
// ## Seqlock
//
// One writer at a time per page: a task is current on one hart at a time,
// and the writer claims the page with the same even→odd compare-exchange as
// `vdso_update`, so a nested or concurrent attempt drops that tick instead of
// interleaving. `sensor_mask` is set outside the seqlock (one atomic
// `fetch_or` by the owner's own syscall), read and cleared inside it.

use core::sync::atomic::AtomicUsize;

/// Sensor slots in the page: slot `i` is sensor instance `i`.
pub const VDSO_SENSOR_SLOTS: usize = 10;
/// Largest sensor payload a slot carries (IMU, 24 bytes, is the largest of
/// the fixed-size types; LiDAR and camera have no slot).
pub const VDSO_SENSOR_DATA_MAX: usize = 32;
/// `VdsoTaskPage::magic` ("VTSK").
pub const VDSO_TASK_MAGIC: u32 = 0x5654_534B;

/// One sensor's latest published value.
#[repr(C)]
pub struct VdsoSensorSlot {
    /// Samples of this sensor published into this page; 0 = never published.
    pub seq: AtomicU32,
    /// Valid bytes in `data`.
    pub len: AtomicU32,
    /// Timebase counter when the sample was published.
    pub stamp: AtomicU64,
    /// The payload, in the `Sensor` interface's record format for the type.
    pub data: [AtomicU64; VDSO_SENSOR_DATA_MAX / 8],
    /// Layout version 2: when the payload was ACQUIRED, vDSO-clock ns (the
    /// stamp the `Sensor` interface reports for the same read); 0 = unknown.
    /// `stamp` above is when it was PUBLISHED.
    pub acq_ns: AtomicU64,
    /// The sample's own flags (`azos_abi::sensor_sample`).
    pub flags: AtomicU32,
    pub instance: AtomicU32,
}

impl VdsoSensorSlot {
    /// Back to never published, inside the page's sequence.
    fn vacate(&self) {
        for w in &self.data {
            w.store(0, Ordering::Relaxed);
        }
        self.len.store(0, Ordering::Relaxed);
        self.stamp.store(0, Ordering::Relaxed);
        self.acq_ns.store(0, Ordering::Relaxed);
        self.flags.store(0, Ordering::Relaxed);
        self.instance.store(0, Ordering::Relaxed);
        self.seq.store(0, Ordering::Relaxed);
    }
}

/// Layout of the per-task page (first 752 bytes; the rest is zero).
#[repr(C, align(64))]
pub struct VdsoTaskPage {
    pub magic: AtomicU32,
    pub version: AtomicU32,
    /// Seqlock over everything below except `owner_tid` and `sensor_mask`.
    pub seq: AtomicU32,
    /// TID this page belongs to. Written once per owner, before the owner can
    /// map it.
    pub owner_tid: AtomicU32,
    /// Timebase ticks charged to this task, sampled at timer interrupts:
    /// each interrupt charges the interval since the previous interrupt on
    /// the same hart to the task it finds running. Tick-granular.
    pub cpu_time: AtomicU64,
    /// `Task::switches_voluntary` at the last publication.
    pub switches_voluntary: AtomicU64,
    /// `Task::switches_preempted` at the last publication.
    pub switches_preempted: AtomicU64,
    /// `Task::ready_site` at the last publication: why the task last became
    /// runnable — low nibble the site (`sched::task::ready_site`: 1 create,
    /// 2 preempt, 3 kc24, 4 wake, 5 reap, 6 rebalance), the bits above it the
    /// hart that did it. The scheduler keeps no record of WHICH wait reason the
    /// last wake satisfied (it resets `wait_reason` on every dispatch), so
    /// this is the finest "last wake reason" the kernel has.
    pub last_ready_site: AtomicU32,
    /// Bit `t`: `Sensor::bind_vdso` accepted a sensor endpoint for type `t`.
    pub sensor_mask: AtomicU32,
    /// Publications of this page.
    pub publishes: AtomicU64,
    /// Timebase counter at the last publication.
    pub last_sample: AtomicU64,
    pub sensors: [VdsoSensorSlot; VDSO_SENSOR_SLOTS],
    /// The receipt of the owner's last refusal answered with one
    /// ([`task_page_set_last_decision`]); outside the seqlock like
    /// `sensor_mask`, since the refusal may be recorded for the owner by
    /// another task (a ring's poller).
    pub last_decision: AtomicU64,
    /// One past the last slot bound; outside the seqlock like `sensor_mask`.
    pub sensor_count: AtomicU32,
    _pad: u32,
    /// The run-time words of the layout series: not served, 0.
    _series: [u64; 2],
    /// `domain::calls` of the owner's slot at the last publication.
    pub syscalls: AtomicU64,
    /// `azos_sched::domain::launch_id` of the owner's Domain ([`task_page_set_label`]); outside the seqlock.
    pub domain_label: AtomicU64,
    /// One past the highest address the owner's Domain is given ([`task_page_set_va_top`]); outside the seqlock.
    pub user_va_top: AtomicU64,
}

// libsys reads the page by the offsets in `azos_abi::vdso` (`VTP_*`),
// so the layout is ABI: a field moved here fails the build.
const _: () = {
    use core::mem::offset_of;
    use azos_abi::vdso as a;
    assert!(offset_of!(VdsoTaskPage, magic) == a::VTP_MAGIC);
    assert!(offset_of!(VdsoTaskPage, seq) == a::VTP_SEQ);
    assert!(offset_of!(VdsoTaskPage, owner_tid) == a::VTP_OWNER_TID);
    assert!(offset_of!(VdsoTaskPage, cpu_time) == a::VTP_CPU_TIME);
    assert!(offset_of!(VdsoTaskPage, switches_voluntary) == a::VTP_SW_VOLUNTARY);
    assert!(offset_of!(VdsoTaskPage, switches_preempted) == a::VTP_SW_PREEMPTED);
    assert!(offset_of!(VdsoTaskPage, last_ready_site) == a::VTP_LAST_READY_SITE);
    assert!(offset_of!(VdsoTaskPage, sensor_mask) == a::VTP_SENSOR_MASK);
    assert!(offset_of!(VdsoTaskPage, publishes) == a::VTP_PUBLISHES);
    assert!(offset_of!(VdsoTaskPage, last_sample) == a::VTP_LAST_SAMPLE);
    assert!(offset_of!(VdsoTaskPage, sensors) == a::VTP_SENSORS);
    assert!(core::mem::size_of::<VdsoSensorSlot>() == a::VTP_SENSOR_STRIDE);
    assert!(offset_of!(VdsoSensorSlot, data) == a::VTP_SENSOR_DATA);
    assert!(offset_of!(VdsoSensorSlot, acq_ns) == a::VTP_SENSOR_ACQ_NS);
    assert!(offset_of!(VdsoTaskPage, version) == a::VTP_VERSION);
    assert!(offset_of!(VdsoTaskPage, last_decision) == a::VTP_LAST_DECISION);
    assert!(offset_of!(VdsoTaskPage, _pad) == a::VTP_SENSOR_COUNT + 4);
    assert!(offset_of!(VdsoTaskPage, _series) == a::VTP_RUNTIME_NS);
    assert!(offset_of!(VdsoTaskPage, syscalls) == a::VTP_SYSCALLS);
    assert!(offset_of!(VdsoTaskPage, domain_label) == a::VTP_DOMAIN_LABEL);
    assert!(offset_of!(VdsoTaskPage, sensor_count) == a::VTP_SENSOR_COUNT);
    assert!(offset_of!(VdsoSensorSlot, flags) == a::VTP_SENSOR_FLAGS);
    assert!(offset_of!(VdsoSensorSlot, instance) == a::VTP_SENSOR_INSTANCE);
    assert!(offset_of!(VdsoTaskPage, user_va_top) == a::VTP_USER_VA_TOP);
    assert!(VDSO_SENSOR_SLOTS == a::VTP_SENSOR_SLOTS);
    assert!(VDSO_SENSOR_DATA_MAX == a::VTP_SENSOR_DATA_MAX);
    assert!(VDSO_TASK_MAGIC == a::VDSO_TASK_MAGIC);
    assert!(offset_of!(VdsoSensorSlot, seq) == 0);
    assert!(offset_of!(VdsoSensorSlot, len) == 4);
    assert!(offset_of!(VdsoSensorSlot, stamp) == 8);
    assert!(core::mem::size_of::<VdsoTaskPage>() == 768);
    assert!(core::mem::size_of::<VdsoTaskPage>() <= PAGE_SIZE);
};

/// One task-pool slot's page.
struct TaskPageSlot {
    /// Frame, allocated on the slot's first map and kept for the boot.
    phys: AtomicUsize,
    /// TID the frame currently belongs to; 0 = nobody. The publisher's gate.
    owner: AtomicU32,
    /// Where the owner mapped it; 0 = not mapped yet.
    va: AtomicUsize,
    /// The handle word each sensor slot was bound with, asked again before every copy. Means nothing while the slot's bit
    /// in `sensor_mask` is clear.
    bound: [AtomicUsize; VDSO_SENSOR_SLOTS],
}

const EMPTY_SLOT: TaskPageSlot = TaskPageSlot {
    phys: AtomicUsize::new(0),
    owner: AtomicU32::new(0),
    va: AtomicUsize::new(0),
    bound: [const { AtomicUsize::new(0) }; VDSO_SENSOR_SLOTS],
};

static TASK_PAGES: [TaskPageSlot; azos_limits::MAX_TASKS] =
    [EMPTY_SLOT; azos_limits::MAX_TASKS];

fn task_page(phys: usize) -> &'static VdsoTaskPage {
    page_at(phys)
}

/// What [`task_page_claim`] handed back.
pub struct TaskPageClaim {
    pub phys: usize,
    /// The owner's earlier mapping, if it made one.
    pub mapped_va: Option<usize>,
}

/// Give slot `idx`'s page to `tid` (allocating the frame on first use).
///
/// A slot whose page belongs to another TID — a task that has exited, since
/// the slot is now `tid`'s — is unpublished, zeroed and re-initialised
/// before `tid` is written as its owner, in that order: the publisher reads
/// `owner` first and writes nothing to a page whose owner is not the task it
/// found running. `None` if `idx` is out of range or no frame is free.
///
/// Called only by the owner's own syscall. The publisher on the same hart may
/// interrupt it; it then sees either the old owner (skips) or `tid`
/// with the page already initialised.
pub fn task_page_claim(idx: usize, tid: u32) -> Option<TaskPageClaim> {
    let slot = TASK_PAGES.get(idx)?;
    if tid == 0 { return None; }
    let mut phys = slot.phys.load(Ordering::Acquire);
    if phys == 0 {
        phys = pmm::alloc_page().ok()?.as_usize();
        slot.phys.store(phys, Ordering::Release);
    }
    if slot.owner.load(Ordering::Acquire) == tid {
        let va = slot.va.load(Ordering::Acquire);
        return Some(TaskPageClaim { phys, mapped_va: if va == 0 { None } else { Some(va) } });
    }
    slot.owner.store(0, Ordering::Release);
    slot.va.store(0, Ordering::Relaxed);
    // Nobody publishes into it while owner is 0.
    pmm::zero_frame(crate::addr::PhysAddr::new(phys));
    let page = task_page(phys);
    page.magic.store(VDSO_TASK_MAGIC, Ordering::Relaxed);
    page.version.store(azos_abi::vdso::VDSO_TASK_VERSION, Ordering::Relaxed);
    page.owner_tid.store(tid, Ordering::Relaxed);
    slot.owner.store(tid, Ordering::Release);
    Some(TaskPageClaim { phys, mapped_va: None })
}

/// Record where `tid` mapped slot `idx`'s page. Ignored unless `tid` owns it.
pub fn task_page_set_va(idx: usize, tid: u32, va: usize) {
    if let Some(slot) = TASK_PAGES.get(idx) {
        if slot.owner.load(Ordering::Acquire) == tid {
            slot.va.store(va, Ordering::Release);
        }
    }
}

/// Write the user ceiling of `tid`'s Domain into its page, before the owner maps it. Ignored unless `tid` owns it.
pub fn task_page_set_va_top(idx: usize, tid: u32, top: usize) {
    if let Some(slot) = TASK_PAGES.get(idx) {
        let phys = slot.phys.load(Ordering::Acquire);
        if phys != 0 && slot.owner.load(Ordering::Acquire) == tid {
            task_page(phys).user_va_top.store(top as u64, Ordering::Release);
        }
    }
}

/// Write the label of `tid`'s Domain into its page, before the owner maps it. Ignored unless `tid` owns it.
pub fn task_page_set_label(idx: usize, tid: u32, label: u64) {
    if let Some(slot) = TASK_PAGES.get(idx) {
        let phys = slot.phys.load(Ordering::Acquire);
        if phys != 0 && slot.owner.load(Ordering::Acquire) == tid {
            task_page(phys).domain_label.store(label, Ordering::Release);
        }
    }
}

/// Take back where `tid` mapped slot `idx`'s page: `(frame, address)`, or
/// `None` if `tid` does not own the page or has it mapped nowhere. The caller
/// ends that mapping: the page is the slot's, and the slot is reissued.
pub fn task_page_take_va(idx: usize, tid: u32) -> Option<(usize, usize)> {
    let slot = TASK_PAGES.get(idx)?;
    if slot.owner.load(Ordering::Acquire) != tid {
        return None;
    }
    let va = slot.va.swap(0, Ordering::AcqRel);
    (va != 0).then(|| (slot.phys.load(Ordering::Acquire), va))
}

/// Bind sensor `n` to its slot of `tid`'s page through the capability `cap`, which the caller has checked. The word goes in
/// before the bit: a tick between the two sees no bit. `false` if `tid` has no page in slot `idx` or the sensor has no slot.
pub fn task_page_bind_sensor(idx: usize, tid: u32, n: u32, cap: usize) -> bool {
    let Some(slot) = TASK_PAGES.get(idx) else { return false };
    let Some(bound) = slot.bound.get(n as usize) else { return false };
    if slot.owner.load(Ordering::Acquire) != tid { return false; }
    let phys = slot.phys.load(Ordering::Acquire);
    if phys == 0 { return false; }
    let page = task_page(phys);
    bound.store(cap, Ordering::Release);
    page.sensor_count.fetch_max(n + 1, Ordering::AcqRel);
    page.sensor_mask.fetch_or(1 << n, Ordering::AcqRel);
    true
}

/// Publish `id` as the last refusal of `tid`, slot `idx`'s owner. Nothing when
/// `tid` has no page there (the page is mapped on request).
pub fn task_page_set_last_decision(idx: usize, tid: u32, id: u64) {
    let Some(slot) = TASK_PAGES.get(idx) else { return };
    let phys = slot.phys.load(Ordering::Acquire);
    if phys != 0 && (slot.owner.load(Ordering::Acquire) == tid || cfg!(feature = "vdso-receipt-any-owner-canary")) {
        task_page(phys).last_decision.store(id, Ordering::Release);
    }
}

/// The facts the publisher copies, sampled by the caller from the scheduler.
pub struct TaskFacts {
    pub idx: usize,
    pub tid: u32,
    pub cpu_delta: u64,
    pub switches_voluntary: u64,
    pub switches_preempted: u64,
    pub syscalls: u64,
    pub ready_site: u32,
    pub now: u64,
}

/// What a tick does with a bound sensor's slot.
pub enum SlotUpdate {
    /// The payload is in the buffer: its bytes, the sample's flags and when it was acquired (vDSO-clock ns, 0 = unknown).
    Sample { len: usize, flags: u32, acq_ns: u64 },
    /// Nothing to copy this time: the slot stays as it was.
    Unchanged,
    /// The capability the bind was made with is gone: the bit and the slot are cleared.
    Revoked,
}

/// Refresh the running task's page. Called from the timer interrupt.
///
/// `sample(n, cap, buf)` answers for sensor `n`, bound with the handle word `cap`, and fills `buf` for a
/// [`SlotUpdate::Sample`].
#[inline]
pub fn task_page_publish(f: &TaskFacts, sample: &dyn Fn(u32, usize, &mut [u8; VDSO_SENSOR_DATA_MAX]) -> SlotUpdate) {
    let Some(slot) = TASK_PAGES.get(f.idx) else { return };
    if f.tid == 0 || slot.owner.load(Ordering::Acquire) != f.tid { return; }
    let phys = slot.phys.load(Ordering::Acquire);
    if phys == 0 { return; }
    let page = task_page(phys);

    let seq = page.seq.load(Ordering::Acquire);
    if seq & 1 != 0 { return; }
    if page.seq.compare_exchange(seq, seq.wrapping_add(1), Ordering::Acquire, Ordering::Relaxed).is_err() {
        return;
    }
    // The odd `seq` must be visible before any field store below, which are Relaxed: Acquire on the CAS does not order its own store.
    core::sync::atomic::fence(Ordering::Release);
    page.cpu_time.fetch_add(f.cpu_delta, Ordering::Relaxed);
    page.switches_voluntary.store(f.switches_voluntary, Ordering::Relaxed);
    page.switches_preempted.store(f.switches_preempted, Ordering::Relaxed);
    if !cfg!(feature = "vdso-syscalls-unpublished-canary") {
        page.syscalls.store(f.syscalls, Ordering::Relaxed);
    }
    page.last_ready_site.store(f.ready_site, Ordering::Relaxed);
    let mut mask = page.sensor_mask.load(Ordering::Acquire);
    while mask != 0 {
        let t = mask.trailing_zeros();
        mask &= mask - 1;
        let mut buf = [0u8; VDSO_SENSOR_DATA_MAX];
        let (Some(s), Some(cap)) = (page.sensors.get(t as usize), slot.bound.get(t as usize)) else { continue };
        match sample(t, cap.load(Ordering::Acquire), &mut buf) {
            SlotUpdate::Unchanged => {}
            SlotUpdate::Revoked => {
                page.sensor_mask.fetch_and(!(1 << t), Ordering::AcqRel);
                s.vacate();
            }
            // The sample the slot holds: a producer that stopped does not look alive. Two acquisitions never share a stamp.
            SlotUpdate::Sample { acq_ns, .. } if s.seq.load(Ordering::Relaxed) != 0 && s.acq_ns.load(Ordering::Relaxed) == acq_ns => {}
            SlotUpdate::Sample { len, flags, acq_ns } => {
                for (i, w) in s.data.iter().enumerate() {
                    let mut b = [0u8; 8];
                    b.copy_from_slice(&buf[i * 8..i * 8 + 8]);
                    w.store(u64::from_le_bytes(b), Ordering::Relaxed);
                }
                s.len.store(len.min(VDSO_SENSOR_DATA_MAX) as u32, Ordering::Relaxed);
                s.stamp.store(f.now, Ordering::Relaxed);
                s.acq_ns.store(acq_ns, Ordering::Relaxed);
                s.flags.store(flags, Ordering::Relaxed);
                s.instance.store(t, Ordering::Relaxed);
                s.seq.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    page.last_sample.store(f.now, Ordering::Relaxed);
    page.publishes.fetch_add(1, Ordering::Relaxed);
    page.seq.store(seq.wrapping_add(2), Ordering::Release);
}
