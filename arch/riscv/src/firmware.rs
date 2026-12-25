// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// SBI wrappers. Every call is an `ecall` into M-mode firmware.


#[repr(C)]
pub struct SbiRet {
    pub error: isize,
    pub value: isize,
}

pub const EXT_BASE: usize = 0x10;
pub const EXT_TIME: usize = 0x5449_4D45; // "TIME"
pub const EXT_IPI: usize = 0x0073_5049; // "sPI"
pub const EXT_RFENCE: usize = 0x5246_4E43; // "RFNC"
pub const EXT_HSM: usize = 0x0048_534D; // "HSM"
pub const EXT_SRST: usize = 0x5352_5354; // "SRST"
pub const EXT_SUSP: usize = 0x5355_5350; // "SUSP"
pub const EXT_FWFT: usize = 0x4657_4654; // "FWFT", SBI 3.0
pub const EXT_DBCN: usize = 0x4442_434E; // "DBCN", SBI 2.0
/// SBI v0.1. `a0` is the byte. Keeps every register but `a0` and `a1`.
pub const EXT_LEGACY_PUTCHAR: usize = 0x01;

pub const BASE_GET_SPEC_VERSION: usize = 0;
pub const BASE_GET_IMPL_ID: usize = 1;
pub const BASE_GET_IMPL_VERSION: usize = 2;
pub const BASE_GET_MVENDORID: usize = 4;
pub const BASE_GET_MARCHID: usize = 5;
pub const BASE_GET_MIMPID: usize = 6;
pub const BASE_PROBE_EXTENSION: usize = 3;

pub const TIME_SET_TIMER: usize = 0;

pub const IPI_SEND: usize = 0;

pub const RFENCE_I: usize = 0;
pub const RFENCE_SFENCE_VMA: usize = 1;
pub const RFENCE_SFENCE_VMA_ASID: usize = 2;

pub const HSM_HART_START: usize = 0;
pub const HSM_HART_STOP: usize = 1;
pub const HSM_HART_GET_STATUS: usize = 2;
pub const HSM_HART_SUSPEND: usize = 3;

pub const FWFT_SET: usize = 0;
pub const FWFT_GET: usize = 1;
/// Per-hart feature: a misaligned load or store of U-mode traps to S-mode instead of being emulated by the firmware. Off at hart reset.
pub const FWFT_MISALIGNED_EXC_DELEG: u32 = 0;
/// Per-hart feature: hardware update of the PTE A and D bits. Off at hart reset, kept across a non-retentive suspend.
pub const FWFT_PTE_AD_HW_UPDATING: u32 = 4;

pub const ERR_FAILED: isize = -1;
pub const ERR_NOT_SUPPORTED: isize = -2;
pub const ERR_INVALID_PARAM: isize = -3;
pub const ERR_DENIED: isize = -4;
pub const ERR_INVALID_ADDRESS: isize = -5;

// Success does not return. The hart restarts at a physical address with `a0` = hart id, `a1` = opaque, `satp` = 0, `SIE` = 0.
// No `RESUME_ENTRY` yet, so the kernel refuses.

pub const SUSP_SYSTEM_SUSPEND: usize = 0;
/// The only `sleep_type` the spec defines.
pub const SLEEP_TYPE_SUSPEND_TO_RAM: u32 = 0;

/// `major << 24 | minor`. `SUSP` and `DBCN` exist from SBI 2.0.
pub const fn spec_has_v2(spec_version: usize) -> bool {
    spec_version >= 2 << 24
}


pub const RESUME_ENTRY: Option<usize> = None;


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemSuspendMissing {
    /// No `SUSP`: SBI older than 2.0, or the probe answered 0.
    Firmware(isize),
    /// Firmware has `SUSP`; the kernel has no [`RESUME_ENTRY`].
    ResumeEntry,
}

/// Firmware first. No call means no resume address is required.
pub fn system_suspend_available(
    spec_version: usize,
    probe: impl FnOnce() -> usize,
    entry: Option<usize>,
) -> Result<(), SystemSuspendMissing> {
    if !spec_has_v2(spec_version) || probe() == 0 {
        return Err(SystemSuspendMissing::Firmware(ERR_NOT_SUPPORTED));
    }
    entry.map(|_| ()).ok_or(SystemSuspendMissing::ResumeEntry)
}


pub fn system_suspend_support() -> Result<(), SystemSuspendMissing> {
    system_suspend_available(get_spec_version(), || probe_extension(EXT_SUSP), RESUME_ENTRY)
}

/// Returns only the error. Success resumes at `resume_addr` with `opaque` in `a1`.
pub fn system_suspend(resume_addr: usize, opaque: usize) -> isize {
    call(EXT_SUSP, SUSP_SYSTEM_SUSPEND, SLEEP_TYPE_SUSPEND_TO_RAM as usize, firmware_addr(resume_addr), opaque).error
}

pub const SRST_SYSTEM_RESET: usize = 0;
pub const SRST_TYPE_SHUTDOWN: usize = 0;
pub const SRST_TYPE_COLD_REBOOT: usize = 1;


#[cfg(target_arch = "riscv64")]
#[inline(always)]
pub fn sbi_call(ext: usize, fid: usize, args: [usize; 6]) -> SbiRet {
    let error: isize;
    let value: isize;

    unsafe {
        core::arch::asm!(
            "ecall",
            inlateout("a0") args[0] as isize => error,
            inlateout("a1") args[1] as isize => value,
            in("a2") args[2],
            in("a3") args[3],
            in("a4") args[4],
            in("a5") args[5],
            in("a6") fid,
            in("a7") ext,
        );
    }

    SbiRet { error, value }
}

/// Host build: no firmware. Every call answers `NOT_SUPPORTED`.
#[cfg(not(target_arch = "riscv64"))]
#[inline(always)]
pub fn sbi_call(_ext: usize, _fid: usize, _args: [usize; 6]) -> SbiRet {
    SbiRet { error: ERR_NOT_SUPPORTED, value: 0 }
}


#[inline(always)]
fn call(ext: usize, fid: usize, a0: usize, a1: usize, a2: usize) -> SbiRet {
    sbi_call(ext, fid, [a0, a1, a2, 0, 0, 0])
}


pub fn get_spec_version() -> usize {
    let ret = call(EXT_BASE, BASE_GET_SPEC_VERSION, 0, 0, 0);
    if ret.error == 0 { ret.value as usize } else { 0 }
}


pub fn get_impl_id() -> usize {
    let ret = call(EXT_BASE, BASE_GET_IMPL_ID, 0, 0, 0);
    if ret.error == 0 { ret.value as usize } else { 0 }
}


pub fn get_impl_version() -> usize {
    let ret = call(EXT_BASE, BASE_GET_IMPL_VERSION, 0, 0, 0);
    if ret.error == 0 { ret.value as usize } else { 0 }
}


/// `mvendorid`, `marchid` and `mimpid` of this hart; `None` when the firmware does not answer (the base extension has them since SBI 0.2).
pub fn core_ids() -> Option<[usize; 3]> {
    let get = |fid| Some(call(EXT_BASE, fid, 0, 0, 0)).filter(|r| r.error == 0).map(|r| r.value as usize);
    Some([get(BASE_GET_MVENDORID)?, get(BASE_GET_MARCHID)?, get(BASE_GET_MIMPID)?])
}


pub fn probe_extension(ext_id: usize) -> usize {
    let ret = call(EXT_BASE, BASE_PROBE_EXTENSION, ext_id, 0, 0);
    if ret.error == 0 { ret.value as usize } else { 0 }
}


/// This hart's `feature`, unlocked. 0, or the firmware's error with the feature unchanged. Firmware without FWFT answers `ERR_NOT_SUPPORTED`.
pub fn fwft_set(feature: u32, value: usize) -> isize {
    call(EXT_FWFT, FWFT_SET, feature as usize, value, 0).error
}

pub fn fwft_get(feature: u32) -> Result<usize, isize> {
    let ret = call(EXT_FWFT, FWFT_GET, feature as usize, 0, 0);
    if ret.error == 0 { Ok(ret.value as usize) } else { Err(ret.error) }
}

pub const DBCN_WRITE_BYTE: usize = 2;

/// `DBCN` exists from SBI 2.0.
pub fn debug_console_available() -> bool {
    spec_has_v2(get_spec_version()) && probe_extension(EXT_DBCN) != 0
}

/// One byte to the firmware's console. By value: the calls that take a buffer give the firmware a physical address to read.
pub fn debug_console_byte(b: u8) {
    call(EXT_DBCN, DBCN_WRITE_BYTE, b as usize, 0, 0);
}

pub fn ask_misaligned_delegation() -> isize {
    fwft_set(FWFT_MISALIGNED_EXC_DELEG, 1)
}

pub fn ask_pte_ad_update() -> isize {
    fwft_set(FWFT_PTE_AD_HW_UPDATING, 1)
}


#[inline(always)]
pub fn set_timer(stime_value: u64) {
    call(EXT_TIME, TIME_SET_TIMER, stime_value as usize, 0, 0);
}

/// SBI takes `mhartid`. `ERR_INVALID_PARAM` if the CPU is unmapped. Not asked where the IMSIC sends IPIs.
pub fn send_ipi(cpu: usize) -> isize {
    #[cfg(target_arch = "riscv64")]
    if crate::ipi::on() {
        crate::ipi::wake(cpu);
        return 0;
    }
    #[cfg(target_arch = "riscv64")]
    crate::ipi::FIRMWARE_CALLS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    match azos_percpu::hw_id(cpu) {
        Some(hart) => call(EXT_IPI, IPI_SEND, 1, hart, 0).error,
        None => ERR_INVALID_PARAM,
    }
}

/// Base `usize::MAX` is every hart. Mask and base are hardware ids.
pub fn remote_fence_i(hart_mask: usize, hart_mask_base: usize) -> isize {
    #[cfg(target_arch = "riscv64")]
    crate::ipi::FIRMWARE_CALLS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    call(EXT_RFENCE, RFENCE_I, hart_mask, hart_mask_base, 0).error
}


pub fn remote_sfence_vma(
    hart_mask: usize,
    hart_mask_base: usize,
    start_addr: usize,
    size: usize,
) -> isize {
    #[cfg(target_arch = "riscv64")]
    crate::ipi::FIRMWARE_CALLS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    sbi_call(EXT_RFENCE, RFENCE_SFENCE_VMA,
        [hart_mask, hart_mask_base, start_addr, size, 0, 0]).error
}

/// Waits. Range is `[start_addr, start_addr + size)` tagged `asid`.
pub fn remote_sfence_vma_asid(
    hart_mask: usize,
    hart_mask_base: usize,
    start_addr: usize,
    size: usize,
    asid: usize,
) -> isize {
    #[cfg(target_arch = "riscv64")]
    crate::ipi::FIRMWARE_CALLS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    sbi_call(EXT_RFENCE, RFENCE_SFENCE_VMA_ASID,
        [hart_mask, hart_mask_base, start_addr, size, asid, 0]).error
}

/// One SBI call per hardware-id window. First error, or 0.
pub fn remote_sfence_vma_cpus(cpus: &azos_percpu::CpuMask, start_addr: usize, size: usize) -> isize {
    let mut rc = 0;
    azos_percpu::for_each_hw_group(cpus, |mask, base| {
        let e = remote_sfence_vma(mask, base, start_addr, size);
        if rc == 0 {
            rc = e;
        }
    });
    rc
}


pub fn remote_sfence_vma_asid_cpus(cpus: &azos_percpu::CpuMask, start_addr: usize, size: usize, asid: usize) -> isize {
    let mut rc = 0;
    azos_percpu::for_each_hw_group(cpus, |mask, base| {
        let e = remote_sfence_vma_asid(mask, base, start_addr, size, asid);
        if rc == 0 {
            rc = e;
        }
    });
    rc
}

/// SBI takes a physical address. A slid image does not run at its physical address.
#[inline]
fn firmware_addr(va: usize) -> usize {
    crate::mmu::kaslr::phys_of(va as u64) as usize
}

/// `opaque` is `a1`, the logical id the entry stores in `tp`. `ERR_INVALID_PARAM` if unmapped.
pub fn hart_start(cpu: usize, start_addr: usize, opaque: usize) -> isize {
    match azos_percpu::hw_id(cpu) {
        Some(hart) => call(EXT_HSM, HSM_HART_START, hart, firmware_addr(start_addr), opaque).error,
        None => ERR_INVALID_PARAM,
    }
}


pub fn hart_stop() -> isize {
    call(EXT_HSM, HSM_HART_STOP, 0, 0, 0).error
}


pub fn hart_get_status(cpu: usize) -> isize {
    let Some(hart) = azos_percpu::hw_id(cpu) else { return ERR_INVALID_PARAM };
    let ret = call(EXT_HSM, HSM_HART_GET_STATUS, hart, 0, 0);
    if ret.error == 0 { ret.value } else { ret.error }
}

// `hart_stop` returns only on error. [`stop_current`] saves context first,
// so a later `hart_start` at the secondary entry resumes instead of rebooting.

/// `hart_get_status` values.
pub const HSM_STATE_STARTED: isize = 0;
pub const HSM_STATE_STOPPED: isize = 1;

/// HSM is present (SBI 0.2 on).
pub fn hart_stop_available() -> bool {
    probe_extension(EXT_HSM) != 0
}

/// Firmware says this hart is stopped.
pub fn hart_is_stopped(cpu: usize) -> bool {
    hart_get_status(cpu) == HSM_STATE_STOPPED
}

/// `hart_stop`. Returns only when the stop was refused.
extern "C" fn finish_hart_stop(_arg: usize) -> isize {
    hart_stop()
}

/// Returns [`RESUMED`] when a later `hart_start` brings it back, or the firmware's error if it never stopped.
///
/// # Safety
/// Interrupts masked. Other harts no longer need this hart's queues or timers.
pub unsafe fn stop_current() -> isize {
    // SAFETY: the caller's contract.
    unsafe { save_and_run(hart_now(), finish_hart_stop, 0) }
}

// Retentive `hart_suspend` (bit 31 clear) returns like `wfi`. Non-retentive (bit 31 set) resumes with only `a0`/`a1` and `satp` = 0, through the secondary entry.
// Until [`set_resume`], a non-retentive state is skipped for the deepest retentive one, else `wfi`. `local-timer-stop` is never entered: nothing else wakes the hart.

/// Depths the ladder keeps (`azos_dtb::DT_ENERGY_CPU_IDLE`).
pub const IDLE_DEPTHS: usize = 4;

/// `hart_suspend` exists from SBI 0.3 (`major << 24 | minor`).
pub const fn spec_has_hart_suspend(spec_version: usize) -> bool {
    spec_version >= 3
}

/// SBI is new enough and has HSM.
pub fn hart_suspend_available() -> bool {
    spec_has_hart_suspend(get_spec_version()) && probe_extension(EXT_HSM) != 0
}

/// Bit 31 of `suspend_type`: set means non-retentive.
pub const SUSPEND_NON_RETENTIVE: u32 = 1 << 31;

/// Bit 31 clear. 0 is the default; `0x1000_0000..=0x7fff_ffff` are platform-specific.
pub const fn suspend_is_retentive(suspend_type: u32) -> bool {
    suspend_type & SUSPEND_NON_RETENTIVE == 0
}

/// Retentive `hart_suspend`: 0 once woken. A non-retentive type is
/// `ERR_INVALID_PARAM` and is not called: it would resume with no context.
pub fn hart_suspend_retentive(suspend_type: u32) -> isize {
    if !suspend_is_retentive(suspend_type) {
        return ERR_INVALID_PARAM;
    }
    call(EXT_HSM, HSM_HART_SUSPEND, suspend_type as usize, 0, 0).error
}

/// One `cpu-idle-states` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuspendState {
    /// `riscv,sbi-suspend-param`, if the node has one.
    pub param: Option<u32>,
    /// `local-timer-stop`: the hart's timer stops, and nothing else re-arms it.
    pub local_timer_stop: bool,
}

impl SuspendState {
    /// Retentive type with a live local timer, or `None`.
    pub const fn enterable(&self) -> Option<u32> {
        match self.param {
            Some(p) if suspend_is_retentive(p) && !self.local_timer_stop => Some(p),
            _ => None,
        }
    }
}

impl SuspendState {
    /// Non-retentive type that does not stop the timer.
    pub const fn enterable_with_resume(&self) -> Option<u32> {
        match self.param {
            Some(p) if !suspend_is_retentive(p) && !self.local_timer_stop => Some(p),
            _ => None,
        }
    }
}

/// What one `hart_suspend` result means for the next idle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuspendOutcome {
    /// Slept, then woken.
    Slept,
    /// Did not sleep (`DENIED`, `FAILED`): `wfi` now, try again later.
    Transient,
    /// Missing or refused for good: `wfi` now, never ask again.
    Unusable,
}

/// Classify a `hart_suspend` error.
pub const fn classify_suspend(error: isize) -> SuspendOutcome {
    match error {
        0 => SuspendOutcome::Slept,
        ERR_NOT_SUPPORTED | ERR_INVALID_PARAM => SuspendOutcome::Unusable,
        _ => SuspendOutcome::Transient,
    }
}

/// Which depths this hart can enter. Boot writes it; a permanent refusal clears a depth.
pub struct IdleLadder {
    param: [core::sync::atomic::AtomicU32; IDLE_DEPTHS],
    /// Bit `d - 1`: depth `d` is retentive. Separate from `param` because 0 is valid.
    live: core::sync::atomic::AtomicU8,
    /// Bit `d - 1`: depth `d` is non-retentive, enterable after [`set_resume`].
    deep: core::sync::atomic::AtomicU8,
}

impl IdleLadder {
    /// Every depth is `wfi`.
    pub const EMPTY: Self = Self {
        param: [const { core::sync::atomic::AtomicU32::new(0) }; IDLE_DEPTHS],
        live: core::sync::atomic::AtomicU8::new(0),
        deep: core::sync::atomic::AtomicU8::new(0),
    };

    /// Depth 1 is `states[0]`; depth 0 is `wfi` and is not listed.
    /// Returns depths enterable without a resume entry (bit `d - 1`).
    pub fn install(&self, states: &[SuspendState]) -> u8 {
        use core::sync::atomic::Ordering::{Relaxed, Release};
        let (mut live, mut deep) = (0u8, 0u8);
        for (i, s) in states.iter().take(IDLE_DEPTHS).enumerate() {
            if let Some(p) = s.enterable() {
                self.param[i].store(p, Relaxed);
                live |= 1 << i;
            } else if let Some(p) = s.enterable_with_resume() {
                self.param[i].store(p, Relaxed);
                deep |= 1 << i;
            }
        }
        self.deep.store(deep, Release);
        self.live.store(live, Release);
        live
    }

    /// This depth, else the deepest enterable one below it, else `wfi`.
    pub fn entry(&self, depth: u8) -> Option<u32> {
        self.entry_kind(depth).map(|(p, _)| p)
    }

    /// [`entry`](Self::entry), and whether it is non-retentive.
    fn entry_kind(&self, depth: u8) -> Option<(u32, bool)> {
        use core::sync::atomic::Ordering::{Acquire, Relaxed};
        let top = (depth as usize).min(IDLE_DEPTHS);
        let deep = self.deep.load(Acquire);
        let live = self.live.load(Acquire);
        let usable = live | if resume_entry().is_some() { deep } else { 0 };
        (0..top).rev().find(|&i| usable & (1 << i) != 0).map(|i| (self.param[i].load(Relaxed), deep & (1 << i) != 0))
    }

    /// Non-retentive depths (bit `d - 1`), resume entry or not. Context is
    /// lost, so a CPU with real-time state is never put in one.
    pub fn powerdown_mask(&self) -> u8 {
        self.deep.load(core::sync::atomic::Ordering::Acquire)
    }

    /// Drop every depth that uses `suspend_type`.
    pub fn retire(&self, suspend_type: u32) {
        use core::sync::atomic::Ordering::{AcqRel, Relaxed};
        for i in 0..IDLE_DEPTHS {
            if (self.live.load(Relaxed) | self.deep.load(Relaxed)) & (1 << i) != 0
                && self.param[i].load(Relaxed) == suspend_type
            {
                self.live.fetch_and(!(1 << i), AcqRel);
                self.deep.fetch_and(!(1 << i), AcqRel);
            }
        }
    }

    /// Enter `depth`. `true` if the hart slept. `false`: the caller still waits.
    pub fn enter(&self, depth: u8, suspend: impl FnOnce(u32) -> isize) -> bool {
        let Some((p, deep)) = self.entry_kind(depth) else { return false };
        let code = if deep { hart_suspend_nonretentive(p) } else { suspend(p) };
        match classify_suspend(code) {
            SuspendOutcome::Slept => true,
            SuspendOutcome::Transient => false,
            SuspendOutcome::Unusable => {
                self.retire(p);
                false
            }
        }
    }
}

// A hart that loses its context saves a slot and restarts at `_secondary_start`. [`resume_area`] returns the slot, or null so the hart continues into `secondary_main`.
// Restore publishes `satp` before the `csrw` (same order as a switch) and returns [`RESUMED`]. The hook redoes the controller and the timer. `FS` stays Off for native tasks. A Linux task's file is the context switch's.

/// Return of `azos_cpu_save_run` on the resume path. No SBI error equals it.
pub const RESUMED: isize = isize::MAX;

/// Callee-saved registers, `gp`, `tp`, and the trap/translation CSRs.
/// Field order is what `azos_cpu_save_run` stores; the asm takes offsets from here.
#[repr(C, align(16))]
pub struct SaveArea {
    /// Set while the context is saved and not yet taken. The entry restores only then.
    pub pending: core::sync::atomic::AtomicU64,
    pub ra: u64,
    pub sp: u64,
    pub gp: u64,
    /// Logical CPU id (`tp`).
    pub tp: u64,
    pub s: [u64; 12],
    pub satp: u64,
    pub stvec: u64,
    pub sscratch: u64,
    pub sstatus: u64,
}

impl SaveArea {
    pub const EMPTY: SaveArea = SaveArea {
        pending: core::sync::atomic::AtomicU64::new(0),
        ra: 0, sp: 0, gp: 0, tp: 0, s: [0; 12], satp: 0, stvec: 0, sscratch: 0, sstatus: 0,
    };
}

/// Resume entry, hook, and slots. Set once at boot.
static RESUME_ADDR: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
azos_common::ro_hook! {
    static RESUME_HOOK: fn(usize);
}
static SAVE_SLOTS: core::sync::atomic::AtomicPtr<SaveArea> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
static SAVE_COUNT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// `entry` is the secondary entry (`hart_suspend`'s resume address). `hook` redoes the controller and timer. `slots` is one [`SaveArea`] per hart.
///
/// # Safety
/// `slots` stays valid for `count` areas, and nothing else uses them.
pub unsafe fn set_resume(entry: usize, hook: fn(usize), slots: *mut SaveArea, count: usize) {
    use core::sync::atomic::Ordering::Release;
    SAVE_SLOTS.store(slots, Release);
    SAVE_COUNT.store(count, Release);
    RESUME_HOOK.set(hook);
    RESUME_ADDR.store(entry, Release);
}

/// The resume entry, if set.
pub fn resume_entry() -> Option<usize> {
    match RESUME_ADDR.load(core::sync::atomic::Ordering::Acquire) {
        0 => None,
        e => Some(e),
    }
}

/// This hart's slot, if one was given.
fn slot(hart: usize) -> Option<*mut SaveArea> {
    use core::sync::atomic::Ordering::Acquire;
    if hart < SAVE_COUNT.load(Acquire) {
        // SAFETY: `set_resume`'s contract: `count` areas from `slots`.
        Some(unsafe { SAVE_SLOTS.load(Acquire).add(hart) })
    } else {
        None
    }
}

/// Slot to restore, taken once (`pending` cleared), or null.
/// Called from the secondary entry before any other kernel code of this hart.
pub fn resume_area(hart: usize) -> *mut SaveArea {
    match slot(hart) {
        // SAFETY: `slot` returned a valid area.
        Some(a) if unsafe { &(*a).pending }.swap(0, core::sync::atomic::Ordering::AcqRel) != 0 => a,
        _ => core::ptr::null_mut(),
    }
}

/// The finisher returns only on failure. A later start at the secondary entry restores the context and returns [`RESUMED`].
///
/// # Safety
/// `hart` is the caller. This masks interrupts and restores them. A resume entry is set.
unsafe fn save_and_run(hart: usize, finisher: extern "C" fn(usize) -> isize, arg: usize) -> isize {
    use core::sync::atomic::Ordering::{Release, Relaxed};
    let Some(area) = slot(hart) else { return ERR_INVALID_PARAM };
    let irq = irq_mask();
    // SAFETY: `slot` returned this hart's own area.
    unsafe { &(*area).pending }.store(1, Release);
    // SAFETY: `area` is this hart's own slot; the asm stores into it only.
    let r = unsafe { azos_cpu_save_run(area, finisher, arg) };
    // SAFETY: as above.
    unsafe { &(*area).pending }.store(0, Relaxed);
    if r == RESUMED {
        run_resume_hook(hart);
    }
    irq_restore(irq);
    r
}

fn run_resume_hook(hart: usize) {
    if let Some(f) = RESUME_HOOK.get() {
        f(hart);
    }
}

#[cfg(target_arch = "riscv64")]
unsafe extern "C" {
    fn azos_cpu_save_run(area: *mut SaveArea, finisher: extern "C" fn(usize) -> isize, arg: usize) -> isize;
}

/// Host: no hart to save. Answers `NOT_SUPPORTED`.
#[cfg(not(target_arch = "riscv64"))]
unsafe fn azos_cpu_save_run(_: *mut SaveArea, _: extern "C" fn(usize) -> isize, _: usize) -> isize {
    ERR_NOT_SUPPORTED
}

/// Calling hart (`tp`); 0 on the host.
#[inline]
fn hart_now() -> usize {
    #[cfg(target_arch = "riscv64")]
    {
        crate::cpu::hart_id()
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        0
    }
}

/// Clear `sstatus.SIE`. Returns the old bit.
#[inline]
fn irq_mask() -> usize {
    #[cfg(target_arch = "riscv64")]
    {
        let old: usize;
        // SAFETY: clears sstatus.SIE only.
        unsafe { core::arch::asm!("csrrci {}, sstatus, 2", out(reg) old, options(nostack)) };
        old & 2
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        0
    }
}

#[inline]
fn irq_restore(old: usize) {
    #[cfg(target_arch = "riscv64")]
    // SAFETY: sets sstatus.SIE back to what `irq_mask` found.
    unsafe {
        core::arch::asm!("csrs sstatus, {}", in(reg) old, options(nostack));
    }
    #[cfg(not(target_arch = "riscv64"))]
    let _ = old;
}

/// Non-retentive `hart_suspend`: resume address is the secondary entry,
/// opaque is the hart id. Returns only when refused.
extern "C" fn finish_hart_suspend(suspend_type: usize) -> isize {
    let entry = firmware_addr(resume_entry().unwrap_or(0));
    call(EXT_HSM, HSM_HART_SUSPEND, suspend_type, entry, hart_now()).error
}

/// Non-retentive suspend. Returns 0 once restored, or the SBI error.
/// Retentive is `ERR_INVALID_PARAM`; no resume entry is `ERR_NOT_SUPPORTED`.
pub fn hart_suspend_nonretentive(suspend_type: u32) -> isize {
    if suspend_is_retentive(suspend_type) {
        return ERR_INVALID_PARAM;
    }
    if resume_entry().is_none() {
        return ERR_NOT_SUPPORTED;
    }
    // SAFETY: `save_and_run` masks interrupts; this is the calling hart;
    // the resume entry is set.
    match unsafe { save_and_run(hart_now(), finish_hart_suspend, suspend_type as usize) } {
        RESUMED => 0,
        err => err,
    }
}

/// Shutdown or reboot. The call should not return.
pub fn system_reset(reset_type: usize, reset_reason: usize) -> isize {
    call(EXT_SRST, SRST_SYSTEM_RESET, reset_type, reset_reason, 0).error
}

/// Shutdown. Parks if the firmware returns.
#[cfg(target_arch = "riscv64")]
pub fn shutdown() -> ! {
    system_reset(SRST_TYPE_SHUTDOWN, 0);
    azos_arch_api::power_refused::power_off_refused();
    loop { crate::cpu::wfi(); }
}

/// Cold reboot. Parks if the firmware returns.
#[cfg(target_arch = "riscv64")]
pub fn reboot() -> ! {
    system_reset(SRST_TYPE_COLD_REBOOT, 0);
    loop { crate::cpu::wfi(); }
}
