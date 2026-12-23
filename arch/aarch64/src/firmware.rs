// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PSCI (`ARM DEN 0022D.b` Table 5-1) and Arm semihosting. Default conduit is HVC.

/// 64-bit FIDs are the 32-bit ones plus `0x40000000`.
pub const PSCI_VERSION:        u32 = 0x84000000;
pub const PSCI_CPU_SUSPEND_64: u32 = 0xC4000001;
pub const PSCI_CPU_OFF:        u32 = 0x84000002;
pub const PSCI_CPU_ON_64:      u32 = 0xC4000003;
pub const PSCI_SYSTEM_SUSPEND_64: u32 = 0xC400000E;
pub const PSCI_SYSTEM_OFF:     u32 = 0x84000008;
pub const PSCI_SYSTEM_RESET:   u32 = 0x84000009;
pub const PSCI_FEATURES:       u32 = 0x8400000A;
pub const PSCI_AFFINITY_INFO_64: u32 = 0xC4000004;


pub const PSCI_OK:                    i32 = 0;
pub const PSCI_NOT_SUPPORTED:         i32 = -1;
pub const PSCI_INVALID_PARAMS:        i32 = -2;
pub const PSCI_DENIED:                i32 = -3;
pub const PSCI_ALREADY_ON:            i32 = -4;
pub const PSCI_ON_PENDING:            i32 = -5;
pub const PSCI_INTERNAL_FAILURE:      i32 = -6;
pub const PSCI_NOT_PRESENT:           i32 = -7;
pub const PSCI_DISABLED:              i32 = -8;
pub const PSCI_INVALID_ADDRESS:       i32 = -9;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Conduit {
    /// EL2 answers. Right when there is no EL3 firmware.
    Hvc,
    /// EL3 answers.
    Smc,
    /// No `/psci` node. An `SMC` with no monitor, or an `HVC` into an EL2 with no vectors, hangs the core. Calls return `PSCI_NOT_SUPPORTED` instead.
    None,
}

static CONDUIT: core::sync::atomic::AtomicU8 =
    core::sync::atomic::AtomicU8::new(0);

const CONDUIT_HVC: u8 = 0;
const CONDUIT_SMC: u8 = 1;
const CONDUIT_NONE: u8 = 2;


pub fn set_conduit(c: Conduit) {
    let v = match c {
        Conduit::Hvc => CONDUIT_HVC,
        Conduit::Smc => CONDUIT_SMC,
        Conduit::None => CONDUIT_NONE,
    };
    CONDUIT.store(v, core::sync::atomic::Ordering::Release);
}


pub fn conduit() -> Conduit {
    match CONDUIT.load(core::sync::atomic::Ordering::Acquire) {
        CONDUIT_SMC => Conduit::Smc,
        CONDUIT_NONE => Conduit::None,
        _ => Conduit::Hvc,
    }
}

/// X4-X17 are clobbered. SMCCC v1.0 does not preserve them, and the call is inlined into live registers.
#[cfg(target_arch = "aarch64")]
#[inline]
pub(crate) fn psci_call(fn_id: u32, arg0: u64, arg1: u64, arg2: u64) -> i64 {
    let mut x0: u64 = fn_id as u64;
    match conduit() {
        Conduit::Hvc => unsafe {
            core::arch::asm!(
                "hvc #0",
                inout("x0") x0,
                in("x1") arg0,
                in("x2") arg1,
                in("x3") arg2,
                lateout("x4") _,
                lateout("x5") _,
                lateout("x6") _,
                lateout("x7") _,
                lateout("x8") _,
                lateout("x9") _,
                lateout("x10") _,
                lateout("x11") _,
                lateout("x12") _,
                lateout("x13") _,
                lateout("x14") _,
                lateout("x15") _,
                lateout("x16") _,
                lateout("x17") _,
                options(nostack, preserves_flags),
            );
        },
        Conduit::Smc => unsafe {
            core::arch::asm!(
                "smc #0",
                inout("x0") x0,
                in("x1") arg0,
                in("x2") arg1,
                in("x3") arg2,
                lateout("x4") _,
                lateout("x5") _,
                lateout("x6") _,
                lateout("x7") _,
                lateout("x8") _,
                lateout("x9") _,
                lateout("x10") _,
                lateout("x11") _,
                lateout("x12") _,
                lateout("x13") _,
                lateout("x14") _,
                lateout("x15") _,
                lateout("x16") _,
                lateout("x17") _,
                options(nostack, preserves_flags),
            );
        },
        Conduit::None => return PSCI_NOT_SUPPORTED as i64,
    }
    x0 as i64
}

/// `context_id` lands in the new CPU's X0.
#[cfg(target_arch = "aarch64")]
pub fn cpu_on(target_cpu: u64, entry_point_phys: u64, context_id: u64) -> i32 {
    psci_call(PSCI_CPU_ON_64, target_cpu, entry_point_phys, context_id) as i32
}

// Power-down resumes at the entry point with the MMU off. Until `set_resume`, that state is treated as absent.
// `local-timer-stop` stays absent: the PE timer stops and nothing else wakes it for its own deadline.

pub const IDLE_DEPTHS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerStateFormat {
    /// StateID bits 15:0, StateType bit 16, PowerLevel bits 25:24.
    Original,
    /// StateID bits 27:0, StateType bit 30 (`PSCI_FEATURES` bit 1).
    Extended,
}

impl PowerStateFormat {
    /// 1 = power-down. The context is lost.
    pub const fn type_bit(self) -> u32 {
        match self {
            Self::Original => 1 << 16,
            Self::Extended => 1 << 30,
        }
    }
}


pub const fn power_state_loses_context(power_state: u32, format: PowerStateFormat) -> bool {
    power_state & format.type_bit() != 0
}

/// `version` is `major << 16 | minor`, negative when the call is missing. PSCI 0.2 has the original format. `PSCI_FEATURES` exists from 1.0.
pub fn suspend_format(version: i32, features: impl FnOnce() -> i32) -> Option<PowerStateFormat> {
    match version {
        v if v < 0 => None,
        v if v >> 16 == 0 => (v >= 2).then_some(PowerStateFormat::Original),
        _ => match features() {
            f if f < 0 => None,
            f if f & 2 != 0 => Some(PowerStateFormat::Extended),
            _ => Some(PowerStateFormat::Original),
        },
    }
}

/// Negative when `fn_id` is not implemented.
#[cfg(target_arch = "aarch64")]
pub fn features(fn_id: u32) -> i32 {
    psci_call(PSCI_FEATURES, fn_id as u64, 0, 0) as i32
}


#[cfg(target_arch = "aarch64")]
pub fn probe_suspend_format() -> Option<PowerStateFormat> {
    let version = psci_call(PSCI_VERSION, 0, 0, 0) as i32;
    suspend_format(version, || features(PSCI_CPU_SUSPEND_64))
}

/// 0 once the PE has been woken. The caller already checked the format. Nothing here can tell it.
#[cfg(target_arch = "aarch64")]
pub fn cpu_suspend_standby(power_state: u32) -> i32 {
    psci_call(PSCI_CPU_SUSPEND_64, power_state as u64, 0, 0) as i32
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuspendState {
    /// `arm,psci-suspend-param`. `None` when the node has none.
    pub param: Option<u32>,
    /// The PE timer stops, and nothing else re-arms it.
    pub local_timer_stop: bool,
}

impl SuspendState {
    /// `None` for a missing parameter, a stopped local timer, or a power-down.
    pub const fn enterable(&self, format: PowerStateFormat) -> Option<u32> {
        match self.param {
            Some(p) if !power_state_loses_context(p, format) && !self.local_timer_stop => Some(p),
            _ => None,
        }
    }
}

impl SuspendState {
    /// The `power_state` of a state that is entered only through the resume
    /// entry: a power-down one that does not stop the timer.
    pub const fn enterable_with_resume(&self, format: PowerStateFormat) -> Option<u32> {
        match self.param {
            Some(p) if power_state_loses_context(p, format) && !self.local_timer_stop => Some(p),
            _ => None,
        }
    }
}

/// What one `CPU_SUSPEND` return code means for the next idle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuspendOutcome {
    /// The PE slept and was woken.
    Slept,
    /// The call did not sleep, but may work next time (`DENIED`, an internal
    /// failure): wait with `wfi` now.
    Transient,
    /// The firmware does not implement the call or refuses this state for
    /// good: wait with `wfi` now and never ask for it again.
    Unusable,
}

/// Classify a `CPU_SUSPEND` return code.
pub const fn classify_suspend(code: i32) -> SuspendOutcome {
    match code {
        PSCI_OK => SuspendOutcome::Slept,
        PSCI_NOT_SUPPORTED | PSCI_INVALID_PARAMS => SuspendOutcome::Unusable,
        _ => SuspendOutcome::Transient,
    }
}

/// Written at boot and retired by the CPU that the firmware refused. Read on every idle entry.
pub struct IdleLadder {
    param: [core::sync::atomic::AtomicU32; IDLE_DEPTHS],
    /// Bit `d - 1`: depth `d` is enterable standby. Separate from `param` because 0 is a valid `power_state`.
    live: core::sync::atomic::AtomicU8,
    /// Bit `d - 1`: power-down, enterable once a resume entry exists.
    deep: core::sync::atomic::AtomicU8,
}

impl IdleLadder {

    pub const EMPTY: Self = Self {
        param: [const { core::sync::atomic::AtomicU32::new(0) }; IDLE_DEPTHS],
        live: core::sync::atomic::AtomicU8::new(0),
        deep: core::sync::atomic::AtomicU8::new(0),
    };

    /// Depth 0 is `wfi` and is not listed. The mask is depths enterable without a resume entry.
    pub fn install(&self, states: &[SuspendState], format: PowerStateFormat) -> u8 {
        use core::sync::atomic::Ordering::{Relaxed, Release};
        let (mut live, mut deep) = (0u8, 0u8);
        for (i, s) in states.iter().take(IDLE_DEPTHS).enumerate() {
            if let Some(p) = s.enterable(format) {
                self.param[i].store(p, Relaxed);
                live |= 1 << i;
            } else if let Some(p) = s.enterable_with_resume(format) {
                self.param[i].store(p, Relaxed);
                deep |= 1 << i;
            }
        }
        self.deep.store(deep, Release);
        self.live.store(live, Release);
        live
    }

    /// Its own state, else the deepest enterable one below it. `None` means `wfi`.
    pub fn entry(&self, depth: u8) -> Option<u32> {
        self.entry_kind(depth).map(|(p, _)| p)
    }


    fn entry_kind(&self, depth: u8) -> Option<(u32, bool)> {
        use core::sync::atomic::Ordering::{Acquire, Relaxed};
        let top = (depth as usize).min(IDLE_DEPTHS);
        let deep = self.deep.load(Acquire);
        let live = self.live.load(Acquire);
        let usable = live | if resume_entry().is_some() { deep } else { 0 };
        (0..top).rev().find(|&i| usable & (1 << i) != 0).map(|i| (self.param[i].load(Relaxed), deep & (1 << i) != 0))
    }

    /// Bit `d - 1`, whether or not the resume entry is set. Context is lost, so a CPU with real-time state is never put in one.
    pub fn powerdown_mask(&self) -> u8 {
        self.deep.load(core::sync::atomic::Ordering::Acquire)
    }


    pub fn retire(&self, power_state: u32) {
        use core::sync::atomic::Ordering::{AcqRel, Relaxed};
        for i in 0..IDLE_DEPTHS {
            if (self.live.load(Relaxed) | self.deep.load(Relaxed)) & (1 << i) != 0
                && self.param[i].load(Relaxed) == power_state
            {
                self.live.fetch_and(!(1 << i), AcqRel);
                self.deep.fetch_and(!(1 << i), AcqRel);
            }
        }
    }

    /// `true` when the CPU slept and was woken. `false` when the caller still has to wait.
    pub fn enter(&self, depth: u8, suspend: impl FnOnce(u32) -> i32) -> bool {
        let Some((p, deep)) = self.entry_kind(depth) else { return false };
        let code = if deep { cpu_suspend_powerdown(p) } else { suspend(p) };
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

// `CPU_OFF` returns only on error. `stop_current` saves context first, so `CPU_ON` resumes it.

pub const AFFINITY_ON: i32 = 0;
pub const AFFINITY_OFF: i32 = 1;

/// PSCI 0.2 or later. `version` is negative when the call is missing.
pub const fn psci_has_cpu_off(version: i32) -> bool {
    version >= 2
}


#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn cpu_stop_available() -> bool {
    psci_has_cpu_off(psci_call(PSCI_VERSION, 0, 0, 0) as i32)
}

/// 2 means a start is pending. Negative is a `PSCI_*` code. `target_cpu` is the packed MPIDR affinity.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn affinity_info(target_cpu: u64) -> i32 {
    psci_call(PSCI_AFFINITY_INFO_64, target_cpu, 0, 0) as i32
}


#[cfg(all(target_arch = "aarch64", target_os = "none"))]
extern "C" fn finish_cpu_off(_arg: usize) -> isize {
    psci_call(PSCI_CPU_OFF, 0, 0, 0) as isize
}

/// [`RESUMED`] once `CPU_ON` brings it back. A PSCI code when the stop was refused.
///
/// # Safety
/// Interrupts masked, and nothing of this PE's may still be needed by the
/// others: its queues drained, its timers moved (`azos_sched::smp`).
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub unsafe fn stop_current() -> isize {
    // SAFETY: the caller's contract.
    unsafe { save_and_run(hart_now(), finish_cpu_off, 0) }
}

// The save cleans the slot to the point of coherency: power-down drops the PE's caches.
// Not saved, so the resume hook redoes them: the per-PE interrupt controller and the timer. FP is idle and EL1 is soft-float.

/// No PSCI or SBI error equals this. The resume path returns it.
pub const RESUMED: isize = isize::MAX;

/// Field order matches `azos_cpu_save_run`. The asm takes offsets from here.
#[repr(C, align(16))]
pub struct SaveArea {
    /// 1 until the resume entry takes the slot, or the save's own call returns.
    pub pending: core::sync::atomic::AtomicU64,

    pub x: [u64; 11],
    pub lr: u64,
    pub sp: u64,
    pub sp_el0: u64,
    pub ttbr0: u64,
    pub tpidr_el0: u64,
    pub tpidrro_el0: u64,
    pub contextidr: u64,
}

impl SaveArea {
    pub const EMPTY: SaveArea = SaveArea {
        pending: core::sync::atomic::AtomicU64::new(0),
        x: [0; 11], lr: 0, sp: 0, sp_el0: 0, ttbr0: 0, tpidr_el0: 0, tpidrro_el0: 0, contextidr: 0,
    };
}


#[cfg(all(target_arch = "aarch64", target_os = "none"))]
static SAVE_SLOTS: core::sync::atomic::AtomicPtr<SaveArea> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
static SAVE_COUNT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static RESUME_ADDR: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
azos_common::ro_hook! {
    static RESUME_HOOK: fn(usize);
}
azos_common::ro_hook! {
    static RESUME_PREPARE: fn(usize);
}

/// `entry_phys` is physical. The PE starts with the MMU off. `prepare` cleans the boot stack the entry uses both ways.
///
/// # Safety
/// `slots` is valid for reads and writes of `count` areas for the life of the
/// kernel, and nothing else uses them.
pub unsafe fn set_resume(entry_phys: u64, hook: fn(usize), prepare: fn(usize), slots: *mut SaveArea, count: usize) {
    use core::sync::atomic::Ordering::Release;
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        SAVE_SLOTS.store(slots, Release);
        SAVE_COUNT.store(count, Release);
    }
    // Host build: no PE to save.
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    let _ = (slots, count);
    RESUME_HOOK.set(hook);
    RESUME_PREPARE.set(prepare);
    RESUME_ADDR.store(entry_phys, Release);
}


pub fn resume_entry() -> Option<u64> {
    match RESUME_ADDR.load(core::sync::atomic::Ordering::Acquire) {
        0 => None,
        e => Some(e),
    }
}


#[cfg(all(target_arch = "aarch64", target_os = "none"))]
fn slot(cpu: usize) -> Option<*mut SaveArea> {
    use core::sync::atomic::Ordering::Acquire;
    if cpu < SAVE_COUNT.load(Acquire) {
        // SAFETY: `set_resume`'s contract: `count` areas from `slots`.
        Some(unsafe { SAVE_SLOTS.load(Acquire).add(cpu) })
    } else {
        None
    }
}

/// Taken once (`pending` cleared), or null. Called before any other kernel code of this PE has run.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn resume_area(cpu: usize) -> *mut SaveArea {
    match slot(cpu) {
        // SAFETY: `slot` returned a valid area.
        Some(a) if unsafe { &(*a).pending }.swap(0, core::sync::atomic::Ordering::AcqRel) != 0 => a,
        _ => core::ptr::null_mut(),
    }
}

/// The finisher returns only on failure. A later start at the secondary entry returns [`RESUMED`].
///
/// # Safety
/// `cpu` is the calling PE, and a resume entry is set.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
unsafe fn save_and_run(cpu: usize, finisher: extern "C" fn(usize) -> isize, arg: usize) -> isize {
    use core::sync::atomic::Ordering::{Relaxed, Release};
    let Some(area) = slot(cpu) else { return PSCI_INVALID_PARAMS as isize };
    if let Some(f) = RESUME_PREPARE.get() {
        f(cpu);
    }
    let daif = irq_mask();
    // SAFETY: `slot` returned this PE's own area.
    unsafe { &(*area).pending }.store(1, Release);
    // SAFETY: `area` is this PE's own slot; the asm stores into it only.
    let r = unsafe { azos_cpu_save_run(area, finisher, arg) };
    // SAFETY: as above.
    unsafe { &(*area).pending }.store(0, Relaxed);
    if r == RESUMED {
        run_resume_hook(cpu);
    }
    irq_restore(daif);
    r
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
fn run_resume_hook(cpu: usize) {
    if let Some(f) = RESUME_HOOK.get() {
        f(cpu);
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
unsafe extern "C" {
    fn azos_cpu_save_run(area: *mut SaveArea, finisher: extern "C" fn(usize) -> isize, arg: usize) -> isize;
}


#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
fn hart_now() -> usize {
    crate::cpu::hart_id()
}

/// No `nomem` here or in `irq_restore`: a memory access must not cross the mask.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
fn irq_mask() -> u64 {
    let old: u64;
    // SAFETY: sets the I and F mask bits only.
    unsafe { core::arch::asm!("mrs {}, daif", "msr daifset, #3", out(reg) old, options(nostack)) };
    old
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
#[inline]
fn irq_restore(daif: u64) {
    // SAFETY: puts back what `irq_mask` found.
    unsafe { core::arch::asm!("msr daif, {}", in(reg) daif, options(nostack)) };
}

/// Returns only when the PE did not power down. 0 means it woke before that.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
extern "C" fn finish_cpu_suspend(power_state: usize) -> isize {
    let entry = resume_entry().unwrap_or(0);
    psci_call(PSCI_CPU_SUSPEND_64, power_state as u64, entry, hart_now() as u64) as isize
}

/// `CPU_SUSPEND` with a power-down `power_state`: the PE keeps its context,
/// powers down, and returns 0 once the resume entry has restored it. The PSCI
/// code when the call returned without a power-down. `PSCI_NOT_SUPPORTED`
/// while the kernel has no resume entry. The caller passes only a
/// `power_state` that [`SuspendState::enterable_with_resume`] accepted.
pub fn cpu_suspend_powerdown(power_state: u32) -> i32 {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        if resume_entry().is_none() {
            return PSCI_NOT_SUPPORTED;
        }
        // SAFETY: the interrupt mask is `save_and_run`'s; the CPU id is the
        // calling PE's; the resume entry is set.
        match unsafe { save_and_run(hart_now(), finish_cpu_suspend, power_state as usize) } {
            RESUMED => PSCI_OK,
            err => err as i32,
        }
    }
    // Off the target there is no PE to save: what a firmware without the call says.
    #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
    {
        let _ = power_state;
        PSCI_NOT_SUPPORTED
    }
}

// `SYSTEM_SUSPEND` (PSCI 1.0) puts the machine in its deepest state with only the calling CPU on. Success does not return: the CPU restarts at the entry, MMU and caches off, `context_id` in X0.
// A return is an error. The kernel refuses the call while [`RESUME_ENTRY`] is `None` (`NoResumeEntry`).

/// The physical address `SYSTEM_SUSPEND` resumes the CPU at: the trampoline
/// that turns the MMU back on and returns into the saved context. None yet.
pub const RESUME_ENTRY: Option<u64> = None;

/// Why the kernel cannot suspend the system on this machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemSuspendMissing {
    /// A negative `PSCI_*` code. `PSCI_NOT_SUPPORTED` for a PSCI older than 1.0, which does not have the call.
    Firmware(i32),
    /// The firmware has it and the kernel has no [`RESUME_ENTRY`].
    ResumeEntry,
}

/// `version` is `PSCI_VERSION` (negative when missing). `features` is `PSCI_FEATURES(SYSTEM_SUSPEND_64)`, asked only from PSCI 1.0. `entry` is [`RESUME_ENTRY`].
/// The firmware's answer comes first: a machine without the call needs no entry point.
pub fn system_suspend_available(
    version: i32,
    features: impl FnOnce() -> i32,
    entry: Option<u64>,
) -> Result<(), SystemSuspendMissing> {
    let code = match version {
        v if v < 0 => v,
        v if v >> 16 == 0 => PSCI_NOT_SUPPORTED,
        _ => features(),
    };
    if code < 0 {
        return Err(SystemSuspendMissing::Firmware(code));
    }
    entry.map(|_| ()).ok_or(SystemSuspendMissing::ResumeEntry)
}

/// Ask the firmware (`PSCI_VERSION`, `PSCI_FEATURES`) whether the kernel can
/// suspend the system.
#[cfg(target_arch = "aarch64")]
pub fn system_suspend_support() -> Result<(), SystemSuspendMissing> {
    let version = psci_call(PSCI_VERSION, 0, 0, 0) as i32;
    system_suspend_available(version, || features(PSCI_SYSTEM_SUSPEND_64), RESUME_ENTRY)
}

/// Resumes at `entry_point_phys` with `context_id` in X0, so this returns only with the firmware's error. The other CPUs are off and the context is saved.
#[cfg(target_arch = "aarch64")]
pub fn system_suspend(entry_point_phys: u64, context_id: u64) -> i32 {
    psci_call(PSCI_SYSTEM_SUSPEND_64, entry_point_phys, context_id, 0) as i32
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CpuOnOutcome {
    Success,
    /// Already on. Not an error for a caller that only wants "on".
    AlreadyOn,
    OnPending,
    InvalidParams,
    InvalidAddress,
    Denied,
    InternalFailure,
    NotSupported,
    Disabled,
    NotPresent,
    /// Unrecognised, carried through.
    Unknown(i32),
}

/// Truncates as `i32`, so a zero-extended `-4` (`0x0000_0000_FFFF_FFFC`) matches the sign-extended one.
pub fn decode_cpu_on(raw_x0: i64) -> CpuOnOutcome {
    match raw_x0 as i32 {
        PSCI_OK => CpuOnOutcome::Success,
        PSCI_ALREADY_ON => CpuOnOutcome::AlreadyOn,
        PSCI_ON_PENDING => CpuOnOutcome::OnPending,
        PSCI_INVALID_PARAMS => CpuOnOutcome::InvalidParams,
        PSCI_INVALID_ADDRESS => CpuOnOutcome::InvalidAddress,
        PSCI_DENIED => CpuOnOutcome::Denied,
        PSCI_INTERNAL_FAILURE => CpuOnOutcome::InternalFailure,
        PSCI_NOT_SUPPORTED => CpuOnOutcome::NotSupported,
        PSCI_DISABLED => CpuOnOutcome::Disabled,
        PSCI_NOT_PRESENT => CpuOnOutcome::NotPresent,
        other => CpuOnOutcome::Unknown(other),
    }
}

/// [`cpu_on`] decoded. `cpu_on` itself still returns the raw code
/// (`hart_start` reads it).
#[cfg(target_arch = "aarch64")]
pub fn cpu_on_checked(target_cpu: u64, entry_point_phys: u64, context_id: u64) -> CpuOnOutcome {
    decode_cpu_on(cpu_on(target_cpu, entry_point_phys, context_id) as i64)
}

// No `/psci` node (VideoCore spin-table boards): reset goes through the
// handler the bus installs (BCM2835 PM watchdog). [`system_reset`] and
// [`system_off`] call it only when the tree named no PSCI conduit.

azos_common::ro_hook! {
    /// The reset handler of a board without PSCI: `true` powers off, `false`
    /// reboots. Returns only if the reset did not happen.
    static PLATFORM_RESET: fn(bool);
}

/// Did the device tree's `/psci` node name the conduit
/// ([`select_conduit_from_fdt`])?
static PSCI_NAMED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Install the reset handler of a board without PSCI. Once, at boot.
pub fn set_platform_reset(f: fn(bool)) {
    PLATFORM_RESET.set(f);
}

/// The platform reset handler, if the boot installed one and the tree named
/// no PSCI conduit.
fn platform_reset() -> Option<fn(bool)> {
    if PSCI_NAMED.load(core::sync::atomic::Ordering::Acquire) {
        return None;
    }
    PLATFORM_RESET.get()
}

/// `PSCI_SYSTEM_OFF`: shut the system down. Does not return. A board without
/// PSCI powers off through its platform reset handler first.
#[cfg(target_arch = "aarch64")]
pub fn system_off() -> ! {
    if let Some(f) = platform_reset() {
        f(true);
    }
    let _ = psci_call(PSCI_SYSTEM_OFF, 0, 0, 0);
    // PSCI promises SYSTEM_OFF never returns. If it does (broken
    // firmware) we park forever, watched.
    azos_arch_api::power_refused::power_off_refused();
    loop {
        unsafe {
            core::arch::asm!("wfi", options(nomem, nostack, preserves_flags));
        }
    }
}

/// `PSCI_SYSTEM_RESET`: warm reboot. Does not return. A board without PSCI
/// reboots through its platform reset handler first.
#[cfg(target_arch = "aarch64")]
pub fn system_reset() -> ! {
    if let Some(f) = platform_reset() {
        f(false);
    }
    let _ = psci_call(PSCI_SYSTEM_RESET, 0, 0, 0);
    loop {
        unsafe {
            core::arch::asm!("wfi", options(nomem, nostack, preserves_flags));
        }
    }
}

// Conduit from the FDT `method`, else from the entry EL. HVC from EL1 with a real EL2 and no hypervisor stub traps to boot.S's early trap, which reports it and parks the CPU.

/// A `nameoff` past the strings block fails closed even when it still sits inside `totalsize`. No `/psci` node selects [`Conduit::None`].
///
/// # Safety
///
/// `fdt_ptr`, if nonzero, must be a physical address readable as
/// ordinary memory for at least 40 bytes (enough to find
/// `totalsize`), with the MMU off or identity-mapped over that range.
#[cfg(target_arch = "aarch64")]
pub unsafe fn select_conduit_from_fdt(fdt_ptr: u64) -> bool {
    const FDT_MAGIC: u32 = 0xd00d_feed;
    const MAX_TOTAL_LEN: u32 = 4 * 1024 * 1024; // sanity cap; real DTBs are KBs
    const FDT_BEGIN_NODE: u32 = 1;
    const FDT_END_NODE: u32 = 2;
    const FDT_END: u32 = 9;
    const FDT_PROP: u32 = 3;
    const FDT_NOP: u32 = 4;
    const MAX_DEPTH: usize = 24;
    const MAX_NAME_LEN: usize = 64;

    #[inline]
    fn be32(d: &[u8], off: usize) -> Option<u32> {
        let b = d.get(off..off.checked_add(4)?)?;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn cstr(d: &[u8], max_len: usize) -> Option<&[u8]> {
        let window = d.get(..max_len.min(d.len()))?;
        let end = window.iter().position(|&b| b == 0)?;
        Some(&window[..end])
    }

    // `Some(None)`: no `/psci` node. `None`: a bad walk, or a `method` this does not know.
    fn find_method(data: &[u8], strings: &[u8], off_dt_struct: usize) -> Option<Option<Conduit>> {
        let mut off = off_dt_struct;
        let mut psci_depth = [false; MAX_DEPTH];
        let mut depth: usize = 0;
        let mut psci_seen = false;

        loop {
            let tok = be32(data, off)?;
            off = off.checked_add(4)?;
            if tok == FDT_BEGIN_NODE {
                let name = cstr(data.get(off..)?, MAX_NAME_LEN)?;
                let is_psci = name.starts_with(b"psci") && matches!(name.get(4), None | Some(b'@'));
                psci_seen |= is_psci;
                off = off.checked_add(name.len())?.checked_add(1)?; // + NUL
                off = off.checked_add(3)? & !3; // 4-byte pad, per FDT spec
                if depth >= MAX_DEPTH {
                    return None; // pathologically deep — bail, don't panic
                }
                psci_depth[depth] = is_psci;
                depth += 1;
            } else if tok == FDT_END_NODE {
                depth = depth.checked_sub(1)?; // END_NODE with no matching BEGIN
            } else if tok == FDT_PROP {
                let len = be32(data, off)? as usize;
                let nameoff = be32(data, off.checked_add(4)?)? as usize;
                let data_start = off.checked_add(8)?;
                let prop_data = data.get(data_start..data_start.checked_add(len)?)?;
                off = data_start.checked_add(len)?;
                off = off.checked_add(3)? & !3;

                let in_psci = depth > 0 && psci_depth[depth - 1];
                if in_psci {
                    let pname = cstr(strings.get(nameoff..)?, MAX_NAME_LEN)?;
                    if pname == b"method" {
                        return match cstr(prop_data, prop_data.len())? {
                            b"hvc" => Some(Some(Conduit::Hvc)),
                            b"smc" => Some(Some(Conduit::Smc)),
                            _ => None, // unrecognised conduit name
                        };
                    }
                }
            } else if tok == FDT_NOP {
                // no-op token, nothing to advance beyond the tag itself
            } else if tok == FDT_END && depth == 0 && !psci_seen {
                // The whole tree, and no /psci node in it.
                return Some(None);
            } else {
                // Any unknown token, or a /psci node without a usable method
                return None;
            }
        }
    }

    if fdt_ptr == 0 || fdt_ptr & 0x3 != 0 {
        return false; // null, or misaligned for a spec-valid FDT
    }

    // Only the fixed 40-byte header is trusted ahead of a validated
    // `total_len`; every access after this point goes through
    // `find_method`'s bounds-checked `.get(..)` calls.
    let head = unsafe { core::slice::from_raw_parts(fdt_ptr as *const u8, 40) };
    if be32(head, 0) != Some(FDT_MAGIC) {
        return false;
    }
    let total_len = match be32(head, 4) {
        Some(n) if (40..=MAX_TOTAL_LEN).contains(&n) => n as usize,
        _ => return false,
    };
    let off_dt_struct = match be32(head, 8) {
        Some(n) => n as usize,
        None => return false,
    };
    let off_dt_strings = match be32(head, 12) {
        Some(n) => n as usize,
        None => return false,
    };
    // Header words 8 and 9. Without them a `nameoff` past the strings block still inside `totalsize` would read the bytes that follow.
    let size_dt_strings = match be32(head, 32) {
        Some(n) => n as usize,
        None => return false,
    };
    let size_dt_struct = match be32(head, 36) {
        Some(n) => n as usize,
        None => return false,
    };
    let strings_end = match off_dt_strings.checked_add(size_dt_strings) {
        Some(e) if e <= total_len => e,
        _ => return false,
    };
    let struct_end = match off_dt_struct.checked_add(size_dt_struct) {
        Some(e) if e <= total_len => e,
        _ => return false,
    };

    let data = unsafe { core::slice::from_raw_parts(fdt_ptr as *const u8, total_len) };
    let strings = match data.get(off_dt_strings..strings_end) {
        Some(s) => s,
        None => return false,
    };
    // `find_method` offsets are from the start of `data`. Only the end is tightened.
    let struct_block = match data.get(..struct_end) {
        Some(s) => s,
        None => return false,
    };

    match find_method(struct_block, strings, off_dt_struct) {
        Some(Some(c)) => {
            set_conduit(c);
            PSCI_NAMED.store(true, core::sync::atomic::Ordering::Release);
            true
        }
        // A tree that describes no PSCI firmware: there is none to call.
        Some(None) => {
            set_conduit(Conduit::None);
            true
        }
        None => false,
    }
}

/// No EL2: QEMU intercepts `HVC`. EL2 present: `HVC` traps into this kernel, and QEMU answers `SMC`.
#[cfg(target_arch = "aarch64")]
pub fn select_conduit_from_entry_el(entered_at_el2: bool) {
    set_conduit(if entered_at_el2 { Conduit::Smc } else { Conduit::Hvc });
}

// Semihosting `SYS_EXIT`: PSCI `SYSTEM_OFF` cannot carry a status.
// `HLT #0xF000` is undefined unless QEMU was started with semihosting.

/// Does not return. If the call comes back (a host that ignores it), park with interrupts masked.
#[cfg(target_arch = "aarch64")]
pub fn semihosting_exit(code: u32) -> ! {
    /// Semihosting operation `SYS_EXIT` (0x18; the Angel name, not a kernel syscall).
    const ANGEL_SYS_EXIT: u32 = 0x18;
    /// `ADP_Stopped_ApplicationExit`: the reason under which the subcode is the exit status (AArch64 takes a two-word parameter block).
    const ADP_STOPPED_APPLICATION_EXIT: u64 = 0x2_0026;
    let block: [u64; 2] = [ADP_STOPPED_APPLICATION_EXIT, code as u64];
    // SAFETY: the semihosting trap reads the two-word block at x1 (a live
    // stack array) and, with semihosting on, ends the emulator.
    unsafe {
        core::arch::asm!("msr daifset, #0xf", "hlt #0xf000",
            in("w0") ANGEL_SYS_EXIT, in("x1") block.as_ptr(), options(nostack));
    }
    loop {
        // SAFETY: parks this CPU; interrupts are masked above.
        unsafe { core::arch::asm!("wfi", options(nomem, nostack, preserves_flags)) };
    }
}
