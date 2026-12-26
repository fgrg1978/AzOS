// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Resolve the energy model at boot and install it on the scheduler.
//! Order: topology `[energy.domain.*]`, then DTB `operating-points-v2` / `idle-states`, then x86_64 CPUID core types,
//! then the Pi firmware clock range (placeholder power), then none (`azos_energy::resolve`).
//! A model that fails validation is refused and the machine runs with none. Nothing in E0–E2 acts on a model, so a refusal costs nothing and a halt would.
//! The mode is the topology's (invariant I5), Kconfig `ENERGY_MODE` when it names none.

use crate::*;

/// `canary=energy-topology-model`: what a signed SCHED.TOML of a machine with three small CPUs and three big ones says.
const SIX_CPU_MODEL: &[u8] = br#"
[energy]
mode = "performance"

[energy.domain.little]
cpus = 7
opps = [
  { freq_khz = 400000, capacity = 160, power_mw = 30 },
  { freq_khz = 1200000, capacity = 480, power_mw = 190 },
]

[energy.domain.big]
cpus = 56
opps = [
  { freq_khz = 1000000, capacity = 512, power_mw = 300 },
  { freq_khz = 2000000, capacity = 1024, power_mw = 1100 },
]
"#;

fn topology_spec() -> azos_energy::EnergySpec {
    if canary!("energy-topology-model") {
        return azos_topology::parser::parse_energy(SIX_CPU_MODEL).unwrap_or(azos_energy::EnergySpec::DEFAULT);
    }
    azos_topology::get()
        .map(|t| *t.energy())
        .filter(|_| !cfg!(feature = "energy-model-canary"))
        .unwrap_or(azos_energy::EnergySpec::DEFAULT)
}

/// After `install_topology`, before the scheduler starts.
/// On x86_64 a hybrid part with no topology model waits for its APs ([`install_energy_after_smp`]): CPUID answers for the CPU that runs it.
pub(crate) fn install_energy(num_cpus: usize, dtb_ptr: usize) {
    let spec = topology_spec();
    let dt = if dtb_ptr != 0 {
        unsafe { azos_dtb::dtb_energy(azos_mm::addr::phys_to_virt(dtb_ptr) as *const u8) }
    } else {
        None
    };
    match &dt {
        Some(d) => kprintln!(
            "[ENERGY] dtb: {} cpu node(s), {} OPP table(s), {} idle state(s){}",
            d.cpus().len(), d.tables().len(), d.idle_states().len(),
            if d.truncated { " (truncated)" } else { "" },
        ),
        None => kprintln!("[ENERGY] dtb: none readable"),
    }
    let from_dtb = dt.as_ref().and_then(|d| azos_energy::dt::from_dt(d, &super::smp::cpu_of_dt_reg));
    // arch-only: x86 hybrid cores (CPUID core types and the TSC rate).
    #[cfg(target_arch = "x86_64")]
    if from_dtb.is_none() && !spec.model.is_present() && num_cpus > 1 {
        // The boot CPU records its own core type here. The others do as they
        // come up. A part that reports none has nothing to wait for.
        if crate::entry::x86_64::ext::hybrid::boot_cpu_reports_a_core_type() {
            kprintln!("[ENERGY] cpuid: the boot CPU reports a core type; the model waits for the other CPUs");
            CPUID_PENDING.store(true, core::sync::atomic::Ordering::Release);
        }
    }
    // arch-only: x86 hybrid cores (CPUID core types and the TSC rate).
    #[cfg(target_arch = "x86_64")]
    if CPUID_PENDING.load(core::sync::atomic::Ordering::Acquire) {
        #[cfg(feature = "system-suspend")]
        install_suspend();
        return;
    }
    let (model, r) = azos_energy::resolve(&spec.model, from_dtb, None, firmware_model(dtb_ptr, num_cpus), num_cpus);
    install_model(model, r, spec, dt.as_ref(), num_cpus);
    #[cfg(feature = "system-suspend")]
    install_suspend();
}

/// Pi firmware clock range (`rpi_mbox::energy_model`). It enables the mailbox and probes the ARM clock, so it runs before the thermal runtime, which reads that probe.
/// Called on every Pi even when the topology or the DTB already has a model. The probe is needed either way, and `resolve` takes this model only when nothing earlier declared one.
// arch-only: the Raspberry Pi boards are aarch64; no other ISA has this firmware.
#[cfg(all(target_arch = "aarch64", feature = "rpi-firmware", not(feature = "thermal-watch-smoke")))]
fn firmware_model(
    dtb_ptr: usize,
    num_cpus: usize,
) -> Option<Result<azos_energy::EnergyModel, azos_energy::ModelFault>> {
    crate::entry::aarch64::ext::rpi_mbox::enable_from_tree(dtb_ptr)?;
    crate::entry::aarch64::ext::rpi_mbox::energy_model(num_cpus)
}

/// No other board reports a clock range to build a model from.
// arch-only: as the aarch64 one.
#[cfg(not(all(target_arch = "aarch64", feature = "rpi-firmware", not(feature = "thermal-watch-smoke"))))]
fn firmware_model(_dtb_ptr: usize, _num_cpus: usize) -> Option<Result<azos_energy::EnergyModel, azos_energy::ModelFault>> {
    None
}

/// x86_64 core-type model, once every CPU that started has recorded its own (`azos_arch::ext::hybrid`).
/// Runs on the boot CPU from `wake_secondaries`, with the secondaries held in their entry (`entry/x86_64/smp.rs`, `ENERGY_RELEASE`): none has enabled interrupts or entered the scheduler, so `azos_sched::energy::install` runs before any other CPU, as for every other source.
/// No-op unless [`install_energy`] saw a core type on the boot CPU and left
/// the model for this.
/// `online` is the prefix of CPUs that started (what the scheduler places on). The model covers those.
/// One of them with no recorded class refuses the model: a guessed class could send a task to the wrong kind of core. A CPU that did not start is left out.
// arch-only: x86 hybrid cores (CPUID core types and the TSC rate).
#[cfg(target_arch = "x86_64")]
pub(crate) fn install_energy_after_smp(num_cpus: usize, online: usize) {
    use crate::entry::x86_64::ext::hybrid::{recorded_class, tsc_khz};
    if !CPUID_PENDING.swap(false, core::sync::atomic::Ordering::AcqRel) {
        return;
    }
    let spec = topology_spec();
    if online < num_cpus {
        azos_records::kwarn!(
            "[ENERGY] cpuid: {} of {} CPUs started; the model covers CPUs 0..{}",
            online, num_cpus, online,
        );
    }
    let reports = azos_energy::EnergyModel::from_core_reports(online, tsc_khz(), recorded_class);
    if reports.missing != 0 {
        azos_records::kwarn!(
            "[ENERGY] cpuid: CPU mask {:#x} started but recorded no core type: no model (every CPU's type is needed)",
            reports.missing,
        );
    }
    let (model, r) = azos_energy::resolve(&spec.model, None, reports.model, None, online);
    install_model(model, r, spec, None, online);
}

/// [`install_energy`] left the model for [`install_energy_after_smp`].
// arch-only: x86 hybrid cores (CPUID core types and the TSC rate).
#[cfg(target_arch = "x86_64")]
static CPUID_PENDING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn install_model(
    model: azos_energy::EnergyModel,
    r: azos_energy::model::Resolution,
    spec: azos_energy::EnergySpec,
    dt: Option<&azos_dtb::DtEnergy>,
    num_cpus: usize,
) {
    if let Some(f) = r.topology_fault {
        azos_records::kwarn!("[ENERGY] topology model REFUSED: {:?} — running with no model", f);
    }
    if let Some(f) = r.dtb_fault {
        azos_records::kwarn!("[ENERGY] dtb model REFUSED: {:?} — running with no model", f);
    }
    if let Some(f) = r.cpuid_fault {
        azos_records::kwarn!("[ENERGY] cpuid model REFUSED: {:?} — running with no model", f);
    }
    if let Some(f) = r.firmware_fault {
        azos_records::kwarn!("[ENERGY] firmware model REFUSED: {:?} — running with no model", f);
    }
    if let (azos_energy::ModelSource::Dtb, Some(d)) = (model.source, dt) {
        // The model raised these residencies to the exit latency. The DTB is wrong.
        for r in azos_energy::dt::residencies_raised(d) {
            azos_records::kwarn!(
                "[ENERGY] dtb idle state '{}' (phandle {:#x}): min-residency-us {} is below its exit latency {} us, raised to it",
                core::str::from_utf8(r.name()).unwrap_or("?"), r.phandle, r.min_residency_us, r.exit_latency_us,
            );
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    let model = {
        let mut m = model;
        if let (azos_energy::ModelSource::Dtb, Some(d)) = (m.source, dt) {
            install_idle_states(&mut m, d, num_cpus);
        }
        m
    };
    #[cfg(target_arch = "x86_64")]
    let model = report_idle_ladder(model, spec.mode, num_cpus);
    let seams = azos_energy::Seams::select(&model, spec.mode);
    azos_sched::energy::install(model, spec.mode, seams);
    install_battery();
    let tracker = azos_sched::energy::TRACKER;
    kprintln!(
        "[ENERGY] mode={} model={} domains={} opps={} tracker={} step={} ticks seams={:?}/{:?}/{:?}",
        spec.mode.as_str(), model.source.as_str(), model.domains().len(), model.opp_count(),
        match tracker {
            azos_energy::UtilTracker::Window { .. } => "window",
            azos_energy::UtilTracker::Pelt { .. } => "pelt",
        },
        tracker.step(), seams.placement, seams.governor, seams.idle,
    );
    let unstated = model.domains().iter().filter(|d| d.wcet_ref_khz == 0).count();
    if unstated != 0 && seams.governor != azos_energy::Governor::Fixed && !azos_limits::ENERGY_WCET_UNSTATED_NONE {
        kprintln!("[ENERGY] {} domain(s) state no wcet_ref_khz: their clock stays at the top (ENERGY_WCET_UNSTATED)", unstated);
    }
    for (i, d) in model.domains().iter().enumerate() {
        let top = d.opps().last().copied().unwrap_or(azos_energy::Opp::EMPTY);
        kprintln!(
            "[ENERGY] domain {}: cpus={:#x} opps={} top={} kHz cap={} {} mW idle={}",
            i, d.cpus, d.opps().len(), top.freq_khz, top.capacity, top.power_mw, d.idle_states().len(),
        );
        if model.source == azos_energy::ModelSource::Firmware {
            kprintln!(
                "[ENERGY] domain {}: OPPs from the firmware's clock range, power is a PLACEHOLDER (unmeasured; a signed topology replaces it)",
                i,
            );
            for (k, o) in d.opps().iter().enumerate() {
                kprintln!("[ENERGY]   opp {}: {} kHz cap={} {} mW (placeholder)", k, o.freq_khz, o.capacity, o.power_mw);
            }
        }
    }
}

/// `support` needs the firmware answer (PSCI `FEATURES`, the SBI probe, the
/// FADT), a resume entry and the freezer. Missing any one refuses `suspend`.
/// Both firmware calls need every other CPU off. The sequence takes none off
/// itself: with `CPU_HOTPLUG` the caller does that first (`power cpu N
/// offline`, `Rule::CpuHotplug`). A second CPU still online refuses. In
/// suspend to idle they stay online: with every user task stopped each has
/// nothing to run and sleeps with its tick stopped.
/// `quiesce` takes every kernel-bound device down, newest bind first, all or
/// nothing. A bound driver without power ops refuses. Ring-3
/// `DevicePower::suspend` is the power service's, before it asks.
/// `clocks` reads the real-time clock beside the monotonic one for the
/// firmware sleep only: in suspend to idle the counter runs on.
#[cfg(feature = "system-suspend")]
struct KernelSuspend;

#[cfg(feature = "system-suspend")]
static KERNEL_SUSPEND: KernelSuspend = KernelSuspend;

/// Interrupt state `save` found, for `restore`: the firmware sleep's, with one CPU online. One suspend runs at a time.
#[cfg(feature = "system-suspend")]
static SAVED_IRQ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

#[cfg(feature = "system-suspend")]
impl KernelSuspend {
    /// The freezer stops user tasks at their return to user mode (Kconfig `SUSPEND_FREEZER`).
    const HAS_FREEZER: bool = azos_limits::SUSPEND_FREEZER;
    /// The sleep is the deepest idle state, not the firmware call, so no resume entry is needed (Kconfig `SUSPEND_TO_IDLE`).
    const TO_IDLE: bool = azos_limits::SUSPEND_TO_IDLE;

    /// The real-time clock, for a sleep the monotonic counter may stop in. Not one a ring-3 driver holds: the freeze stopped it.
    fn persistent_secs(&self) -> Option<u64> {
        if Self::TO_IDLE || cfg!(feature = "rtc-ring3") {
            return None;
        }
        azos_syscall::clock::rtc_seconds()
    }
}

/// Domain of the running suspend, so widen records written while the machine is partly up name it.
#[cfg(feature = "system-suspend")]
static SUBJECT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The suspend's caller sleeps here while the machine is down or partly up.
#[cfg(feature = "system-suspend")]
static SLEEPER: azos_sync::WaitQueue = azos_sync::WaitQueue::new();

#[cfg(feature = "system-suspend")]
fn wake_sleeper() {
    SLEEPER.wake_all();
}

/// Write the widen records the freezer queued. The first partial wake, if one is queued, is returned for the sequence to record.
#[cfg(feature = "system-suspend")]
fn take_partial() -> Option<u32> {
    use azos_sched::scheduler::freezer::{take_event, Event};
    while let Some(e) = take_event() {
        match e {
            Event::Partial { root } => return Some(root as u32),
            Event::Widen { row } => azos_drv_power::pm::record(
                SUBJECT.load(core::sync::atomic::Ordering::Relaxed),
                &azos_drv_power::pm::suspend::Record {
                    verdict: azos_drv_power::pm::suspend::Verdict::Admit,
                    state: azos_drv_power::pm::suspend::STATE_WAKE_PARTIAL | (row as u64) << 8,
                    blockers: 0,
                    reason: 0,
                },
            ),
        }
    }
    None
}

#[cfg(feature = "system-suspend")]
impl azos_drv_power::pm::suspend::Platform for KernelSuspend {
    fn enabled(&self) -> bool {
        // The feature is the gate. Kconfig keeps it off robot, industrial and automotive images.
        true
    }

    fn support(&self) -> Result<(), azos_drv_power::pm::suspend::Reason> {
        use azos_arch::firmware::{system_suspend_support, SystemSuspendMissing as Missing};
        use azos_drv_power::pm::suspend::Reason;
        if Self::TO_IDLE {
            return if Self::HAS_FREEZER { Ok(()) } else { Err(Reason::NoFreezer) };
        }
        match system_suspend_support() {
            Ok(()) if !Self::HAS_FREEZER => Err(Reason::NoFreezer),
            Ok(()) => Ok(()),
            #[cfg(not(target_arch = "x86_64"))]
            Err(Missing::ResumeEntry) => Err(Reason::NoResumeEntry),
            #[cfg(target_arch = "x86_64")]
            Err(Missing::NoAml) => Err(Reason::NoAcpiS3),
            Err(_) => Err(Reason::NoFirmware),
        }
    }

    fn assertions(&self) -> u32 {
        azos_sched::energy::assert_live()
    }

    fn hold_cpus(&self) -> bool {
        azos_sched::smp::hold_cpus()
    }

    fn release_cpus(&self) {
        azos_sched::smp::release_cpus();
    }

    fn online_cpus(&self) -> u32 {
        azos_percpu::online().weight() as u32
    }

    fn one_cpu(&self) -> bool {
        !Self::TO_IDLE
    }

    fn wake_sources(&self, caller: u32) -> u32 {
        let mut n = 0;
        // The predicate counts and never matches, so the scan visits every interrupt capability.
        let _ = azos_caps::cap_store::with_table(caller, |t| {
            t.lookup_where(azos_abi::cap::ty::IRQ, |_, _, _| {
                n += 1;
                false
            })
        });
        // Topology sources thaw their sets. Only an interrupt on a line the
        // caller holds ends the sleep, so only those count. Sources are read
        // afresh for each suspend.
        install_wake_sources();
        azos_sched::scheduler::freezer::set_full_waker(caller);
        n + azos_syscall::power::power_key_in_use() as u32
    }

    fn masked_wake_line(&self, caller: u32) -> Option<u32> {
        azos_irq::lines::unacknowledged(caller)
    }

    fn live_effects(&self) -> u32 {
        live_effect_rows()
    }

    fn running_vcpus(&self) -> u32 {
        #[cfg(feature = "hv")]
        {
            azos_syscall::vm::running_vcpus()
        }
        #[cfg(not(feature = "hv"))]
        {
            0
        }
    }

    fn wake_pending(&self) -> bool {
        azos_sched::scheduler::freezer::wake_seen()
    }

    /// Suspend to idle syncs the volumes and holds no writer: a woken row's I/O is served.
    fn hold_storage(&self) {
        super::hwbus::sync_volumes();
        if !Self::TO_IDLE {
            super::hwbus::hold_storage_writers();
        }
    }

    fn release_storage(&self) {
        if !Self::TO_IDLE {
            super::hwbus::release_storage_writers();
        }
    }

    fn notify(&self) -> Result<(), u32> {
        if canary!("suspend-notice-skip") {
            return Ok(());
        }
        azos_syscall::suspend_notice::down()
    }

    fn unnotify(&self) -> u32 {
        azos_syscall::suspend_notice::up()
    }

    fn freeze(&self) -> Result<(), ()> {
        if !Self::HAS_FREEZER {
            return Err(());
        }
        azos_sched::scheduler::freezer::freeze();
        // Before the devices go down. A row still inside a write is caught by the watchdog's pass.
        azos_devhost::bus_stale::apply();
        azos_syscall::suspend_notice::each_server(azos_sched::scheduler::freezer::let_run);
        use azos_sched::scheduler::freezer;
        let until = azos_time::now() + azos_limits::SUSPEND_FREEZE_MS as u64 * azos_time::TIMER_FREQ / 1000;
        loop {
            // Each round: a task that was off its CPU at the last call may have come back to user mode since.
            freezer::call_in();
            let left = freezer::still_running();
            if left == 0 {
                return Ok(());
            }
            let now = azos_time::now();
            if now >= until {
                azos_records::kwarn!("[PM] {} user task(s) did not stop within {} ms", left, azos_limits::SUSPEND_FREEZE_MS);
                freezer::thaw_all();
                return Err(());
            }
            azos_sched::task_block(azos_sched::WaitReason::Timer(now + azos_time::TIMER_FREQ / 1000));
        }
    }

    fn freeze_drivers(&self) {
        azos_sched::scheduler::freezer::freeze_rest();
    }

    fn thaw(&self) {
        azos_sched::scheduler::freezer::thaw_all();
    }

    /// Suspend to idle leaves the devices up so a woken row's I/O is served. The firmware sleep takes them down.
    fn quiesce(&self) -> Result<(), u32> {
        if Self::TO_IDLE {
            return Ok(());
        }
        super::hwbus::quiesce()
    }

    fn unquiesce(&self) -> u32 {
        if Self::TO_IDLE {
            return 0;
        }
        super::hwbus::unquiesce()
    }

    /// Suspend to idle leaves every interrupt line armed. The wake sources are what ends the idle state.
    fn save(&self) -> Result<(), ()> {
        use azos_arch::Interrupts;
        if Self::TO_IDLE {
            return Ok(());
        }
        SAVED_IRQ.store(azos_arch::ARCH.disable_all().0, core::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    fn restore(&self) {
        use azos_arch::Interrupts;
        if Self::TO_IDLE {
            return;
        }
        azos_arch::ARCH.restore(azos_arch_api::InterruptState(SAVED_IRQ.load(core::sync::atomic::Ordering::Relaxed)));
    }

    /// Suspend to idle: the caller sleeps, every user row is frozen, and the CPU idles until the freezer reports a wake.
    fn enter(&self) -> Result<azos_drv_power::pm::suspend::Wake, i32> {
        use azos_drv_power::pm::suspend::Wake;
        use azos_sched::scheduler::freezer;
        if !Self::TO_IDLE {
            return enter_firmware().map(|()| Wake::Full);
        }
        loop {
            if freezer::full_requested() {
                return Ok(Wake::Full);
            }
            if let Some(root) = take_partial() {
                return Ok(Wake::Partial { root });
            }
            SLEEPER.wait_if(|| !freezer::full_requested() && !freezer::event_ready());
        }
    }

    /// The woken set runs until every task of it is blocked for
    /// `WAKE_REDARK_IDLE_MS` with no system power assertion live, then its
    /// rows are frozen again. A full wake ends it at once.
    fn stay_dark(&self) -> azos_drv_power::pm::suspend::Dark {
        use azos_drv_power::pm::suspend::Dark;
        use azos_sched::scheduler::freezer;
        // A thaw that lands inside the redark before this one leaves the clock standing.
        azos_time::machine_wakes();
        let started = azos_time::now();
        let grace = azos_limits::WAKE_REDARK_IDLE_MS as u64 * azos_time::TIMER_FREQ / 1000;
        let mut idle_since: Option<u64> = None;
        loop {
            while take_partial().is_some() {}
            if freezer::full_requested() {
                return Dark::Full;
            }
            let now = azos_time::now();
            let idle = !freezer::set_busy() && azos_sched::energy::assert_live() == 0;
            match (idle, idle_since) {
                (false, _) => idle_since = None,
                (true, None) => idle_since = Some(now),
                (true, Some(t)) if now.wrapping_sub(t) >= grace => {
                    freezer::redark();
                    azos_devhost::bus_stale::apply();
                    let up = azos_abi::time::ticks_to_ns(now.wrapping_sub(started), azos_time::TIMER_FREQ);
                    return Dark::Idle { up_ms: up / 1_000_000 };
                }
                _ => {}
            }
            let slice = now.saturating_add((grace / 4).max(1));
            azos_sched::task_block(azos_sched::WaitReason::Timer(slice));
        }
    }

    fn clocks(&self) -> azos_drv_power::pm::suspend::Clocks {
        azos_drv_power::pm::suspend::Clocks {
            mono_ns: azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ),
            persistent_ns: self.persistent_secs().map(|s| s.saturating_mul(1_000_000_000)),
            persistent_step_ns: 1_000_000_000,
        }
    }

    fn add_boot_ns(&self, ns: u64) {
        azos_mm::vdso::vdso_add_suspended(ns);
        azos_ipc::port::port_clock_stepped(&azos_mm::vdso::clock_offsets(), azos_abi::time::ClockId::KIND_BOOT);
    }

    fn record(&self, subject: u32, r: azos_drv_power::pm::suspend::Record) {
        use azos_drv_power::pm::suspend::{Reason, Verdict};
        SUBJECT.store(subject, core::sync::atomic::Ordering::Relaxed);
        azos_drv_power::pm::record(subject, &r);
        match r.verdict {
            Verdict::Admit => kprintln!("[PM] suspend: state {} (domain {})", r.state & 0xFF, subject),
            Verdict::Refuse => kprintln!(
                "[PM] suspend refused: {} (blockers {}, detail {}, domain {}, recorded)",
                Reason::of(r.reason as u8).map_or("?", Reason::name), r.blockers, (r.reason >> 8) as i32, subject,
            ),
        }
    }
}

#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("energy: no firmware suspend call for this ISA: a new ISA names its `enter_firmware` here");

/// A suspend that works resumes at the resume entry and never returns, so a
/// return is an error code. There is no entry yet (`support` refused before
/// this), hence no `Ok`.
#[cfg(all(feature = "system-suspend", target_arch = "aarch64"))]
fn enter_firmware() -> Result<(), i32> {
    use azos_arch::firmware::{system_suspend, PSCI_NOT_SUPPORTED, RESUME_ENTRY};
    Err(RESUME_ENTRY.map_or(PSCI_NOT_SUPPORTED, |e| system_suspend(e, 0)))
}

#[cfg(all(feature = "system-suspend", target_arch = "riscv64"))]
fn enter_firmware() -> Result<(), i32> {
    use azos_arch::firmware::{system_suspend, ERR_NOT_SUPPORTED, RESUME_ENTRY};
    Err(RESUME_ENTRY.map_or(ERR_NOT_SUPPORTED as i32, |e| {
        crate::entry::riscv64::resume::keep_user_state(|| system_suspend(e, 0)) as i32
    }))
}

/// x86_64 S3 is a PM1a control write whose `SLP_TYP` the kernel cannot read (no AML), so it is never attempted.
#[cfg(all(feature = "system-suspend", target_arch = "x86_64"))]
fn enter_firmware() -> Result<(), i32> {
    Err(-1)
}

/// Rows the freeze would hold whose Domain has effects in the gate's
/// speculation (Kconfig `EFFECT_SPEC`). A build without the gate holds none.
#[cfg(feature = "system-suspend")]
fn live_effect_rows() -> u32 {
    #[cfg(feature = "effect-spec")]
    {
        use azos_sched::scheduler::freezer;
        let mut n = 0;
        for idx in 0..azos_limits::MAX_TASKS {
            let frozen = !freezer::pending() || freezer::would_freeze(idx);
            if frozen && azos_actuation::effect_spec::held_count(azos_sched::scheduler::task_domain(idx)) > 0 {
                n += 1;
            }
        }
        n
    }
    #[cfg(not(feature = "effect-spec"))]
    {
        0
    }
}

/// Topology wake sources for the freezer: each with its signed set (the root's closure and the holder, rows numbered from 1) and, for a timer, its period in ticks.
#[cfg(feature = "system-suspend")]
fn install_wake_sources() {
    use azos_sched::freeze_rule::{Source, SourceKind, EMPTY, ROW_WORDS};
    use azos_sched::scheduler::freezer::SOURCES_MAX;
    let Some(t) = azos_topology::get() else { return };
    let mut list = [(Source { kind: SourceKind::Irq, holder: 0, root: 0, set: EMPTY }, 0u64); SOURCES_MAX];
    let mut n = 0;
    for w in t.wakes() {
        let (Some(set), Some(holder), Some(root)) = (
            t.wake_set(w),
            t.tasks().iter().position(|x| x.name == w.holder),
            t.tasks().iter().position(|x| x.name == w.root),
        ) else {
            continue;
        };
        if n == SOURCES_MAX {
            break;
        }
        let mut mask = EMPTY;
        for (m, s) in mask.iter_mut().zip(set.iter()).take(ROW_WORDS) {
            *m = *s;
        }
        let kind = match w.kind {
            azos_topology::WakeKind::Irq => SourceKind::Irq,
            azos_topology::WakeKind::Input => SourceKind::Input,
            azos_topology::WakeKind::Timer => SourceKind::Timer,
        };
        let period = w.period_ms as u64 * azos_time::TIMER_FREQ / 1000;
        list[n] = (Source { kind, holder: holder as u16 + 1, root: root as u16 + 1, set: mask }, period);
        n += 1;
    }
    let kept = azos_sched::scheduler::freezer::install_sources(&list[..n]);
    if kept != 0 {
        kprintln!("[ENERGY] system suspend: {} wake source(s) from the topology", kept);
    }
}

#[cfg(feature = "system-suspend")]
fn install_suspend() {
    use azos_drv_power::pm::suspend::Platform;
    azos_drv_power::pm::install(&KERNEL_SUSPEND);
    azos_sched::scheduler::freezer::set_notify(wake_sleeper);
    match KERNEL_SUSPEND.support() {
        Ok(()) => kprintln!("[ENERGY] system suspend: available"),
        Err(why) => kprintln!("[ENERGY] system suspend: not available ({})", why.name()),
    }
}

/// Topology `[degrade.NAME]` rows for the energy policy. The power service
/// reads them back, and the kernel checks what it reports against them.
fn install_battery() {
    use azos_energy::policy::{DegradeRow, POLICY_DEGRADE_ROWS_MAX};
    let mut rows = [DegradeRow { level: 0, battery_pct: 0, clear_pct: 0 }; POLICY_DEGRADE_ROWS_MAX];
    let mut n = 0;
    if let Some(t) = azos_topology::get() {
        for (slot, d) in rows.iter_mut().zip(t.degrades()) {
            *slot = DegradeRow { level: d.level as u8, battery_pct: d.battery_pct, clear_pct: d.clear_pct };
            n += 1;
        }
    }
    azos_sched::energy::install_battery(&rows[..n]);
}

/// What `Cpu::cpu_idle(depth)` enters for each depth of a DTB model: the
/// `arm,psci-suspend-param` / `riscv,sbi-suspend-param` of that state.
/// The model took the idle states of each domain's first CPU node, so every
/// CPU of the domain gets that list and a depth means the same state on all
/// of them. The mask names logical CPUs, so the node is found by its `reg`
/// (`domain_first_cpu`), not by the mask's lowest bit.
/// A state the arch cannot enter (no parameter, `local-timer-stop`, context
/// lost) is entered as the deepest one below it, or `wfi`. Depths that lose
/// context (a power-down `CPU_SUSPEND`, a non-retentive `hart_suspend`) are
/// marked so a CPU with real-time state stays out of them
/// (`azos_energy::idle::allowed`).
#[cfg(not(target_arch = "x86_64"))]
fn install_idle_states(model: &mut azos_energy::EnergyModel, dt: &azos_dtb::DtEnergy, num_cpus: usize) {
    use azos_arch::firmware::SuspendState;
    const _: () = assert!(azos_arch::firmware::IDLE_DEPTHS == azos_dtb::DT_ENERGY_CPU_IDLE);
    for i in 0..model.domains().len() {
        let d = model.domains()[i];
        let Some(first) = azos_energy::dt::domain_first_cpu(dt, d.cpus, &super::smp::cpu_of_dt_reg) else { continue };
        let mut states = [SuspendState { param: None, local_timer_stop: false }; azos_dtb::DT_ENERGY_CPU_IDLE];
        let listed = &first.idle_states[..first.n_idle as usize];
        for (slot, ph) in states.iter_mut().zip(listed) {
            if let Some(s) = dt.idle_states().iter().find(|s| s.phandle == *ph) {
                *slot = SuspendState { param: s.suspend_param, local_timer_stop: s.local_timer_stop };
            }
        }
        let (mut entered, mut lost) = (0u8, 0u8);
        for cpu in (0..num_cpus.min(32)).filter(|c| d.cpus >> c & 1 != 0) {
            entered |= azos_arch::ARCH.install_idle_states(cpu, &states[..listed.len()]);
            lost |= azos_arch::ARCH.idle_powerdown_depths(cpu);
        }
        model.mark_context_loss(i, lost);
        kprintln!(
            "[ENERGY] domain {}: idle states entered as themselves: depths {:#06b} of {}, losing the context: {:#06b}",
            i, entered, listed.len(), lost,
        );
    }
}

/// x86_64 idle list from the `mwait` ladder. Cap `Cpu::cpu_idle(depth)` at
/// the first depth the model understates. Depth `d` is idle state `d` (state
/// 0 is `hlt`) and the ladder's `d`-th state.
/// No DTB `idle-states`, so the ladder is the only source of real exit
/// latencies and residencies. A domain with no `idle` table gets
/// `[hlt, ladder..]` ([`azos_arch::cpu::idle::Ladder::model_state`]). A
/// domain that lists idle states keeps them, and they are checked against
/// the ladder.
/// The idle governor bounds exit latency against a real-time deadline (I3).
/// A model that claims less than the state needs would sleep past the
/// deadline, so the arch does not enter that depth.
/// OPPs and their power are not readable on x86 (no cpufreq driver), so the
/// ladder is not a model by itself. With no topology `[energy.domain.*]` the
/// idle governor is not selected and the CPUs stay on `hlt` (a hybrid part's
/// core types come from [`install_energy_after_smp`]). The idle governor also
/// needs mode `balanced` or `endurance` (invariant I5).
#[cfg(target_arch = "x86_64")]
fn report_idle_ladder(
    model: azos_energy::EnergyModel,
    mode: azos_energy::EnergyMode,
    num_cpus: usize,
) -> azos_energy::EnergyModel {
    let ladder = azos_arch::cpu::idle::ladder();
    kprintln!("[ENERGY] x86 idle: hlt + {} {:?} state(s)", ladder.states().len(), ladder.wait());
    for (i, s) in ladder.states().iter().enumerate() {
        kprintln!("[ENERGY]   depth {}: {} hint {:#04x} exit {} us residency {} us", i + 1, s.name, s.hint, s.exit_latency_us, s.target_residency_us);
    }
    if !model.is_present() {
        if !ladder.states().is_empty() {
            kprintln!("[ENERGY] x86 idle: no energy model (the topology declares no [energy.domain.*] with OPPs): the idle CPUs stay on hlt");
        }
        return model;
    }
    let model = seed_idle_from_ladder(model, ladder, num_cpus);
    if !ladder.states().is_empty() && matches!(mode, azos_energy::EnergyMode::Performance) {
        kprintln!("[ENERGY] x86 idle: mode performance keeps the idle CPUs on hlt (balanced or endurance selects the idle governor)");
    }
    for (i, d) in model.domains().iter().enumerate() {
        let mut claims = [0u32; azos_energy::model::MAX_IDLE_STATES];
        let listed = d.idle_states().len().saturating_sub(1);
        for (c, st) in claims.iter_mut().zip(d.idle_states().iter().skip(1)) {
            *c = st.exit_latency_us;
        }
        let ok = ladder.depth_within_claims(&claims[..listed]);
        if (ok as usize) < listed {
            azos_records::kwarn!(
                "[ENERGY] domain {} idle depth {} claims exit {} us, the {} state it enters needs more (I3): depth capped at {}",
                i, ok + 1, claims[ok as usize], ladder.pick(ok + 1).map_or("?", |s| s.name), ok,
            );
            azos_arch::cpu::idle::cap_depth(ok);
        }
    }
    model
}

/// Domains that list no idle state get `[hlt, ladder..]`. If validation refuses, the model is returned unchanged: an unused ladder costs power, not latency.
#[cfg(target_arch = "x86_64")]
fn seed_idle_from_ladder(
    model: azos_energy::EnergyModel,
    ladder: &azos_arch::cpu::idle::Ladder,
    num_cpus: usize,
) -> azos_energy::EnergyModel {
    if ladder.states().is_empty() {
        return model;
    }
    let mut seeded = azos_energy::EnergyModel::from_source(model.source);
    let mut n = 0;
    for d in model.domains() {
        let mut d = *d;
        if d.idle_states().is_empty() {
            for depth in 0..=ladder.states().len() as u8 {
                let (name, exit, residency) = ladder.model_state(depth);
                let _ = d.push_idle(azos_energy::IdleState::new(name.as_bytes(), exit, residency, 0));
            }
            n += 1;
        }
        let _ = seeded.push_domain(d);
    }
    if n == 0 {
        return model;
    }
    match seeded.validate(num_cpus) {
        Ok(()) => {
            kprintln!("[ENERGY] x86 idle: {} domain(s) take [hlt + {} ladder state(s)] as their idle list", n, ladder.states().len());
            seeded
        }
        Err(f) => {
            azos_records::kwarn!("[ENERGY] x86 idle list from the ladder REFUSED: {:?} — idle stays as the topology declared it", f);
            model
        }
    }
}
