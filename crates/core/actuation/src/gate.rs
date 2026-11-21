// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The actuation gate every domain shares: the panic-path stop, the flag the
//! loader checks, and the seams the kernel installs (capability-denial and
//! audit recorders, the ring-3 e-stop). The latch-and-stop sequence is
//! `crate::estop::latch_and_stop`. Robot stop work is registered by the
//! robot's effect provider.

use core::sync::atomic::{AtomicBool, Ordering};
use azos_records::kprintln;

/// Run every effect provider's panic-path stop (`crate::providers`).
/// Lock-free: the panic handler and the timer interrupt
/// (`watchdog::halt_if_panicked`) call it.
#[inline]
pub fn run_panic_stops() {
    crate::providers::panic_stop_all();
}

/// The stop of a fatal trap, on the trapping hart: [`run_panic_stops`] after
/// the panicked flag is set. Lock-free.
pub fn run_fatal_stops() {
    crate::providers::fatal_stop_all();
}

pub use crate::estop::latch_and_stop;

/// May a ring-3 motor op run? An op on an image no provider gives wheels is
/// refused with a receipt instead of reaching a motor layer that has none.
/// The motor host's provider check; the kernel installs it before [`install`].
#[inline]
pub fn motor_served(toward_safe: bool, wheel: u32, tid: u32) -> bool {
    use crate::kind::Class;
    let class = if toward_safe { Class::Safe } else { Class::Reversible };
    crate::effect::admit_kind(crate::kind::KIND_MOTOR, class, wheel, tid).is_ok()
}

/// Set by [`install`]; read by [`gate_installed`].
static INSTALLED: AtomicBool = AtomicBool::new(false);
/// Set when [`install`] starts: it runs once.
static ENTERED: AtomicBool = AtomicBool::new(false);

/// Is the actuation gate in place? False until [`install`] has run, and
/// while any effect provider says its own gate is not
/// (`azos_ext_api::Provider::ready`). The loader and the driver supervisor
/// refuse to start ring-3 images while this is false: fail closed, as the
/// motor gate itself does. Lock-free: the exit path's respawn
/// (`kernel/src/drv_supervisor.rs`) asks it.
pub fn gate_installed() -> bool {
    INSTALLED.load(Ordering::Acquire) && crate::providers::all_ready()
}

/// The setters of the syscall layer's refusal, audit and e-stop seams, and
/// the two calls into it the core makes. The layer sits above this crate, so
/// the kernel, which links both, names them and hands them to [`install`].
pub struct Seams {
    pub cap_deny: fn(fn(kind_code: u8, target: u32, need_write: bool)),
    pub cap_deny_typed: fn(fn(kind_code: u8, reason_code: u32)),
    pub cap_deny_limiter: fn(now: fn() -> u64, window_ticks: u64, summary: fn(kind_code: u8, count: u32)),
    /// Writes the summary of every closed denial window; run by `sys-wdt`
    /// before each flush.
    pub cap_deny_flush: fn(),
    pub seccomp_audit: fn(fn(syscall_nr: u16)),
    pub exec_refused: fn(fn(action_code: u8, digest_head: u32)),
    pub topo_class_refused: fn(fn(site: u8, tid: u32)),
    /// Records a wait-graph boost held at the ring-3 floor.
    pub donation_floored: fn(tid: u32),
    pub estop: fn(fn()),
    /// May the caller write socket `fd` although containment is armed?
    pub link_send_exempt: fn(fd: i32) -> bool,
}

/// Install the seams every domain needs. Called once from `kernel_main`,
/// after the domain's own install.
pub fn install(seams: &Seams) {
    assert!(!ENTERED.swap(true, Ordering::AcqRel), "the actuation gate's install ran twice");
    // Hook: `crates/core/syscall` cannot depend on this crate.
    fn record_cap_denial(kind_code: u8, target: u32, need_write: bool) {
        crate::logger::log_safety_violation(
            crate::logger::SAFETY_CAP_DENIED,
            kind_code,
            // Write bit in bit 31: a refused write commands, a refused read does not.
            target | if need_write { 0x8000_0000 } else { 0 },
        );
    }
    (seams.cap_deny)(record_cap_denial);

    // Own code: a typed refusal resolved no object, so `detail = 0` on
    // `SAFETY_CAP_DENIED` would collide with an untyped Disk read denial.
    // The kind code is shared (`CapKind::denial_code`).
    fn record_cap_denial_typed(kind_code: u8, reason_code: u32) {
        crate::logger::log_safety_violation(
            crate::logger::SAFETY_CAP_DENIED_TYPED,
            kind_code,
            reason_code,
        );
    }
    (seams.cap_deny_typed)(record_cap_denial_typed);

    // The ring overwrites its oldest record, so a forged-handle loop is capped
    // and the rest become one summary when the window closes.
    fn record_cap_denials_suppressed(kind_code: u8, count: u32) {
        crate::logger::log_safety_violation(
            crate::logger::SAFETY_CAP_DENIED_SUPPRESSED,
            kind_code,
            count,
        );
    }
    (seams.cap_deny_limiter)(
        azos_time::now,
        azos_time::TIMER_FREQ,
        record_cap_denials_suppressed,
    );
    crate::sys_wdt::set_denial_flush_hook(seams.cap_deny_flush);

    // Audit-mode profiles let the syscall through and record it; an unbound
    // image is refused. Ring only, own budget per class, flushed with the watchdog.
    fn record_seccomp_audit(syscall_nr: u16) {
        crate::logger::log_safety_violation(
            crate::logger::SAFETY_SECCOMP_AUDIT,
            0,
            syscall_nr as u32,
        );
    }
    (seams.seccomp_audit)(record_seccomp_audit);
    fn record_exec_refused(action_code: u8, digest_head: u32) {
        crate::logger::log_safety_violation(
            crate::logger::SAFETY_EXEC_REFUSED,
            action_code,
            digest_head,
        );
    }
    (seams.exec_refused)(record_exec_refused);
    // A row names a class this build lacks. Ring only: `SYS_SPAWN_EX` is a syscall.
    fn record_topo_class_refused(site: u8, tid: u32) {
        crate::logger::log_safety_violation(
            crate::logger::SAFETY_TOPO_CLASS_REFUSED,
            site,
            tid,
        );
    }
    (seams.topo_class_refused)(record_topo_class_refused);
    // A wait-graph boost of a ring-3 task held at the ring-3 floor. Once per target.
    azos_sched::set_pi_floor_recorder(seams.donation_floored);
    kprintln!("[SAFETY] capability denials recorded to the flight recorder");

    // Same stop as the `PKT_ESTOP` handlers; the record's source differs.
    // Hook: `crates/core/syscall` cannot depend on the latch.
    fn ring3_estop() {
        // Read the clear BEFORE the latch: arming spends the stamp.
        let cleared_at = crate::estop::estop_cleared_at();
        // Names the latching tid and whether it followed a clear within seconds.
        // The stop is never refused for that.
        let (action, detail) = crate::estop::ring3_estop_record(
            azos_sched::current_task_tid(), cleared_at,
            azos_time::now());
        // Already latched: arm again, ring record only. A loop must not evict
        // the durable e-stop record or write the medium at syscall rate.
        if !crate::estop::estop_stop(action, detail) {
            return;
        }
        azos_records::kwarn!("[SAFETY] ESTOP from ring 3 — motors stopped, envelope latched");
        // Durable: an e-stop is often followed by the reset that drops an unflushed record.
        let _ = crate::logger::log_safety_violation_durable(
            crate::logger::SAFETY_ESTOP, action, detail);
    }
    (seams.estop)(ring3_estop);
    kprintln!("[SAFETY] ring-3 emergency stop armed (motor.estop)");

    #[cfg(feature = "effect-gate")]
    {
        // Holds an effect to the envelopes its data passed through.
        // Without `IPC_LABELS` the probe would only answer "none".
        if azos_ipc::endpoint::label::ENABLED {
            crate::effect_gate::set_provenance_probe(azos_ipc::endpoint::label::provenance_of);
        }
        crate::envelope::install(seams.link_send_exempt);
    }
    crate::providers::effects();
    INSTALLED.store(true, Ordering::Release);
}
