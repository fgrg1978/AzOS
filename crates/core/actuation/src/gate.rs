// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Panic-path stop, the loader's gate flag, and the denial and e-stop seams.

use core::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "effect-gate")]
use azos_ipc::endpoint;
use azos_records::kprintln;

/// Lock-free: the panic handler and the timer interrupt call it.
#[inline]
pub fn run_panic_stops() {
    crate::providers::panic_stop_all();
}

pub fn run_fatal_stops() {
    crate::providers::fatal_stop_all();
}

pub use crate::estop::latch_and_stop;
use crate::fault_stop::{self, Outcome};

/// False, and a receipt is recorded, when no provider serves this motor.
#[inline]
pub fn motor_served(toward_safe: bool, wheel: u32, tid: u32) -> bool {
    use crate::kind::Class;
    let class = if toward_safe { Class::Safe } else { Class::Reversible };
    crate::effect::admit_kind(crate::kind::KIND_MOTOR, class, wheel, tid).is_ok()
}

static INSTALLED: AtomicBool = AtomicBool::new(false);
static ENTERED: AtomicBool = AtomicBool::new(false);

/// False until [`install`], and while any provider says it is not ready.
pub fn gate_installed() -> bool {
    INSTALLED.load(Ordering::Acquire) && crate::providers::all_ready()
}

/// Syscall-layer hooks. The kernel installs them; this crate cannot name that layer.
pub struct Seams {
    pub cap_deny: fn(fn(kind_code: u8, target: u32, need_write: bool)),
    pub cap_deny_typed: fn(fn(kind_code: u8, reason_code: u32)),
    pub cap_deny_limiter: fn(now: fn() -> u64, window_ticks: u64, summary: fn(kind_code: u8, count: u32)),
    /// `sys-wdt` runs this before each flush, so a closed window still writes its summary.
    pub cap_deny_flush: fn(),
    pub seccomp_audit: fn(fn(syscall_nr: u16)),
    pub exec_refused: fn(fn(action_code: u8, digest_head: u32)),
    pub topo_class_refused: fn(fn(site: u8, tid: u32)),
    pub donation_floored: fn(tid: u32),
    /// Make a ring-3 `motor.estop` run [`ring3_estop`].
    pub arm_ring3_estop: fn(),
    /// May the caller write socket `fd` although containment is armed?
    pub link_send_exempt: fn(fd: i32) -> bool,
}

/// Preemption off around a write and its second look: a task switched out between them would leave the write standing for a quantum while the stop had already run.
fn run_critical(f: &mut dyn FnMut()) {
    let _off = azos_sync::critical_section();
    f();
}

/// A ring-3 `motor.estop`: `fault_stop::by_program`, and its console line.
pub fn ring3_estop() -> Outcome {
    let did = fault_stop::by_program(azos_sched::current_task_tid());
    match did {
        Outcome::Stopped => azos_records::kwarn!("[SAFETY] ESTOP from ring 3 — motors stopped, envelope latched"),
        Outcome::Landing { first: true } => azos_records::kwarn!("[SAFETY] ESTOP from ring 3 in the air — landing, latched once down"),
        Outcome::Held | Outcome::Landing { first: false } => {}
    }
    did
}

pub fn install(seams: &Seams) {
    assert!(!ENTERED.swap(true, Ordering::AcqRel), "the actuation gate's install ran twice");
    azos_common::order::set_critical(run_critical);
    azos_common::envelope::set_setting_hold(|s| fault_stop::holds_setting(azos_sched::current_task_tid(), s));
    // `SAFETY_CAP_DENIED`: the denied caller will not report itself.
    fn record_cap_denial(kind_code: u8, target: u32, need_write: bool) {
        crate::logger::log_safety_violation(
            crate::logger::SAFETY_CAP_DENIED,
            kind_code,
            // Write rides in the top bit: a refused write commands, a refused read does not.
            target | if need_write { 0x8000_0000 } else { 0 },
        );
    }
    (seams.cap_deny)(record_cap_denial);

    // Own code, not a reuse of `SAFETY_CAP_DENIED`: an unmeasured `detail = 0` would match a real untyped Power denial.
    fn record_cap_denial_typed(kind_code: u8, reason_code: u32) {
        crate::logger::log_safety_violation(
            crate::logger::SAFETY_CAP_DENIED_TYPED,
            kind_code,
            reason_code,
        );
    }
    (seams.cap_deny_typed)(record_cap_denial_typed);

    // The ring drops its oldest record, so the overflow is one summary. The clock and the summary are installed together.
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

    // Ring only, own budget per class, flushed with the watchdog: never a synchronous write on the syscall path.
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
    azos_sched::process::set_foreign_interp_recorder(crate::logger::record_foreign_interp);
    fn record_topo_class_refused(site: u8, tid: u32) {
        crate::logger::log_safety_violation(
            crate::logger::SAFETY_TOPO_CLASS_REFUSED,
            site,
            tid,
        );
    }
    (seams.topo_class_refused)(record_topo_class_refused);
    azos_sched::set_pi_floor_recorder(seams.donation_floored);
    kprintln!("[SAFETY] capability denials recorded to the flight recorder");

    (seams.arm_ring3_estop)();
    kprintln!("[SAFETY] ring-3 emergency stop armed (motor.estop)");

    #[cfg(feature = "effect-gate")]
    {
        // Without `IPC_LABELS` no task has a label, and the probe would only answer "none".
        if endpoint::label::ENABLED {
            crate::effect_gate::set_provenance_probe(endpoint::label::provenance_of);
        }
        crate::envelope::install(seams.link_send_exempt);
    }
    crate::providers::effects();
    INSTALLED.store(true, Ordering::Release);
}
