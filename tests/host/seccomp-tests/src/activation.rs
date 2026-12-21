// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use crate::filter::FilterVerdict;
use crate::scheduler;
use crate::seccomp::*;
use azos_syscall_numbers::numbers as real;

/// One static "current task" behind every test in this module.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(super) fn fresh() -> std::sync::MutexGuard<'static, ()> {
    let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    scheduler::reset_for_test();
    g
}

#[test]
fn activating_a_profile_confines_the_task() {
    let _g = fresh();
    assert_eq!(activate_profile(PROFILE_MINIMAL), 0);
    let f = scheduler::current_syscall_filter();
    assert!(f.enabled);
    assert!(f.is_allowed(real::SYS_EXIT as u16));
    assert!(!f.is_allowed(real::SYS_SPAWN_EX as u16));
}

/// The one-way property: a confined task cannot widen its own sandbox,
/// which matters because a restricted task can call the filter op again.
#[test]
fn a_filter_cannot_be_replaced_or_removed() {
    let _g = fresh();
    assert_eq!(activate_profile(PROFILE_MINIMAL), 0);
    assert_eq!(
        activate_profile(PROFILE_UNRESTRICTED), SECCOMP_E_ALREADY,
        "a confined task must not be able to ask for no sandbox",
    );
    assert_eq!(
        activate_profile(PROFILE_MINIMAL), SECCOMP_E_ALREADY,
        "nor to install it again",
    );
    let f = scheduler::current_syscall_filter();
    assert!(!f.is_allowed(real::SYS_SPAWN_EX as u16), "MINIMAL still in force");
}

/// The unknown-id check runs before anything is installed: a request the
/// kernel could not honour must leave the task exactly as it was.
#[test]
fn an_unknown_id_installs_nothing_and_says_so() {
    let _g = fresh();
    assert_eq!(activate_profile(7), SECCOMP_E_BADPROFILE);
    assert!(!scheduler::current_syscall_filter().enabled, "nothing was installed");
    // And the gate was not burned: a real profile still applies.
    assert_eq!(activate_profile(PROFILE_MINIMAL), 0);
    assert!(scheduler::current_syscall_filter().is_allowed(real::SYS_EXIT as u16));
}

/// Documents the trap the module header warns about: asking for
/// UNRESTRICTED returns 0 without confining anything, and does **not**
/// burn the one-way gate. A 0 from `activate_profile` is not on its own
/// proof that a task is now sandboxed.
#[test]
fn unrestricted_returns_success_without_confining() {
    let _g = fresh();
    assert_eq!(activate_profile(PROFILE_UNRESTRICTED), 0);
    assert!(!scheduler::current_syscall_filter().enabled);
    assert_eq!(activate_profile(PROFILE_MINIMAL), 0, "the gate was not burned");
    assert!(scheduler::current_syscall_filter().enabled);
}

// ── Image profiles, installed at exec ───────────────────────────────
//
// These share the static "current task" above, so they live in this
// module and take the same lock.

/// The exec path installs the row the loaded BYTES are bound to, and what it
/// installs refuses a call outside the row.
#[test]
fn exec_installs_the_profile_of_the_image_it_loads() {
    let _g = fresh();
    let bytes = crate::image_profiles::shipped_elf("UHELLO.ELF");
    let p = image_for_digest(&image_digest(&bytes)).expect("uhello's bytes are bound to a row");
    assert_eq!(p.image, "UHELLO.ELF");
    assert_eq!(install_image_profile(p), 0);
    let f = scheduler::current_syscall_filter();
    assert!(f.enabled, "an installed image profile must have the filter ON");
    assert!(!f.audit, "UHELLO.ELF is not an audit row");
    assert_eq!(f.verdict(real::SYS_INVOKE as u16), FilterVerdict::Allow);
    assert_eq!(
        f.verdict(real::SYS_GETPID as u16),
        FilterVerdict::Deny,
        "getpid is outside UHELLO.ELF's profile",
    );
    assert_eq!(
        f.verdict(real::SYS_IPC_CALL as u16),
        FilterVerdict::Deny,
        "the fast IPC call is outside UHELLO.ELF's profile: uhello issues it to see it refused",
    );
}

/// An audit row installs an audit filter: the unlisted probe goes through
/// to be recorded, a listed call is plainly allowed.
#[test]
fn an_audit_row_installs_an_allow_and_record_filter() {
    let _g = fresh();
    let bytes = crate::image_profiles::shipped_elf("CAPTEST.ELF");
    let p = image_for_digest(&image_digest(&bytes)).expect("captest's bytes are bound to a row");
    assert_eq!(install_image_profile(p), 0);
    let f = scheduler::current_syscall_filter();
    assert!(f.enabled && f.audit, "CAPTEST.ELF's filter must be on and in audit mode");
    assert_eq!(f.verdict(116), FilterVerdict::Audit, "the retired SYS_CAP_GRANT probe");
    assert_eq!(f.verdict(real::SYS_CAP_INFO as u16), FilterVerdict::Allow);
}

/// One-way across exec, the rule Linux applies to a seccomp filter across
/// `execve`: a task already confined keeps its own filter, even when the
/// image it execs is bound to a wider row, and does not pick up that row's
/// audit mode.
#[test]
fn exec_never_replaces_a_filter_already_in_force() {
    let _g = fresh();
    assert_eq!(activate_profile(PROFILE_MINIMAL), 0);
    let abitest = crate::row("ABITEST.ELF");
    assert_eq!(install_image_profile(abitest), SECCOMP_E_ALREADY);
    let f = scheduler::current_syscall_filter();
    assert_eq!(
        f.op_verdict(azos_abi::cap::CapKind::Domain as u8, azos_abi::invoke::CLASS_WAIT),
        FilterVerdict::Deny,
        "ABITEST.ELF's wider profile must not replace MINIMAL",
    );
    assert!(!f.audit, "nor switch MINIMAL to audit mode");
}

// ── Spawn: the child's filter ─────────

/// **The child runs under its image's row, not the caller's.** The caller
/// here is confined by ABITEST.ELF's row, audit mode, getpid allowed: the
/// process the `userspace: ABI conformance` scenario spawns from. The child
/// is uhello, whose row refuses getpid and is not in audit mode. A plan
/// that took the caller's filter would allow getpid and audit; one with no
/// filter would allow everything. Planning installs nothing on the caller.
#[test]
fn a_spawned_child_runs_under_its_images_row_not_the_callers() {
    use crate::spawn_policy::plan_spawn;
    let _g = fresh();
    let abitest = crate::row("ABITEST.ELF");
    assert_eq!(install_image_profile(abitest), 0);
    let getpid = real::SYS_GETPID as u16;
    assert_eq!(
        scheduler::current_syscall_filter().verdict(getpid),
        FilterVerdict::Allow,
        "the check discriminates only while the caller's row allows getpid",
    );

    let bytes = crate::image_profiles::shipped_elf("UHELLO.ELF");
    let plan = plan_spawn(&image_digest(&bytes)).expect("uhello's bytes are bound to a row");
    assert_eq!(plan.profile.image, "UHELLO.ELF");
    let f = plan.filter;
    assert!(f.enabled, "the child's filter must be on");
    assert!(!f.audit, "UHELLO.ELF is not an audit row; the caller's is");
    assert_eq!(f.verdict(getpid), FilterVerdict::Deny, "getpid is outside UHELLO.ELF's row");
    assert_eq!(f.verdict(real::SYS_INVOKE as u16), FilterVerdict::Allow);

    let caller = scheduler::current_syscall_filter();
    assert!(caller.enabled && caller.audit, "planning a spawn must not touch the caller's filter");
    assert_eq!(caller.verdict(getpid), FilterVerdict::Allow);
}
