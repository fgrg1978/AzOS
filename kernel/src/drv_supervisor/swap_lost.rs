// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Runtime name `swap-flip-kill`: the component manager is swapped and its successor is stopped inside the flip
//! ([`super::swap`]). The death is the manager's: the old server and the successor both end, the manager is restarted,
//! and the buzzer it starts answers again.

use super::*;

/// How long the manager and the buzzer may take to serve at boot.
const SETUP_MS: u64 = 60_000;
/// How long each step after the swap request may take (TCG, loaded host).
const STEP_MS: u64 = 60_000;

/// The successor stopped in the flip; 0 until then. Only the first flip is touched.
static KILLED: AtomicU32 = AtomicU32::new(0);

pub(crate) fn start() {
    let cpu = i8::from(azos_percpu::cpu_online(1));
    azos_sched::task_create_affinity("swap-flip-smoke", run, 0, azos_sched::DEFAULT_PRIORITY, cpu);
}

/// Between the flip's mark and the rebind: stop `new` and wait until it is gone, so its death lands in the flip.
pub(super) fn stop_in_flip(new: u32) {
    if KILLED.compare_exchange(0, new, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return;
    }
    azos_sched::scheduler::task_stop(new, true, azos_abi::ushell::StopReason::SUPERVISOR);
    let limit = SwapLimit::begin(now(), azos_syscall::sleep::ms_to_ticks(SWAP_LIMIT_MS));
    let _ = limit.wait(now, || azos_syscall::sleep::sleep_ms(1), || azos_sched::idx_for_tid(new).is_none().then_some(()));
}

fn manager() -> Option<(usize, SupEntry)> {
    (0..MAX_SUPERVISED).filter_map(|s| sup_entry(s).map(|e| (s, e))).find(|(_, e)| is_manager(e.image()))
}

fn serving_as(e: &SupEntry, not: [u32; 2]) -> bool {
    e.state == SupState::Serving && e.tid != 0 && !not.contains(&e.tid)
}

fn within(ms: u64, mut done: impl FnMut() -> bool) -> bool {
    let t0 = now();
    loop {
        if done() {
            return true;
        }
        if now() - t0 > ms * ticks_per_ms() {
            return false;
        }
        azos_syscall::sleep::sleep_ms(20);
    }
}

fn run(_: usize) {
    let up = || manager().is_some_and(|(_, e)| serving_as(&e, [0, 0])) && crate::buzzer::buzzer_off();
    if !within(SETUP_MS, up) {
        kprintln!("[SWAPLOST] FAIL setup: the manager and the buzzer are not serving within {} ms", SETUP_MS);
        return;
    }
    let Some((slot, m)) = manager() else { return };
    let old = m.tid;
    if !azos_sched::supervisor::sup_request_swap(slot) {
        kprintln!("[SWAPLOST] FAIL the swap of the manager tid={} was refused", old);
        return;
    }
    kprintln!("[SWAPLOST] swap of the manager tid={} asked", old);
    if !within(STEP_MS, || KILLED.load(Ordering::Acquire) != 0) {
        kprintln!("[SWAPLOST] FAIL no successor of tid={} reached the flip within {} ms", old, STEP_MS);
        return;
    }
    let killed = KILLED.load(Ordering::Acquire);
    if !within(STEP_MS, || azos_sched::idx_for_tid(old).is_none()) {
        kprintln!("[SWAPLOST] FAIL the old server tid={} still runs after its successor tid={} died in the flip", old, killed);
        return;
    }
    let back = || manager().is_some_and(|(_, e)| serving_as(&e, [old, killed])) && crate::buzzer::buzzer_off();
    if !within(STEP_MS, back) {
        kprintln!("[SWAPLOST] FAIL after the lost flip no manager serves, or the buzzer does not answer, within {} ms", STEP_MS);
        return;
    }
    let heir = manager().map_or(0, |(_, e)| e.tid);
    kprintln!("[SWAPLOST] PASS: successor tid={} died in the flip, tid={} ended, tid={} serves and the buzzer answers",
              killed, old, heir);
}
