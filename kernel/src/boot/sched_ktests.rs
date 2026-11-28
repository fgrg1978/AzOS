// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A reservation for a task running on another hart is `Busy` and books nothing. Canary `canary=reserve-running-elsewhere`: admission does not look where the task runs.

use azos_ktest::skip;
use azos_sched::rt::{self, Reservation};
use azos_sched::rt_core::Refusal;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

const FAIR_PRIO: u32 = 18;
const NO_CPU: usize = usize::MAX;

static STOP: AtomicBool = AtomicBool::new(false);
static DONE: AtomicBool = AtomicBool::new(false);
static TID: AtomicU32 = AtomicU32::new(0);
static ON_CPU: AtomicUsize = AtomicUsize::new(NO_CPU);

/// Computes without a pause, publishing where it runs, free to leave its
/// first hart, until told to stop.
fn spinner(_: usize) {
    let tid = azos_sched::current_task_tid();
    azos_sched::scheduler::ktest_set_pin(tid, -1);
    TID.store(tid, Ordering::Release);
    while !STOP.load(Ordering::Acquire) {
        ON_CPU.store(azos_sched::smp::current_cpu_id(), Ordering::Release);
        core::hint::spin_loop();
    }
    DONE.store(true, Ordering::Release);
    azos_sched::task_exit();
}

fn budget(cpu_mask: u64) -> Reservation {
    Reservation { runtime_us: 100, period_us: 10_000, deadline_us: 0, cpu_mask, band: false, level: FAIR_PRIO }
}

azos_ktest::ktest_late! {
    fn reserve_refuses_a_task_running_elsewhere() {
        let n = azos_percpu::nr_cpu_ids();
        if n < 2 {
            return skip!("needs two harts");
        }
        let first = (0..n).find(|&c| c != azos_sched::smp::current_cpu_id()).ok_or("no other hart")?;
        STOP.store(false, Ordering::Release);
        DONE.store(false, Ordering::Release);
        TID.store(0, Ordering::Release);
        ON_CPU.store(NO_CPU, Ordering::Release);
        azos_sched::task_create_affinity("resv-elsewhere", spinner, 0, FAIR_PRIO, first as i8);
        crate::ktest::wait("the spinner never ran", || ON_CPU.load(Ordering::Acquire) != NO_CPU)?;
        let idx = azos_sched::idx_for_tid(TID.load(Ordering::Acquire)).ok_or("the spinner has no slot")?;
        // The spinner may have been moved between reading its hart and asking:
        // the answer only counts when it stayed.
        let mut verdict = Err("the spinner moved on every try");
        for _ in 0..4 {
            let x = ON_CPU.load(Ordering::Acquire);
            let y = (0..n).find(|&c| c != x).ok_or("no other hart")?;
            let got = rt::reserve(idx, budget(1 << y));
            let moved = ON_CPU.load(Ordering::Acquire) != x;
            if got.is_ok() {
                rt::ktest_release(idx);
            }
            if moved {
                continue;
            }
            // The refusal left nothing booked: the hart it runs on takes it.
            let leaked = got.is_err() && {
                let again = rt::reserve(idx, budget(1 << x));
                if again.is_ok() {
                    rt::ktest_release(idx);
                }
                again != Ok(x)
            };
            verdict = match (got, leaked) {
                (Err(Refusal::Busy), false) => Ok(()),
                (Err(Refusal::Busy), true) => Err("the refused reservation left a slot booked"),
                (Err(_), _) => Err("refused for another reason than Busy"),
                (Ok(_), _) => Err("a task running on another hart was admitted"),
            };
            break;
        }
        STOP.store(true, Ordering::Release);
        crate::ktest::wait("the spinner never stopped", || DONE.load(Ordering::Acquire))?;
        verdict
    }
}

fn leave_all(key: azos_sched::domain::Key) {
    while azos_sched::domain::live(key) != 0 {
        azos_sched::domain::leave(key);
    }
}

azos_ktest::ktest_late! {
    // Canary: drop `set_sweep_hook` at boot; the slot is retired and the handle never revoked.
    fn a_domain_wrap_revokes_the_handles_to_its_slot() {
        use azos_caps::cap::{targets::Domain, CapPerms};
        use azos_sched::domain;
        let me = azos_sched::current_task_tid();
        let first = domain::create().ok_or("no free Domain")?;
        let slot = domain::index(first);
        leave_all(first);
        if !domain::seed_gen(slot, domain::LAYOUT.gen_max() - 1) {
            return skip!("another task took the slot");
        }
        let last = domain::create().ok_or("no free Domain")?;
        if domain::index(last) != slot {
            leave_all(last);
            return skip!("another task took the slot");
        }
        let h = azos_caps::objref::grant_packed::<Domain>(me, CapPerms::READ, last).ok_or("no handle")?;
        leave_all(last);
        let mut held = [domain::NONE; 16];
        let mut n = 0;
        while azos_caps::cap_store::get(me, h, CapPerms::READ).is_ok() && n < held.len() {
            let Some(k) = domain::create() else { break };
            held[n] = k;
            n += 1;
        }
        let revoked = azos_caps::cap_store::get(me, h, CapPerms::READ).is_err();
        if !revoked {
            azos_caps::cap_store::revoke(me, h);
        }
        held[..n].iter().for_each(|&k| leave_all(k));
        if revoked { Ok(()) } else { Err("the wrap left a handle to the old Domain") }
    }
}

fn exits(_: usize) {
    azos_sched::task_exit();
}

azos_ktest::ktest_late! {
    // Canary `domain-orphan-root-canary`: the task starts in a root Domain.
    fn a_task_whose_parent_is_gone_is_refused() {
        let gone = u32::MAX;
        if azos_sched::idx_for_tid(gone).is_some() {
            return Err("the test tid names a task");
        }
        let init = azos_sched::filter::TaskInit { parent: gone, ..Default::default() };
        match azos_sched::try_task_create_init("orphan", exits, 0, FAIR_PRIO, -1, init) {
            None => Ok(()),
            Some(_) => Err("a task whose parent is gone started in an unbound root Domain"),
        }
    }
}
