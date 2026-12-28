// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A reservation for a task running on another hart is `Busy` and books nothing. Canary `canary=reserve-running-elsewhere`: admission does not look where the task runs.
//! A spawned child whose reservation names one hart never runs elsewhere before it is booked.

use azos_ktest::skip;
use azos_sched::rt::{self, Reservation};
use azos_sched::rt_core::{self, Refusal};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

const FAIR_PRIO: u32 = 18;
const NO_CPU: usize = usize::MAX;
/// Spinners the reservation test starts at most; the other harts are tried in turn, round again when there are fewer.
const TRIES: usize = 8;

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

enum Ask {
    Moved,
    Admitted,
    Other,
    Leaked,
    Held,
}

/// Starts a spinner on `first` and returns its slot once it runs.
fn start_spinner(first: usize) -> Result<usize, &'static str> {
    STOP.store(false, Ordering::Release);
    DONE.store(false, Ordering::Release);
    TID.store(0, Ordering::Release);
    ON_CPU.store(NO_CPU, Ordering::Release);
    azos_sched::task_create_affinity("resv-elsewhere", spinner, 0, FAIR_PRIO, first as i8);
    crate::ktest::wait("the spinner never ran", || ON_CPU.load(Ordering::Acquire) != NO_CPU)?;
    azos_sched::idx_for_tid(TID.load(Ordering::Acquire)).ok_or("the spinner has no slot")
}

/// The spinner's own exit gives its reservation back; nothing releases it from another hart.
fn stop_spinner() -> Result<(), &'static str> {
    STOP.store(true, Ordering::Release);
    crate::ktest::wait("the spinner never stopped", || DONE.load(Ordering::Acquire))
}

/// Asks for a slot on a hart the spinner is not on, then checks the refusal booked nothing.
/// The answer only counts while the spinner stayed on its hart.
fn ask(n: usize, idx: usize) -> Result<Ask, &'static str> {
    let x = ON_CPU.load(Ordering::Acquire);
    if rt::ktest_running_on(idx) != Some(x) {
        return Ok(Ask::Moved);
    }
    let y = (0..n).find(|&c| c != x).ok_or("no other hart")?;
    let got = rt::reserve(idx, budget(1 << y));
    if ON_CPU.load(Ordering::Acquire) != x {
        return Ok(Ask::Moved);
    }
    match got {
        Err(Refusal::Busy) => {}
        Err(_) => return Ok(Ask::Other),
        Ok(_) => return Ok(Ask::Admitted),
    }
    let again = rt::reserve(idx, budget(1 << x));
    if ON_CPU.load(Ordering::Acquire) != x {
        return Ok(Ask::Moved);
    }
    Ok(if again == Ok(x) { Ask::Held } else { Ask::Leaked })
}

azos_ktest::ktest_late! {
    fn reserve_refuses_a_task_running_elsewhere() {
        let n = azos_percpu::nr_cpu_ids();
        if n < 2 {
            return skip!("needs two harts");
        }
        let here = azos_sched::smp::current_cpu_id();
        // A spinner preempted or moved at the instant of the question is not running anywhere, and
        // admitting it is right. A broken check admits it every time. Each try starts on another
        // hart, the last first: a hart that also runs a periodic real-time task preempts it too often.
        let mut verdict = Err("the spinner moved on every try");
        for first in (0..n).rev().filter(|&c| c != here).cycle().take(TRIES) {
            let idx = start_spinner(first)?;
            let answer = ask(n, idx);
            stop_spinner()?;
            match answer? {
                Ask::Moved => {}
                Ask::Admitted => verdict = Err("a task running on another hart was admitted"),
                Ask::Other => return Err("refused for another reason than Busy"),
                Ask::Leaked => return Err("the refused reservation left a slot booked"),
                Ask::Held => return Ok(()),
            }
        }
        verdict
    }
}

/// ELF header and one `PT_LOAD` (R+X, 16 bytes), the entry in it. It loads; the child is stopped before its first instruction.
fn loadable_image() -> [u8; 144] {
    const ENTRY: u64 = 0x10000;
    let mut b = [0u8; 144];
    b[..6].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1]);
    b[16..18].copy_from_slice(&2u16.to_le_bytes());
    b[18..20].copy_from_slice(&<azos_arch::ArchImpl as azos_arch_api::ArchPlatform>::ELF_MACHINE.to_le_bytes());
    b[24..32].copy_from_slice(&ENTRY.to_le_bytes());
    b[32..40].copy_from_slice(&64u64.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&1u16.to_le_bytes());
    b[64..68].copy_from_slice(&1u32.to_le_bytes());
    b[68..72].copy_from_slice(&5u32.to_le_bytes());
    b[72..80].copy_from_slice(&128u64.to_le_bytes());
    b[80..88].copy_from_slice(&ENTRY.to_le_bytes());
    b[96..104].copy_from_slice(&16u64.to_le_bytes());
    b[104..112].copy_from_slice(&16u64.to_le_bytes());
    b[112..120].copy_from_slice(&(azos_arch::PAGE_SIZE as u64).to_le_bytes());
    b
}

fn prepare_child(pin: i8) -> Result<azos_sched::spawn::SpawnPrepared, &'static str> {
    let mem = azos_sched::process::MemSpec {
        limit: 0, locked: false, row: 0, instances: 0, huge_mib: 0, kmem_kib: 0, partition: 0, ceiling: 0, wide_va: false,
    };
    azos_sched::spawn::spawn_prepare(
        azos_sched::spawn::ElfImage::Bytes(&loadable_image()),
        azos_sched::filter::SyscallFilter::disabled(),
        "HELD.ELF", None, mem, azos_abi::personality::PersonalityId::NATIVE, false, pin, false,
        azos_sched::row_gate::Seat::Own,
    ).map_err(|_| "the image was not prepared")
}

azos_ktest::ktest_late! {
    fn a_spawned_child_is_booked_on_the_hart_its_row_names() {
        if !azos_limits::SCHED_CLASS_DL {
            return skip!("needs deadline reservations");
        }
        let n = azos_percpu::nr_cpu_ids();
        let same_class = (1..n).find(|&h| azos_sched::topo::class(h) == azos_sched::topo::class(0));
        for mask in (0..n).map(|h| 1u64 << h).chain(same_class.map(|h| 1 | (1u64 << h))) {
            let child = prepare_child(rt_core::sole_hart_pin(mask))?;
            let tid = child.tid();
            let idx = azos_sched::idx_for_tid(tid).ok_or("the child has no slot")?;
            let hart = rt::reserve(idx, budget(mask)).map_err(|_| "reservation refused before release")?;
            if mask & (1 << hart) == 0 {
                return Err("booked outside the reservation mask");
            }
            // Even a forced stop's wake-all must leave the prepared child off every queue.
            azos_sched::scheduler::task_stop(tid, true, azos_sched::scheduler::StopReason::RESOURCE);
            azos_sched::task_yield();
            if !azos_sched::scheduler::ktest_spawn_held(tid) {
                return Err("prepared child became runnable before release");
            }
            if !azos_sched::spawn::spawn_release(child) {
                return Err("creator could not release its child");
            }
            expect_resource_stop(tid)?;
        }
        Ok(())
    }
}

fn expect_resource_stop(tid: u32) -> Result<(), &'static str> {
    crate::ktest::wait("child never exited", || azos_sched::idx_for_tid(tid).is_none())?;
    let note = azos_sched::scheduler::take_exit_note_for(azos_sched::current_task_tid(), tid);
    let stop = azos_abi::exit_note::ExitNote::Stopped {
        forced: true, reason: azos_sched::scheduler::StopReason::RESOURCE,
    };
    if note.ok() == Some((tid, stop.code())) { Ok(()) } else { Err("child did not take its forced stop") }
}

azos_ktest::ktest_late! {
    fn dropping_a_prepared_spawn_reaps_the_child() {
        let child = prepare_child(-1)?;
        let tid = child.tid();
        if !azos_sched::scheduler::ktest_spawn_held(tid) {
            return Err("unpinned child ran during prepare");
        }
        drop(child);
        expect_resource_stop(tid)
    }
}

azos_ktest::ktest_late! {
    fn an_unreleased_child_ends_with_its_creator() {
        static CHILD: AtomicU32 = AtomicU32::new(0);
        fn parent(_: usize) {
            if let Ok(child) = prepare_child(-1) {
                CHILD.store(child.tid(), Ordering::Release);
                // Kernel exit does not unwind its stack or drop this handle.
                azos_sched::task_exit();
            }
        }
        CHILD.store(0, Ordering::Release);
        azos_sched::task_create_affinity("held-parent", parent, 0, FAIR_PRIO, -1);
        crate::ktest::wait("parent never prepared its child", || CHILD.load(Ordering::Acquire) != 0)?;
        let tid = CHILD.load(Ordering::Acquire);
        crate::ktest::wait("parent exit stranded its held child", || azos_sched::idx_for_tid(tid).is_none())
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
