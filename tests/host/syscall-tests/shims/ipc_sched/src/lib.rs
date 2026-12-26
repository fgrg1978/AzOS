// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One caller identity: `current_task_tid` and `current_user_pt` forward to `shims/sched`. A second identity would let TID 0 pass a stranger-is-refused test.
//! The pool (`idx_for_tid`, `shim_bind`) stays `cap_test_sched`'s. That is a slot table, and `ring3_with_table` binds it.

pub use cap_test_sched::*;
pub fn wake_irq_enter(_line: u32) {}
pub fn wake_irq_leave() {}

/// `irq_bind.rs` tells the freezer an interrupt reached a row: never frozen here.
pub mod scheduler {
    /// No task the endpoint layer knows has begun to exit.
    pub fn slot_is_exiting(_idx: usize) -> bool {
        false
    }
    pub mod freezer {
        pub fn pending() -> bool {
            false
        }
        pub fn irq_delivered(_owner: u32) {}
    }
    pub mod irq_time {
        pub fn note(_owner: u32) {}
    }
}

pub fn current_task_tid() -> u32 {
    syscall_test_sched::current_task_tid()
}

/// A host task is its own process unless a test calls `set_current_proc_tid`.
pub fn current_proc_tid() -> u32 {
    syscall_test_sched::current_proc_tid()
}

/// The one futex `syscall_test_sched` models, so a pipe-section wake reaches a sleeper parked there.
pub mod futex {
    pub use syscall_test_sched::futex::{wake_key, Key};
}

pub fn current_user_pt() -> usize {
    syscall_test_sched::current_user_pt()
}

pub fn wake_fast_ipc_server(_server_tid: u32) {}

/// The same budget `handlers.rs` charges, so the two agree.
pub fn mm_charge(pages: u32) -> bool {
    syscall_test_sched::mm_charge(pages)
}

pub fn mm_discharge(pages: u32) {
    syscall_test_sched::mm_discharge(pages)
}

pub fn mm_discharge_tid(tid: u32, pages: u32) {
    syscall_test_sched::mm_discharge_tid(tid, pages)
}

/// Only the running task's Domain has a budget. A charge to any other is not counted and never refused.
fn is_current_domain(key: u32) -> bool {
    !is_unregistered(key)
        && cap_test_sched::idx_for_tid(syscall_test_sched::current_task_tid()).is_some_and(|i| task_domain(i) == key)
}

/// Keys for TIDs no slot holds bill nothing.
static UNREGISTERED: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());

fn is_unregistered(key: u32) -> bool {
    UNREGISTERED.lock().unwrap_or_else(|e| e.into_inner()).contains(&key)
}

pub fn thread_pins_memory(tid: u32) -> bool {
    syscall_test_sched::thread_pins_memory(tid)
}

pub fn mm_charge_domain(key: u32, pages: u32) -> bool {
    !is_current_domain(key) || syscall_test_sched::mm_charge(pages)
}

pub fn mm_charge_restore_domain(key: u32) {
    if is_current_domain(key) {
        syscall_test_sched::mm_charge_restore(1)
    }
}

pub fn mm_discharge_domain(key: u32, pages: u32) {
    if is_current_domain(key) {
        syscall_test_sched::mm_discharge(pages)
    }
}

/// `IRQ_THREADED` is on, so every task holds a hard reservation on [`set_reservation_cpu`]. Without the option these functions are not reached.
pub mod rt {
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum IrqScRefusal {
        NoReservation,
    }

    static CPU: AtomicUsize = AtomicUsize::new(0);

    pub fn set_reservation_cpu(cpu: usize) {
        CPU.store(cpu, Ordering::SeqCst);
    }

    pub fn irq_attach(_tid: u32) -> Result<(usize, bool), IrqScRefusal> {
        Ok((CPU.load(Ordering::SeqCst), false))
    }
    pub fn irq_detach(_tid: u32) {}
}

pub mod wait {
    /// Recorded as `(tid, port_ref)`, the `WaitReason::Port` value the predicate matches.
    pub fn wake_port_waiter(tid: u32, port_ref: u32) {
        super::PORT_WAITER_WAKES.lock().unwrap_or_else(|e| e.into_inner()).push((tid, port_ref));
    }

    /// `WaitReason::Timer`, drained by `shim_take_port_timed_wakes`.
    pub fn wake_port_timed_waiter(tid: u32) {
        super::PORT_TIMED_WAKES.lock().unwrap_or_else(|e| e.into_inner()).push(tid);
    }

}

// Wakes are recorded. A block is `todo!()`, and unknown priority skips the boost.

static WQ_WAKES: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());

pub fn shim_take_wq_wakes() -> Vec<u32> {
    std::mem::take(&mut *WQ_WAKES.lock().unwrap_or_else(|e| e.into_inner()))
}

pub fn wq_wake_by_tid(tid: u32) {
    WQ_WAKES.lock().unwrap_or_else(|e| e.into_inner()).push(tid);
}

pub fn wq_block_current() {
    todo!("not reached by any test in this crate")
}

pub fn current_task_killed() -> bool {
    false
}

pub fn task_priority(_tid: u32) -> Option<u32> {
    None
}


pub fn shim_port_waiter_wakes() -> Vec<(u32, u32)> {
    PORT_WAITER_WAKES.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

static PORT_WAITER_WAKES: std::sync::Mutex<Vec<(u32, u32)>> = std::sync::Mutex::new(Vec::new());


pub fn shim_take_port_timed_wakes() -> Vec<u32> {
    std::mem::take(&mut *PORT_TIMED_WAKES.lock().unwrap_or_else(|e| e.into_inner()))
}

static PORT_TIMED_WAKES: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());

/// No thread groups unless a test calls `shim_set_member`. That thread then shares the leader's table.
pub mod group {
    pub fn lead_of_idx(idx: usize) -> u32 { syscall_test_sched::group::shim_leader_of(cap_test_sched::tid_at_slot(idx)).unwrap_or(0) }
    pub fn any_groups() -> bool { syscall_test_sched::group::any_groups() }
    pub fn proc_of(idx: usize, tid: u32) -> u32 {
        match lead_of_idx(idx) {
            0 => proc_tid(tid),
            lead => lead,
        }
    }
    pub fn proc_tid(tid: u32) -> u32 { syscall_test_sched::group::proc_tid(tid) }
    pub fn any_member(leader: u32, f: impl Fn(u32) -> bool) -> bool { syscall_test_sched::group::any_member(leader, f) }
    pub fn live_members(_leader: u32) -> u32 { 1 }
    pub fn current_group_ending() -> bool { false }
    pub fn set_current_clear_tid(_addr: u64) {}
    pub struct MmGuard;
    pub fn mm_lock() -> MmGuard { MmGuard }
}

/// The real Domain the task is in, for a test that asked for it (`shim_caps_see_domains`), else one of its own. A thread of another task resolves to the leader's table.
pub fn task_domain(idx: usize) -> u32 {
    let bound = syscall_test_sched::task_domain(cap_test_sched::tid_at_slot(idx) as usize);
    if bound != 0 && syscall_test_sched::caps_see_domains() {
        return bound;
    }
    let lead = syscall_test_sched::group::table_lead_of_idx(idx);
    let table = if lead != 0 { cap_test_sched::idx_for_tid(lead).unwrap_or(idx) } else { idx };
    // The generation is the TID that owns the table, as a fresh domain's is.
    let owner = if lead != 0 { lead } else { cap_test_sched::tid_at_slot(idx) };
    ((owner & 0xFFFF).max(1) << 16) | table as u32
}

pub fn domain_shared(_tid: u32) -> bool {
    false
}

/// Mirrors `azos_sched::domain_of_tid`. No slot is reused under a read here.
pub fn domain_of_tid(tid: u32) -> u32 {
    idx_for_tid(tid).map_or(domain::NONE, task_domain)
}

/// A TID no slot holds is keyed by the TID itself. Tests name tasks they never register.
pub fn tid_domain(tid: u32) -> Option<u32> {
    if tid == 0 {
        return None;
    }
    Some(idx_for_tid(tid).map_or_else(
        || {
            let mut u = UNREGISTERED.lock().unwrap_or_else(|e| e.into_inner());
            if !u.contains(&tid) {
                u.push(tid);
            }
            tid
        },
        task_domain,
    ))
}

/// A thread's pin is charged to its process's Domain.
pub fn domain_pinning_task(key: u32) -> Option<u32> {
    syscall_test_sched::shim_pinning_tasks().into_iter().find(|&t| {
        let proc = syscall_test_sched::group::shim_leader_of(t).unwrap_or(t);
        tid_domain(proc) == Some(key)
    })
}

/// No address space is known here, so a mapping matches by Domain alone.
pub fn task_space_root(_tid: u32) -> usize {
    0
}

pub mod domain {
    pub const NONE: u32 = 0;
    pub use syscall_test_sched::domain::{close_out, left_loans, order_on, order_withdrawal, withdrawal, Withdrawal};
    pub fn index(key: u32) -> usize {
        if syscall_test_sched::caps_see_domains() {
            return syscall_test_sched::domain::index(key);
        }
        (key & 0xFFFF) as usize
    }
    /// The Domains of [`shim_copy_domain`]: copy, original.
    static COPIES: std::sync::Mutex<Vec<(u32, u32)>> = std::sync::Mutex::new(Vec::new());

    /// The Domain `child` is a fork's copy of `parent`; `parent == 0`: it is not one.
    pub fn shim_copy_domain(child: u32, parent: u32) {
        let mut v = COPIES.lock().unwrap_or_else(|e| e.into_inner());
        v.retain(|&(c, _)| c != child);
        if parent != 0 {
            v.push((child, parent));
        }
    }

    static BORROW_FULL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    /// Every account of borrowed memory is full, or none is: no Domain has a ceiling of its own here.
    pub fn shim_borrow_full(full: bool) {
        BORROW_FULL.store(full, std::sync::atomic::Ordering::SeqCst);
    }
    pub fn borrow(_key: u32, _pages: u32) -> bool {
        !BORROW_FULL.load(std::sync::atomic::Ordering::SeqCst)
    }
    pub fn borrow_end(_key: u32, _pages: u32) {}
    /// The share of objects `key` counts in.
    pub fn objects_of(key: u32) -> u64 {
        COPIES.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|&&(c, _)| c == key).map_or(key, |&(_, p)| p).into()
    }
    /// As `azos_sched::domain` for a Domain it knows; a task a test put in none is in one that closes nothing.
    pub fn keeps_table(key: u32) -> bool {
        live(key) == 0 || !syscall_test_sched::caps_see_domains() || syscall_test_sched::domain::keeps_table(key)
    }
    /// Members of the domain `key`: 0 once another took its index.
    pub fn live(key: u32) -> u32 {
        if syscall_test_sched::caps_see_domains() {
            return syscall_test_sched::domain::live(key);
        }
        u32::from(key != NONE && super::task_domain(index(key)) == key)
    }
}

/// Shadows `cap_test_sched`, which has no calling task.
pub fn current_task_slot() -> Option<(usize, u32)> {
    let tid = current_task_tid();
    cap_test_sched::idx_for_tid(tid).map(|i| (i, tid))
}
