// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A real-time request that names no CPU is admitted wherever there is room, and only on the CPU the task runs on by then.

#[path = "../../../../crates/core/sched/src/rt/roam.rs"]
mod roam;

use super::tid_lookup::strip;
use crate::rt_core::Refusal;
use roam::{admit, Caller};
use std::cell::RefCell;

/// A machine of a few CPUs and the task that asks for `ask` ppm of one.
struct Machine {
    free: Vec<u32>,
    ask: u32,
    on: usize,
    pinned: Option<usize>,
    /// CPUs the task never reaches.
    unreachable: u64,
    /// Another request takes this CPU between the look and the booking, once.
    thief: Option<usize>,
    /// The task is in another Domain than the one that was asked.
    moved: bool,
    booked: Vec<usize>,
    asked: Vec<usize>,
}

fn machine(free: &[u32], ask: u32, on: usize) -> RefCell<Machine> {
    RefCell::new(Machine { free: free.to_vec(), ask, on, pinned: None, unreachable: 0, thief: None, moved: false, booked: vec![], asked: vec![] })
}

struct Task<'a>(&'a RefCell<Machine>);

impl Caller for Task<'_> {
    fn cpu(&self) -> usize {
        self.0.borrow().on
    }
    fn room(&self, mask: u64) -> Option<usize> {
        let m = self.0.borrow();
        (0..m.free.len()).find(|&c| mask >> c & 1 != 0 && m.free[c] >= m.ask)
    }
    fn go(&mut self, cpu: usize) -> bool {
        let mut m = self.0.borrow_mut();
        m.pinned = Some(cpu);
        if m.unreachable >> cpu & 1 == 0 {
            m.on = cpu;
        }
        m.on == cpu
    }
    fn unpin(&mut self) {
        self.0.borrow_mut().pinned = None;
    }
    fn has_moved(&self) -> bool {
        self.0.borrow().moved
    }
}

/// Admission as the kernel makes it: on the CPU the task runs on, or not at all.
fn book(m: &RefCell<Machine>) -> Result<usize, Refusal> {
    let mut m = m.borrow_mut();
    let on = m.on;
    m.asked.push(on);
    if m.thief == Some(on) {
        m.thief = None;
        m.free[on] = 0;
    }
    if m.moved {
        return Err(Refusal::Busy);
    }
    if m.free[on] < m.ask {
        return Err(Refusal::NoRoom);
    }
    m.free[on] -= m.ask;
    m.booked.push(on);
    Ok(on)
}

fn ask(m: &RefCell<Machine>, mask: u64) -> Result<usize, Refusal> {
    admit(&mut Task(m), mask, || book(m))
}

/// Mutant `rt-admit-own-cpu-only`.
#[test]
fn full_cpu_moves_the_caller() {
    let m = machine(&[900, 100, 900, 900], 600, 1);
    assert_eq!(ask(&m, 0b1111), Ok(0));
    assert_eq!((m.borrow().on, m.borrow().pinned), (0, Some(0)), "booked where it runs, and it stays there");
    let m = machine(&[900; 4], 600, 2);
    assert_eq!(ask(&m, 0b1111), Ok(2), "it moved with room at home");
}

/// Four CPUs take one request each, whatever CPU every caller starts on; the fifth finds none and stays free to run anywhere.
#[test]
fn refused_only_when_all_full() {
    let m = machine(&[950; 4], 600, 3);
    for _ in 0..4 {
        m.borrow_mut().on = 3;
        assert!(ask(&m, 0b1111).is_ok(), "{:?}", m.borrow().free);
    }
    m.borrow_mut().pinned = None;
    assert_eq!(ask(&m, 0b1111), Err(Refusal::NoRoom));
    let m = m.borrow();
    assert_eq!((m.pinned, m.booked.len(), m.asked.len()), (None, 4, 5));
}

/// Mutant `rt-admit-race-is-final`.
#[test]
fn lost_room_tries_next_cpu() {
    let m = machine(&[900, 0, 900, 0], 600, 1);
    m.borrow_mut().thief = Some(0);
    assert_eq!(ask(&m, 0b1111), Ok(2));
    assert_eq!(m.borrow().asked, [0, 2]);
    let m = machine(&[900, 0, 0, 0], 600, 1);
    m.borrow_mut().thief = Some(0);
    assert_eq!(ask(&m, 0b1111), Err(Refusal::NoRoom));
    assert_eq!(m.borrow().pinned, None);
}

/// No CPU books the request of a task that changed Domain, so one refusal ends the walk. Mutant `rt-moved-task-walks`.
#[test]
fn moved_task_ends_the_walk() {
    let m = machine(&[900; 4], 600, 1);
    m.borrow_mut().moved = true;
    assert_eq!(ask(&m, 0b1111), Err(Refusal::Busy));
    let m = m.borrow();
    assert_eq!((m.on, m.pinned, m.asked.as_slice()), (1, None, &[1][..]));
}

/// Mutant `rt-admit-books-unmoved`.
#[test]
fn unreached_cpu_is_never_booked() {
    let m = machine(&[900, 0, 900, 0], 600, 1);
    m.borrow_mut().unreachable = 0b1;
    assert_eq!(ask(&m, 0b1111), Ok(2));
    assert_eq!(m.borrow().asked, [2]);
    let m = machine(&[900, 0, 0, 0], 600, 1);
    m.borrow_mut().unreachable = 0b1;
    assert_eq!(ask(&m, 0b1111), Err(Refusal::NoRoom), "refused where it runs");
    assert_eq!((m.borrow().pinned, m.borrow().booked.len()), (None, 0));
}

/// A task that may not leave its CPU is asked there, and a refusal that is not about room moves nobody twice.
#[test]
fn other_refusals_end_the_walk() {
    let m = machine(&[900, 0], 600, 1);
    assert_eq!(ask(&m, 0), Err(Refusal::NoRoom));
    assert_eq!((m.borrow().on, m.borrow().asked.len()), (1, 1));
    for why in [Refusal::Envelope, Refusal::Malformed, Refusal::ClassOff, Refusal::CoreClass] {
        let m = machine(&[900; 4], 600, 1);
        let mut calls = 0;
        let r: Result<usize, Refusal> = admit(&mut Task(&m), 0b1111, || {
            calls += 1;
            Err(why)
        });
        assert_eq!((r, calls, m.borrow().pinned), (Err(why), 1, None));
    }
}

/// The row of a Domain answers the same on every CPU: the request is asked for once, before the walk, and one it holds is refused where
/// the task runs. Mutant `rt-row-refusal-roams`.
#[test]
fn held_request_moves_nobody() {
    let declare = strip(include_str!("../../../../crates/core/sched/src/rt/declare.rs"));
    let stays = &declare[declare.find("let stays = ").expect("nothing keeps a task where it is")..];
    let stays = &stays[..stays.find(';').unwrap()];
    assert!(stays.contains("|| asked.was_booked") && stays.contains("|| asked.held.is_some()"), "{stays}");
    for f in ["pub fn reserve_where_room(", "pub fn declare_and_enter("] {
        let b = super::tid_lookup::body(&declare, f);
        assert_eq!(b.matches("Asked::new(").count(), 1, "{f}");
        assert!(b.find("Asked::new(") < b.find("Roamer::new("), "{f} asks on every CPU");
    }
    let m = machine(&[900; 4], 600, 1);
    let mut calls = 0;
    let r: Result<usize, Refusal> = admit(&mut Task(&m), 0, || {
        calls += 1;
        Err(Refusal::RunAhead)
    });
    assert_eq!((r, calls, m.borrow().on), (Err(Refusal::RunAhead), 1, 1));
}

/// The kernel's side: both classes of `SYS_SCHEDCTL` go through the walk, and it leaves out what a program may not be sent to.
#[test]
fn schedctl_goes_through_the_walk() {
    let declare = strip(include_str!("../../../../crates/core/sched/src/rt/declare.rs"));
    assert!(declare.contains("roam::admit(&mut who, harts, || declare_booked(idx, level, runtime_us, period_us, true, &asked))?;"));
    assert!(declare.contains("roam::admit(&mut who, harts, || reserve_asked(idx, r, &asked))"));
    assert!(declare.contains("fairq::isolated_cpus()") && declare.contains("class_mask(crate::topo::class(me))"));
    let schedctl = include_str!("../../../../crates/core/syscall/src/schedctl.rs");
    assert!(schedctl.contains("rt::reserve_where_room(idx, r)") && !schedctl.contains("rt::reserve("));
}
