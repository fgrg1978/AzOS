// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Effects judged for a task that has ended, over the real gate and the real look at the task table (`standing.rs`). The table and the rows are a model.
//! Mutants: `ended-task-unlimited`, `reissued-slot-unlimited`, `exiting-task-unlimited`, `thread-outlives-row`, `kernel-work-refused`, `ended-level-full`, `ended-kind-row-only`, `own-exit-refused`.

use crate::effect_gate::{
    self, Class, Effect, Refusal, Standing, Timing, Why, ENDED_GONE, ENDED_REISSUED, KIND_CLOCK, KIND_CONFIG_WRITE,
    KIND_ESC, KIND_MACHINE_POWER, KIND_MOTOR, KIND_NET_EGRESS, KIND_OTA_APPLY, KIND_OUTPUT, KIND_PAYLOAD, KIND_RT_TIME,
    KIND_STORAGE_DELETE,
};
use crate::logger::logger_ring_len;
use crate::standing::{standing, Tasks};
use crate::tests::fresh;
use azos_common::envelope::{ConfigOp, DeleteOp, DestClass, OtaOp, PowerOp};
use azos_decision::{Rule, Verdict};
use std::cell::Cell;
use std::sync::{Mutex, MutexGuard};

/// The mildest effect of each kind. A level of `slow` lets every one of the row kinds but the update through.
const KINDS: [(u8, u16, u32); 11] = [
    (KIND_CONFIG_WRITE, ConfigOp::Tune as u16, 0),
    (KIND_OTA_APPLY, OtaOp::Stage as u16, 0),
    (KIND_NET_EGRESS, 53, DestClass::Link as u32),
    (KIND_STORAGE_DELETE, DeleteOp::Truncate as u16, 0),
    (KIND_RT_TIME, 0, 0),
    (KIND_MOTOR, 0, 1),
    (KIND_PAYLOAD, 0, 0),
    (KIND_ESC, 0, 1),
    (KIND_CLOCK, 0, 0),
    (KIND_OUTPUT, 0, 1),
    (KIND_MACHINE_POWER, PowerOp::Suspend as u16, 0),
];

const PROGRAM: u32 = 41;
const THREAD: u32 = 42;
const KERNEL: u32 = 43;
const NEXT: u32 = 44;
const FULL_ROW: usize = 0;
const SLOW_ROW: usize = 1;

#[derive(Clone, Copy)]
struct Slot {
    tid: u32,
    leader: u32,
    row: Option<usize>,
    ending: bool,
}

const FREE: Slot = Slot { tid: 0, leader: 0, row: None, ending: false };

struct Table {
    slots: [Slot; 3],
    caller: u32,
    /// Takes the slot the look found, once its row was read.
    takes_slot: Option<Slot>,
}

static TABLE: Mutex<Table> = Mutex::new(Table { slots: [FREE; 3], caller: 0, takes_slot: None });

fn table() -> MutexGuard<'static, Table> {
    TABLE.lock().unwrap_or_else(|e| e.into_inner())
}

struct Model;

impl Tasks for Model {
    fn slot(&self, tid: u32) -> Option<usize> {
        table().slots.iter().position(|s| s.tid == tid)
    }
    fn leader(&self, slot: usize, _tid: u32) -> u32 {
        table().slots[slot].leader
    }
    fn row(&self, leader: u32) -> Option<usize> {
        let mut t = table();
        let at = t.slots.iter().position(|s| s.tid == leader)?;
        if let Some(next) = t.takes_slot.take() {
            t.slots[at] = next;
        }
        t.slots[at].row.filter(|_| t.slots[at].tid == leader)
    }
    fn ending(&self, slot: usize) -> bool {
        table().slots[slot].ending
    }
    fn caller(&self) -> u32 {
        table().caller
    }
    fn still(&self, slot: usize, tid: u32) -> bool {
        table().slots[slot].tid == tid
    }
}

fn probe(tid: u32, _kind: u8) -> Standing {
    standing(&Model, tid, |row| Some(if row == FULL_ROW { 0 } else { 2 }))
}

struct Scene {
    _serial: MutexGuard<'static, ()>,
}

/// PROGRAM with its thread, and a kernel task.
fn scene(row: usize) -> Scene {
    let serial = fresh();
    *table() = Table {
        slots: [
            Slot { tid: PROGRAM, leader: PROGRAM, row: Some(row), ending: false },
            Slot { tid: THREAD, leader: PROGRAM, row: None, ending: false },
            Slot { tid: KERNEL, leader: KERNEL, row: None, ending: false },
        ],
        caller: KERNEL,
        takes_slot: None,
    };
    effect_gate::set_provenance_probe(|_| (0, 0));
    effect_gate::set_envelope_probe(probe);
    Scene { _serial: serial }
}

impl Drop for Scene {
    fn drop(&mut self) {
        effect_gate::clear_envelope_probe_for_test();
    }
}

fn effect((kind, subject, a1): (u8, u16, u32), tid: u32) -> Effect {
    Effect { kind, class: Class::Reversible, subject, tid, a0: 0, a1 }
}

fn run(e: &Effect) -> (Result<(), Refusal>, bool) {
    let ran = Cell::new(false);
    let r = effect_gate::issue(e, &Timing::NONE, || {
        ran.set(true);
        ((), true)
    });
    (r, ran.get())
}

/// Every kind for `tid` is refused before its op with [`Why::Ended`], and each refusal is one record that says `how`.
fn refused_every_kind(tid: u32, how: u64, before_each: impl Fn()) {
    for k in KINDS {
        before_each();
        let (since, queued) = (azos_decision::total(), logger_ring_len());
        let e = effect(k, tid);
        let (r, ran) = run(&e);
        let why = r.expect_err("an ended task's effect went ahead");
        assert_eq!((why.why, ran), (Why::Ended, false), "kind {}", k.0);
        assert_eq!((azos_decision::total() - since, logger_ring_len()), (1, queued), "kind {}", k.0);
        let rec = azos_decision::lookup(why.receipt).expect("the receipt is a decision record");
        assert_eq!((rec.rule, rec.verdict, rec.subject), (Rule::EffectRecord as u8, Verdict::Refuse as u8, tid));
        assert_eq!(rec.n, [(k.0 as u64) << 8 | Class::Reversible as u64, Why::Ended as u64, how], "kind {}", k.0);
    }
}

fn admitted_every_kind(tid: u32) {
    for k in KINDS {
        let (r, ran) = run(&effect(k, tid));
        assert!(r.is_ok() && ran, "kind {} of task {tid}: {r:?}", k.0);
    }
}

#[test]
fn ended_task_refused_every_kind() {
    let _s = scene(FULL_ROW);
    admitted_every_kind(PROGRAM);
    table().slots[0] = FREE;
    refused_every_kind(PROGRAM, ENDED_GONE, || ());
    // The slot has another program by then: the old number is still nobody's.
    table().slots[0] = Slot { tid: NEXT, leader: NEXT, row: Some(FULL_ROW), ending: false };
    refused_every_kind(PROGRAM, ENDED_GONE, || ());
    admitted_every_kind(NEXT);
}

/// The slot changes hands between the look that finds it and the last one, to a program and to a task of the kernel.
#[test]
fn reissued_slot_refused_every_kind() {
    let _s = scene(SLOW_ROW);
    for row in [Some(FULL_ROW), None] {
        refused_every_kind(PROGRAM, ENDED_REISSUED, || {
            let mut t = table();
            t.slots[0] = Slot { tid: PROGRAM, leader: PROGRAM, row: Some(SLOW_ROW), ending: false };
            t.takes_slot = Some(Slot { tid: NEXT, leader: NEXT, row, ending: false });
        });
    }
}

/// No task, a kernel task and a kernel task in its own exit are held to nothing.
#[test]
fn kernel_work_is_never_refused() {
    let _s = scene(SLOW_ROW);
    admitted_every_kind(0);
    admitted_every_kind(KERNEL);
    table().slots[2].ending = true;
    admitted_every_kind(KERNEL);
    // Nor what the boot does before any task or topology is there.
    effect_gate::set_envelope_probe(|_, _| Standing::NoRow);
    *table() = Table { slots: [FREE; 3], caller: 0, takes_slot: None };
    admitted_every_kind(0);
}

/// A task on its way out has lost its label. Another task's work for it is refused, its own is judged by its row.
#[test]
fn exiting_task_acts_only_itself() {
    let _s = scene(SLOW_ROW);
    table().slots[0].ending = true;
    refused_every_kind(PROGRAM, ENDED_GONE, || ());
    table().caller = PROGRAM;
    assert!(run(&effect(KINDS[0], PROGRAM)).1, "its own tuning write, under its row");
    let open = effect((KIND_CONFIG_WRITE, ConfigOp::Open as u16, 0), PROGRAM);
    assert_eq!(run(&open).0.map_err(|r| r.why), Err(Why::Envelope), "its row still holds it");
}

/// A thread has the row of its process. When the process is gone it has none, and that is not a kernel task's freedom.
#[test]
fn thread_has_its_process_row() {
    let _s = scene(SLOW_ROW);
    let open = effect((KIND_CONFIG_WRITE, ConfigOp::Open as u16, 0), THREAD);
    let refusal = run(&open).0.expect_err("a thread is held by its process's row");
    assert_eq!(refusal.why, Why::Envelope);
    let rec = azos_decision::lookup(refusal.receipt).expect("receipt");
    assert_eq!((rec.rule, rec.n[2]), (Rule::EnvelopeConfig as u8, 2), "the level that refused");
    table().slots[0] = FREE;
    refused_every_kind(THREAD, ENDED_GONE, || ());
}

/// A stop is never refused, whoever asked for it. A dry run answers as the call does, and records nothing.
#[test]
fn ended_task_may_still_stop() {
    let _s = scene(FULL_ROW);
    table().slots[0] = FREE;
    let stop = Effect { class: Class::Safe, ..effect((KIND_MOTOR, 0, 0), PROGRAM) };
    let (r, ran) = run(&stop);
    assert!(r.is_ok() && ran);
    let since = azos_decision::total();
    let dry = effect_gate::dry_run(&effect(KINDS[5], PROGRAM), &Timing::NONE);
    assert_eq!((dry.verdict, dry.why, dry.numbers[2]), (Verdict::Refuse, Some(Why::Ended), ENDED_GONE));
    assert_eq!(azos_decision::total(), since);
}

/// What was cleared at a level is asked about again once the task ended: no level is tighter.
#[test]
fn ended_task_keeps_no_clearance() {
    let _s = scene(FULL_ROW);
    assert_eq!(effect_gate::level_of(PROGRAM, KIND_NET_EGRESS), 0);
    table().slots[0] = FREE;
    for k in KINDS {
        assert_eq!(effect_gate::level_of(PROGRAM, k.0), azos_common::envelope::LEVELS - 1, "kind {}", k.0);
    }
    assert_eq!(effect_gate::level_of(0, KIND_NET_EGRESS), 0, "the kernel's own work");
}
