// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The foreign-ABI family's return work (`kernel/src/trap/foreign.rs`) on a
//! fake frame: a reflect saves the registers with the call's number and first
//! argument at the ABI's places and enters the runtime; a resume loads the
//! frame it names; a request that cannot be finished ends the thread.
//!
//! Canary: `foreign-resume-skips-load-canary` (a resume validates the frame
//! and never loads it) turns `a_resume_loads_the_frame_it_names` red.

use std::cell::RefCell;

use azos_abi::exit_note::code as es;
use azos_abi::foreign::{ForeignFrame, REG_FIRST_ARG, REG_NUMBER};

use crate::fakes::{ends, Ended, Killed};
use crate::trap::foreign::{foreign_return, ForeignRegs, ForeignServices, Pending};

#[derive(Default)]
struct St {
    pending: Option<Pending>,
    /// What `reflect` answers, and the frame it was handed.
    reflect: Option<(u64, u64)>,
    reflected: Option<ForeignFrame>,
    /// What `resume` answers for the address it was asked.
    resume: Option<ForeignFrame>,
    resumed_at: Option<u64>,
}

thread_local! {
    static ST: RefCell<St> = RefCell::new(St::default());
}

fn with<R>(f: impl FnOnce(&mut St) -> R) -> R {
    ST.with(|s| f(&mut s.borrow_mut()))
}

struct Fake;

impl ForeignServices for Fake {
    fn take_pending() -> Option<Pending> {
        with(|s| s.pending.take())
    }
    fn reflect(f: &ForeignFrame) -> Option<(u64, u64)> {
        with(|s| {
            s.reflected = Some(*f);
            s.reflect
        })
    }
    fn resume(at: u64) -> Option<ForeignFrame> {
        with(|s| {
            s.resumed_at = Some(at);
            s.resume
        })
    }
    fn kill_fault() -> ! {
        std::panic::panic_any(Killed(es::FAULT_SEGV))
    }
}

/// A frame whose layout is the foreign frame's own: what an ISA maps is its
/// business, the order of the work is the layer's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Regs {
    gpr: [u64; 32],
    pc: u64,
    entered: Option<(u64, u64)>,
}

impl Regs {
    fn new() -> Self {
        let mut gpr = [0; 32];
        for (i, r) in gpr.iter_mut().enumerate() {
            *r = 0x100 + i as u64;
        }
        Regs { gpr, pc: 0x4000, entered: None }
    }
}

impl ForeignRegs for Regs {
    fn save(&self, f: &mut ForeignFrame) {
        f.gpr = self.gpr;
        f.pc = self.pc;
    }
    fn load(&mut self, f: &ForeignFrame) {
        self.gpr = f.gpr;
        self.pc = f.pc;
    }
    fn enter_runtime(&mut self, entry: u64, base: u64) {
        self.entered = Some((entry, base));
    }
}

fn run(r: &mut Regs) -> bool {
    foreign_return::<Fake, Regs>(r)
}

fn reset(pending: Option<Pending>) {
    with(|s| *s = St { pending, ..St::default() });
}

#[test]
fn nothing_pending_leaves_the_frame_alone() {
    reset(None);
    let mut r = Regs::new();
    assert!(!run(&mut r));
    assert_eq!(r, Regs::new());
    assert!(with(|s| s.reflected.is_none() && s.resumed_at.is_none()));
}

/// **A reflected trap's frame carries every register, the call's number and
/// the first argument as the program left them (the result has overwritten
/// the register by now), and the thread returns into the runtime's entry.**
#[test]
fn a_reflect_saves_the_registers_and_enters_the_runtime() {
    reset(Some(Pending::Reflect { num: 0x7001, arg0: 20 }));
    with(|s| s.reflect = Some((0x9000, 0x7ff0)));
    let mut r = Regs::new();
    r.gpr[REG_FIRST_ARG] = 0xdead; // the call's result, already written
    assert!(run(&mut r));
    let f = with(|s| s.reflected).expect("the frame went to reflect");
    assert_eq!((f.gpr[REG_NUMBER], f.gpr[REG_FIRST_ARG]), (0x7001, 20));
    for i in (0..32).filter(|&i| i != REG_NUMBER && i != REG_FIRST_ARG) {
        assert_eq!(f.gpr[i], 0x100 + i as u64, "gpr[{i}]");
    }
    assert_eq!(f.pc, 0x4000, "the pc past the trap");
    assert_eq!(r.entered, Some((0x9000, 0x7ff0)), "the runtime's entry, the frame as its stack and argument");
}

/// **A `SYS_FOREIGN_RESUME` puts the thread back on the frame it names:
/// every register and the program counter come from it.**
#[test]
fn a_resume_loads_the_frame_it_names() {
    let mut target = ForeignFrame::ZERO;
    for (i, g) in target.gpr.iter_mut().enumerate() {
        *g = 0x5000 + i as u64;
    }
    target.pc = 0x6000;
    reset(Some(Pending::Resume { frame: 0x8000 }));
    with(|s| s.resume = Some(target));
    let mut r = Regs::new();
    assert!(run(&mut r));
    assert_eq!(with(|s| s.resumed_at), Some(0x8000));
    assert_eq!((r.gpr, r.pc), (target.gpr, 0x6000), "the frame's registers and pc");
    assert_eq!(r.entered, None);
}

/// A stack that cannot take the frame, and a frame that cannot be read, end
/// the thread as a fault would.
#[test]
fn a_request_that_cannot_be_finished_ends_the_thread() {
    reset(Some(Pending::Reflect { num: 1, arg0: 2 }));
    assert!(matches!(ends(|| { run(&mut Regs::new()); }), Ended::Killed(s) if s == es::FAULT_SEGV));
    reset(Some(Pending::Resume { frame: 8 }));
    assert!(matches!(ends(|| { run(&mut Regs::new()); }), Ended::Killed(s) if s == es::FAULT_SEGV));
}

/// A request is finished once: the next return finds nothing.
#[test]
fn a_request_is_taken_once() {
    reset(Some(Pending::Reflect { num: 1, arg0: 2 }));
    with(|s| s.reflect = Some((0x9000, 0x7ff0)));
    let mut r = Regs::new();
    assert!(run(&mut r));
    assert!(!run(&mut r));
}
