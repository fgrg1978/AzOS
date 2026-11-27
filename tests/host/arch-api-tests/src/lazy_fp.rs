// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use azos_arch_api::lazy_fp::{FpFirstUse, LazyFp, UserFp};
use core::cell::Cell;

const INIT: u32 = 7;
const CPUS: usize = 2;

/// `at` is the CPU the next primitive runs on.
struct Hw {
    at: Cell<usize>,
    regs: [Cell<u32>; CPUS],
    live: [Cell<usize>; CPUS],
    enabled: [Cell<bool>; CPUS],
    enabled_for: [Cell<usize>; CPUS],
    disabled_for: [Cell<usize>; CPUS],
    dirty: Cell<bool>,
    saves: Cell<u32>,
    accept_no_task: bool,
}

impl Hw {
    fn new() -> Self {
        Hw {
            at: Cell::new(0),
            regs: [const { Cell::new(0) }; CPUS],
            live: [const { Cell::new(0) }; CPUS],
            enabled: [const { Cell::new(false) }; CPUS],
            enabled_for: [const { Cell::new(0) }; CPUS],
            disabled_for: [const { Cell::new(0) }; CPUS],
            dirty: Cell::new(true),
            saves: Cell::new(0),
            accept_no_task: false,
        }
    }
    fn reg(&self, cpu: usize) -> u32 {
        self.regs[cpu].get()
    }
}

impl UserFp for Hw {
    type State = u32;
    const ZERO_STATE: u32 = 0;
    const FIRST_USE: FpFirstUse = FpFirstUse::Trap;
    fn fp_init(&self, s: &mut u32) {
        *s = INIT;
    }
    unsafe fn fp_save(&self, s: *mut u32) {
        self.saves.set(self.saves.get() + 1);
        unsafe { *s = self.regs[self.at.get()].get() };
    }
    unsafe fn fp_load(&self, s: *const u32) {
        self.regs[self.at.get()].set(unsafe { *s });
    }
    fn fp_live(&self, cpu: usize) -> usize {
        self.live[cpu].get()
    }
    fn fp_set_live(&self, cpu: usize, area: usize) {
        self.live[cpu].set(area);
    }
    fn fp_user_enable(&self, frame: usize) {
        self.enabled[self.at.get()].set(true);
        self.enabled_for[self.at.get()].set(frame);
    }
    fn fp_user_disable(&self, frame: usize) {
        self.enabled[self.at.get()].set(false);
        self.disabled_for[self.at.get()].set(frame);
    }
    fn fp_scrub(&self) {
        self.regs[self.at.get()].set(0);
    }
    fn fp_dirty(&self, _frame: usize) -> bool {
        self.dirty.get()
    }
    fn fp_without_task(&self) -> bool {
        self.accept_no_task
    }
}

type Fp = LazyFp<Hw, 4>;

fn first_use(fp: &Fp, hw: &Hw, cpu: usize, task: (usize, u32)) -> bool {
    hw.at.set(cpu);
    unsafe { fp.make_live(hw, cpu, Some(task), frame_of(task)) }
}

fn frame_of(task: (usize, u32)) -> usize {
    0x1000 + task.0 * 0x100
}

fn switch_out(fp: &Fp, hw: &Hw, cpu: usize) {
    hw.at.set(cpu);
    unsafe { fp.release(hw, cpu, true) }
}

const A: (usize, u32) = (0, 1);
const B: (usize, u32) = (1, 2);

#[test]
fn the_owner_hands_off_at_a_switch() {
    let (fp, hw) = (Fp::new(), Hw::new());
    assert!(first_use(&fp, &hw, 0, A));
    assert_eq!(hw.reg(0), INIT, "a task that never used the file starts from the initial state");
    hw.regs[0].set(111);
    switch_out(&fp, &hw, 0);
    assert_eq!(hw.live[0].get(), 0, "nothing is live after the switch-out");
    assert!(!hw.enabled[0].get(), "the next user FP instruction asks again");

    assert!(first_use(&fp, &hw, 0, B));
    hw.regs[0].set(222);
    switch_out(&fp, &hw, 0);

    assert!(first_use(&fp, &hw, 0, A));
    assert_eq!(hw.reg(0), 111, "A gets back what it left");
    assert!(hw.enabled[0].get());
    assert_eq!(hw.enabled_for[0].get(), frame_of(A), "enabled for the frame the first use named");
}

#[test]
fn the_switch_out_disables_the_frame_of_the_first_use() {
    let (fp, hw) = (Fp::new(), Hw::new());
    assert!(first_use(&fp, &hw, 0, A));
    switch_out(&fp, &hw, 0);
    assert_eq!(hw.disabled_for[0].get(), frame_of(A));
    assert!(first_use(&fp, &hw, 0, B));
    switch_out(&fp, &hw, 0);
    assert_eq!(hw.disabled_for[0].get(), frame_of(B));
}

#[test]
fn a_state_nobody_wrote_is_not_saved() {
    let (fp, hw) = (Fp::new(), Hw::new());
    hw.dirty.set(false);
    assert!(first_use(&fp, &hw, 0, A));
    switch_out(&fp, &hw, 0);
    assert_eq!(hw.saves.get(), 0, "clean: nothing saved");
    assert_eq!(hw.live[0].get(), 0);
    assert!(!hw.enabled[0].get(), "a clean state is still released");
    hw.dirty.set(true);
    assert!(first_use(&fp, &hw, 0, A));
    switch_out(&fp, &hw, 0);
    assert_eq!(hw.saves.get(), 1, "dirty: saved");
}

#[test]
fn a_task_that_has_exited_is_not_written() {
    let (fp, hw) = (Fp::new(), Hw::new());
    assert!(first_use(&fp, &hw, 0, A));
    hw.regs[0].set(111);
    hw.at.set(0);
    unsafe { fp.release(&hw, 0, false) };
    assert_eq!(hw.saves.get(), 0);
    assert_eq!(hw.live[0].get(), 0);
    assert_eq!(hw.disabled_for[0].get(), 0, "no frame of it is touched");
    assert!(!hw.enabled[0].get());
}

#[test]
fn an_installed_state_is_loaded_by_the_childs_first_use() {
    let (fp, hw) = (Fp::new(), Hw::new());
    hw.regs[0].set(222);
    unsafe { fp.install(B.0, B.1, &111) };
    assert_eq!(hw.reg(0), 222, "installing loads nothing");
    assert_eq!(hw.live[0].get(), 0);
    assert!(first_use(&fp, &hw, 0, B));
    assert_eq!(hw.reg(0), 111);
}

#[test]
fn a_replaced_state_reaches_the_area_and_the_live_registers() {
    let (fp, hw) = (Fp::new(), Hw::new());
    hw.dirty.set(false);
    assert!(first_use(&fp, &hw, 0, A));
    hw.at.set(0);
    unsafe { fp.replace(&hw, 0, Some(A), &444) };
    assert_eq!(hw.reg(0), 444, "live: the registers take it");
    switch_out(&fp, &hw, 0);
    assert_eq!(hw.saves.get(), 0, "clean: the area took it too");
    assert!(first_use(&fp, &hw, 0, A));
    assert_eq!(hw.reg(0), 444);

    switch_out(&fp, &hw, 0);
    hw.regs[0].set(5);
    unsafe { fp.replace(&hw, 0, Some(A), &666) };
    assert_eq!(hw.reg(0), 5, "not live: the registers are another task's");
    assert!(first_use(&fp, &hw, 0, A));
    assert_eq!(hw.reg(0), 666);

    unsafe { fp.replace(&hw, 0, Some(B), &777) };
    assert!(first_use(&fp, &hw, 0, B));
    assert_eq!(hw.reg(0), 777, "B never used the file: it takes the state as `adopt` does");
}

#[test]
fn a_reused_slot_starts_from_the_initial_state() {
    let (fp, hw) = (Fp::new(), Hw::new());
    assert!(first_use(&fp, &hw, 0, A));
    hw.regs[0].set(111);
    switch_out(&fp, &hw, 0);
    assert!(first_use(&fp, &hw, 0, (A.0, 9)));
    assert_eq!(hw.reg(0), INIT, "the slot's old state is not loaded for a new TID");
}

#[test]
fn a_snapshot_reads_the_registers_only_where_the_state_is_live() {
    let (fp, hw) = (Fp::new(), Hw::new());
    assert!(first_use(&fp, &hw, 0, A));
    hw.regs[0].set(333);
    let mut out = 0;
    hw.at.set(0);
    assert!(unsafe { fp.snapshot(&hw, 0, Some(A), true, &mut out) });
    assert_eq!(out, 333, "live here: the registers");

    switch_out(&fp, &hw, 0);
    hw.regs[1].set(555);
    hw.at.set(1);
    assert!(unsafe { fp.snapshot(&hw, 1, Some(A), true, &mut out) });
    assert_eq!(out, 333, "A moved to CPU 1, whose registers are another task's: its area");

    let mut fresh = 99;
    assert!(!unsafe { fp.snapshot(&hw, 1, Some(B), true, &mut fresh) }, "B never used the file");
    assert_eq!(fresh, INIT);
    assert!(unsafe { fp.snapshot(&hw, 1, Some(B), false, &mut fresh) }, "a fork takes the initial state");
    assert!(unsafe { fp.snapshot(&hw, 1, None, false, &mut fresh) });
    assert!(!unsafe { fp.snapshot(&hw, 1, None, true, &mut fresh) });
}

#[test]
fn live_is_per_cpu() {
    let (fp, hw) = (Fp::new(), Hw::new());
    assert!(first_use(&fp, &hw, 0, A));
    let on0 = hw.live[0].get();
    assert!(first_use(&fp, &hw, 1, B));
    assert_eq!(hw.live[0].get(), on0, "CPU 1's hand-off leaves CPU 0's word");
    assert_ne!(hw.live[1].get(), on0);
    switch_out(&fp, &hw, 1);
    assert_eq!(hw.live[0].get(), on0);
    assert!(hw.enabled[0].get() && !hw.enabled[1].get());
}

#[test]
fn an_exec_discards_the_state() {
    let (fp, hw) = (Fp::new(), Hw::new());
    assert!(first_use(&fp, &hw, 0, A));
    hw.regs[0].set(111);
    hw.at.set(0);
    unsafe { fp.discard(&hw, 0, Some(A)) };
    assert_eq!(hw.live[0].get(), 0);
    assert!(!hw.enabled[0].get());
    assert_eq!(hw.saves.get(), 0, "dropped, not saved");
    assert!(first_use(&fp, &hw, 0, A));
    assert_eq!(hw.reg(0), INIT);
}

#[test]
fn a_fork_child_adopts_without_loading() {
    let (fp, hw) = (Fp::new(), Hw::new());
    hw.regs[0].set(222);
    hw.at.set(0);
    unsafe { fp.adopt(&hw, 0, Some(B), &111) };
    assert_eq!(hw.reg(0), 222, "the registers are the previous task's until the child's first use");
    assert_eq!(hw.live[0].get(), 0);
    assert!(first_use(&fp, &hw, 0, B));
    assert_eq!(hw.reg(0), 111);
}

#[test]
fn the_kernel_takes_a_live_state_only_after_saving_it() {
    let (fp, hw) = (Fp::new(), Hw::new());
    hw.enabled[0].set(true);
    switch_out(&fp, &hw, 0);
    assert_eq!(hw.saves.get(), 0, "nothing live: nothing saved");
    assert!(hw.enabled[0].get(), "nothing live: the trap state is not touched");
    assert!(first_use(&fp, &hw, 0, A));
    hw.regs[0].set(111);
    switch_out(&fp, &hw, 0);
    assert_eq!(hw.saves.get(), 1);
    assert!(first_use(&fp, &hw, 0, A));
    assert_eq!(hw.reg(0), 111);
}

#[test]
fn no_current_task_is_the_isas_call() {
    let fp = Fp::new();
    let mut hw = Hw::new();
    hw.at.set(0);
    assert!(!unsafe { fp.make_live(&hw, 0, None, 0) });
    assert!(!unsafe { fp.make_live(&hw, 0, Some((4, 1)), 0) }, "a slot past the table is no task");
    hw.accept_no_task = true;
    assert!(unsafe { fp.make_live(&hw, 0, None, 0) });
    assert_eq!(hw.live[0].get(), 0);
}

#[test]
fn the_next_task_s_state_is_loaded_before_it_runs() {
    let (fp, hw) = (Fp::new(), Hw::new());
    assert!(first_use(&fp, &hw, 0, A));
    hw.regs[0].set(111);
    switch_out(&fp, &hw, 0);
    hw.regs[0].set(222);
    hw.at.set(0);
    unsafe { fp.acquire(&hw, 0, A) };
    assert_eq!(hw.reg(0), 111, "A's state is back before A runs");
    assert_ne!(hw.live[0].get(), 0);
    assert_eq!(hw.enabled_for[0].get(), frame_of(A), "enabled for A's frame");

    switch_out(&fp, &hw, 0);
    hw.regs[0].set(333);
    unsafe { fp.acquire(&hw, 0, B) };
    assert_eq!(hw.reg(0), 333, "B never used the file: nothing loaded");
    assert_eq!(hw.live[0].get(), 0);
    unsafe { fp.acquire(&hw, 0, (A.0, 9)) };
    assert_eq!(hw.reg(0), 333, "a new task in A's slot has no state");

    unsafe { fp.install(B.0, B.1, &444) };
    unsafe { fp.acquire(&hw, 0, B) };
    assert_eq!(hw.reg(0), 333, "an installed state has no frame yet: its first use loads it");
}

#[test]
fn a_released_state_is_scrubbed() {
    let (fp, hw) = (Fp::new(), Hw::new());
    assert!(first_use(&fp, &hw, 0, A));
    hw.regs[0].set(111);
    switch_out(&fp, &hw, 0);
    assert_eq!(hw.reg(0), 0, "switch-out: A's values are gone");
    unsafe { fp.acquire(&hw, 0, B) };
    assert_eq!(hw.reg(0), 0, "B never used the file: it finds no one's values");

    assert!(first_use(&fp, &hw, 0, A));
    hw.regs[0].set(111);
    hw.at.set(0);
    unsafe { fp.release(&hw, 0, false) };
    assert_eq!(hw.reg(0), 0, "an exited owner's values are gone too");

    assert!(first_use(&fp, &hw, 0, A));
    hw.regs[0].set(111);
    hw.at.set(0);
    unsafe { fp.discard(&hw, 0, Some(A)) };
    assert_eq!(hw.reg(0), 0, "an exec drops the values, not only the live word");
}
