// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Real-time harts never run a vCPU. [`allowed`] clears every hart with a deadline reservation, whatever mask the caller asked for.

use azos_arch_api::RemoteFence;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RunState {
    /// No thread: never started, stopped, or given back by `destroy`.
    Stopped = 0,
    /// A thread runs it, or is on its way to.
    Running = 1,
    /// Ended on an exit the loop does not serve. [`Vcpu::fault`] says which.
    Faulted = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PauseError {
    /// No thread is running this vCPU.
    NotRunning,
    /// A pause is already asked, or already taken.
    AlreadyPaused,
    /// No pause has been asked.
    NotPaused,
}

#[derive(Clone, Copy, Debug)]
pub struct Vcpu {
    pub vm: u8,
    pub index: u8,
    /// Harts it may run on: [`allowed`] of what the caller asked for.
    pub affinity: u64,
    /// The affinity admission gave it. [`Vcpu::reset`] restores it.
    home: u64,
    /// Virtual lines raised and not yet taken by the guest.
    pending_irqs: u64,
    run: RunState,
    /// `stop` was asked while the thread runs. The thread ends at its next exit.
    stop_req: bool,
    /// The exit [`crate::run::fault_code`] reported, once the thread has faulted.
    fault: u64,
    /// Fences owed before the next entry. They collapse to one instruction fetch and one translation flush ([`Vcpu::request_fence`]).
    fence_insn: bool,
    fence_tlb: bool,
    /// Guest timer: deadline in guest ticks, and the line it asserts.
    timer: u64,
    timer_line: u8,
    /// Pause asked, resume not yet. Next time the thread looks, it holds the guest and keeps every register.
    pause_req: bool,
    /// Out of guest mode, and it will not enter again until `resume`.
    paused: bool,
}

/// A timer deadline that never comes.
pub const TIMER_NEVER: u64 = u64::MAX;

impl Vcpu {
    pub const EMPTY: Vcpu = Vcpu::new(0, 0, 0);

    pub const fn new(vm: u8, index: u8, affinity: u64) -> Vcpu {
        Vcpu {
            vm,
            index,
            affinity,
            home: affinity,
            pending_irqs: 0,
            run: RunState::Stopped,
            stop_req: false,
            fault: 0,
            fence_insn: false,
            fence_tlb: false,
            timer: TIMER_NEVER,
            timer_line: 0,
            pause_req: false,
            paused: false,
        }
    }

    /// `irq` is a line in 0..64.
    pub fn inject(&mut self, irq: u32) -> Result<(), BadIrq> {
        if irq >= 64 {
            return Err(BadIrq);
        }
        self.pending_irqs |= 1 << irq;
        Ok(())
    }

    pub fn pending(&self) -> u64 {
        self.pending_irqs
    }

    /// Lines raised since the last take. Clears them.
    pub fn take_irqs(&mut self) -> u64 {
        core::mem::take(&mut self.pending_irqs)
    }

    /// Owed before the next entry. Translation fences collapse to one flush of the whole address space. Instruction fences collapse to one.
    pub fn request_fence(&mut self, fence: RemoteFence) {
        match fence {
            RemoteFence::Insn => self.fence_insn = true,
            RemoteFence::Tlb { .. } => self.fence_tlb = true,
        }
    }

    pub fn take_fence(&mut self) -> Option<RemoteFence> {
        if core::mem::take(&mut self.fence_insn) {
            return Some(RemoteFence::Insn);
        }
        core::mem::take(&mut self.fence_tlb).then_some(RemoteFence::Tlb { start: 0, size: u64::MAX, asid: None })
    }

    pub fn fence_pending(&self) -> bool {
        self.fence_insn || self.fence_tlb
    }

    /// The one timer. At guest tick `deadline`, assert line `line`.
    pub fn arm_timer(&mut self, deadline: u64, line: u32) {
        self.timer = deadline;
        self.timer_line = (line & 63) as u8;
    }

    pub fn timer_deadline(&self) -> u64 {
        self.timer
    }

    /// The timer's line, once `now` has reached its deadline.
    pub fn levels(&self, now: u64) -> u64 {
        if self.timer != TIMER_NEVER && now >= self.timer { 1 << self.timer_line } else { 0 }
    }

    pub fn run_state(&self) -> RunState {
        self.run
    }

    /// The exit a faulted thread ended on, or 0 if it has not faulted.
    pub fn fault(&self) -> u64 {
        self.fault
    }

    pub fn stop_requested(&self) -> bool {
        self.stop_req
    }

    /// At the next look, stop entering. Keep registers and pending lines.
    pub fn request_pause(&mut self) -> Result<(), PauseError> {
        if self.run != RunState::Running {
            return Err(PauseError::NotRunning);
        }
        if self.pause_req {
            return Err(PauseError::AlreadyPaused);
        }
        self.pause_req = true;
        Ok(())
    }

    /// Let the held thread enter again, or cancel a pause it has not taken.
    pub fn request_resume(&mut self) -> Result<(), PauseError> {
        if self.run != RunState::Running {
            return Err(PauseError::NotRunning);
        }
        if !self.pause_req {
            return Err(PauseError::NotPaused);
        }
        self.pause_req = false;
        Ok(())
    }

    pub fn pause_requested(&self) -> bool {
        self.pause_req
    }

    pub fn is_paused(&self) -> bool {
        self.paused
    }

    pub(crate) fn freeze(&mut self) {
        self.paused = true;
    }

    pub(crate) fn thaw(&mut self) {
        self.paused = false;
    }

    pub(crate) fn set_running(&mut self) {
        self.fence_insn = false;
        self.fence_tlb = false;
        self.timer = TIMER_NEVER;
        self.run = RunState::Running;
        self.stop_req = false;
        self.fault = 0;
        self.pause_req = false;
        self.paused = false;
    }

    pub(crate) fn request_stop(&mut self) {
        self.stop_req = true;
    }

    pub(crate) fn set_ended(&mut self, fault: Option<u64>) {
        self.stop_req = false;
        self.pause_req = false;
        self.paused = false;
        self.fence_insn = false;
        self.fence_tlb = false;
        self.timer = TIMER_NEVER;
        match fault {
            Some(code) => {
                self.run = RunState::Faulted;
                self.fault = code;
            }
            None => self.run = RunState::Stopped,
        }
    }

    /// Admission state again: no pending interrupt, the original affinity. A recreated VM inherits nothing.
    pub fn reset(&mut self) {
        self.pending_irqs = 0;
        self.fence_insn = false;
        self.fence_tlb = false;
        self.timer = TIMER_NEVER;
        self.affinity = self.home;
        self.run = RunState::Stopped;
        self.stop_req = false;
        self.pause_req = false;
        self.paused = false;
        self.fault = 0;
    }
}

/// A line past the 64 a vCPU tracks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadIrq;

/// Online harts in `affinity` that hold no deadline reservation.
pub const fn allowed(affinity: u64, online: u64, rt: u64) -> u64 {
    if cfg!(feature = "canary-rt-hart") { affinity & online } else { affinity & online & !rt }
}

/// The `index`-th [`allowed`] hart, wrapping so one VM's vCPUs spread. `None` when none remain.
pub fn pick_hart(affinity: u64, online: u64, rt: u64, index: u8) -> Option<u8> {
    let mask = allowed(affinity, online, rt);
    let n = mask.count_ones();
    if n == 0 {
        return None;
    }
    let mut m = mask;
    for _ in 0..(index as u32 % n) {
        m &= m.wrapping_sub(1);
    }
    Some(m.trailing_zeros() as u8)
}
