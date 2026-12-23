// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Interrupt line operations for the configured controller.

#![no_std]
#![forbid(unsafe_code)]

/// Interrupt line number in the selected controller.
pub type IrqLine = u32;

/// Claim, handle, and complete on the same CPU. Mask a ring-3 line before completion.
pub trait IrqChip: Sync {
    /// Descriptors for message interrupts numbered past the wired lines (the GIC's LPIs). 0 where a message has a number like a line's.
    const LPI_DESCS: usize;
    /// One past the highest line ring 3 may ask for, before the size of the tables.
    fn line_limit(&self) -> u32;
    /// On `cpu`, once its controller is up: open it to the lines below `lines`. `false` when it can take none.
    fn open_cpu(&self, cpu: u32, lines: u32) -> bool;
    /// Pending line, or `None` on a spurious entry. The caller still completes it.
    fn claim(&self, cpu: u32) -> Option<IrqLine>;
    /// Complete on the CPU that claimed `line`.
    fn complete(&self, cpu: u32, line: IrqLine);
    /// Hold `line` masked until [`unmask`](Self::unmask). A pending edge stays pending, unless [`loses_masked_edge`](Self::loses_masked_edge).
    fn mask(&self, line: IrqLine);
    /// `line` may deliver again. An asserted level line is taken at once.
    fn unmask(&self, line: IrqLine);
    /// Lines this controller implements and the kernel has left free.
    fn bindable(&self, line: IrqLine) -> bool;
    /// Ring 3 holds `line`, so the entry delivers it mask-until-ACK.
    fn owned(&self, line: IrqLine) -> bool;
    /// Route and enable `line` for ring 3 with the firmware trigger. Returns the CPU used.
    /// `None` leaves nothing owned. riscv64 may fall back to the boot hart.
    fn route_user(&self, line: IrqLine, cpu: u32) -> Option<u32>;
    /// Mask before dropping ownership. Leave an unowned line alone.
    /// A racing handler can mask again while it still sees ownership, and otherwise finds the line masked.
    fn release_user(&self, line: IrqLine);
    fn ipi_work(&self);
    /// `line` signals by edge and the controller forgets one that arrives while it is masked. The entry leaves such a line open while it
    /// is served, masks it at a second edge, and the ACK opens it and raises it again.
    fn loses_masked_edge(&self, line: IrqLine) -> bool;
    /// Route `line`, which the kernel enabled for itself on `from`, to `to`; `false` leaves it where it is.
    fn move_kernel(&self, line: IrqLine, from: u32, to: u32) -> bool;
    /// Raise `line` on `cpu` again, as its device would. Only asked of a line that [`loses_masked_edge`](Self::loses_masked_edge).
    fn retrigger(&self, line: IrqLine, cpu: u32);
}

/// A periodic CPU share for the calling task: `runtime_us` of every `period_us` on `cpu`, at `level`.
#[derive(Clone, Copy, Debug)]
pub struct Share {
    pub runtime_us: u64,
    pub period_us: u64,
    pub cpu: usize,
    pub level: u32,
}

/// A refused [`Share`]: its name for the log and its code for the decision record.
#[derive(Clone, Copy, Debug)]
pub struct Refusal {
    pub name: &'static str,
    pub code: u8,
}

/// What the kernel's interrupt glue takes from the scheduler, IPC, the architecture and the sound server.
/// The kernel root implements it once and the glue names the implementation by type, so every call is static.
pub trait IrqHost {
    /// Why a line was refused its bind.
    type BindError: core::fmt::Debug;

    /// Start a kernel task running `entry(arg)` pinned to `cpu`; `false` when no task slot is free.
    fn spawn_pinned(name: &str, entry: fn(usize), arg: usize, cpu: usize, priority: u32) -> bool;
    /// Identifier of the calling task; 0 where none runs.
    fn current_tid() -> u32;
    /// Book `share` for the calling task.
    fn reserve(share: Share) -> Result<(), Refusal>;
    /// End the calling task.
    fn exit_task() -> !;
    /// Event port owned by task `tid`, packed as a reference.
    fn create_port(tid: u32) -> Option<u32>;
    /// Bind `line` to `port` under the thread's budget, delivered on `cpu`.
    fn bind(line: IrqLine, tid: u32, port: u32, cpu: u32) -> Result<(), Self::BindError>;
    /// Drop the thread's binding of `line`.
    fn unbind(line: IrqLine, tid: u32);
    /// Sleep until `port` holds an interrupt event; the line it names, or `None` for another event or a refused sleep.
    /// `now` reads the clock in nanoseconds.
    fn wait_line(port: u32, tid: u32, now: fn() -> u64) -> Option<IrqLine>;
    /// Unmask `line` for its owner `tid` unless the budget is spent.
    fn ack_unmask(line: IrqLine, tid: u32);
    /// Stop the CPU until the next interrupt.
    fn wait_for_interrupt();

    /// Sleep until the timebase reaches `deadline` or a wake of the task.
    fn sleep_until(deadline: u64);
    /// [`sleep_until`](Self::sleep_until) that a kill ends; `false` where the sleep was refused.
    fn sleep_until_killable(deadline: u64) -> bool;
    /// Interrupt context: wake `tid` out of a [`sleep_until`](Self::sleep_until), or stamp it when it has not slept yet.
    fn wake_sleeper(tid: u32);
    /// Interrupt context: wake the sound server's pump. `true` when a task became ready.
    fn wake_audio_pump() -> bool;
}
