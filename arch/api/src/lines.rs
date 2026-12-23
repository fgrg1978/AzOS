// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The wired lines of the ISA's interrupt controller: PLIC sources, GIC SPIs, IOAPIC pins.

/// `line` is the controller's number, `cpu` a logical CPU. Who owns the line is `azos_irq`'s: no call checks it.
pub trait WiredLines: Send + Sync {
    /// One past the highest line the controller has.
    fn line_limit(&self) -> u32;

    /// End of the interrupt `cpu` is serving for `line`, on that CPU.
    fn line_complete(&self, cpu: u32, line: u32);

    /// From any CPU. A level line still asserted is delivered as it is unmasked.
    fn line_set_masked(&self, line: u32, masked: bool);

    /// Send `line` to `cpu`, unmasked. `edge`: the firmware's trigger, if it named one. `old`: the CPU it went to. `false`: nothing changed.
    fn line_route(&self, line: u32, cpu: u32, edge: Option<bool>, old: Option<u32>) -> bool;

    /// Mask `line` and forget its route where the controller keeps one apart.
    fn line_release(&self, line: u32);

    /// Move a routed `line` with the trigger it has. An edge the controller loses meanwhile is raised again on `to`.
    fn line_move(&self, line: u32, from: u32, to: u32) -> bool;

    /// `line` signals by edge and an edge that arrives while it is masked is gone. `edge` as in [`Self::line_route`], for a line not routed yet.
    fn line_loses_masked_edge(&self, line: u32, edge: Option<bool>) -> bool;

    /// Raise `line` on `cpu` as its device would. Nothing on a controller that loses no edge.
    fn line_raise(&self, line: u32, cpu: u32);
}
