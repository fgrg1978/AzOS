// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where the controller sends each legacy line ring-3 drivers share ([`crate::intx`]). The line is routed once, for every sharer: the
//! record says to which CPU, so a hotplug move and a later bind agree with the controller and not with whichever sharer asked first.
//! One lock covers the test, the controller write and the record, so the record never disagrees with the line's masking.

use crate::lines::{line_masked, line_released, line_unmasked, Moved};
use crate::IrqChip;
use azos_sync::SpinLock;

const LINES: usize = azos_limits::IRQ_INTX_LINES;

#[derive(Clone, Copy)]
struct Route {
    line: u32,
    cpu: u32,
    /// The CPU the line was first asked for: where a hotplug return brings it back.
    home: u32,
    /// The kernel masked it for want of any sharer that raised it: the next window or bind opens it again.
    masked: bool,
}

static ROUTES: SpinLock<[Option<Route>; LINES]> = SpinLock::new([None; LINES]);

/// Lines [`move_lines`] moved: `(line, cpu it went to)`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Moves {
    pub moved: [Option<(u32, u32)>; LINES],
    pub summary: Moved,
}

/// Route `line` for the sharers, on `cpu`, the first time one binds it; later binds find it routed. A line the kernel masked is opened
/// again. The CPU the line is on, `None` when the controller refuses it.
pub fn route<C: IrqChip>(chip: &C, line: u32, cpu: u32) -> Option<u32> {
    let mut routes = ROUTES.lock_irqsave();
    if let Some(r) = routes.iter_mut().flatten().find(|r| r.line == line) {
        if r.masked {
            r.masked = false;
            line_unmasked(chip, line);
        }
        return Some(r.cpu);
    }
    let at = routes.iter().position(Option::is_none)?;
    let got = chip.route_user(line, crate::hotplug::landing(cpu))?;
    routes[at] = Some(Route { line, cpu: got, home: cpu, masked: false });
    Some(got)
}

/// The last sharer left: the line goes back to the controller, masked.
pub fn release<C: IrqChip>(chip: &C, line: u32) {
    let mut routes = ROUTES.lock_irqsave();
    if let Some(at) = routes.iter().position(|r| r.is_some_and(|r| r.line == line)) {
        routes[at] = None;
        line_released(chip, line);
    }
}

/// No sharer raised the line for too long: mask it until the next window.
pub fn mask<C: IrqChip>(chip: &C, line: u32) {
    let mut routes = ROUTES.lock_irqsave();
    if let Some(r) = routes.iter_mut().flatten().find(|r| r.line == line) {
        r.masked = true;
        line_masked(chip, line);
    }
}

/// A new budget window: every line the kernel masked is opened again.
pub fn reopen<C: IrqChip>(chip: &C) {
    for r in ROUTES.lock_irqsave().iter_mut().flatten().filter(|r| r.masked) {
        r.masked = false;
        line_unmasked(chip, r.line);
    }
}

/// The CPU `cpu` goes away (or, with `back`, comes back): the lines routed there follow, once each, whoever the sharers are. A line the
/// controller will not move stays where it is and is named in the summary.
pub fn move_lines<C: IrqChip>(chip: &C, from: u32, to: u32, back: bool) -> Moves {
    let dest = if back { from } else { to };
    let mut out = Moves::default();
    for r in ROUTES.lock_irqsave().iter_mut().flatten() {
        let hit = if back { r.home == from && r.cpu != from } else { r.cpu == from };
        if !hit {
            continue;
        }
        if let Some(cpu) = chip.route_user(r.line, dest) {
            if r.masked {
                line_masked(chip, r.line);
            }
            if cpu != r.cpu {
                r.cpu = cpu;
                out.moved[out.summary.lines] = Some((r.line, cpu));
                out.summary.lines += 1;
                continue;
            }
        }
        out.summary.stays(r.line);
    }
    out
}

/// The CPU `line` is routed to.
pub fn cpu_of(line: u32) -> Option<u32> {
    ROUTES.lock_irqsave().iter().flatten().find(|r| r.line == line).map(|r| r.cpu)
}

/// Forget every route. Host suites only.
#[cfg(not(target_os = "none"))]
pub fn reset_for_host_tests() {
    *ROUTES.lock_irqsave() = [None; LINES];
}
