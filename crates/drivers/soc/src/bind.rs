// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`bind`] gives the device what the node's properties ask for. [`unbind`] takes it back. The device's registers are safe to touch only after the last step.
//! Order: every `power-domains` entry on, then `assigned-clock-rates` (a `0` leaves the clock), then every `clocks` entry (parents included), then every `resets` entry deasserted, then pinctrl `default`.
//! Each step goes through its manager, so the effect is recorded before the register write. The tree is read first. A list that will not parse, or an argument out of range, fails before any hardware is touched.
//! Failure unwinds newest first: power off, clocks gated, resets asserted. The sink never refuses those, so the unwind itself cannot be refused. A rate is not restored (the old one was not saved, and it outlives the bind). A pad stays routed; there is no deselect. Pins run last, so a pin failure undoes the three steps before it.
//! [`Error::NoProvider`] (no driver for that family, or a full manager) is skipped and counted in [`Applied::unmodelled`]. Firmware left that resource. A refused effect, a timeout, a bad specifier, or a missing phandle fails the bind.
//! [`unbind`] rereads the same lists from the tree. Nothing is stored per node. If the node names `sleep`, that pin state is applied, then resets are asserted, clocks gated, and domains powered off, each reversed. It continues after an error and returns the first. Call it only for a node whose [`bind`] succeeded. Managers count references, so an extra release is an error. A reset line is not counted, so a line shared by two nodes is asserted when either unbinds.

use crate::boot::Soc;
use crate::clk::Clk;
use crate::consumer::{self, Entry, Sel};
use crate::effect::EffectSink;
use crate::fdt::{cell, Fdt, NodeId};
use crate::pd::Pd;
use crate::reset::Rst;
use crate::{Error, Result};

/// Entries one list can hold; a longer list is [`Error::Full`].
pub const MAX_ENTRIES: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Applied {
    pub domains: u8,
    /// How many non-zero `assigned-clock-rates` were written.
    pub rates: u8,
    pub clocks: u8,
    pub resets: u8,
    /// The `default` pin state was applied.
    pub pins: bool,
    /// Entries skipped because no provider is registered for them.
    pub unmodelled: u8,
}

/// One list, resolved. A placeholder or an unmodelled entry is `None` and keeps its index.
struct List<T> {
    v: [Option<T>; MAX_ENTRIES],
    n: usize,
    unmodelled: u8,
}

impl<T: Copy> List<T> {
    fn read(
        fdt: &Fdt<'_>,
        node: NodeId,
        prop: &str,
        cells_prop: &str,
        resolve: impl Fn(&Entry<'_>) -> Result<T>,
    ) -> Result<Self> {
        let n = consumer::count(fdt, node, prop, cells_prop)?;
        if n > MAX_ENTRIES {
            return Err(Error::Full);
        }
        let mut l = List { v: [None; MAX_ENTRIES], n, unmodelled: 0 };
        for i in 0..n {
            let Some(e) = consumer::slot(fdt, node, prop, cells_prop, i)? else { continue };
            match resolve(&e) {
                Ok(t) => l.v[i] = Some(t),
                Err(Error::NoProvider) => l.unmodelled += 1,
                Err(e) => return Err(e),
            }
        }
        Ok(l)
    }

    fn items(&self) -> impl DoubleEndedIterator<Item = T> + '_ {
        self.v[..self.n].iter().flatten().copied()
    }

    fn len(&self) -> u8 {
        self.items().count() as u8
    }
}

/// `step(item, true)` in order. On failure, `step(item, false)` newest-first for what already finished, then return that error. `Ok` is how many were applied.
fn up<T: Copy>(list: &List<T>, mut step: impl FnMut(T, bool) -> Result<()>) -> Result<u8> {
    for (done, t) in list.items().enumerate() {
        if let Err(e) = step(t, true) {
            let mut undo = [None; MAX_ENTRIES];
            for (k, u) in list.items().take(done).enumerate() {
                undo[k] = Some(u);
            }
            for u in undo[..done].iter().rev().flatten() {
                let _ = step(*u, false);
            }
            return Err(e);
        }
    }
    Ok(list.len())
}

/// Undo every item, newest first. Keep going, and return the first error.
fn down<T: Copy>(list: &List<T>, mut step: impl FnMut(T, bool) -> Result<()>) -> Result<()> {
    let mut first = Ok(());
    for t in list.items().rev() {
        if let Err(e) = step(t, false) {
            if first.is_ok() {
                first = Err(e);
            }
        }
    }
    first
}

/// What the node asks for, resolved against the providers that are registered. Building this does not touch hardware.
struct Plan {
    domains: List<Pd>,
    /// `assigned-clocks` paired with the rate at the same index. `0` means leave it.
    assigned: List<(Clk, u64)>,
    clocks: List<Clk>,
    resets: List<Rst>,
    /// The node names a `default` pin state. `sleep_pins` is the same check for `sleep`.
    default_pins: bool,
    sleep_pins: bool,
}

impl Plan {
    fn read(soc: &Soc<'_>, fdt: &Fdt<'_>, node: NodeId) -> Result<Plan> {
        let domains = List::read(fdt, node, "power-domains", "#power-domain-cells", |e| soc.domains.from_entry(e))?;
        let ac = List::read(fdt, node, "assigned-clocks", "#clock-cells", |e| soc.clocks.from_entry(e))?;
        let rates = fdt.prop(node, "assigned-clock-rates").unwrap_or(&[]);
        // Rate cell at the same index. Missing, or 0, leaves the clock as it is.
        let assigned = List {
            v: core::array::from_fn(|i| match (ac.v[i], cell(rates, i)) {
                (Some(c), Some(hz)) if hz != 0 => Some((c, hz as u64)),
                _ => None,
            }),
            n: ac.n,
            unmodelled: ac.unmodelled,
        };
        let clocks = List::read(fdt, node, "clocks", "#clock-cells", |e| soc.clocks.from_entry(e))?;
        let resets = List::read(fdt, node, "resets", "#reset-cells", |e| soc.resets.from_entry(e))?;
        let named = |name: &str| consumer::index_of(fdt, node, "pinctrl-names", name).is_ok();
        Ok(Plan { domains, assigned, clocks, resets, default_pins: named("default"), sleep_pins: named("sleep") })
    }
}

/// Give `node` what its properties ask of the SoC. Order, and what an error leaves behind, are in the module docs.
pub fn bind(
    soc: &mut Soc<'_>,
    fdt: &Fdt<'_>,
    fx: &mut dyn EffectSink,
    node: NodeId,
) -> Result<Applied> {
    let plan = Plan::read(soc, fdt, node)?;
    let mut a = Applied {
        unmodelled: plan.domains.unmodelled + plan.assigned.unmodelled + plan.clocks.unmodelled + plan.resets.unmodelled,
        ..Applied::default()
    };

    a.domains = up(&plan.domains, |d, on| if on { soc.domains.on(fx, d) } else { soc.domains.off(fx, d) })?;

    // Rates go in before the gates open, while nothing is running from the clock. A failure does not restore the old rate.
    let mut rates = 0u8;
    let mut r = Ok(());
    for (c, hz) in plan.assigned.items() {
        r = soc.clocks.set_rate(fx, c, hz).map(|_| ());
        if r.is_err() {
            break;
        }
        rates += 1;
    }
    if let Err(e) = r {
        let _ = down(&plan.domains, |d, _| soc.domains.off(fx, d));
        return Err(e);
    }
    a.rates = rates;

    match up(&plan.clocks, |c, on| if on { soc.clocks.enable(fx, c) } else { soc.clocks.disable(fx, c) }) {
        Ok(n) => a.clocks = n,
        Err(e) => {
            let _ = down(&plan.domains, |d, _| soc.domains.off(fx, d));
            return Err(e);
        }
    }

    match up(&plan.resets, |r, release| if release { soc.resets.deassert(fx, r) } else { soc.resets.assert(fx, r) }) {
        Ok(n) => a.resets = n,
        Err(e) => {
            let _ = down(&plan.clocks, |c, _| soc.clocks.disable(fx, c));
            let _ = down(&plan.domains, |d, _| soc.domains.off(fx, d));
            return Err(e);
        }
    }

    #[cfg(not(feature = "bind-skip-pinctrl-canary"))]
    if plan.default_pins {
        match soc.pins.select(fx, fdt, node, Sel::Name("default")) {
            Ok(()) => a.pins = true,
            // This image has no provider for that pad controller.
            Err(Error::NoProvider) => a.unmodelled += 1,
            Err(e) => {
                let _ = down(&plan.resets, |r, _| soc.resets.assert(fx, r));
                let _ = down(&plan.clocks, |c, _| soc.clocks.disable(fx, c));
                let _ = down(&plan.domains, |d, _| soc.domains.off(fx, d));
                return Err(e);
            }
        }
    }
    Ok(a)
}

/// Undo [`bind`] for `node`. Continue after an error and return the first one.
pub fn unbind(
    soc: &mut Soc<'_>,
    fdt: &Fdt<'_>,
    fx: &mut dyn EffectSink,
    node: NodeId,
) -> Result<()> {
    let plan = Plan::read(soc, fdt, node)?;
    let mut first = Ok(());
    let mut note = |r: Result<()>| {
        if first.is_ok() {
            first = r;
        }
    };
    if plan.sleep_pins {
        note(match soc.pins.select(fx, fdt, node, Sel::Name("sleep")) {
            Err(Error::NoProvider) => Ok(()),
            r => r,
        });
    }
    note(down(&plan.resets, |r, _| soc.resets.assert(fx, r)));
    note(down(&plan.clocks, |c, _| soc.clocks.disable(fx, c)));
    note(down(&plan.domains, |d, _| soc.domains.off(fx, d)));
    first
}
