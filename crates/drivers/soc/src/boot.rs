// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Scan into storage that outlives the managers borrowing it. A controller's input clocks are registered first, so rates can resolve.
//! Always-on rails go through the effect sink. Providers that do not fit are counted in [`Report::dropped`].

use crate::clk::{self, ClockOps, ClockTree, Parent};
use crate::effect::EffectSink;
use crate::fdt::{Fdt, NodeId};
use crate::fixed::{FixedClock, FixedRegulator};
use crate::jh7110::{Jh7110Clk, Jh7110Iomux, Jh7110Pll, Jh7110Pmu, Jh7110Reset, PadWords};
use crate::k1::{K1Clk, P1Buck};
use crate::pd::{self, PowerDomains};
use crate::pinctrl::{self, Pinctrl};
use crate::regulator::{self, Io, RegulatorOps, Regulators};
use crate::reset::{self, Resets};
use crate::{Error, Open, Result};
use azos_drvkit::Mmio;

/// Hardware families compiled into the image; generic providers need no family.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Families {
    /// StarFive JH7110 clock, reset, power and pad controllers.
    pub jh7110: bool,
    /// SpacemiT K1 CPU clocks and P1 PMIC bucks.
    pub k1: bool,
}

/// One clock controller, whatever the family, so the tree's slots share a type.
pub enum ClkProvider<M> {
    Fixed(FixedClock),
    Jh7110(Jh7110Clk<M>),
    Jh7110Pll(Jh7110Pll<M>),
    K1(K1Clk<M>),
}

impl<M: Mmio> ClkProvider<M> {
    fn ops(&self) -> &dyn ClockOps {
        match self {
            ClkProvider::Fixed(c) => c,
            ClkProvider::Jh7110(c) => c,
            ClkProvider::Jh7110Pll(c) => c,
            ClkProvider::K1(c) => c,
        }
    }
    fn ops_mut(&mut self) -> &mut dyn ClockOps {
        match self {
            ClkProvider::Fixed(c) => c,
            ClkProvider::Jh7110(c) => c,
            ClkProvider::Jh7110Pll(c) => c,
            ClkProvider::K1(c) => c,
        }
    }
}

impl<M: Mmio> ClockOps for ClkProvider<M> {
    fn count(&self) -> u32 {
        self.ops().count()
    }
    fn modelled(&self, id: u32) -> bool {
        self.ops().modelled(id)
    }
    fn input_names(&self) -> &'static [&'static str] {
        self.ops().input_names()
    }
    fn parent(&mut self, id: u32) -> Result<Parent> {
        self.ops_mut().parent(id)
    }
    fn gated(&self, id: u32) -> bool {
        self.ops().gated(id)
    }
    fn enable(&mut self, id: u32) -> Result<()> {
        self.ops_mut().enable(id)
    }
    fn disable(&mut self, id: u32) -> Result<()> {
        self.ops_mut().disable(id)
    }
    fn is_enabled(&mut self, id: u32) -> Result<bool> {
        self.ops_mut().is_enabled(id)
    }
    fn rate(&mut self, id: u32, parent_rate: u64) -> Result<u64> {
        self.ops_mut().rate(id, parent_rate)
    }
    fn set_rate(&mut self, id: u32, rate: u64, parent_rate: u64) -> Result<u64> {
        self.ops_mut().set_rate(id, rate, parent_rate)
    }
    fn round_rate(&mut self, id: u32, rate: u64, parent_rate: u64) -> Result<u64> {
        self.ops_mut().round_rate(id, rate, parent_rate)
    }
}

/// One rail, whatever the family, so the regulator slots share a type.
pub enum RegProvider {
    Fixed(FixedRegulator),
    P1(P1Buck),
}

impl RegProvider {
    fn ops_mut(&mut self) -> &mut dyn RegulatorOps {
        match self {
            RegProvider::Fixed(r) => r,
            RegProvider::P1(r) => r,
        }
    }
}

impl RegulatorOps for RegProvider {
    fn needs_i2c(&self) -> bool {
        matches!(self, RegProvider::P1(_))
    }
    fn reachable(&self, io: &Io<'_>) -> bool {
        match self {
            RegProvider::Fixed(r) => r.reachable(io),
            RegProvider::P1(r) => r.reachable(io),
        }
    }
    fn enable(&mut self, io: &mut Io<'_>) -> Result<()> {
        self.ops_mut().enable(io)
    }
    fn disable(&mut self, io: &mut Io<'_>) -> Result<()> {
        self.ops_mut().disable(io)
    }
    fn is_enabled(&mut self, io: &mut Io<'_>) -> Result<bool> {
        self.ops_mut().is_enabled(io)
    }
    fn voltage(&mut self, io: &mut Io<'_>) -> Result<u32> {
        self.ops_mut().voltage(io)
    }
    fn set_voltage(&mut self, io: &mut Io<'_>, uv: u32) -> Result<()> {
        self.ops_mut().set_voltage(io, uv)
    }
}

/// Providers found in one tree, each kept with its node.
pub struct Storage<M> {
    clk: [Option<(NodeId, ClkProvider<M>)>; clk::MAX_PROVIDERS],
    rst: [Option<(NodeId, Jh7110Reset<M>)>; reset::MAX_PROVIDERS],
    pd: [Option<(NodeId, Jh7110Pmu<M>)>; pd::MAX_PROVIDERS],
    pin: [Option<(NodeId, Jh7110Iomux<M>)>; pinctrl::MAX_PROVIDERS],
    reg: [Option<(NodeId, RegProvider)>; regulator::MAX_REGULATORS],
    dropped: u8,
}

impl<M> Default for Storage<M> {
    fn default() -> Self {
        Self::new()
    }
}

/// Skip a node that is already stored. A new node with no free slot counts as dropped.
fn put<T>(slots: &mut [Option<(NodeId, T)>], dropped: &mut u8, node: NodeId, v: T) {
    if slots.iter().flatten().any(|(n, _)| *n == node) {
        return;
    }
    match slots.iter_mut().find(|s| s.is_none()) {
        Some(s) => *s = Some((node, v)),
        None => *dropped = dropped.saturating_add(1),
    }
}

impl<M> Storage<M> {
    pub const fn new() -> Self {
        Storage {
            clk: [const { None }; clk::MAX_PROVIDERS],
            rst: [const { None }; reset::MAX_PROVIDERS],
            pd: [const { None }; pd::MAX_PROVIDERS],
            pin: [const { None }; pinctrl::MAX_PROVIDERS],
            reg: [const { None }; regulator::MAX_REGULATORS],
            dropped: 0,
        }
    }
}

impl<M: Mmio> Storage<M> {
    /// After [`Self::scan`]: the pad controllers change the words the GPIO driver also writes through `w`.
    pub fn share_pads(&mut self, w: PadWords) {
        self.pin.iter_mut().flatten().for_each(|(_, p)| p.share(w));
    }
}

impl<M: Mmio + Clone> Storage<M> {
    /// Scan once, into empty storage that will outlive the managers borrowing it.
    /// `map` runs once per distinct `(base, size)`. Unmapped providers, and providers past the limit, count in [`Report::dropped`].
    pub fn scan(&mut self, fdt: &Fdt<'_>, fam: Families, map: impl FnMut(u64, u64) -> Option<M>) -> Windows {
        let mut open = Opener::new(map);
        // Store a provider that built. A match that got no register window counts as dropped.
        macro_rules! provider {
            ($slots:expr, $node:expr, $make:expr, $wrap:expr) => {{
                let before = open.refused;
                match $make {
                    Some(p) => put(&mut $slots, &mut self.dropped, $node, $wrap(p)),
                    None if open.refused != before => self.dropped = self.dropped.saturating_add(1),
                    None => {}
                }
            }};
        }
        fdt.walk(|n| {
            if fam.jh7110 {
                provider!(self.clk, n, Jh7110Clk::from_dt(fdt, n, &mut open), ClkProvider::Jh7110);
                provider!(self.clk, n, Jh7110Pll::from_dt(fdt, n, &mut open), ClkProvider::Jh7110Pll);
                provider!(self.rst, n, Jh7110Reset::from_dt(fdt, n, &mut open), |r| r);
                provider!(self.pd, n, Jh7110Pmu::from_dt(fdt, n, &mut open), |p| p);
                provider!(self.pin, n, Jh7110Iomux::from_dt(fdt, n, &mut open), |p| p);
            }
            if fam.k1 {
                provider!(self.clk, n, K1Clk::from_dt(fdt, n, &mut open), ClkProvider::K1);
                if let Some(b) = P1Buck::from_dt(fdt, n) {
                    put(&mut self.reg, &mut self.dropped, n, RegProvider::P1(b));
                }
            }
            if let Some(r) = FixedRegulator::from_dt(fdt, n) {
                put(&mut self.reg, &mut self.dropped, n, RegProvider::Fixed(r));
            }
        });
        // Fixed clocks that feed the controllers just found, then any other fixed clock.
        for i in 0..self.clk.len() {
            let Some((node, names)) = self.clk[i].as_ref().map(|(n, p)| (*n, p.input_names())) else { continue };
            for (k, name) in names.iter().enumerate() {
                let Ok(e) = clk::input_entry(fdt, node, k, name) else { continue };
                if let Some(c) = FixedClock::from_dt(fdt, e.provider) {
                    put(&mut self.clk, &mut self.dropped, e.provider, ClkProvider::Fixed(c));
                }
            }
        }
        fdt.walk(|n| {
            if let Some(c) = FixedClock::from_dt(fdt, n) {
                put(&mut self.clk, &mut self.dropped, n, ClkProvider::Fixed(c));
            }
        });
        Windows { mapped: open.mapped, failed: open.failed }
    }
}

/// Each register window is mapped once. Providers that share a `(base, size)` share that mapping.
struct Opener<M, F> {
    map: F,
    seen: [Option<((u64, u64), Option<M>)>; MAX_WINDOWS],
    n: usize,
    mapped: u8,
    failed: u8,
    /// Opens answered `None`, including repeats of a window already refused.
    refused: u32,
}

impl<M, F> Opener<M, F> {
    fn new(map: F) -> Self {
        Opener { map, seen: [const { None }; MAX_WINDOWS], n: 0, mapped: 0, failed: 0, refused: 0 }
    }
}

impl<M: Clone, F: FnMut(u64, u64) -> Option<M>> Open<M> for Opener<M, F> {
    fn open(&mut self, base: u64, size: u64) -> Option<M> {
        let w = (base, size);
        let known = self.seen[..self.n].iter().flatten().find(|(k, _)| *k == w).map(|(_, m)| m.clone());
        let got = match known {
            Some(m) => m,
            // No slot left to remember this window, so it is not mapped.
            None if self.n == MAX_WINDOWS => None,
            None => {
                let m = (self.map)(base, size);
                if m.is_some() {
                    self.mapped += 1;
                } else {
                    self.failed += 1;
                }
                self.seen[self.n] = Some((w, m.clone()));
                self.n += 1;
                m
            }
        };
        if got.is_none() {
            self.refused += 1;
        }
        got
    }
}

/// Register windows one clock provider can own. The K1 complex has three.
pub const MAX_CLK_WINDOWS: usize = 3;

/// Upper bound on JH7110 register windows, for the VisionFive 2 MMIO budget test.
/// A clock provider and a reset provider in the same block share one mapping.
pub const MAX_WINDOWS_JH7110: usize = 4 + reset::MAX_PROVIDERS + pd::MAX_PROVIDERS + pinctrl::MAX_PROVIDERS;

/// Room for the JH7110 plus one K1 complex. Only the first APMU node is used.
/// A provider past this limit is dropped and its window is not mapped.
pub const MAX_WINDOWS: usize = MAX_WINDOWS_JH7110 + MAX_CLK_WINDOWS - 1;

/// How [`Storage::scan`] treated the register windows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Windows {
    /// Distinct windows `map` accepted.
    pub mapped: u8,
    /// Windows `map` refused. Their providers are dropped.
    pub failed: u8,
}

/// What [`Soc::build`] managed to register.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Report {
    pub clocks: u8,
    pub resets: u8,
    pub regulators: u8,
    pub domains: u8,
    pub pin_controllers: u8,
    /// Providers found but not kept: no free slot, no register window, or too big for a manager.
    pub dropped: u8,
    /// Rails not registered because the image has no I2C master.
    pub no_transport: u8,
    /// Always-on rails not pinned yet: the I2C master was absent, or the operation failed.
    /// [`Soc::retry_always_on`] tries again after the master attaches.
    pub always_on_pending: u8,
    /// How many rails `regulator-always-on` switched on, or the error that stopped the pass.
    pub always_on: core::result::Result<u8, Error>,
}

/// The five managers, borrowing the providers in a [`Storage`].
pub struct Soc<'p> {
    pub clocks: ClockTree<'p>,
    pub resets: Resets<'p>,
    pub regulators: Regulators<'p>,
    pub domains: PowerDomains<'p>,
    pub pins: Pinctrl<'p>,
    pub report: Report,
}

impl<'p> Soc<'p> {
    /// Register the providers, resolve clock inputs, and switch on always-on rails through `fx`.
    pub fn build<M: Mmio + 'p>(storage: &'p mut Storage<M>, fdt: &Fdt<'_>, io: &mut Io<'_>, fx: &mut dyn EffectSink) -> Soc<'p> {
        let Storage { clk, rst, pd, pin, reg, dropped } = storage;
        let mut clocks = ClockTree::new();
        let mut resets = Resets::new();
        let mut regulators = Regulators::new();
        let mut domains = PowerDomains::new();
        let mut pins = Pinctrl::new();
        let mut report = Report { clocks: 0, resets: 0, regulators: 0, domains: 0, pin_controllers: 0, dropped: *dropped, no_transport: 0, always_on_pending: 0, always_on: Ok(0) };
        // A provider the manager's table cannot hold counts as dropped.
        let mut refused = |ok: bool, n: &mut u8| {
            if ok {
                *n += 1;
            } else {
                report.dropped = report.dropped.saturating_add(1);
            }
        };
        let mut counts = [0u8; 5];
        for (node, p) in clk.iter_mut().flatten() {
            refused(clocks.add(*node, p).is_ok(), &mut counts[0]);
        }
        for (node, p) in rst.iter_mut().flatten() {
            refused(resets.add(*node, p).is_ok(), &mut counts[1]);
        }
        let mut no_transport = 0u8;
        for (node, p) in reg.iter_mut().flatten() {
            // Register a PMIC rail only when its bus is reachable. The always-on pass must not try a rail it cannot touch.
            if p.needs_i2c() && io.i2c.is_none() {
                no_transport = no_transport.saturating_add(1);
                continue;
            }
            refused(regulators.add(fdt, *node, p).is_ok(), &mut counts[2]);
        }
        for (node, p) in pd.iter_mut().flatten() {
            refused(domains.add(*node, p).is_ok(), &mut counts[3]);
        }
        for (node, p) in pin.iter_mut().flatten() {
            refused(pins.add(*node, p).is_ok(), &mut counts[4]);
        }
        report.clocks = counts[0];
        report.resets = counts[1];
        report.regulators = counts[2];
        report.domains = counts[3];
        report.pin_controllers = counts[4];
        report.no_transport = no_transport;
        clocks.link(fdt);
        report.always_on = regulators.enable_always_on(io, fx).map(|n| n as u8);
        report.always_on_pending = regulators.always_on_pending();
        Soc { clocks, resets, regulators, domains, pins, report }
    }

    /// Try again after the I2C master attaches. Count rails that pin on this pass, keep the first error, and recount what is still pending.
    /// The PMIC transfers are too slow to sit under a spinlock.
    pub fn retry_always_on(&mut self, io: &mut Io<'_>, fx: &mut dyn EffectSink) {
        match self.regulators.enable_always_on(io, fx) {
            Ok(n) => {
                if let Ok(total) = &mut self.report.always_on {
                    *total = total.saturating_add(n as u8);
                }
            }
            Err(e) => {
                if self.report.always_on.is_ok() {
                    self.report.always_on = Err(e);
                }
            }
        }
        self.report.always_on_pending = self.regulators.always_on_pending();
    }
}
