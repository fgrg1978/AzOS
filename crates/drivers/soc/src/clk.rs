// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An enabled clock holds one reference on its parent, so parents turn on first and off last.
//! A clock left running by firmware has no reference. It is gated only when a matching enable is released.

use crate::consumer::{self, Entry, Sel};
use crate::effect::{self, issue, Class, Effect, EffectSink, Op};
use crate::fdt::{Fdt, NodeId};
use crate::{Error, Result};

pub const MAX_PROVIDERS: usize = 6;
/// Clocks per controller (JH7110 sys has fewer than 200).
pub const MAX_CLOCKS: usize = 256;
/// Longest parent chain.
pub const MAX_DEPTH: usize = 8;
/// External inputs (`clocks` entries) per controller.
pub const MAX_INPUTS: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Clk {
    pub prov: u8,
    pub id: u16,
}

/// Where a clock's input comes from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Parent {
    /// A root.
    None,
    /// Another clock of the same controller.
    Local(u32),
    /// Entry `i` of [`ClockOps::input_names`].
    Input(u8),
}

pub trait ClockOps {
    /// Clock ids are `0..count()`.
    fn count(&self) -> u32;
    /// `false` when the binding names a clock this provider does not implement.
    /// Bind treats the resulting [`Error::NoProvider`] as unmodelled: firmware left it, and the device still binds.
    fn modelled(&self, id: u32) -> bool {
        id < self.count()
    }
    /// Names [`Parent::Input`] indexes. Empty when the controller has none.
    fn input_names(&self) -> &'static [&'static str] {
        &[]
    }
    /// Where `id` gets its input right now. A mux reads its select field.
    fn parent(&mut self, id: u32) -> Result<Parent>;
    /// A clock with no gate is counted and never switched. It writes no effect record.
    fn gated(&self, id: u32) -> bool;
    fn enable(&mut self, id: u32) -> Result<()>;
    fn disable(&mut self, id: u32) -> Result<()>;
    fn is_enabled(&mut self, id: u32) -> Result<bool>;
    /// Rate of `id` given `parent_rate`. A root that reports 0 has no rate of its own. That is a provider bug.
    fn rate(&mut self, id: u32, parent_rate: u64) -> Result<u64>;
    /// Program `id` to the closest rate it can make, and return that rate.
    fn set_rate(&mut self, id: u32, rate: u64, parent_rate: u64) -> Result<u64>;
    /// The rate [`ClockOps::set_rate`] would land on, from the registers as they are. Nothing is written.
    /// [`Error::Unsupported`] when the provider cannot say.
    fn round_rate(&mut self, id: u32, rate: u64, parent_rate: u64) -> Result<u64> {
        let _ = (id, rate, parent_rate);
        Err(Error::Unsupported)
    }
}

struct Slot<'p> {
    node: NodeId,
    ops: &'p mut dyn ClockOps,
    inputs: [Option<Clk>; MAX_INPUTS],
    refs: [u16; MAX_CLOCKS],
}

/// Input `k` of `node`, named `name`. Look up by `clock-names`, or by index when the node has no names (`starfive,jh7110-pll`).
pub fn input_entry<'a>(fdt: &Fdt<'a>, node: NodeId, k: usize, name: &str) -> Result<Entry<'a>> {
    let sel = if fdt.has_prop(node, "clock-names") { Sel::Name(name) } else { Sel::Index(k) };
    consumer::lookup(fdt, node, "clocks", "clock-names", "#clock-cells", sel)
}

pub struct ClockTree<'p> {
    slots: [Option<Slot<'p>>; MAX_PROVIDERS],
}

impl<'p> Default for ClockTree<'p> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'p> ClockTree<'p> {
    pub const fn new() -> Self {
        ClockTree { slots: [const { None }; MAX_PROVIDERS] }
    }

    /// Register `node`. Call [`ClockTree::link`] only after every controller is in.
    pub fn add(&mut self, node: NodeId, ops: &'p mut dyn ClockOps) -> Result<u8> {
        if ops.count() as usize > MAX_CLOCKS || ops.input_names().len() > MAX_INPUTS {
            return Err(Error::Full);
        }
        let i = self.slots.iter().position(|s| s.is_none()).ok_or(Error::Full)?;
        self.slots[i] = Some(Slot { node, ops, inputs: [None; MAX_INPUTS], refs: [0; MAX_CLOCKS] });
        Ok(i as u8)
    }

    /// Resolve each controller's `clocks` inputs. An input this tree cannot name stays unresolved and returns `NoProvider` when something asks for it.
    pub fn link(&mut self, fdt: &Fdt<'_>) {
        for i in 0..MAX_PROVIDERS {
            let (node, names) = match &self.slots[i] {
                Some(s) => (s.node, s.ops.input_names()),
                None => continue,
            };
            for (k, name) in names.iter().enumerate() {
                let found = input_entry(fdt, node, k, name).ok().and_then(|e| self.resolve(&e));
                if let Some(s) = self.slots[i].as_mut() {
                    s.inputs[k] = found;
                }
            }
        }
    }

    fn resolve(&self, e: &consumer::Entry<'_>) -> Option<Clk> {
        let prov = self.slots.iter().position(|s| s.as_ref().is_some_and(|s| s.node == e.provider))?;
        let id = e.id().ok()?;
        let s = self.slots[prov].as_ref()?;
        if !s.ops.modelled(id) {
            return None;
        }
        Some(Clk { prov: prov as u8, id: id as u16 })
    }

    /// The clock `sel` of `consumer`'s `clocks` property.
    pub fn get(&self, fdt: &Fdt<'_>, consumer: NodeId, sel: Sel<'_>) -> Result<Clk> {
        self.from_entry(&consumer::lookup(fdt, consumer, "clocks", "clock-names", "#clock-cells", sel)?)
    }

    /// The clock a resolved `clocks` or `assigned-clocks` entry names.
    pub fn from_entry(&self, e: &Entry<'_>) -> Result<Clk> {
        let prov = self
            .slots
            .iter()
            .position(|s| s.as_ref().is_some_and(|s| s.node == e.provider))
            .ok_or(Error::NoProvider)?;
        let id = e.id()?;
        let s = self.slots[prov].as_ref().ok_or(Error::NoProvider)?;
        if id >= s.ops.count() {
            return Err(Error::BadSpec);
        }
        if !s.ops.modelled(id) {
            return Err(Error::NoProvider);
        }
        Ok(Clk { prov: prov as u8, id: id as u16 })
    }

    fn slot(&mut self, clk: Clk) -> Result<&mut Slot<'p>> {
        let s = self.slots.get_mut(clk.prov as usize).and_then(|s| s.as_mut()).ok_or(Error::NoProvider)?;
        if clk.id as u32 >= s.ops.count() {
            return Err(Error::BadSpec);
        }
        Ok(s)
    }

    /// The parent of `clk` now, `None` for a root.
    pub fn parent(&mut self, clk: Clk) -> Result<Option<Clk>> {
        let s = self.slot(clk)?;
        match s.ops.parent(clk.id as u32)? {
            Parent::None => Ok(None),
            Parent::Local(id) => {
                if id >= s.ops.count() {
                    return Err(Error::BadSpec);
                }
                Ok(Some(Clk { prov: clk.prov, id: id as u16 }))
            }
            Parent::Input(i) => match s.inputs.get(i as usize).copied().flatten() {
                Some(p) => Ok(Some(p)),
                None => Err(Error::NoProvider),
            },
        }
    }

    /// `clk` and its ancestors, `clk` first; the count.
    fn chain(&mut self, clk: Clk) -> Result<([Clk; MAX_DEPTH], usize)> {
        let mut out = [clk; MAX_DEPTH];
        let mut n = 1;
        while let Some(p) = self.parent(out[n - 1])? {
            if n == MAX_DEPTH || out[..n].contains(&p) {
                return Err(Error::Depth);
            }
            out[n] = p;
            n += 1;
        }
        Ok((out, n))
    }

    /// References held on `clk` (direct users plus enabled children).
    pub fn refs(&self, clk: Clk) -> u16 {
        self.slots
            .get(clk.prov as usize)
            .and_then(|s| s.as_ref())
            .and_then(|s| s.refs.get(clk.id as usize).copied())
            .unwrap_or(0)
    }

    /// Is `clk` running: its gate is open, or it has none.
    pub fn is_enabled(&mut self, clk: Clk) -> Result<bool> {
        let s = self.slot(clk)?;
        if !s.ops.gated(clk.id as u32) {
            return Ok(true);
        }
        s.ops.is_enabled(clk.id as u32)
    }

    /// The rate of `clk`, computed from the root down.
    pub fn rate(&mut self, clk: Clk) -> Result<u64> {
        let (chain, n) = self.chain(clk)?;
        let mut rate = 0u64;
        for c in chain[..n].iter().rev() {
            rate = self.slot(*c)?.ops.rate(c.id as u32, rate)?;
        }
        Ok(rate)
    }

    /// Closest rate the controller can make. Child dividers are left alone, so their rates move on the next [`ClockTree::rate`].
    pub fn set_rate(&mut self, fx: &mut dyn EffectSink, clk: Clk, hz: u64) -> Result<u64> {
        let (chain, n) = self.chain(clk)?;
        let mut parent_rate = 0u64;
        for c in chain[1..n].iter().rev() {
            parent_rate = self.slot(*c)?.ops.rate(c.id as u32, parent_rate)?;
        }
        let s = self.slot(clk)?;
        issue(fx, fx_of(clk, Op::SetRate, Class::Reversible, hz), || s.ops.set_rate(clk.id as u32, hz, parent_rate))
    }

    /// Rate [`ClockTree::set_rate`] would reach from the registers as they stand. Nothing is written or recorded.
    pub fn round_rate(&mut self, clk: Clk, hz: u64) -> Result<u64> {
        let (chain, n) = self.chain(clk)?;
        let mut parent_rate = 0u64;
        for c in chain[1..n].iter().rev() {
            parent_rate = self.slot(*c)?.ops.rate(c.id as u32, parent_rate)?;
        }
        self.slot(clk)?.ops.round_rate(clk.id as u32, hz, parent_rate)
    }

    /// The first reference opens gates from the root down. On failure the gates just opened are closed again, and no reference is counted.
    pub fn enable(&mut self, fx: &mut dyn EffectSink, clk: Clk) -> Result<()> {
        let (chain, n) = self.chain(clk)?;
        // Clocks moving 0 -> 1, from `clk` up to but not including the first ancestor that already has a reference.
        let mut first_held = n;
        for (k, c) in chain[..n].iter().enumerate() {
            if self.refs(*c) > 0 {
                first_held = k;
                break;
            }
        }
        for k in (0..first_held).rev() {
            let c = chain[k];
            let res = self.slot(c).and_then(|s| {
                if !s.ops.gated(c.id as u32) {
                    return Ok(());
                }
                issue(fx, fx_of(c, Op::Enable, Class::Reversible, 1), || s.ops.enable(c.id as u32))
            });
            if let Err(e) = res {
                for u in chain[k + 1..first_held].iter() {
                    let _ = self.slot(*u).and_then(|s| {
                        if !s.ops.gated(u.id as u32) {
                            return Ok(());
                        }
                        issue(fx, fx_of(*u, Op::Disable, Class::Safe, 0), || s.ops.disable(u.id as u32))
                    });
                }
                return Err(e);
            }
        }
        // References are stored only after the gates open, so a failure above left them alone.
        // Each clock just opened is held once: by its enabled child, or by the caller when it is `clk`.
        for c in chain[..first_held].iter() {
            self.slot(*c)?.refs[c.id as usize] = 1;
        }
        if first_held < n {
            // `clk` was already held: one more direct user. Otherwise the held ancestor gains this child.
            let a = chain[first_held];
            self.slot(a)?.refs[a.id as usize] += 1;
        }
        Ok(())
    }

    /// The last reference closes the gate, then each ancestor this call was the last user of.
    pub fn disable(&mut self, fx: &mut dyn EffectSink, clk: Clk) -> Result<()> {
        let (chain, n) = self.chain(clk)?;
        for c in chain[..n].iter() {
            let refs = self.refs(*c);
            if refs == 0 {
                return Err(Error::Unbalanced);
            }
            if refs > 1 {
                self.slot(*c)?.refs[c.id as usize] = refs - 1;
                return Ok(());
            }
            let s = self.slot(*c)?;
            if s.ops.gated(c.id as u32) {
                issue(fx, fx_of(*c, Op::Disable, Class::Safe, 0), || s.ops.disable(c.id as u32))?;
            }
            s.refs[c.id as usize] = 0;
        }
        Ok(())
    }
}

fn fx_of(c: Clk, op: Op, class: Class, value: u64) -> Effect {
    Effect { kind: effect::KIND_CLOCK, op, class, provider: c.prov, id: c.id as u32, value }
}
