// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A legacy interrupt line shared by ring-3 drivers, mediated by the kernel. A PCI 2.3 function says in its Status register whether it
//! raised the line (Interrupt Status) and can be silenced without touching the line (Interrupt Disable in Command). The kernel reads the
//! first on every interrupt and delivers only to the sharers whose function raised it, then holds each of them silent until its owner
//! answers. A driver is never the evidence of its own interrupt: one that answers without having been delivered one loses the line, and
//! one that storms is silenced at its own function, so the line stays open for the others.

/// The two bits of a function's configuration space the mediator uses, read and written by the kernel through ECAM.
pub trait Pci2 {
    /// Interrupt Status of `function`: `None` when the function cannot be read or does not implement PCI 2.3.
    fn interrupt_status(&self, function: u32) -> Option<bool>;
    /// Set Interrupt Disable of `function` to `off`; the value read back, `None` when the function cannot be written.
    fn interrupt_disable(&self, function: u32, off: bool) -> Option<bool>;
}

/// What a posture allows. `share` is off where a line has one owner only (hardened, certifiable).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub share: bool,
    /// Deliveries a sharer gets between two replenishments.
    pub budget: u32,
}

/// Why a driver may not take the line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refuse {
    /// The posture gives a line to one owner.
    Off,
    /// The topology does not list this function as a sharer.
    NotListed,
    /// The function's Interrupt Status cannot be read: it cannot be told from another one.
    NoStatus,
    /// Interrupt Disable does not stick: the function cannot be silenced, so it cannot share.
    NoMasking,
    /// The line, or the table, holds no more sharers.
    Full,
    /// The function already holds a place.
    Taken,
}

/// One answer to [`Mediator::ack`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ack {
    /// The delivery is answered: the function may raise the line again.
    Done,
    /// Nothing was delivered to this function's sharer: it claimed an interrupt that was not its own and lost the line.
    FalseClaim,
    /// The function holds no place on a line.
    Unknown,
}

/// What an interrupt on a shared line came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delivery<const S: usize> {
    /// `(function, place)` of each sharer delivered to, in table order.
    pub functions: [Option<(u32, u32)>; S],
    /// No sharer had raised the line for longer than the bound: the kernel masks the line itself.
    pub mask_line: bool,
}

/// Interrupts in a row that no sharer raised before the line is masked (Kconfig `IRQ_INTX_UNCLAIMED`).
pub const UNCLAIMED_MAX: u32 = azos_limits::IRQ_INTX_UNCLAIMED as u32;

impl Policy {
    /// What the build allows (Kconfig `IRQ_INTX_SHARE`, `IRQ_INTX_BUDGET`): the posture's default is in the Kconfig.
    pub const fn build() -> Self {
        Policy { share: azos_limits::IRQ_INTX_SHARE, budget: azos_limits::IRQ_INTX_BUDGET as u32 }
    }
}

/// The mediator of the build: `IRQ_INTX_LINES` lines of `IRQ_INTX_SHARERS` sharers.
pub type Shared = Mediator<{ azos_limits::IRQ_INTX_LINES }, { azos_limits::IRQ_INTX_SHARERS }>;

#[derive(Clone, Copy)]
struct Sharer {
    owner: u32,
    /// Number of this place, from [`Mediator::join`]: never reused, so an answer or a leave of an earlier place of the same function
    /// or owner touches nothing.
    place: u32,
    function: u32,
    budget: u32,
    delivered: bool,
    starved: bool,
}

#[derive(Clone, Copy)]
struct Line {
    line: u32,
    sharers: [Option<Sharer>; 8],
    unclaimed: u32,
}

/// `L` shared lines of up to `S` sharers each (`S` at most 8).
pub struct Mediator<const L: usize, const S: usize> {
    lines: [Option<Line>; L],
    ejected: u32,
    next_place: u32,
}

impl<const L: usize, const S: usize> Mediator<L, S> {
    const OK: () = assert!(S >= 1 && S <= 8);

    pub const fn new() -> Self {
        let () = Self::OK;
        Self { lines: [None; L], ejected: 0, next_place: 1 }
    }

    /// Sharers that lost a line by a false claim, since boot.
    pub fn ejected(&self) -> u32 {
        self.ejected
    }

    /// Give `owner` a place for `function` on `line`: its number, and whether this call made it (the same owner asking again keeps the
    /// place it has). The function is probed first: its status must be readable and its Interrupt Disable must stick, or it is
    /// refused whatever the topology says. `listed` is the topology's word for this function.
    pub fn join(&mut self, line: u32, function: u32, owner: u32, listed: bool, pci: &impl Pci2, policy: Policy) -> Result<(u32, bool), Refuse> {
        if !policy.share {
            return Err(Refuse::Off);
        }
        if !listed {
            return Err(Refuse::NotListed);
        }
        if let Some((li, si)) = self.find(function) {
            let held = self.lines[li].as_ref().and_then(|l| l.sharers[si]).filter(|s| s.owner == owner);
            return held.map(|s| (s.place, false)).ok_or(Refuse::Taken);
        }
        if pci.interrupt_status(function).is_none() {
            return Err(Refuse::NoStatus);
        }
        if pci.interrupt_disable(function, true) != Some(true) {
            let _ = pci.interrupt_disable(function, false);
            return Err(Refuse::NoMasking);
        }
        if pci.interrupt_disable(function, false) != Some(false) {
            return Err(Refuse::NoMasking);
        }
        let at = match self.lines.iter().position(|l| l.is_some_and(|l| l.line == line)) {
            Some(at) => at,
            None => self.lines.iter().position(Option::is_none).ok_or(Refuse::Full)?,
        };
        let entry = self.lines[at].get_or_insert(Line { line, sharers: [None; 8], unclaimed: 0 });
        let slot = entry.sharers[..S].iter().position(Option::is_none).ok_or(Refuse::Full)?;
        let place = self.next_place;
        self.next_place = place.wrapping_add(1).max(1);
        entry.sharers[slot] = Some(Sharer { owner, place, function, budget: policy.budget, delivered: false, starved: false });
        Ok((place, true))
    }

    /// The line's interrupt: read every sharer's Interrupt Status, deliver to those that raised it within their budget, and hold each of
    /// them silent at its function until [`ack`](Self::ack). A sharer out of budget is silenced without a delivery.
    pub fn deliver(&mut self, line: u32, pci: &impl Pci2) -> Delivery<S> {
        let mut out = Delivery { functions: [None; S], mask_line: false };
        let Some(entry) = self.lines.iter_mut().flatten().find(|l| l.line == line) else {
            out.mask_line = true;
            return out;
        };
        let mut raised = false;
        for (i, slot) in entry.sharers[..S].iter_mut().enumerate() {
            let Some(s) = slot else { continue };
            let pending = pci.interrupt_status(s.function) == Some(true);
            if !pending && !cfg!(feature = "intx-mediator-deliver-all-canary") {
                continue;
            }
            raised |= pending;
            if s.delivered || s.starved {
                continue;
            }
            let _ = pci.interrupt_disable(s.function, true);
            if s.budget == 0 {
                s.starved = true;
                continue;
            }
            s.budget -= 1;
            s.delivered = true;
            out.functions[i] = Some((s.function, s.place));
        }
        if raised {
            entry.unclaimed = 0;
        } else {
            entry.unclaimed += 1;
            out.mask_line = entry.unclaimed >= UNCLAIMED_MAX;
        }
        out
    }

    /// The sharer of `function` that holds `place` answers its delivery: the function may raise the line again. One that answers without a
    /// delivery claimed an interrupt that was not its own: its function stays silent and its place is gone. An answer for another place
    /// (a stale one, after a rebind or a new owner) is `Unknown` and touches nothing.
    pub fn ack(&mut self, function: u32, place: u32, pci: &impl Pci2) -> Ack {
        let Some((li, si)) = self.find(function) else { return Ack::Unknown };
        let Some(line) = self.lines[li].as_mut() else { return Ack::Unknown };
        let Some(s) = line.sharers[si].as_mut() else { return Ack::Unknown };
        if s.place != place && !cfg!(feature = "intx-ack-ignores-owner-canary") {
            return Ack::Unknown;
        }
        if s.delivered {
            s.delivered = false;
            if !s.starved {
                let _ = pci.interrupt_disable(s.function, false);
            }
            return Ack::Done;
        }
        let _ = pci.interrupt_disable(s.function, true);
        if !cfg!(feature = "intx-false-claim-keeps-line-canary") {
            line.sharers[si] = None;
            self.ejected += 1;
            self.prune(li);
        }
        Ack::FalseClaim
    }

    /// A delivery nobody can take (no binding, or its port is full) is given back: no answer is owed, and the function may raise
    /// the line again. A delivery to another place than `place` is not touched.
    pub fn undeliver(&mut self, function: u32, place: u32, pci: &impl Pci2) {
        if cfg!(feature = "intx-undeliver-acks-canary") {
            let _ = self.ack(function, place, pci);
            return;
        }
        let Some((li, si)) = self.find(function) else { return };
        if let Some(s) = self.lines[li].as_mut().and_then(|l| l.sharers[si].as_mut()).filter(|s| s.place == place) {
            if s.delivered {
                s.delivered = false;
                if !s.starved {
                    let _ = pci.interrupt_disable(s.function, false);
                }
            }
        }
    }

    /// The place `function` holds now.
    pub fn place_of(&self, function: u32) -> Option<u32> {
        self.find(function).and_then(|(li, si)| self.lines[li].as_ref()?.sharers[si]).map(|s| s.place)
    }

    /// `place` is the place `function` holds now.
    pub fn holds(&self, function: u32, place: u32) -> bool {
        self.place_of(function) == Some(place)
    }

    /// A new budget window: every sharer gets `policy.budget` back, and one silenced for want of budget may raise the line again. A line
    /// masked as unclaimed counts from where it was: its next unclaimed interrupt masks it again, so a stuck line costs one per window.
    pub fn replenish(&mut self, pci: &impl Pci2, policy: Policy) {
        for s in self.lines.iter_mut().flatten().flat_map(|l| l.sharers[..S].iter_mut().flatten()) {
            s.budget = policy.budget;
            if s.starved {
                s.starved = false;
                if !s.delivered {
                    let _ = pci.interrupt_disable(s.function, false);
                }
            }
        }
    }

    /// The sharer of `function` that holds `place` unbinds or exits: the function stays silent, the place goes, and a line with no
    /// sharers goes with it. A later place of the function or of the same owner is left alone.
    pub fn leave(&mut self, function: u32, place: u32, pci: &impl Pci2) -> bool {
        let Some((li, si)) = self.find(function) else { return false };
        let Some(line) = self.lines[li].as_mut() else { return false };
        if !line.sharers[si].is_some_and(|s| s.place == place || cfg!(feature = "intx-ack-ignores-owner-canary")) {
            return false;
        }
        if let Some(s) = line.sharers[si].take() {
            let _ = pci.interrupt_disable(s.function, true);
        }
        self.prune(li);
        true
    }

    fn prune(&mut self, li: usize) {
        if self.lines[li].as_ref().is_some_and(|l| l.sharers[..S].iter().all(Option::is_none)) {
            self.lines[li] = None;
        }
    }

    /// Sharers on `line`.
    pub fn sharers(&self, line: u32) -> usize {
        self.lines.iter().flatten().filter(|l| l.line == line).map(|l| l.sharers[..S].iter().flatten().count()).sum()
    }

    fn find(&self, function: u32) -> Option<(usize, usize)> {
        self.lines.iter().enumerate().find_map(|(li, l)| {
            let l = l.as_ref()?;
            let si = l.sharers[..S].iter().position(|s| s.is_some_and(|s| s.function == function))?;
            Some((li, si))
        })
    }
}

impl<const L: usize, const S: usize> Default for Mediator<L, S> {
    fn default() -> Self {
        Self::new()
    }
}
