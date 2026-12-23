// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which requesters are behind the one unit the kernel drives, on a machine whose firmware lists several and which knows
//! them by requester id (VT-d, AMD-Vi).

use crate::{DmaFault, DomainMode, Flavour, IntrMsi, IommuError, IommuUnit, PtFormat};

const PAST: IommuError = IommuError::Unsupported("the function is not behind the unit");

/// Ranges of requester ids, first to last, this holds for each side.
const MAX_RANGES: usize = 128;

#[derive(Clone, Copy)]
struct Ranges {
    r: [(u16, u16); MAX_RANGES],
    n: usize,
}

impl Ranges {
    const NONE: Ranges = Ranges { r: [(0, 0); MAX_RANGES], n: 0 };

    fn add(&mut self, r: (u16, u16)) -> bool {
        let room = self.n < MAX_RANGES;
        if room {
            self.r[self.n] = r;
            self.n += 1;
        }
        room
    }

    fn has(&self, rid: u16) -> bool {
        self.r[..self.n].iter().any(|&(first, last)| first <= rid && rid <= last)
    }
}

/// The driven unit's side of the machine.
#[derive(Clone, Copy)]
pub struct Covers {
    own: Ranges,
    others: Ranges,
    rest: bool,
}

impl Covers {
    /// Nothing is known to be behind the unit.
    pub const NONE: Covers = Covers { own: Ranges::NONE, others: Ranges::NONE, rest: false };

    /// The same, and with `rest` a requester no range names is behind the unit too.
    pub const fn or_rest(self, rest: bool) -> Self {
        Covers { rest, ..self }
    }

    /// Requesters `first..=last` are behind the unit (`own`) or behind another. One more than fits makes it [`Covers::NONE`]:
    /// a range left out could be another unit's.
    pub fn add(&mut self, own: bool, r: (u16, u16)) {
        let side = if own { &mut self.own } else { &mut self.others };
        if !side.add(r) {
            // The whole space as another's: a later range or `rest` cannot bring any of it back.
            self.others = Ranges { r: [(0, u16::MAX); MAX_RANGES], n: 1 };
        }
    }

    /// A requester two units claim is held by neither for sure.
    pub fn holds(&self, rid: u32) -> bool {
        u16::try_from(rid).is_ok_and(|rid| !self.others.has(rid) && (self.rest || self.own.has(rid)))
    }
}

/// A unit and what is behind it. It can neither block nor translate a function that is not.
pub struct Behind<U> {
    unit: U,
    covers: Covers,
}

impl<U: IommuUnit> Behind<U> {
    pub const fn new(unit: U, covers: Covers) -> Self {
        Behind { unit, covers }
    }

    fn unit_of(&mut self, rid: u32) -> Result<&mut U, IommuError> {
        if self.covers.holds(rid) { Ok(&mut self.unit) } else { Err(PAST) }
    }
}

impl<U: IommuUnit> IommuUnit for Behind<U> {
    fn flavour(&self) -> Flavour {
        self.unit.flavour()
    }

    fn pt_format(&self) -> PtFormat {
        self.unit.pt_format()
    }

    /// Pass-through is what a function past the unit has already.
    fn attach(&mut self, rid: u32, mode: DomainMode) -> Result<(), IommuError> {
        match self.unit_of(rid) {
            Ok(u) => u.attach(rid, mode),
            Err(_) if mode == DomainMode::Bypass => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn flush(&mut self, rid: u32) -> Result<(), IommuError> {
        self.unit_of(rid).map_or(Ok(()), |u| u.flush(rid))
    }

    fn poll_faults(&mut self, sink: &mut dyn FnMut(DmaFault)) -> usize {
        self.unit.poll_faults(sink)
    }

    fn intr_remap_enable(&mut self, x2apic: bool) -> Result<(), IommuError> {
        self.unit.intr_remap_enable(x2apic)
    }

    fn intr_remap_seal(&mut self) -> Result<(), IommuError> {
        self.unit.intr_remap_seal()
    }

    /// An entry of this unit's table means nothing to the unit a function past it is behind.
    fn intr_route(&mut self, rid: u32, vector: u8, dest: u32) -> Result<IntrMsi, IommuError> {
        self.unit_of(rid)?.intr_route(rid, vector, dest)
    }

    fn intr_unroute(&mut self, rid: u32, msi: IntrMsi) -> Result<(), IommuError> {
        self.unit_of(rid)?.intr_unroute(rid, msi)
    }
}
