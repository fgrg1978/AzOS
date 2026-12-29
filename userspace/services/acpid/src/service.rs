// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The machine's namespace: its start, its events, and what the kernel asks of the firmware.

use crate::events::{wake_event, Events};
use crate::firmware::{Firmware, Hardware};
use alloc::vec::Vec;
use azos_aml::{eisa_name, Error, Id, Kind, Limits, Namespace, Object, Seg};
use azos_drvkit::PortIo;

/// Each level of AML takes native stack: `build.rs` asks for 4 KiB of it a level.
pub const LIMITS: Limits = Limits { depth: 64, ..Limits::SERVICE };

/// A PCI root bridge, conventional or Express.
const ROOT_BRIDGES: [[u8; 7]; 2] = [*b"PNP0A03", *b"PNP0A08"];

/// `_OSC` of a PCI root bridge (ACPI 6.5, 6.2.11; the bits of the last two words are the PCI Firmware Specification's): the UUID, as AML has it.
const OSC_PCI: [u8; 16] = [0x5B, 0x4D, 0xDB, 0x33, 0xF7, 0x1F, 0x1C, 0x40, 0x96, 0x57, 0x74, 0x41, 0xC0, 0x3D, 0xD7, 0x66];
const OSC_REVISION: u64 = 1;
/// First word. The question alone, with nothing handed over; in the answer, a failure, an unknown UUID or an unknown revision.
const OSC_QUERY: u32 = 1 << 0;
const OSC_ERRORS: u32 = 0b1110;
/// Second word, what the kernel does: extended configuration space, and message interrupts.
const OSC_SUPPORT: u32 = 1 << 0 | 1 << 4;
/// Third word: error reporting, and the PCI Express capabilities it is switched on in.
const OSC_ERROR_CONTROL: u32 = 1 << 3 | 1 << 4;

/// `_STA`: present, and working.
const PRESENT: u64 = 1;
const FUNCTIONING: u64 = 1 << 3;
/// Of a device without `_STA`: present, enabled, shown and working.
const STATUS_DEFAULT: u64 = 0xF;

pub struct Service<'a, H, P> {
    ns: Namespace<'a>,
    pub fw: Firmware<H>,
    events: Option<Events<P>>,
}

/// What the start could not do.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Started {
    pub tables: u32,
    pub tables_refused: u32,
    /// Methods of the start that failed: `_INI`, `_PIC`.
    pub failed: u32,
}

impl<'a, H: Hardware, P: PortIo> Service<'a, H, P> {
    /// Load `tables`, the DSDT first, and start the devices. `Err` when the DSDT is refused: the SSDTs only add to it.
    pub fn start(tables: impl Iterator<Item = &'a [u8]>, fw: Firmware<H>) -> Result<(Self, Started), Error> {
        let mut s = Service { ns: Namespace::new(LIMITS), fw, events: None };
        let mut did = Started::default();
        for (i, t) in tables.enumerate() {
            match s.ns.load(t, &mut s.fw) {
                Ok(()) => did.tables += 1,
                Err(e) if i == 0 => return Err(e),
                Err(_) => did.tables_refused += 1,
            }
        }
        s.know_functions();
        // The interrupts go to the IOAPIC, so `_PRT` answers its lines and not the 8259's.
        if let Some(pic) = s.ns.child(Id::ROOT, *b"_PIC") {
            did.failed += u32::from(s.ns.evaluate(pic, &[1], &mut s.fw).is_err());
        }
        did.failed += s.initialise();
        Ok((s, did))
    }

    fn devices(&self) -> Vec<Id> {
        self.ns.nodes().filter(|&n| self.ns.kind(n) == Some(Kind::Device)).collect()
    }

    /// `_INI` of the devices that are there, a parent before its children (ACPI 6.5, 6.5.1). A device that is absent and not functioning hides those below it.
    fn initialise(&mut self) -> u32 {
        let nodes: Vec<Id> = self.ns.nodes().collect();
        let (mut failed, mut hidden) = (0, Vec::new());
        for n in nodes {
            let scope = matches!(self.ns.kind(n), Some(Kind::Device | Kind::Processor | Kind::ThermalZone))
                || self.ns.parent(n) == Id::ROOT && self.ns.name(n) == *b"_SB_";
            if !scope || n == Id::ROOT {
                continue;
            }
            let sta = self.status(n);
            if hidden.contains(&self.ns.parent(n)) || sta & (PRESENT | FUNCTIONING) == 0 {
                hidden.push(n);
                continue;
            }
            if let Some(ini) = self.ns.child(n, *b"_INI").filter(|_| sta & PRESENT != 0) {
                failed += u32::from(self.ns.evaluate(ini, &[], &mut self.fw).is_err());
            }
        }
        failed
    }

    /// Which PCI function each device is (ACPI 6.5, 6.1.1): the root bridge of segment 0, bus 0, and what hangs straight from it. One behind another
    /// bridge has the bus that bridge was given, which only its configuration space says.
    fn know_functions(&mut self) {
        for n in self.devices() {
            let parent = self.ns.parent(n);
            let root = if self.root_of_bus_0(n) {
                Some(0)
            } else if parent != Id::ROOT && self.ns.kind(parent) == Some(Kind::Device) && self.root_of_bus_0(parent) {
                match self.value(n, b"_ADR") {
                    Some(Object::Integer(a)) if a >> 16 < 32 && a & 0xFFFF < 8 => Some((a >> 16 << 3 | a & 7) as u8),
                    _ => None,
                }
            } else {
                None
            };
            self.fw.functions.extend(root.map(|f| (n, f)));
        }
    }

    fn root_of_bus_0(&mut self, n: Id) -> bool {
        self.root_bridge(n) == Some(0)
    }

    /// The bus the root bridge `n` starts at. `None`: it is none, or one of another segment.
    fn root_bridge(&mut self, n: Id) -> Option<u8> {
        let bridge = |o: &Object| match o {
            Object::Integer(id) => ROOT_BRIDGES.contains(&eisa_name(*id as u32)),
            Object::String(id) => ROOT_BRIDGES.iter().any(|b| id.as_slice() == b),
            _ => false,
        };
        let named = self.value(n, b"_HID").is_some_and(|o| bridge(&o))
            || match self.value(n, b"_CID") {
                Some(Object::Package(p)) => p.iter().any(bridge),
                Some(one) => bridge(&one),
                None => false,
            };
        if !named || self.number(n, b"_SEG")? != 0 {
            return None;
        }
        u8::try_from(self.number(n, b"_BBN")?).ok()
    }

    /// Absent is 0; one that cannot be evaluated is not.
    fn number(&mut self, of: Id, name: &Seg) -> Option<u64> {
        match self.ns.child(of, *name) {
            None => Some(0),
            Some(_) => match self.value(of, name) {
                Some(Object::Integer(v)) => Some(v),
                _ => None,
            },
        }
    }

    /// Ask every root bridge for the errors PCI Express functions report below it, and say of each, by its first bus, whether the firmware gave them.
    pub fn take_errors(&mut self, mut say: impl FnMut(u8, bool)) {
        for n in self.devices() {
            let Some(bus) = self.root_bridge(n).filter(|_| self.status(n) & PRESENT != 0) else { continue };
            let given = self.ask_errors(n);
            say(bus, given);
        }
    }

    /// The question first: control once taken is not given back, so nothing is taken unless all of it is offered.
    fn ask_errors(&mut self, bridge: Id) -> bool {
        self.capabilities(bridge, OSC_QUERY) && self.capabilities(bridge, 0)
    }

    /// Does `_OSC` leave the errors with us? Not when it failed: AML that was refused an access may not have told its firmware.
    fn capabilities(&mut self, bridge: Id, first: u32) -> bool {
        let Some(osc) = self.ns.child(bridge, *b"_OSC") else { return false };
        let words = [first, OSC_SUPPORT, OSC_ERROR_CONTROL].iter().flat_map(|w| w.to_le_bytes()).collect();
        let args = [Object::Buffer(OSC_PCI.to_vec()), Object::Integer(OSC_REVISION), Object::Integer(3), Object::Buffer(words)];
        let Ok(Object::Buffer(b)) = self.ns.evaluate_with(osc, &args, &mut self.fw) else { return false };
        let word = |i: usize| b.get(4 * i..4 * i + 4).and_then(|w| w.try_into().ok()).map(u32::from_le_bytes);
        let (Some(status), Some(control)) = (word(0), word(2)) else { return false };
        status & OSC_ERRORS == 0 && control & OSC_ERROR_CONTROL == OSC_ERROR_CONTROL
    }

    /// `half` status registers from port `first`, then as many enable registers. How many events have a method.
    pub fn take_events(&mut self, io: P, first: u16, half: u16) -> usize {
        let wakes: Vec<u64> = self.devices().into_iter().filter_map(|n| self.value(n, b"_PRW")).filter_map(|p| wake_event(&p)).collect();
        let e = Events::new(io, first, half, &self.ns, &wakes);
        let n = e.count();
        self.events = Some(e);
        n
    }

    /// The kernel says an event fired. How many events were given up.
    pub fn fired(&mut self) -> usize {
        self.events.as_mut().map_or(0, |e| e.serve(&mut self.ns, &mut self.fw))
    }

    fn value(&mut self, of: Id, name: &Seg) -> Option<Object> {
        let n = self.ns.child(of, *name)?;
        self.ns.evaluate(n, &[], &mut self.fw).ok()
    }

    /// A device without `_STA` is there; one whose `_STA` fails is not.
    fn status(&mut self, n: Id) -> u64 {
        match self.ns.child(n, *b"_STA") {
            None => STATUS_DEFAULT,
            Some(_) => match self.value(n, b"_STA") {
                Some(Object::Integer(s)) => s,
                _ => 0,
            },
        }
    }
}
