// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The namespace behind the `Acpi` interface. A device's index is its node's number, which does not change while the service runs.

use crate::events::{wake_event, Events};
use crate::firmware::{Firmware, Hardware};
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use azos_aml::{eisa_name, Error, Id, Kind, Limits, Namespace, Object, Seg};
use azos_devif::acpi::{self, Device, Held, Notice, Piece, ARGS, HELD, PIECE_BYTES, PIECE_WORDS};
use azos_devif::outcome::{BAD_ARGUMENT, DENIED, FAULT, NOT_READY, NO_RESOURCE};
use azos_devif::{Acpi, Out};
use azos_drvkit::PortIo;

/// Each level of AML takes native stack: `build.rs` asks for 4 KiB of it a level.
pub const LIMITS: Limits = Limits { depth: 64, ..Limits::SERVICE };

/// Notices kept for the readers.
const NOTICES: usize = 32;
/// A longer result is refused rather than kept.
const PIECES_MAX: usize = 4096;

/// A PCI root bridge, conventional or Express.
const ROOT_BRIDGES: [Option<u64>; 2] = [acpi::name("PNP0A03"), acpi::name("PNP0A08")];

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

struct Known {
    node: Id,
    hid: u64,
    cids: Vec<u64>,
    adr: u64,
    parent: u32,
}

struct Kept {
    result: u32,
    /// Asked for by a caller that may evaluate: a reader does not see it.
    evaluated: bool,
    pieces: Vec<Piece>,
}

pub struct Service<'a, H, P> {
    ns: Namespace<'a>,
    pub fw: Firmware<H>,
    events: Option<Events<P>>,
    devices: Vec<Known>,
    kept: VecDeque<Kept>,
    last_result: u32,
    notices: VecDeque<Notice>,
    last_notice: u32,
    /// The caller of this call holds [`acpi::EVAL_BADGE`].
    pub may_eval: bool,
}

/// What the start could not do.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Started {
    pub tables: u32,
    pub tables_refused: u32,
    /// Methods of the start that failed: `_INI`, `_PIC`, `_PRW`.
    pub failed: u32,
}

impl<'a, H: Hardware, P: PortIo> Service<'a, H, P> {
    /// Load `tables`, the DSDT first, and start the devices. `Err` when the DSDT is refused: the SSDTs only add to it.
    pub fn start(tables: impl Iterator<Item = &'a [u8]>, fw: Firmware<H>) -> Result<(Self, Started), Error> {
        let mut s = Service {
            ns: Namespace::new(LIMITS),
            fw,
            events: None,
            devices: Vec::new(),
            kept: VecDeque::new(),
            last_result: 0,
            notices: VecDeque::new(),
            last_notice: 0,
            may_eval: false,
        };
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
        s.know_devices();
        s.take_notices();
        Ok((s, did))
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
        let nodes: Vec<Id> = self.ns.nodes().filter(|&n| self.ns.kind(n) == Some(Kind::Device)).collect();
        for n in nodes {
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
        let bridge = |o: &Object| id_word(o).is_some_and(|w| ROOT_BRIDGES.contains(&Some(w)));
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
        let nodes: Vec<Id> = self.devices.iter().map(|d| d.node).collect();
        for n in nodes {
            let Some(bus) = self.root_bridge(n).filter(|_| self.status(n) & PRESENT != 0) else { continue };
            let given = self.ask_errors(n);
            say(bus, given);
        }
        self.take_notices();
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

    fn know_devices(&mut self) {
        let nodes: Vec<Id> = self.ns.nodes().filter(|&n| self.ns.kind(n) == Some(Kind::Device)).collect();
        for n in nodes {
            let hid = self.value(n, b"_HID").as_ref().and_then(id_word).unwrap_or(0);
            let cids = match self.value(n, b"_CID") {
                Some(Object::Package(p)) => p.iter().filter_map(id_word).collect(),
                Some(one) => id_word(&one).into_iter().collect(),
                None => Vec::new(),
            };
            let adr = match self.value(n, b"_ADR") {
                Some(Object::Integer(a)) => a,
                _ => 0,
            };
            let mut up = self.ns.parent(n);
            while up != Id::ROOT && self.ns.kind(up) != Some(Kind::Device) {
                up = self.ns.parent(up);
            }
            self.devices.push(Known { node: n, hid, cids, adr, parent: up.number() });
        }
    }

    /// `half` status registers from port `first`, then as many enable registers. How many events have a method.
    pub fn take_events(&mut self, io: P, first: u16, half: u16) -> usize {
        let nodes: Vec<Id> = self.devices.iter().map(|d| d.node).collect();
        let wakes: Vec<u64> = nodes.into_iter().filter_map(|n| self.value(n, b"_PRW")).filter_map(|p| wake_event(&p)).collect();
        let e = Events::new(io, first, half, &self.ns, &wakes);
        let n = e.count();
        self.events = Some(e);
        n
    }

    /// The kernel says an event fired. How many events were given up.
    pub fn fired(&mut self) -> usize {
        let lost = self.events.as_mut().map_or(0, |e| e.serve(&mut self.ns, &mut self.fw));
        self.take_notices();
        lost
    }

    fn value(&mut self, of: Id, name: &Seg) -> Option<Object> {
        let n = self.ns.child(of, *name)?;
        self.ns.evaluate(n, &[], &mut self.fw).ok()
    }

    /// A device without `_STA` is there; one whose `_STA` fails is not.
    fn status(&mut self, n: Id) -> u64 {
        match self.ns.child(n, *b"_STA") {
            None => u64::from(acpi::STATUS_DEFAULT),
            Some(_) => match self.value(n, b"_STA") {
                Some(Object::Integer(s)) => s,
                _ => 0,
            },
        }
    }

    fn take_notices(&mut self) {
        for n in core::mem::take(&mut self.fw.notified) {
            if self.notices.len() == NOTICES {
                self.notices.pop_front();
            }
            self.last_notice += 1;
            self.notices.push_back(Notice { seq: self.last_notice, device: n.device.number(), code: n.code });
        }
    }

    fn run(&mut self, device: u32, object: u64, args: &[u64], evaluated: bool) -> Out<Held> {
        let Some(node) = self.devices.iter().find(|d| d.node.number() == device).map(|d| d.node) else { return Out::err(NO_RESOURCE) };
        let Some(name) = segment(object) else { return Out::err(BAD_ARGUMENT) };
        let Some(target) = self.ns.child(node, name) else { return Out::err(NO_RESOURCE) };
        let value = self.ns.evaluate(target, args, &mut self.fw);
        self.take_notices();
        let Ok(value) = value else { return Out::err(FAULT) };
        let mut pieces = Vec::new();
        if !flatten(&value, &mut pieces) {
            return Out::err(FAULT);
        }
        self.last_result = self.last_result.checked_add(1).unwrap_or(1);
        if self.kept.len() == HELD {
            self.kept.pop_front();
        }
        let held = Held { result: self.last_result, pieces: pieces.len() as u32 };
        self.kept.push_back(Kept { result: self.last_result, evaluated, pieces });
        Out::ok(held)
    }
}

impl<H: Hardware, P: PortIo> Acpi for Service<'_, H, P> {
    fn next(&mut self, after: u32, hid: u64) -> Out<Device> {
        let wanted = |d: &&Known| d.node.number() > after && (hid == 0 || d.hid == hid || d.cids.contains(&hid));
        let Some(d) = self.devices.iter().find(wanted) else { return Out::err(NO_RESOURCE) };
        let (node, mut found) = (d.node, Device { index: d.node.number(), status: 0, hid: d.hid, adr: d.adr, parent: d.parent });
        found.status = self.status(node) as u32;
        self.take_notices();
        Out::ok(found)
    }

    fn read(&mut self, device: u32, object: u64) -> Out<Held> {
        if !acpi::read_only(object) {
            return Out::err(DENIED);
        }
        self.run(device, object, &[], false)
    }

    fn eval(&mut self, device: u32, object: u64, count: u32, args: [u64; ARGS]) -> Out<Held> {
        if !self.may_eval {
            return Out::err(DENIED);
        }
        match args.get(..count as usize) {
            Some(args) => self.run(device, object, args, true),
            None => Out::err(BAD_ARGUMENT),
        }
    }

    fn piece(&self, result: u32, at: u32) -> Out<Piece> {
        match self.kept.iter().find(|k| k.result == result) {
            None => Out::err(NO_RESOURCE),
            Some(k) if k.evaluated && !self.may_eval => Out::err(DENIED),
            Some(k) => Out::ok(k.pieces.get(at as usize).copied().unwrap_or_default()),
        }
    }

    fn notice(&self, seen: u32) -> Out<Notice> {
        self.notices.iter().find(|n| n.seq > seen).map_or(Out::err(NOT_READY), |&n| Out::ok(n))
    }
}

/// `_STA` for the word [`acpi::name`] makes of it; a shorter name is filled with `_`.
fn segment(object: u64) -> Option<Seg> {
    let b = object.to_le_bytes();
    let len = b.iter().position(|&c| c == 0).unwrap_or(8);
    if len == 0 || len > 4 || b[len..].iter().any(|&c| c != 0) {
        return None;
    }
    let mut s = *b"____";
    s[..len].copy_from_slice(&b[..len]);
    Some(s)
}

/// `_HID` or `_CID`, an integer or a string, as [`acpi::name`] spells it.
fn id_word(o: &Object) -> Option<u64> {
    match o {
        Object::Integer(n) => core::str::from_utf8(&eisa_name(*n as u32)).ok().and_then(acpi::name),
        Object::String(s) => core::str::from_utf8(s).ok().and_then(acpi::name),
        _ => None,
    }
}

/// Depth first, as [`Piece`] says. `false` past [`PIECES_MAX`]. The nesting was bounded when the value was built.
fn flatten(o: &Object, out: &mut Vec<Piece>) -> bool {
    let one = |kind, len, first| Piece { kind, len, w: [first, 0, 0, 0] };
    let bytes = |kind, b: &[u8], out: &mut Vec<Piece>| {
        let len = b.len() as u32;
        if b.is_empty() {
            out.push(one(kind, 0, 0));
        }
        for chunk in b.chunks(PIECE_BYTES).take(PIECES_MAX + 1) {
            let mut w = [0u64; PIECE_WORDS];
            for (i, &c) in chunk.iter().enumerate() {
                w[i / 8] |= u64::from(c) << (8 * (i % 8));
            }
            out.push(Piece { kind, len, w });
        }
    };
    match o {
        Object::None => out.push(one(acpi::KIND_DEVICE, 0, 0)),
        Object::Integer(n) => out.push(one(acpi::KIND_INTEGER, 8, *n)),
        Object::Buffer(b) => bytes(acpi::KIND_BUFFER, b, out),
        Object::String(b) => bytes(acpi::KIND_STRING, b, out),
        Object::Node(id) => out.push(one(acpi::KIND_DEVICE, 0, u64::from(id.number()))),
        Object::Package(p) => {
            out.push(one(acpi::KIND_PACKAGE, p.len() as u32, 0));
            return out.len() <= PIECES_MAX && p.iter().all(|o| flatten(o, out));
        }
    }
    out.len() <= PIECES_MAX
}
