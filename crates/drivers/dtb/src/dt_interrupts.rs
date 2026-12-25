// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where the interrupt of a node goes. The cells of `interrupts` mean something only to the node's interrupt parent (Devicetree
//! Specification v0.4, 2.4): behind a bridge with a controller of its own, 25 is that controller's line and not the GIC's.

use super::*;

pub(crate) const GICV3: &[&[u8]] = &[b"arm,gic-v3"];
pub(crate) const GICV2: &[&[u8]] = &[b"arm,gic-400", b"arm,cortex-a15-gic"];
pub(crate) const PLIC: &[&[u8]] = &[b"riscv,plic0", b"sifive,plic-1.0.0"];
pub(crate) const APLIC: &[&[u8]] = &[b"riscv,aplic"];
const BCM2836_LOCAL: &[&[u8]] = &[b"brcm,bcm2836-l1-intc"];
const BCM2836_ARMCTRL: &[&[u8]] = &[b"brcm,bcm2836-armctrl-ic"];

pub(crate) fn lists_any(compatible: &[u8], names: &[&[u8]]) -> bool {
    names.iter().any(|n| compatible_has(compatible, n))
}

/// A controller whose lines the kernel knows by number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Chip {
    Gic,
    Plic,
    /// The APLIC domain that delegates to no other: the supervisor's.
    Aplic,
    Bcm2836Local,
    Bcm2836Armctrl,
}

impl Chip {
    const COUNT: usize = 5;

    fn of(compatible: &[u8]) -> Option<Chip> {
        let is = |names| lists_any(compatible, names);
        if is(GICV3) || is(GICV2) {
            Some(Chip::Gic)
        } else if is(PLIC) {
            Some(Chip::Plic)
        } else if is(APLIC) {
            Some(Chip::Aplic)
        } else if is(BCM2836_LOCAL) {
            Some(Chip::Bcm2836Local)
        } else if is(BCM2836_ARMCTRL) {
            Some(Chip::Bcm2836Armctrl)
        } else {
            None
        }
    }

    fn takes(self, cells: u32) -> bool {
        match self {
            // The fourth is a PPI's partition.
            Chip::Gic => matches!(cells, 3 | 4),
            Chip::Plic => matches!(cells, 1 | 2),
            Chip::Aplic | Chip::Bcm2836Local | Chip::Bcm2836Armctrl => cells == 2,
        }
    }

    /// The kernel's number and the trigger cell (0 without one) of one specifier. `None`: no line of its own number.
    fn line(self, spec: &[u8]) -> Option<(u32, u32)> {
        let cell = |i: usize| cells_at(spec, 4 * i, 1).map(|v| v as u32);
        let first = cell(0)?;
        match self {
            Chip::Gic => match (first, cell(1)?) {
                (0, n) if n <= GIC_SPI_MAX => Some((32 + n, cell(2)?)),
                (1, n) if n <= 15 => Some((16 + n, cell(2)?)),
                _ => None,
            },
            Chip::Plic | Chip::Aplic => (first != 0).then(|| (first, cell(1).unwrap_or(0))),
            // A line of every CPU's own.
            Chip::Bcm2836Local => None,
            // The driver's numbering: three banks of 32 from 32, eight lines in the first.
            Chip::Bcm2836Armctrl => match (first, cell(1)?) {
                (bank @ 0..=2, n) if n < if bank == 0 { 8 } else { 32 } => Some((32 + 32 * bank + n, 0)),
                _ => None,
            },
        }
    }
}

/// What an open node of a walk says about where interrupts go.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Level {
    /// Offset of the node in the structure block.
    pub at: u32,
    /// Its `interrupt-parent`; 0, which no node has, for one that does not read.
    pub parent: Option<u32>,
    /// It has `#interrupt-cells`: a controller, or a nexus with an `interrupt-map`.
    pub controls: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Parent {
    Phandle(u32),
    Node(u32),
    /// Neither the node nor an ancestor says. No tree of a machine is like this.
    Unsaid,
}

/// The interrupt parent of the last node of `path`, the root first.
pub(crate) fn parent_of(path: impl DoubleEndedIterator<Item = Level>) -> Parent {
    for (up, node) in path.rev().enumerate() {
        if up > 0 && node.controls {
            return Parent::Node(node.at);
        }
        if let Some(p) = node.parent {
            return Parent::Phandle(p);
        }
    }
    Parent::Unsaid
}

#[derive(Clone, Copy, Debug)]
struct Controller {
    chip: Chip,
    at: u32,
    phandle: u32,
    cells: u32,
}

/// The controllers whose lines the kernel can name: the first enabled one of each kind, or a GIC alone, since a machine that
/// has one is driven by it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Controllers([Option<Controller>; Chip::COUNT]);

impl Controllers {
    pub(crate) fn find(blob: &[u8]) -> Controllers {
        #[derive(Clone, Copy, Default)]
        struct Open {
            chip: Option<Chip>,
            delegates: bool,
            disabled: bool,
            at: u32,
            phandle: u32,
            cells: u32,
        }
        let mut out = Controllers([None; Chip::COUNT]);
        let Some(mut c) = TokCursor::open(blob) else { return out };
        let mut open = [Open::default(); IRQ_SCAN_DEPTH];
        let mut depth = 0usize;
        loop {
            let at = c.cursor as u32;
            let Some(tok) = c.next() else { break };
            match tok {
                Tok::Begin => {
                    depth += 1;
                    if let Some(o) = open.get_mut(depth) {
                        *o = Open { at, ..Open::default() };
                    }
                }
                Tok::End => {
                    if let Some(&Open { chip: Some(chip), delegates, disabled: false, at, phandle, cells }) = open.get(depth) {
                        let slot = &mut out.0[chip as usize];
                        if slot.is_none() && !(chip == Chip::Aplic && delegates) {
                            *slot = Some(Controller { chip, at, phandle, cells });
                        }
                    }
                    let Some(up) = depth.checked_sub(1) else { break };
                    depth = up;
                }
                Tok::Prop(name, off, len) => {
                    let Some(o) = open.get_mut(depth) else { continue };
                    if c.name_is(name, b"compatible") {
                        o.chip = Chip::of(c.bytes(off, len));
                    } else if c.name_is(name, b"riscv,children") {
                        o.delegates = true;
                    } else if c.name_is(name, b"status") {
                        let v = c.bytes(off, len);
                        o.disabled = !(compatible_has(v, b"okay") || compatible_has(v, b"ok"));
                    } else if len == 4 && (c.name_is(name, b"phandle") || c.name_is(name, b"linux,phandle")) {
                        o.phandle = c.be32(off, 0);
                    } else if len == 4 && c.name_is(name, b"#interrupt-cells") {
                        o.cells = c.be32(off, 0);
                    }
                }
                Tok::Nop => {}
            }
        }
        let gic = out.0[Chip::Gic as usize];
        if gic.is_some() {
            out = Controllers([None; Chip::COUNT]);
            out.0[Chip::Gic as usize] = gic;
        }
        out
    }

    fn of(&self, parent: Parent) -> Option<&Controller> {
        self.0.iter().flatten().find(|c| match parent {
            Parent::Phandle(p) => p != 0 && c.phandle == p,
            Parent::Node(at) => c.at == at,
            Parent::Unsaid => false,
        })
    }

    /// Whether what goes to `parent` arrives at a controller of kind `chip`. A tree that names no parent is taken at its cells.
    pub(crate) fn is(&self, parent: Parent, chip: Chip) -> bool {
        parent == Parent::Unsaid || self.of(parent).is_some_and(|c| c.chip == chip)
    }

    /// The kernel's number and the trigger cell of the first line of a node: of `interrupts-extended`, which the specification
    /// puts before `interrupts`. `None` when the node has none, or it goes to a controller that is not one of these.
    pub(crate) fn first_line(&self, parent: Parent, interrupts: Option<&[u8]>, extended: Option<&[u8]>) -> Option<(u32, u32)> {
        if let Some(v) = extended {
            let c = self.of(Parent::Phandle(cells_at(v, 0, 1)? as u32)).filter(|c| c.chip.takes(c.cells))?;
            return c.chip.line(v.get(4..4 + 4 * c.cells as usize)?);
        }
        let v = interrupts?;
        let (chip, cells) = match parent {
            Parent::Unsaid if v.len() % 12 == 0 => (Chip::Gic, 3),
            Parent::Unsaid => (Chip::Plic, if v.len() == 8 { 2 } else { 1 }),
            _ => self.of(parent).map(|c| (c.chip, c.cells)).filter(|&(chip, cells)| chip.takes(cells))?,
        };
        let entry = 4 * cells as usize;
        v.get(..entry).filter(|_| v.len() % entry == 0).and_then(|spec| chip.line(spec))
    }
}
