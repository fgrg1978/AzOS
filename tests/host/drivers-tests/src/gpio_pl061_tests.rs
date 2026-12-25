// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PL061 over a register model written from the PrimeCell PL061 TRM (ARM DDI 0190) and QEMU's `hw/gpio/pl061.c`:
//! GPIODATA masked by address bits 9:2, GPIODIR, the edge registers and the PrimeCell id words.

use super::pl061::*;
use std::cell::Cell;

const M_DIR: usize = 0x400;
const M_IS: usize = 0x404;
const M_IBE: usize = 0x408;
const M_IE: usize = 0x410;
const M_RIS: usize = 0x414;
const M_MIS: usize = 0x418;
const M_IC: usize = 0x41C;
const M_ID: [u32; 8] = [0x61, 0x10, 0x04, 0x00, 0x0D, 0xF0, 0x05, 0xB1];

struct Model {
    latch: Cell<u32>,
    outside: Cell<u32>,
    dir: Cell<u32>,
    is: Cell<u32>,
    ibe: Cell<u32>,
    ie: Cell<u32>,
    ris: Cell<u32>,
    id: [u32; 8],
}

impl Model {
    fn new() -> Self {
        Model {
            latch: Cell::new(0),
            outside: Cell::new(0),
            dir: Cell::new(0),
            is: Cell::new(0),
            ibe: Cell::new(0),
            ie: Cell::new(0),
            ris: Cell::new(0),
            id: M_ID,
        }
    }

    fn pins(&self) -> u32 {
        (self.latch.get() & self.dir.get()) | (self.outside.get() & !self.dir.get())
    }

    fn rd(&self, off: usize) -> u32 {
        match off {
            o if o < 0x400 => self.pins() & ((o >> 2) as u32 & 0xFF),
            M_DIR => self.dir.get(),
            M_IS => self.is.get(),
            M_IBE => self.ibe.get(),
            M_IE => self.ie.get(),
            M_RIS => self.ris.get(),
            M_MIS => self.ris.get() & self.ie.get(),
            o @ 0xFE0..=0xFFC => self.id[(o - 0xFE0) / 4],
            _ => 0,
        }
    }

    fn wr(&self, off: usize, v: u32) {
        match off {
            o if o < 0x400 => {
                let mask = (o >> 2) as u32 & 0xFF;
                self.latch.set((self.latch.get() & !mask) | (v & mask));
            }
            M_DIR => self.dir.set(v & 0xFF),
            M_IS => self.is.set(v & 0xFF),
            M_IBE => self.ibe.set(v & 0xFF),
            M_IE => self.ie.set(v & 0xFF),
            M_IC => self.ris.set(self.ris.get() & !v),
            _ => {}
        }
    }
}

azos_drvkit::model32!(Model);

#[test]
fn pl061_id_words_are_checked() {
    let m = Model::new();
    assert!(Pl061::new(&m).identify());
    let mut other = Model::new();
    other.id[0] = 0x11;
    assert!(!Pl061::new(&other).identify());
}

/// **Canary** `pl061-mask-canary`: the store goes through the all-lines word and clears the neighbour.
#[test]
fn line_drive_spares_its_neighbours() {
    let m = Model::new();
    let g = Pl061::new(&m);
    assert!(g.set_output(2, true) && g.set_output(5, true));
    assert!(g.set_level(2, true));
    assert!(g.set_level(5, true));
    assert_eq!(g.level(2), Some(true), "driving line 5 changed line 2");
    assert!(g.set_level(5, false));
    assert_eq!(g.level(2), Some(true), "lowering line 5 changed line 2");
    assert_eq!(g.level(5), Some(false));
    assert!(!g.set_level(8, true), "the PL061 has eight lines");
    assert_eq!(g.level(8), None);
}

#[test]
fn lines_change_in_one_store() {
    let m = Model::new();
    let g = Pl061::new(&m);
    for pin in [0, 4, 5, 6] {
        assert!(g.set_output(pin, true));
    }
    assert!(g.set_level(0, true));
    assert!(g.set_levels(0x70, 0xFF));
    assert_eq!((m.latch.get(), g.levels(0x70)), (0x71, 0x70), "only the named lines");
    assert!(g.set_levels(0x70, 0x20));
    assert_eq!(m.latch.get(), 0x21);
    assert!(!g.set_levels(0xF0, 0xF0), "line 7 is an input");
    assert_eq!(m.latch.get(), 0x21, "a refused write drives nothing");
}

#[test]
fn input_reads_its_own_line() {
    let m = Model::new();
    let g = Pl061::new(&m);
    m.outside.set(1 << 3);
    assert_eq!(g.level(3), Some(true));
    assert_eq!(g.level(4), Some(false));
    assert_eq!(g.is_output(3), Some(false));
}

#[test]
fn direction_change_keeps_other_lines() {
    let m = Model::new();
    let g = Pl061::new(&m);
    assert!(g.set_output(1, true));
    assert!(g.set_output(6, true));
    assert!(g.set_output(1, false));
    assert_eq!(m.dir.get(), 1 << 6);
    assert!(!g.set_output(9, true));
}

#[test]
fn armed_edge_is_taken_once() {
    let m = Model::new();
    m.ie.set(0xFF);
    m.is.set(0xFF);
    m.ris.set(0xFF);
    let g = Pl061::new(&m);
    g.edge_irq_init();
    assert_eq!((m.ie.get(), m.is.get(), m.ris.get()), (0, 0, 0), "init leaves an edge armed or latched");
    assert!(g.set_both_edges(3, true));
    assert_eq!((m.ibe.get(), m.ie.get()), (1 << 3, 1 << 3));
    m.ris.set((1 << 3) | (1 << 4));
    assert!(!g.take(4), "a masked line's edge was taken");
    assert!(g.take(3));
    assert_eq!(m.ris.get(), 1 << 4, "the take cleared another line's edge");
    assert!(!g.take(3));
    assert!(g.set_both_edges(3, false));
    assert_eq!((m.ibe.get(), m.ie.get()), (0, 0));
}
