// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A machine that grants two ranges of ports and two windows of memory, and one block of events.

use crate::asm::table;
use crate::firmware::{Firmware, Hardware};
use crate::service::{Service, Started};
use azos_aml::Error;
use azos_drvkit::PortIo;
use std::cell::RefCell;
use std::rc::Rc;

pub const WINDOWS: [(u64, u64); 2] = [(0x7F00_0000, 0x100), (0x7F00_0100, 0x100)];
pub const PORTS: [(u16, u16); 2] = [(0x100, 4), (0x200, 8)];
/// Devices 0x1f and 2, function 0 and 1.
pub const CONFIGS: [u8; 2] = [0x1f << 3, 2 << 3 | 1];

#[derive(Default)]
pub struct Board {
    pub memory: [Vec<u8>; 2],
    pub asked: Vec<(u16, u16)>,
    pub written: Vec<(u16, u8, u32)>,
    pub slept: u64,
}

impl Board {
    pub fn new() -> Self {
        Board { memory: [vec![0; 0x100], vec![0; 0x100]], ..Board::default() }
    }
}

impl Hardware for Board {
    fn open_ports(&mut self, first: u16, count: u16) -> bool {
        self.asked.push((first, count));
        PORTS.contains(&(first, count))
    }
    fn port_read(&mut self, port: u16, _: u8) -> u32 {
        u32::from(port)
    }
    fn port_write(&mut self, port: u16, bytes: u8, value: u32) {
        self.written.push((port, bytes, value));
    }
    fn memory_read(&mut self, n: usize, offset: usize, bytes: u8) -> u64 {
        let cells = self.memory[n].get(offset..offset.saturating_add(bytes.into())).unwrap_or(&[]);
        cells.iter().rev().fold(0, |v, b| v << 8 | u64::from(*b))
    }
    fn memory_write(&mut self, n: usize, offset: usize, bytes: u8, value: u64) {
        if let Some(cells) = self.memory[n].get_mut(offset..offset.saturating_add(bytes.into())) {
            cells.copy_from_slice(&value.to_le_bytes()[..bytes.into()]);
        }
    }
    /// The page, the offset and the width it was asked with.
    fn config_read(&mut self, n: usize, offset: usize, bytes: u8) -> u32 {
        (n as u32) << 24 | (offset as u32) << 8 | u32::from(bytes)
    }
    fn now_ns(&self) -> u64 {
        0
    }
    fn sleep(&mut self, us: u64) {
        self.slept += us;
    }
}

/// Two registers of 8 events, shared with the test that plays the kernel.
#[derive(Clone, Default)]
pub struct Block(pub Rc<RefCell<BlockState>>);

#[derive(Default)]
pub struct BlockState {
    pub status: [u8; 2],
    pub enable: [u8; 2],
    /// Events whose cause is still there: clearing their status does nothing.
    pub held: [u8; 2],
}

/// The first status port, and how many: as many enable ports follow.
pub const GPE: (u16, u16) = (0x600, 2);

impl PortIo for Block {
    fn inb(&self, port: u16) -> u8 {
        self.0.borrow().status[usize::from(port - GPE.0)]
    }
    /// A status port clears the events written as 1.
    fn outb(&self, port: u16, v: u8) {
        let mut s = self.0.borrow_mut();
        let i = usize::from(port - GPE.0);
        match i.checked_sub(usize::from(GPE.1)) {
            None => s.status[i] = s.status[i] & !v | s.held[i],
            Some(i) => s.enable[i] = v,
        }
    }
}

pub type Acpid = Service<'static, Board, Block>;

/// A service over a DSDT of `body`. The table is leaked: the service borrows it for its life.
pub fn service(body: &[u8]) -> Result<(Acpid, Started), Error> {
    with_tables(vec![table(b"DSDT", 2, body)])
}

pub fn with_tables(tables: Vec<Vec<u8>>) -> Result<(Acpid, Started), Error> {
    let tables: Vec<&'static [u8]> = tables.into_iter().map(|t| &*t.leak()).collect();
    Service::start(tables.into_iter(), Firmware::new(Board::new(), WINDOWS.to_vec(), CONFIGS.to_vec()))
}
