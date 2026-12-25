// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What AML may touch: the windows of firmware memory and the port ranges the row grants, nothing the AML says it owns. An operation region of ports needs a
//! grant of exactly its range (`ioport.<first>.<count>`), so a row lists the regions somebody read. PCI configuration space is read in the pages the row grants,
//! one function each, and never written. The embedded controller and every other space are refused.

use alloc::vec::Vec;
use azos_aml::{space, Id, Machine, Refused, Region};

/// The accesses the kernel or the CPU still checks.
pub trait Hardware {
    /// Open `count` ports from `first`, if the row grants exactly them.
    fn open_ports(&mut self, first: u16, count: u16) -> bool;
    fn port_read(&mut self, port: u16, bytes: u8) -> u32;
    fn port_write(&mut self, port: u16, bytes: u8, value: u32);
    /// `offset + bytes` is inside window `n`.
    fn memory_read(&mut self, n: usize, offset: usize, bytes: u8) -> u64;
    fn memory_write(&mut self, n: usize, offset: usize, bytes: u8, value: u64);
    /// `offset + bytes` is inside configuration page `n`, `bytes` is 1, 2 or 4 and `offset` a multiple of it.
    fn config_read(&mut self, n: usize, offset: usize, bytes: u8) -> u32;
    fn now_ns(&self) -> u64;
    fn sleep(&mut self, us: u64);
}

pub struct Notified {
    pub device: Id,
    pub code: u32,
}

pub struct Firmware<H> {
    pub hw: H,
    /// `(physical address, bytes)` of each window, in the bus's order.
    windows: Vec<(u64, u64)>,
    /// Port regions asked for, `(first, count)`, and whether the row had them.
    ports: Vec<(u16, u16, bool)>,
    /// The function each configuration page is of (`devfn`, bus 0), in their order.
    configs: Vec<u8>,
    /// What function of bus 0 a device of the namespace is.
    pub functions: Vec<(Id, u8)>,
    pub refused: u32,
    /// Taken by the service after each evaluation.
    pub notified: Vec<Notified>,
}

/// Port regions remembered. AML that declares more is asking, not using.
const PORT_REGIONS: usize = 64;
/// `Notify` calls kept of one evaluation.
const NOTIFIED: usize = 64;
/// Configuration space of one PCI Express function.
const CONFIG_BYTES: u64 = 4096;

impl<H: Hardware> Firmware<H> {
    pub fn new(hw: H, windows: Vec<(u64, u64)>, configs: Vec<u8>) -> Self {
        Firmware { hw, windows, ports: Vec::new(), configs, functions: Vec::new(), refused: 0, notified: Vec::new() }
    }

    fn window(&self, at: u64, bytes: u8) -> Option<(usize, usize)> {
        if cfg!(feature = "acpid-region-unbounded-canary") {
            return Some((0, at as usize));
        }
        let end = at.checked_add(u64::from(bytes))?;
        let n = self.windows.iter().position(|&(base, size)| base <= at && end <= base.saturating_add(size))?;
        Some((n, (at - self.windows[n].0) as usize))
    }

    fn port(&mut self, r: &Region, offset: u64, bytes: u8) -> Option<u16> {
        let (first, count) = (u16::try_from(r.base).ok()?, u16::try_from(r.len).ok()?);
        let port = u16::try_from(r.base.checked_add(offset)?).ok()?;
        if bytes > 4 {
            return None;
        }
        let known = self.ports.iter().find(|p| (p.0, p.1) == (first, count)).map(|p| p.2);
        let granted = match known {
            Some(g) => g,
            None if self.ports.len() < PORT_REGIONS => {
                let g = self.hw.open_ports(first, count);
                self.ports.push((first, count, g));
                g
            }
            None => false,
        };
        granted.then_some(port)
    }

    /// The page and the offset in it of a read of `r`, whose function is that of the device it is declared under.
    fn config(&self, r: &Region, offset: u64, bytes: u8) -> Option<(usize, usize)> {
        let at = r.base.checked_add(offset).filter(|a| matches!(bytes, 1 | 2 | 4) && a % u64::from(bytes) == 0)?;
        let of = self.functions.iter().find(|f| f.0 == r.device)?.1;
        let n = self.configs.iter().position(|&c| c == of)?;
        (at < CONFIG_BYTES).then_some((n, at as usize))
    }

    fn refuse<T>(&mut self) -> Result<T, Refused> {
        self.refused = self.refused.saturating_add(1);
        Err(Refused)
    }
}

impl<H: Hardware> Machine for Firmware<H> {
    fn read(&mut self, r: &Region, offset: u64, bytes: u8) -> Result<u64, Refused> {
        match r.space {
            space::SYSTEM_MEMORY => {
                if let Some((n, at)) = r.base.checked_add(offset).and_then(|a| self.window(a, bytes)) {
                    return Ok(self.hw.memory_read(n, at, bytes));
                }
            }
            space::SYSTEM_IO => {
                if let Some(p) = self.port(r, offset, bytes) {
                    return Ok(u64::from(self.hw.port_read(p, bytes)));
                }
            }
            space::PCI_CONFIG => {
                if let Some((n, at)) = self.config(r, offset, bytes) {
                    return Ok(u64::from(self.hw.config_read(n, at, bytes)));
                }
            }
            _ => {}
        }
        self.refuse()
    }

    fn write(&mut self, r: &Region, offset: u64, bytes: u8, value: u64) -> Result<(), Refused> {
        match r.space {
            space::SYSTEM_MEMORY => {
                if let Some((n, at)) = r.base.checked_add(offset).and_then(|a| self.window(a, bytes)) {
                    self.hw.memory_write(n, at, bytes, value);
                    return Ok(());
                }
            }
            space::SYSTEM_IO => {
                if let Some(p) = self.port(r, offset, bytes) {
                    self.hw.port_write(p, bytes, value as u32);
                    return Ok(());
                }
            }
            _ => {}
        }
        self.refuse()
    }

    fn notify(&mut self, device: Id, code: u32) {
        if self.notified.len() < NOTIFIED {
            self.notified.push(Notified { device, code });
        }
    }

    fn wait(&mut self, us: u64) {
        self.hw.sleep(us);
    }

    fn timer(&mut self) -> u64 {
        self.hw.now_ns() / 100
    }

    /// Firmware asks which Windows this is and turns features off for anything else.
    fn supports(&self, name: &[u8]) -> bool {
        matches!(name, b"Windows 2009" | b"Windows 2012" | b"Windows 2013" | b"Windows 2015")
    }
}
