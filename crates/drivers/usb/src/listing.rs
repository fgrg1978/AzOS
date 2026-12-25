// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One [`Row`] per slot of each controller. No pipe. `usb/hcK/devN` is controller K, slot N + 1. Class 9 is a hub.

use azos_devif::outcome::OK;
use azos_devif::Out;

use crate::class::{Claim, Match, UsbClass};
use crate::{HC_MAX, MAX_DEVICES};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Row {
    pub present: bool,
    pub slot: u8,
    pub vendor: u16,
    pub product: u16,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    /// Slot-context speed (1 full, 2 low, 3 high, 4 super, 5 super plus).
    pub speed: u8,
    pub root_port: u8,
}

pub struct Lister {
    rows: [Row; HC_MAX * MAX_DEVICES],
    changes: u64,
}

impl Lister {
    pub const fn new() -> Lister {
        Lister { rows: [Row { present: false, slot: 0, vendor: 0, product: 0, class: 0, subclass: 0, protocol: 0, speed: 0, root_port: 0 }; HC_MAX * MAX_DEVICES], changes: 0 }
    }

    pub const fn rule() -> Match {
        Match::every_device()
    }

    /// The rows of the first controller, then of the next.
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }
    fn row(&mut self, c: Claim) -> Option<&mut Row> {
        let slot = (c.slot() as usize).checked_sub(1).filter(|&s| s < MAX_DEVICES)?;
        self.rows.get_mut(c.controller() as usize * MAX_DEVICES + slot)
    }
    pub fn present(&self) -> usize {
        self.rows.iter().filter(|r| r.present).count()
    }
    pub fn changes(&self) -> u64 {
        self.changes
    }
}

impl Default for Lister {
    fn default() -> Self {
        Lister::new()
    }
}

impl UsbClass for Lister {
    fn attach(&mut self, claim: u64, vid_pid: u32, triple: u32, speed_port: u32) -> Out<u32> {
        let c = Claim(claim);
        let Some(row) = self.row(c) else {
            return Out::new(azos_devif::outcome::BAD_ARGUMENT, 0);
        };
        *row = Row {
            present: true,
            slot: c.slot(),
            vendor: (vid_pid >> 16) as u16,
            product: vid_pid as u16,
            class: (triple >> 16) as u8,
            subclass: (triple >> 8) as u8,
            protocol: triple as u8,
            speed: (speed_port >> 8) as u8,
            root_port: speed_port as u8,
        };
        self.changes += 1;
        Out::new(OK, 0)
    }

    fn detach(&mut self, claim: u64) -> Out<u32> {
        let c = Claim(claim);
        if let Some(row) = self.row(c) {
            *row = Row::default();
            self.changes += 1;
        }
        Out::new(OK, 0)
    }
}

#[cfg(feature = "inspect")]
pub use tree::{build, refresh, Ids};

#[cfg(feature = "inspect")]
mod tree {
    use super::{Lister, HC_MAX, MAX_DEVICES};
    use azos_inspect::{Builder, Error, NodeId, Writer};
    use core::fmt::Write as _;

    pub struct Ids {
        devices: NodeId,
        changes: NodeId,
        /// Of the controllers that were running when the tree was built.
        dev: [Option<[DevIds; MAX_DEVICES]>; HC_MAX],
    }

    #[derive(Clone, Copy)]
    struct DevIds {
        present: NodeId,
        vendor: NodeId,
        product: NodeId,
        class: NodeId,
        speed: NodeId,
        root_port: NodeId,
    }

    struct Name {
        buf: [u8; 12],
        len: usize,
    }

    impl core::fmt::Write for Name {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let b = s.as_bytes();
            if self.len + b.len() > self.buf.len() {
                return Err(core::fmt::Error);
            }
            self.buf[self.len..self.len + b.len()].copy_from_slice(b);
            self.len += b.len();
            Ok(())
        }
    }

    fn dir(b: &mut Builder<'_, '_>, parent: NodeId, kind: &str, i: usize) -> Result<NodeId, Error> {
        let mut n = Name { buf: [0; 12], len: 0 };
        let _ = write!(n, "{kind}{i}");
        b.dir(parent, core::str::from_utf8(&n.buf[..n.len]).unwrap_or(kind))
    }

    /// `runs` says which controllers get a subtree. The first always has one.
    pub fn build(b: &mut Builder<'_, '_>, parent: NodeId, runs: impl Fn(u8) -> bool) -> Result<Ids, Error> {
        let usb = b.dir(parent, "usb")?;
        let devices = b.u64(usb, "devices", 0)?;
        let changes = b.u64(usb, "changes", 0)?;
        let none = devices;
        let mut dev = [None; HC_MAX];
        for (k, ids) in dev.iter_mut().enumerate().filter(|(k, _)| *k == 0 || runs(*k as u8)) {
            let hc = dir(b, usb, "hc", k)?;
            let mut row = [DevIds { present: none, vendor: none, product: none, class: none, speed: none, root_port: none }; MAX_DEVICES];
            for (i, d) in row.iter_mut().enumerate() {
                let dev = dir(b, hc, "dev", i)?;
                *d = DevIds {
                    present: b.u64(dev, "present", 0)?,
                    vendor: b.u64(dev, "vendor", 0)?,
                    product: b.u64(dev, "product", 0)?,
                    class: b.u64(dev, "class", 0)?,
                    speed: b.u64(dev, "speed", 0)?,
                    root_port: b.u64(dev, "root_port", 0)?,
                };
            }
            *ids = Some(row);
        }
        Ok(Ids { devices, changes, dev })
    }

    /// How many values were not written.
    pub fn refresh(w: &Writer<'_>, ids: &Ids, l: &Lister) -> u32 {
        let mut bad = 0;
        let mut put = |id: NodeId, v: u64| {
            if w.set_u64(id, v).is_err() {
                bad += 1;
            }
        };
        put(ids.devices, l.present() as u64);
        put(ids.changes, l.changes());
        let shown = ids.dev.iter().zip(l.rows().chunks(MAX_DEVICES)).filter_map(|(d, r)| Some((d.as_ref()?, r)));
        for (d, r) in shown.flat_map(|(d, r)| d.iter().zip(r)) {
            put(d.present, r.present as u64);
            put(d.vendor, r.vendor as u64);
            put(d.product, r.product as u64);
            put(d.class, r.class as u64);
            put(d.speed, r.speed as u64);
            put(d.root_port, r.root_port as u64);
        }
        bad
    }
}
