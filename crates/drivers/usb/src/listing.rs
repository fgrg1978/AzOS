// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One [`Row`] per slot of each controller. No pipe. `usb/hcK/devN` is controller K, slot N + 1. Class 9 is a hub.
//! On a build that asks about devices (Kconfig `USB_APPROVE`) a row also says how the device stands, and one that waits for an answer says its name and the number that answers it. A device picks its name: what it can do is in [`Functions`].

use azos_devif::outcome::OK;
use azos_devif::Out;

use crate::class::{Claim, Match, UsbClass};
use crate::usbcore::{Device, Standing, Text};
use crate::{HC_MAX, MAX_DEVICES};

/// What a device can do, by the class of each of its interfaces, which is what its drivers are chosen by.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Functions(u8);

impl Functions {
    /// Bytes the longest text takes.
    pub const ROOM: usize = 88;
    /// What can type stands first. A report descriptor is not read before the device is let in, so any HID interface may.
    const NAMES: [&'static str; 8] = ["keyboard", "input that may type", "serial port", "network", "storage", "camera", "audio", "other"];

    pub fn of(d: &Device) -> Functions {
        Functions(d.config.interfaces().iter().fold(0, |f, i| f | Self::bit(i.class, i.subclass, i.protocol)))
    }

    fn bit(class: u8, subclass: u8, protocol: u8) -> u8 {
        1u8 << match (class, subclass, protocol) {
            (3, 1, 1) => 0,
            (3, ..) => 1,
            (2, 6 | 0x0a | 0x0c | 0x0d | 0x0e, _) | (0xe0, 1, 3) | (0xef, 4, 1) => 3,
            (2, ..) => 2,
            // The data half of a serial port or a network adapter.
            (0x0a, ..) => return 0,
            (8, ..) => 4,
            (0x0e, ..) => 5,
            (1, ..) => 6,
            _ => 7,
        }
    }
}

impl core::fmt::Display for Functions {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut first = true;
        for (_, name) in Self::NAMES.iter().enumerate().filter(|&(i, _)| self.0 & (1u8 << i) != 0) {
            f.write_str(if first { "" } else { ", " })?;
            f.write_str(name)?;
            first = false;
        }
        if first { f.write_str("nothing it names") } else { Ok(()) }
    }
}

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
    /// [`Standing::code`].
    pub standing: u8,
    /// Filled with `standing`.
    pub functions: Functions,
    /// What `keys.device_answer` takes, and the name the device gives itself. Only while it waits.
    pub claim: u64,
    pub maker: Text,
    pub name: Text,
}

pub struct Lister {
    rows: [Row; HC_MAX * MAX_DEVICES],
    changes: u64,
}

impl Lister {
    pub const fn new() -> Lister {
        Lister { rows: [Row { present: false, slot: 0, vendor: 0, product: 0, class: 0, subclass: 0, protocol: 0, speed: 0, root_port: 0, standing: 0, functions: Functions(0), claim: 0, maker: Text::EMPTY, name: Text::EMPTY }; HC_MAX * MAX_DEVICES], changes: 0 }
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
    /// How the present device `claim` stands now. `true`: it has begun to wait for an answer.
    pub fn tell(&mut self, claim: Claim, d: &Device) -> bool {
        let Some(row) = self.row(claim).filter(|r| r.present) else { return false };
        let waits = d.standing() == Standing::Waiting;
        let began = waits && row.claim != claim.0;
        let (claim, maker, name) = if waits { (claim.0, d.manufacturer, d.product) } else { (0, Text::EMPTY, Text::EMPTY) };
        *row = Row { standing: d.standing().code(), functions: Functions::of(d), claim, maker, name, ..*row };
        began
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
            ..Row::default()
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
    use super::{Functions, Lister, Text, HC_MAX, MAX_DEVICES};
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
        waits: Option<WaitIds>,
    }

    #[derive(Clone, Copy)]
    struct WaitIds {
        standing: NodeId,
        functions: NodeId,
        claim: NodeId,
        maker: NodeId,
        name: NodeId,
    }

    struct Line<const N: usize> {
        buf: [u8; N],
        len: usize,
    }

    impl<const N: usize> Line<N> {
        const EMPTY: Self = Line { buf: [0; N], len: 0 };

        fn as_str(&self) -> &str {
            core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
        }
    }

    impl<const N: usize> core::fmt::Write for Line<N> {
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
        let mut n = Line::<12>::EMPTY;
        let _ = write!(n, "{kind}{i}");
        b.dir(parent, n.as_str())
    }

    /// `runs` says which controllers get a subtree. The first always has one. `asks`: devices may wait for an answer.
    pub fn build(b: &mut Builder<'_, '_>, parent: NodeId, runs: impl Fn(u8) -> bool, asks: bool) -> Result<Ids, Error> {
        let usb = b.dir(parent, "usb")?;
        let devices = b.u64(usb, "devices", 0)?;
        let changes = b.u64(usb, "changes", 0)?;
        let none = devices;
        let mut dev = [None; HC_MAX];
        for (k, ids) in dev.iter_mut().enumerate().filter(|(k, _)| *k == 0 || runs(*k as u8)) {
            let hc = dir(b, usb, "hc", k)?;
            let mut row = [DevIds { present: none, vendor: none, product: none, class: none, speed: none, root_port: none, waits: None }; MAX_DEVICES];
            for (i, d) in row.iter_mut().enumerate() {
                let dev = dir(b, hc, "dev", i)?;
                *d = DevIds {
                    present: b.u64(dev, "present", 0)?,
                    vendor: b.u64(dev, "vendor", 0)?,
                    product: b.u64(dev, "product", 0)?,
                    class: b.u64(dev, "class", 0)?,
                    speed: b.u64(dev, "speed", 0)?,
                    root_port: b.u64(dev, "root_port", 0)?,
                    waits: None,
                };
                if asks {
                    d.waits = Some(WaitIds {
                        standing: b.u64(dev, "standing", 0)?,
                        functions: b.string(dev, "functions", Functions::ROOM, "")?,
                        claim: b.u64(dev, "claim", 0)?,
                        maker: b.string(dev, "maker", Text::ROOM, "")?,
                        name: b.string(dev, "name", Text::ROOM, "")?,
                    });
                }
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
            if let Some(ids) = &d.waits {
                put(ids.standing, r.standing as u64);
            }
        }
        let shown = ids.dev.iter().zip(l.rows().chunks(MAX_DEVICES)).filter_map(|(d, r)| Some((d.as_ref()?, r)));
        for (ids, r) in shown.flat_map(|(d, r)| d.iter().zip(r)).filter_map(|(d, r)| Some((d.waits?, r))) {
            let mut functions = Line::<{ Functions::ROOM }>::EMPTY;
            if r.present {
                let _ = write!(functions, "{}", r.functions);
            }
            for (id, text) in [(ids.functions, functions.as_str()), (ids.maker, r.maker.as_str()), (ids.name, r.name.as_str())] {
                bad += u32::from(w.set_str(id, text).is_err());
            }
            // Last: whoever reads the claim first never sees it beside what an earlier device in this place said of itself.
            bad += u32::from(w.set_u64(ids.claim, r.claim).is_err());
        }
        bad
    }
}
