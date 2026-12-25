// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A machine of 256 bytes that writes down what AML does to it.

use azos_aml::{Error, Id, Limits, Machine, Namespace, Object, Refused, Region, Seg};

/// More looks at the clock than any test needs: an evaluation without a step budget ends here.
const TIMER_LOOKS: u64 = 1 << 24;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Did {
    Read { space: u8, at: u64, bytes: u8 },
    Wrote { space: u8, at: u64, bytes: u8, value: u64 },
}

pub struct Bench {
    pub cells: [u8; 256],
    pub did: Vec<Did>,
    pub notices: Vec<(Id, u32)>,
    pub waited: u64,
    looks: u64,
}

impl Bench {
    pub fn new() -> Self {
        Bench { cells: [0; 256], did: vec![], notices: vec![], waited: 0, looks: 0 }
    }
}

impl Machine for Bench {
    fn read(&mut self, r: &Region, offset: u64, bytes: u8) -> Result<u64, Refused> {
        let at = r.base + offset;
        self.did.push(Did::Read { space: r.space, at, bytes });
        let cells = self.cells.get(at as usize..at as usize + usize::from(bytes)).ok_or(Refused)?;
        Ok(cells.iter().rev().fold(0, |n, b| n << 8 | u64::from(*b)))
    }

    fn write(&mut self, r: &Region, offset: u64, bytes: u8, value: u64) -> Result<(), Refused> {
        let at = r.base + offset;
        self.did.push(Did::Wrote { space: r.space, at, bytes, value });
        let cells = self.cells.get_mut(at as usize..at as usize + usize::from(bytes)).ok_or(Refused)?;
        cells.copy_from_slice(&value.to_le_bytes()[..usize::from(bytes)]);
        Ok(())
    }

    fn notify(&mut self, device: Id, code: u32) {
        self.notices.push((device, code));
    }

    fn wait(&mut self, us: u64) {
        self.waited += us;
    }

    fn timer(&mut self) -> u64 {
        self.looks += 1;
        assert!(self.looks < TIMER_LOOKS, "nothing stops this evaluation");
        self.looks
    }

    fn supports(&self, name: &[u8]) -> bool {
        name == b"Windows 2015"
    }
}

pub fn loaded<'a>(table: &'a [u8], m: &mut Bench) -> Result<Namespace<'a>, Error> {
    let mut ns = Namespace::new(Limits::SERVICE);
    ns.load(table, m)?;
    Ok(ns)
}

/// `path` from the root.
pub fn at(ns: &Namespace<'_>, path: &[&Seg]) -> Id {
    path.iter().fold(Id::ROOT, |id, name| ns.child(id, **name).unwrap_or_else(|| panic!("no {}", String::from_utf8_lossy(*name))))
}

/// Load a DSDT of revision 2 holding `body` and evaluate `\NAME` with `args`.
pub fn run(body: &[u8], name: &Seg, args: &[u64], m: &mut Bench) -> Result<Object, Error> {
    let t = crate::asm::table(b"DSDT", 2, body);
    let mut ns = loaded(&t, m)?;
    let id = at(&ns, &[name]);
    ns.evaluate(id, args, m)
}
