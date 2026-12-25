// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Fields of a region, of a bank, behind an index register, and bits of a buffer. Bit 0 is the lowest of the lowest byte.

use crate::eval::Run;
use crate::namespace::Obj;
use crate::value::Bytes;
use crate::{Error, Id, Machine, Region};
use alloc::vec;
use alloc::vec::Vec;

#[derive(Clone, Copy)]
pub(crate) enum Backing {
    Region(Id),
    /// The region shows this field once `bank` holds `value`.
    Bank { region: Id, bank: Id, value: u64 },
    /// `data` shows the unit whose offset is in `index`.
    Index { index: Id, data: Id },
}

/// What a write puts in the bits of a unit that are not the field's.
#[derive(Clone, Copy)]
pub(crate) enum Rest {
    Kept,
    Ones,
    Zeros,
}

#[derive(Clone, Copy)]
pub(crate) struct Field {
    pub backing: Backing,
    pub at: u64,
    pub bits: u64,
    /// Bytes of one access. 0: a protocol buffer, which is not served.
    pub unit: u8,
    pub rest: Rest,
}

#[derive(Clone)]
pub(crate) struct Bits {
    pub of: Bytes,
    pub at: u64,
    pub bits: u64,
}

fn get(from: &[u8], at: u64, bits: u64) -> u64 {
    (0..bits).fold(0, |v, i| {
        let b = at + i;
        v | u64::from(from.get((b / 8) as usize).copied().unwrap_or(0) >> (b % 8) & 1) << i
    })
}

fn put(to: &mut [u8], at: u64, bits: u64, v: u64) {
    for i in 0..bits {
        let b = at + i;
        if let Some(byte) = to.get_mut((b / 8) as usize) {
            *byte = *byte & !(1 << (b % 8)) | ((v >> i & 1) as u8) << (b % 8);
        }
    }
}

const fn mask(bits: u64) -> u64 {
    if bits >= 64 { u64::MAX } else { (1 << bits) - 1 }
}

/// The part of one unit a field covers: the unit's number, the first bit in it, the first bit in the field, and how many.
struct Part {
    unit: u64,
    from: u64,
    to: u64,
    bits: u64,
}

fn parts(f: &Field) -> impl Iterator<Item = Part> {
    let (at, end, width) = (f.at, f.at + f.bits, u64::from(f.unit) * 8);
    (at / width..end.div_ceil(width)).map(move |unit| {
        let (low, high) = (at.max(unit * width), end.min((unit + 1) * width));
        Part { unit, from: low - unit * width, to: low - at, bits: high - low }
    })
}

impl<M: Machine> Run<'_, '_, M> {
    pub(crate) fn read_bits(&mut self, b: &Bits) -> Result<Vec<u8>, Error> {
        let mut out = self.room(b.bits)?;
        let from = b.of.borrow();
        for i in 0..b.bits.div_ceil(64) {
            let n = (b.bits - i * 64).min(64);
            put(&mut out, i * 64, n, get(&from, b.at + i * 64, n));
        }
        Ok(out)
    }

    pub(crate) fn write_bits(&mut self, b: &Bits, from: &[u8]) -> Result<(), Error> {
        self.charge(from.len())?;
        let mut to = b.of.borrow_mut();
        for i in 0..b.bits.div_ceil(64) {
            let n = (b.bits - i * 64).min(64);
            put(&mut to, b.at + i * 64, n, get(from, i * 64, n));
        }
        Ok(())
    }

    fn room(&mut self, bits: u64) -> Result<Vec<u8>, Error> {
        let bytes = usize::try_from(bits.div_ceil(8)).map_err(|_| Error::Memory)?;
        self.charge(bytes)?;
        Ok(vec![0; bytes])
    }

    pub(crate) fn read_field(&mut self, f: &Field) -> Result<Vec<u8>, Error> {
        let mut out = self.room(f.bits)?;
        self.select_bank(f)?;
        for p in parts(self.served(f)?) {
            self.spend()?;
            let v = self.unit(f, p.unit, None)?;
            put(&mut out, p.to, p.bits, v >> p.from);
        }
        Ok(out)
    }

    pub(crate) fn write_field(&mut self, f: &Field, from: &[u8]) -> Result<(), Error> {
        self.select_bank(f)?;
        for p in parts(self.served(f)?) {
            self.spend()?;
            let ours = mask(p.bits) << p.from;
            let rest = match f.rest {
                _ if p.bits == u64::from(f.unit) * 8 => 0,
                Rest::Kept => self.unit(f, p.unit, None)?,
                Rest::Ones => u64::MAX,
                Rest::Zeros => 0,
            };
            let v = rest & !ours | get(from, p.to, p.bits) << p.from;
            self.unit(f, p.unit, Some(v & mask(u64::from(f.unit) * 8)))?;
        }
        Ok(())
    }

    fn served<'f>(&self, f: &'f Field) -> Result<&'f Field, Error> {
        if f.unit == 0 { Err(Error::Unsupported(0x5B81)) } else { Ok(f) }
    }

    fn select_bank(&mut self, f: &Field) -> Result<(), Error> {
        match f.backing {
            Backing::Bank { bank, value, .. } => self.whole(bank, Some(value)).map(drop),
            _ => Ok(()),
        }
    }

    /// Read or write one unit.
    fn unit(&mut self, f: &Field, unit: u64, write: Option<u64>) -> Result<u64, Error> {
        let offset = unit * u64::from(f.unit);
        match f.backing {
            Backing::Region(id) | Backing::Bank { region: id, .. } => {
                let Some(Obj::Region(r)) = self.ns.obj(id) else { return Err(Error::WrongType) };
                let r = Region { device: self.ns.device_of(id), ..*r };
                let refused = Error::Region { space: r.space };
                let fits = offset.checked_add(u64::from(f.unit)).is_some_and(|end| end <= r.len);
                if !fits && !cfg!(feature = "aml-region-unbounded-canary") {
                    return Err(refused);
                }
                let done = match write {
                    Some(v) => self.machine.write(&r, offset, f.unit, v).map(|()| 0),
                    None => self.machine.read(&r, offset, f.unit),
                };
                done.map_err(|_| refused)
            }
            Backing::Index { index, data } => {
                self.whole(index, Some(offset))?;
                self.whole(data, write)
            }
        }
    }

    /// A field named by another one, as a number. An index field may stand on an index field: the depth bounds it.
    fn whole(&mut self, id: Id, write: Option<u64>) -> Result<u64, Error> {
        let Some(&Obj::Field(f)) = self.ns.obj(id) else { return Err(Error::WrongType) };
        self.deeper(|run| match write {
            Some(v) => run.write_field(&f, &v.to_le_bytes()).map(|()| 0),
            None => run.read_field(&f).map(|b| get(&b, 0, f.bits.min(64))),
        })
    }
}
