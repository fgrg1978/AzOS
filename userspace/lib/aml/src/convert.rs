// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Implicit and explicit conversions (ACPI 19.3.5). Each result is charged.

use crate::eval::{Done, Run, ITEM_BYTES, NESTING};
use crate::namespace::Obj;
use crate::value::{shared, Value};
use crate::{Error, Machine};
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cmp::Ordering;

impl<M: Machine> Run<'_, '_, M> {
    /// [`Self::copy`], unless nothing else holds it.
    pub(crate) fn own(&mut self, v: Value) -> Done<Value> {
        let alone = match &v {
            Value::Text(b) | Value::Buffer(b) => Rc::strong_count(b) == 1,
            Value::Package(p) => Rc::strong_count(p) == 1,
            _ => true,
        };
        if alone { Ok(v) } else { self.copy(&v, NESTING) }
    }

    /// A value of its own. A reference stays one.
    pub(crate) fn copy(&mut self, v: &Value, nesting: u32) -> Done<Value> {
        Ok(match v {
            Value::Text(b) => {
                self.charge(b.borrow().len())?;
                Value::Text(shared(b.borrow().clone()))
            }
            Value::Buffer(b) => {
                self.charge(b.borrow().len())?;
                Value::Buffer(shared(b.borrow().clone()))
            }
            Value::Package(p) => {
                let nesting = nesting.checked_sub(1).ok_or(Error::Depth)?;
                let mut items = p.borrow().clone();
                self.charge(items.len().saturating_mul(ITEM_BYTES))?;
                for item in items.iter_mut() {
                    *item = self.copy(item, nesting)?;
                }
                Value::Package(shared(items))
            }
            v => v.clone(),
        })
    }

    pub(crate) fn number(&mut self, v: &Value) -> Done<u64> {
        let v = self.plain(v.clone())?;
        let n = match &v {
            Value::Int(n) => *n,
            Value::Buffer(b) => little(&b.borrow()),
            Value::Text(b) => digits(&b.borrow(), 16),
            _ => return Err(Error::WrongType),
        };
        Ok(n & self.ns.ones)
    }

    /// ToInteger: a string is decimal, or hexadecimal after `0x`.
    pub(crate) fn parsed(&mut self, v: &Value) -> Done<u64> {
        if let Value::Text(b) = v {
            let b = b.borrow();
            let n = match b.strip_prefix(b"0x").or_else(|| b.strip_prefix(b"0X")) {
                Some(hex) => digits(hex, 16),
                None => digits(&b, 10),
            };
            return Ok(n & self.ns.ones);
        }
        self.number(v)
    }

    pub(crate) fn raw(&mut self, v: &Value) -> Done<Vec<u8>> {
        let v = self.plain(v.clone())?;
        let b = match &v {
            Value::Int(n) => n.to_le_bytes()[..self.width() as usize].to_vec(),
            Value::Buffer(b) => b.borrow().clone(),
            Value::Text(b) => {
                let mut b = b.borrow().clone();
                if !b.is_empty() {
                    b.push(0);
                }
                b
            }
            _ => return Err(Error::WrongType),
        };
        self.charge(b.len())?;
        Ok(b)
    }

    pub(crate) fn text(&mut self, v: &Value) -> Done<Vec<u8>> {
        let v = self.plain(v.clone())?;
        if let Value::Text(b) = &v {
            self.charge(b.borrow().len())?;
            return Ok(b.borrow().clone());
        }
        let hex = |b: &[u8]| -> Vec<u8> { b.iter().flat_map(|b| [HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]]).collect() };
        let s = match &v {
            Value::Int(n) => hex(&n.to_be_bytes()[8 - self.width() as usize..]),
            Value::Buffer(b) => b.borrow().iter().map(|&b| hex(&[b])).collect::<Vec<_>>().join(&b' '),
            _ => return Err(Error::WrongType),
        };
        self.charge(s.len())?;
        Ok(s)
    }

    /// ToHexString and ToDecimalString: a buffer's bytes are parted by commas.
    pub(crate) fn printed(&mut self, v: &Value, hex: bool) -> Done<Vec<u8>> {
        let one = |n: u64| -> Vec<u8> {
            let s = if hex { alloc::format!("0x{n:X}") } else { alloc::format!("{n}") };
            s.into_bytes()
        };
        let s = match v {
            Value::Text(b) => b.borrow().clone(),
            Value::Int(n) => one(*n),
            Value::Buffer(b) => b.borrow().iter().map(|&b| one(b.into())).collect::<Vec<_>>().join(&b','),
            _ => return Err(Error::WrongType),
        };
        self.charge(s.len())?;
        Ok(s)
    }

    pub(crate) fn joined(&mut self, a: Value, b: Value) -> Done<Value> {
        let a = self.plain(a)?;
        Ok(match a {
            Value::Text(_) => {
                let mut s = self.text(&a)?;
                s.extend(self.text(&b)?);
                Value::Text(shared(s))
            }
            Value::Int(_) => {
                let n = Value::Int(self.number(&b)?);
                let mut s = self.raw(&a)?;
                s.extend(self.raw(&n)?);
                Value::Buffer(shared(s))
            }
            _ => {
                let mut s = self.raw(&a)?;
                s.extend(self.raw(&b)?);
                Value::Buffer(shared(s))
            }
        })
    }

    /// `b` is taken to the type of `a`.
    pub(crate) fn compare(&mut self, a: Value, b: &Value) -> Done<Ordering> {
        let a = self.plain(a)?;
        Ok(match a {
            Value::Int(n) => n.cmp(&self.number(b)?),
            Value::Text(_) => self.text(&a)?.cmp(&self.text(b)?),
            _ => self.raw(&a)?.cmp(&self.raw(b)?),
        })
    }

    /// ACPI 19.6.97. An object of a kind AML cannot store counts as uninitialised.
    pub(crate) fn type_of(&self, v: &Value) -> u64 {
        match v {
            Value::Int(_) => 1,
            Value::Text(_) => 2,
            Value::Buffer(_) => 3,
            Value::Package(_) => 4,
            Value::Node(id) => match self.ns.obj(*id) {
                Some(Obj::Device) => 6,
                Some(Obj::Event) => 7,
                Some(Obj::Method { .. } | Obj::Osi) => 8,
                Some(Obj::Mutex) => 9,
                Some(Obj::Region(_)) => 10,
                Some(Obj::Power) => 11,
                Some(Obj::Processor) => 12,
                Some(Obj::Thermal) => 13,
                _ => 0,
            },
            Value::None | Value::Ref(_) => 0,
        }
    }
}

const HEX: &[u8; 16] = b"0123456789ABCDEF";

pub(crate) fn little(b: &[u8]) -> u64 {
    b.iter().take(8).rev().fold(0, |n, &b| n << 8 | u64::from(b))
}

pub(crate) fn size(v: &Value) -> Done<u64> {
    Ok(match v {
        Value::Text(b) | Value::Buffer(b) => b.borrow().len(),
        Value::Package(p) => p.borrow().len(),
        _ => return Err(Error::WrongType),
    } as u64)
}

/// The number `b` starts with.
fn digits(b: &[u8], radix: u32) -> u64 {
    b.iter()
        .map_while(|&b| char::from(b).to_digit(radix))
        .fold(0u64, |n, d| n.wrapping_mul(radix.into()).wrapping_add(d.into()))
}
