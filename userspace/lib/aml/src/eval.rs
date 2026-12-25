// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The interpreter. It runs the byte code as it reads it; a name followed by arguments can only be read once the name is known.

use crate::code::{starts_name, Code, Path};
use crate::convert::{little, size};
use crate::field::{Backing, Bits, Field, Rest};
use crate::namespace::{Namespace, Obj};
use crate::value::{shared, Object, Spot, Value};
use crate::{Error, Id, Machine, Region};
use alloc::rc::{Rc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::cmp::Ordering;

/// Opcodes of ACPI 6.5, table 20.2, that the code names more than once or that say little as a number.
mod op {
    pub const ALIAS: u16 = 0x06;
    pub const NAME: u16 = 0x08;
    pub const SCOPE: u16 = 0x10;
    pub const BUFFER: u16 = 0x11;
    pub const PACKAGE: u16 = 0x12;
    pub const VAR_PACKAGE: u16 = 0x13;
    pub const METHOD: u16 = 0x14;
    pub const EXTERNAL: u16 = 0x15;
    pub const STORE: u16 = 0x70;
    pub const REF_OF: u16 = 0x71;
    pub const DEREF_OF: u16 = 0x83;
    pub const NOTIFY: u16 = 0x86;
    pub const INDEX: u16 = 0x88;
    pub const IF: u16 = 0xA0;
    pub const ELSE: u8 = 0xA1;
    pub const WHILE: u16 = 0xA2;
    pub const DEBUG: u16 = 0x5B31;
}

const LOCALS: usize = 8;
const ARGS: usize = 7;
/// Packages inside one another in one value.
pub(crate) const NESTING: u32 = 16;
/// What one package element is taken to weigh.
pub(crate) const ITEM_BYTES: usize = 32;

pub(crate) enum Flow {
    Next,
    Break,
    Continue,
    Return(Value),
}

/// Where a store goes.
enum Place {
    Nothing,
    Local(usize),
    Arg(usize),
    At(Spot),
}

pub(crate) struct Frame {
    scope: Id,
    local: [Value; LOCALS],
    arg: [Value; ARGS],
}

impl Frame {
    fn new(scope: Id) -> Self {
        Frame { scope, local: [const { Value::None }; LOCALS], arg: [const { Value::None }; ARGS] }
    }
}

pub(crate) struct Run<'r, 'a, M> {
    pub ns: &'r mut Namespace<'a>,
    pub machine: &'r mut M,
    steps: u64,
    bytes: usize,
    depth: u32,
    wait_us: u64,
    /// While a table loads: package elements that name an object declared further on.
    late: Option<Vec<Late<'a>>>,
}

struct Late<'a> {
    items: Weak<RefCell<Vec<Value>>>,
    at: usize,
    scope: Id,
    path: Path<'a>,
}

pub(crate) type Done<T> = Result<T, Error>;

impl<'r, 'a, M: Machine> Run<'r, 'a, M> {
    pub fn new(ns: &'r mut Namespace<'a>, machine: &'r mut M) -> Self {
        let l = ns.limits;
        Run { ns, machine, steps: l.steps, bytes: l.bytes, depth: l.depth, wait_us: l.wait_us, late: None }
    }

    pub fn table(&mut self, code: Code<'a>) -> Done<()> {
        self.late = Some(Vec::new());
        self.list(code, &mut Frame::new(Id::ROOT))?;
        for l in self.late.take().unwrap_or_default() {
            if let (Some(items), Some(id)) = (l.items.upgrade(), self.ns.find(l.scope, &l.path)) {
                let v = self.element(id)?;
                items.borrow_mut()[l.at] = v;
            }
        }
        Ok(())
    }

    pub fn node(&mut self, id: Id, args: Vec<Value>) -> Done<Object> {
        let v = match self.ns.obj(id) {
            Some(&Obj::Method { body, args: wanted }) => {
                if args.len() != usize::from(wanted) {
                    return Err(Error::OutOfRange);
                }
                self.call(id, body, args)?
            }
            _ => self.read_node(id)?,
        };
        Ok(self.plain(v)?.object())
    }

    pub fn spend(&mut self) -> Done<()> {
        if !cfg!(feature = "aml-no-step-budget-canary") {
            self.steps = self.steps.checked_sub(1).ok_or(Error::Steps)?;
        }
        Ok(())
    }

    pub fn charge(&mut self, bytes: usize) -> Done<()> {
        self.bytes = self.bytes.checked_sub(bytes).ok_or(Error::Memory)?;
        Ok(())
    }

    pub fn deeper<T>(&mut self, f: impl FnOnce(&mut Self) -> Done<T>) -> Done<T> {
        self.depth = self.depth.checked_sub(1).ok_or(Error::Depth)?;
        let r = f(self);
        self.depth += 1;
        r
    }

    // Terms.

    fn list(&mut self, mut c: Code<'a>, f: &mut Frame) -> Done<Flow> {
        while !c.is_empty() {
            self.spend()?;
            match self.deeper(|run| run.statement(&mut c, f))? {
                Flow::Next => {}
                other => return Ok(other),
            }
        }
        Ok(Flow::Next)
    }

    fn statement(&mut self, c: &mut Code<'a>, f: &mut Frame) -> Done<Flow> {
        let start = *c;
        if starts_name(c.peek()?) {
            self.value(c, f)?;
            return Ok(Flow::Next);
        }
        match c.opcode()? {
            op::ALIAS => {
                let to = self.find(c.path()?, f)?;
                self.add(c.path()?, f, Obj::Alias(to))?;
            }
            op::NAME => {
                let path = c.path()?;
                let v = self.value(c, f)?;
                let v = self.own(v)?;
                self.add(path, f, Obj::Value(v))?;
            }
            op::SCOPE => {
                let mut body = c.package()?;
                let id = self.find(body.path()?, f)?;
                self.inside(id, body, f)?;
            }
            op::METHOD => {
                let mut body = c.package()?;
                let path = body.path()?;
                let args = body.byte()? & 7;
                self.add(path, f, Obj::Method { body: body.rest, args })?;
            }
            op::EXTERNAL => {
                c.path()?;
                c.take(2)?;
            }
            0x5B01 => {
                let path = c.path()?;
                c.byte()?;
                self.add(path, f, Obj::Mutex)?;
            }
            0x5B02 => {
                self.add(c.path()?, f, Obj::Event)?;
            }
            0x5B80 => {
                let path = c.path()?;
                let space = c.byte()?;
                let (base, len) = (self.int(c, f)?, self.int(c, f)?);
                base.checked_add(len).ok_or(Error::OutOfRange)?;
                self.add(path, f, Obj::Region(Region { space, base, len, device: Id::ROOT }))?;
            }
            0x5B81 => {
                let mut b = c.package()?;
                let region = self.find(b.path()?, f)?;
                self.fields(b, f, Backing::Region(region))?;
            }
            0x5B86 => {
                let mut b = c.package()?;
                let (index, data) = (self.find(b.path()?, f)?, self.find(b.path()?, f)?);
                self.fields(b, f, Backing::Index { index, data })?;
            }
            0x5B87 => {
                let mut b = c.package()?;
                let (region, bank) = (self.find(b.path()?, f)?, self.find(b.path()?, f)?);
                let value = self.int(&mut b, f)?;
                self.fields(b, f, Backing::Bank { region, bank, value })?;
            }
            // Device, processor, power resource, thermal zone: fixed bytes of each before its contents.
            code @ 0x5B82..=0x5B85 => {
                let (obj, fixed) = match code {
                    0x5B82 => (Obj::Device, 0),
                    0x5B83 => (Obj::Processor, 6),
                    0x5B84 => (Obj::Power, 3),
                    _ => (Obj::Thermal, 0),
                };
                let mut body = c.package()?;
                let path = body.path()?;
                body.take(fixed)?;
                let id = self.add(path, f, obj)?;
                self.inside(id, body, f)?;
            }
            // CreateDWordField, WordField, ByteField, BitField, QWordField, and CreateField.
            code @ (0x8A..=0x8D | 0x8F | 0x5B13) => self.bits_of(code, c, f)?,
            op::NOTIFY => {
                let id = self.named_node(c, f)?;
                let code = self.int(c, f)? as u32;
                self.machine.notify(id, code);
            }
            op::IF => return self.branch(c, f),
            op::WHILE => return self.repeat(c, f),
            // Continue, Noop, Return, Break, BreakPoint.
            0x9F => return Ok(Flow::Continue),
            0xA3 | 0xCC => {}
            0xA4 => {
                let v = self.value(c, f)?;
                return Ok(Flow::Return(self.copy(&v, NESTING)?));
            }
            0xA5 => return Ok(Flow::Break),
            // Stall (us) and Sleep (ms).
            code @ (0x5B21 | 0x5B22) => {
                let us = self.int(c, f)?.saturating_mul(if code == 0x5B22 { 1000 } else { 1 });
                self.wait_us = self.wait_us.checked_sub(us).ok_or(Error::Waiting)?;
                self.machine.wait(us);
            }
            // Signal, Reset, Release: one evaluation runs at a time, so nobody waits.
            0x5B24 | 0x5B26 | 0x5B27 => {
                self.place(c, f)?;
            }
            0x5B32 => {
                c.byte()?;
                return Err(Error::Fatal(c.number(4)? as u32));
            }
            _ => {
                *c = start;
                self.value(c, f)?;
            }
        }
        Ok(Flow::Next)
    }

    fn inside(&mut self, id: Id, body: Code<'a>, f: &mut Frame) -> Done<()> {
        let outer = core::mem::replace(&mut f.scope, id);
        let r = self.list(body, f);
        f.scope = outer;
        r.map(drop)
    }

    fn branch(&mut self, c: &mut Code<'a>, f: &mut Frame) -> Done<Flow> {
        let mut body = c.package()?;
        let taken = self.int(&mut body, f)? != 0;
        let other = if c.rest.first() == Some(&op::ELSE) {
            c.byte()?;
            c.package()?
        } else {
            Code { rest: &[] }
        };
        self.list(if taken { body } else { other }, f)
    }

    fn repeat(&mut self, c: &mut Code<'a>, f: &mut Frame) -> Done<Flow> {
        let whole = c.package()?;
        loop {
            self.spend()?;
            let mut body = whole;
            if self.int(&mut body, f)? == 0 {
                return Ok(Flow::Next);
            }
            match self.list(body, f)? {
                Flow::Next | Flow::Continue => {}
                Flow::Break => return Ok(Flow::Next),
                done => return Ok(done),
            }
        }
    }

    fn bits_of(&mut self, code: u16, c: &mut Code<'a>, f: &mut Frame) -> Done<()> {
        let v = self.value(c, f)?;
        let Value::Buffer(of) = self.plain(v)? else { return Err(Error::WrongType) };
        let index = self.int(c, f)?;
        let (at, bits) = match code {
            0x5B13 => (index, self.int(c, f)?),
            0x8D => (index, 1),
            _ => {
                let bits = match code {
                    0x8A => 32,
                    0x8B => 16,
                    0x8C => 8,
                    _ => 64,
                };
                (index.checked_mul(8).ok_or(Error::OutOfRange)?, bits)
            }
        };
        let path = c.path()?;
        let held = of.borrow().len() as u64 * 8;
        if at.checked_add(bits).is_none_or(|end| end > held) {
            return Err(Error::OutOfRange);
        }
        self.add(path, f, Obj::Bits(Bits { of, at, bits })).map(drop)
    }

    fn fields(&mut self, mut c: Code<'a>, f: &mut Frame, backing: Backing) -> Done<()> {
        let flags = c.byte()?;
        let rest = match flags >> 5 & 3 {
            0 => Rest::Kept,
            1 => Rest::Ones,
            _ => Rest::Zeros,
        };
        let unit_of = |access: u8| match access & 0xF {
            0 | 1 => 1,
            2 => 2,
            3 => 4,
            4 => 8,
            _ => 0,
        };
        let (mut unit, mut at) = (unit_of(flags), 0u64);
        while !c.is_empty() {
            self.spend()?;
            match c.peek()? {
                0x00 => {
                    c.byte()?;
                    at += c.length()? as u64;
                }
                kind @ (0x01 | 0x03) => {
                    c.byte()?;
                    unit = unit_of(c.byte()?);
                    c.take(if kind == 1 { 1 } else { 2 })?;
                }
                // A connection: how to reach the device behind a serial or pin region, which the service does not serve.
                0x02 => {
                    c.byte()?;
                    if u16::from(c.peek()?) == op::BUFFER {
                        c.byte()?;
                        c.package()?;
                    } else {
                        c.path()?;
                    }
                }
                _ => {
                    let path = c.path()?;
                    let bits = c.length()? as u64;
                    self.add(path, f, Obj::Field(Field { backing, at, bits, unit, rest }))?;
                    at += bits;
                }
            }
        }
        Ok(())
    }

    // Names.

    fn find(&self, path: Path<'a>, f: &Frame) -> Done<Id> {
        self.ns.find(f.scope, &path).ok_or(Error::Unknown(path.last()))
    }

    fn add(&mut self, path: Path<'a>, f: &Frame, obj: Obj<'a>) -> Done<Id> {
        self.ns.add(f.scope, &path, obj)
    }

    /// The node a name, a reference or an argument stands for.
    fn named_node(&mut self, c: &mut Code<'a>, f: &mut Frame) -> Done<Id> {
        let v = match self.place(c, f)? {
            Place::At(Spot::Node(id)) => return Ok(id),
            Place::Local(i) => f.local[i].clone(),
            Place::Arg(i) => f.arg[i].clone(),
            Place::At(s) => self.load(&s)?,
            Place::Nothing => Value::None,
        };
        match v {
            Value::Node(id) | Value::Ref(Spot::Node(id)) => Ok(id),
            _ => Err(Error::WrongType),
        }
    }

    fn read_node(&mut self, id: Id) -> Done<Value> {
        Ok(match self.ns.obj(id).ok_or(Error::WrongType)?.clone() {
            Obj::Value(v) => v,
            Obj::Field(x) => {
                let b = self.read_field(&x)?;
                self.number_or_buffer(b, x.bits)
            }
            Obj::Bits(x) => {
                let b = self.read_bits(&x)?;
                self.number_or_buffer(b, x.bits)
            }
            _ => Value::Node(id),
        })
    }

    fn number_or_buffer(&self, b: Vec<u8>, bits: u64) -> Value {
        if bits <= self.width() * 8 { Value::Int(little(&b)) } else { Value::Buffer(shared(b)) }
    }

    fn call(&mut self, id: Id, body: &'a [u8], args: Vec<Value>) -> Done<Value> {
        let mark = self.ns.len();
        let mut f = Frame::new(id);
        for (to, v) in f.arg.iter_mut().zip(args) {
            *to = v;
        }
        let r = self.deeper(|run| run.list(Code { rest: body }, &mut f));
        self.ns.truncate(mark);
        match r? {
            // Its own names are gone: an id of one would name the next to be made.
            Flow::Return(Value::Node(n) | Value::Ref(Spot::Node(n))) if n.number() as usize >= mark => Err(Error::WrongType),
            Flow::Return(v) => Ok(v),
            _ => Ok(Value::Int(0)),
        }
    }

    fn invoke(&mut self, path: Path<'a>, c: &mut Code<'a>, f: &mut Frame) -> Done<Value> {
        let id = self.find(path, f)?;
        match self.ns.obj(id) {
            Some(&Obj::Method { body, args }) => {
                let mut given = Vec::with_capacity(usize::from(args));
                for _ in 0..args {
                    given.push(self.value(c, f)?);
                }
                self.call(id, body, given)
            }
            Some(Obj::Osi) => {
                let v = self.value(c, f)?;
                let name = self.text(&v)?;
                Ok(self.truth(self.machine.supports(&name)))
            }
            _ => self.read_node(id),
        }
    }

    // Values.

    fn value(&mut self, c: &mut Code<'a>, f: &mut Frame) -> Done<Value> {
        self.spend()?;
        self.deeper(|run| run.operand(c, f))
    }

    fn int(&mut self, c: &mut Code<'a>, f: &mut Frame) -> Done<u64> {
        let v = self.value(c, f)?;
        self.number(&v)
    }

    fn operand(&mut self, c: &mut Code<'a>, f: &mut Frame) -> Done<Value> {
        if starts_name(c.peek()?) {
            let path = c.path()?;
            return self.invoke(path, c, f);
        }
        let code = c.opcode()?;
        let v = match code {
            0x00 => Value::Int(0),
            0x01 => Value::Int(1),
            0xFF => Value::Int(self.ns.ones),
            0x0A => Value::Int(c.number(1)?),
            0x0B => Value::Int(c.number(2)?),
            0x0C => Value::Int(c.number(4)?),
            0x0E => Value::Int(c.number(8)? & self.ns.ones),
            0x0D => {
                let s = c.text()?;
                self.charge(s.len())?;
                Value::Text(shared(s.to_vec()))
            }
            op::BUFFER => {
                let mut b = c.package()?;
                let size = usize::try_from(self.int(&mut b, f)?).map_err(|_| Error::Memory)?.max(b.rest.len());
                self.charge(size)?;
                let mut bytes = b.rest.to_vec();
                bytes.resize(size, 0);
                Value::Buffer(shared(bytes))
            }
            op::PACKAGE | op::VAR_PACKAGE => {
                let mut b = c.package()?;
                let n = if code == op::PACKAGE { u64::from(b.byte()?) } else { self.int(&mut b, f)? };
                self.package(n, b, f)?
            }
            0x60..=0x67 => f.local[usize::from(code - 0x60)].clone(),
            0x68..=0x6E => f.arg[usize::from(code - 0x68)].clone(),
            op::DEBUG => Value::None,
            // The revision of this interpreter.
            0x5B30 => Value::Int(2),
            0x5B33 => Value::Int(self.machine.timer() & self.ns.ones),
            op::STORE => {
                let v = self.value(c, f)?;
                return self.finish(v, c, f);
            }
            // CopyObject: the target takes the type of the value.
            0x9D => {
                let v = self.value(c, f)?;
                let kept = self.copy(&v, NESTING)?;
                match self.place(c, f)? {
                    Place::At(Spot::Node(id)) if matches!(self.ns.obj(id), Some(Obj::Value(_))) => self.ns.set(id, Obj::Value(kept)),
                    to => self.store(&v, to, f)?,
                }
                v
            }
            op::REF_OF => Value::Ref(self.spot(c, f)?),
            op::DEREF_OF => match self.value(c, f)? {
                Value::Ref(s) => self.load(&s)?,
                _ => return Err(Error::WrongType),
            },
            // CondRefOf.
            0x5B12 => {
                if starts_name(c.peek()?) {
                    let mut ahead = *c;
                    if self.ns.find(f.scope, &ahead.path()?).is_none() {
                        *c = ahead;
                        self.place(c, f)?;
                        return Ok(self.truth(false));
                    }
                }
                let s = self.spot(c, f)?;
                let to = self.place(c, f)?;
                self.store(&Value::Ref(s), to, f)?;
                self.truth(true)
            }
            op::INDEX => {
                let v = self.value(c, f)?;
                let v = self.plain(v)?;
                let i = usize::try_from(self.int(c, f)?).map_err(|_| Error::OutOfRange)?;
                let (spot, len) = match v {
                    Value::Buffer(b) | Value::Text(b) => {
                        let len = b.borrow().len();
                        (Spot::Byte(b, i), len)
                    }
                    Value::Package(p) => {
                        let len = p.borrow().len();
                        (Spot::Item(p, i), len)
                    }
                    _ => return Err(Error::WrongType),
                };
                if i >= len {
                    return Err(Error::OutOfRange);
                }
                return self.finish(Value::Ref(spot), c, f);
            }
            // Add, Subtract, Multiply, shifts, And, Nand, Or, Nor, Xor, Mod.
            0x72 | 0x74 | 0x77 | 0x79..=0x7F | 0x85 => {
                let (a, b) = (self.int(c, f)?, self.int(c, f)?);
                let width = self.width() as u32 * 8;
                let shift = u32::try_from(b).ok().filter(|&n| n < width);
                let n = match code {
                    0x72 => a.wrapping_add(b),
                    0x74 => a.wrapping_sub(b),
                    0x77 => a.wrapping_mul(b),
                    0x79 => shift.map_or(0, |n| a << n),
                    0x7A => shift.map_or(0, |n| a >> n),
                    0x7B => a & b,
                    0x7C => !(a & b),
                    0x7D => a | b,
                    0x7E => !(a | b),
                    0x7F => a ^ b,
                    _ => a.checked_rem(b).ok_or(Error::DivideByZero)?,
                };
                return self.finish(Value::Int(n & self.ns.ones), c, f);
            }
            0x78 => {
                let (a, b) = (self.int(c, f)?, self.int(c, f)?);
                let rest = a.checked_rem(b).ok_or(Error::DivideByZero)?;
                let to = self.place(c, f)?;
                self.store(&Value::Int(rest), to, f)?;
                return self.finish(Value::Int(a / b), c, f);
            }
            // Increment, Decrement.
            0x75 | 0x76 => {
                let mut again = *c;
                let n = self.int(c, f)?;
                let by = if code == 0x75 { 1 } else { u64::MAX };
                let n = n.wrapping_add(by) & self.ns.ones;
                let to = self.place(&mut again, f)?;
                self.store(&Value::Int(n), to, f)?;
                Value::Int(n)
            }
            // Not, FindSetLeftBit, FindSetRightBit, FromBCD, ToBCD.
            0x80..=0x82 | 0x5B28 | 0x5B29 => {
                let a = self.int(c, f)?;
                let n = match code {
                    0x80 => !a & self.ns.ones,
                    0x81 => u64::from(64 - a.leading_zeros()),
                    0x82 => if a == 0 { 0 } else { u64::from(a.trailing_zeros() + 1) },
                    0x5B28 => (0..16).rev().fold(0u64, |n, i| n.wrapping_mul(10).wrapping_add(a >> (4 * i) & 0xF)),
                    _ => (0..16).fold((0, a), |(n, left), i| (n | (left % 10) << (4 * i), left / 10)).0,
                };
                return self.finish(Value::Int(n), c, f);
            }
            0x73 => {
                let (a, b) = (self.value(c, f)?, self.value(c, f)?);
                let v = self.joined(a, b)?;
                return self.finish(v, c, f);
            }
            // ConcatenateResTemplate: each ends in an end tag of two bytes, and so does the result. A checksum of 0 means none.
            0x84 => {
                let (a, b) = (self.value(c, f)?, self.value(c, f)?);
                let (mut bytes, more) = (self.raw(&a)?, self.raw(&b)?);
                bytes.truncate(bytes.len().saturating_sub(2));
                bytes.extend_from_slice(&more[..more.len().saturating_sub(2)]);
                bytes.extend_from_slice(&[0x79, 0]);
                return self.finish(Value::Buffer(shared(bytes)), c, f);
            }
            // ToBuffer, ToDecimalString, ToHexString, ToInteger.
            0x96..=0x99 => {
                let v = self.value(c, f)?;
                let v = self.plain(v)?;
                let v = match code {
                    0x96 => Value::Buffer(shared(self.raw(&v)?)),
                    0x99 => Value::Int(self.parsed(&v)?),
                    _ => Value::Text(shared(self.printed(&v, code == 0x98)?)),
                };
                return self.finish(v, c, f);
            }
            // ToString: up to `len` bytes or a zero.
            0x9C => {
                let v = self.value(c, f)?;
                let len = usize::try_from(self.int(c, f)?).unwrap_or(usize::MAX);
                let mut b = self.raw(&v)?;
                let end = b.iter().position(|&x| x == 0).unwrap_or(b.len()).min(len);
                b.truncate(end);
                return self.finish(Value::Text(shared(b)), c, f);
            }
            0x9E => {
                let v = self.value(c, f)?;
                let v = self.plain(v)?;
                let from = usize::try_from(self.int(c, f)?).unwrap_or(usize::MAX);
                let len = usize::try_from(self.int(c, f)?).unwrap_or(usize::MAX);
                let is_text = matches!(v, Value::Text(_));
                let b = if is_text { self.text(&v)? } else { self.raw(&v)? };
                let from = from.min(b.len());
                let part = shared(b[from..from.saturating_add(len).min(b.len())].to_vec());
                return self.finish(if is_text { Value::Text(part) } else { Value::Buffer(part) }, c, f);
            }
            // SizeOf, ObjectType.
            0x87 | 0x8E => {
                let v = match self.place(c, f)? {
                    Place::Nothing => Value::None,
                    Place::Local(i) => f.local[i].clone(),
                    Place::Arg(i) => f.arg[i].clone(),
                    Place::At(s) => self.load(&s)?,
                };
                let v = self.plain(v)?;
                Value::Int(if code == 0x87 { size(&v)? } else { self.type_of(&v) })
            }
            0x89 => self.search(c, f)?,
            // LAnd, LOr. Both sides are evaluated.
            0x90 | 0x91 => {
                let (a, b) = (self.int(c, f)? != 0, self.int(c, f)? != 0);
                self.truth(if code == 0x90 { a && b } else { a || b })
            }
            0x92 => {
                let a = self.int(c, f)?;
                self.truth(a == 0)
            }
            // LEqual, LGreater, LLess.
            0x93..=0x95 => {
                let (a, b) = (self.value(c, f)?, self.value(c, f)?);
                let o = self.compare(a, &b)?;
                self.truth(o == [Ordering::Equal, Ordering::Greater, Ordering::Less][usize::from(code - 0x93)])
            }
            // Acquire always has the mutex: one evaluation runs at a time. Wait times out: no one is there to signal.
            0x5B23 => {
                self.place(c, f)?;
                c.take(2)?;
                self.truth(false)
            }
            0x5B25 => {
                self.place(c, f)?;
                self.int(c, f)?;
                self.truth(true)
            }
            0x5B1F | 0x5B20 | 0x5B2A | 0x5B88 => return Err(Error::Unsupported(code)),
            _ => return Err(Error::BadOpcode(code)),
        };
        Ok(v)
    }

    fn package(&mut self, n: u64, mut b: Code<'a>, f: &mut Frame) -> Done<Value> {
        let n = usize::try_from(n).map_err(|_| Error::Memory)?;
        self.charge(n.saturating_mul(ITEM_BYTES))?;
        let mut items = vec![Value::None; n];
        let mut late = Vec::new();
        for (at, item) in items.iter_mut().enumerate() {
            if b.is_empty() {
                break;
            }
            *item = if starts_name(b.peek()?) {
                let path = b.path()?;
                match self.find(path, f) {
                    Ok(id) => self.element(id)?,
                    Err(_) if self.late.is_some() => {
                        late.push((at, path));
                        Value::None
                    }
                    Err(e) => return Err(e),
                }
            } else {
                let v = self.value(&mut b, f)?;
                let v = self.plain(v)?;
                self.own(v)?
            };
        }
        let items = shared(items);
        if let Some(all) = &mut self.late {
            all.extend(late.into_iter().map(|(at, path)| Late { items: Rc::downgrade(&items), at, scope: f.scope, path }));
        }
        Ok(Value::Package(items))
    }

    /// A bare name in a package is the object, not what evaluating it gives: a link device of a route, a method to call later.
    fn element(&mut self, id: Id) -> Done<Value> {
        match self.ns.obj(id) {
            Some(Obj::Value(v)) => {
                let v = v.clone();
                self.copy(&v, NESTING)
            }
            _ => Ok(Value::Node(id)),
        }
    }

    /// Store in the target that follows, and be the value of the whole term.
    fn finish(&mut self, v: Value, c: &mut Code<'a>, f: &mut Frame) -> Done<Value> {
        let to = self.place(c, f)?;
        self.store(&v, to, f)?;
        Ok(v)
    }

    fn truth(&self, yes: bool) -> Value {
        Value::Int(if yes { self.ns.ones } else { 0 })
    }

    /// Bytes of an integer.
    pub fn width(&self) -> u64 {
        if self.ns.ones == u64::MAX { 8 } else { 4 }
    }

    /// Match(package, operator, value, operator, value, start): the first element both hold for, or all ones.
    fn search(&mut self, c: &mut Code<'a>, f: &mut Frame) -> Done<Value> {
        let v = self.value(c, f)?;
        let Value::Package(p) = self.plain(v)? else { return Err(Error::WrongType) };
        let mut tests = [(0u8, Value::None), (0u8, Value::None)];
        for t in tests.iter_mut() {
            *t = (c.byte()?, self.value(c, f)?);
        }
        let from = usize::try_from(self.int(c, f)?).unwrap_or(usize::MAX);
        let items = p.borrow().clone();
        for (i, item) in items.iter().enumerate().skip(from) {
            self.spend()?;
            let mut all = !matches!(item, Value::None);
            for (operator, with) in &tests {
                all = all && match operator {
                    0 => true,
                    1..=5 => {
                        let o = self.compare(item.clone(), with)?;
                        match operator {
                            1 => o.is_eq(),
                            2 => o.is_le(),
                            3 => o.is_lt(),
                            4 => o.is_ge(),
                            _ => o.is_gt(),
                        }
                    }
                    _ => return Err(Error::OutOfRange),
                };
            }
            if all {
                return Ok(Value::Int(i as u64));
            }
        }
        Ok(Value::Int(self.ns.ones))
    }

    // Places.

    fn place(&mut self, c: &mut Code<'a>, f: &mut Frame) -> Done<Place> {
        let b = c.peek()?;
        if b == 0 {
            c.byte()?;
            return Ok(Place::Nothing);
        }
        if starts_name(b) {
            let path = c.path()?;
            return Ok(Place::At(Spot::Node(self.find(path, f)?)));
        }
        let start = *c;
        Ok(match c.opcode()? {
            code @ 0x60..=0x67 => Place::Local(usize::from(code - 0x60)),
            code @ 0x68..=0x6E => Place::Arg(usize::from(code - 0x68)),
            op::DEBUG => Place::Nothing,
            op::REF_OF => return self.deeper(|run| run.place(c, f)),
            op::DEREF_OF => match self.value(c, f)? {
                Value::Ref(s) => Place::At(s),
                _ => return Err(Error::WrongType),
            },
            op::INDEX => {
                *c = start;
                match self.value(c, f)? {
                    Value::Ref(s) => Place::At(s),
                    _ => return Err(Error::WrongType),
                }
            }
            code => return Err(Error::BadOpcode(code)),
        })
    }

    /// Something a reference may point at: it can outlive the frame.
    fn spot(&mut self, c: &mut Code<'a>, f: &mut Frame) -> Done<Spot> {
        match self.place(c, f)? {
            Place::At(s) => Ok(s),
            Place::Arg(i) => match &f.arg[i] {
                Value::Ref(s) => Ok(s.clone()),
                _ => Err(Error::Unsupported(op::REF_OF)),
            },
            _ => Err(Error::Unsupported(op::REF_OF)),
        }
    }

    fn load(&mut self, s: &Spot) -> Done<Value> {
        match s {
            Spot::Node(id) => self.read_node(*id),
            Spot::Item(p, i) => p.borrow().get(*i).cloned().ok_or(Error::OutOfRange),
            Spot::Byte(b, i) => b.borrow().get(*i).map(|&b| Value::Int(b.into())).ok_or(Error::OutOfRange),
        }
    }

    /// `v`, or what it refers to.
    pub fn plain(&mut self, v: Value) -> Done<Value> {
        match v {
            Value::Ref(s) => match self.load(&s)? {
                Value::Ref(_) => Err(Error::WrongType),
                v => Ok(v),
            },
            v => Ok(v),
        }
    }

    fn store(&mut self, v: &Value, to: Place, f: &mut Frame) -> Done<()> {
        match to {
            Place::Nothing => Ok(()),
            Place::Local(i) => {
                f.local[i] = self.copy(v, NESTING)?;
                Ok(())
            }
            Place::Arg(i) => match f.arg[i].clone() {
                Value::Ref(s) => self.store_at(v, &s),
                _ => {
                    f.arg[i] = self.copy(v, NESTING)?;
                    Ok(())
                }
            },
            Place::At(s) => self.store_at(v, &s),
        }
    }

    fn store_at(&mut self, v: &Value, to: &Spot) -> Done<()> {
        match to {
            Spot::Byte(b, i) => {
                let n = self.number(v)? as u8;
                *b.borrow_mut().get_mut(*i).ok_or(Error::OutOfRange)? = n;
            }
            Spot::Item(p, i) => {
                let v = self.plain(v.clone())?;
                let v = self.copy(&v, NESTING)?;
                *p.borrow_mut().get_mut(*i).ok_or(Error::OutOfRange)? = v;
            }
            Spot::Node(id) => match self.ns.obj(*id).ok_or(Error::WrongType)?.clone() {
                Obj::Field(x) => {
                    let b = self.raw(v)?;
                    self.write_field(&x, &b)?;
                }
                Obj::Bits(x) => {
                    let b = self.raw(v)?;
                    self.write_bits(&x, &b)?;
                }
                // The target keeps its type, and a buffer its length.
                Obj::Value(Value::Int(_)) => {
                    let n = self.number(v)?;
                    self.ns.set(*id, Obj::Value(Value::Int(n)));
                }
                Obj::Value(Value::Text(_)) => {
                    let s = self.text(v)?;
                    self.ns.set(*id, Obj::Value(Value::Text(shared(s))));
                }
                Obj::Value(Value::Buffer(old)) => {
                    let mut b = self.raw(v)?;
                    let len = old.borrow().len();
                    if len != 0 {
                        self.charge(len)?;
                        b.resize(len, 0);
                    }
                    *old.borrow_mut() = b;
                }
                Obj::Value(_) => {
                    let v = self.plain(v.clone())?;
                    let v = self.copy(&v, NESTING)?;
                    self.ns.set(*id, Obj::Value(v));
                }
                _ => return Err(Error::WrongType),
            },
        }
        Ok(())
    }
}
