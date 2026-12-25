// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The tree of named objects and its search rules (ACPI 5.3).

use crate::code::{Code, Path};
use crate::eval::Run;
use crate::field::{Bits, Field};
use crate::value::{Object, Value};
use crate::{Error, Id, Limits, Machine, Region, Seg};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// What a node is, for a caller that walks the tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Scope,
    Device,
    Processor,
    ThermalZone,
    PowerResource,
    Method { args: u8 },
    Data,
    Other,
}

#[derive(Clone)]
pub(crate) enum Obj<'a> {
    Scope,
    Device,
    Processor,
    Thermal,
    Power,
    Mutex,
    Event,
    /// `\_OSI`.
    Osi,
    Alias(Id),
    Method { body: &'a [u8], args: u8 },
    Value(Value),
    /// Its `device` is filled in when it is used.
    Region(Region),
    Field(Field),
    Bits(Bits),
}

struct Node<'a> {
    name: Seg,
    parent: Id,
    obj: Obj<'a>,
}

pub struct Namespace<'a> {
    nodes: Vec<Node<'a>>,
    names: BTreeMap<(Id, Seg), Id>,
    pub(crate) limits: Limits,
    /// All ones as this AML's integers have them: 32 bits when the DSDT is of revision 1.
    pub(crate) ones: u64,
}

/// Signature, length, revision and checksum, then identification.
const HEADER: usize = 36;

impl<'a> Namespace<'a> {
    pub fn new(limits: Limits) -> Self {
        let mut ns = Namespace { nodes: Vec::new(), names: BTreeMap::new(), limits, ones: u64::MAX };
        ns.nodes.push(Node { name: *b"\\___", parent: Id::ROOT, obj: Obj::Scope });
        for name in [b"_GPE", b"_PR_", b"_SB_", b"_SI_", b"_TZ_"] {
            ns.insert(Id::ROOT, *name, Obj::Scope);
        }
        ns.insert(Id::ROOT, *b"_GL_", Obj::Mutex);
        ns.insert(Id::ROOT, *b"_OSI", Obj::Osi);
        ns.insert(Id::ROOT, *b"_REV", Obj::Value(Value::Int(2)));
        ns
    }

    /// Add a table's objects. The DSDT first: its revision fixes the width of an integer. What a refused table had added stays.
    pub fn load(&mut self, table: &'a [u8], machine: &mut impl Machine) -> Result<(), Error> {
        let len = table.get(4..8).map_or(0, |l| u32::from_le_bytes([l[0], l[1], l[2], l[3]]) as usize);
        let table = table.get(..len).filter(|_| len >= HEADER).ok_or(Error::Truncated)?;
        if table.iter().fold(0u8, |s, &b| s.wrapping_add(b)) != 0 {
            return Err(Error::Truncated);
        }
        if &table[..4] == b"DSDT" {
            self.ones = if table[8] < 2 { u64::from(u32::MAX) } else { u64::MAX };
        }
        Run::new(self, machine).table(Code { rest: &table[HEADER..] })
    }

    /// The value of `node`: a method is run with `args`, a field is read.
    pub fn evaluate(&mut self, node: Id, args: &[u64], machine: &mut impl Machine) -> Result<Object, Error> {
        let args = args.iter().map(|&n| Value::Int(n & self.ones)).collect();
        Run::new(self, machine).node(node, args)
    }

    /// [`Namespace::evaluate`] with arguments that are not all integers: `_OSC` wants buffers. A package or a node is [`Error::WrongType`].
    pub fn evaluate_with(&mut self, node: Id, args: &[Object], machine: &mut impl Machine) -> Result<Object, Error> {
        let args = args.iter().map(|o| Value::given(o, self.ones)).collect::<Option<_>>().ok_or(Error::WrongType)?;
        Run::new(self, machine).node(node, args)
    }

    pub fn child(&self, of: Id, name: Seg) -> Option<Id> {
        let id = *self.names.get(&(of, name))?;
        match self.nodes[id.0 as usize].obj {
            Obj::Alias(to) => Some(to),
            _ => Some(id),
        }
    }

    pub fn name(&self, node: Id) -> Seg {
        self.nodes.get(node.0 as usize).map_or(*b"\\___", |n| n.name)
    }

    /// The root is its own.
    pub fn parent(&self, node: Id) -> Id {
        self.nodes.get(node.0 as usize).map_or(Id::ROOT, |n| n.parent)
    }

    pub fn kind(&self, node: Id) -> Option<Kind> {
        Some(match self.nodes.get(node.0 as usize)?.obj {
            Obj::Scope => Kind::Scope,
            Obj::Device => Kind::Device,
            Obj::Processor => Kind::Processor,
            Obj::Thermal => Kind::ThermalZone,
            Obj::Power => Kind::PowerResource,
            Obj::Method { args, .. } => Kind::Method { args },
            Obj::Value(_) => Kind::Data,
            _ => Kind::Other,
        })
    }

    /// Every node in the order the tables declare them, the root first.
    pub fn nodes(&self) -> impl Iterator<Item = Id> + '_ {
        (0..self.nodes.len() as u32).map(Id)
    }

    pub(crate) fn obj(&self, id: Id) -> Option<&Obj<'a>> {
        self.nodes.get(id.0 as usize).map(|n| &n.obj)
    }

    pub(crate) fn set(&mut self, id: Id, obj: Obj<'a>) {
        if let Some(n) = self.nodes.get_mut(id.0 as usize) {
            n.obj = obj;
        }
    }

    fn walk(&self, from: Id, path: &Path<'_>) -> Option<Id> {
        let mut at = if path.root { Id::ROOT } else { from };
        for _ in 0..path.up {
            at = self.parent(at);
        }
        path.segs().try_fold(at, |at, seg| self.child(at, seg))
    }

    pub(crate) fn find(&self, from: Id, path: &Path<'_>) -> Option<Id> {
        let Some(name) = path.lone() else { return self.walk(from, path) };
        let mut at = from;
        loop {
            match self.child(at, name) {
                Some(id) => return Some(id),
                None if at == Id::ROOT => return None,
                None => at = self.parent(at),
            }
        }
    }

    pub(crate) fn add(&mut self, from: Id, path: &Path<'_>, obj: Obj<'a>) -> Result<Id, Error> {
        let (scope, name) = path.split_last().ok_or(Error::BadName)?;
        let parent = self.walk(from, &scope).ok_or(Error::Unknown(name))?;
        if self.names.contains_key(&(parent, name)) {
            return Err(Error::Exists(name));
        }
        if self.nodes.len() >= self.limits.nodes {
            return Err(Error::Memory);
        }
        Ok(self.insert(parent, name, obj))
    }

    fn insert(&mut self, parent: Id, name: Seg, obj: Obj<'a>) -> Id {
        let id = Id(self.nodes.len() as u32);
        self.nodes.push(Node { name, parent, obj });
        self.names.insert((parent, name), id);
        id
    }

    pub(crate) fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Forget the nodes a method made.
    pub(crate) fn truncate(&mut self, len: usize) {
        for n in self.nodes.drain(len..) {
            self.names.remove(&(n.parent, n.name));
        }
    }

    /// The device a node is declared under.
    pub(crate) fn device_of(&self, mut id: Id) -> Id {
        while id != Id::ROOT && !matches!(self.obj(id), Some(Obj::Device)) {
            id = self.parent(id);
        }
        id
    }
}
