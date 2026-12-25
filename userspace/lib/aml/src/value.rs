// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Values while AML runs, and the plain copy a caller gets.

use crate::Id;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

pub(crate) type Bytes = Rc<RefCell<Vec<u8>>>;
pub(crate) type Items = Rc<RefCell<Vec<Value>>>;

pub(crate) fn shared<T>(v: T) -> Rc<RefCell<T>> {
    Rc::new(RefCell::new(v))
}

/// Buffers, strings and packages are shared until a store copies them: `Index` has to reach the object itself.
#[derive(Clone)]
pub(crate) enum Value {
    None,
    Int(u64),
    Text(Bytes),
    Buffer(Bytes),
    Package(Items),
    Node(Id),
    Ref(Spot),
}

/// Where a reference points. A package never holds one, so none can close a circle.
#[derive(Clone)]
pub(crate) enum Spot {
    Node(Id),
    Item(Items, usize),
    Byte(Bytes, usize),
}

/// What an evaluation returns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Object {
    None,
    Integer(u64),
    String(Vec<u8>),
    Buffer(Vec<u8>),
    Package(Vec<Object>),
    /// A device or another named object without a value.
    Node(Id),
}

impl Value {
    /// The value of an argument.
    pub fn given(o: &Object, ones: u64) -> Option<Value> {
        Some(match o {
            Object::Integer(n) => Value::Int(n & ones),
            Object::String(b) => Value::Text(shared(b.clone())),
            Object::Buffer(b) => Value::Buffer(shared(b.clone())),
            Object::None | Object::Package(_) | Object::Node(_) => return None,
        })
    }

    /// The nesting was bounded when the value was built.
    pub fn object(&self) -> Object {
        match self {
            Value::None | Value::Ref(_) => Object::None,
            Value::Int(n) => Object::Integer(*n),
            Value::Text(b) => Object::String(b.borrow().clone()),
            Value::Buffer(b) => Object::Buffer(b.borrow().clone()),
            Value::Package(p) => Object::Package(p.borrow().iter().map(Value::object).collect()),
            Value::Node(id) => Object::Node(*id),
        }
    }
}
