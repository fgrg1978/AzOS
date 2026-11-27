// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `fd: i32` and `errno` are valid scalars, so only the lint refuses them (the canary of switching the rule off turns the doctest red).
//!
//! ```compile_fail
//! use azos_idl::azos_interface;
//! #[azos_interface(id = 2, level = 1)]
//! pub trait Files { fn read(&mut self, fd: i32) -> u32; }
//! ```
//!
//! ```
//! use azos_idl::{azos_interface, Cap};
//! pub struct File;
//! #[azos_interface(id = 2, level = 1)]
//! pub trait Files { fn read(&mut self, fd: Cap<File>) -> u32; }
//! ```
//!
//! ```compile_fail
//! use azos_idl::azos_interface;
//! #[azos_interface(id = 3, level = 1)]
//! pub trait Files { fn open(&mut self, name: &str) -> u32; }
//! ```
//!
//! ```compile_fail
//! use azos_idl::azos_interface;
//! #[azos_interface(id = 4, level = 1)]
//! pub trait Files { fn errno(&mut self) -> i32; }
//! ```
//!
//! ```
//! use azos_idl::azos_interface;
//! #[azos_interface(id = 4, level = 1)]
//! pub trait Files { fn status(&mut self) -> i32; }
//! ```
//!
//! No address crosses a call as an integer. `addr: u64` is a valid scalar, so only the lint refuses it. A `base` and `len` pair is an extent. A device address narrower than 64 bits passes.
//!
//! ```compile_fail
//! use azos_idl::azos_interface;
//! #[azos_interface(id = 12, level = 1)]
//! pub trait Dma { fn start(&mut self, addr: u64, len: u64) -> u32; }
//! ```
//!
//! ```compile_fail
//! use azos_idl::azos_interface;
//! #[azos_interface(id = 12, level = 1)]
//! pub trait Dma { fn buffer_addr(&mut self) -> u64; }
//! ```
//!
//! ```
//! use azos_idl::{azos_interface, Cap};
//! pub struct Mem;
//! #[azos_interface(id = 12, level = 1)]
//! pub trait Dma {
//!     fn start(&mut self, mem: Cap<Mem>, offset: u64, len: u64, perms: u16) -> u32;
//!     fn window(&mut self, base: u64, len: u64) -> u32;
//!     fn select(&mut self, addr: u8) -> u32;
//! }
//! ```
//!
//! An irreversible op (`#[once_only]`) names its failure with `#[on_failure(..)]`. A deadline or a budget does not stand in for it.
//!
//! ```compile_fail
//! use azos_idl::azos_interface;
//! #[azos_interface(id = 10, level = 1)]
//! pub trait Act { #[once_only] fn fire(&mut self, n: u32) -> u32; }
//! ```
//!
//! ```compile_fail
//! use azos_idl::azos_interface;
//! #[azos_interface(id = 10, level = 1)]
//! pub trait Act { #[once_only] #[deadline_ns = 1000] #[budget_us = 10] fn fire(&mut self, n: u32) -> u32; }
//! ```
//!
//! ```
//! use azos_idl::{azos_interface, OnFailure};
//! #[azos_interface(id = 10, level = 1)]
//! pub trait Act {
//!     #[once_only]
//!     #[on_failure(escalate)]
//!     fn fire(&mut self, n: u32) -> u32;
//!     #[at_most_once]
//!     fn log(&mut self, n: u32) -> u32;
//! }
//! assert_eq!(ActIdl::OPS[0].on_failure, Some(OnFailure::Escalate));
//! assert_eq!(ActIdl::OPS[1].on_failure, None);
//! ```
//!
//! An unknown policy, a zero bound and a repeated attribute are refused too:
//!
//! ```compile_fail
//! use azos_idl::azos_interface;
//! #[azos_interface(id = 11, level = 1)]
//! pub trait Bad { #[on_failure(ignore)] fn f(&mut self); }
//! ```
//!
//! ```compile_fail
//! use azos_idl::azos_interface;
//! #[azos_interface(id = 11, level = 1)]
//! pub trait Bad { #[deadline_ns = 0] fn f(&mut self); }
//! ```
//!
//! Seven `u64` arguments and the header are eight words, the ABI ceiling.
//!
//! ```
//! use azos_idl::azos_interface;
//! #[azos_interface(id = 5, level = 1)]
//! pub trait Wide { fn f(&mut self, a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64); }
//! ```
//!
//! ```compile_fail
//! use azos_idl::azos_interface;
//! #[azos_interface(id = 5, level = 1)]
//! pub trait Wide { fn f(&mut self, a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, h: u64); }
//! ```
//!
//! A narrower `words = 4` (the register-only fast path) bounds the same check:
//!
//! ```compile_fail
//! use azos_idl::azos_interface;
//! #[azos_interface(id = 6, level = 1, words = 4)]
//! pub trait Narrow { fn f(&mut self, a: u64, b: u64, c: u64, d: u64); }
//! ```
//!
//! ```
//! use azos_idl::azos_interface;
//! #[azos_interface(id = 6, level = 1, words = 4)]
//! pub trait Narrow { fn f(&mut self, a: u64, b: u64, c: u64) -> u64; }
//! ```
//!
//! A reply is bounded too (status + return):
//!
//! ```compile_fail
//! use azos_idl::azos_interface;
//! #[azos_interface(id = 7, level = 1, words = 4)]
//! pub trait Reply { fn f(&mut self) -> [u64; 4]; }
//! ```
//!
//! Capability entries are bounded by the ABI (eight):
//!
//! ```compile_fail
//! use azos_idl::{azos_interface, Cap};
//! pub struct K;
//! #[azos_interface(id = 8, level = 1)]
//! pub trait Caps { fn f(&mut self, a: [Cap<K>; 9]); }
//! ```
//!
//! ```
//! use azos_idl::{azos_interface, Cap};
//! pub struct K;
//! #[azos_interface(id = 8, level = 1)]
//! pub trait Caps { fn f(&mut self, a: [Cap<K>; 8]); }
//! ```
//!
//! A type that is not a plain scalar, array or capability is not an interface type:
//!
//! ```compile_fail
//! use azos_idl::azos_interface;
//! pub struct NotWire;
//! #[azos_interface(id = 9, level = 1)]
//! pub trait Bad { fn f(&mut self, a: NotWire); }
//! ```
