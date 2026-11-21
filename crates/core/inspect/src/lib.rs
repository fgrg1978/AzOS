// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Introspection tree: kernel state a program reads by mapping a region.
//! Loads only — no syscall, no copy, no lock.
//!
//! One tree of directories, `u64`/`i64`s, strings and histograms. The public
//! region is any holder of its MemObj. The admin region (other tasks, and
//! anything a task must not see) is a separate mapping, handed out only
//! against an admin warrant. They share no byte, so a public mapping has
//! nothing to refuse and nothing to leak.
//!
//! Two seqlocks. The epoch (header word 2) covers the shape and is odd during
//! a rebuild; a reader keeps the epoch it opened, and a change is
//! [`Error::Restructured`] ([`Reader::refresh`]; ids belong to one epoch).
//! Each node's seq covers its value, so a histogram or string is one instant.
//! The writer claims it with a compare-exchange, as `azos_mm::vdso::vdso_update`
//! does; odd for [`SPIN_MAX`] reads is [`Error::Contended`] (a preempted
//! writer), not a spin. Every access is an aligned atomic `u64`. A read-only
//! mapping only loads.
//!
//! [`Reader::open`] refuses any [`FORMAT_VERSION`] but the current one.
//! Layout: [`format`]. Kernel side: [`Writer`]. Reading side: [`Reader`].
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod format;
mod reader;
mod region;
mod writer;

pub use format::{Class, Error, Kind, NodeId, FORMAT_VERSION, HIST_MAX, NAME_MAX, SPIN_MAX, STR_MAX};
pub use reader::{Hist, Name, NodeInfo, Reader, Str, Value};
pub use region::Region;
pub use writer::{Builder, Writer};
