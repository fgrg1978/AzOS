// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod components;
pub mod format;
mod reader;
mod region;
pub mod tasks;
mod writer;

pub use format::{Class, Error, Kind, NodeId, FORMAT_VERSION, HIST_MAX, NAME_MAX, SPIN_MAX, STR_MAX};
pub use reader::{Hist, Name, NodeInfo, Reader, Str, Value};
pub use region::Region;
pub use writer::{Builder, Writer};
