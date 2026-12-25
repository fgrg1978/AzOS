// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#![no_std]
#![forbid(unsafe_code)]

pub mod authorize;
pub mod boot;
pub mod decode;
pub mod driver;
pub mod guard;
pub mod report;
pub mod ring3;
pub mod usage;

pub use authorize::{Facts, Policy, Reason};
pub use decode::{Decoder, Repeat};
pub use driver::{HidClass, Sink, State};
pub use report::{Control, Kind, Layout, ParseError};
