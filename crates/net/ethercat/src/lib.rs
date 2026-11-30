// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! EtherCAT master protocol logic (IEC 61158 type 12), pure `no_std`.

#![no_std]
#![forbid(unsafe_code)]

pub mod al;
pub mod dc;
pub mod frame;
pub mod reg;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    BufferTooSmall,
    TooLong,
    Truncated,
    NotEthercat,
    UnsupportedType(u8),
    UnknownCmd(u8),
    BadChain,
    Empty,
    BadTimestamps,
}
