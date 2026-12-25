// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! AML is code the firmware ships and nobody checked, so nothing here trusts it. An evaluation has a budget ([`Limits`]) and touches the machine only
//! through [`Machine`], which decides what each address may do. Encodings and semantics: ACPI specification 6.5, chapters 19 and 20.
//! Not there, by choice: `Load` and `LoadTable` (tables come from the caller, never from memory AML names), `DataTableRegion`, references to a local.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod code;
mod convert;
mod eval;
mod field;
mod namespace;
mod value;

pub use namespace::{Kind, Namespace};
pub use value::Object;

/// Four characters: `_STA`.
pub type Seg = [u8; 4];

/// A node of the namespace. Constant for the life of a [`Namespace`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Id(pub(crate) u32);

impl Id {
    pub const ROOT: Id = Id(0);

    pub const fn number(self) -> u32 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The table ends inside an object, or its length or checksum is wrong.
    Truncated,
    /// `0x5Bxx` for the extended ones.
    BadOpcode(u16),
    BadName,
    Unknown(Seg),
    Exists(Seg),
    WrongType,
    DivideByZero,
    OutOfRange,
    Steps,
    Depth,
    Memory,
    Waiting,
    /// The access leaves the region, or [`Machine`] refused it.
    Region { space: u8 },
    Unsupported(u16),
    /// The AML said `Fatal`.
    Fatal(u32),
}

/// What one evaluation, or the loading of one table, may use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Nodes of the whole namespace.
    pub nodes: usize,
    /// Terms and calls inside one another. Each level takes native stack.
    pub depth: u32,
    pub steps: u64,
    /// Bytes of values built, not returned when one is dropped.
    pub bytes: usize,
    /// `Sleep` and `Stall` together.
    pub wait_us: u64,
}

impl Limits {
    pub const SERVICE: Limits = Limits { nodes: 16_384, depth: 128, steps: 2_000_000, bytes: 1 << 20, wait_us: 100_000 };
}

/// `Region::space`.
pub mod space {
    pub const SYSTEM_MEMORY: u8 = 0;
    pub const SYSTEM_IO: u8 = 1;
    pub const PCI_CONFIG: u8 = 2;
    pub const EMBEDDED_CONTROL: u8 = 3;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub space: u8,
    pub base: u64,
    pub len: u64,
    /// The device it is declared under: for PCI configuration space, whose it is.
    pub device: Id,
}

/// The access is not granted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused;

/// The world as AML sees it. `offset + bytes` is inside `region`, which ends inside the address space, and `bytes` is 1, 2, 4 or 8.
/// That is all that is checked before the call: whether the firmware may touch those addresses is for the implementation to say.
pub trait Machine {
    fn read(&mut self, region: &Region, offset: u64, bytes: u8) -> Result<u64, Refused>;
    fn write(&mut self, region: &Region, offset: u64, bytes: u8, value: u64) -> Result<(), Refused>;
    fn notify(&mut self, device: Id, code: u32);
    fn wait(&mut self, us: u64);
    /// 100 ns units, from any start.
    fn timer(&mut self) -> u64;
    /// `_OSI(name)`.
    fn supports(&self, name: &[u8]) -> bool;
}

/// `PNP0C0A` for the integer the firmware stores as `_HID` or `_CID`.
pub fn eisa_name(id: u32) -> [u8; 7] {
    let v = id.swap_bytes();
    let letter = |shift: u32| b'@' + (v >> shift & 0x1F) as u8;
    let digit = |shift: u32| b"0123456789ABCDEF"[(v >> shift & 0xF) as usize];
    [letter(26), letter(21), letter(16), digit(12), digit(8), digit(4), digit(0)]
}
