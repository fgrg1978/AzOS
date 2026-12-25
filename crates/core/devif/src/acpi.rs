// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The ACPI namespace, evaluated by a ring-3 service. AML is firmware code nobody checked, so the kernel does not run it.
//! The call right alone lists devices and reads the objects of [`read_only`]; with `EXEC` beside it, it evaluates any other object of a device, which may act on it.
//! `FAULT`: the AML is malformed, ran past its step budget, or reached a region the service has no capability for. `NO_RESOURCE`: no such device or object.

use crate::outcome::Out;
use azos_idl::{azos_interface, Reader, Wire, Writer};

/// The interface id (ASCII "ACPI").
pub const ACPI_ID: u32 = 0x4143_5049;

pub const ENDPOINT: &str = "endpoint.acpi";

/// Badge the kernel stamps on a calling grant of [`ENDPOINT`] with `EXEC` beside the call right: it may [`Acpi::eval`].
pub const EVAL_BADGE: u32 = 1;

/// The badge of a calling grant with rights `perms` (`CapPerms` bits). `None` for one that only reads, and for the server's.
pub const fn grant_badge(perms: u8) -> Option<u32> {
    use azos_abi::cap::CapPerms;
    if perms & CapPerms::EXEC.bits() != 0 && perms & CapPerms::READ.bits() == 0 {
        Some(EVAL_BADGE)
    } else {
        None
    }
}

/// Words of data in one [`Piece`].
pub const PIECE_WORDS: usize = 4;
pub const PIECE_BYTES: usize = PIECE_WORDS * 8;
/// Integer arguments of [`Acpi::eval`].
pub const ARGS: usize = 3;

/// Up to eight ASCII characters, the first in the low byte: `_BST`, `PNP0C0A`. `None` for more, for none, or for a character outside 0x21 to 0x7e.
/// A compressed EISA id is spelled out: the service answers `PNP0C0A` for the integer the firmware stores.
pub const fn name(text: &str) -> Option<u64> {
    let b = text.as_bytes();
    if b.is_empty() || b.len() > 8 {
        return None;
    }
    let mut w = 0u64;
    let mut i = 0;
    while i < b.len() {
        if b[i] < 0x21 || b[i] > 0x7e {
            return None;
        }
        w |= (b[i] as u64) << (8 * i);
        i += 1;
    }
    Some(w)
}

/// The objects [`Acpi::read`] evaluates: the ACPI specification defines each as a report, with no argument.
pub const READ_ONLY: [&str; 16] = [
    "_ADR", "_UID", "_STA", "_CRS", "_PRT", "_PRW", "_BIF", "_BIX", "_BST", "_PSR", "_LID", "_TMP", "_CRT", "_HOT", "_PSV", "_CCA",
];

pub fn read_only(object: u64) -> bool {
    READ_ONLY.iter().any(|&n| name(n) == Some(object))
}

/// [`Device::status`] of a device without `_STA`: present, enabled, shown and working.
pub const STATUS_DEFAULT: u32 = 0xf;

/// One device of the namespace.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Device {
    /// From 1, constant until the machine restarts.
    pub index: u32,
    /// `_STA`.
    pub status: u32,
    /// `_HID` as [`name`] spells it. 0 for none, or for one longer than eight characters.
    pub hid: u64,
    /// `_ADR`: for a PCI function, `device << 16 | function`. 0 for none.
    pub adr: u64,
    /// The index of the device it is under. 0 at the top.
    pub parent: u32,
}

impl Wire for Device {
    const WORDS: usize = 5;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        self.index.put(w);
        self.status.put(w);
        self.hid.put(w);
        self.adr.put(w);
        self.parent.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let index = u32::get(r);
        let status = u32::get(r);
        let hid = u64::get(r);
        let adr = u64::get(r);
        let parent = u32::get(r);
        Device { index, status, hid, adr, parent }
    }
}

/// [`Piece::kind`]: past the last piece.
pub const KIND_END: u32 = 0;
/// `w[0]` is the value.
pub const KIND_INTEGER: u32 = 1;
/// `len` bytes in all, packed little-endian, over as many pieces as they need.
pub const KIND_BUFFER: u32 = 2;
/// As a buffer, without the closing zero.
pub const KIND_STRING: u32 = 3;
/// `len` elements follow, each a value of its own.
pub const KIND_PACKAGE: u32 = 4;
/// A reference to a device: `w[0]` is its index, 0 when it names none.
pub const KIND_DEVICE: u32 = 5;

/// One step through a result, depth first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Piece {
    pub kind: u32,
    /// Bytes or elements of the whole value.
    pub len: u32,
    pub w: [u64; PIECE_WORDS],
}

impl Wire for Piece {
    const WORDS: usize = 2 + PIECE_WORDS;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        self.kind.put(w);
        self.len.put(w);
        self.w.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let kind = u32::get(r);
        let len = u32::get(r);
        let w = <[u64; PIECE_WORDS]>::get(r);
        Piece { kind, len, w }
    }
}

/// Results kept at once. A caller whose result is gone asks again.
pub const HELD: usize = 8;

/// A result the service keeps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Held {
    /// What [`Acpi::piece`] takes. Never 0.
    pub result: u32,
    pub pieces: u32,
}

impl Wire for Held {
    const WORDS: usize = 2;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        self.result.put(w);
        self.pieces.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let result = u32::get(r);
        let pieces = u32::get(r);
        Held { result, pieces }
    }
}

/// One `Notify` the firmware sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Notice {
    /// From 1, one more for each.
    pub seq: u32,
    pub device: u32,
    /// The device class gives it its meaning: 0x80 on a power button is a press.
    pub code: u32,
}

impl Wire for Notice {
    const WORDS: usize = 3;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        self.seq.put(w);
        self.device.put(w);
        self.code.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let seq = u32::get(r);
        let device = u32::get(r);
        let code = u32::get(r);
        Notice { seq, device, code }
    }
}

#[azos_interface(id = 0x4143_5049, level = 1)]
pub trait Acpi {
    /// The first device after index `after` whose `_HID` or a `_CID` is `hid`; 0 asks for any. `NO_RESOURCE` past the last.
    #[op = 1]
    #[idempotent]
    #[on_failure(degrade)]
    #[deadline_ns = 10_000_000]
    #[budget_us = 1_000]
    #[effect(safe)]
    fn next(&mut self, after: u32, hid: u64) -> Out<Device>;

    /// Evaluate `object` of `device`, one of [`READ_ONLY`]; `DENIED` for another. The service keeps the last [`HELD`] results of all its callers.
    #[op = 2]
    #[idempotent]
    #[on_failure(degrade)]
    #[deadline_ns = 100_000_000]
    #[budget_us = 10_000]
    #[effect(safe)]
    fn read(&mut self, device: u32, object: u64) -> Out<Held>;

    /// Evaluate `object` of `device` with the first `count` of `args`. Its result is kept as [`Acpi::read`]'s is. Needs [`EVAL_BADGE`].
    #[op = 3]
    #[at_most_once]
    #[on_failure(degrade)]
    #[deadline_ns = 100_000_000]
    #[budget_us = 10_000]
    #[effect(irreversible, physical)]
    fn eval(&mut self, device: u32, object: u64, count: u32, args: [u64; ARGS]) -> Out<Held>;

    /// Piece `at`, from 0, of `result`. `NO_RESOURCE` when later evaluations ended it.
    #[op = 4]
    #[idempotent]
    #[on_failure(degrade)]
    #[deadline_ns = 1_000_000]
    #[budget_us = 50]
    #[effect(safe)]
    fn piece(&self, result: u32, at: u32) -> Out<Piece>;

    /// The oldest notice kept after `seen`. A `seq` past `seen + 1` says some were lost. `NOT_READY` when there is none.
    #[op = 5]
    #[idempotent]
    #[on_failure(degrade)]
    #[deadline_ns = 1_000_000]
    #[budget_us = 50]
    #[effect(safe)]
    fn notice(&self, seen: u32) -> Out<Notice>;
}
