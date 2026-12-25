// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kit surface for a `.az` module in either ring: traits over [`crate::az::SYMBOLS`],
//! and [`az_note!`]. Nothing here is linked into a kernel or a host.

use crate::az::Grant;
use crate::I2cDev;

extern "C" {
    fn azk_i2c_write(dev: u32, data: *const u8, len: usize) -> bool;
    fn azk_i2c_read(dev: u32, reg: u8, buf: *mut u8, len: usize) -> bool;
    fn azk_i2c_row(dev: u32, out: *mut u32) -> bool;
    fn azk_now_us() -> u64;
    fn azk_log(msg: *const u8, len: usize);
    fn azk_abort(code: u32) -> !;
}

/// I2C device behind an [`crate::az::grant::I2C`] grant.
#[derive(Clone, Copy)]
pub struct KitI2c(u32);

impl KitI2c {
    /// `Some` when `g` is an I2C grant.
    pub fn of(g: &Grant) -> Option<Self> {
        (g.kind == crate::az::grant::I2C).then_some(KitI2c(g.handle))
    }

    /// The device's row in the signed topology, as the words of `azos_devif::i2c::Row`. `None` when it has none.
    pub fn row(&self) -> Option<[u32; 3]> {
        let mut w = [0u32; 3];
        // SAFETY: the host writes three words at `w`, a live exclusive array.
        unsafe { azk_i2c_row(self.0, w.as_mut_ptr()) }.then_some(w)
    }
}

impl I2cDev for KitI2c {
    #[inline]
    fn write(&mut self, data: &[u8]) -> bool {
        // SAFETY: the host reads `len` bytes at `data`, a live shared slice.
        unsafe { azk_i2c_write(self.0, data.as_ptr(), data.len()) }
    }
    #[inline]
    fn read(&mut self, reg: u8, buf: &mut [u8]) -> bool {
        // SAFETY: the host writes at most `len` bytes at `buf`, a live
        // exclusive slice.
        unsafe { azk_i2c_read(self.0, reg, buf.as_mut_ptr(), buf.len()) }
    }
}

/// Host monotonic clock, in microseconds.
#[inline]
pub fn now_us() -> u64 {
    // SAFETY: no argument; the host's clock read.
    unsafe { azk_now_us() }
}

/// One line for the host log.
#[inline]
pub fn log(msg: &[u8]) {
    // SAFETY: the host reads `len` bytes at `msg`.
    unsafe { azk_log(msg.as_ptr(), msg.len()) }
}

/// Ends the module and its host. A module panic handler calls this.
#[inline]
pub fn abort(code: u32) -> ! {
    // SAFETY: never returns; the host ends.
    unsafe { azk_abort(code) }
}

/// Grants the entry point was given.
///
/// # Safety
/// `grants` points at `n` grants that live for this call, which is what the host entry ABI promises.
pub unsafe fn grants<'a>(grants: *const Grant, n: usize) -> &'a [Grant] {
    if n == 0 {
        return &[];
    }
    // SAFETY: the caller's contract.
    unsafe { core::slice::from_raw_parts(grants, n) }
}

/// ELF note `.note.azos.module` ([`crate::az::Note`]) for this module, e.g.
///
/// ```ignore
/// az_note!(name: "INA219", caps: az::grant::I2C, class: az::class::NORMAL,
///          placements: az::place::STATIC | az::place::RING3,
///          budget_us: 100_000, irq_hz: 0, ops: 2);
/// ```
#[macro_export]
macro_rules! az_note {
    (name: $name:literal, caps: $caps:expr, class: $class:expr, placements: $places:expr,
     budget_us: $budget:expr, irq_hz: $irq:expr, ops: $ops:expr $(,)?) => {
        const _: () = assert!($name.len() >= 1 && $name.len() <= $crate::az::NAME_MAX);
        // Forces the field types to be checked in host builds too.
        const _: (u32, u8, u8, u32, u32, u32) = ($caps, $class, $places, $budget, $irq, $ops);
        // A host test build of this source has no ELF note to carry.
        #[cfg(target_os = "none")]
        ::core::arch::global_asm!(
            ".pushsection .note.azos.module,\"\",%note",
            ".balign 4",
            ".4byte 5",
            ".4byte {desc}",
            ".4byte {ty}",
            ".asciz \"AzOS\"",
            ".balign 4",
            ".2byte {major}",
            ".2byte {minor}",
            ".4byte {caps}",
            ".byte {class}",
            ".byte {places}",
            ".2byte 0",
            ".4byte {budget}",
            ".4byte {irq}",
            ".4byte {ops}",
            concat!(".ascii \"", $name, "\""),
            ".fill {pad}, 1, 0",
            ".popsection",
            desc = const $crate::az::NOTE_DESC_LEN,
            ty = const $crate::az::NOTE_TYPE,
            major = const $crate::az::ABI_MAJOR,
            minor = const $crate::az::ABI_MINOR,
            caps = const $caps,
            class = const $class,
            places = const $places,
            budget = const $budget,
            irq = const $irq,
            ops = const $ops,
            pad = const $crate::az::NAME_MAX - $name.len(),
        );
    };
}
