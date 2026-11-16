// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kit as a `.az` module sees it in either ring: the kit traits over the
//! imported functions of [`crate::az::SYMBOLS`], and [`az_note!`], the note
//! every module carries. Nothing here is linked into a kernel or a host.

use crate::az::Grant;
use crate::I2cDev;

extern "C" {
    fn azk_i2c_write(dev: u32, data: *const u8, len: usize) -> bool;
    fn azk_i2c_read(dev: u32, reg: u8, buf: *mut u8, len: usize) -> bool;
    fn azk_now_us() -> u64;
    fn azk_log(msg: *const u8, len: usize);
    fn azk_abort(code: u32) -> !;
}

/// The I2C device of an [`crate::az::grant::I2C`] grant.
#[derive(Clone, Copy)]
pub struct KitI2c(u32);

impl KitI2c {
    /// The device of `g`, when `g` is an I2C grant.
    pub fn of(g: &Grant) -> Option<Self> {
        (g.kind == crate::az::grant::I2C).then_some(KitI2c(g.handle))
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

/// The host's monotonic clock, in microseconds.
#[inline]
pub fn now_us() -> u64 {
    // SAFETY: no argument; the host's clock read.
    unsafe { azk_now_us() }
}

/// One line on the host's log.
#[inline]
pub fn log(msg: &[u8]) {
    // SAFETY: the host reads `len` bytes at `msg`.
    unsafe { azk_log(msg.as_ptr(), msg.len()) }
}

/// End the module (and its host): what a module's panic handler calls.
#[inline]
pub fn abort(code: u32) -> ! {
    // SAFETY: never returns; the host ends.
    unsafe { azk_abort(code) }
}

/// The grants the entry was handed, as a slice.
///
/// # Safety
/// `grants` points to `n` grants that live for the call, as the host's
/// entry call guarantees.
pub unsafe fn grants<'a>(grants: *const Grant, n: usize) -> &'a [Grant] {
    if n == 0 {
        return &[];
    }
    // SAFETY: the caller's contract.
    unsafe { core::slice::from_raw_parts(grants, n) }
}

/// The module's note (`.note.azos.module`, [`crate::az::Note`]): its name,
/// the kit ABI it was built against, the grants it asks for, its class, the
/// placements it allows and its latency figures, e.g.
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
        // The fields are checked in every build, the note emitted in the module's.
        const _: (u32, u8, u8, u32, u32, u32) = ($caps, $class, $places, $budget, $irq, $ops);
        // Only in the module object: a host test build of the same source
        // has no ELF note to carry.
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
