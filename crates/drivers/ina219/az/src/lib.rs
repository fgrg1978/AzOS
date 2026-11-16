// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `INA219.AZ`: the INA219 chip logic as a native driver module.
//!
//! The same source as the kernel's and the linked ring-3 host's
//! (`azos_ina219`), over the kit's module backend: the chip's bus is the I2C
//! grant the host binds at the entry, reached through the kit's imports. The
//! exports are the power-monitor class contract
//! (`azos_devif::powermon::module`). One host thread calls the module at a
//! time (the host's lock), so the state is a plain cell.

#![no_std]

use azos_drvkit::az::{class, grant, place, Grant};
use azos_drvkit::module::{self as kit, KitI2c};
use azos_ina219::{Ina219, INA219_POLL_HZ, POWER_DATA_SIZE};
use core::cell::UnsafeCell;

azos_drvkit::az_note!(
    name: "INA219",
    caps: grant::I2C,
    class: class::NORMAL,
    placements: place::STATIC | place::KERNEL | place::RING3,
    budget_us: 1_000_000 / INA219_POLL_HZ,
    irq_hz: 0,
    ops: 2,
);

/// The chip-logic source this module was built from
/// (`tools/lint/chip_source_check.py` reads it in the object).
#[no_mangle]
pub static AZMOD_SOURCE: [u8; azos_ina219::SOURCE_MARKER.len()] = azos_ina219::SOURCE_MARKER;

struct Chip {
    chip: Ina219,
    bus: Option<KitI2c>,
}

struct Shared(UnsafeCell<Chip>);
// SAFETY: the host calls the module from one thread at a time.
unsafe impl Sync for Shared {}

static CHIP: Shared = Shared(UnsafeCell::new(Chip { chip: Ina219::new(), bus: None }));

fn with<R>(f: impl FnOnce(&mut Chip) -> R) -> R {
    // SAFETY: one caller at a time (the module contract), and no reference
    // outlives the call.
    f(unsafe { &mut *CHIP.0.get() })
}

/// Bind the I2C grant and configure the chip. A chip that does not answer
/// is not a refusal: the host retries through [`azmod_init`].
///
/// # Safety
/// `grants` points to `n` grants (the host's entry call).
#[no_mangle]
pub unsafe extern "C" fn azmod_entry(grants: *const Grant, n: usize) -> i32 {
    // SAFETY: the caller's contract.
    let Some(bus) = unsafe { kit::grants(grants, n) }.iter().find_map(KitI2c::of) else { return -1 };
    with(|c| {
        c.chip = Ina219::new();
        c.bus = Some(bus);
        let mut b = bus;
        c.chip.init(&mut b);
    });
    0
}

#[no_mangle]
pub extern "C" fn azmod_init() -> bool {
    with(|c| match c.bus {
        Some(mut b) => c.chip.init(&mut b),
        None => false,
    })
}

#[no_mangle]
pub extern "C" fn azmod_poll(now_us: u64) {
    with(|c| {
        if let Some(mut b) = c.bus {
            c.chip.poll(&mut b, now_us);
        }
    })
}

/// # Safety
/// `buf` is `len` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn azmod_read(buf: *mut u8, len: usize) -> usize {
    let mut rec = [0u8; POWER_DATA_SIZE];
    let n = with(|c| c.chip.read_power(&mut rec));
    let n = n.min(len);
    // SAFETY: the caller's contract; `n` is at most `len`.
    unsafe { core::ptr::copy_nonoverlapping(rec.as_ptr(), buf, n) };
    n
}

/// # Safety
/// `out` is four writable words.
#[no_mangle]
pub unsafe extern "C" fn azmod_stats(out: *mut u64) {
    let w = with(|c| {
        [c.chip.sample_count() as u64, c.chip.read_failures() as u64, c.chip.is_initialized() as u64, c.chip.charge_ma_us()]
    });
    // SAFETY: the caller's contract.
    unsafe { core::ptr::copy_nonoverlapping(w.as_ptr(), out, 4) };
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    kit::abort(1)
}
