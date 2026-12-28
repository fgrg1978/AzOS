// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#![no_std]

use azos_drvkit::az::{class, grant, place, Grant};
use azos_drvkit::module::{self as kit, KitI2c};
use azos_ina219::{Calibration, Ina219, Row, INA219_POLL_HZ, POWER_DATA_SIZE};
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

#[no_mangle]
pub static AZMOD_SOURCE: [u8; azos_ina219::SOURCE_MARKER.len()] = azos_ina219::SOURCE_MARKER;

struct Chip {
    chip: Ina219,
    bus: KitI2c,
}

/// `None` until the entry call.
struct Shared(UnsafeCell<Option<Chip>>);
// SAFETY: the host calls the module from one thread at a time.
unsafe impl Sync for Shared {}

static CHIP: Shared = Shared(UnsafeCell::new(None));

fn slot<R>(f: impl FnOnce(&mut Option<Chip>) -> R) -> R {
    // SAFETY: one caller at a time (the module contract), and `f` cannot keep the reference.
    f(unsafe { &mut *CHIP.0.get() })
}

fn with<R: Default>(f: impl FnOnce(&mut Chip) -> R) -> R {
    slot(|c| c.as_mut().map(f)).unwrap_or_default()
}

/// Bind the I2C grant and configure the chip for the shunt its row names; without one the module refuses to start. A chip that
/// does not answer is not a refusal: the host retries through [`azmod_init`].
///
/// # Safety
/// `grants` points to `n` grants (the host's entry call).
#[no_mangle]
pub unsafe extern "C" fn azmod_entry(grants: *const Grant, n: usize) -> i32 {
    // SAFETY: the caller's contract.
    let Some(bus) = unsafe { kit::grants(grants, n) }.iter().find_map(KitI2c::of) else { return -1 };
    let Some(cal) = bus.row().and_then(|w| Calibration::of_row(&Row::from_words(w))) else { return -2 };
    let mut c = Chip { chip: Ina219::new(cal), bus };
    c.chip.init(&mut c.bus);
    slot(|s| *s = Some(c));
    0
}

#[no_mangle]
pub extern "C" fn azmod_init() -> bool {
    with(|c| c.chip.init(&mut c.bus))
}

#[no_mangle]
pub extern "C" fn azmod_poll(now_us: u64) {
    with(|c| c.chip.poll(&mut c.bus, now_us))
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
        [c.chip.sample_count() as u64, c.chip.read_failures() as u64, c.chip.is_initialized() as u64, c.chip.charge_ma_us() as u64]
    });
    // SAFETY: the caller's contract.
    unsafe { core::ptr::copy_nonoverlapping(w.as_ptr(), out, 4) };
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    kit::abort(1)
}
