// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The system control interrupt. The kernel owns the line and the fixed event registers: it counts presses of the power button (Kconfig `X86_POWER_KEY`; what a
//! press means is the power service's to say, `POLICY_STATE_POWER_KEY`) and turns off a general-purpose event that fired, for the ACPI service to serve and
//! turn on again. A service that is slow or gone leaves its events off and the button working.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use azos_arch::firmware::platform::{platform, HwPower};
use azos_arch::firmware::power::{self, PowerKey};
use azos_arch::firmware::acpi;
use azos_arch::irq::{apic, ioapic};
use azos_records::{kprintln, kwarn};

use super::acpi_service;

const NONE: u32 = u32::MAX;
static GSI: AtomicU32 = AtomicU32::new(NONE);

/// The fixed events, with the button only where it is wanted.
fn fixed_events() -> Option<PowerKey> {
    let mut fixed = platform().acpi.fadt.as_ref().and_then(power::fixed_events)?;
    fixed.button &= azos_limits::X86_POWER_KEY;
    Some(fixed)
}

/// Boot CPU, with the IOAPIC up.
pub(crate) fn init() {
    if !azos_limits::X86_POWER_KEY && !azos_limits::X86_ACPI_SERVICE {
        return;
    }
    let p = platform();
    let events = acpi_service::events();
    let Some((fadt, fixed)) = p.acpi.fadt.as_ref().zip(fixed_events()).filter(|(_, k)| k.button || events.is_some()) else {
        kprintln!("[POWER] no fixed power button in the ACPI tables");
        return;
    };
    for (first, last) in fixed.ports() {
        azos_arch::ioport::reserve(first, last);
    }
    let (gsi, level, active_low) = acpi::sci_line(p.madt(), fadt.sci_int);
    if !ioapic::route(gsi, apic::id(), level, active_low, true) {
        kwarn!("[POWER] power button: no IOAPIC pin serves the SCI, GSI {}", gsi);
        return;
    }
    if !power::arm_power_key(fadt, &fixed, &mut HwPower) {
        kwarn!("[POWER] power button: the firmware did not hand over the ACPI hardware, it keeps the button");
        return;
    }
    if fixed.button {
        azos_syscall::power::power_key_armed();
    }
    GSI.store(gsi, Ordering::Release);
    if !crate::boot::line_handlers::bind(gsi, irq, 0) {
        return;
    }
    if crate::boot_hooks::kernel_line_enable(gsi).is_none() {
        crate::boot::line_handlers::unbind(gsi);
        return;
    }
    if fixed.button {
        kprintln!("[POWER] power button on GSI {}", gsi);
    }
    if let Some((g, line)) = events {
        acpi_service::events_armed(line);
        kprintln!("[ACPI] {} general-purpose events at port {:#x}, line {} of the service", 8 * g.half, g.first, line);
    }
}

/// The service was told once, for canary `canary=acpi-event-told-once`: it is told no more.
static TOLD: AtomicBool = AtomicBool::new(false);

/// The SCI: `None` when the line is another, else whether a task was woken. The power service reads the count of the button by itself.
fn irq(gsi: u32) -> Option<bool> {
    if gsi != GSI.load(Ordering::Acquire) {
        return None;
    }
    if fixed_events().is_some_and(|k| power::take_power_key(&k, &mut HwPower)) {
        azos_syscall::power::power_key_pressed();
    }
    let fired = acpi_service::armed().filter(|(g, _)| g.take(&mut HwPower));
    if let Some((_, line)) = fired.filter(|_| !(canary!("acpi-event-told-once") && TOLD.swap(true, Ordering::Relaxed))) {
        azos_ipc::irq_dispatch(line);
    }
    Some(fired.is_some())
}
