// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PS/2 keyboard and mouse by interrupt (Kconfig `DRV_PS2`), x86_64.
//! IRQ1 keyboard and IRQ12 mouse, or the GSIs the MADT overrides name, through the IOAPIC to the boot CPU. The FADT 8042 flag decides whether to probe.

#[cfg(not(target_arch = "x86_64"))]
compile_error!("feature `ps2` (Kconfig DRV_PS2) is x86_64 only: it depends on ARCH_X86_64");

#[cfg(target_arch = "x86_64")]
use crate::kprintln;

/// One boot line and return when firmware reports no 8042 or the controller does not answer.
#[cfg(target_arch = "x86_64")]
pub(crate) fn wire_ps2_irq() {
    let p = azos_arch::firmware::platform::platform();
    match p.acpi.fadt {
        Some(f) if f.has_8042() => {}
        Some(_) => {
            kprintln!("[PS2] the ACPI FADT reports no 8042: skipped");
            return;
        }
        None => {
            kprintln!("[PS2] no ACPI FADT to say there is an 8042: skipped");
            return;
        }
    }
    let (kbd, aux) = match azos_drv_input::ps2::init() {
        Ok(found) => found,
        Err(e) => {
            kprintln!("[PS2] {}: skipped", e.describe());
            return;
        }
    };
    // The controller answered: both ports stay the kernel's. No ring-3 grant may open them (one command to 0x64 pulses the CPU's reset line).
    use azos_drv_input::i8042::{PORT_CMD, PORT_DATA};
    azos_arch::ioport::reserve(PORT_DATA, PORT_DATA);
    azos_arch::ioport::reserve(PORT_CMD, PORT_CMD);
    // The handler must know the lines before the IOAPIC unmasks them, and the controller must not raise one before it is routed.
    let kbd_line = if kbd { p.isa_irq(1) } else { (u32::MAX, false, false) };
    let aux_line = if aux { p.isa_irq(12) } else { (u32::MAX, false, false) };
    azos_drv_input::ps2::set_irq_lines(kbd_line.0, aux_line.0);
    let routed = |name: &str, (gsi, level, active_low): (u32, bool, bool)| -> bool {
        if gsi == u32::MAX {
            return true;
        }
        if !super::line_handlers::bind(gsi, super::line_handlers::ps2_line, azos_irq::desc::THREADABLE) {
            kprintln!("[PS2] {} GSI {} has no handler: idle", name, gsi);
            return false;
        }
        if azos_arch::irq::ioapic::route(gsi, azos_arch::irq::apic::id(), level, active_low, false) {
            azos_irq::user_irq::mark_kernel(gsi);
            kprintln!("[PS2] {} on GSI {} ({}, active-{})", name, gsi,
                      if level { "level" } else { "edge" }, if active_low { "low" } else { "high" });
            crate::irq_thread::register(gsi, azos_topology::IrqLineClass::Input);
        } else {
            kprintln!("[PS2] {} GSI {} not routable: idle", name, gsi);
        }
        true
    };
    let kbd_bound = routed("keyboard", kbd_line);
    let aux_bound = routed("mouse", aux_line);
    // A port whose line has no handler would raise a line nobody serves.
    if !(kbd_bound && aux_bound) {
        azos_drv_input::ps2::set_irq_lines(if kbd_bound { kbd_line.0 } else { u32::MAX }, if aux_bound { aux_line.0 } else { u32::MAX });
        kprintln!("[PS2] interrupts not enabled: a line has no handler");
        return;
    }
    if let Err(e) = azos_drv_input::ps2::enable_irqs() {
        kprintln!("[PS2] interrupts not enabled ({}): idle", e.describe());
    }
}
