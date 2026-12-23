// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::kprintln;

pub(crate) fn wire_virtio_input_irq() {
    // Bind in task context, before any line is enabled.
    crate::boot::hwbus::bind(&["virtio-input"]);
    crate::boot::hwbus::settle(&[]);
    let n = azos_drv_virtio::virtio::input::device_count();
    for i in 0..n {
        let Some((slot, base, kind)) = azos_drv_virtio::virtio::input::device(i) else { continue };
        let Some(line) = crate::boot_hooks::virtio_mmio_line(slot, base) else {
            kprintln!("[VIRTIO-INPUT] no interrupt line for slot {}: idle", slot);
            continue;
        };
        // The handler must know the line, and the device's stale interrupt be acknowledged, before the controller enables it.
        if !azos_drv_virtio::virtio::input::set_irq_line(i, line) {
            continue;
        }
        if !super::line_handlers::bind(line, line_irq, super::line_handlers::THREADABLE) {
            azos_drv_virtio::virtio::input::irq_line_off(i);
            continue;
        }
        if !super::blk_irq::enable_line(line) {
            super::line_handlers::unbind(line);
            azos_drv_virtio::virtio::input::irq_line_off(i);
            kprintln!("[VIRTIO-INPUT] line {} not routable: idle", line);
            continue;
        }
        kprintln!("[VIRTIO-INPUT] {} events by interrupt on line {} (slot {})",
            kind.name(), line, slot);
        crate::irq_thread::register(line, crate::irq_thread::IrqLineClass::Input);
    }
}

/// A virtio-input device's line: the keys queued as console bytes wake the parked reader.
fn line_irq(line: u32) -> Option<bool> {
    azos_drv_virtio::virtio::input::irq(line).map(|pushed| pushed && crate::console_rx_wake())
}
