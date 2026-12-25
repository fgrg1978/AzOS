// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! virtio-gpu completions by interrupt (Kconfig `FB_GENERIC`). The handlers never wait for a lock.

use crate::kprintln;
use azos_drv_virtio::virtio::gpu;

/// Take a virtio-mmio device's completions by interrupt. A PCI device's vector is already armed. No device is a no-op.
pub(crate) fn wire_virtio_gpu_irq() {
    let Some(base) = gpu::mmio_window() else { return };
    let Some(line) = super::blk_irq::window_line("[VIRTIO-GPU]", base) else { return };
    // The handler must know the line, and the device's stale interrupt be acknowledged, before the controller enables it.
    if !gpu::set_irq_line(line) {
        return;
    }
    if !super::line_handlers::bind(line, self::line, azos_irq::desc::THREADABLE) {
        gpu::irq_line_off();
        return;
    }
    if !super::blk_irq::enable_line(line) {
        super::line_handlers::unbind(line);
        gpu::irq_line_off();
        kprintln!("[VIRTIO-GPU] line {} not routable: polled", line);
        return;
    }
    kprintln!("[VIRTIO-GPU] completions by interrupt on line {}", line);
    crate::irq_thread::register(line, azos_topology::IrqLineClass::Display);
}

/// `None` when it is not the display's. Otherwise its answers are taken, and whoever watches it is woken when something was
/// shown or lost. `true` when a task was made ready.
pub(crate) fn line(line: u32) -> Option<bool> {
    Some(gpu::irq(line)? && azos_syscall::devices::wake_pump())
}

/// [`line`] of a PCI vector (`token`: what the interrupt controller reports for it).
pub(crate) fn msi(token: u32) -> Option<bool> {
    Some(gpu::msi_irq(token)? && azos_syscall::devices::wake_pump())
}
