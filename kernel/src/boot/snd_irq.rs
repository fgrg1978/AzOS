// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! virtio-sound completions by interrupt (Kconfig `DRV_VIRTIO_SND`). The handlers take no lock.

use azos_irq::IrqHost as _;

use super::irq_host::Host;
use crate::kprintln;

/// Hand the driver the scheduler's sleep and wake, and take a virtio-mmio device's completions by interrupt. No device is a no-op. A PCI device's vector is already armed, so only the hooks apply.
pub(crate) fn wire_virtio_snd_irq() {
    use azos_drv_virtio::virtio::snd;
    if snd::caps().is_none() {
        return;
    }
    snd::enable_sleep();
    let Some(base) = snd::mmio_window() else { return };
    use azos_drv_virtio::virtio::{VIRTIO_MMIO_BASE, VIRTIO_MMIO_STRIDE};
    let Some(slot) = base.checked_sub(VIRTIO_MMIO_BASE).map(|off| off / VIRTIO_MMIO_STRIDE) else {
        kprintln!("[VIRTIO-SND] window {:#x} is no virtio-mmio slot: polled", base);
        return;
    };
    let Some(line) = crate::boot_hooks::virtio_mmio_line(slot, base) else {
        kprintln!("[VIRTIO-SND] no interrupt line for slot {}: polled", slot);
        return;
    };
    // The handler must know the line, and the device's stale interrupt be acknowledged, before the controller enables it.
    if !snd::set_irq_line(line) {
        return;
    }
    if !super::line_handlers::bind(line, self::line, super::line_handlers::THREADABLE) {
        snd::irq_line_off();
        return;
    }
    if !super::blk_irq::enable_line(line) {
        super::line_handlers::unbind(line);
        snd::irq_line_off();
        kprintln!("[VIRTIO-SND] line {} not routable: polled", line);
        return;
    }
    kprintln!("[VIRTIO-SND] completions by interrupt on line {} (slot {})", line, slot);
    crate::irq_thread::register(line, crate::irq_thread::IrqLineClass::Sound);
}

/// `None` when it is not the sound device's. Otherwise the device is acknowledged, and the pump is woken when a stream is open. `true` when a task was made ready.
pub(crate) fn line(line: u32) -> Option<bool> {
    let open = azos_drv_virtio::virtio::snd::irq(line)?;
    Some(open && Host::wake_audio_pump())
}

/// A PCI vector (`token`: what the interrupt controller reports for it). `None` when it is not the sound device's.
pub(crate) fn msi(token: u32) -> Option<bool> {
    let open = azos_drv_virtio::virtio::snd::msi_irq(token)?;
    Some(open && Host::wake_audio_pump())
}
