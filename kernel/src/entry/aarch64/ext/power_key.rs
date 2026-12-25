// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The power key the device tree puts on a GPIO controller (Kconfig `GPIO_POWER_KEY`). The kernel owns the controller and its line, and only counts presses. What a press means is the power service's to say (`POLICY_STATE_POWER_KEY`).

use core::sync::atomic::{AtomicU32, Ordering};

use azos_drv_bus::hwbus::{Device, ProbeError};
use azos_drv_gpio::pl061::Key;
use azos_drvkit::Window;
use azos_records::kprintln;
use azos_sync::SpinLock;

static KEY: SpinLock<Option<Key<Window>>> = SpinLock::new(None);
/// 0: no key. INTID 0 is a software interrupt, never a controller's.
static LINE: AtomicU32 = AtomicU32::new(0);

/// Take controller `dev` if the power key is on it. One without it stays unbound.
pub(crate) fn attach(dev: &Device, base: usize) -> Result<(), ProbeError> {
    let node = dev.dt_node.filter(|_| dev.irq != 0).ok_or(ProbeError::Failed)?;
    let (pin, active_low) = crate::boot::hwbus::with_fw_tree(|fdt| azos_soc::keys::power_key(fdt, azos_soc::NodeId(node)))
        .flatten()
        .ok_or(ProbeError::Failed)?;
    {
        let mut key = KEY.lock();
        if key.is_some() {
            return Err(ProbeError::Busy);
        }
        *key = Some(Key::arm(crate::boot::registers(base), pin, active_low).ok_or(ProbeError::Failed)?);
    }
    azos_syscall::power::power_key_armed();
    LINE.store(dev.irq, Ordering::Release);
    if !crate::boot::line_handlers::bind(dev.irq, irq, 0) {
        return Err(ProbeError::Failed);
    }
    if crate::boot_hooks::kernel_line_enable(dev.irq).is_none() {
        crate::boot::line_handlers::unbind(dev.irq);
        return Err(ProbeError::Failed);
    }
    kprintln!("[POWER] power key on GPIO pin {} at {:#x}, line {}", pin, dev.base, dev.irq);
    Ok(())
}

/// The key's line. No task waits for it here: the power service reads the count.
fn irq(line: u32) -> Option<bool> {
    if line != LINE.load(Ordering::Acquire) {
        return None;
    }
    if KEY.lock().as_ref().is_some_and(Key::take) {
        azos_syscall::power::power_key_pressed();
    }
    Some(false)
}
