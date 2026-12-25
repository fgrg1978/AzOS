// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_arch::irq::{imsic, imsic_file};

azos_ktest::ktest! {
    fn imsic_file_of_every_online_cpu_is_in_the_dt_group() {
        if !azos_irq::irqchip::is_aia() {
            return azos_ktest::skip!("no AIA");
        }
        let (_, guest_files) = azos_irq::irqchip::imsic_guest_files();
        let stride = (guest_files as u64 + 1) << imsic::IMSIC_MMIO_PAGE_SHIFT;
        for cpu in azos_percpu::online().iter() {
            let Some(f) = imsic_file(cpu as u32) else {
                return Err("an online CPU has no IMSIC supervisor file");
            };
            if !imsic::in_group(f.addr, stride) {
                return Err("an IMSIC supervisor file lies outside the device tree's regions");
            }
        }
        Ok(())
    }
}
