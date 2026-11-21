// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The memory-mapped cache controllers the partition plan programs, from the
//! device tree. Which nodes, and how one is read, is the ISA's
//! (`Cpu::qos_dt_controllers`: riscv64 CBQRI, aarch64 MPAM MSC; x86_64 has
//! MSRs, found by CPUID). Before the topology's admission, which publishes
//! the plan.

use azos_arch::Cpu;
use azos_arch_api::qos::DtSpec;

use crate::kprintln;

/// Record every available controller node of this ISA, its window mapped.
pub(crate) fn discover(dtb_ptr: usize) {
    let Some(d) = azos_arch::ARCH.qos_dt_controllers() else { return };
    if !d.tags {
        if d.require {
            crate::boot::isa::refuse_text("the cache-controller choice is require and the hart cannot tag for it");
        }
        return;
    }
    let found = each(dtb_ptr, &d);
    let (w, ids) = d.into.common();
    if d.into.dropped() != 0 {
        azos_records::kwarn!("[QOS] {} {} node(s), {} not recorded (QOS_CONTROLLERS_MAX = {} or an unmappable window): \
            no partition counts as isolated", found, d.compat, d.into.dropped(), azos_arch_api::qos::MAX_CONTROLLERS);
    } else if found != 0 {
        kprintln!("[QOS] {} {} controller(s): {} capacity bits, ids up to {}", d.into.len(), d.compat, w, ids);
    }
    if d.require && w == 0 {
        crate::boot::isa::refuse_text("the cache-controller choice is require and the device tree names no usable one");
    }
}

/// A build with no device-tree reader (`azos_soc`, features `soc`, `usb-hc`,
/// `can-mcp2515`) looks for no controller, and says so: every partition is
/// then recorded not isolated.
#[cfg(not(any(feature = "usb-hc", feature = "can-mcp2515", feature = "soc")))]
fn each(_dtb_ptr: usize, d: &DtSpec) -> usize {
    azos_records::kwarn!("[QOS] {} controllers not looked for: this build has no device-tree reader", d.compat);
    0
}

/// Map and record each available node of `d`; how many were found.
#[cfg(any(feature = "usb-hc", feature = "can-mcp2515", feature = "soc"))]
fn each(dtb_ptr: usize, d: &DtSpec) -> usize {
    let mut found = [(0u64, 0u64, None); azos_arch_api::qos::MAX_CONTROLLERS];
    let (mut n, mut extra) = (0, 0);
    let _ = super::dt_tree::with_tree(dtb_ptr, |fdt| {
        fdt.walk(|node| {
            if !fdt.is_available(node) || !fdt.is_compatible(node, d.compat) {
                return;
            }
            let Some((base, size)) = fdt.reg(node) else { return };
            if n < found.len() {
                found[n] = (base, size, fdt.u32_prop(node, "riscv,cbqri-rcid"));
                n += 1;
            } else {
                extra += 1;
            }
        });
    });
    for &(base, size, ids) in &found[..n] {
        if !super::map_mmio_region(base as usize, size as usize) {
            d.into.invalidate();
            continue;
        }
        match (d.read)(base as usize, ids) {
            Some((width, max_id)) => {
                d.into.add(base as usize, width, max_id);
            }
            None => kprintln!("[QOS] {} at {:#x} partitions no cache: skipped", d.compat, base),
        }
    }
    for _ in 0..extra {
        d.into.invalidate();
    }
    n + extra
}
