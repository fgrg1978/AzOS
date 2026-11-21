// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The memory-mapped cache controllers the partition plan programs, from the
//! device tree: riscv64 CBQRI capacity controllers (`riscv,cbqri-capacity`,
//! Kconfig `RV_CBQRI`), aarch64 MPAM MSCs (`arm,mpam-msc`, Kconfig
//! `A64_MPAM`). x86_64's controller is MSRs (`azos_arch::ext::qos`), found
//! by CPUID. Before the topology's admission, which publishes the plan.

#[cfg(any(target_arch = "riscv64", target_arch = "aarch64"))]
use crate::kprintln;

/// Record every available controller node of this ISA, its window mapped.
pub(crate) fn discover(dtb_ptr: usize) {
    #[cfg(target_arch = "riscv64")]
    {
        use azos_arch::ext::{qos, ssqosid};
        if !azos_arch_api::isa::riscv64::CBQRI.allowed() || !ssqosid::available() {
            if azos_arch_api::isa::riscv64::CBQRI == azos_arch_api::isa::ExtPolicy::Require {
                crate::boot::isa::refuse_text("RV_CBQRI is require and Ssqosid, which tags for it, is not in use");
            }
            return;
        }
        let n = each(dtb_ptr, "riscv,cbqri-capacity", &qos::CONTROLLERS, |base, rcids| {
            // SAFETY: `each` mapped the node's window at `base`.
            let r = unsafe { azos_arch_api::qos::Mapped::new(base) };
            use azos_arch_api::qos::Regs;
            let blocks = qos::ncblks(r.read64(qos::CC_CAPABILITIES));
            let max_id = rcids.map_or(ssqosid::max_partition(), |c| c.saturating_sub(1).min(u16::MAX as u32) as u16);
            (blocks != 0).then_some((blocks, max_id))
        });
        report("CBQRI capacity", n, &qos::CONTROLLERS);
        if azos_arch_api::isa::riscv64::CBQRI == azos_arch_api::isa::ExtPolicy::Require && qos::CONTROLLERS.common().0 == 0 {
            crate::boot::isa::refuse_text("RV_CBQRI is require and the device tree names no usable riscv,cbqri-capacity controller");
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        use azos_arch::ext::qos;
        if !azos_arch_api::isa::aarch64::MPAM.allowed() || qos::max_partition() == 0 {
            return;
        }
        let n = each(dtb_ptr, "arm,mpam-msc", &qos::CONTROLLERS, |base, _| {
            // SAFETY: `each` mapped the node's window at `base`.
            let m = qos::msc_read(&unsafe { azos_arch_api::qos::Mapped::new(base) });
            (m.cpbm_wd != 0).then_some((m.cpbm_wd, m.partid_max))
        });
        report("MPAM MSC", n, &qos::CONTROLLERS);
    }
    #[cfg(target_arch = "x86_64")]
    let _ = dtb_ptr;
}

/// For each available `compat` node: map its `reg` window, ask `read` for
/// `(capacity width, highest id)` (a node that answers `None` partitions no
/// cache and is skipped) and record it in `into`. How many nodes were found.
#[cfg(any(target_arch = "riscv64", target_arch = "aarch64"))]
fn each(
    dtb_ptr: usize,
    compat: &str,
    into: &azos_arch_api::qos::MmioControllers,
    read: impl Fn(usize, Option<u32>) -> Option<(u16, u16)>,
) -> usize {
    let mut found = [(0u64, 0u64, None); azos_arch_api::qos::MAX_CONTROLLERS];
    let mut n = 0;
    let mut extra = 0;
    let _ = super::dt_tree::with_tree(dtb_ptr, |fdt| {
        fdt.walk(|node| {
            if !fdt.is_available(node) || !fdt.is_compatible(node, compat) {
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
            into.invalidate();
            continue;
        }
        match read(base as usize, ids) {
            Some((width, max_id)) => {
                into.add(base as usize, width, max_id);
            }
            None => kprintln!("[QOS] {} at {:#x} partitions no cache: skipped", compat, base),
        }
    }
    for _ in 0..extra {
        into.invalidate();
    }
    n + extra
}

#[cfg(any(target_arch = "riscv64", target_arch = "aarch64"))]
fn report(what: &str, found: usize, c: &azos_arch_api::qos::MmioControllers) {
    if found == 0 {
        return;
    }
    let (w, ids) = c.common();
    if c.dropped() != 0 {
        azos_records::kwarn!("[QOS] {} {} controller(s), {} not recorded (QOS_CONTROLLERS_MAX = {} or an unmappable \
            window): no partition counts as isolated", found, what, c.dropped(), azos_arch_api::qos::MAX_CONTROLLERS);
    } else {
        kprintln!("[QOS] {} {} controller(s): {} capacity bits, ids up to {}", c.len(), what, w, ids);
    }
}
