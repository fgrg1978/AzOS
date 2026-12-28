// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The device tree of this boot, checked once where its address arrives. Readers take the [`Dtb`] handle and follow no address.

use azos_dtb::Dtb;
use azos_sync::SpinLock;

// Early hooks may borrow the boot mapping only for the duration of a call.
static EARLY: SpinLock<Option<Dtb<'static>>> = SpinLock::new(None);
static TREE: azos_common::cell::SetOnce<Dtb<'static>> = azos_common::cell::SetOnce::new();

pub(super) fn set_early(tree: Option<Dtb<'static>>) {
    *EARLY.lock() = tree;
}

// arch-only: riscv64 and aarch64 ask the tree before the heap is up; x86 boots from ACPI.
#[cfg(any(target_arch = "riscv64", target_arch = "aarch64"))]
pub(crate) fn early<T>(f: impl FnOnce(Dtb<'_>) -> T) -> Option<T> {
    let guard = EARLY.lock();
    Some(f((*guard)?))
}

pub(super) fn publish(tree: Dtb<'static>) {
    TREE.put(tree);
}

pub(crate) fn tree() -> Option<Dtb<'static>> {
    TREE.get()
}

#[cfg(any(feature = "usb-hc", feature = "can-mcp2515", feature = "soc", feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "gpio-power-key"))]
pub(crate) fn with_tree<T>(f: impl FnOnce(&azos_dtb::fdt::Fdt<'static>) -> T) -> Option<T> {
    Some(f(&tree()?.fdt()))
}
