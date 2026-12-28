// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The firmware mapping the boot CPU receives and retains across KASLR.
use azos_dtb::Damage;

pub(super) fn failure(tree: Result<azos_dtb::Dtb<'_>, Damage>, supplied: bool) -> Option<Damage> {
    tree.err().filter(|_| supplied)
}

/// # Safety
/// The boot ABI supplies a readable header at a nonzero address. For an FDT
/// the loader maps its declared extent until the kernel retains it.
pub(super) unsafe fn firmware(va: usize, available: usize, img: u64, img_end: u64) -> Result<*mut [u8], Damage> {
    if va == 0 || available < azos_dtb::HEADER || va.checked_add(azos_dtb::HEADER).is_none() {
        return Err(Damage::Short);
    }
    let overlaps = |len| azos_arch_api::kaslr::overlaps(va as u64, len, img, img_end.saturating_sub(img));
    if overlaps(azos_dtb::HEADER as u64) { return Err(Damage::Layout); }
    // SAFETY: the boot loader supplied this header.
    let header = unsafe { core::slice::from_raw_parts(va as *const u8, azos_dtb::HEADER) };
    let len = azos_dtb::extent(header, available)?;
    va.checked_add(len).ok_or(Damage::Size)?;
    if overlaps(len as u64) { return Err(Damage::Layout); }
    Ok(core::ptr::slice_from_raw_parts_mut(va as *mut u8, len))
}

type CheckedFirmware = Result<azos_dtb::DtbMut<'static>, Damage>;
static BEFORE_SLIDE: azos_common::cell::TryCell<Option<(usize, CheckedFirmware)>> =
    azos_common::cell::TryCell::new(None);

pub(super) fn take_prechecked(va: usize) -> Option<CheckedFirmware> {
    let (address, tree) = BEFORE_SLIDE.try_lock()?.take()?;
    Some(if address == va { tree } else { Err(Damage::Layout) })
}

/// # Safety
/// Called once on the boot CPU. The identity mapping retains the exclusive
/// loader-supplied tree through entry into the relocated kernel.
#[cfg(any(test, target_arch = "aarch64", target_arch = "riscv64"))]
pub(crate) unsafe fn kaslr_seed(va: usize, available: usize, img: u64, img_end: u64) -> Option<u64> {
    let mut slot = BEFORE_SLIDE.try_lock()?;
    // SAFETY: the boot CPU owns the writable loader mapping outside the image.
    let mut checked = unsafe {
        firmware(va, available, img, img_end).and_then(|at| azos_dtb::DtbMut::check(&mut *at))
    };
    let seed = checked.as_mut().ok().and_then(|tree| tree.take_kaslr_seed());
    *slot = Some((va, checked));
    seed
}
