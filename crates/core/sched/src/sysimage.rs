// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The sealed system image this kernel maps into every image whose note names
//! it (`azos_image::elf_bounds::SysImage`): published once, at boot, after its
//! file was read, hashed and matched to the digest the build compiled in.

use azos_image::elf_bounds::SysImage;
use core::sync::atomic::{AtomicBool, Ordering};

static mut LOADED: Option<SysImage> = None;
static PUBLISHED: AtomicBool = AtomicBool::new(false);

/// Publish the image the boot verified. Once; a second call is ignored.
pub fn publish(img: SysImage) {
    if PUBLISHED.load(Ordering::Acquire) {
        return;
    }
    // SAFETY: written once, before the Release store that makes it readable.
    unsafe { *core::ptr::addr_of_mut!(LOADED) = Some(img) };
    PUBLISHED.store(true, Ordering::Release);
}

/// The image the boot published, `None` before that or when there is none.
pub fn loaded() -> Option<SysImage> {
    if !PUBLISHED.load(Ordering::Acquire) {
        return None;
    }
    // SAFETY: read only after the Release store of `publish`, never written again.
    unsafe { *core::ptr::addr_of!(LOADED) }
}
