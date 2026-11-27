// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Sealed system image mapped into every client whose note names it. Published once, at boot.

use azos_image::elf_bounds::{self, SysImage, SysImageFile};
pub use azos_image::elf_bounds::SysImageFileRefusal;
use azos_mm::sealed::{self, Run};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[derive(Clone, Copy)]
struct Window {
    img: SysImage,
    file: SysImageFile,
    ro: Run,
    rx: Run,
}

static mut LOADED: Option<Window> = None;
static PUBLISHED: AtomicBool = AtomicBool::new(false);
static MAPS: AtomicUsize = AtomicUsize::new(0);

/// Publish the image boot verified. `window` is `[file.base, file.base + file.len)`.
/// Once. `false` if it was already published or the seal ran out of memory.
pub fn publish(digest: [u8; 32], file: SysImageFile, window: &[u8]) -> bool {
    if !cfg!(feature = "sysimage") || PUBLISHED.load(Ordering::Acquire) || window.len() != file.len {
        return false;
    }
    let split = file.text - file.base;
    let (Some(ro), Some(rx)) = (sealed::seal(&window[..split], false), sealed::seal(&window[split..], true)) else {
        return false;
    };
    let img = SysImage { digest, base: file.base as u64, len: file.len as u32 };
    // SAFETY: written once, before the Release store that makes it readable.
    unsafe { *core::ptr::addr_of_mut!(LOADED) = Some(Window { img, file, ro, rx }) };
    PUBLISHED.store(true, Ordering::Release);
    true
}

/// Admit SYSIMG.ELF and publish it. Nothing is published on a refusal.
pub fn admit(file: &[u8], digest: &[u8; 32], expected: Option<[u8; 32]>) -> Result<SysImageFile, SysImageFileRefusal> {
    let limits = crate::process::seg_limits();
    let f = elf_bounds::sysimage_file(file, digest, expected, crate::process::EXPECTED_MACHINE, limits)?;
    let at = limits.page_size;
    if !publish(*digest, f, &file[at..at + f.len]) {
        return Err(SysImageFileRefusal::Missing);
    }
    Ok(f)
}

fn window() -> Option<Window> {
    if !cfg!(feature = "sysimage") || !PUBLISHED.load(Ordering::Acquire) {
        return None;
    }
    // SAFETY: read only after the Release store of `publish`, never written again.
    unsafe { *core::ptr::addr_of!(LOADED) }
}

/// Map the window into `user_pt`, read-only data then text, frames shared.
/// `None` when there is no image or a page did not map.
pub fn map_into(user_pt: usize) -> Option<()> {
    let w = window()?;
    sealed::map(w.ro, user_pt, w.file.base)?;
    sealed::map(w.rx, user_pt, w.file.text)?;
    // The first two clients log the window, read back from their own tables.
    if MAPS.fetch_add(1, Ordering::Relaxed) < 2 || cfg!(feature = "spawn-log") {
        let at = |va: usize| azos_mm::vmm::translate(user_pt, va).unwrap_or(0);
        azos_records::kprintln!(
            "[SYSIMG] client window {:#x} -> PA {:#x}, text {:#x} -> PA {:#x}",
            w.file.base, at(w.file.base), w.file.text, at(w.file.text),
        );
    }
    Some(())
}

pub fn loaded() -> Option<SysImage> {
    window().map(|w| w.img)
}
