// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The sealed system image this kernel maps into every image whose note names
//! it (`azos_image::elf_bounds::SysImage`): published once, at boot, after its
//! file was read, hashed and matched to the digest the build compiled in.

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

/// Seal and publish the image the boot verified: `window` is its bytes from
/// `file.base` to `file.base + file.len`. Once; `false` when it was already
/// published or memory ran out (no image is published then).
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

/// Admit SYSIMG.ELF (`file`, whose SHA-256 is `digest`) as the image the
/// build sealed (`expected`), and publish it: from then on the loader maps it
/// into every client. Nothing is published on a refusal.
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

/// Map the window into `user_pt`, read-only data then text, every frame
/// shared. `None` when there is no image or a page did not map (the caller
/// tears `user_pt` down).
pub fn map_into(user_pt: usize) -> Option<()> {
    let w = window()?;
    sealed::map(w.ro, user_pt, w.file.base)?;
    sealed::map(w.rx, user_pt, w.file.text)?;
    // The first two clients say where their window landed, read back from
    // their own tables: the same frames for both is the sharing.
    if MAPS.fetch_add(1, Ordering::Relaxed) < 2 || cfg!(feature = "spawn-log") {
        let at = |va: usize| azos_mm::vmm::translate(user_pt, va).unwrap_or(0);
        azos_records::kprintln!(
            "[SYSIMG] client window {:#x} -> PA {:#x}, text {:#x} -> PA {:#x}",
            w.file.base, at(w.file.base), w.file.text, at(w.file.text),
        );
    }
    Some(())
}

/// The image the boot published, `None` before that or when there is none.
pub fn loaded() -> Option<SysImage> {
    window().map(|w| w.img)
}
