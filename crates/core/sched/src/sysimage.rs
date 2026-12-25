// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Sealed system images, each mapped into every client whose note names it. Published once each, at boot.

use azos_image::elf_bounds::{self, SysImage, SysImageFile, SysImages};
pub use azos_image::elf_bounds::{SysImageFileRefusal, SYSIMAGES};
use azos_mm::sealed::{self, Run};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[derive(Clone, Copy)]
struct Window {
    img: SysImage,
    file: SysImageFile,
    ro: Run,
    rx: Run,
}

static LOADED: azos_sync::SpinLock<[Option<Window>; SYSIMAGES]> = azos_sync::SpinLock::new([None; SYSIMAGES]);
/// Set with the first image. A kernel with none never takes the lock.
static PUBLISHED: AtomicBool = AtomicBool::new(false);
static MAPS: [AtomicUsize; SYSIMAGES] = [const { AtomicUsize::new(0) }; SYSIMAGES];

/// Publish the image boot verified as image `which`. `window` is `[file.base, file.base + file.len)`.
/// Once. `false` if it was already published or the seal ran out of memory.
pub fn publish(which: usize, digest: [u8; 32], file: SysImageFile, window: &[u8]) -> bool {
    let free = LOADED.lock_irqsave().get(which).is_some_and(|w| w.is_none());
    if !cfg!(feature = "sysimage") || !free || window.len() != file.len {
        return false;
    }
    let split = file.text - file.base;
    let (Some(ro), Some(rx)) = (sealed::seal(&window[..split], false), sealed::seal(&window[split..], true)) else {
        return false;
    };
    let img = SysImage { digest, base: file.base as u64, len: file.len as u32 };
    LOADED.lock_irqsave()[which] = Some(Window { img, file, ro, rx });
    PUBLISHED.store(true, Ordering::Release);
    true
}

/// Admit the file of image `which` and publish it. Nothing is published on a refusal.
pub fn admit(which: usize, file: &[u8], digest: &[u8; 32], expected: Option<[u8; 32]>) -> Result<SysImageFile, SysImageFileRefusal> {
    let limits = crate::process::seg_limits();
    let f = elf_bounds::sysimage_file(file, digest, expected, crate::process::EXPECTED_MACHINE, limits)?;
    let at = limits.page_size;
    if !publish(which, *digest, f, &file[at..at + f.len]) {
        return Err(SysImageFileRefusal::Missing);
    }
    Ok(f)
}

fn windows() -> [Option<Window>; SYSIMAGES] {
    if !cfg!(feature = "sysimage") || !PUBLISHED.load(Ordering::Acquire) {
        return [None; SYSIMAGES];
    }
    *LOADED.lock_irqsave()
}

/// Map the first window `pick` takes into `user_pt`, read-only data then text, frames shared.
/// `None` when there is none or a page did not map.
fn map(user_pt: usize, pick: impl Fn(&Window) -> bool) -> Option<()> {
    let (which, w) = windows().into_iter().enumerate().find_map(|(i, w)| w.filter(&pick).map(|w| (i, w)))?;
    sealed::map(w.ro, user_pt, w.file.base)?;
    sealed::map(w.rx, user_pt, w.file.text)?;
    // The first two clients of an image log the window, read back from their own tables.
    if MAPS[which].fetch_add(1, Ordering::Relaxed) < 2 || cfg!(feature = "spawn-log") {
        let at = |va: usize| azos_mm::vmm::translate(user_pt, va).unwrap_or(0);
        azos_records::kprintln!(
            "[SYSIMG] client window {:#x} -> PA {:#x}, text {:#x} -> PA {:#x}, image {}",
            w.file.base, at(w.file.base), w.file.text, at(w.file.text), which,
        );
    }
    Some(())
}

/// Map the window of `img`, the image a client's note named.
pub fn map_into(img: &SysImage, user_pt: usize) -> Option<()> {
    map(user_pt, |w| w.img == *img)
}

/// Map the window that holds the frame at `pa`, for a client whose own pages were kept.
pub fn map_again(pa: usize, user_pt: usize) -> Option<()> {
    let holds = |r: &Run| (r.pa..r.pa + r.pages * azos_arch::PAGE_SIZE).contains(&pa);
    map(user_pt, |w| holds(&w.ro) || holds(&w.rx))
}

pub fn loaded() -> SysImages {
    windows().map(|w| w.map(|w| w.img))
}
