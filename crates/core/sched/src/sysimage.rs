// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Sealed system images, each mapped into every client whose note names it. Published once each, at boot, at a place drawn for
//! this boot (`aslr_draw::draw_image_place`): the same for every client, so the frames stay shared.

use azos_arch_api::Mmu;
use azos_image::elf_bounds::{self, PlacedImage, SysImage, SysImageFile, SysImages};
pub use azos_image::elf_bounds::{SysImageFileRefusal, SYSIMAGES};
use azos_mm::sealed::{self, Run};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[derive(Clone, Copy)]
struct Window {
    placed: PlacedImage,
    /// Where its text starts, right after its read-only data.
    text: usize,
    ro: Run,
    rx: Run,
    /// Its text is held to its landing pads, as a program's own is.
    guarded: bool,
}

static LOADED: azos_sync::SpinLock<[Option<Window>; SYSIMAGES]> = azos_sync::SpinLock::new([None; SYSIMAGES]);
/// Set with the first image. A kernel with none never takes the lock.
static PUBLISHED: AtomicBool = AtomicBool::new(false);
static MAPS: [AtomicUsize; SYSIMAGES] = [const { AtomicUsize::new(0) }; SYSIMAGES];
static SEALS: [AtomicUsize; SYSIMAGES] = [const { AtomicUsize::new(0) }; SYSIMAGES];
/// Runtime canary `sysimage-calls-writable`: a client keeps the pages its image calls it through as the loader filled them.
pub static CANARY_CALLS_WRITABLE: AtomicBool = AtomicBool::new(false);

/// Temporary frames for the image file read at boot.
pub fn file_buffer(size: usize) -> Result<azos_mm::pmm::NewFrames, SysImageFileRefusal> {
    azos_mm::pmm::NewFrames::zeroed(size.div_ceil(azos_arch::PAGE_SIZE)).map_err(|_| SysImageFileRefusal::NoMemory)
}

/// Publish the image boot verified as image `which` and say where. Its addresses are moved in the new frames before they are
/// mapped anywhere: once sealed, no mapping of them is writable and nothing writes them again.
/// Once. Refused: no place was drawn and the build requires one, it was already published, or the seal ran out of memory.
fn publish(which: usize, digest: [u8; 32], at: &SysImageFile, file: &[u8]) -> Result<usize, SysImageFileRefusal> {
    let free = LOADED.lock_irqsave().get(which).is_some_and(|w| w.is_none());
    if !cfg!(feature = "sysimage") || !free {
        return Err(SysImageFileRefusal::Missing);
    }
    let split = at.text - at.base;
    let drawn = crate::aslr_draw::draw_image_place(which, at);
    let Some(place) = drawn.address(at.base, azos_limits::SYSIMAGE_PLACE_REQUIRE) else {
        crate::aslr_draw::record_image_place(which, drawn, None);
        return Err(SysImageFileRefusal::Place);
    };
    // Both parts are written, and both have room among the sealed runs, before the kernel keeps either: a refused image keeps no frame.
    let text = file.get(at.window + split..at.window + at.len).filter(|s| !s.is_empty()).ok_or(SysImageFileRefusal::Layout)?;
    if split == 0 { return Err(SysImageFileRefusal::Layout); }
    let mut refusal = SysImageFileRefusal::NoMemory;
    let ro = sealed::draft(split / azos_arch::PAGE_SIZE, false, |run| {
        match elf_bounds::sysimage_rodata(file, at, place.wrapping_sub(at.base), run) {
            Ok(_) => true,
            Err(e) => { refusal = e; false }
        }
    });
    let rx = sealed::draft(text.len().div_ceil(azos_arch::PAGE_SIZE), true, |run| {
        run[..text.len()].copy_from_slice(text);
        true
    });
    let runs = ro.zip(rx).and_then(|(ro, rx)| sealed::seal_all([ro, rx]));
    let Some([ro, rx]) = runs else { return Err(refusal) };
    let guarded = at.pads && azos_arch::ARCH.guards_user_text() && !cfg!(feature = "user-bti-unguarded-canary");
    let image = SysImage { digest, base: at.base as u64, len: at.len as u32, data: (at.span - at.len) as u32 };
    LOADED.lock_irqsave()[which] = Some(Window { placed: PlacedImage { image, at: place }, text: place + split, ro, rx, guarded });
    PUBLISHED.store(true, Ordering::Release);
    crate::aslr_draw::record_image_place(which, drawn, Some(place));
    Ok(place)
}

/// Admit the file of image `which` and publish it. Its length in memory and its place. Nothing is published on a refusal.
pub fn admit(which: usize, file: &[u8], digest: &[u8; 32], expected: Option<[u8; 32]>) -> Result<(usize, usize), SysImageFileRefusal> {
    let limits = crate::process::seg_limits();
    let at = elf_bounds::sysimage_file(file, digest, expected, crate::process::EXPECTED_MACHINE, limits)?;
    let place = publish(which, *digest, &at, file)?;
    Ok((at.len, place))
}

fn windows() -> [Option<Window>; SYSIMAGES] {
    if !cfg!(feature = "sysimage") || !PUBLISHED.load(Ordering::Acquire) {
        return [None; SYSIMAGES];
    }
    *LOADED.lock_irqsave()
}

/// Map the first window `pick` takes into `user_pt`, read-only data then text, frames shared, for a program that was moved by
/// `own`. `None` when there is none or a page did not map.
fn map(user_pt: usize, own: usize, pick: impl Fn(&Window) -> bool) -> Option<()> {
    let (which, w) = windows().into_iter().enumerate().find_map(|(i, w)| w.filter(&pick).map(|w| (i, w)))?;
    let (data, text) = (w.placed.at, w.text);
    sealed::map(w.ro, user_pt, data)?;
    sealed::map_with(w.rx, user_pt, text, w.guarded)?;
    // The first two clients of an image log the window, read back from their own tables, where the boot also prints the kernel's
    // place: the image's holds for every program until the next boot.
    if azos_limits::KASLR_PRINT_SLIDE && (MAPS[which].fetch_add(1, Ordering::Relaxed) < 2 || cfg!(feature = "spawn-log")) {
        let at = |va: usize| azos_mm::vmm::translate(user_pt, va).unwrap_or(0);
        let guarded = azos_mm::vmm::running_leaf(user_pt, text).is_some_and(|leaf| azos_arch::ARCH.pte_perms(leaf).guarded);
        azos_records::kprintln!(
            "[SYSIMG] client window {:#x} -> PA {:#x}, text {:#x} -> PA {:#x}{}, image {}",
            data, at(data), text, at(text), if guarded { ", guarded" } else { "" }, which,
        );
        azos_records::kprintln!("[SYSIMG] client program moved {:#x}, image {}", own, which);
    }
    Some(())
}

/// Map the window of `img`, the image the note of a client moved by `own` named.
pub fn map_into(img: &PlacedImage, user_pt: usize, own: usize) -> Option<()> {
    map(user_pt, own, |w| w.placed == *img)
}

/// Map the window that holds the frame at `pa`, for a client whose own pages were kept, which only happens unmoved.
pub fn map_again(pa: usize, user_pt: usize) -> Option<()> {
    let holds = |r: &Run| (r.pa..r.pa + r.pages * azos_arch::PAGE_SIZE).contains(&pa);
    map(user_pt, 0, |w| holds(&w.ro) || holds(&w.rx))
}

/// The first two clients of an image log whether the pages `calls` it calls them through are read-only, read back from their own
/// tables once the loader is done with them.
pub(crate) fn log_calls(user_pt: usize, calls: (usize, usize)) {
    if calls.0 == calls.1 || !azos_limits::KASLR_PRINT_SLIDE {
        return;
    }
    let behind = |w: &Window| w.placed.at + w.placed.image.len as usize == calls.0;
    let Some(which) = windows().iter().position(|w| w.as_ref().is_some_and(behind)) else { return };
    if SEALS[which].fetch_add(1, Ordering::Relaxed) >= 2 && !cfg!(feature = "spawn-log") {
        return;
    }
    let read_only = |va| azos_mm::vmm::running_leaf(user_pt, va).is_some_and(|leaf| !azos_arch::ARCH.pte_perms(leaf).write);
    let sealed = (calls.0..calls.1).step_by(azos_arch::PAGE_SIZE).all(read_only);
    azos_records::kprintln!("[SYSIMG] client calls {:#x} {}, image {}", calls.0, if sealed { "sealed" } else { "WRITABLE" }, which);
}

pub fn loaded() -> SysImages {
    windows().map(|w| w.map(|w| w.placed))
}
