// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where a native image, its stack and its mmap area are placed at spawn (Kconfig `USER_ASLR`): the decision, apart
//! from the key that feeds it.

use azos_image::elf_bounds::{image_place, pick_delta, Places, SegLimits, SysImageFile};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Placement {
    /// ASLR is off or the image cannot move: linked address, nothing to record.
    Stays,
    /// Moved by `delta`, one of `count` places, the `spawn`th of this boot.
    Moved { delta: usize, count: usize, spawn: u64 },
    /// The image could move but the boot has no seed: it runs at its linked address, and says so.
    Unseeded { spawn: u64 },
}

/// `shape` is [`azos_image::elf_bounds::aslr_steps`] of the image, `word` the keyed draw for this spawn (`None`
/// without a seed). Never a draw from a weak source: no seed is no displacement.
pub(crate) fn place(shape: Option<Places>, spawn: u64, word: Option<u64>) -> Placement {
    let Some(places) = shape else { return Placement::Stays };
    match word {
        Some(w) => Placement::Moved { delta: places.pick(w), count: places.count, spawn },
        None => Placement::Unseeded { spawn },
    }
}

/// Where a system image goes for a whole boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ImagePlace {
    /// ASLR is off: linked address, nothing to record.
    Linked,
    Moved { at: usize, count: usize },
    Unseeded,
    NoRoom,
}

/// `step` is the policy's, 0 when off. `word` is the keyed draw of this boot for the image (`None` without a seed).
pub(crate) fn place_image(file: &SysImageFile, limits: SegLimits, step: usize, word: impl FnOnce() -> Option<u64>) -> ImagePlace {
    if step == 0 {
        return ImagePlace::Linked;
    }
    let Some(word) = word() else { return ImagePlace::Unseeded };
    match image_place(file, limits, step, word) {
        (_, 0) => ImagePlace::NoRoom,
        (at, count) => ImagePlace::Moved { at, count },
    }
}

impl ImagePlace {
    /// The address of an image linked at `linked`. An image nothing was drawn for stays there, or with `require` has none.
    pub(crate) fn address(self, linked: usize, require: bool) -> Option<usize> {
        match self {
            ImagePlace::Linked => Some(linked),
            ImagePlace::Moved { at, .. } => Some(at),
            ImagePlace::Unseeded | ImagePlace::NoRoom => (!require).then_some(linked),
        }
    }
}

/// Bytes of the block an area's page tables are counted in: a 2 MiB table block at the smallest page.
pub(crate) const BLOCK: usize = 0x20_0000;

/// The places a stack or mmap area has, and how many of them each [`BLOCK`] holds. `span` is the room the area moves in,
/// `step` the policy's step. A moved area keeps `room` bytes below its top in one block, so moving it takes no page
/// table that standing still did not.
pub(crate) const fn area_places(span: usize, room: usize, step: usize) -> (usize, usize) {
    let inner = if step >= BLOCK || room >= BLOCK { 1 } else { (BLOCK - room) / step + 1 };
    (span / BLOCK * inner, inner)
}

/// Where a stack goes: this far below its fixed top, or there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StackPlace {
    Below(usize),
    Unseeded,
    /// A device window lies in every place drawn.
    Windows,
}

/// Draws a device window refused before the stack stays at its fixed top.
pub(crate) const STACK_TRIES: u32 = 4;

/// `draw` is the keyed slide of a try (`None` without a seed), `window` whether a device window lies in that place.
pub(crate) fn place_stack(mut draw: impl FnMut(u32) -> Option<usize>, mut window: impl FnMut(usize) -> bool) -> StackPlace {
    for t in 0..STACK_TRIES {
        match draw(t) {
            None => return StackPlace::Unseeded,
            Some(slide) if !window(slide) => return StackPlace::Below(slide),
            Some(_) => {}
        }
    }
    StackPlace::Windows
}

/// How far below its fixed top the area starts, for `word`: under `span`, and at most `span - room` for a `room` of a
/// block or less.
pub(crate) fn area_slide(word: u64, span: usize, room: usize, step: usize) -> usize {
    let (places, inner) = area_places(span, room, step);
    let k = pick_delta(word, 1, places);
    k / inner * BLOCK + k % inner * step
}
