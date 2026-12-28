// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The per-boot ASLR key and the draw of each spawn: `HMAC-SHA256(key, "azos-aslr-1" || spawn)`, first 8 bytes.
//! The key is drawn from the kernel generator once it is seeded and never leaves this module; the sealed record
//! of a spawn holds its displacement, not the key.

use core::sync::atomic::{AtomicU64, Ordering};

use azos_decision::{Rule, Verdict};
use azos_image::elf_bounds::{self, ElfHeader, ImageParams, SysImageFile};
use azos_sync::spinlock::SpinLock;

use crate::aslr::{area_places, area_slide, place, place_image, place_stack, ImagePlace, Placement, StackPlace, BLOCK};
use crate::process::{ASLR_MMAP_SPAN, ASLR_STACK_SPAN, USER_MMAP_CEILING, USER_STACK_TOP};

/// Bytes of one displacement step: Kconfig `USER_ASLR`'s page (the kernel page size) or 2 MiB; 0 when off.
pub(crate) const STEP_BYTES: usize = if azos_limits::USER_ASLR_2MIB {
    0x20_0000
} else if azos_limits::USER_ASLR_PAGE {
    azos_arch::PAGE_SIZE
} else {
    0
};

static KEY: SpinLock<Option<[u8; 32]>> = SpinLock::new(None);
static SPAWNS: AtomicU64 = AtomicU64::new(0);
static VDSO_SPAWNS: AtomicU64 = AtomicU64::new(0);
static AREA_SPAWNS: AtomicU64 = AtomicU64::new(0);
static UNSEEDED: AtomicU64 = AtomicU64::new(0);

/// Why a record is not a displacement (`n[1]` of a denied record).
const UNSEEDED_REASON: u64 = 1;
/// Why a vDSO, a stack or a system image stayed at its fixed place with a seed: no free slot, or every place drawn was occupied.
const NO_SLOT_REASON: u64 = 2;

fn word(label: &[u8], spawn: u64) -> Option<u64> {
    if cfg!(feature = "aslr-no-seed-smoke") {
        return None;
    }
    let mut key = *KEY.lock();
    if key.is_none() {
        let mut fresh = [0u8; 32];
        if azos_crypto::rng::fill(&mut fresh) {
            key = Some(*KEY.lock().get_or_insert(fresh));
        }
        azos_crypto::ct::secure_zero(&mut fresh);
    }
    let mut k = key?;
    let tag = azos_crypto::hkdf::hmac_sha256(&k, &[label, &spawn.to_le_bytes()]);
    azos_crypto::ct::secure_zero(&mut k);
    Some(u64::from_le_bytes([tag[0], tag[1], tag[2], tag[3], tag[4], tag[5], tag[6], tag[7]]))
}

/// The displacement of the native image `elf` for this spawn, recorded as `Rule::AslrSpawn`: Admit with the
/// displacement, the number of places and the spawn count; Deny with 0 and the reason when the boot has no seed.
pub(crate) fn delta_for(elf: &[u8], hdr: ElfHeader, params: &ImageParams) -> usize {
    if STEP_BYTES == 0 {
        return 0;
    }
    let top = crate::process::IMAGE_TOP;
    let above = params.limits.low_max + BLOCK;
    let start = azos_mm::vmm::device_free_tail(above, top);
    let shape = elf_bounds::aslr_steps_above(elf, hdr, params, STEP_BYTES, (start, top));
    let spawn = if shape.is_some() { SPAWNS.fetch_add(1, Ordering::Relaxed) } else { 0 };
    let draw = if shape.is_some() { word(b"azos-aslr-1", spawn) } else { None };
    match place(shape, spawn, draw) {
        Placement::Stays => 0,
        Placement::Moved { delta, count, spawn } => {
            azos_decision::record(Rule::AslrSpawn, Verdict::Admit, spawn as u32, [delta as u64, count as u64, spawn]);
            delta
        }
        Placement::Unseeded { spawn } => {
            if UNSEEDED.fetch_add(1, Ordering::Relaxed) == 0 {
                azos_records::kwarn!("[ASLR] no entropy seed: images run at their linked address until the pool is seeded");
            }
            azos_decision::record(Rule::AslrSpawn, Verdict::Deny, spawn as u32, [0, UNSEEDED_REASON, spawn]);
            0
        }
    }
}

/// Runtime canary `sysimage-place-fixed`: the draw of a system image's place is the same word at every boot.
pub static CANARY_SYSIMAGE_PLACE_FIXED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The draw of this boot for the window of system image `which`, for every client the same (`"azos-sysimage-1" || which`).
pub(crate) fn draw_image_place(which: usize, file: &SysImageFile) -> ImagePlace {
    let fixed = CANARY_SYSIMAGE_PLACE_FIXED.load(Ordering::Relaxed);
    place_image(file, crate::process::seg_limits(), STEP_BYTES, || {
        word(b"azos-sysimage-1", which as u64).map(|w| if fixed { u64::MAX } else { w })
    })
}

/// Record where image `which` is, once it is there (`Rule::SysimagePlace`): Admit with the place, the number of places and the
/// image. Deny with the reason when none was drawn: `at` is then its linked address, or `None` if it was refused for it.
pub(crate) fn record_image_place(which: usize, drawn: ImagePlace, at: Option<usize>) {
    let (verdict, n) = match drawn {
        ImagePlace::Linked => return,
        ImagePlace::Moved { count, .. } => (Verdict::Admit, count as u64),
        ImagePlace::Unseeded => (Verdict::Deny, UNSEEDED_REASON),
        ImagePlace::NoRoom => (Verdict::Deny, NO_SLOT_REASON),
    };
    if verdict == Verdict::Deny && at.is_some() {
        azos_records::kwarn!("[ASLR] system image {} stays at its linked address (reason {})", which, n);
    }
    azos_decision::record(Rule::SysimagePlace, verdict, which as u32, [at.unwrap_or(0) as u64, n, which as u64]);
}

/// Where a native image's stack ends and its mmap area starts.
#[derive(Clone, Copy)]
pub(crate) struct Areas {
    pub stack_top: usize,
    /// The first mmap cursor (`Task::user_mmap_low`); 0 is the area's ceiling.
    pub mmap_low: u64,
}

impl Areas {
    pub const FIXED: Self = Self { stack_top: USER_STACK_TOP, mmap_low: 0 };
}

/// Bytes the mmap area keeps in its first block: the mappings that still fit the page table an unmoved area took.
const MMAP_ROOM: usize = BLOCK / 2;

/// Bytes a stack may take below its top: its own and those of the largest startup block, whose argument words are at
/// most as many bytes again as its text.
const fn stack_room(stack: usize) -> usize {
    stack + (2 * azos_limits::SPAWN_ARGS_MAX + azos_arch::PAGE_SIZE).next_multiple_of(azos_arch::PAGE_SIZE)
}

// At least 9 bits each in steps of a page, 6 in steps of 2 MiB or where a default stack and its block pass 1 MiB.
const _: () = if STEP_BYTES != 0 {
    let least = if STEP_BYTES >= BLOCK { 1 << 6 } else { 1 << 9 };
    let room = stack_room(azos_limits::USER_STACK_SIZE_BYTES);
    let stack = area_places(ASLR_STACK_SPAN, room, STEP_BYTES).0;
    assert!(stack >= if room > BLOCK / 2 { 1 << 6 } else { least }, "USER_ASLR: too few places for the stack");
    assert!(area_places(ASLR_MMAP_SPAN, MMAP_ROOM, STEP_BYTES).0 >= least, "USER_ASLR: too few places for the mmap area");
};

/// The stack top and the mmap base of this native image, drawn apart from each other and from the image
/// (`"azos-stack-1"`, `"azos-mmap-1" || count`), and recorded as `Rule::AslrAreas`: Admit with both and the count;
/// Deny with 0, the reason and the count when both stay fixed: no seed, or a device window in each place drawn for the stack.
pub(crate) fn areas_for(stack: usize) -> Areas {
    if STEP_BYTES == 0 {
        return Areas::FIXED;
    }
    let n = AREA_SPAWNS.fetch_add(1, Ordering::Relaxed);
    let room = stack_room(stack);
    // The try is in the top byte of the count, which no boot reaches.
    let stack_place = place_stack(
        |t| Some(area_slide(word(b"azos-stack-1", n | u64::from(t) << 56)?, ASLR_STACK_SPAN, room, STEP_BYTES)),
        |slide| azos_mm::vmm::device_window_in(USER_STACK_TOP - slide - room, USER_STACK_TOP - slide),
    );
    let (stack_top, m) = match (stack_place, word(b"azos-mmap-1", n)) {
        (StackPlace::Below(slide), Some(m)) => (USER_STACK_TOP - slide, m),
        (place, _) => {
            let why = if place == StackPlace::Windows { NO_SLOT_REASON } else { UNSEEDED_REASON };
            azos_decision::record(Rule::AslrAreas, Verdict::Deny, n as u32, [0, why, n]);
            return Areas::FIXED;
        }
    };
    let mmap_low = (USER_MMAP_CEILING - area_slide(m, ASLR_MMAP_SPAN, MMAP_ROOM, STEP_BYTES)) as u64;
    azos_decision::record(Rule::AslrAreas, Verdict::Admit, n as u32, [stack_top as u64, mmap_low, n]);
    Areas { stack_top, mmap_low }
}

/// Where a native image's vDSO goes in the new address space under `root`,
/// drawn apart from the image's displacement (`"azos-vdso-1" || count`), and
/// recorded as `Rule::VdsoPlace`: Admit with the base, the free slots and the
/// count; Deny with the fixed base and the reason (1 no seed, 2 no slot).
/// With `USER_ASLR` off the fixed base, unrecorded.
pub(crate) fn vdso_base_for(root: usize) -> usize {
    use azos_abi::vdso::{VDSO_CODE_OFFSET, VDSO_USER_BASE};
    if STEP_BYTES == 0 {
        return VDSO_USER_BASE;
    }
    let n = VDSO_SPAWNS.fetch_add(1, Ordering::Relaxed);
    let Some(w) = word(b"azos-vdso-1", n) else {
        azos_decision::record(Rule::VdsoPlace, Verdict::Deny, n as u32, [VDSO_USER_BASE as u64, UNSEEDED_REASON, n]);
        return VDSO_USER_BASE;
    };
    let span = VDSO_CODE_OFFSET + azos_arch::PAGE_SIZE;
    match azos_mm::vdso::place_moved(w, &mut |b| azos_mm::vmm::user_range_vacant(root, b, b + span)) {
        (Some(base), free) => {
            azos_decision::record(Rule::VdsoPlace, Verdict::Admit, n as u32, [base as u64, free as u64, n]);
            base
        }
        (None, _) => {
            azos_decision::record(Rule::VdsoPlace, Verdict::Deny, n as u32, [VDSO_USER_BASE as u64, NO_SLOT_REASON, n]);
            VDSO_USER_BASE
        }
    }
}

/// Spawns that could have moved and ran at their linked address because the boot had no seed.
pub fn unseeded_spawns() -> u64 {
    UNSEEDED.load(Ordering::Relaxed)
}
