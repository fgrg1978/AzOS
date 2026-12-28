// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_arch::PAGE_SIZE;
use azos_arch_api::PagePerms;
use azos_image::elf_bounds;
use azos_mm::{pmm, uaccess, vmm};
use azos_mm::image_frames::{ImagePages, KeptImage, SealedPages};

use super::{asid, scheduler, start_seed, sysimage, Areas, LoadError, STACK_LATE, USER_STACK_TOP};

/// New address space and register values prepared by the loader.
pub struct ExecContext {
    pub satp:    u64, // new user SATP
    pub entry:   u64, // ELF entry point virtual address
    pub user_sp: u64, // user stack pointer (aligned)
    /// Mapped stack size, retained with cached images.
    pub stack:   usize,
    /// Where the stack and the mmap area were placed (Kconfig `USER_ASLR`); the fixed places for a foreign image.
    pub(crate) areas: Areas,
    pub sstatus: u64, // SSTATUS to restore: SPP=0, SPIE=1
    pub user_pt: u64, // physical address of user page table
    pub brk:     u64, // initial brk (= end of last loaded segment, page-aligned)
    /// Frames charged on hand-off, including the root and page tables.
    pub frames:  u32,
    /// Whole pages to seal read-only after loading. An empty range has nothing to seal.
    pub relro:   SealedPages,
    /// The image's whole pages with no file byte, which the loader leaves unmapped.
    pub zero:    (usize, usize),
    /// How far the image sits from its linked address (Kconfig `USER_ASLR`); 0 when it was not moved.
    pub aslr_delta: usize,
    /// The image carries `azos_abi::WIDE_VA_NOTE_TYPE`.
    pub wide_va: bool,
    /// A native image needs its vDSO word before sealing. Fixed-address cached data already holds the fixed vDSO base.
    pub vdso_word: bool,
}

pub(crate) fn image_seals(
    elf: &[u8],
    hdr: elf_bounds::ElfHeader,
    native: bool,
    slide: elf_bounds::Slide,
    calls: (usize, usize),
) -> Result<SealedPages, elf_bounds::RelocReject> {
    let own = elf_bounds::relro_range(elf, hdr, PAGE_SIZE, native)?
        .map_or(Ok((0, 0)), |r| r.placed(slide))?;
    Ok([own, calls])
}

/// Reuse cached executable frames and charge the full image, including shared pages.
pub(crate) fn load_elf_cached(pages: &ImagePages, kept: &KeptImage) -> Option<ExecContext> {
    let _ = scheduler::take_current_pt_build();
    let user_pt = vmm::create_pagetable().ok()?;
    let built = azos_mm::image_frames::map_into(pages, user_pt)
        .filter(|_| pages.sealed_at().is_none_or(|pa| sysimage::map_again(pa, user_pt).is_some()))
        .and_then(|n| {
            finish_user_space(
                user_pt, kept.entry, kept.brk as usize, n, kept.stack, kept.relro, Areas::FIXED, kept.wide_va,
            )
        });
    match built {
        Some(mut ctx) => {
            ctx.zero = kept.zero;
            ctx.frames = ctx.frames
                .saturating_add(1)
                .saturating_add(scheduler::take_current_pt_build());
            Some(ctx)
        }
        None => {
            let _ = scheduler::take_current_pt_build();
            vmm::destroy_user_pagetable(user_pt);
            None
        }
    }
}

/// Tell the program where its vDSO goes, then seal the image's RELRO pages, and those its system image calls it through, for the
/// lifetime of the mapping. A native program without a word for the base in those pages is refused as [`LoadError::OldBuild`], and
/// the launch names it: it would call through an address it can change, or through the wrong one.
/// Canary `relro-writable-canary`: the image's own range is left as it was loaded.
pub(crate) fn seal_relro(space: azos_mm::aspace::SpaceRef, ctx: &ExecContext, vdso: usize) -> Result<(), LoadError> {
    if ctx.vdso_word {
        match uaccess::hand_vdso_base(space.root(), &ctx.relro, vdso) {
            Some(0) => return Err(LoadError::OldBuild),
            None => return Err(LoadError::Image),
            Some(_) => {}
        }
    }
    let mut sealed = ctx.relro;
    if cfg!(feature = "relro-writable-canary") {
        sealed[0] = (0, 0);
    }
    if sysimage::CANARY_CALLS_WRITABLE.load(core::sync::atomic::Ordering::Relaxed) {
        sealed[1] = (0, 0);
    }
    let done = azos_mm::pager::seal_ranges(space, &sealed);
    sysimage::log_calls(ctx.user_pt as usize, ctx.relro[1]);
    if done { Ok(()) } else { Err(LoadError::Image) }
}

/// Finish the stack and merge kernel mappings last. On failure the caller owns the root.
pub(super) fn finish_user_space(
    user_pt: usize,
    e_entry: u64,
    brk_va: usize,
    mut frames: u32,
    stack: usize,
    relro: SealedPages,
    areas: Areas,
    wide_va: bool,
) -> Option<ExecContext> {
    // Leave the unused part of the maximum stack range unmapped as a guard.
    let top = areas.stack_top;
    // Noted first: a window recorded since the draw is found here, and a later one is refused. The fixed top is no draw.
    vmm::note_stack(user_pt, top - stack, top);
    if top != USER_STACK_TOP && vmm::device_window_in(top - stack, top) {
        azos_records::kwarn!("[EXEC] refused: a device window was mapped where the stack was drawn");
        return None;
    }
    frames = frames.saturating_add((stack / PAGE_SIZE) as u32);
    // The rest is the admission's (`back_stack`), which knows whether the program is locked or real-time.
    let from = if STACK_LATE { top - PAGE_SIZE } else { top - stack };
    map_zeroed(user_pt, from, top)?;

    // Refuse collisions before grafting shared kernel tables into the root.
    if let Some((vpn2, vpn1)) = vmm::kernel_entry_collision(user_pt) {
        azos_records::kwarn!(
            "[EXEC] refused: image occupies kernel slot VPN2={} VPN1={}",
            vpn2, vpn1,
        );
        return None;
    }

    vmm::copy_kernel_entries_to_user(user_pt);

    let user_satp = asid::new_root_word(user_pt) as u64;
    let user_sp   = start_seed::seed_va(top) as u64;
    let sstatus   = 1u64 << 5; // SPIE

    Some(ExecContext {
        satp:    user_satp,
        entry:   e_entry,
        user_sp,
        stack,
        areas,
        sstatus,
        user_pt: user_pt as u64,
        brk:     vmm::heap_floor(brk_va) as u64,
        frames,
        relro,
        zero: (0, 0),
        aslr_delta: 0,
        wide_va,
        vdso_word: false,
    })
}

/// Zeroed writable frames on `[lo, hi)`. What was mapped before a failure stays for the owner of the root.
pub(super) fn map_zeroed(user_pt: usize, lo: usize, hi: usize) -> Option<()> {
    for va in (lo..hi).step_by(PAGE_SIZE) {
        let page = pmm::alloc_page().ok()?;
        if vmm::map(user_pt, va, page.as_usize(), PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW }).is_err() {
            pmm::free_page(page);
            return None;
        }
    }
    Some(())
}
