// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_arch::{ArchPlatform, ARCH};
use azos_arch::PAGE_SIZE;
use azos_arch_api::{MemType, PagePerms};

use azos_mm::{aspace, pmm, uaccess, vmm, vdso};

use azos_limits::USER_STACK_SIZE_BYTES as USER_STACK_SIZE;
use azos_limits::USER_STACK_MAX_BYTES as USER_STACK_MAX;
use azos_drv_base::platform::hw::RAM_BASE;

const _: () = assert!(USER_STACK_SIZE % PAGE_SIZE == 0, "USER_STACK_SIZE_KB must be a multiple of 4");
const _: () = assert!(USER_STACK_MAX % PAGE_SIZE == 0, "USER_STACK_MAX_KB must be a multiple of 4");
const _: () = assert!(USER_STACK_SIZE <= USER_STACK_MAX, "USER_STACK_SIZE_KB must not exceed USER_STACK_MAX_KB");

/// User VA ceiling below identity-mapped RAM. RAM at zero is mapped above the user half (Kconfig `RV_LINEAR_HIGH`, x86_64's direct map), so the ceiling there is a plain 2 GiB.
pub const USER_STACK_TOP: usize = if RAM_BASE == 0 { 0x8000_0000 } else { RAM_BASE };

const _: () = assert!(RAM_BASE == 0 || USER_STACK_TOP <= RAM_BASE);
const _: () = assert!((USER_STACK_TOP as u64) <= 1 << azos_abi::USER_VA_BITS, "a user address has 47 bits");

/// Room below its fixed top that a moved stack, or a moved mmap area, is placed in (Kconfig `USER_ASLR`); 0 when off.
pub(crate) const ASLR_STACK_SPAN: usize = if crate::aslr_draw::STEP_BYTES == 0 { 0 } else { 64 * crate::aslr::BLOCK };
pub(crate) const ASLR_MMAP_SPAN: usize = ASLR_STACK_SPAN;

/// Whether the fixed vDSO fits below this board's stack ceiling.
const VDSO_FITS_BELOW_USER_CEILING: bool =
    vdso::VDSO_USER_BASE + PAGE_SIZE <= USER_STACK_TOP;

use crate::aslr_draw::Areas;

/// Image and break ceiling below the first identity-mapped device on RV64.
pub const USER_LOW_MAX: usize = 0x0200_0000; // 32 MiB — CLINT base

/// Upper limit for module windows within a direct aarch64 branch of the server image.
pub const MODULE_WINDOW_CEILING: usize = {
    let reach = vmm::USER_GUARD_LIMIT + (1 << 27);
    if reach < vdso::VDSO_USER_BASE { reach } else { vdso::VDSO_USER_BASE }
};

pub use azos_image::elf_bounds;

#[inline]
pub(crate) const fn seg_limits() -> elf_bounds::SegLimits {
    elf_bounds::SegLimits {
        guard_limit: vmm::USER_GUARD_LIMIT,
        low_max: USER_LOW_MAX,
        page_size: PAGE_SIZE,
    }
}

/// Host loader tests use RISC-V images regardless of the host ISA.
pub(crate) const EXPECTED_MACHINE: u16 = <azos_arch::ArchImpl as ArchPlatform>::ELF_MACHINE;
const _: () = assert!(matches!(EXPECTED_MACHINE, elf_bounds::EM_RISCV | elf_bounds::EM_AARCH64 | elf_bounds::EM_X86_64));

/// Everything the header walk is told ([`elf_bounds::ImageParams`]), for an image not moved.
fn image_params() -> elf_bounds::ImageParams {
    image_params_at(0)
}

/// [`image_params`] for a native image moved by `delta` from its linked address (the `ExecContext::aslr_delta` it loaded at).
fn image_params_at(delta: usize) -> elf_bounds::ImageParams {
    elf_bounds::ImageParams {
        machine: EXPECTED_MACHINE,
        isa_flags: ArchPlatform::user_elf_flags(&ARCH),
        limits: seg_limits(),
        refuse_exec_headers: azos_limits::ELF_REFUSE_EXEC_HEADERS,
        abi_note_type: azos_abi::ABI_NOTE_TYPE,
        abi_note_type_pre_v1: azos_abi::ABI_NOTE_TYPE_PRE_V1,
        abi: azos_abi::ABI,
        sysimage_note_type: azos_abi::SYSIMAGE_NOTE_TYPE,
        sysimages: crate::sysimage::loaded(),
        foreign_dyn: azos_limits::PERSONALITY_LINUX.then_some(FOREIGN_DYN),
        aslr_delta: delta,
    }
}

/// Load address and ceiling for a foreign position-independent image.
const FOREIGN_DYN: elf_bounds::DynPlacement = elf_bounds::DynPlacement {
    base: azos_limits::LX_ET_DYN_BASE,
    ceiling: elf_bounds::span_ceiling(USER_MMAP_FLOOR, USER_STACK_FLOOR, vdso::VDSO_USER_BASE),
};
const _: () = assert!(
    !azos_limits::PERSONALITY_LINUX
        || (FOREIGN_DYN.base % 0x1_0000 == 0 && FOREIGN_DYN.base >= vmm::USER_GUARD_LIMIT && FOREIGN_DYN.base < FOREIGN_DYN.ceiling),
    "LX_ET_DYN_BASE must be a multiple of 64 KiB, above the null guard and below the mmap area"
);

/// Initial auxiliary vector with the image's load bias applied.
pub(crate) fn image_aux_of(hdr: &[u8], delta: usize) -> azos_image::ImageAux {
    let bias = elf_bounds::parse_header(hdr, EXPECTED_MACHINE)
        .and_then(|h| elf_bounds::load_slide(hdr, h, &image_params_at(delta)).ok())
        .map_or(0, |s| s.own);
    azos_image::image_aux_at(hdr, PAGE_SIZE as u64, bias as u64).unwrap_or_default()
}

/// Why an image did not load. Nothing it allocated is left behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadError {
    /// Compiled for something this machine does not give ring 3.
    Isa(elf_bounds::IsaRefusal),
    /// Its ABI note names an ABI this kernel does not serve.
    Abi(elf_bounds::AbiRefusal),
    /// A native image asks for a dynamic linker.
    Interp,
    /// A foreign image asks for a dynamic linker.
    ForeignInterp,
    /// It carries the ABI note and no word for the base of its vDSO ([`OLD_BUILD`]).
    OldBuild,
    /// Any other refusal: of its headers, or of the memory it asks for.
    Image,
}

/// What a launch says of an image refused as [`LoadError::OldBuild`], after the program's name.
pub const OLD_BUILD: &str = "built for an older AzOS, build or install it again";

impl LoadError {
    /// The answer of an exec the image is refused for.
    fn status(self) -> i64 {
        use azos_abi::error::Status;
        match self {
            LoadError::Abi(_) | LoadError::OldBuild => Status::AbiVersion,
            LoadError::Isa(_) => Status::IsaFeature,
            LoadError::Interp | LoadError::ForeignInterp | LoadError::Image => Status::Refused,
        }
        .to_syscall_ret()
    }
}

azos_common::ro_hook! {
    static FOREIGN_INTERP_RECORDER: fn(&[u8; 32]);
}

/// Install the recorder shared by all foreign interpreter refusals before ring 3 starts.
pub fn set_foreign_interp_recorder(record: fn(&[u8; 32])) {
    FOREIGN_INTERP_RECORDER.set(record);
}

#[path = "start_seed.rs"]
pub(crate) mod start_seed;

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
    pub relro:   azos_mm::image_frames::SealedPages,
    /// The image's whole pages with no file byte, which the loader leaves unmapped: [`back_zero_run`].
    pub zero:    (usize, usize),
    /// How far the image sits from its linked address (Kconfig `USER_ASLR`); 0 when it was not moved.
    pub aslr_delta: usize,
    /// The image carries `azos_abi::WIDE_VA_NOTE_TYPE`.
    pub wide_va: bool,
    /// It calls through a word the kernel writes ([`seal_relro`]). Not so for an image without the ABI note, nor for one from kept
    /// frames: they hold the word as its first launch had it, and frames are kept only where every vDSO is at the fixed base.
    pub vdso_word: bool,
}

/// Open `space`'s high area as the build, the machine, the image and the row allow (`aspace::high_end`).
pub(crate) fn open_high_area(space: aspace::SpaceRef, ctx: &ExecContext, row_wide: bool) {
    if azos_limits::X86_USER_HIGH_AREA {
        space.open_high(aspace::high_end(azos_arch::ARCH.user_half_end(), ctx.wide_va && row_wide));
    }
}
const _: () = assert!(USER_STACK_TOP <= aspace::HIGH_FLOOR || !azos_limits::X86_USER_HIGH_AREA);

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
    if crate::sysimage::CANARY_CALLS_WRITABLE.load(core::sync::atomic::Ordering::Relaxed) {
        sealed[1] = (0, 0);
    }
    let done = azos_mm::pager::seal_ranges(space, &sealed);
    crate::sysimage::log_calls(ctx.user_pt as usize, ctx.relro[1]);
    if done { Ok(()) } else { Err(LoadError::Image) }
}

/// Back [`ExecContext::zero`] in `space` and charge all of it with the image, so no first touch is refused for the row's
/// budget. Its frames are taken at the first touch; here for memory that is taken whole, or with no mapping record left.
pub(crate) fn back_zero_run(space: aspace::SpaceRef, ctx: &mut ExecContext, whole: bool) -> bool {
    let (lo, hi) = ctx.zero;
    if lo >= hi {
        return true;
    }
    if azos_mm::pager::sealed_overlaps(space, lo, hi) {
        azos_records::kwarn!("[EXEC] image REFUSED: its zeroed pages reach a sealed one");
        return false;
    }
    let canary = ZERO_RUN_CANARY.load(core::sync::atomic::Ordering::Relaxed);
    if canary != ZERO_RUN_UNCHARGED {
        ctx.frames = ctx.frames.saturating_add(((hi - lo) / PAGE_SIZE) as u32);
    }
    let whole = match canary {
        ZERO_RUN_EAGER => true,
        ZERO_RUN_LAZY => false,
        _ => whole,
    };
    if !whole {
        match azos_mm::pager::reserve(space, lo, hi, true) {
            Ok(()) => return true,
            Err(azos_mm::mapping::MapError::Full) => {}
            Err(why) => {
                azos_records::kwarn!("[EXEC] image REFUSED: its zeroed pages could not be reserved: {:?}", why);
                return false;
            }
        }
    }
    let _ = crate::scheduler::take_current_pt_build();
    let taken = vmm::user_range_vacant(space.root(), lo, hi) && map_zeroed(space.root(), lo, hi).is_some();
    ctx.frames = ctx.frames.saturating_add(crate::scheduler::take_current_pt_build());
    if !taken {
        azos_records::kwarn!("[EXEC] image REFUSED: its zeroed pages could not be mapped");
    }
    taken
}

/// Runtime canaries: every image's zeroed pages are taken at launch (`image-zeros-eager`), or none are (`image-zeros-lazy`), or
/// nothing charges them (`image-zeros-uncharged`).
pub static ZERO_RUN_CANARY: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
pub const ZERO_RUN_EAGER: u8 = 1;
pub const ZERO_RUN_LAZY: u8 = 2;
pub const ZERO_RUN_UNCHARGED: u8 = 3;

/// Only the top page of a stack is mapped at load ([`finish_user_space`]); its program's admission maps or reserves the rest.
const STACK_LATE: bool = azos_mm::pager::STACK_ON_DEMAND || cfg!(feature = "mem-locked-canary");

/// Is the stack below its top page left to its first touches? Canary `mem-locked-canary`: every stack is, a locked or real-time
/// program's too.
pub(crate) fn stack_lazy(locked: bool, realtime: bool) -> bool {
    cfg!(feature = "mem-locked-canary") || azos_mm::pager::stack_on_demand(locked, realtime)
}

/// The stack below its top page: reserved when `lazy`, else taken now. Charged with the image either way (`finish_user_space`).
pub(crate) fn back_stack(space: aspace::SpaceRef, ctx: &mut ExecContext, lazy: bool) -> bool {
    let top = ctx.areas.stack_top;
    let (lo, hi) = (top - ctx.stack, top - PAGE_SIZE);
    if !STACK_LATE || lo >= hi {
        return true;
    }
    if lazy && !CANARY_STACK_WHOLE.load(core::sync::atomic::Ordering::Relaxed) {
        match azos_mm::pager::reserve_stack(space, lo, hi) {
            Ok(()) => return true,
            Err(azos_mm::mapping::MapError::Full) => {}
            Err(why) => {
                azos_records::kwarn!("[EXEC] image REFUSED: its stack could not be reserved: {:?}", why);
                return false;
            }
        }
    }
    let _ = crate::scheduler::take_current_pt_build();
    let taken = vmm::user_range_vacant(space.root(), lo, hi) && map_zeroed(space.root(), lo, hi).is_some();
    ctx.frames = ctx.frames.saturating_add(crate::scheduler::take_current_pt_build());
    if !taken {
        azos_records::kwarn!("[EXEC] image REFUSED: its stack could not be mapped");
    }
    taken
}

/// Runtime canary `stack-whole`: every stack is taken whole at launch.
pub static CANARY_STACK_WHOLE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Zeroed writable frames on `[lo, hi)`. What was mapped before a failure stays for the owner of the root.
fn map_zeroed(user_pt: usize, lo: usize, hi: usize) -> Option<()> {
    for va in (lo..hi).step_by(PAGE_SIZE) {
        let page = pmm::alloc_page().ok()?;
        if vmm::map(user_pt, va, page.as_usize(), PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW }).is_err() {
            pmm::free_page(page);
            return None;
        }
    }
    Some(())
}

/// The budget an exec installs. `None` keeps the task's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemSpec {
    /// Frame limit in pages; `0` = no limit.
    pub limit: u32,
    /// `mem = "locked"`.
    pub locked: bool,
    /// One-based topology row, or zero for an uncounted instance.
    pub row: u16,
    /// That row's `instances` (live spawned/exec'd instances allowed).
    pub instances: u16,
    /// MiB of boot-reserved memory to map with huge leaves.
    pub huge_mib: u16,
    /// Kernel object budget in KiB. Zero leaves the Domain without its own ceiling.
    pub kmem_kib: u32,
    /// Maximum frame limit after growth. Zero forbids growth.
    pub ceiling: u32,
    /// Hardware resource partition. Zero inherits the creator's partition.
    pub partition: u16,
    /// That row's `wide_va`: an image that asks gets addresses past `azos_abi::USER_VA_BITS`.
    pub wide_va: bool,
}

/// Register values consumed after the address-space switch.
pub struct ExecHandoff {
    pub entry:   u64,
    pub user_sp: u64,
    pub sstatus: u64,
    pub satp:    u64,
    pub seed_word: u64,
}

/// Replace the current image, preserving its syscall filter. Returns zero, or the status of the refusal.
/// The caller consumes the register hand-off with [`take_current_task_exec_ctx`].
pub fn exec_user(elf: &[u8]) -> i64 {
    exec_user_mem(elf, None)
}

/// Charge the new image before replacing the old one. An absent budget keeps the current policy.
pub fn exec_user_mem(elf: &[u8], mem: Option<MemSpec>) -> i64 {
    exec_install(load_elf(elf), mem, None)
}

/// Install the image and its caller-built initial stack. Failure preserves the current image.
pub fn exec_user_image(
    img: crate::spawn::ElfImage<'_>,
    mem: Option<MemSpec>,
    stack: &mut dyn FnMut(usize, &azos_image::ImageAux) -> Option<u64>,
) -> i64 {
    let (ctx, aux) = load_image(img);
    exec_install(ctx.ok_or(LoadError::Image), mem, Some((&aux, stack)))
}

fn load_image(img: crate::spawn::ElfImage<'_>) -> (Option<ExecContext>, azos_image::ImageAux) {
    let aux_of = image_aux_of;
    match img {
        crate::spawn::ElfImage::Bytes(b) => {
            let ctx = load_elf(b).ok();
            let delta = ctx.as_ref().map_or(0, |c| c.aslr_delta);
            (ctx, aux_of(b, delta))
        }
        crate::spawn::ElfImage::Streamed { hdr, len, digest, fill } => {
            let ctx = match load_elf_hdr(hdr, len, digest) {
                Ok(c) if fill(c.user_pt as usize, c.aslr_delta) => {
                    sync_loaded_text(&c, hdr);
                    Some(c)
                }
                Ok(c) => {
                    vmm::destroy_user_pagetable(c.user_pt as usize);
                    None
                }
                Err(_) => None,
            };
            let delta = ctx.as_ref().map_or(0, |c| c.aslr_delta);
            (ctx, aux_of(hdr, delta))
        }
        crate::spawn::ElfImage::Cached { pages, kept } => (
            load_elf_cached(pages, kept.entry, kept.brk, kept.stack, kept.relro, kept.zero, kept.wide_va),
            crate::spawn::kept_aux(&kept),
        ),
    }
}

#[allow(clippy::type_complexity, reason = "the optional stack-setup pair reads better inline than behind an alias")]
fn exec_install(
    ctx: Result<ExecContext, LoadError>,
    mem: Option<MemSpec>,
    stack: Option<(&azos_image::ImageAux, &mut dyn FnMut(usize, &azos_image::ImageAux) -> Option<u64>)>,
) -> i64 {
    match exec_admit(ctx, mem, false, stack) {
        Ok(p) => exec_commit(p),
        Err(why) => why.status(),
    }
}

/// Owns the admitted image and its row claim until commit or abort.
pub struct PreparedExec {
    seed_word: u64,
    ctx: ExecContext,
    /// The address space made over `ctx.user_pt`, the object the task takes.
    space: aspace::SpaceRef,
    spec: MemSpec,
    cur_row: u16,
    row_change: bool,
    /// Abort releases a Domain lock acquired during admission.
    locked_domain: bool,
}

/// Prepare an image without replacing the caller's address space. `realtime`: the class its row gives it after the exec is one.
pub fn exec_prepare_mem(elf: &[u8], mem: Option<MemSpec>, realtime: bool) -> Result<PreparedExec, LoadError> {
    exec_admit(load_elf(elf), mem, realtime, None)
}

/// [`exec_user_image`] up to the commit.
pub fn exec_prepare_image(
    img: crate::spawn::ElfImage<'_>,
    mem: Option<MemSpec>,
    realtime: bool,
    stack_bytes: usize,
    stack: &mut dyn FnMut(usize, &azos_image::ImageAux) -> Option<u64>,
) -> Option<PreparedExec> {
    let top = USER_STACK_TOP as u64;
    let pages = crate::spawn::stack::extra_stack_pages(USER_STACK_TOP, crate::spawn::linux_stack_base(top, stack_bytes)?);
    let (mut ctx, aux) = load_image(img);
    let image = ctx.as_mut()?;
    let root = image.user_pt as usize;
    let Some(tables) = crate::spawn::stack::extend_stack(root, USER_STACK_TOP, image.stack, 0, pages) else {
        vmm::destroy_user_pagetable(root);
        return None;
    };
    image.frames += pages as u32 + tables;
    exec_admit(ctx.ok_or(LoadError::Image), mem, realtime, Some((&aux, stack))).ok()
}

/// Check the process leader's policy before replacing any image shared by its threads.
#[allow(clippy::type_complexity, reason = "the optional stack-setup pair reads better inline than behind an alias")]
fn exec_admit(
    ctx: Result<ExecContext, LoadError>,
    mem: Option<MemSpec>,
    realtime: bool,
    stack: Option<(&azos_image::ImageAux, &mut dyn FnMut(usize, &azos_image::ImageAux) -> Option<u64>)>,
) -> Result<PreparedExec, LoadError> {
    let mut ctx = ctx?;
    let (cur_limit, cur_locked) = crate::scheduler::current_mem_policy();
    let cur_row = crate::scheduler::current_proc_mem_row();
    let spec = mem.unwrap_or(MemSpec {
        limit: cur_limit, locked: cur_locked, row: cur_row, instances: 0, huge_mib: 0,
        kmem_kib: crate::scheduler::current_kmem_kib(), partition: 0,
        ceiling: crate::scheduler::current_mem_ceiling(),
        // No row was read for this image: nothing allows it.
        wide_va: false,
    });
    let Some(space) = aspace::create(ctx.user_pt as usize) else {
        azos_records::kwarn!("[MEM] exec REFUSED: no memory for its address space object");
        vmm::destroy_user_pagetable(ctx.user_pt as usize);
        return Err(LoadError::Image);
    };
    // An exec hands the image no startup block, so its vDSO stays at the fixed base.
    if let Err(why) = seal_relro(space, &ctx, vdso::VDSO_USER_BASE) {
        if why != LoadError::OldBuild {
            azos_records::kwarn!("[EXEC] image REFUSED: its read-only data could not be sealed");
        }
        azos_mm::aspace::destroy(space);
        return Err(why);
    }
    open_high_area(space, &ctx, spec.wide_va);
    let Some(built) = map_vdso(space, vdso::VDSO_USER_BASE) else {
        azos_mm::aspace::destroy(space);
        return Err(LoadError::Image);
    };
    ctx.frames = ctx.frames.saturating_add(built);
    let realtime = realtime || crate::class::SchedClass::raw_is_realtime(crate::scheduler::current_sched_params().1);
    if !back_zero_run(space, &mut ctx, azos_mm::pager::taken_whole(spec.locked, realtime)) {
        aspace::destroy(space);
        return Err(LoadError::Image);
    }
    // A Linux execve's builder writes its stack before any task runs there, so that stack is taken whole.
    let lazy_stack = stack.is_none() && stack_lazy(spec.locked, realtime);
    if !back_stack(space, &mut ctx, lazy_stack) {
        aspace::destroy(space);
        return Err(LoadError::Image);
    }
    // Only the Linux execve passes a stack builder: the tag of the Linux vDSO goes with its auxiliary vector.
    let stack = stack.map(|(aux, fill)| {
        let (with, built) = crate::linux_vdso::with_vdso(ctx.user_pt as usize, aux);
        ctx.frames = ctx.frames.saturating_add(built);
        (with, fill)
    });
    // Map the row's arena during admission. Zeroing it must wait for commit.
    if spec.huge_mib != 0 {
        match install_locked_arena(space, &spec) {
            Ok((va, bytes)) => {
                ctx.frames = ctx.frames.saturating_add(crate::scheduler::take_current_pt_build());
                report_locked_arena(ctx.user_pt as usize, spec.row, va, bytes);
            }
            Err(why) => {
                let _ = crate::scheduler::take_current_pt_build();
                azos_records::kwarn!("[MEM] exec REFUSED: the row's 2 MiB-leaf region: {}", why);
                aspace::destroy(space);
                return Err(LoadError::Image);
            }
        }
    }
    let cur_domain = crate::scheduler::current_domain();
    let held = cur_domain.map_or(0, crate::domain::retained_pages);
    let fits = match cur_domain {
        Some(d) => crate::domain::exec_fits(d, spec.limit, ctx.frames),
        None => spec.limit == 0 || ctx.frames <= spec.limit,
    };
    if !fits {
        azos_records::kwarn!(
            "[MEM] exec REFUSED: the image needs {} pages beside the {} its objects hold, its budget is {}",
            ctx.frames, held, spec.limit,
        );
        crate::scheduler::note_mm_quota_refusal();
        aspace::destroy(space);
        return Err(LoadError::Image);
    }
    // Canary `mem-locked-canary`: the task starts below the top page, so its first push faults on a reserved page.
    let stack_top = ctx.areas.stack_top;
    let canary_sp = cfg!(feature = "mem-locked-canary") && lazy_stack && ctx.stack > PAGE_SIZE;
    let native_sp = if canary_sp { (stack_top - PAGE_SIZE) as u64 } else { ctx.user_sp };
    let entry_stack = match stack {
        Some((aux, fill)) => fill(ctx.user_pt as usize, &aux).map(|sp| (sp, 0)),
        None => start_seed::write_start_seed(ctx.user_pt as usize, stack_top).map(|word| (native_sp, word)),
    };
    let Some((sp, seed_word)) = entry_stack else {
        aspace::destroy(space);
        return Err(LoadError::Image);
    };
    ctx.user_sp = sp;
    let row_change = spec.row != cur_row;
    if row_change && !crate::scheduler::row_claim(spec.row, spec.instances) {
        let live = crate::scheduler::row_live(spec.row);
        let n = crate::scheduler::note_mm_instance_refusal();
        azos_records::kwarn!(
            "[MEM] exec REFUSED: its row already has {} of {} live instance(s) (instance refusals: {})",
            live, spec.instances, n,
        );
        aspace::destroy(space);
        return Err(LoadError::Image);
    }
    let locked_domain = spec.locked && !cur_locked;
    if locked_domain && !admit_domain_lock() {
        azos_records::kwarn!("[MEM] exec REFUSED: its Domain's pages out could not come back for the locked row");
        if row_change {
            crate::scheduler::row_release(spec.row);
        }
        aspace::destroy(space);
        return Err(LoadError::Image);
    }
    Ok(PreparedExec { ctx, seed_word, space, spec, cur_row, row_change, locked_domain })
}

/// Lock the Domain before restoring its swapped pages. A failed restore releases the lock.
pub fn admit_domain_lock() -> bool {
    if cfg!(feature = "exec-domain-lock-skipped-canary") {
        return true;
    }
    let Some(d) = crate::scheduler::current_domain() else { return false };
    azos_mm::pager::admit_domain_lock(d, crate::current_task_tid(), &|locked| crate::domain::set_mem_locked(d, locked)).is_ok()
}

/// Discard the prepared address space and release its claims.
pub fn exec_abort(p: PreparedExec) {
    aspace::destroy(p.space);
    if p.row_change {
        crate::scheduler::row_release(p.spec.row);
    }
    if p.locked_domain {
        if let Some(d) = crate::scheduler::current_domain() {
            crate::domain::set_mem_locked(d, false);
        }
    }
}

/// Commit after the caller has become the group's sole thread.
pub fn exec_commit(p: PreparedExec) -> i64 {
    let PreparedExec { ctx, seed_word, space, spec, cur_row, row_change, .. } = p;
    // Its words are only reachable through the root that goes below.
    crate::scheduler::release_image_locks();
    // Keep the old space alive until this CPU installs the new root.
    let old = crate::scheduler::current_aspace();
    crate::scheduler::set_current_user_info(ctx.satp, Some(space), ctx.brk);
    crate::scheduler::mm_install_frames(spec.limit, spec.ceiling, spec.locked, ctx.frames);
    crate::scheduler::set_current_kmem_kib(spec.kmem_kib);
    crate::scheduler::set_current_partition(spec.partition);
    crate::group::on_exec();
    crate::scheduler::update_user_mmap_low(ctx.areas.mmap_low);
    // The old image's foreign-ABI registration goes with it.
    #[cfg(feature = "personality-foreign")]
    crate::foreign::on_exec();
    crate::scheduler::invoke_task_exec_hook(crate::scheduler::current_proc_tid(), old.map_or(0, |s| s.root()));
    // A refused exec must leave the previous instance's arena intact.
    if spec.huge_mib != 0 {
        zero_locked_region(spec.row);
    }
    if row_change {
        crate::scheduler::row_release(cur_row);
        crate::scheduler::set_current_mem_row(spec.row);
        crate::scheduler::row_note_start(spec.row, azos_time::now());
        if let Some(d) = crate::scheduler::current_domain() {
            crate::domain::count_objects_alone(d);
            azos_mm::memobj::memobj_share_moved(d);
        }
    }
    crate::scheduler::set_current_task_exec_slots(
        ctx.entry, ctx.user_sp, ctx.sstatus, ctx.satp, seed_word, old,
    );
    0
}

/// Consume this task's hand-off. Install the new root before reclaiming the old space.
/// Other threads must have left the old root before commit.
#[inline(always)]
pub fn take_current_task_exec_ctx() -> Option<ExecHandoff> {
    if !crate::scheduler::current_task_exec_ctx_pending() {
        return None;
    }
    take_current_task_exec_ctx_slow()
}

#[inline(never)]
fn take_current_task_exec_ctx_slow() -> Option<ExecHandoff> {
    let (entry, user_sp, sstatus, satp, seed_word, old) =
        crate::scheduler::take_current_task_exec_slots()?;
    let satp = crate::asid::install_exec_root(satp as usize) as u64;
    if let Some(old) = old {
        // The Domain lives on in the new image: a frame its old one did not have is its fault.
        let refused = destroy_user_address_space(old, azos_mm::pmm::Books::of(crate::scheduler::current_domain()));
        if let Some(held) = refused {
            crate::scheduler::exec_space_kept(held);
        }
    }
    Some(ExecHandoff { entry, user_sp, sstatus, satp, seed_word })
}

/// Release a space a program of `books` ran in. Destruction refuses a root still active on a hart: `Some`, what its bill held, as its
/// frames stay.
pub fn destroy_user_address_space(space: aspace::SpaceRef, books: azos_mm::pmm::Books) -> Option<azos_mm::space_bill::Left> {
    // The bill goes with the space object, refused or not.
    let held = space.bill().held();
    let holders = aspace::destroy_of(space, books);
    if !holders.is_empty() {
        let mut first = [0usize; 16];
        let n = holders.iter().zip(first.iter_mut()).map(|(c, d)| *d = c).count();
        azos_records::kerr!(
            "[MM] page-table root {:#x} still live on harts {:?} ({} in all): teardown refused, address space leaked (refusals: {})",
            space.root(), &first[..n], holders.weight(),
            vmm::LIVE_ROOT_REFUSALS.load(core::sync::atomic::Ordering::Relaxed),
        );
    }
    (!holders.is_empty()).then_some(held)
}

/// How much of the start of a file of `file_len` bytes to judge it by, `most` at the most ([`elf_bounds::head_len`]).
pub fn image_head_len(head: &[u8], file_len: usize, most: usize) -> usize {
    elf_bounds::head_len(head, EXPECTED_MACHINE, file_len, most)
}

/// Fill the mapped segments and hash the same stream, including bytes outside the segments.
/// A short read fails the load. Apply native relocations after the last write.
pub fn fill_elf_segments(
    user_pt: usize,
    delta: usize,
    hdr: &[u8],
    file_len: usize,
    buf: &mut [u8],
    read: &mut dyn FnMut(usize, &mut [u8]) -> usize,
    hasher: &mut azos_crypto::sha256::Sha256,
) -> bool {
    let Some(header) = elf_bounds::parse_header(hdr, EXPECTED_MACHINE) else { return false };
    if buf.is_empty() {
        return false;
    }
    let mut off = 0usize;
    while off < file_len {
        let want = buf.len().min(file_len - off);
        let n = read(off, &mut buf[..want]);
        if n != want {
            return false;
        }
        let chunk = &buf[..n];
        hasher.update(chunk);
        // The segments the loader mapped, by the walk that mapped them.
        let filled = elf_bounds::fill_runs(hdr, file_len, header, image_params_at(delta), off, n, |page, in_page, src, len| {
            src.checked_add(len).and_then(|end| chunk.get(src..end)).is_some_and(|bytes| uaccess::fill_segment(user_pt, page + in_page, bytes).is_some())
        });
        if !filled {
            return false;
        }
        off += n;
    }
    let mut walk = elf_bounds::SegWalk::new(hdr, file_len, header, image_params_at(delta));
    if (&mut walk).any(|s| s.is_err()) {
        return false;
    }
    let end = walk.finish();
    if !end.native {
        return true;
    }
    let mut read = |va: usize, out: &mut [u8]| uaccess::image_read(user_pt, end.slide.of(va), out).is_ok();
    if let Err(r) = elf_bounds::check_relocs(hdr, header, EXPECTED_MACHINE, true, &mut read) {
        azos_records::kwarn!("[EXEC] image REFUSED: {} (a native image may be relocated)", r);
        return false;
    }
    let mut write = |at: usize, word: u64| uaccess::copy_to_unpublished(user_pt, at, &word.to_le_bytes()).is_some();
    match elf_bounds::apply_relocs(hdr, header, EXPECTED_MACHINE, end.slide, &mut read, &mut write) {
        Ok(_) => true,
        Err(r) => {
            azos_records::kwarn!("[EXEC] image REFUSED: {} (relocating a moved image)", r);
            false
        }
    }
}

pub(crate) fn load_elf(elf: &[u8]) -> Result<ExecContext, LoadError> {
    let ctx = load_elf_impl(elf, elf.len(), None)?;
    sync_loaded_text(&ctx, elf);
    Ok(ctx)
}

/// Synchronise instruction fetch on every hart after writing the program's own executable frames.
pub(crate) fn sync_loaded_text(ctx: &ExecContext, hdr: &[u8]) {
    let Some(header) = elf_bounds::parse_header(hdr, EXPECTED_MACHINE) else { return };
    if ARCH.icache_needs_dcache_clean() {
        // The load bounded every file range: only the headers are needed.
        for seg in elf_bounds::SegWalk::new(hdr, usize::MAX, header, image_params_at(ctx.aslr_delta)).map_while(Result::ok) {
            if elf_bounds::seg_perms(seg.flags) == elf_bounds::SegPerms::ReadExec {
                clean_image_text(ctx.user_pt as usize, seg.range.va_start, seg.range.va_end);
            }
        }
    }
    azos_mm::shoot::code();
}

/// Map zeroed segments from the headers. The caller fills them from the verified stream.
pub(crate) fn load_elf_hdr(hdr: &[u8], file_len: usize, digest: &[u8; 32]) -> Result<ExecContext, LoadError> {
    load_elf_impl(hdr, file_len, Some(digest))
}

/// Reuse cached executable frames and charge the full image, including shared pages.
pub(crate) fn load_elf_cached(
    pages: &azos_mm::image_frames::ImagePages,
    entry: u64,
    brk: u64,
    stack: usize,
    relro: azos_mm::image_frames::SealedPages,
    zero: (usize, usize),
    wide_va: bool,
) -> Option<ExecContext> {
    let _ = crate::scheduler::take_current_pt_build();
    let user_pt = vmm::create_pagetable().ok()?;
    let built = azos_mm::image_frames::map_into(pages, user_pt)
        .filter(|_| pages.sealed_at().is_none_or(|pa| crate::sysimage::map_again(pa, user_pt).is_some()))
        .and_then(|n| finish_user_space(user_pt, entry, brk as usize, n, stack, relro, Areas::FIXED, wide_va));
    match built {
        Some(mut ctx) => {
            ctx.zero = zero;
            ctx.frames = ctx.frames
                .saturating_add(1)
                .saturating_add(crate::scheduler::take_current_pt_build());
            Some(ctx)
        }
        None => {
            let _ = crate::scheduler::take_current_pt_build();
            vmm::destroy_user_pagetable(user_pt);
            None
        }
    }
}

/// Half-open page range of the loadable segments of an image at its linked address, its data for a system image included.
pub(crate) fn image_page_range(hdr: &[u8]) -> Option<(usize, usize)> {
    let header = elf_bounds::parse_header(hdr, EXPECTED_MACHINE)?;
    let (mut lo, mut hi) = (usize::MAX, 0usize);
    for seg in elf_bounds::SegWalk::new(hdr, usize::MAX, header, image_params()) {
        let range = seg.ok()?.range;
        (lo, hi) = (lo.min(range.va_start), hi.max(range.va_end));
    }
    (lo < hi).then_some((lo, hi))
}

/// Synchronise instruction fetch on every hart after writing executable frames.
#[cfg(feature = "personality-foreign")]
pub(crate) fn sync_image_text(user_pt: usize, lo: usize, hi: usize) {
    if ARCH.icache_needs_dcache_clean() {
        clean_image_text(user_pt, lo, hi);
    }
    azos_mm::shoot::code();
}

fn clean_image_text(user_pt: usize, lo: usize, hi: usize) {
    for va in (lo..hi).step_by(PAGE_SIZE) {
        let Some(pa) = vmm::translate_user(user_pt, va, false) else { continue };
        if matches!(vmm::user_page(user_pt, va), vmm::UserPage::Leaf { exec: true }) {
            let k = azos_mm::addr::phys_to_virt(pa & !(PAGE_SIZE - 1));
            // SAFETY: a whole frame of RAM through the kernel's map.
            unsafe { ARCH.dcache_clean(k, PAGE_SIZE) };
        }
    }
}

fn load_elf_impl(elf: &[u8], file_len: usize, stream_digest: Option<&[u8; 32]>) -> Result<ExecContext, LoadError> {
    let Some(hdr) = elf_bounds::parse_header(elf, EXPECTED_MACHINE) else {
        azos_records::kwarn!("[EXEC] image REFUSED: no ELF header of a program for this machine");
        return Err(LoadError::Image);
    };

    let _ = crate::scheduler::take_current_pt_build();
    let user_pt = vmm::create_pagetable().map_err(|_| LoadError::Image)?;

    // On refusal the caller still owns every mapping installed in the new root.
    let mut why = None;
    let delta = crate::aslr_draw::delta_for(elf, hdr, &image_params());
    match load_elf_into(elf, file_len, stream_digest.is_none(), user_pt, hdr, delta, &mut why) {
        Some(mut ctx) => {
            ctx.aslr_delta = delta;
            ctx.frames = ctx.frames
                .saturating_add(1)
                .saturating_add(crate::scheduler::take_current_pt_build());
            Ok(ctx)
        }
        None => {
            let _ = crate::scheduler::take_current_pt_build();
            vmm::destroy_user_pagetable(user_pt);
            if why == Some(LoadError::ForeignInterp) {
                if let Some(record) = FOREIGN_INTERP_RECORDER.get() {
                    match stream_digest {
                        Some(digest) => record(digest),
                        None => record(&azos_crypto::sha256::sha256(elf)),
                    }
                }
            }
            Err(why.unwrap_or(LoadError::Image))
        }
    }
}

/// Build user mappings in the supplied root. The caller reclaims partial mappings on failure.
fn load_elf_into(
    elf: &[u8],
    file_len: usize,
    copy: bool,
    user_pt: usize,
    hdr: elf_bounds::ElfHeader,
    delta: usize,
    why: &mut Option<LoadError>,
) -> Option<ExecContext> {
    let mut frames: u32 = 0;

    let pads = elf_bounds::pads_verdict(elf, hdr, azos_limits::ELF_REFUSE_BAD_PROPERTIES);
    match pads {
        elf_bounds::PadsVerdict::Refuse => {
            azos_records::kwarn!("[EXEC] image REFUSED: its GNU properties do not read (ELF_REFUSE_BAD_PROPERTIES)");
            return None;
        }
        elf_bounds::PadsVerdict::PlainUnread => azos_records::kwarn!("[EXEC] GNU properties do not read: the image runs unguarded"),
        elf_bounds::PadsVerdict::Guard | elf_bounds::PadsVerdict::Plain => {}
    }
    // Canary (`user-bti-unguarded-canary`): marked text is mapped like any other.
    let guarded = pads == elf_bounds::PadsVerdict::Guard && azos_arch_api::Mmu::guards_user_text(&ARCH) && !cfg!(feature = "user-bti-unguarded-canary");
    // x86_64: the second mark of the text (`PagePerms::guarded`). A kept image's pages carry both.
    let shadow = guarded && azos_limits::X86_CET_USER_SHSTK && elf_bounds::shadow_stack(elf, hdr);
    let zero = elf_bounds::zero_run(elf, file_len, hdr, image_params_at(delta));
    let mut walk = elf_bounds::SegWalk::new(elf, file_len, hdr, image_params_at(delta));
    for seg in &mut walk {
        let elf_bounds::Segment { flags: p_flags, offset: p_offset, vaddr: p_vaddr, filesz: p_filesz, range } = match seg {
            Ok(s) => s,
            Err(elf_bounds::WalkReject::Isa(r)) => {
                azos_records::kwarn!("[EXEC] image REFUSED: {}", r);
                *why = Some(LoadError::Isa(r));
                return None;
            }
            Err(elf_bounds::WalkReject::Abi(r)) => {
                azos_records::kwarn!("[EXEC] image REFUSED: {} (this kernel serves ABI {})", r, azos_abi::ABI);
                *why = Some(LoadError::Abi(r));
                return None;
            }
            Err(elf_bounds::WalkReject::Segment(elf_bounds::SegReject::UnderAligned)) => {
                azos_records::kwarn!("[EXEC] image REFUSED: linked for a page below this kernel's {} bytes", PAGE_SIZE);
                return None;
            }
            Err(r) => {
                azos_records::kwarn!("[EXEC] image REFUSED: {}", r);
                return None;
            }
        };
        let (va_start, va_end) = (range.va_start, range.va_end);

        let flags = match elf_bounds::seg_perms(p_flags) {
            elf_bounds::SegPerms::ReadWrite => {
                PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW }
            }
            elf_bounds::SegPerms::ReadOnly if !cfg!(feature = "rodata-exec-canary") => {
                PagePerms { accessed: true, ..PagePerms::USER_RO }
            }
            _ => PagePerms { accessed: true, guarded, dirty: shadow, ..PagePerms::USER_RX },
        };

        let mut va = va_start;
        while va < va_end {
            if va == zero.0 && zero.0 < zero.1 {
                va = zero.1;
                continue;
            }
            // Adjacent segments can share a page. Merge permissions without replacing its frame.
            match vmm::translate_user(user_pt, va, false) {
                Some(_) => {
                    // An executable segment may not acquire a frame already used by another segment.
                    if flags.exec {
                        return None;
                    }
                    if vmm::add_user_leaf_perms(user_pt, va, flags).is_err() {
                        return None;
                    }
                }
                None => {
                    // Skip zero-fill only when the file copy below covers this entire page.
                    let full = copy
                        && va >= p_vaddr
                        && p_vaddr.saturating_add(p_filesz) >= va.saturating_add(PAGE_SIZE)
                        && p_offset
                            .checked_add(va - p_vaddr)
                            .and_then(|o| o.checked_add(PAGE_SIZE))
                            .is_some_and(|end| end <= elf.len());
                    let page = if full {
                        // SAFETY: every byte is written by the copy below
                        // (the conditions above are the copy's), before the
                        // table is installed on any task.
                        unsafe { pmm::alloc_page_uninit() }.ok()?
                    } else {
                        pmm::alloc_page().ok()?
                    };
                    frames = frames.saturating_add(1);
                    if vmm::map(user_pt, va, page.as_usize(), flags).is_err() {
                        pmm::free_page(page);
                        return None;
                    }
                }
            }

            if copy {
                if let elf_bounds::PageCopy::Copy { dest, src, n } =
                    elf_bounds::page_copy(va, p_vaddr, p_offset, p_filesz, PAGE_SIZE, elf.len())
                {
                    let bytes = src.checked_add(n).and_then(|end| elf.get(src..end))?;
                    uaccess::fill_segment(user_pt, va + dest, bytes)?;
                }
            }
            va += PAGE_SIZE;
        }
    }

    let end = walk.finish();
    if !end.entry_ok {
        azos_records::kwarn!("[EXEC] image REFUSED: its entry is not in the code it loads");
        return None;
    }
    // The system image the note named and the walk matched: its frames, shared.
    if let Some(img) = end.sysimage {
        crate::sysimage::map_into(&img, user_pt, end.slide.own)?;
    }
    let (stack_req, native, wide_va) = (end.stack_req, end.native, end.wide_va);
    let relro = match elf_bounds::relro_range(elf, hdr, PAGE_SIZE, native)
        .and_then(|r| r.map_or(Ok((0, 0)), |r| r.placed(end.slide)))
    {
        Ok(range) => [range, end.calls],
        Err(r) => {
            azos_records::kwarn!("[EXEC] image REFUSED: {}", r);
            return None;
        }
    };
    let relocatable = elf_bounds::check_native_layout(elf, hdr, native).and_then(|()| {
        // A streamed image's relocations are read once it is filled (`fill_elf_segments`).
        elf_bounds::check_relocs(elf, hdr, EXPECTED_MACHINE, copy && native, &mut |va, out| elf_bounds::read_loaded(elf, hdr, va, out))
    });
    if let Err(r) = relocatable {
        azos_records::kwarn!("[EXEC] image REFUSED: {}", r);
        *why = Some(match r {
            elf_bounds::RelocReject::Interp => LoadError::Interp,
            elf_bounds::RelocReject::ForeignInterp => LoadError::ForeignInterp,
            _ => LoadError::Image,
        });
        return None;
    }
    // Relocated before the image is sealed and before any task runs in it. A streamed image is relocated once it is filled (`fill_elf_segments`).
    if copy && native {
        let relocated = elf_bounds::apply_relocs(
            elf,
            hdr,
            EXPECTED_MACHINE,
            end.slide,
            &mut |va, out| elf_bounds::read_loaded(elf, hdr, va, out),
            &mut |at, word| uaccess::copy_to_unpublished(user_pt, at, &word.to_le_bytes()).is_some(),
        );
        if let Err(r) = relocated {
            azos_records::kwarn!("[EXEC] image REFUSED: {} (relocating a moved image)", r);
            return None;
        }
    }
    #[cfg(feature = "user-stack-request-canary")]
    let stack_req = {
        let _ = stack_req;
        0
    };
    let stack = match elf_bounds::stack_bytes(stack_req, PAGE_SIZE, USER_STACK_SIZE, USER_STACK_MAX) {
        Ok(b) => b,
        Err(_) if !native => elf_bounds::foreign_stack_bytes(stack_req, PAGE_SIZE, USER_STACK_SIZE, USER_STACK_MAX),
        Err(elf_bounds::StackReject::OverMax(bytes)) => {
            azos_records::kwarn!(
                "[LOAD] REFUSED: the image asks for a {} KiB stack, the build allows {} KiB (USER_STACK_MAX_KB)",
                bytes / 1024, USER_STACK_MAX / 1024,
            );
            return None;
        }
    };
    let areas = if native { crate::aslr_draw::areas_for(stack) } else { Areas::FIXED };
    let ctx = finish_user_space(user_pt, end.entry, end.own_end, frames, stack, relro, areas, wide_va)?;
    Some(ExecContext { zero, vdso_word: native, ..ctx })
}

/// Whether a fault falls where a user stack may be, moved or not.
pub fn in_stack_area(va: usize) -> bool {
    (USER_STACK_FLOOR..USER_STACK_TOP).contains(&va)
}

/// Finish the stack and merge kernel mappings last. On failure the caller owns the root.
fn finish_user_space(
    user_pt: usize,
    e_entry: u64,
    brk_va: usize,
    mut frames: u32,
    stack: usize,
    relro: azos_mm::image_frames::SealedPages,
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

    let user_satp = crate::asid::new_root_word(user_pt) as u64;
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

#[cfg(target_arch = "riscv64")]
const USER_FRAME_TAG_OFF: isize = <azos_arch::ArchImpl as ArchPlatform>::USER_FRAME_TAG_OFF;

/// Enter the initial user image on the current hart.
///
/// # Safety
/// Caller must guarantee `entry` and `user_sp` are valid user-space addresses.
#[cfg(target_arch = "riscv64")]
pub unsafe fn sret_to_user(entry: usize, user_sp: usize, satp: usize, seed_word: u64) -> ! {
    crate::asid::enter_user_barrier();
    let satp = crate::asid::enter_user_root(satp);
    let tag = ARCH.user_frame_tag(crate::scheduler::current_is_foreign());
    ARCH.user_entry_prepare(satp);
    let sspie: usize = 1 << 5; // SPIE bit — interrupts enabled in U-mode
    core::arch::asm!(
        // Mask interrupts before writing sepc so an intervening trap cannot overwrite it.
        "csrw  sstatus, {sspie}",   // SPP=0 (U-mode), SPIE=1, SIE=0
        "csrw  sepc, {entry}",      // sepc = user entry point
        "csrw  sscratch, sp",       // sscratch = kernel SP (for re-entry)
        "sd    {tag}, {tag_off}(sp)",
        "csrw  satp, {satp}",       // switch page table
        "sfence.vma zero, zero",
        "mv    sp, {user_sp}",      // switch to user stack
        // Only sp, tp and the seed argument survive entry into the new image.
        "li ra,0", "li gp,0",
        "li t0,0","li t1,0","li t2,0","li t3,0","li t4,0","li t5,0","li t6,0",
        "li s0,0","li s1,0","li s2,0","li s3,0","li s4,0","li s5,0",
        "li s6,0","li s7,0","li s8,0","li s9,0","li s10,0","li s11,0",
        "li a0,0","li a1,0","li a3,0",
        "li a4,0","li a5,0","li a6,0","li a7,0",
        "sret",
        entry   = in(reg) entry,
        sspie   = in(reg) sspie,
        satp    = in(reg) satp,
        user_sp = in(reg) user_sp,
        in("a2") seed_word,
        tag     = in(reg) tag,
        tag_off = const USER_FRAME_TAG_OFF,
        options(noreturn),
    )
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
unsafe extern "C" {
    #[link_name = "aarch64_enter_user"]
    fn enter_user(entry: u64, user_sp: u64, root: u64, seed_word: u64) -> !;
    #[link_name = "aarch64_enter_user_forked"]
    fn enter_user_forked(entry: u64, root: u64, regs: *const crate::task::UserRegs) -> !;
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
unsafe extern "C" {
    #[link_name = "x86_64_enter_user"]
    fn enter_user(entry: u64, user_sp: u64, root: u64, seed_word: u64) -> !;
    #[link_name = "x86_64_enter_user_forked"]
    fn enter_user_forked(entry: u64, root: u64, regs: *const crate::task::UserRegs) -> !;
}

/// # Safety
/// The selected table must map the entry executable and stack writable in user mode.
/// A zero root keeps the installed table.
#[cfg(all(target_os = "none", any(target_arch = "aarch64", target_arch = "x86_64")))]
pub unsafe fn sret_to_user(entry: usize, user_sp: usize, satp: usize, seed_word: u64) -> ! {
    crate::asid::enter_user_barrier();
    let satp = crate::asid::enter_user_root(satp);
    // SAFETY: the caller supplies the executable entry and writable stack in this root.
    unsafe { enter_user(entry as u64, user_sp as u64, satp as u64, seed_word) }
}

/// Any further ISA: not ported.
#[cfg(all(target_os = "none", not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64"))))]
pub unsafe fn sret_to_user(_entry: usize, _user_sp: usize, _satp: usize, _seed_word: u64) -> ! {
    todo!("sret_to_user: not ported to this ISA")
}

/// Restore the child's user registers, with zero as the fork result.
///
/// # Safety
/// The entry, root and registers must describe the same published child.
/// The register image must remain readable after switching roots.
#[cfg(target_arch = "riscv64")]
pub unsafe fn sret_to_user_forked(entry: usize, satp: usize, regs: &crate::task::UserRegs) -> ! {
    crate::asid::enter_user_barrier();
    let satp = crate::asid::enter_user_root(satp);
    let tag = ARCH.user_frame_tag(crate::scheduler::current_is_foreign());
    ARCH.user_entry_prepare(satp);
    let sspie: usize = 1 << 5; // SPIE — interrupts enabled in U-mode, SPP=0
    let base = regs.as_ptr();
    core::arch::asm!(
        // Mask interrupts before setting sepc. A trap would replace the child's resume PC.
        "csrw  sstatus, {sspie}",
        "csrw  sepc, {entry}",
        "csrw  sscratch, sp",        // kernel SP, for the next trap's re-entry
        "sd    {tag}, {tag_off}(sp)", // the frame tag, as in `sret_to_user`
        "csrw  satp, {satp}",
        "sfence.vma zero, zero",
        // t0 is the base pointer from here on; it is reloaded from its own
        // slot as the very last GPR so the block stays addressable throughout.
        "mv    t0, {base}",
        "ld    x1,   8(t0)",         // ra
        "ld    x2,  16(t0)",         // sp  — user stack, from the frame itself
        "ld    x3,  24(t0)",         // gp
        "ld    x4,  32(t0)",         // tp — the parent's own; see the doc above
        "ld    x6,  48(t0)",         // t1
        "ld    x7,  56(t0)",         // t2
        "ld    x8,  64(t0)",         // s0/fp
        "ld    x9,  72(t0)",         // s1
        "ld    x10, 80(t0)",         // a0 (overwritten with 0 below)
        "ld    x11, 88(t0)",         // a1
        "ld    x12, 96(t0)",         // a2
        "ld    x13, 104(t0)",        // a3
        "ld    x14, 112(t0)",        // a4
        "ld    x15, 120(t0)",        // a5
        "ld    x16, 128(t0)",        // a6
        "ld    x17, 136(t0)",        // a7
        "ld    x18, 144(t0)",        // s2
        "ld    x19, 152(t0)",        // s3
        "ld    x20, 160(t0)",        // s4
        "ld    x21, 168(t0)",        // s5
        "ld    x22, 176(t0)",        // s6
        "ld    x23, 184(t0)",        // s7
        "ld    x24, 192(t0)",        // s8
        "ld    x25, 200(t0)",        // s9
        "ld    x26, 208(t0)",        // s10
        "ld    x27, 216(t0)",        // s11
        "ld    x28, 224(t0)",        // t3
        "ld    x29, 232(t0)",        // t4
        "ld    x30, 240(t0)",        // t5
        "ld    x31, 248(t0)",        // t6
        "ld    x5,  40(t0)",         // t0 — base register, restored last
        "li    a0, 0",               // fork() returns 0 in the child
        "sret",
        entry = in(reg) entry,
        sspie = in(reg) sspie,
        satp  = in(reg) satp,
        base  = in(reg) base,
        tag   = in(reg) tag,
        tag_off = const USER_FRAME_TAG_OFF,
        options(noreturn),
    )
}

/// # Safety
/// The entry, root and saved registers must describe the same published child.
#[cfg(all(target_os = "none", any(target_arch = "aarch64", target_arch = "x86_64")))]
pub unsafe fn sret_to_user_forked(entry: usize, satp: usize, regs: &crate::task::UserRegs) -> ! {
    crate::asid::enter_user_barrier();
    let satp = crate::asid::enter_user_root(satp);
    // SAFETY: the caller supplies the published register image for this entry and root.
    unsafe { enter_user_forked(entry as u64, satp as u64, regs) }
}

/// Any further ISA: not ported.
#[cfg(all(target_os = "none", not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64"))))]
pub unsafe fn sret_to_user_forked(_entry: usize, _satp: usize, _regs: &crate::task::UserRegs) -> ! {
    todo!("sret_to_user_forked: not ported to this ISA")
}

/// Lowest kernel-context address accepted by the user-copy routines. A riscv64 kernel that maps RAM from 0 at its own address (no `RV_LINEAR_HIGH`) is the one layout with
/// kernel memory below the ceiling: no floor there.
const KERNEL_CTX_FLOOR: usize = kernel_ctx::floor(RAM_BASE, USER_STACK_TOP, <azos_arch::ArchImpl as ArchPlatform>::KERNEL_BELOW_USER_CEILING);

#[path = "kernel_ctx.rs"]
pub mod kernel_ctx;

static KERNEL_CTX_REFUSALS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// Refusals that were also printed: the first few say who, the rest only count.
const KERNEL_CTX_REFUSALS_LOGGED: u32 = 4;

#[cfg(feature = "ktest")]
static KTEST_RAW_KERNEL_CTX: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// ktest only: stop enforcing [`KERNEL_CTX_FLOOR`] (`on`), or enforce it again.
#[cfg(feature = "ktest")]
pub fn ktest_raw_kernel_ctx(on: bool) {
    KTEST_RAW_KERNEL_CTX.store(on, core::sync::atomic::Ordering::Relaxed);
}

/// Refusals of a user-range address by a task with no user page table, since boot.
pub fn kernel_ctx_refusals() -> u32 {
    KERNEL_CTX_REFUSALS.load(core::sync::atomic::Ordering::Relaxed)
}

/// Reject user-range pointers when the caller has no user page table.
#[inline(always)]
fn kernel_ctx_addr_ok(addr: usize, len: usize, op: &'static str) -> bool {
    #[cfg(feature = "ktest")]
    if KTEST_RAW_KERNEL_CTX.load(core::sync::atomic::Ordering::Relaxed) {
        return true;
    }
    kernel_ctx::addr_ok(addr, KERNEL_CTX_FLOOR) || kernel_ctx_refuse(addr, len, op)
}

#[cold]
#[inline(never)]
fn kernel_ctx_refuse(addr: usize, len: usize, op: &'static str) -> bool {
    use core::sync::atomic::Ordering;
    let n = KERNEL_CTX_REFUSALS.fetch_add(1, Ordering::Relaxed);
    // percpu-hint: the cpu in the refusal log line is display only
    // Not from inside a critical section: the console lock is not ours to take there.
    if n < KERNEL_CTX_REFUSALS_LOGGED && !azos_sync::preempt::disabled() {
        azos_records::kwarn!(
            "[COPYOUT] {} refused: user-range VA {:#x}+{} from a task with no user page table \
             (cpu {}, tid {} \"{}\", proc {}, satp {:#x}, kernel root {:#x}, user_pt now {:#x})",
            op, addr, len,
            crate::smp::current_cpu_id(), crate::current_task_tid(), crate::current_task_name(),
            crate::scheduler::current_proc_tid(),
            crate::scheduler::current_task_satp(), crate::scheduler::kernel_task_satp(),
            crate::scheduler::current_user_pt(),
        );
    }
    false
}

impl uaccess::RunningSpace for crate::scheduler::Current {
    #[inline(always)]
    fn root() -> usize {
        crate::scheduler::current_user_pt()
    }
    #[inline(always)]
    fn kernel_may_use(addr: usize, len: usize, op: &'static str) -> bool {
        kernel_ctx_addr_ok(addr, len, op)
    }
}

#[inline]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn child_resume_pc(sepc: u64) -> u64 {
    ARCH.syscall_resume_pc(sepc)
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
pub enum ForkRefusalSite {
    /// Parent is a kernel task (`current_user_pt() == 0`) — cannot fork.
    KernelTask = 0,
    /// `vmm::fork_cow` returned `Err` (COW page-table setup failed).
    CowFailed = 1,
    /// The child's user layout collides with a kernel page-table slot.
    KernelSlotCollision = 2,
    PoolExhausted = 3,
    TidLookupMiss = 4,
    ForkCtxIdentityMiss = 5,
    /// The parent is `mem = "locked"`; a locked task never forks.
    MemLocked = 6,
    /// The child's page tables alone exceed the budget it would
    /// inherit.
    MemBudget = 7,
    SpaceExhausted = 8,
    CloneInvariant = 9,
    Instances = 10,
}

#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
const FORK_REFUSAL_SITES: usize = 11;

#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
static FORK_REFUSAL_COUNTS: [core::sync::atomic::AtomicU32; FORK_REFUSAL_SITES] = [
    core::sync::atomic::AtomicU32::new(0),
    core::sync::atomic::AtomicU32::new(0),
    core::sync::atomic::AtomicU32::new(0),
    core::sync::atomic::AtomicU32::new(0),
    core::sync::atomic::AtomicU32::new(0),
    core::sync::atomic::AtomicU32::new(0),
    core::sync::atomic::AtomicU32::new(0),
    core::sync::atomic::AtomicU32::new(0),
    core::sync::atomic::AtomicU32::new(0),
    core::sync::atomic::AtomicU32::new(0),
    core::sync::atomic::AtomicU32::new(0),
];

#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn fork_refusal_site_name(site: ForkRefusalSite) -> &'static str {
    match site {
        ForkRefusalSite::KernelTask => "kernel-task",
        ForkRefusalSite::CowFailed => "cow-failed",
        ForkRefusalSite::KernelSlotCollision => "kernel-slot-collision",
        ForkRefusalSite::PoolExhausted => "pool-exhausted",
        ForkRefusalSite::TidLookupMiss => "tid-lookup-miss",
        ForkRefusalSite::ForkCtxIdentityMiss => "fork-ctx-identity-miss",
        ForkRefusalSite::MemLocked => "mem-locked",
        ForkRefusalSite::MemBudget => "mem-budget",
        ForkRefusalSite::SpaceExhausted => "space-exhausted",
        ForkRefusalSite::CloneInvariant => "clone-invariant",
        ForkRefusalSite::Instances => "row-instances",
    }
}

/// Count this refusal and log the first occurrence at its site. Returns -1.
#[inline]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn note_fork_refusal(site: ForkRefusalSite) -> i64 {
    let c = &FORK_REFUSAL_COUNTS[site as usize];
    let prev = c.load(core::sync::atomic::Ordering::Relaxed);
    c.store(prev.saturating_add(1), core::sync::atomic::Ordering::Relaxed);
    if prev == 0 {
        azos_records::kprintln!(
            "[FORK] refusal site first hit: {}",
            fork_refusal_site_name(site),
        );
    }
    -1
}

#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
const CLONE_INVARIANT_WARNINGS: u32 = 4;

#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
pub fn note_clone_invariant() {
    let seen = FORK_REFUSAL_COUNTS[ForkRefusalSite::CloneInvariant as usize].load(core::sync::atomic::Ordering::Relaxed);
    if seen < CLONE_INVARIANT_WARNINGS {
        azos_records::kwarn!("[FORK] refused: the parent's records and leaves disagree");
    }
    note_fork_refusal(ForkRefusalSite::CloneInvariant);
}

#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
pub fn fork_refusal_counts() -> [u32; FORK_REFUSAL_SITES] {
    core::array::from_fn(|i| {
        FORK_REFUSAL_COUNTS[i].load(core::sync::atomic::Ordering::Relaxed)
    })
}

/// Fork the current user process. The child resumes with zero as its syscall result.
#[cfg(feature = "personality-foreign")]
pub fn sys_fork_impl(sepc: u64, user_sp: u64, regs: &crate::task::UserRegs) -> i64 {
    sys_fork_impl_hooked(sepc, user_sp, regs, &mut |_| Ok(()))
}

/// Run the setup hook before publishing the child. A refused setup returns the hook's error.
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
pub fn sys_fork_impl_hooked(
    sepc: u64,
    user_sp: u64,
    regs: &crate::task::UserRegs,
    before_release: &mut dyn FnMut(u32) -> Result<(), i64>,
) -> i64 {
    let t_fork = crate::prof::t();
    let r = fork_hooked_inner(sepc, user_sp, regs, before_release);
    crate::prof::add(0, t_fork);
    r
}

#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn fork_hooked_inner(
    sepc: u64,
    user_sp: u64,
    regs: &crate::task::UserRegs,
    before_release: &mut dyn FnMut(u32) -> Result<(), i64>,
) -> i64 {
    let Some(parent) = crate::scheduler::current_aspace() else {
        return note_fork_refusal(ForkRefusalSite::KernelTask);
    };

    if crate::scheduler::current_mem_locked() {
        return note_fork_refusal(ForkRefusalSite::MemLocked);
    }

    let _ = crate::scheduler::take_current_pt_build();
    let t_ph = crate::prof::t();
    let concurrent = crate::scheduler::current_slot().is_some_and(|i| crate::group::lead_of_idx(i) != 0);
    // Hold the parent's mappings stable through descriptor setup in before_release.
    let (child_pt, fork_hold) = match vmm::fork_cow_shared_held(parent, concurrent) {
        Ok(r) => r,
        Err(_) => {
            let _ = crate::scheduler::take_current_pt_build();
            return note_fork_refusal(ForkRefusalSite::CowFailed);
        }
    };
    crate::prof::add(1, t_ph);
    let child_charge = 1u32.saturating_add(crate::scheduler::take_current_pt_build());
    let (parent_limit, _) = crate::scheduler::current_mem_policy();
    if parent_limit != 0 && child_charge > parent_limit {
        crate::scheduler::note_mm_quota_refusal();
        vmm::destroy_user_pagetable(child_pt);
        return note_fork_refusal(ForkRefusalSite::MemBudget);
    }

    // Detect collisions before sharing the kernel tables, as at exec.
    let t_ph = crate::prof::t();
    if let Some((vpn2, vpn1)) = vmm::kernel_entry_collision(child_pt) {
        azos_records::kwarn!(
            "[FORK] refused: child occupies kernel slot VPN2={} VPN1={}",
            vpn2, vpn1,
        );
        vmm::destroy_user_pagetable(child_pt);
        return note_fork_refusal(ForkRefusalSite::KernelSlotCollision);
    }
    vmm::copy_kernel_entries_to_user(child_pt);
    crate::prof::add(2, t_ph);
    let Some(child_space) = aspace::create(child_pt) else {
        vmm::destroy_user_pagetable(child_pt);
        return note_fork_refusal(ForkRefusalSite::SpaceExhausted);
    };
    // The child has the parent's vDSO leaves, so it has them at the parent's base.
    child_space.set_vdso_base(parent.vdso_base());
    child_space.inherit_high(parent);
    child_space.inherit_returned(parent);
    let (stack_lo, stack_hi) = parent.lazy_stack();
    child_space.set_lazy_stack(stack_lo, stack_hi);

    let parent_brk = crate::scheduler::update_user_brk(0);
    let parent_mmap_low = crate::scheduler::update_user_mmap_low(0);

    // The child inherits base priority and scheduling class. A temporary donation stays with the parent.
    let t_ph = crate::prof::t();
    let (child_prio, child_class) = crate::scheduler::current_sched_params();
    // Claim the row before allocating a task. Once published, the child's exit releases the claim.
    let parent_row = crate::scheduler::current_proc_mem_row();
    if !crate::scheduler::row_claim_for_fork(parent_row) {
        let live = crate::scheduler::row_live(parent_row);
        let n = crate::scheduler::note_mm_instance_refusal();
        azos_records::kwarn!(
            "[MEM] fork REFUSED: its row already has {} of {} live instance(s) (instance refusals: {})",
            live, crate::scheduler::row_cap(parent_row), n,
        );
        aspace::destroy(child_space);
        return note_fork_refusal(ForkRefusalSite::Instances);
    }
    // Held: it runs, and can end, only once it has its context or is given up.
    let mut held = match crate::scheduler::held::HeldChild::create(
        "forked", child_prio, -1,
        crate::filter::TaskInit {
            class_raw: Some(child_class),
            // A fork from a thread is its process's child.
            parent: crate::scheduler::current_proc_tid(),
            abi: crate::scheduler::current_abi(),
            ..crate::filter::TaskInit::default()
        },
    ) {
        Some(held) => held,
        None => {
            aspace::destroy(child_space);
            crate::scheduler::row_release(parent_row);
            return note_fork_refusal(ForkRefusalSite::PoolExhausted);
        }
    };
    let (child_idx, child_tid) = (held.slot(), held.tid());
    crate::scheduler::set_task_mem_row(child_idx, parent_row);
    if let Some(parent) = crate::scheduler::current_domain() {
        crate::domain::count_objects_with(crate::scheduler::task_domain(child_idx), parent);
    }

    crate::prof::add(3, t_ph);
    let t_ph = crate::prof::t();
    let child_satp = crate::asid::new_root_word(child_pt) as u64;
    crate::scheduler::set_task_user_info(child_idx, child_satp, Some(child_space), parent_brk, parent_mmap_low);
    // A refused charge ends the child as a refused setup does: its slot already owns the space and the row.
    let charged = crate::scheduler::set_task_mem(child_idx, parent_limit, crate::scheduler::current_mem_ceiling(), false, child_charge)
        .map_err(|why| note_fork_refusal(match why {
            crate::scheduler::MemRefusal::OverBudget => ForkRefusalSite::MemBudget,
            crate::scheduler::MemRefusal::NoTask => ForkRefusalSite::TidLookupMiss,
        }));
    crate::scheduler::set_task_kmem_kib(child_idx, crate::scheduler::current_kmem_kib());

    let parent_filter = crate::scheduler::current_syscall_filter();
    crate::scheduler::set_task_syscall_filter(child_idx, parent_filter);
    #[cfg(feature = "personality-foreign")]
    crate::foreign::inherit_from_current(child_idx);
    crate::prof::add(4, t_ph);

    // Inherited descriptors must get the parent's exact slots before any new grants.
    let t_ph = crate::prof::t();
    let refused = charged.and_then(|()| before_release(child_tid)).err();
    drop(fork_hold);
    if let Some(why) = refused {
        held.abandon();
        return why;
    }
    crate::prof::add(5, t_ph);
    let t_ph = crate::prof::t();

    crate::scheduler::invoke_task_fork_hook(crate::current_task_tid(), child_tid);
    crate::prof::add(6, t_ph);
    let t_ph = crate::prof::t();

    crate::fp::fork_copy(child_idx, child_tid);
    // The child returns through frames its parent signed: same PAC keys.
    crate::pac::inherit_from_current(child_idx);

    if !held.release(child_resume_pc(sepc), user_sp, child_satp, regs) {
        return note_fork_refusal(ForkRefusalSite::ForkCtxIdentityMiss);
    }

    crate::prof::add(7, t_ph);
    child_tid as i64
}

/// Create a thread sharing its process's address space, Domain and descriptor table.
/// An absent TLS value preserves the saved thread pointer. Run before_release before first user entry.
/// A refused hook stops the child. On success return its TID. If ctid is set, exit clears and wakes that word.
pub fn thread_create_impl(
    entry: u64,
    stack: u64,
    tls: Option<u64>,
    ctid: u64,
    regs: &crate::task::UserRegs,
    arg: Option<u64>,
    before_release: &mut dyn FnMut(u32) -> bool,
) -> i64 {
    const AGAIN: i64 = azos_abi::error::Status::Again.to_syscall_ret();
    let space = crate::scheduler::current_aspace();
    let satp = crate::scheduler::current_task_satp();
    if space.is_none() || stack == 0 {
        return -1;
    }
    // arch-only: a non-canonical FS base (`wrmsr`) or RIP (`iretq`) faults in
    // ring 0; elsewhere a bad thread pointer or pc faults in user mode.
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    if tls.is_some_and(|t| !azos_arch::cpu::is_user_tls_base(t))
        || !azos_arch::cpu::is_canonical_user(entry)
    {
        return -1;
    }
    let Some(me_idx) = crate::scheduler::current_slot() else { return -1 };
    let me = crate::current_task_tid();
    let leader = crate::group::proc_of(me_idx, me);
    let Some(leader_idx) = crate::idx_for_tid(leader) else { return -1 };
    if crate::group::exiting(leader).is_some() || !crate::group::admit(leader, leader_idx) {
        return AGAIN;
    }
    let (prio, class) = crate::scheduler::current_sched_params();
    // Held: it runs, and can end, only once it has its context or is given up. From `join` on, its exit gives its place in the group back.
    let mut held = match crate::scheduler::held::HeldChild::create(
        "thread", prio, -1,
        crate::filter::TaskInit {
            class_raw: Some(class),
            // A thread is nobody's child: its exit posts no notice.
            parent: 0,
            abi: crate::scheduler::current_abi(),
            #[cfg(feature = "personality-state")]
            personality_state: crate::scheduler::current_personality_state(),
            syscall_filter: Some(crate::scheduler::current_syscall_filter()),
            domain: if cfg!(feature = "threads-private-table-canary") {
                None
            } else {
                Some(crate::scheduler::task_domain(me_idx))
            },
            ..crate::filter::TaskInit::default()
        },
    ) {
        Some(held) => held,
        None => {
            crate::group::unadmit(leader, leader_idx);
            return AGAIN;
        }
    };
    let (child_idx, child) = (held.slot(), held.tid());
    let unlisted = !crate::group::join(child_idx, leader);
    crate::scheduler::set_task_thread_info(child_idx, satp, space);
    crate::group::set_clear_tid(child_idx, ctid);
    if !before_release(child) || unlisted {
        held.cancel();
        return AGAIN;
    }
    crate::fp::fork_copy(child_idx, child);
    #[cfg(feature = "personality-foreign")]
    crate::foreign::inherit_from_current(child_idx);
    // A thread shares its process's address space, so its PAC keys.
    crate::pac::inherit_from_current(child_idx);
    let mut r = *regs;
    let tls = if cfg!(feature = "threads-tls-canary") { None } else { tls };
    // On aarch64 the creator supplies no register snapshot. Set the native thread argument explicitly.
    let arg = if cfg!(feature = "thread-regs-canary") { None } else { arg };
    ARCH.fork_regs_thread_start(&mut r, stack, tls, arg);
    if !held.release(entry, stack, satp, &r) {
        return AGAIN;
    }
    child as i64
}

#[cfg(feature = "personality-linux")]
pub fn resume_pc_after(sepc: u64) -> u64 {
    child_resume_pc(sepc)
}

pub(crate) fn fork_child_entry(_arg: usize) {
    let t_entry = crate::prof::t();
    // Its creator queued it with its context in place (`HeldChild::release`).
    let Some((entry, _user_sp, satp, regs)) = crate::scheduler::take_current_task_fork_ctx() else {
        crate::scheduler::task_exit_with_code(-1)
    };
    #[cfg(feature = "threads-late-start-canary")]
    if crate::domain_shared(crate::current_task_tid()) {
        let started = azos_time::now();
        while azos_time::now().wrapping_sub(started) < azos_time::TIMER_FREQ / 10 {
            crate::task_yield();
        }
    }
    crate::scheduler::exit_if_forced();
    crate::prof::add(16, t_entry);
    // The saved stack pointer is part of the copied register file.
    // SAFETY: the child consumed its published context and copied the registers onto its stack.
    unsafe { sret_to_user_forked(entry as usize, satp as usize, &regs); }
}

/// Linux mmap window between the break ceiling and the vDSO.
pub(crate) const USER_MMAP_FLOOR: usize = USER_LOW_MAX;
pub(crate) const USER_MMAP_CEILING: usize = vdso::VDSO_USER_BASE;
const _: () = assert!(USER_MMAP_FLOOR + ASLR_MMAP_SPAN < USER_MMAP_CEILING);
const _: () = assert!(USER_MMAP_CEILING + PAGE_SIZE <= azos_abi::foreign::RUNTIME_BASE);

/// Lowest address reserved for the largest permitted stack, at the lowest place `USER_ASLR` gives it.
const USER_STACK_FLOOR: usize = USER_STACK_TOP - ASLR_STACK_SPAN - USER_STACK_MAX;

/// Install the executable vDSO and record its base. A missing data page permits syscall fallback.
pub(crate) fn map_vdso(space: azos_mm::aspace::SpaceRef, base: usize) -> Option<u32> {
    let root = space.root();
    let _ = crate::scheduler::take_current_pt_build();
    let code = vdso::code_page_phys();
    let code_va = base.wrapping_add(azos_abi::vdso::VDSO_CODE_OFFSET);
    let code_mapped = code != 0
        && azos_abi::vdso::is_vdso_base(base)
        && VDSO_FITS_BELOW_USER_CEILING
        && vmm::user_range_vacant(root, code_va, code_va + PAGE_SIZE)
        && vmm::map(root, code_va, code, PagePerms { accessed: true, ..PagePerms::USER_RX }).is_ok();
    if !code_mapped {
        let _ = crate::scheduler::take_current_pt_build();
        azos_records::kwarn!("[EXEC] refused: the vDSO code page is not mapped at {:#x}", code_va);
        return None;
    }
    space.set_vdso_base(base);
    let vdso_phys = vdso::vdso_phys();
    if vdso_phys == 0 {
        return Some(crate::scheduler::take_current_pt_build());
    }
    let va = base;
    let recorded = if vmm::user_range_vacant(root, va, va + PAGE_SIZE) {
        azos_mm::pager::reserve_phys(space, va, va + PAGE_SIZE, false, vdso_phys, MemType::WB, true)
    } else {
        Err(azos_mm::mapping::MapError::Overlap)
    };
    let mapped = recorded.is_ok() && vmm::map_phys(root, va, vdso_phys, 1, false, MemType::WB).is_ok();
    let built = crate::scheduler::take_current_pt_build();
    if mapped && vmm::translate(root, va) == Some(vdso_phys) {
        if cfg!(feature = "spawn-log") {
            azos_records::kprintln!("[VDSO] mapped: user VA {:#x} -> PA {:#x} (readback OK)", va, vdso_phys);
        }
        return Some(built);
    }
    azos_records::kwarn!(
        "[VDSO] not mapped at user VA {:#x} (record {:?}, readback {:?}) -- falling back to the ecall path",
        va, recorded, vmm::translate(root, va),
    );
    let _ = azos_mm::pager::release_range(space, va, va + PAGE_SIZE);
    Some(built)
}

const _: () = assert!(
    USER_LOW_MAX <= azos_abi::vdso::VDSO_WINDOW_BASE
        && MODULE_WINDOW_CEILING <= azos_abi::vdso::VDSO_WINDOW_BASE
        && vdso::VDSO_USER_BASE + (1 << azos_abi::vdso::VDSO_SLOT_SHIFT) <= USER_STACK_FLOOR
);

/// The largest region a row may declare, in bytes (Kconfig `LOCKED_HUGE_MAX_MIB`).
const MAX_HUGE_BYTES: usize = azos_limits::LOCKED_HUGE_MAX_MIB as usize * 1024 * 1024;

/// Huge-leaf-aligned base for boot-reserved arenas, below the stack and above the mmap window.
pub const LOCKED_ARENA_VA: usize = {
    let raw = USER_STACK_TOP - ASLR_STACK_SPAN - 2 * MAX_HUGE_BYTES;
    let floor = azos_abi::foreign::RUNTIME_LIMIT;
    let base = if raw < floor { floor } else { raw };
    (base + vmm::MEGA_SIZE - 1) & !(vmm::MEGA_SIZE - 1)
};
const _: () = assert!(
    !azos_limits::LOCKED_HUGE_LEAVES || LOCKED_ARENA_VA + MAX_HUGE_BYTES <= USER_STACK_FLOOR,
    "the largest mem_huge_mib region must fit between the Linux runtime's window and the user stack: lower LOCKED_HUGE_MAX_MIB",
);

/// Install the row's arena with huge writable, non-executable leaves. Roll back the record on refusal.
pub fn install_locked_arena(space: aspace::SpaceRef, spec: &MemSpec) -> Result<(usize, usize), &'static str> {
    if !azos_limits::LOCKED_HUGE_LEAVES {
        return Err("this kernel was built without LOCKED_HUGE_LEAVES");
    }
    if !spec.locked {
        return Err("the row is not mem = \"locked\"");
    }
    let (pa, bytes) = crate::scheduler::row_arena(spec.row).ok_or("no region was reserved for the row at boot")?;
    if bytes != spec.huge_mib as usize * 1024 * 1024 {
        return Err("the reserved region is not the size the row declares");
    }
    let va = LOCKED_ARENA_VA;
    if va.checked_add(bytes).map_or(true, |end| end > USER_STACK_FLOOR) {
        return Err("the region does not fit below the user stack");
    }
    if !vmm::user_range_vacant(space.root(), va, va + bytes) {
        return Err("something is mapped where the region goes");
    }
    if CANARY_ARENA_ZERO_EARLY.load(core::sync::atomic::Ordering::Relaxed) {
        zero_locked_region(spec.row);
    }
    azos_mm::pager::reserve_phys(space, va, va + bytes, true, pa, MemType::WB, false)
        .map_err(|_| "the address space has no record for the region")?;
    let flags = vmm::phys_leaf_perms(true, MemType::WB);
    #[cfg(not(feature = "huge-leaves-canary"))]
    let mapped = vmm::map_user_mega_range(space.root(), va, pa, bytes, flags);
    #[cfg(feature = "huge-leaves-canary")]
    let mapped = {
        let mut r = Ok(());
        let mut off = 0;
        while off < bytes && r.is_ok() {
            r = vmm::map(space.root(), va + off, pa + off, flags);
            off += PAGE_SIZE;
        }
        r
    };
    if mapped.is_err() {
        let _ = azos_mm::pager::release_range(space, va, va + bytes);
        return Err("the page table refused the mapping");
    }
    Ok((va, bytes))
}

pub static CANARY_ARENA_ZERO_EARLY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Clear the previous instance's bytes only once exec can no longer fail.
fn zero_locked_region(row: u16) {
    if let Some((pa, bytes)) = crate::scheduler::row_arena(row) {
        // SAFETY: the row's pinned region, in the kernel's map of RAM.
        unsafe { core::ptr::write_bytes(azos_mm::addr::phys_to_virt(pa) as *mut u8, 0, bytes) };
    }
}

/// Count huge leaves and page mappings and check translations at the start, middle and end.
fn report_locked_arena(user_pt: usize, row: u16, va: usize, bytes: usize) {
    let pa = crate::scheduler::row_arena(row).map_or(0, |r| r.0);
    let (mut leaves, mut paged, mut other) = (0usize, 0usize, 0usize);
    let mut off = 0;
    while off < bytes {
        match vmm::leaf_level(user_pt, va + off) {
            Some(1) => leaves += 1,
            Some(0) => paged += 1,
            _ => other += 1,
        }
        off += vmm::MEGA_SIZE;
    }
    let walk_ok = [0, bytes / 2 + PAGE_SIZE + 8, bytes - 8]
        .iter()
        .all(|&k| vmm::translate_user(user_pt, va + k, true) == Some(pa + k));
    azos_records::kprintln!(
        "[HUGE] row {} region {:#x}+{} MiB at pa {:#x}: {} of {} 2 MiB slots are level-1 leaves, {} page-mapped, {} unmapped; user walk {}",
        row.saturating_sub(1), va, bytes >> 20, pa, leaves, bytes / vmm::MEGA_SIZE, paged, other,
        if walk_ok { "ok" } else { "MISMATCH" },
    );
}

/// Map the recorded shared frames. On failure the caller's record owns any partial mappings.
/// Leave zero frame entries unmapped for fault-time restoration.
pub fn shm_map_at(va: usize, phys_pages: &[usize], rw: bool) -> bool {
    let user_pt = crate::scheduler::current_user_pt();
    if user_pt == 0 || phys_pages.is_empty() {
        return false;
    }
    shm_map_leaves(user_pt, va, phys_pages, rw)
}

fn shm_map_leaves(user_pt: usize, va: usize, phys_pages: &[usize], rw: bool) -> bool {
    let flags = if rw {
        PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RW }
    } else {
        PagePerms { accessed: true, dirty: true, ..PagePerms::USER_RO }
    };
    // Skip swapped-out frames. Their first access restores them.
    let mut i = 0;
    while i < phys_pages.len() {
        if phys_pages[i] == 0 {
            i += 1;
            continue;
        }
        let end = phys_pages[i..].iter().position(|&p| p == 0).map_or(phys_pages.len(), |n| i + n);
        if vmm::map_contig_range(user_pt, va + i * azos_arch::PAGE_SIZE, &phys_pages[i..end], flags).is_err() {
            return false;
        }
        i = end;
    }
    true
}
