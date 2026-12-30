// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Load an ELF and hold its child off the run queues while the caller prepares it.

extern crate alloc;

mod buffer;
pub use buffer::SpawnBuffer;
pub(crate) mod stack;

use crate::filter::{SyscallFilter, TaskInit};
use crate::process::load_elf;
use crate::process::start_seed::{seed_va, write_start_seed};
use crate::scheduler::held::HeldChild;
use azos_mm::{uaccess, vmm};

/// The creator's one-shot authority to start this image. Dropping it cancels the spawn.
#[must_use = "release the prepared child to start it"]
pub struct SpawnPrepared {
    held: HeldChild,
    entry: u64,
    user_sp: u64,
    satp: u64,
    user_pt: usize,
    /// Handed over in `a1` (`x1`). 0 means none.
    startup: u64,
    seed_word: u64,
    aux: azos_image::ImageAux,
    /// Kept with the image's frames for the next spawn of the same bytes.
    brk: u64,
    stack: usize,
    /// Where the stack ends: the seed slot is just below it.
    stack_top: usize,
    relro: azos_mm::image_frames::SealedPages,
    zero: (usize, usize),
    aslr_delta: usize,
    native: bool,
    wide_va: bool,
    startup_pages: usize,
    /// `Some`: the stack below its top page is reserved there, so a block written into it takes its pages first.
    lazy_stack: Option<azos_mm::aspace::SpaceRef>,
    linux: bool,
    /// `Some`: the child starts at the ring-3 runtime, with the program entry in its auxiliary vector.
    rt_entry: Option<u64>,
    linux_stack: bool,
    /// Where the child has the vDSO data page: what its startup block names.
    vdso_base: usize,
}

impl SpawnPrepared {
    pub fn vdso_base(&self) -> usize {
        self.vdso_base
    }

    #[cfg(feature = "ktest")]
    pub fn ktest_start_args(&self) -> (u64, u64, u64) {
        (self.user_sp, self.startup, self.seed_word)
    }

    /// `(top, bytes)` of the stack the image asked for.
    #[cfg(feature = "ktest")]
    pub fn ktest_stack(&self) -> (usize, usize) {
        (self.stack_top, self.stack)
    }

    pub fn tid(&self) -> u32 {
        self.held.tid()
    }

    /// `false` when the block does not fit `max` or its stack pages cannot be had.
    pub fn write_startup(
        &mut self,
        max: usize,
        fill: &mut dyn FnMut(u64, &mut [u8]) -> Option<usize>,
    ) -> bool {
        let Some(base) = (seed_va(self.stack_top) as u64).checked_sub(max as u64).map(|p| p & !15) else { return false };
        let Some(mut buf) = SpawnBuffer::new(max) else { return false };
        let Some(n) = fill(base, &mut buf).filter(|&n| n <= max) else { return false };
        if !self.make_stack_room(base.saturating_sub(16)) || uaccess::copy_to_unpublished(self.user_pt, base as usize, &buf[..n]).is_none() {
            return false;
        }
        self.startup = base;
        self.user_sp = (base - 16) & !15;
        true
    }
}

impl SpawnPrepared {
    fn make_stack_room(&mut self, sp: u64) -> bool {
        if let Some(space) = self.lazy_stack {
            let lo = (sp as usize).max(self.stack_top - self.stack);
            if azos_mm::pager::take_range(space, lo, self.stack_top - azos_arch_api::PAGE_SIZE).is_err() {
                return false;
            }
        }
        stack::make_stack_room(self.tid(), self.user_pt, self.stack_top, self.stack, &mut self.startup_pages, sp)
    }

    pub fn is_linux(&self) -> bool {
        azos_limits::PERSONALITY_LINUX && self.linux
    }

    /// The kernel keeps no personality state for a ring-3 runtime.
    pub fn is_hosted(&self) -> bool {
        self.rt_entry.is_some()
    }

    pub fn personality(&self) -> azos_abi::personality::PersonalityId {
        if self.is_linux() {
            azos_abi::personality::PersonalityId::LINUX
        } else {
            azos_abi::personality::PersonalityId::NATIVE
        }
    }

    pub fn linux_stack_written(&self) -> bool {
        self.linux_stack
    }

    /// `sp` at `argc`, `a0` zero, `a1` zero unless `write_startup` ran first. `false` when it does not fit.
    #[cfg(feature = "personality-linux")]
    pub fn write_linux_stack(
        &mut self,
        argv: &[u8],
        argc: usize,
        env: &[u8],
        envc: usize,
        random: &[u8; 16],
    ) -> bool {
        // Hosted images keep their native startup block above the Linux stack.
        let top = if self.startup != 0 { self.user_sp } else { self.stack_top as u64 };
        let Some(bytes) = argv.len().checked_add(env.len()) else { return false };
        let Some(size) = azos_image::initial_stack_size(argc, envc, bytes) else { return false };
        let Some(base) = linux_stack_base(top, size) else { return false };
        if !self.make_stack_room(base) { return false; }
        let Some(sp) = write_linux_stack_into(self.user_pt, &self.aux, top, argv, argc, env, envc, random) else {
            return false;
        };
        self.user_sp = sp;
        self.linux_stack = true;
        true
    }
}

/// No task runs on `user_pt` yet. `None` when it does not fit or the pages are not mapped.
#[cfg(feature = "personality-linux")]
#[allow(clippy::too_many_arguments, reason = "one parameter per input of the Linux stack layout")]
pub fn write_linux_stack_into(
    user_pt: usize,
    aux: &azos_image::ImageAux,
    top: u64,
    argv: &[u8],
    argc: usize,
    env: &[u8],
    envc: usize,
    random: &[u8; 16],
) -> Option<u64> {
    let size = azos_image::initial_stack_size(argc, envc, argv.len().checked_add(env.len())?)?;
    let base = linux_stack_base(top, size)?;
    let mut buf = SpawnBuffer::new(size)?;
    let sp = azos_image::layout_initial_stack(&mut buf, base, argv, argc, env, envc, random, aux)?;
    uaccess::copy_to_unpublished(user_pt, sp as usize, &buf[(sp - base) as usize..])?;
    Some(sp)
}

pub(crate) fn linux_stack_base(top: u64, size: usize) -> Option<u64> {
    Some(top.checked_sub(16)?.checked_sub(size as u64)? & !15)
}

/// Stop the child before it runs a user instruction. The exit path releases what it was given.
pub fn spawn_abort(mut child: SpawnPrepared) -> bool {
    child.held.cancel()
}

pub enum ElfImage<'a> {
    Bytes(&'a [u8]),
    WithText(&'a [u8], &'a azos_mm::image_frames::ImagePages),
    /// `fill(user_pt, aslr_delta)` copies the segments and checks they hash to the digest the spawn was planned by.
    Streamed { hdr: &'a [u8], len: usize, digest: &'a [u8; 32], text: Option<&'a azos_mm::image_frames::ImagePages>, fill: &'a mut dyn FnMut(usize, usize) -> bool },
    /// Frames kept from an earlier spawn of the same bytes.
    Cached { pages: &'a azos_mm::image_frames::ImagePages, kept: KeptImage },
}

pub use azos_mm::image_frames::KeptImage;

pub(crate) fn kept_aux(kept: &KeptImage) -> azos_image::ImageAux {
    let a = kept.aux;
    azos_image::ImageAux { phdr: a[0], phent: a[1], phnum: a[2], entry: a[3], pagesz: a[4], sysinfo_ehdr: 0 }
}

/// Before anything writes into the child: the pages are still what the loader made of the verified bytes.
/// With ASLR only native text is kept. Private segments are filled and relocated anew.
pub fn capture_image(
    child: &SpawnPrepared,
    hdr: &[u8],
    max_frames: u32,
) -> Option<(azos_mm::image_frames::ImagePages, KeptImage)> {
    let pages = if crate::aslr_draw::STEP_BYTES != 0 {
        if !child.native { return None; }
        let header = crate::process::elf_bounds::parse_header(hdr, crate::process::EXPECTED_MACHINE)?;
        let addresses = crate::process::text_pages(hdr, header, child.aslr_delta);
        azos_mm::image_frames::capture_text(child.user_pt, addresses, max_frames)?
    } else {
        let (lo, hi) = crate::process::image_page_range(hdr)?;
        azos_mm::image_frames::capture(child.user_pt, lo, hi, child.zero, max_frames)?
    };
    let a = child.aux;
    Some((pages, KeptImage {
        entry: child.entry, brk: child.brk, stack: child.stack, relro: child.relro, zero: child.zero, wide_va: child.wide_va,
        aux: [a.phdr, a.phent, a.phnum, a.entry, a.pagesz],
    }))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SpawnError {
    BadImage,
    /// Built for an ABI this kernel does not serve.
    Abi,
    /// Built for this ABI before a program held the word for its vDSO: the launch says so by its name.
    OldBuild,
    /// Compiled for ISA features this machine does not give ring 3.
    Isa,
    /// A native image asks for a dynamic linker.
    Interp,
    /// A foreign image asks for a dynamic linker.
    ForeignInterp,
    NoTask,
    OverBudget,
    Instances,
    NoMemory,
}

impl From<crate::process::LoadError> for SpawnError {
    fn from(e: crate::process::LoadError) -> Self {
        match e {
            crate::process::LoadError::Abi(_) => SpawnError::Abi,
            crate::process::LoadError::OldBuild => SpawnError::OldBuild,
            crate::process::LoadError::Isa(_) => SpawnError::Isa,
            crate::process::LoadError::Interp => SpawnError::Interp,
            crate::process::LoadError::ForeignInterp => SpawnError::ForeignInterp,
            crate::process::LoadError::Image => SpawnError::BadImage,
        }
    }
}

/// `sched` is `(priority, class_raw)`. `None` is the scheduler default.
/// `affinity` is the initial pin, or -1. Admission may set the final pin before release.
/// `startup_block`: the caller writes the child's startup block ([`SpawnPrepared::write_startup`],
/// naming [`SpawnPrepared::vdso_base`]) before it releases it; only then may a native child's vDSO move.
/// The ASID `load_elf` took is not returned: `alloc_asid` is a counter with no release.
#[allow(clippy::too_many_arguments, reason = "one parameter per spawn input")]
pub fn spawn_prepare(
    elf: ElfImage<'_>,
    filter: SyscallFilter,
    name: &str,
    sched: Option<(u32, u8)>,
    mem: crate::process::MemSpec,
    personality: azos_abi::personality::PersonalityId,
    hosted: bool,
    affinity: i8,
    startup_block: bool,
    seat: crate::row_gate::Seat,
) -> Result<SpawnPrepared, SpawnError> {
    let linux = personality == azos_abi::personality::PersonalityId::LINUX;
    // Refused on an ISA whose Linux ABI the in-kernel table cannot translate, unless the ring-3 runtime hosts it.
    #[cfg(feature = "personality-linux")]
    let crate::linux_hooks::LinuxRuns { runs: lx_runs, in_kernel_table: lx_native } = crate::linux_hooks::runs();
    #[cfg(not(feature = "personality-linux"))]
    let (lx_runs, lx_native) = (false, false);
    if linux && !lx_runs {
        azos_records::kwarn!(
            "[SPAWN] REFUSED: {} -- a Linux row this kernel cannot run (PERSONALITY_LINUX={}, PERSONALITY_LINUX_RUNTIME={}, in-kernel table: {})",
            name, azos_limits::PERSONALITY_LINUX as u8, azos_limits::PERSONALITY_LINUX_RUNTIME as u8, lx_native as u8,
        );
        return Err(SpawnError::BadImage);
    }
    // A 2 MiB-leaf region is installed by exec. Spawning that row would start it without the region it was admitted with.
    if mem.huge_mib != 0 {
        azos_records::kwarn!(
            "[MEM] spawn REFUSED: {} -- its row has a 2 MiB-leaf region, which only exec installs",
            name,
        );
        return Err(SpawnError::BadImage);
    }
    // Unused unless the row makes the child a Linux task.
    let aux_of = |hdr: &[u8], delta: usize| {
        if !azos_limits::PERSONALITY_LINUX {
            return Default::default();
        }
        crate::process::image_aux_of(hdr, delta)
    };
    let (mut ctx, aux) = match elf {
        ElfImage::Bytes(b) => {
            let ctx = load_elf(b).map_err(SpawnError::from)?;
            let aux = aux_of(b, ctx.aslr_delta);
            (ctx, aux)
        }
        ElfImage::WithText(b, pages) => {
            let ctx = crate::process::load_bytes(b, Some(pages)).map_err(SpawnError::from)?;
            let aux = aux_of(b, ctx.aslr_delta);
            (ctx, aux)
        }
        ElfImage::Streamed { hdr, len, digest, fill, text } => {
            let ctx = crate::process::load_elf_hdr(hdr, len, digest, text).map_err(SpawnError::from)?;
            if !fill(ctx.user_pt as usize, ctx.aslr_delta) {
                vmm::destroy_user_pagetable(ctx.user_pt as usize);
                return Err(SpawnError::BadImage);
            }
            crate::process::sync_loaded_text(&ctx, hdr);
            let aux = aux_of(hdr, ctx.aslr_delta);
            (ctx, aux)
        }
        ElfImage::Cached { pages, kept } => (
            crate::process::load_elf_cached(pages, &kept).ok_or(SpawnError::BadImage)?,
            kept_aux(&kept),
        ),
    };
    let user_pt = ctx.user_pt as usize;
    let seed_word = if linux {
        0
    } else if let Some(word) = write_start_seed(user_pt, ctx.areas.stack_top) {
        word
    } else {
        vmm::destroy_user_pagetable(user_pt);
        return Err(SpawnError::NoMemory);
    };
    // Mapped after the image. Its frames count against the row's budget with the image's.
    #[cfg(feature = "personality-runtime")]
    let rt_entry = if hosted {
        match crate::foreign::attach_runtime(user_pt) {
            Some(a) => {
                ctx.frames = ctx.frames.saturating_add(a.frames);
                Some(a.entry)
            }
            None => {
                azos_records::kwarn!("[SPAWN] REFUSED: {} -- the Linux runtime could not be mapped", name);
                vmm::destroy_user_pagetable(user_pt);
                return Err(SpawnError::BadImage);
            }
        }
    } else {
        None
    };
    #[cfg(not(feature = "personality-runtime"))]
    let rt_entry: Option<u64> = {
        let _ = hosted;
        None
    };
    // The vDSO is recorded here. Every refusal below ends the address space.
    let Some(space) = azos_mm::aspace::create(user_pt) else {
        azos_records::kwarn!("[SPAWN] REFUSED: {} -- no memory for its address space object", name);
        vmm::destroy_user_pagetable(user_pt);
        return Err(SpawnError::NoMemory);
    };
    // An image without the ABI note finds its vDSO through its startup block, so it moves only when the caller writes one.
    let vdso_base = if startup_block && !linux {
        crate::aslr_draw::vdso_base_for(user_pt)
    } else {
        azos_abi::vdso::VDSO_USER_BASE
    };
    if let Err(why) = crate::process::seal_relro(space, &ctx, vdso_base) {
        let said = if why == crate::process::LoadError::OldBuild { crate::process::OLD_BUILD } else { "its read-only data could not be sealed" };
        azos_records::kwarn!("[SPAWN] REFUSED: {} -- {}", name, said);
        azos_mm::aspace::destroy(space);
        return Err(why.into());
    }
    crate::process::open_high_area(space, &ctx, mem.wide_va);
    let Some(built) = crate::process::map_vdso(space, vdso_base) else {
        azos_mm::aspace::destroy(space);
        return Err(SpawnError::BadImage);
    };
    ctx.frames = ctx.frames.saturating_add(built);
    let realtime = sched.is_some_and(|(_, class)| crate::class::SchedClass::raw_is_realtime(class));
    if !crate::process::back_zero_run(space, &mut ctx, azos_mm::pager::taken_whole(mem.locked, realtime)) {
        azos_mm::aspace::destroy(space);
        return Err(SpawnError::NoMemory);
    }
    let lazy = crate::process::stack_lazy(mem.locked, realtime);
    if !crate::process::back_stack(space, &mut ctx, lazy) {
        azos_mm::aspace::destroy(space);
        return Err(SpawnError::NoMemory);
    }
    let lazy_stack = (space.lazy_stack() != (0, 0)).then_some(space);
    let mut aux = aux;
    if linux {
        let (with, built) = crate::linux_vdso::with_vdso(user_pt, &aux);
        aux = with;
        ctx.frames = ctx.frames.saturating_add(built);
    }
    // Refused before any task exists for it.
    if mem.limit != 0 && ctx.frames > mem.limit {
        azos_records::kwarn!(
            "[MEM] spawn REFUSED: {} needs {} pages, its budget is {}",
            name, ctx.frames, mem.limit,
        );
        crate::scheduler::note_mm_quota_refusal();
        azos_mm::aspace::destroy(space);
        return Err(SpawnError::OverBudget);
    }

    // Given back on the failure exits below. From `set_task_mem_row` on, the child's exit gives it back.
    if !crate::scheduler::row_claim_seat(mem.row, mem.instances, seat) {
        let live = crate::scheduler::row_live(mem.row);
        let n = crate::scheduler::note_mm_instance_refusal();
        azos_records::kwarn!(
            "[MEM] spawn REFUSED: {} -- its row already has {} of {} live instance(s) (instance refusals: {})",
            name, live, mem.instances, n,
        );
        azos_mm::aspace::destroy(space);
        return Err(SpawnError::Instances);
    }

    let (priority, class_raw) = match sched {
        Some((p, c)) => (p, Some(c)),
        None => (crate::DEFAULT_PRIORITY, None),
    };
    let init = TaskInit {
        syscall_filter: Some(filter),
        class_raw,
        abi: if !linux {
            crate::task::ABI_NATIVE
        } else if rt_entry.is_some() {
            crate::task::ABI_LINUX | crate::task::ABI_HOSTED
        } else {
            crate::task::ABI_LINUX
        },
        // The process, whichever of its threads asks: a wait looks for the children of the process.
        parent: crate::scheduler::current_proc_tid(),
        ..TaskInit::default()
    };
    // `task_create` panics on a full pool, and `SYS_SPAWN_EX` is reachable from ring 3 in a loop.
    let held = match HeldChild::create(name, priority, affinity, init) {
        Some(held) => held,
        None => {
            azos_mm::aspace::destroy(space);
            crate::scheduler::row_release(mem.row);
            return Err(SpawnError::NoTask);
        }
    };
    let idx = held.slot();

    // Published on the slot from here: the child's exit owns the teardown.
    crate::scheduler::set_task_user_info(idx, ctx.satp, Some(space), ctx.brk, ctx.areas.mmap_low);
    // PAC keys reach the hart when the child consumes its hand-off.
    crate::pac::draw(idx);
    if let Err(why) = crate::scheduler::set_task_mem(idx, mem.limit, mem.ceiling, mem.locked, ctx.frames) {
        // Dropping `held` cancels the child, whose exit frees the space; the row is not yet on its slot.
        crate::scheduler::row_release(mem.row);
        return Err(match why {
            crate::scheduler::MemRefusal::OverBudget => SpawnError::OverBudget,
            crate::scheduler::MemRefusal::NoTask => SpawnError::NoTask,
        });
    }
    crate::scheduler::set_task_kmem_kib(idx, mem.kmem_kib);
    crate::scheduler::set_task_partition(idx, mem.partition);
    crate::scheduler::set_task_mem_row(idx, mem.row);

    Ok(SpawnPrepared {
        held,
        entry: ctx.entry,
        user_sp: ctx.user_sp,
        satp: ctx.satp,
        user_pt,
        startup: 0,
        seed_word,
        aux,
        brk: ctx.brk,
        relro: ctx.relro,
        zero: ctx.zero,
        aslr_delta: ctx.aslr_delta,
        native: ctx.vdso_word,
        wide_va: ctx.wide_va,
        stack: ctx.stack,
        stack_top: ctx.areas.stack_top,
        startup_pages: 0,
        lazy_stack,
        linux,
        rt_entry,
        linux_stack: false,
        vdso_base,
    })
}

/// `a0` is zeroed by the hand-off. `false` when the slot no longer belongs to the child.
/// The page table stays: it was published on the slot, and the exit or the reuse reclaim frees it.
pub fn spawn_release(mut child: SpawnPrepared) -> bool {
    // No parent state to replay. Only the entry, the stack pointer, and the start argument.
    let mut regs = crate::task::UserRegs::default();
    azos_arch::ArchPlatform::fork_regs_spawn_start(&azos_arch::ARCH, &mut regs, child.user_sp, child.startup, child.seed_word);
    child.held.release(child.rt_entry.unwrap_or(child.entry), child.user_sp, child.satp, &regs)
}
