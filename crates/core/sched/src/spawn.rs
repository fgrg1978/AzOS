// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Load an ELF and create the child parked until [`spawn_release`]. Capabilities are minted between the two calls: this crate cannot mint them (`azos_ipc` depends on `azos_sched`).
//! The child loops in [`fork_child_entry`] until the hand-off is published, so it runs no user instruction while its table is filled.
//! The filter goes in under `POOL_LOCK`, before the enqueue publishes the slot.

use crate::filter::{SyscallFilter, TaskInit};
use crate::process::{fork_child_entry, load_elf};
use azos_mm::vmm;

/// Dropped without [`spawn_release`], the child stays parked in [`fork_child_entry`].
#[must_use = "the child stays parked until `spawn_release` publishes its hand-off"]
pub struct SpawnPrepared {
    idx: usize,
    tid: u32,
    entry: u64,
    user_sp: u64,
    satp: u64,
    user_pt: usize,
    /// Handed over in `a1` (`x1`). 0 means none.
    startup: u64,
    aux: azos_image::ImageAux,
    /// Kept with the image's frames for the next spawn of the same bytes.
    brk: u64,
    stack: usize,
    linux: bool,
    /// `Some`: the child starts at the ring-3 runtime, with the program entry in its auxiliary vector.
    rt_entry: Option<u64>,
    linux_stack: bool,
}

impl SpawnPrepared {
    pub fn tid(&self) -> u32 {
        self.tid
    }

    /// `false` when the block does not fit `max` or the stack pages are not mapped yet (a demand-paged stack under `mem-locked-canary`).
    pub fn write_startup(
        &mut self,
        max: usize,
        fill: &mut dyn FnMut(u64, &mut [u8]) -> Option<usize>,
    ) -> bool {
        // The most `SYS_SPAWN_EX` lays out. On the syscall's kernel stack, under the request's own copies.
        const MAX: usize = 2304;
        if max > MAX {
            return false;
        }
        let mut buf = [0u8; MAX];
        let base = (crate::process::USER_STACK_TOP as u64 - 16 - max as u64) & !15;
        let Some(n) = fill(base, &mut buf[..max]) else { return false };
        let mut done = 0usize;
        while done < n {
            let va = base as usize + done;
            let Some(pa) = vmm::translate(self.user_pt, va) else { return false };
            let in_page = azos_arch::PAGE_SIZE - (va & (azos_arch::PAGE_SIZE - 1));
            let chunk = in_page.min(n - done);
            // SAFETY: `pa` is a frame of the child's eagerly mapped stack,
            // reached through the kernel's own mapping of it; the child has
            // run no instruction yet, so nothing else writes it.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    buf[done..].as_ptr(),
                    azos_mm::addr::phys_to_virt(pa) as *mut u8,
                    chunk,
                );
            }
            done += chunk;
        }
        self.startup = base;
        self.user_sp = (base - 16) & !15;
        true
    }
}

impl SpawnPrepared {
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
        // On the syscall's kernel stack. Below a startup block when one was written. `a1` still names that block.
        let top = if self.startup != 0 { self.user_sp } else { crate::process::USER_STACK_TOP as u64 };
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
#[allow(clippy::too_many_arguments)]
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
    // On the calling syscall's kernel stack.
    const MAX: usize = 2048 + 1024;
    let mut buf = [0u8; MAX];
    let base = (top - 16 - MAX as u64) & !15;
    let sp = azos_image::layout_initial_stack(&mut buf, base, argv, argc, env, envc, random, aux)?;
    let mut done = (sp - base) as usize;
    while done < MAX {
        let va = base as usize + done;
        let pa = vmm::translate(user_pt, va)?;
        let in_page = azos_arch::PAGE_SIZE - (va & (azos_arch::PAGE_SIZE - 1));
        let chunk = in_page.min(MAX - done);
        // SAFETY: a frame of the eagerly mapped stack of an address space no
        // task runs on yet, reached through the kernel's own mapping of RAM.
        unsafe {
            core::ptr::copy_nonoverlapping(
                buf[done..].as_ptr(),
                azos_mm::addr::phys_to_virt(pa) as *mut u8,
                chunk,
            );
        }
        done += chunk;
    }
    Some(sp)
}

/// Stop the child before it runs a user instruction. The exit path releases what it was given.
pub fn spawn_abort(child: SpawnPrepared) -> bool {
    crate::scheduler::task_stop(child.tid, true, azos_abi::ushell::StopReason::RESOURCE);
    spawn_release(child)
}

pub enum ElfImage<'a> {
    Bytes(&'a [u8]),
    /// `fill` copies the segments and checks they hash to the digest the spawn was planned by.
    Streamed { hdr: &'a [u8], len: usize, fill: &'a mut dyn FnMut(usize) -> bool },
    /// Frames kept from an earlier spawn of the same bytes.
    Cached { pages: &'a azos_mm::image_frames::ImagePages, kept: KeptImage },
}

pub use azos_mm::image_frames::KeptImage;

pub(crate) fn kept_aux(kept: &KeptImage) -> azos_image::ImageAux {
    let a = kept.aux;
    azos_image::ImageAux { phdr: a[0], phent: a[1], phnum: a[2], entry: a[3], pagesz: a[4] }
}

/// Before anything writes into the child: the pages are still what the loader made of the verified bytes.
/// Executable frames by reference, other pages as copies. `None` past `max_frames`.
pub fn capture_image(
    child: &SpawnPrepared,
    hdr: &[u8],
    max_frames: u32,
) -> Option<(azos_mm::image_frames::ImagePages, KeptImage)> {
    let (lo, hi) = crate::process::image_page_range(hdr)?;
    let pages = azos_mm::image_frames::capture(child.user_pt, lo, hi, max_frames)?;
    let a = child.aux;
    Some((pages, KeptImage {
        entry: child.entry, brk: child.brk, stack: child.stack, aux: [a.phdr, a.phent, a.phnum, a.entry, a.pagesz],
    }))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SpawnError {
    BadImage,
    /// Built for an ABI this kernel does not serve.
    Abi,
    NoTask,
    OverBudget,
    Instances,
    NoMemory,
}

impl From<crate::process::LoadError> for SpawnError {
    fn from(e: crate::process::LoadError) -> Self {
        match e {
            crate::process::LoadError::Abi(_) => SpawnError::Abi,
            crate::process::LoadError::Image => SpawnError::BadImage,
        }
    }
}

/// `sched` is `(priority, class_raw)`. `None` is the scheduler default.
/// The ASID `load_elf` took is not returned: `alloc_asid` is a counter with no release.
pub fn spawn_prepare(
    elf: ElfImage<'_>,
    filter: SyscallFilter,
    name: &str,
    sched: Option<(u32, u8)>,
    mem: crate::process::MemSpec,
    personality: azos_abi::personality::PersonalityId,
    hosted: bool,
) -> Result<SpawnPrepared, SpawnError> {
    let linux = personality == azos_abi::personality::PersonalityId::LINUX;
    // Refused on an ISA whose Linux ABI the in-kernel table cannot translate, unless the ring-3 runtime hosts it.
    #[cfg(feature = "personality-linux")]
    let (lx_runs, lx_native) = {
        let n = azos_linux_abi::Arch::native();
        (azos_linux_abi::linux_task_runs(azos_limits::PERSONALITY_LINUX, azos_limits::PERSONALITY_LINUX_RUNTIME, n), n.is_some())
    };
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
    let aux_of = |hdr: &[u8]| {
        if !azos_limits::PERSONALITY_LINUX {
            return Default::default();
        }
        azos_image::image_aux(hdr, azos_arch::PAGE_SIZE as u64).unwrap_or_default()
    };
    let (mut ctx, aux) = match elf {
        ElfImage::Bytes(b) => (load_elf(b).map_err(SpawnError::from)?, aux_of(b)),
        ElfImage::Streamed { hdr, len, fill } => {
            let ctx = crate::process::load_elf_hdr(hdr, len).map_err(SpawnError::from)?;
            if !fill(ctx.user_pt as usize) {
                vmm::destroy_user_pagetable(ctx.user_pt as usize);
                return Err(SpawnError::BadImage);
            }
            crate::process::sync_loaded_text(&ctx, hdr);
            (ctx, aux_of(hdr))
        }
        ElfImage::Cached { pages, kept } => (
            crate::process::load_elf_cached(pages, kept.entry, kept.brk, kept.stack).ok_or(SpawnError::BadImage)?,
            kept_aux(&kept),
        ),
    };
    let user_pt = ctx.user_pt as usize;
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
    ctx.frames = ctx.frames.saturating_add(crate::process::map_vdso(space));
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
    if !crate::scheduler::row_claim(mem.row, mem.instances) {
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
        // Set with the slot, under the exit-notice admission.
        parent: crate::current_task_tid(),
        abi: if !linux {
            crate::task::ABI_NATIVE
        } else if rt_entry.is_some() {
            crate::task::ABI_LINUX | crate::task::ABI_HOSTED
        } else {
            crate::task::ABI_LINUX
        },
        ..TaskInit::default()
    };
    // `task_create` panics on a full pool, and `SYS_SPAWN_EX` is reachable from ring 3 in a loop.
    let idx = match crate::try_task_create_init(
        name, fork_child_entry, 0, priority, -1, init,
    ) {
        Some(idx) => idx,
        None => {
            azos_mm::aspace::destroy(space);
            crate::scheduler::row_release(mem.row);
            return Err(SpawnError::NoTask);
        }
    };
    // `fork_child_entry` does not return before a hand-off, and none is published yet.
    let tid = match crate::tid_for_idx(idx) {
        Some(tid) => tid,
        None => {
            azos_mm::aspace::destroy(space);
            crate::scheduler::row_release(mem.row);
            return Err(SpawnError::NoTask);
        }
    };

    // Published on the slot from here: the child's exit owns the teardown.
    crate::scheduler::set_task_user_info(idx, ctx.satp, Some(space), ctx.brk, 0);
    // PAC keys reach the hart when the child consumes its hand-off.
    crate::pac::draw(idx);
    let _ = crate::scheduler::set_task_mem(idx, mem.limit, mem.ceiling, mem.locked, ctx.frames);
    crate::scheduler::set_task_kmem_kib(idx, mem.kmem_kib);
    crate::scheduler::set_task_partition(idx, mem.partition);
    crate::scheduler::set_task_mem_row(idx, mem.row);

    Ok(SpawnPrepared {
        idx,
        tid,
        entry: ctx.entry,
        user_sp: ctx.user_sp,
        satp: ctx.satp,
        user_pt,
        startup: 0,
        aux,
        brk: ctx.brk,
        stack: ctx.stack,
        linux,
        rt_entry,
        linux_stack: false,
    })
}

/// `a0` is zeroed by the hand-off. `false` when the slot no longer belongs to the child.
/// The page table stays: it was published on the slot, and the exit or the reuse reclaim frees it.
pub fn spawn_release(child: SpawnPrepared) -> bool {
    // No parent state to replay. Only the entry, the stack pointer, and the start argument.
    let mut regs = crate::task::UserRegs::default();
    azos_arch::ArchPlatform::fork_regs_spawn_start(&azos_arch::ARCH, &mut regs, child.user_sp, child.startup);
    crate::scheduler::set_task_fork_ctx(
        child.idx, child.tid, child.rt_entry.unwrap_or(child.entry), child.user_sp, child.satp, &regs,
    )
}
