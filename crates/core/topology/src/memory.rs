// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `mem = "locked"` is a reservation and must declare `mem_pages`. Anything else is a ceiling. A ring-3 row with none takes `RING3_MEM_PAGES_DEFAULT`.
//! A topology page is 4 KiB on every ISA, including a 16 or 64 KiB granule. [`frames_for`] is `ceil(n * 4 KiB / PAGE_SIZE)`. [`units_for`] is `f * PAGE_SIZE / 4 KiB`.
//! A COW break is observed, not charged. A row that may fork reserves a copy per declared fork child, or one per instance by default. A locked row never forks.
//! `instances = N` is N live tasks. A fork child is one of them.
//!
//! # The rule
//!
//! `Σ N × locked pages + Σ (N + allowed COW copies) × ceiling pages
//! + kernel reserve <= free pages`, over the ring-3 rows, with `free pages`
//! read from the page allocator after the kernel heap and the DMA pool are
//! taken. Kernel rows (`supervisor`, `companion_link`, ...) run on the kernel's
//! own mappings and hold no user frames; they are not counted. Pure
//! arithmetic, so `tests/host/topology-tests` pins it; the kernel calls it once,
//! before the first ring-3 task exists.
//!
//! # What it does not cover
//!
//! An image with no row of its own that is spawned runs under the profile
//! default and is not counted (nor limited in number). A fork child's own
//! COW breaks are not charged to it; the COW reservation covers them.

use crate::types::{TaskSpec, Topology};
use crate::AdmissionError;

/// The budget of a ring-3 row that declares no `mem_pages`, in pages: Kconfig
/// `RING3_MEM_PAGES_DEFAULT` for this build's profile.
pub const RING3_DEFAULT_PAGES: u32 = azos_limits::RING3_MEM_PAGES_DEFAULT as u32;

/// Bytes in one topology page (`mem_pages`, `dma_pages`, the admission
/// arithmetic): fixed at 4 KiB, independent of the base page. See the module
/// doc.
pub const TOPOLOGY_PAGE: u64 = 4096;

/// Frames of `page_size` bytes that hold `units` topology pages, rounded up.
/// `page_size` is a power of two `>= TOPOLOGY_PAGE`. Saturates rather than
/// wrapping (a budget is a ceiling, never a negative).
pub const fn frames_for(units: u64, page_size: u64) -> u64 {
    let per = page_size / TOPOLOGY_PAGE;
    units.saturating_add(per - 1) / per
}

/// Topology pages in `frames` frames of `page_size` bytes.
pub const fn units_for(frames: u64, page_size: u64) -> u64 {
    frames.saturating_mul(page_size / TOPOLOGY_PAGE)
}

/// Frames the spawn of the program's image takes, at most: the image span (holes counted), its stack, the root
/// table and, per further level, the tables of the image, stack and vDSO paths, counted apart even where an ISA
/// shares their upper tables. `None` when the stack request or the layout is not loadable.
pub const fn image_frames(layout: (u64, u64, u64), stack_top: u64, page_shift: u32, levels: u32) -> Option<u64> {
    let (lo, hi, request) = layout;
    let page = 1u64 << page_shift;
    let stack = if request == 0 { azos_limits::USER_STACK_SIZE_BYTES as u64 } else { request };
    let stack_frames = stack.div_ceil(page);
    if stack_frames > azos_limits::USER_STACK_MAX_BYTES as u64 / page || lo >= hi || stack_frames > stack_top / page {
        return None;
    }
    let bottom = stack_top - stack_frames * page;
    let frames = segment_frames(lo, hi, page_shift, levels)
        + segment_frames(bottom, stack_top, page_shift, levels)
        + 1 + (levels - 1) as u64;
    Some(frames)
}

/// Intermediate page tables covering a nonempty address span.
pub(crate) const fn segment_tables(lo: u64, hi: u64, page_shift: u32, levels: u32) -> u64 {
    let mut frames = 0;
    let mut level = 1;
    while level < levels {
        let shift = page_shift + level * (page_shift - 3);
        frames += ((hi - 1) >> shift) - (lo >> shift) + 1;
        level += 1;
    }
    frames
}

/// The tables of a system image's window and of the data block behind it, wherever the boot places them: together they
/// span at most one last-level table, so off its boundary they take a second.
pub const fn placed_window_tables(lo: u64, hi: u64, page_shift: u32, levels: u32) -> u64 {
    segment_tables(lo, hi, page_shift, levels) + 1
}

pub(crate) const fn segment_frames(lo: u64, hi: u64, page_shift: u32, levels: u32) -> u64 {
    ((hi - 1) >> page_shift) - (lo >> page_shift) + 1 + segment_tables(lo, hi, page_shift, levels)
}

/// Convert the loader's native frames to topology pages before adding working memory.
pub const fn image_budget(
    layout: Option<((u64, u64, u64), u64)>, stack_top: u64, shift: u32, levels: u32,
    extra_frames: u64, working_pages: u32, ceiling: u64,
) -> Option<u32> {
    let Some((layout, file_bytes)) = layout else { return None };
    let Some(image) = image_frames(layout, stack_top, shift, levels) else { return None };
    let image = if cfg!(feature = "image-budget-canary") { 0 } else { image };
    let total = units_for(image.saturating_add(extra_frames), 1 << shift).saturating_add(working_pages as u64);
    // The boot loader stages the whole file under this same ceiling and releases it before exec.
    let staged = units_for(file_bytes.div_ceil(1 << shift), 1 << shift);
    let total = if total < staged { staged } else { total };
    if total > ceiling || total > u32::MAX as u64 { None } else { Some(total as u32) }
}

/// The pages one program row may hold: installed RAM, or `PROGRAM_MEM_PAGES_MAX` when set and smaller.
pub const fn program_ceiling(ram_pages: u64, limit: u64) -> u64 {
    if limit == 0 || ram_pages < limit { ram_pages } else { limit }
}

/// [`image_frames`] is within `budget`.
pub const fn image_fits(
    layout: (u64, u64, u64), stack_top: u64, page_shift: u32, levels: u32, budget: u64,
) -> bool {
    match image_frames(layout, stack_top, page_shift, levels) {
        Some(frames) => frames <= budget,
        None => false,
    }
}

/// The name of the generic row every autorun image without a row of its own
/// runs under.
pub const AUTORUN_ROW: &[u8] = b"autorun";

/// Why [`Topology::memory_admission`] refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MemoryRefusal {
    /// The rows and the kernel reserve need more pages than are free.
    Overcommit {
        /// Pages the rows and the reserve need.
        need: u64,
        /// Pages the allocator has free.
        free: u64,
    },
    /// A `mem = "locked"` row declares no `mem_pages`. A reservation of
    /// "whatever the default is" is not a reservation anyone sized.
    LockedWithoutPages {
        /// Index of the row in [`Topology::tasks`].
        task: u16,
    },
    /// A row declares `mem_huge_mib` without `mem = "locked"`. The region is
    /// pinned for the task's life and never forked; only a locked row makes
    /// the same promise about the rest of the task.
    HugeWithoutLocked {
        /// Index of the row in [`Topology::tasks`].
        task: u16,
    },
    /// A row with `mem_huge_mib` declares more than one instance: the region
    /// is one boot-reserved block per row.
    HugeInstances {
        /// Index of the row in [`Topology::tasks`].
        task: u16,
    },
    /// The declared pipelines need a larger DMA pool than can be reserved.
    DmaPool {
        /// Pages the pool needs.
        need: u64,
        /// Pages free when the pool was reserved.
        free: u64,
    },
    /// Row `task` declares `mem_pages_max` where it would change nothing: a
    /// kernel row (no frame budget), a `mem = "locked"` row (its memory is
    /// reserved whole) or a real-time row (a profile, or a priority in the
    /// band): none of them grows.
    CeilingNeverUsed {
        /// Index of the row in [`Topology::tasks`].
        task: u16,
    },
    /// Row `task`'s `mem_pages_max` is below its base (`mem_pages`, or the
    /// profile default): a ceiling under the limit grows nothing.
    CeilingBelowBase {
        /// Index of the row in [`Topology::tasks`].
        task: u16,
    },
    /// The growth the rows' ceilings allow past their bases, over every
    /// instance, is more than the free pages the admitted bases leave: one
    /// Domain's growth could take frames another's base was promised.
    GrowthPastHeadroom {
        /// Pages of `(mem_pages_max - base) × instances`, over the rows.
        growth: u64,
        /// Free pages less what admission counted.
        headroom: u64,
    },
    /// Row `task` asks for a `mib` MiB 2 MiB-leaf region and the allocator
    /// has no free, 2 MiB-aligned contiguous run of that size.
    HugeRegion {
        /// Index of the row in the task table.
        task: u16,
        /// The region's size, from the row's `mem_huge_mib`.
        mib: u16,
    },
}

/// What admission counted, for the boot log.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct MemReport {
    /// Ring-3 rows counted.
    pub rows: u32,
    /// Rows marked `mem = "locked"`.
    pub locked_rows: u32,
    /// Pages reserved by locked rows, their 2 MiB-leaf regions included.
    pub locked_pages: u64,
    /// Of `locked_pages`, those of `mem_huge_mib` regions (`N × 256`).
    pub huge_pages: u64,
    /// Pages of ceilings, once (without the COW copy).
    pub ceiling_pages: u64,
    /// Pages added for the one full COW copy each instance of a forking row
    /// may make.
    pub cow_pages: u64,
    /// Instances admitted, over all ring-3 rows (Σ N).
    pub instances: u32,
    /// Ring-3 rows counted twice because their image may fork.
    pub fork_rows: u32,
    /// The kernel reserve passed in.
    pub reserve_pages: u64,
    /// `locked_pages + ceiling_pages + cow_pages + reserve_pages`.
    pub need: u64,
    /// Pages the rows' ceilings may grow past their bases, together.
    pub growth_pages: u64,
    /// `free - need`: what the bases leave, the growth pool's size.
    pub headroom: u64,
    /// Free pages it was checked against.
    pub free: u64,
}

/// A row's budget as the kernel applies it to a running task.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RowMem<'a> {
    /// The row it came from.
    pub row: &'a [u8],
    /// Frame limit in pages (never 0 for a row that exists: an undeclared
    /// budget is the profile default).
    pub limit: u32,
    /// `mem = "locked"`.
    pub locked: bool,
    /// Index of the row in [`Topology::tasks`]: what the kernel keys its
    /// live-instance counts on.
    pub index: u16,
    /// [`TaskSpec::instance_count`] of the row.
    pub instances: u16,
    /// [`TaskSpec::mem_huge_mib`] of the row.
    pub huge_mib: u16,
    /// [`TaskSpec::kmem_kib`] of the row: the kernel-memory ceiling, in KiB,
    /// of the Domain a program of this row runs in (`0` = none of its own).
    pub kmem_kib: u32,
    /// [`TaskSpec::partition_id`] of the row: the hardware resource partition
    /// the Domain of a program of this row runs in (`0` = none declared).
    pub partition_id: u16,
    /// [`TaskSpec::mem_pages_max`] of the row: how far requests may grow the
    /// limit, in pages (`0` = never).
    pub ceiling: u32,
    /// [`TaskSpec::wide_va`] of the row.
    pub wide_va: bool,
}

impl TaskSpec<'_> {
    /// Does this row describe a ring-3 program?
    ///
    /// The convention the loaders already follow: a program's row is named
    /// after its IMAGE (`SYS_SPAWN_EX`'s `topology_key = profile.image`, the
    /// autorun loader's `resolve_image`), which is a FAT 8.3 name ending in
    /// `.ELF`; images without a row of their own run under `autorun`. Every
    /// other row names a kernel task.
    pub fn is_ring3(&self) -> bool {
        let n = self.name.as_bytes();
        n == AUTORUN_ROW || (n.len() > 4 && n[n.len() - 4..].eq_ignore_ascii_case(b".ELF"))
    }

    /// The pages this row's budget is, with `default_pages` for a ceiling row
    /// that declares none. `None` for a locked row without `mem_pages`.
    pub fn budget_pages(&self, default_pages: u32) -> Option<u32> {
        match (self.mem_pages, self.mem_locked) {
            (0, true) => None,
            (0, false) => Some(default_pages),
            (n, _) => Some(n),
        }
    }
}

impl<'a> Topology<'a> {
    /// Can every instance of every ring-3 row hold what it
    /// declares, at once, with `reserve_pages` left for the kernel's own
    /// dynamic consumers?
    ///
    /// `free_pages` is the allocator's free count at the moment of the check;
    /// `default_pages` the budget of a ceiling row that declares none;
    /// `may_fork` answers, per row, whether its image can fork (the kernel
    /// derives it from the image's seccomp profile). A locked row is never
    /// counted twice, whatever `may_fork` says: a locked task cannot fork.
    pub fn memory_admission(
        &self,
        free_pages: u64,
        reserve_pages: u64,
        default_pages: u32,
        may_fork: &dyn Fn(&TaskSpec<'_>) -> bool,
    ) -> Result<MemReport, AdmissionError> {
        let mut r = MemReport { reserve_pages, free: free_pages, ..MemReport::default() };
        for (i, t) in self.tasks().iter().enumerate() {
            if !t.is_ring3() {
                // A kernel row has no frame budget to grow.
                if t.mem_pages_max != 0 {
                    return Err(AdmissionError::Memory(MemoryRefusal::CeilingNeverUsed { task: i as u16 }));
                }
                continue;
            }
            let n = t.instance_count() as u64;
            let base = t
                .budget_pages(default_pages)
                .ok_or(AdmissionError::Memory(MemoryRefusal::LockedWithoutPages { task: i as u16 }))?
                as u64;
            let pages = base * n;
            r.rows += 1;
            r.instances += n as u32;
            // The base is what is counted; the growth a ceiling allows past it
            // is checked, over every row, against what the bases leave free
            // (below). A locked or real-time row never grows.
            if t.mem_pages_max != 0 {
                let task = i as u16;
                let rt = t.profile != crate::deadline::SchedProfile::NONE
                    || self.row_band_entry(i) != crate::deadline::BandEntry::NotBand;
                if t.mem_locked || rt {
                    return Err(AdmissionError::Memory(MemoryRefusal::CeilingNeverUsed { task }));
                }
                if (t.mem_pages_max as u64) * n < pages {
                    return Err(AdmissionError::Memory(MemoryRefusal::CeilingBelowBase { task }));
                }
                r.growth_pages += t.mem_pages_max as u64 * n - pages;
            }
            if t.mem_huge_mib != 0 {
                if !t.mem_locked {
                    return Err(AdmissionError::Memory(MemoryRefusal::HugeWithoutLocked { task: i as u16 }));
                }
                if n != 1 {
                    return Err(AdmissionError::Memory(MemoryRefusal::HugeInstances { task: i as u16 }));
                }
                let huge = t.mem_huge_mib as u64 * (1024 * 1024 / TOPOLOGY_PAGE);
                r.huge_pages += huge;
                r.locked_pages += huge;
            }
            if t.mem_locked {
                r.locked_rows += 1;
                r.locked_pages += pages;
            } else {
                r.ceiling_pages += pages;
                if may_fork(t) {
                    r.fork_rows += 1;
                    r.cow_pages += base * t.fork_children.map_or(n, u64::from);
                }
            }
        }
        r.need = r.locked_pages + r.ceiling_pages + r.cow_pages + r.reserve_pages;
        if azos_decision::rederive::mem_overcommits(r.need, free_pages) {
            return Err(AdmissionError::Memory(MemoryRefusal::Overcommit { need: r.need, free: free_pages }));
        }
        r.headroom = free_pages - r.need;
        if r.growth_pages > r.headroom {
            return Err(AdmissionError::Memory(MemoryRefusal::GrowthPastHeadroom { growth: r.growth_pages, headroom: r.headroom }));
        }
        Ok(r)
    }

    /// The DMA pool to reserve at boot, in pages: the larger of the pipelines'
    /// sum and `floor_pages` (Kconfig `DMA_POOL_FLOOR_KB`).
    pub fn dma_pool_pages(&self, floor_pages: u64) -> u64 {
        let declared: u64 = self.pipelines().iter().map(|p| p.dma_pages as u64).sum();
        declared.max(floor_pages)
    }

    /// The budget of the row named `name`, else of `fallback`'s row, else
    /// `None` (no such row). Same lookup order as the scheduling row
    /// (`azos_syscall::topo_sched::resolve_image`), so a program's
    /// class, priority and memory come from one row.
    ///
    /// A locked row without pages resolves to `limit: 0`; admission refuses
    /// such a topology before any task runs, so an installed one never has it.
    pub fn row_mem(&self, name: &[u8], fallback: Option<&[u8]>, default_pages: u32) -> Option<RowMem<'a>> {
        let find = |n: &[u8]| self.tasks().iter().position(|t| t.name.as_bytes() == n);
        let i = find(name).or_else(|| fallback.and_then(find))?;
        let t = self.tasks()[i];
        Some(RowMem {
            row: t.name.as_bytes(),
            limit: t.budget_pages(default_pages).unwrap_or(0),
            locked: t.mem_locked,
            index: i as u16,
            instances: t.instance_count(),
            huge_mib: t.mem_huge_mib,
            kmem_kib: t.kmem_kib,
            partition_id: t.partition_id,
            ceiling: t.mem_pages_max,
            wide_va: t.wide_va,
        })
    }
}
