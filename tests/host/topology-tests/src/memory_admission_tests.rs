// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::{
    default_minimal, parse_caps, parse_sched, AdmissionError, MaybeStr, MemoryRefusal,
    ParseError, TaskSpec, Topology,
};

const SCHED: &[u8] = b"[class.best_effort]\ncpu_budget_min_pct = 10\ncpu_budget_max_pct = 100\npolicy = \"fair\"\npriority_range = [24, 30]\n";

/// Every row may fork: the earlier arithmetic, which the tests below
/// written before the fork predicate existed still pin.
const FORKS: fn(&TaskSpec<'_>) -> bool = |_| true;

/// The rows a boot counts as forking: the ones whose shipped profile lets them.
pub(crate) fn forks_as_booted(t: &TaskSpec<'_>) -> bool {
    use crate::seccomp::{profile_can_fork, profile_named};
    azos_topology::boot_admission::may_fork(t, |n| profile_named(n).map(profile_can_fork))
}

fn topo<'a>(caps: &'a [u8]) -> Topology<'a> {
    let mut t = Topology::empty();
    parse_sched(SCHED, &mut t).unwrap();
    parse_caps(caps, &mut t).unwrap();
    t
}

/// **A row's growth ceiling** (`mem_pages_max`): parsed onto the
/// row and handed to the kernel with its budget (`RowMem::ceiling`), not
/// counted by admission (the base is). The growth the ceilings allow past
/// the bases, over every row, must fit what the bases, their COW copies and
/// the reserve leave free (`headroom`, the growth pool). Refused: a ceiling
/// below the base, on a locked, real-time or kernel row (it would change
/// nothing), zero, twice in a row, or in an older format.
/// **Canary** (by hand): admission comparing the growth with the whole of
/// `free` instead of `headroom`: red at "the bases leave 6".
#[test]
fn a_rows_growth_ceiling_is_parsed_bounded_and_not_counted() {
    let t = topo(b"format = 1\n[task.A.ELF]\nmem_pages = 10\nmem_pages_max = 40\ncaps = []\n");
    assert_eq!(t.tasks()[0].mem_pages_max, 40);
    assert_eq!(t.row_mem(b"A.ELF", None, 64).map(|m| (m.limit, m.ceiling)), Some((10, 40)));
    let r = t.memory_admission(1 << 20, 0, 64, &FORKS).unwrap();
    assert_eq!((r.ceiling_pages, r.growth_pages), (10, 30), "admission counts the base");
    assert_eq!(r.headroom, (1 << 20) - r.need);
    // Two rows: bases 10 + 20, each copied once (FORKS), reserve 4: 64
    // needed of 70, the bases leave 6; A's ceiling would grow 30.
    let two = topo(b"format = 1\n[task.A.ELF]\nmem_pages = 10\nmem_pages_max = 40\ncaps = []\n[task.B.ELF]\nmem_pages = 20\ncaps = []\n");
    assert_eq!(
        two.memory_admission(70, 4, 64, &FORKS),
        Err(AdmissionError::Memory(MemoryRefusal::GrowthPastHeadroom { growth: 30, headroom: 6 })),
        "the bases leave 6"
    );
    assert_eq!(two.memory_admission(94, 4, 64, &FORKS).map(|r| r.headroom), Ok(30), "30 left: the growth fits");
    let low = topo(b"format = 1\n[task.A.ELF]\nmem_pages = 10\nmem_pages_max = 9\ncaps = []\n");
    assert_eq!(
        low.memory_admission(1 << 20, 0, 64, &FORKS),
        Err(AdmissionError::Memory(MemoryRefusal::CeilingBelowBase { task: 0 })),
        "below the base"
    );
    let dflt = topo(b"format = 1\n[task.A.ELF]\nmem_pages_max = 63\ncaps = []\n");
    assert_eq!(
        dflt.memory_admission(1 << 20, 0, 64, &FORKS),
        Err(AdmissionError::Memory(MemoryRefusal::CeilingBelowBase { task: 0 })),
        "the profile default is the base of a row that declares none"
    );
    let never = [
        &b"format = 1\n[task.A.ELF]\nmem = \"locked\"\nmem_pages = 10\nmem_pages_max = 20\ncaps = []\n"[..],
        b"format = 1\n[task.A.ELF]\nmem_pages = 10\nperiod_us = 10000\nruntime_us = 1000\nmem_pages_max = 20\ncaps = []\n",
        b"format = 1\n[task.supervisor]\nmem_pages_max = 20\ncaps = []\n",
    ];
    for (k, caps) in never.iter().enumerate() {
        let mut t = Topology::empty();
        parse_sched(SCHED, &mut t).unwrap();
        if parse_caps(caps, &mut t).is_err() {
            continue; // a row the parser itself refuses changes nothing either
        }
        assert_eq!(
            t.memory_admission(1 << 20, 0, 64, &FORKS),
            Err(AdmissionError::Memory(MemoryRefusal::CeilingNeverUsed { task: 0 })),
            "row {k}: locked, real-time or kernel"
        );
    }
    for bad in [
        &b"format = 1\n[task.A.ELF]\nmem_pages_max = 0\ncaps = []\n"[..],
        b"format = 1\n[task.A.ELF]\nmem_pages_max = 4294967296\ncaps = []\n",
        b"format = 1\n[task.A.ELF]\nmem_pages_max = 20\nmem_pages_max = 30\ncaps = []\n",
    ] {
        let mut t = Topology::empty();
        parse_sched(SCHED, &mut t).unwrap();
        assert_eq!(parse_caps(bad, &mut t), Err(ParseError::BadValue));
    }
}

#[test]
fn mem_field_parses_locked_and_ceiling_and_nothing_else() {
    let t = topo(b"[task.A.ELF]\nmem = \"locked\"\nmem_pages = 10\ncaps = []\n[task.B.ELF]\ncaps = []\n[task.C.ELF]\nmem = \"ceiling\"\n");
    assert!(t.tasks()[0].mem_locked);
    assert_eq!(t.tasks()[0].mem_pages, 10);
    assert!(!t.tasks()[1].mem_locked, "B inherited A's lock");
    assert!(!t.tasks()[2].mem_locked);
    let mut t = Topology::empty();
    assert_eq!(parse_caps(b"[task.D.ELF]\nmem = \"lock\"\n", &mut t), Err(ParseError::UnknownEnumValue));
    let mut t = Topology::empty();
    assert_eq!(parse_caps(b"[task.E.ELF]\nmem = locked\n", &mut t), Err(ParseError::BadValue));
}

#[test]
fn ring3_rows_are_images_and_autorun() {
    let t = topo(b"[task.autorun]\n[task.GPIODRV.ELF]\n[task.supervisor]\n[task.companion_link]\n[task.x.elf]\n");
    let r: Vec<bool> = t.tasks().iter().map(|t| t.is_ring3()).collect();
    assert_eq!(r, vec![true, true, false, false, true]);
}

#[test]
fn ceiling_rows_pay_for_one_cow_copy() {
    // 100 locked (once) + 50 ceiling (twice) + 7 reserve = 207.
    let t = topo(b"[task.L.ELF]\nmem = \"locked\"\nmem_pages = 100\n[task.C.ELF]\nmem_pages = 50\n");
    let r = t.memory_admission(1000, 7, 999, &FORKS).unwrap();
    assert_eq!((r.rows, r.locked_rows, r.locked_pages, r.ceiling_pages, r.cow_pages), (2, 1, 100, 50, 50));
    assert_eq!(r.need, 207);
}

#[test]
fn a_row_without_pages_takes_the_profile_default() {
    let t = topo(b"[task.autorun]\n[task.A.ELF]\nmem_pages = 3\n");
    let r = t.memory_admission(1 << 20, 0, 40, &FORKS).unwrap();
    assert_eq!(r.ceiling_pages, 43);
    assert_eq!(r.need, 86);
    let m = t.row_mem(b"autorun", None, 40).unwrap();
    assert_eq!((m.limit, m.locked), (40, false));
}

#[test]
fn the_boundary_is_inclusive() {
    let t = topo(b"[task.A.ELF]\nmem_pages = 10\n");
    assert!(t.memory_admission(25, 5, 0, &FORKS).is_ok(), "20 + 5 = 25 fits in 25");
    assert_eq!(
        t.memory_admission(24, 5, 0, &FORKS),
        Err(AdmissionError::Memory(MemoryRefusal::Overcommit { need: 25, free: 24 }))
    );
}

#[test]
fn a_locked_row_must_declare_its_pages() {
    let t = topo(b"[task.A.ELF]\nmem_pages = 1\n[task.B.ELF]\nmem = \"locked\"\n");
    assert_eq!(
        t.memory_admission(1 << 30, 0, 64, &FORKS),
        Err(AdmissionError::Memory(MemoryRefusal::LockedWithoutPages { task: 1 }))
    );
}

#[test]
fn kernel_rows_are_not_counted() {
    let t = topo(b"[task.supervisor]\nmem_pages = 1000000\n[task.A.ELF]\nmem_pages = 1\n");
    assert_eq!(t.memory_admission(2, 0, 0, &FORKS).unwrap().need, 2);
}

#[test]
fn row_mem_follows_the_image_row_then_the_fallback() {
    let t = topo(b"[task.autorun]\nmem_pages = 9\n[task.U.ELF]\nmem = \"locked\"\nmem_pages = 5\n");
    let u = t.row_mem(b"U.ELF", Some(b"autorun"), 1).unwrap();
    assert_eq!((u.row, u.limit, u.locked), (&b"U.ELF"[..], 5, true));
    let v = t.row_mem(b"V.ELF", Some(b"autorun"), 1).unwrap();
    assert_eq!((v.row, v.limit, v.locked), (&b"autorun"[..], 9, false));
    assert!(t.row_mem(b"V.ELF", None, 1).is_none());
}

#[test]
fn pipelines_size_the_dma_pool_above_the_floor() {
    let t = topo(b"[pipeline.camera]\ndma_kb = 320\n[pipeline.lidar]\ndma_kb = 1\n[task.A.ELF]\n");
    assert_eq!(t.pipelines().len(), 2);
    assert_eq!(t.pipelines()[0].dma_pages, 80);
    assert_eq!(t.pipelines()[1].dma_pages, 1, "1 KiB rounds up to a page");
    assert_eq!(t.dma_pool_pages(64), 81);
    assert_eq!(t.dma_pool_pages(512), 512, "the Kconfig floor wins");
    assert_eq!(t.tasks().len(), 1, "a pipeline section must not open a task");
    let mut t = Topology::empty();
    assert_eq!(
        parse_caps(b"[pipeline.p]\ndma_kb = 1\n[pipeline.p]\ndma_kb = 2\n", &mut t),
        Err(ParseError::Admission(AdmissionError::DuplicatePipeline))
    );
    let mut t = Topology::empty();
    assert_eq!(parse_caps(b"[pipeline.p]\nkb = 1\n", &mut t), Err(ParseError::UnknownField));
}

/// The built-in topology: every ring-3 row gets a budget, the kernel rows
/// none, and with the copies a boot counts it fits the edge profile's RAM with room to spare.
#[test]
fn the_default_topology_is_admitted() {
    let t = default_minimal();
    let autorun = t.find_task(&MaybeStr::from_bytes(b"autorun")).unwrap();
    assert_eq!(autorun.mem_pages as usize, azos_limits::AUTORUN_MEM_PAGES);
    let default = azos_limits::RING3_MEM_PAGES_DEFAULT as u32;
    let r = t.memory_admission(u64::MAX, 0, default, &forks_as_booted).unwrap();
    use azos_topology::builder::{COMPCLI_ROW, REFLEX_ROW};
    let board = [azos_limits::USERSPACE_GPIODRV, REFLEX_ROW, COMPCLI_ROW].into_iter().filter(|&b| b).count();
    assert!(r.rows as usize >= 1 + board, "autorun + the board images this configuration ships");
    assert_eq!(r.locked_rows, 0);
    // 256 MiB edge QEMU = 65,536 pages; half of it is a generous bound for
    // the heap, the image and the DMA pool.
    assert!(r.need < 32 * 1024, "default topology needs {} pages", r.need);
}

// ── `instances = N` and the fork predicate ─────────────────────

#[test]
fn instances_parse_default_to_one_and_refuse_zero_and_too_many() {
    let t = topo(b"[task.A.ELF]\ninstances = 3\n[task.B.ELF]\nmem_pages = 1\n");
    assert_eq!(t.tasks()[0].instance_count(), 3);
    assert_eq!(t.tasks()[1].instance_count(), 1, "B inherited A's instances");
    let mut t = Topology::empty();
    assert_eq!(parse_caps(b"[task.C.ELF]\ninstances = 0\n", &mut t), Err(ParseError::BadValue));
    let too_many = format!("[task.D.ELF]\ninstances = {}\n", azos_limits::MAX_TASKS + 1);
    let mut t = Topology::empty();
    assert_eq!(parse_caps(too_many.as_bytes(), &mut t), Err(ParseError::BadValue));
    let mut t = Topology::empty();
    assert!(!t.set_last_task_instances(2), "no task pushed yet");
}

#[test]
fn every_instance_is_counted() {
    // 3 x 10 ceiling, 3 x 10 COW (it forks), 2 x 5 locked, + 1 reserve.
    let t = topo(b"[task.A.ELF]\nmem_pages = 10\ninstances = 3\n[task.L.ELF]\nmem = \"locked\"\nmem_pages = 5\ninstances = 2\n");
    let r = t.memory_admission(1000, 1, 0, &FORKS).unwrap();
    assert_eq!((r.instances, r.ceiling_pages, r.cow_pages, r.locked_pages), (5, 30, 30, 10));
    assert_eq!(r.fork_rows, 1, "a locked row never pays for a COW copy");
    assert_eq!(r.need, 71);
}

#[test]
fn only_a_row_that_can_fork_pays_for_a_cow_copy() {
    let t = topo(b"[task.F.ELF]\nmem_pages = 10\n[task.N.ELF]\nmem_pages = 7\n");
    let only_f = |t: &TaskSpec<'_>| t.name.as_bytes() == b"F.ELF";
    let r = t.memory_admission(1000, 0, 0, &only_f).unwrap();
    assert_eq!((r.ceiling_pages, r.cow_pages, r.fork_rows), (17, 10, 1));
    assert_eq!(r.need, 27);
}

#[test]
fn row_mem_carries_the_row_index_and_its_instances() {
    let t = topo(b"[task.autorun]\ninstances = 2\n[task.U.ELF]\n");
    let u = t.row_mem(b"U.ELF", Some(b"autorun"), 1).unwrap();
    assert_eq!((u.index, u.instances), (1, 1));
    let v = t.row_mem(b"V.ELF", Some(b"autorun"), 1).unwrap();
    assert_eq!((v.index, v.instances), (0, 2));
}

// ── Kconfig LOCKED_HUGE_LEAVES: `mem_huge_mib` ─────────────────────────

/// Parsed on a locked row, carried by `row_mem`, refused when odd, zero
/// or above `MAX_HUGE_MIB` (256, restated in crates/core/sched/src/
/// process.rs as MAX_HUGE_BYTES — this pins the topology side).
#[test]
fn mem_huge_mib_parses_even_bounded_sizes_only() {
    assert_eq!(azos_topology::types::MAX_HUGE_MIB, 256);
    let t = topo(b"[task.L.ELF]\nmem = \"locked\"\nmem_pages = 16\nmem_huge_mib = 4\n[task.C.ELF]\n");
    assert_eq!(t.tasks()[0].mem_huge_mib, 4);
    assert_eq!(t.tasks()[1].mem_huge_mib, 0, "C inherited L's region");
    assert_eq!(t.row_mem(b"L.ELF", None, 1).unwrap().huge_mib, 4);
    for bad in [&b"[task.X.ELF]\nmem_huge_mib = 3\n"[..], b"[task.X.ELF]\nmem_huge_mib = 0\n",
                b"[task.X.ELF]\nmem_huge_mib = 258\n"] {
        let mut t = Topology::empty();
        assert_eq!(parse_caps(bad, &mut t), Err(ParseError::BadValue), "{:?}", core::str::from_utf8(bad));
    }
}

/// Counted as locked pages, `N × 256` topology pages (4 KiB each), on top
/// of the row's own `mem_pages`.
///
/// **Canary.** Drop the `r.locked_pages += huge` line: `locked_pages` is
/// 16 and `need` 16 + 7, and this fails.
#[test]
fn a_huge_region_is_counted_as_locked_pages() {
    let t = topo(b"[task.L.ELF]\nmem = \"locked\"\nmem_pages = 16\nmem_huge_mib = 4\n");
    let r = t.memory_admission(1 << 20, 7, 64, &FORKS).unwrap();
    assert_eq!((r.locked_rows, r.huge_pages, r.locked_pages), (1, 1024, 16 + 1024));
    assert_eq!(r.need, 16 + 1024 + 7);
}

/// A region on a ceiling row, or on a row with more than one instance,
/// is refused by admission rather than half-honoured.
#[test]
fn a_huge_region_needs_a_locked_single_instance_row() {
    let t = topo(b"[task.A.ELF]\nmem_pages = 1\n[task.C.ELF]\nmem_pages = 16\nmem_huge_mib = 2\n");
    assert_eq!(
        t.memory_admission(1 << 30, 0, 64, &FORKS),
        Err(AdmissionError::Memory(MemoryRefusal::HugeWithoutLocked { task: 1 }))
    );
    let t = topo(b"[task.L.ELF]\nmem = \"locked\"\nmem_pages = 16\nmem_huge_mib = 2\ninstances = 2\n");
    assert_eq!(
        t.memory_admission(1 << 30, 0, 64, &FORKS),
        Err(AdmissionError::Memory(MemoryRefusal::HugeInstances { task: 0 }))
    );
}

/// Kconfig AARCH64_PAGE_*: topology pages are 4 KiB on every granule; the
/// kernel converts at the allocator, rounding a budget up to whole frames.
#[test]
fn topology_pages_convert_to_frames_of_any_granule() {
    use azos_topology::{frames_for, units_for};
    for (units, page, frames) in [(64u64, 4096u64, 64u64), (64, 16384, 16), (65, 16384, 17),
                                  (64, 65536, 4), (1, 65536, 1), (0, 65536, 0)] {
        assert_eq!(frames_for(units, page), frames, "{units} units at {page}");
    }
    assert_eq!(units_for(5, 4096), 5);
    assert_eq!(units_for(5, 16384), 20);
    assert_eq!(units_for(5, 65536), 80);
    assert_eq!(frames_for(u64::MAX, 65536), u64::MAX / 16, "saturates, never wraps");
}

/// The memory-pressure tool maps 1.5 x the free frames past its frame budget:
/// one slot word and one page-table word (8 B each) for every page of that, which
/// the row's default kernel-memory ceiling (sized by its frame budget) does not
/// hold. The row declares what the mapping needs.
/// **Canary** (by hand): drop the `set_last_task_kmem_kib` line of the row in
/// `default_minimal_topology`, or the table term of `mempress_kmem_kib`: red.
#[test]
fn pressure_row_declares_mapping_memory() {
    use azos_topology::builder::{mempress_kmem_kib, TASK_MEMPRESS_IMAGE};
    let slots_and_tables_kib = |ram_mib: u32| ram_mib * 256 * 3 / 2 * 16 / 1024;
    for ram_mib in [16u32, 128, 1024] {
        let kib = mempress_kmem_kib(ram_mib, 10_000);
        assert!(kib >= slots_and_tables_kib(ram_mib) + 96 * 4 + ram_mib / 2 * 8, "{ram_mib} MiB: {kib} KiB");
        assert!(mempress_kmem_kib(ram_mib * 2, 10_000) > kib, "grows with the machine");
        assert!(kib as u64 >= azos_limits::KMEM_DEFAULT_KIB as u64 + 10_000 / azos_limits::KMEM_DEFAULT_PAGES_DIV as u64, "never below the default");
    }
    let topo = default_minimal();
    if let Some(row) = topo.tasks().iter().find(|t| t.name.as_bytes() == TASK_MEMPRESS_IMAGE) {
        let want = mempress_kmem_kib(azos_limits::RAM_SIZE as u32, row.mem_pages);
        assert_eq!(row.kmem_kib, want);
    }
}

/// The program that counts the objects its frames leave room for has kernel memory for more: a page table or an object's
/// header, whichever is larger, for each page. In a default row one page table takes the kernel memory of two objects.
/// Mutant `ntest-row-default-kmem`.
#[test]
fn ntest_frames_run_out_first() {
    use azos_topology::builder::test_rows::frames_first_kmem_kib;
    let least = |pages: u32| pages * (1200 + 64 * azos_limits::MAX_MEMOBJ_HOLDERS as u32).max(4096) / 1024;
    for pages in [16u32, 156, 4096] {
        assert!(frames_first_kmem_kib(pages) >= least(pages) + azos_limits::KMEM_DEFAULT_KIB as u32, "{pages} pages");
    }
    let rows = include_str!("../../../../crates/core/topology/src/builder/test_rows.rs");
    assert!(rows.contains("if row.image == TASK_NTEST_IMAGE {\n                assert!(topo.set_last_task_kmem_kib(frames_first_kmem_kib(pages))"));
    let topo = default_minimal();
    if let Some(row) = topo.tasks().iter().find(|t| t.name.as_bytes() == b"NTEST.ELF") {
        assert_eq!(row.kmem_kib, frames_first_kmem_kib(row.mem_pages));
    }
}

/// The row above exists only in a build with reclaim, which the host suites do not carry: the builder's text is what binds the declaration here.
#[test]
fn builder_declares_pressure_row_memory() {
    const BUILDER_RS: &str = include_str!("../../../../crates/core/topology/src/builder.rs");
    let at = BUILDER_RS.find("MaybeStr::from_bytes(TASK_MEMPRESS_IMAGE)").expect("the MEMPRESS.ELF row");
    let row = &BUILDER_RS[at..];
    let row = &row[..row.find("set_last_task_restart").expect("the row's end")];
    assert!(row.contains("set_last_task_kmem_kib(mempress_kmem_kib(azos_limits::RAM_SIZE as u32, azos_limits::MM_PRESSURE_TEST_PAGES as u32))"));
}

#[test]
fn declared_children_bound_cow() {
    use azos_topology::{emit::emit_caps, parser::Binding};
    let text = b"format = \"1.38\"\n[task.A.ELF]\ninstances = 4\nmem_pages = 10\nfork_children = 2\n";
    let t = topo(text);
    assert_eq!(t.memory_admission(60, 0, 0, &FORKS).map(|r| (r.need, r.cow_pages)), Ok((60, 20)));
    assert!(t.memory_admission(59, 0, 0, &FORKS).is_err());
    let mut out = String::new();
    emit_caps(&t, &Binding::default(), &mut out).unwrap();
    assert_eq!(topo(out.as_bytes()).tasks()[0].fork_children, Some(2));
    let zero = topo(b"format = \"1.38\"\n[task.A.ELF]\nfork_children = 0\n");
    assert_eq!(zero.memory_admission(10, 0, 10, &FORKS).unwrap().cow_pages, 0);
    let mut old = Topology::empty();
    assert_eq!(parse_caps(b"format = \"1.37\"\n[task.A.ELF]\nfork_children = 0\n", &mut old), Err(ParseError::UnknownField));
}
