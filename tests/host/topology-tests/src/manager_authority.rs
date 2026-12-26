// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::cap::{CapKind, CapPerms};
use azos_topology::builder::{manager_caps, manager_starts, MANAGER_CAPS_MAX, TASK_COMPMGR_IMAGE};

/// The built-in topology has the manager's row exactly when the build has
/// its image (Kconfig `USERSPACE_COMPMGR`): a row for an image the volume
/// lacks would be started, and refused, on every boot.
///
/// **Canary.** Push the row unconditionally in `default_minimal_topology`:
/// with the image off, the row is there and this fails.
#[test]
fn the_managers_row_follows_its_image() {
    let topo = azos_topology::default_minimal();
    let row = topo.find_task(&azos_topology::MaybeStr::from_bytes(TASK_COMPMGR_IMAGE));
    assert_eq!(row.is_some(), azos_topology::builder::COMPMGR_ROW);
    assert_eq!(azos_topology::builder::COMPMGR_ROW, azos_limits::USERSPACE_COMPMGR);
}

#[test]
fn compmgr_budget() {
    if !azos_topology::builder::COMPMGR_ROW { return; }
    let topo = azos_topology::default_minimal();
    let row = topo.find_task(&azos_topology::MaybeStr::from_bytes(TASK_COMPMGR_IMAGE)).unwrap();
    let frames = azos_topology::memory::frames_for(row.mem_pages.into(), 1 << azos_limits::PAGE_SHIFT);
    assert!(frames > azos_topology::builder::INSPECT_VIEW_PAGES_MAX as u64);
    assert!(frames <= (azos_limits::COMPMGR_SPAWN_FRAMES + azos_topology::builder::INSPECT_VIEW_PAGES_MAX) as u64);
}

/// What the loader maps for an image of these segments and a stack: its data frames, the root table and, per
/// further level, the distinct tables over every mapped page.
fn mapped_frames(segments: &[(u64, u64)], stack: (u64, u64), shift: u32, levels: u32) -> u64 {
    use std::collections::BTreeSet;
    let pages: BTreeSet<u64> = segments
        .iter()
        .chain([&stack])
        .flat_map(|&(lo, hi)| (lo >> shift)..=((hi - 1) >> shift))
        .collect();
    let mut frames = pages.len() as u64 + 1;
    for level in 1..levels {
        let span = shift + level * (shift - 3) - shift;
        frames += pages.iter().map(|p| p >> span).collect::<BTreeSet<_>>().len() as u64;
    }
    frames
}

#[test]
fn compmgr_bound_covers_mapped() {
    use azos_topology::memory::image_frames;
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |n: u64| { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed % n };
    for (shift, levels, top) in [(12u32, 3u32, 0x8000_0000u64), (12, 4, 0x8000_0000), (12, 5, 0x8000_0000), (14, 3, 0x4000_0000), (16, 3, 0x4000_0000)] {
        let page = 1u64 << shift;
        for _ in 0..300 {
            let mut at = 0x20_0000 + next(64) * page;
            let mut segments = Vec::new();
            for _ in 0..1 + next(4) {
                let len = 1 + next(48 * 1024);
                segments.push((at, at + len));
                at += len + next(3 << 20);
            }
            let stack_frames = 1 + next(8.min(azos_limits::USER_STACK_MAX_BYTES as u64 / page));
            let stack = (top - stack_frames * page, top);
            let layout = (segments[0].0, segments[segments.len() - 1].1, stack_frames * page);
            let bound = image_frames(layout, top, shift, levels).unwrap();
            let exact = mapped_frames(&segments, stack, shift, levels);
            assert!(bound >= exact + u64::from(levels - 1), "{shift}/{levels} {segments:x?}: bound {bound}, mapped {exact}");
        }
    }
}

/// **An image moved by `USER_ASLR` maps one more table than at its linked address, at most, and the bound still covers it.**
/// The bound counts the vDSO path apart from the image and the stack, which share upper tables in fact, so it keeps
/// a frame the straddle takes.
///
/// **Mutation.** Count the image path once for both (drop the vDSO share of the bound): the second assertion fails.
#[test]
fn moved_image_costs_one_table() {
    use azos_topology::memory::image_frames;
    for (shift, levels, top) in [(12u32, 3u32, 0x8000_0000u64), (12, 4, 0x8000_0000), (12, 5, 0x8000_0000), (14, 3, 0x4000_0000), (16, 3, 0x4000_0000)] {
        let page = 1u64 << shift;
        let (lo, hi, low_max) = (0x20_0000u64, 0x28_0000u64, 0x0200_0000u64);
        let stack = (top - 2 * page, top);
        let bound = image_frames((lo, hi, 2 * page), top, shift, levels).unwrap();
        let linked = mapped_frames(&[(lo, hi)], stack, shift, levels);
        let mut delta = 0;
        while hi + delta <= low_max {
            let moved = mapped_frames(&[(lo + delta, hi + delta)], stack, shift, levels);
            assert!(moved <= linked + 1, "{shift}/{levels} +{delta:#x}: {moved} against {linked}");
            assert!(bound > moved, "{shift}/{levels} +{delta:#x}: bound {bound}, mapped {moved}");
            delta += 7 * page;
        }
    }
}

/// **A program and its system image, each at its own place, fit the budget of the linked file.** The generated layout puts
/// the image's data block right behind the program (`userspace/image_hashes.py`); the window's tables are counted apart.
///
/// **Mutation.** Drop the `+ 1` of `placed_window_tables`: with both across a table boundary nothing is left for the vDSO's path.
#[test]
fn moved_client_fits_budget() {
    use azos_topology::memory::{image_frames, placed_window_tables};
    let (own, window, data) = (0x8_0000u64, 0xF_0000u64, 0x1_0000u64);
    for (shift, levels, top) in [(12u32, 3u32, 0x8000_0000u64), (12, 5, 0x8000_0000), (14, 3, 0x4000_0000), (16, 3, 0x4000_0000)] {
        let page = 1u64 << shift;
        let (lo, base) = (0x20_0000u64, 0x100_0000u64);
        let stack = (top - 2 * page, top);
        let bound = image_frames((lo, lo + own + data, 2 * page), top, shift, levels).unwrap()
            + placed_window_tables(base, base + window, shift, levels);
        for (a, b) in [(lo, base), (0x3f_0000, 0x11f_0000), (0x120_0000, 0x40_0000), (0x13f_0000, 0x5f_0000)] {
            let segments = [(a, a + own), (b, b + window), (b + window, b + window + data)];
            // The window's frames are the image's, not the program's.
            let moved = mapped_frames(&segments, stack, shift, levels) - window / page;
            assert!(bound >= moved + u64::from(levels - 1), "{shift}/{levels} {a:#x} {b:#x}: bound {bound}, mapped {moved}");
        }
    }
}

#[test]
fn compmgr_image_size_boundary() {
    use azos_topology::memory::image_fits;
    for (shift, levels) in [(12, 3), (12, 5), (14, 3), (16, 3)] {
        let page = 1 << shift;
        let lo = 0x20_0000;
        let end = lo + 4 * page;
        let fits = |hi, budget| image_fits((lo, hi, page), 0x8000_0000, shift, levels, budget);
        // Four image frames, one stack frame, root, and independent image, stack and vDSO paths.
        let budget = 6 + 3 * u64::from(levels - 1);
        assert!(fits(end, budget));
        assert!(!fits(end + 1, budget));
        assert!(!fits(end, budget - 1));
    }
}

fn manager_launches(topo: &azos_topology::Topology<'_>) -> Vec<String> {
    let row = topo.find_task(&azos_topology::MaybeStr::from_bytes(TASK_COMPMGR_IMAGE)).expect("COMPMGR.ELF row");
    topo.caps_of(row)
        .iter()
        .filter(|c| c.kind == CapKind::Node && c.perms == CapPerms::EXEC)
        .map(|c| c.target.as_str().to_string())
        .collect()
}

/// The manager's launch grants are exactly the rows it starts, in row
/// order, and it starts: every `start = true` row but its own. The buzzer's
/// ring-3 host, the row of a driver that moves between hosts, is one of
/// them like any other.
///
/// **Canary.** Start the grants one row late (skip the first startable
/// row in `default_minimal_topology`): the lists differ. Put back the
/// `!place.elastic()` clause in `manager_starts`: the buzzer's row is
/// started (`start = true`) and not in `wanted`, so the last assertion
/// of the buzzer fails.
#[test]
fn the_manager_may_launch_exactly_the_rows_it_starts() {
    if !azos_topology::builder::COMPMGR_ROW {
        return; // no row, no grants (`the_managers_row_follows_its_image`)
    }
    let topo = azos_topology::default_minimal();
    let wanted: Vec<String> = topo.tasks().iter().filter(|r| manager_starts(r)).map(|r| r.name.as_str().to_string()).collect();
    assert_eq!(manager_launches(&topo), wanted);
    assert!(wanted.len() < MANAGER_CAPS_MAX, "{} startable rows past the manager's table", wanted.len());
    // The elastic row is the manager's like any other: started, it is in
    // the list, and its launch grant is minted (the list above).
    let Some(buzz) = topo.find_task(&azos_topology::MaybeStr::from_bytes(b"BUZZDRV.ELF")) else {
        assert!(!azos_topology::builder::BUZZDRV_ROW);
        return;
    };
    assert!(buzz.place.elastic());
    assert_eq!(wanted.iter().any(|n| n == "BUZZDRV.ELF"), buzz.start);
    // Nor is the manager its own component.
    assert!(!wanted.iter().any(|n| n.as_bytes() == TASK_COMPMGR_IMAGE));
    // The row starts, so the kernel starts it, and restarts it.
    let row = topo.find_task(&azos_topology::MaybeStr::from_bytes(TASK_COMPMGR_IMAGE)).unwrap();
    assert!(row.start);
    assert_eq!(row.restart, azos_topology::RestartPolicy::OnFailure);
}

/// A fixed driver placed in the kernel has one host, the kernel's task:
/// the manager does not start its ring-3 image beside it, so two hosts
/// never drive the same device. `stateless` does not make a
/// driver move: only one with a placement controller (`MOVABLE_DRIVERS`,
/// the buzzer) does, and keeps its ring-3 standby wherever it starts
///. A fixed ring-3 driver starts.
///
/// **Canary.** Drop the `!(host == Kernel && !moves_at_run_time())` clause
/// from `manager_starts`: `INA.ELF` is started and the first assertion
/// fails. Make `moves_at_run_time` read `stateless` alone: `INAS.ELF` is
/// started and the second fails.
#[test]
fn the_manager_does_not_start_a_fixed_driver_placed_in_the_kernel() {
    let mut topo = azos_topology::Topology::empty();
    azos_topology::parse_caps(
        b"format = 1\n[task.INA.ELF]\nplace = \"kernel\"\nstart = true\ncaps = []\n\
              [task.INAS.ELF]\nplace = \"kernel\"\nstateless = true\nstart = true\ncaps = []\n\
              [task.BUZZDRV.ELF]\nplace = \"kernel\"\nstateless = true\nstart = true\ncaps = []\n\
              [task.R3.ELF]\nstart = true\ncaps = []\n\
              [task.OFF.ELF]\nplace = \"ring3\"\ncaps = []\n",
        &mut topo,
    )
    .unwrap();
    let starts = |n: &[u8]| manager_starts(topo.find_task(&azos_topology::MaybeStr::from_bytes(n)).unwrap());
    assert!(!starts(b"INA.ELF"), "a fixed driver placed in the kernel got a ring-3 host too");
    assert!(!starts(b"INAS.ELF"), "a stateless row of a driver the kernel does not move got a ring-3 host too");
    assert!(starts(b"BUZZDRV.ELF"), "the standby ring-3 host of a driver that moves was not started");
    assert!(starts(b"R3.ELF"));
    assert!(!starts(b"OFF.ELF"));
}

/// The row's cap slots and the manager's table agree.
#[test]
fn the_caps_slots_follow_the_managers_table() {
    assert_eq!(MANAGER_CAPS_MAX, 1 + crate::tree::MAX_COMPONENTS);
}

/// A row the manager would start past its table is refused, not left
/// without its launch grant.
///
/// **Canary.** Delete the `TooManyComponents` return in `manager_caps`: the
/// last assertion fails (the row past the table has no slot).
#[test]
fn the_manager_refuses_rows_past_its_table() {
    let rows = |n: usize| {
        let mut t = Box::new(azos_topology::Topology::empty());
        let body: String = (0..n).map(|i| format!("[task.R{i}.ELF]\nstart = true\ncaps = []\n")).collect();
        azos_topology::parse_caps(crate::topo_rows::leak(format!("format = 1\n{body}")).as_bytes(), &mut t).unwrap();
        t
    };
    let full = rows(crate::tree::MAX_COMPONENTS);
    let (caps, n) = manager_caps(&full).expect("a full table");
    assert_eq!(n, 1 + azos_topology::builder::PRIVATE_SCRATCH as usize + crate::tree::MAX_COMPONENTS);
    let last = format!("R{}.ELF", crate::tree::MAX_COMPONENTS - 1);
    assert!(caps[..n].iter().any(|c| c.target.as_bytes() == last.as_bytes() && c.perms == CapPerms::EXEC));
    assert_eq!(manager_caps(&rows(crate::tree::MAX_COMPONENTS + 1)).err(), Some(azos_topology::AdmissionError::TooManyComponents));
}

/// Every distinct image any row may launch is interned in the kernel's
/// launch-name table (`azos_ipc::launch_cap::MAX_LAUNCH_NAMES`); a name
/// past it is a grant the kernel refuses to mint.
#[test]
fn the_launch_names_fit_the_kernels_table() {
    let max = crate::launch_cap::MAX_LAUNCH_NAMES;
    let topo = azos_topology::default_minimal();
    let mut names: Vec<&str> = Vec::new();
    for r in topo.tasks() {
        for c in topo.caps_of(r) {
            if c.kind == CapKind::Node && c.perms == CapPerms::EXEC && !c.target.as_str().starts_with('/')
                && !c.target.as_str().starts_with("pkg.")
                && !names.contains(&c.target.as_str())
            {
                names.push(c.target.as_str());
            }
        }
    }
    assert!(names.len() <= max, "{} launch names ({names:?}) for a table of {max}", names.len());
}

fn image_row(end: u64, ceiling: u64) -> Option<u32> {
    azos_topology::memory::image_budget(Some(((0, end, 4096), 4096)), 0x8000_0000, 12, 3, 0, 3, ceiling)
}

#[test]
fn image_and_work_fit_exactly() {
    // Two load pages, stack, root, three independent two-table paths, three working pages.
    assert_eq!(image_row(8192, 13), Some(13));
    assert_eq!(image_row(12288, 14), Some(14));
}

#[test]
fn one_more_page_exceeds_row() {
    assert_eq!(image_row(8193, 13), None);
}

#[test]
fn missing_image_cannot_spend_working() {
    assert_eq!(azos_topology::memory::image_budget(None, 0x8000_0000, 12, 3, 0, 64, 64), None);
}

#[test]
fn not_a_type_check() {
    assert!(!azos_topology::builder::TYPE_CHECK, "this build is a type check (AZOS_TYPECHECK or a table without layouts): its budgets are stand-ins");
}

#[test]
fn stand_in_only_when_missing() {
    use azos_topology::builder::image_or_stand_in;
    let built = Some(((0x1000, 0x5000, 0), 0x3000));
    assert_eq!(image_or_stand_in(built, true), built);
    assert_eq!(image_or_stand_in(built, false), built);
    assert_eq!(image_or_stand_in(None, false), None);
    assert!(image_or_stand_in(None, true).is_some());
}

#[test]
fn stand_in_keeps_built_row() {
    use azos_topology::builder::image_or_stand_in;
    let fits = |end, ceiling| azos_topology::memory::image_budget(image_or_stand_in(Some(((0, end, 4096), 4096)), true), 0x8000_0000, 12, 3, 0, 3, ceiling);
    assert_eq!(fits(8192, 13), Some(13));
    assert_eq!(fits(8193, 13), None);
    assert!(azos_topology::memory::image_budget(image_or_stand_in(None, true), 0x8000_0000, 12, 3, 0, 3, 4096).is_some());
}

#[test]
fn staged_file_running_image_have() {
    let layout = Some(((0, 4096, 4096), 14 * 4096));
    let pages = |limit| azos_topology::memory::image_budget(layout, 0x8000_0000, 12, 3, 0, 3, limit);
    assert_eq!(pages(14), Some(14));
    assert_eq!(pages(13), None);
}

#[test]
fn program_ceiling_refuses_by_name() {
    use azos_topology::memory::program_ceiling;
    assert_eq!(program_ceiling(4096, 0), 4096, "0 is installed RAM");
    assert_eq!(program_ceiling(4096, 13), 13, "a set ceiling below RAM is the bound");
    assert_eq!(program_ceiling(12, 13), 12, "a ceiling never grants more than RAM");
    assert_eq!(image_row(8192, program_ceiling(4096, 12)), None, "a row past the ceiling was built");
    let code: String = include_str!("../../../../crates/core/topology/src/builder/image_budgets.rs")
        .lines().filter(|l| !l.trim_start().starts_with("//")).flat_map(str::chars).filter(|c| !c.is_whitespace()).collect();
    assert!(code.contains("letmax=crate::memory::program_ceiling(azos_limits::RAM_SIZEasu64*256,azos_limits::PROGRAM_MEM_PAGES_MAXasu64);"),
            "the program rows do not read PROGRAM_MEM_PAGES_MAX");
    assert_eq!(code.matches(",max,)").count() + code.matches(",max)").count(), 1, "the ceiling is not what image_budget is given");
}

#[test]
fn why_row_covers_shipped_image() {
    host_needs!(azos_limits::USERSPACE_WHY && azos_limits::ARCH_RISCV64, "CONFIG_USERSPACE_WHY=y+CONFIG_ARCH_RISCV64=y");
    let ((lo, hi, stack), _) = azos_topology::builder::built_layout(b"WHY.ELF").expect("WHY.ELF is not in the image table");
    let top = if azos_limits::RISCV_DRAM_BASE == 0 { 0x8000_0000 } else { azos_limits::RISCV_DRAM_BASE as u64 };
    let need = azos_topology::memory::image_frames((lo, hi, stack), top, 12, 3).unwrap();
    let topo = azos_topology::default_minimal();
    let why = topo.find_task(&azos_topology::MaybeStr::from_bytes(b"WHY.ELF")).unwrap();
    println!("WHY.ELF: image {need} pages, row budget {} pages", why.mem_pages);
    assert!(why.mem_pages as u64 >= need + azos_limits::WHY_WORK_BLOCKS as u64 * azos_limits::USER_ALLOC_BLOCK_KB.div_ceil(4) as u64);
}

#[test]
fn compcli_row_covers_image() {
    host_needs!(azos_topology::builder::COMPCLI_ROW && azos_limits::ARCH_RISCV64, "CONFIG_USERSPACE_COMPCLI=y+CONFIG_ARCH_RISCV64=y");
    // The host table holds the programs of its own configuration, which has no robot; a real image build refuses the row when COMPCLI.ELF is missing.
    let Some((layout, _)) = azos_topology::builder::built_layout(b"COMPCLI.ELF") else {
        println!("COMPCLI.ELF is not in this table: nothing to measure");
        return;
    };
    let top = if azos_limits::RISCV_DRAM_BASE == 0 { 0x8000_0000 } else { azos_limits::RISCV_DRAM_BASE as u64 };
    let image = azos_topology::memory::image_frames(layout, top, 12, 3).unwrap();
    // One page and two page tables for each of the ring and receive mappings,
    // plus two tensor mappings whenever the inference service is enabled.
    let mut work = 6 + if azos_limits::USERSPACE_MLSRV { 6 } else { 0 };
    if azos_limits::CAMERA_PIPELINE {
        work += azos_limits::FRAME_BYTES.div_ceil(4096) as u64 + 2;
    }
    let topo = azos_topology::default_minimal();
    let row = topo.find_task(&azos_topology::MaybeStr::from_bytes(b"COMPCLI.ELF")).unwrap();
    assert!(row.mem_pages as u64 >= image + work);
}
