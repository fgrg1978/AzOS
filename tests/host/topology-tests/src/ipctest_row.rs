// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The QEMU gate's `IPCTEST.ELF` row (feature `ipc-endpoint-canary`, which `vsbench-row` takes the row from). The probe starts about ten live copies of itself,
//! each an instance of its row, so the row declares them.

#[cfg(all(feature = "ipc-endpoint-canary", not(feature = "vsbench-row")))]
use crate::row_gate;
use azos_abi::cap::CapPerms;
use azos_topology::{default_minimal, MaybeStr};
#[cfg(all(feature = "ipc-endpoint-canary", not(feature = "vsbench-row")))]
use azos_topology::TaskSpec;

const IPCTEST: &[u8] = b"IPCTEST.ELF";
const ON: bool = cfg!(feature = "ipc-endpoint-canary") && azos_limits::USERSPACE_IPCTEST && !cfg!(feature = "vsbench-row");
/// The heartbeat and eight phase-A clients, with two slots for overlapping teardown.
const LIVE_CHILDREN: u16 = 11;
/// The probe's pages at exec, at 4 KiB frames, and the frames any image takes
/// whatever the base page (text, data, stack, three table levels, slack).
#[cfg(all(feature = "ipc-endpoint-canary", not(feature = "vsbench-row")))]
const PROBE_EXEC_PAGES: u64 = 21;
#[cfg(all(feature = "ipc-endpoint-canary", not(feature = "vsbench-row")))]
const IMAGE_MIN_FRAMES: u64 = 8;

/// **The row holds nothing, receives the parent's call right alone, sits below the `autorun` row that serves it, and
/// declares its children; that row may start the image and may not lend it on.**
///
/// Mutant: `ipctest-row-receives-nothing`.
#[test]
fn ipctest_row_declares_its_children() {
    let topo = default_minimal();
    let row = topo.find_task(&MaybeStr::from_bytes(IPCTEST));
    if !ON {
        assert!(row.is_none(), "IPCTEST.ELF has a row with the probe disabled");
        return;
    }
    let row = row.expect("ipc-endpoint-canary: no IPCTEST.ELF row");
    let autorun = topo.find_task(&MaybeStr::from_bytes(b"autorun")).unwrap();
    assert!(row.priority > autorun.priority, "the server sits above its clients");
    assert!(topo.caps_of(row).is_empty(), "a child holds what it is lent alone");
    let receives: Vec<&str> = topo.receives_of(row).iter().map(|n| n.as_str()).collect();
    assert_eq!(receives, ["ntest"]);
    let launch: Vec<bool> = topo.caps_of(autorun).iter()
        .filter(|c| c.perms == CapPerms::EXEC && c.target.as_str() == "IPCTEST.ELF").map(|c| c.transfer).collect();
    assert_eq!(launch, [false]);
    assert!(row.instance_count() > LIVE_CHILDREN, "{} instances", row.instance_count());
    assert!(!row.start);
}

#[cfg(all(feature = "ipc-endpoint-canary", not(feature = "vsbench-row")))]
#[test]
fn sdk_child_has_own_row() {
    host_needs!(azos_limits::USERSPACE_SDKTEST, "CONFIG_USERSPACE_SDKTEST=y");
    host_needs!(azos_limits::FS_SUBDIR_CAPS, "CONFIG_FS_SUBDIR_CAPS=y");
    let topo = default_minimal();
    let parent = topo.row_mem(b"SDKTEST.ELF", Some(azos_topology::AUTORUN_ROW), azos_topology::RING3_DEFAULT_PAGES).unwrap();
    let child = topo.row_mem(b"SDKDIR.ELF", None, azos_topology::RING3_DEFAULT_PAGES).unwrap();
    assert_ne!(parent.index, child.index);
    assert_eq!(child.instances, 1);
    let receiver = topo.find_task(&MaybeStr::from_bytes(child.row)).unwrap();
    assert!(receiver.receives_dir);
    let autorun = topo.find_task(&MaybeStr::from_bytes(azos_topology::AUTORUN_ROW)).unwrap();
    assert!(topo.caps_of(autorun).iter().any(|c| c.perms == CapPerms::EXEC && c.target.as_bytes() == child.row));
}

/// Free pages at memory admission, the one input only a boot measures: the
/// lowest the gate's 128 MiB QEMU boots printed (`[TOPO] Memory admission:`)
/// at this build's base page.
#[cfg(all(feature = "ipc-endpoint-canary", not(feature = "vsbench-row")))]
const fn qemu_free_pages() -> u64 {
    match azos_limits::PAGE_SHIFT {
        14 => 29_308,
        16 => 28_800,
        _ => 28_985,
    }
}

/// **Each instance's budget holds the probe**: its image and phase C's
/// window, in frames of this build's base page.
#[cfg(all(feature = "ipc-endpoint-canary", not(feature = "vsbench-row")))]
#[test]
fn ipctests_budget_holds_its_window() {
    host_needs!(azos_limits::USERSPACE_IPCTEST, "CONFIG_USERSPACE_IPCTEST=y");
    let topo = default_minimal();
    let row = topo.find_task(&MaybeStr::from_bytes(IPCTEST)).unwrap();
    let frame = 1u64 << azos_limits::PAGE_SHIFT;
    let quota = azos_topology::frames_for(row.mem_pages as u64, frame);
    let window = (crate::ipctest_window::WINDOW_REGION_BYTES as u64).div_ceil(frame);
    let image = azos_topology::frames_for(PROBE_EXEC_PAGES, frame).max(IMAGE_MIN_FRAMES);
    assert!(quota >= window + image, "{quota} frames for a {window}-frame window and a {image}-frame image");
}

/// **The QEMU topology with the row is still admitted**, with the kernel's
/// reserve and fork predicate (the shipped seccomp profiles) at this base page.
#[cfg(all(feature = "ipc-endpoint-canary", not(feature = "vsbench-row")))]
#[test]
fn qemu_topology_with_ipctest_admitted() {
    use crate::seccomp::{profile_can_fork, profile_named};
    use azos_topology::boot_admission::{kernel_reserve_pages, may_fork};
    host_needs!(azos_limits::USERSPACE_IPCTEST, "CONFIG_USERSPACE_IPCTEST=y");
    let topo = default_minimal();
    let forks = |t: &TaskSpec<'_>| may_fork(t, |n| profile_named(n).map(profile_can_fork));
    let r = topo
        .memory_admission(qemu_free_pages(), kernel_reserve_pages(), azos_topology::RING3_DEFAULT_PAGES, &forks)
        .expect("the QEMU topology is refused with the IPCTEST.ELF row");
    let row = topo.find_task(&MaybeStr::from_bytes(IPCTEST)).unwrap();
    let ipctest = row.instance_count() as u64 * row.mem_pages as u64;
    assert!(!forks(row), "IPCTEST.ELF is counted as forking");
    assert!(r.ceiling_pages >= ipctest);
}

/// The parent and its children share the instance limit of the resolved autorun image.
#[cfg(all(feature = "ipc-endpoint-canary", not(feature = "vsbench-row")))]
#[test]
fn row_admits_ipctest_children() {
    host_needs!(azos_limits::USERSPACE_IPCTEST, "CONFIG_USERSPACE_IPCTEST=y");
    let topo = default_minimal();
    let mem = topo.row_mem(IPCTEST, Some(azos_topology::AUTORUN_ROW), azos_topology::RING3_DEFAULT_PAGES).unwrap();
    assert_eq!(mem.row, IPCTEST);
    let cap = mem.instances;
    let gate_row = mem.index + 1;
    assert!(row_gate::row_claim(gate_row, cap), "the parent's own instance");
    assert_eq!(row_gate::row_cap(gate_row), cap);
    let mut started = 0u16;
    while row_gate::row_claim(gate_row, cap) {
        started += 1;
        assert!(started < cap, "the gate took more children than the row declares");
    }
    assert!(started >= LIVE_CHILDREN, "only {started} children fit");
    assert_eq!(started, cap - 1, "the gate refused before the row's count");
    for _ in 0..=started {
        row_gate::row_release(gate_row);
    }
    assert_eq!(row_gate::row_live(gate_row), 0);
}
