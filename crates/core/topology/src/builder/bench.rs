// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Rows of the programs that fork under a gate or a bench: the comparative benchmark
//! (`userspace/bench/vsbench`) and the QEMU gate's IPC probe, in the kernels built to run them.

use super::*;

const TASK_VSBENCH_IMAGE: &[u8] = b"VSBENCH.ELF";
/// Live `VSBENCH.ELF` processes: the program, the four competitors its
/// `ctxsw-loaded` lane forks, and a peer of an earlier lane still exiting.
const VSBENCH_INSTANCES: u16 = 6;
/// Frame budget of one `VSBENCH.ELF` process, in topology pages: the 2 MiB its
/// `map+touch` lane faults in, its image, stacks and tables, with room. A
/// fork child starts with its page tables and copies only what it writes.
const VSBENCH_MEM_PAGES: u32 = 1024;

/// `VSBENCH.ELF`'s row under feature `vsbench-row`: the peers it forks are
/// instances of it. Class and priority are the `autorun` row's, which also
/// still gives the program its capabilities.
pub(super) fn push_vsbench_row(topo: &mut Topology<'static>) {
    if !cfg!(feature = "vsbench-row") {
        return;
    }
    let autorun = topo.find_task(&MaybeStr::from_bytes(TASK_AUTORUN)).expect("default_minimal_topology: no autorun row");
    topo.push_task(MaybeStr::from_bytes(TASK_VSBENCH_IMAGE), autorun.class_name, autorun.priority, &[])
        .expect("default_minimal_topology: VSBENCH.ELF push failed");
    topo.set_last_task_mem_pages(VSBENCH_MEM_PAGES);
    topo.set_last_task_instances(VSBENCH_INSTANCES);
}

#[cfg(feature = "ipc-endpoint-canary")]
const TASK_IPCTEST_IMAGE: &[u8] = b"IPCTEST.ELF";
/// Phase A needs the parent, its heartbeat and eight clients. Leave room for
/// children from preceding phases whose teardown overlaps the next fork.
#[cfg(feature = "ipc-endpoint-canary")]
const IPCTEST_INSTANCES: u16 = 16;
/// Frame budget of one `IPCTEST.ELF` process, in topology pages: 96 for its
/// own pages (21 at exec) and phase C's window, at 4 KiB frames; under a
/// larger base page at least the floor of `ABICHILD_MIN_FRAMES`.
#[cfg(feature = "ipc-endpoint-canary")]
const IPCTEST_MEM_PAGES: u32 = at_least_frames(96 + IPCTEST_WINDOW_PAGES, ABICHILD_MIN_FRAMES);
/// The shared region phase C maps and releases: 256 KiB at every base page.
#[cfg(feature = "ipc-endpoint-canary")]
const IPCTEST_WINDOW_PAGES: u32 = ((256 << 10) / crate::memory::TOPOLOGY_PAGE) as u32;

/// `IPCTEST.ELF`, the autorun program of the QEMU IPC rows: class and priority
/// of `autorun`, no capability of its own (those still come from `autorun`).
/// A kernel that carries the `vsbench-row` boots the benchmark volume, never the
/// probe, and admission counts a forking row twice: both rows together overflow
/// the 128 MiB of a gate boot, so that kernel has no row for the probe.
#[cfg(feature = "ipc-endpoint-canary")]
pub(super) fn push_ipctest_row(topo: &mut Topology<'static>) {
    if !azos_limits::USERSPACE_IPCTEST || cfg!(feature = "vsbench-row") {
        return;
    }
    let autorun = topo.find_task(&MaybeStr::from_bytes(TASK_AUTORUN)).expect("default_minimal_topology: no autorun row");
    topo.push_task(MaybeStr::from_bytes(TASK_IPCTEST_IMAGE), autorun.class_name, autorun.priority, &[])
        .expect("default_minimal_topology: IPCTEST.ELF push failed");
    topo.set_last_task_mem_pages(IPCTEST_MEM_PAGES);
    topo.set_last_task_instances(IPCTEST_INSTANCES);
}

#[cfg(not(feature = "ipc-endpoint-canary"))]
pub(super) fn push_ipctest_row(_topo: &mut Topology<'static>) {}
