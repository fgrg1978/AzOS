// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The row of the comparative benchmark (`userspace/bench/vsbench`), which forks, in the kernels built to run it.

use super::*;

const TASK_VSBENCH_IMAGE: &[u8] = b"VSBENCH.ELF";
/// Live `VSBENCH.ELF` processes: the program, the four competitors its
/// `ctxsw-loaded` lane forks, and a peer of an earlier lane still exiting.
const VSBENCH_INSTANCES: u16 = 6;

/// The `nicq` lanes' grant, which the autorun row holds as it does the program's others: the queue of the second NIC. It is named by
/// the order the NICs came up in, which a bench boot fixes.
pub(super) const NIC_QUEUE: bool = cfg!(feature = "vsbench-row") && azos_limits::NET_NIC_QUEUES && azos_limits::NET_NICQ_ETH_NAMES;
pub(super) const NIC_QUEUE_CAP: CapSpec<'static> =
    CapSpec { kind: CapKind::Device, perms: CapPerms::RW, target: MaybeStr::from_bytes(b"nicq.eth1.0"), transfer: false, actuator: false, ops: 0 };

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
    topo.set_last_task_fork_children(VSBENCH_INSTANCES - 1);
}
