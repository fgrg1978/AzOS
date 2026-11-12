// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

// ---------------------------------------------------------------
// CPU topology: /cpus/cpu-map and capacity-dmips-mhz
// ---------------------------------------------------------------

/// CPU nodes [`dtb_cpu_topology`] records, in document order (the same bound
/// as [`MAX_CPU_REG`]).
pub const DT_TOPO_CPUS: usize = MAX_CPU_REG;
/// A level the `cpu-map` does not name.
pub const DT_TOPO_NONE: u32 = u32::MAX;

/// One `device_type = "cpu"` node and where `/cpus/cpu-map` puts it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtCpuTopo {
    /// Its `reg`: the hart id on riscv64, the MPIDR affinity on aarch64.
    pub reg: u64,
    /// `capacity-dmips-mhz`, 0 if absent.
    pub capacity_dmips_mhz: u32,
    /// Ordinal of its `socketN` node among all of them, [`DT_TOPO_NONE`] when
    /// the map has no socket level.
    pub socket: u32,
    /// Ordinal of the innermost `clusterN` node holding it, or
    /// [`DT_TOPO_NONE`]. (The binding nests clusters; the innermost is the one
    /// whose cores share what a cluster shares.)
    pub cluster: u32,
    /// Ordinal of its `coreN` node. Hardware threads (`threadN` children of
    /// one core) have the same one. [`DT_TOPO_NONE`] when the CPU is not in
    /// the map.
    pub core: u32,
}

/// Everything [`dtb_cpu_topology`] read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtTopology {
    /// CPU nodes, document order.
    pub cpus: [DtCpuTopo; DT_TOPO_CPUS],
    /// Entries used in `cpus`.
    pub n_cpus: usize,
    /// The DTB has a `/cpus/cpu-map`.
    pub has_cpu_map: bool,
    /// More CPU nodes, or `cpu-map` leaves, than fit were present.
    pub truncated: bool,
}

impl DtTopology {
    const EMPTY_CPU: DtCpuTopo =
        DtCpuTopo { reg: 0, capacity_dmips_mhz: 0, socket: DT_TOPO_NONE, cluster: DT_TOPO_NONE, core: DT_TOPO_NONE };

    /// Nothing read.
    pub const EMPTY: Self =
        Self { cpus: [Self::EMPTY_CPU; DT_TOPO_CPUS], n_cpus: 0, has_cpu_map: false, truncated: false };

    /// The CPUs read.
    pub fn cpus(&self) -> &[DtCpuTopo] {
        &self.cpus[..self.n_cpus]
    }
}

/// Deepest nesting [`dtb_cpu_topology`] follows.
const TOPO_SCAN_DEPTH: usize = 16;

/// What a node of the scan is, by name: `cpus`, `cpu-map` under it, and the
/// four kinds of node under `cpu-map`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum TopoKind {
    Other,
    Cpus,
    Map,
    Socket,
    Cluster,
    Core,
    Thread,
}

#[derive(Clone, Copy)]
struct TopoNode {
    kind: TopoKind,
    is_cpu: bool,
    phandle: u32,
    reg: u64,
    cap: u32,
    socket: u32,
    cluster: u32,
    core: u32,
}

impl TopoNode {
    const EMPTY: Self = Self {
        kind: TopoKind::Other,
        is_cpu: false,
        phandle: 0,
        reg: 0,
        cap: 0,
        socket: DT_TOPO_NONE,
        cluster: DT_TOPO_NONE,
        core: DT_TOPO_NONE,
    };
}

/// Read where `/cpus/cpu-map` puts each CPU, and each CPU's
/// `capacity-dmips-mhz`.
///
/// The map is a tree of `socketN` / `clusterN` / `coreN` / `threadN` nodes
/// (the same for riscv64 and arm); a leaf names its CPU with `cpu = <phandle>`.
/// Each socket, cluster and core node gets the next ordinal in document order,
/// so two CPUs share a level exactly when their ordinals at it are equal.
/// A leaf directly in a cluster (the binding does not allow it) is a core of
/// its own. A DTB with no map gives every CPU all [`DT_TOPO_NONE`]. CPU nodes
/// are recognised by `device_type`, the map by node names (it has no
/// `compatible`), through the same bounded [`TokCursor`] [`dtb_energy`] uses.
/// Phandles are resolved here: a CPU without a `phandle`, or one no leaf names,
/// is not in the map.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_cpu_topology(ptr: *const u8) -> Option<DtTopology> {
    let mut c = unsafe { TokCursor::new(ptr) }?;
    let mut out = DtTopology::EMPTY;
    // Leaves of the map: (phandle, socket, cluster, core).
    let mut leaves = [(0u32, DT_TOPO_NONE, DT_TOPO_NONE, DT_TOPO_NONE); DT_TOPO_CPUS];
    let mut n_leaves = 0usize;
    // Each CPU node's `phandle`, index = its place in `out.cpus`.
    let mut cpu_phandle = [0u32; DT_TOPO_CPUS];
    let (mut n_socket, mut n_cluster, mut n_core) = (0u32, 0u32, 0u32);
    let mut st = [TopoNode::EMPTY; TOPO_SCAN_DEPTH];
    let mut depth = 0usize;
    loop {
        match unsafe { c.next() } {
            Some(Tok::Begin) => {
                if depth + 1 >= TOPO_SCAN_DEPTH {
                    break;
                }
                let parent = st[depth];
                depth += 1;
                let name = unsafe { c.node_name() };
                let mut n = TopoNode::EMPTY;
                n.kind = if depth == 2 && name == b"cpus" {
                    TopoKind::Cpus
                } else if parent.kind == TopoKind::Cpus && name == b"cpu-map" {
                    out.has_cpu_map = true;
                    TopoKind::Map
                } else if matches!(
                    parent.kind,
                    TopoKind::Map | TopoKind::Socket | TopoKind::Cluster | TopoKind::Core
                ) {
                    if name.starts_with(b"socket") {
                        TopoKind::Socket
                    } else if name.starts_with(b"cluster") {
                        TopoKind::Cluster
                    } else if name.starts_with(b"core") {
                        TopoKind::Core
                    } else if name.starts_with(b"thread") {
                        TopoKind::Thread
                    } else {
                        TopoKind::Other
                    }
                } else {
                    TopoKind::Other
                };
                // A node of the map carries its parent's levels, and its own.
                (n.socket, n.cluster, n.core) = (parent.socket, parent.cluster, parent.core);
                match n.kind {
                    TopoKind::Socket => {
                        n.socket = n_socket;
                        n_socket += 1;
                    }
                    TopoKind::Cluster => {
                        n.cluster = n_cluster;
                        n_cluster += 1;
                    }
                    TopoKind::Core => {
                        n.core = n_core;
                        n_core += 1;
                    }
                    _ => {}
                }
                st[depth] = n;
            }
            Some(Tok::End) => {
                if depth == 0 {
                    break;
                }
                let n = st[depth];
                if n.is_cpu {
                    if out.n_cpus < DT_TOPO_CPUS {
                        out.cpus[out.n_cpus] = DtCpuTopo {
                            reg: n.reg,
                            capacity_dmips_mhz: n.cap,
                            socket: DT_TOPO_NONE,
                            cluster: DT_TOPO_NONE,
                            core: DT_TOPO_NONE,
                        };
                        // Kept beside the CPU until the whole map is known.
                        cpu_phandle[out.n_cpus] = n.phandle;
                        out.n_cpus += 1;
                    } else {
                        out.truncated = true;
                    }
                }
                depth -= 1;
            }
            Some(Tok::Prop(name, off, len)) => {
                if depth == 0 || depth >= TOPO_SCAN_DEPTH {
                    continue;
                }
                let n = &mut st[depth];
                unsafe {
                    if c.name_is(name, b"device_type") {
                        n.is_cpu = c.bytes(off, len).split(|&b| b == 0).next() == Some(&b"cpu"[..]);
                    } else if len == 4 && (c.name_is(name, b"phandle") || c.name_is(name, b"linux,phandle")) {
                        n.phandle = c.be32(off, 0);
                    } else if c.name_is(name, b"reg") && (len == 4 || len == 8) {
                        n.reg = if len == 8 {
                            ((c.be32(off, 0) as u64) << 32) | c.be32(off, 1) as u64
                        } else {
                            c.be32(off, 0) as u64
                        };
                    } else if len == 4 && c.name_is(name, b"capacity-dmips-mhz") {
                        n.cap = c.be32(off, 0);
                    } else if len == 4
                        && c.name_is(name, b"cpu")
                        && matches!(n.kind, TopoKind::Cluster | TopoKind::Core | TopoKind::Thread)
                    {
                        if n.core == DT_TOPO_NONE {
                            n.core = n_core;
                            n_core += 1;
                        }
                        if n_leaves < DT_TOPO_CPUS {
                            leaves[n_leaves] = (c.be32(off, 0), n.socket, n.cluster, n.core);
                            n_leaves += 1;
                        } else {
                            out.truncated = true;
                        }
                    }
                }
            }
            Some(Tok::Nop) => {}
            None => break,
        }
    }
    for i in 0..out.n_cpus {
        let ph = cpu_phandle[i];
        if ph == 0 {
            continue;
        }
        if let Some(&(_, socket, cluster, core)) = leaves[..n_leaves].iter().find(|l| l.0 == ph) {
            out.cpus[i].socket = socket;
            out.cpus[i].cluster = cluster;
            out.cpus[i].core = core;
        }
    }
    Some(out)
}
