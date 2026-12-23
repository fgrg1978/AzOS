// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Memory and CPU placement: the `numa-node-id` of each `/memory` node and of each `/cpus/cpu@N`, and the `/distance-map` matrix.

use super::*;

/// What the tree says about memory placement, one item at a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NumaItem {
    /// `len` bytes at `base` belong to NUMA node `domain` (one `reg` entry of a memory node).
    Memory { base: u64, len: u64, domain: u32 },
    /// The CPU whose `reg` is `reg` (hart id on riscv64, MPIDR on aarch64) is on NUMA node `domain`.
    Cpu { reg: u64, domain: u32 },
    /// One `distance-matrix` entry: the distance from node `from` to node `to`.
    Distance { from: u32, to: u32, distance: u32 },
}

/// How many memory nodes the tree has and how many of them name a NUMA node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct NumaScan {
    pub memory_nodes: usize,
    pub with_domain: usize,
}

impl NumaScan {
    /// Every memory node names its NUMA node, and there is one. A tree where only some do says nothing usable: the machine is one node.
    /// Canary `dtb-numa-partial-canary`: one node that names its domain is enough.
    pub const fn complete(&self) -> bool {
        if cfg!(feature = "dtb-numa-partial-canary") {
            return self.with_domain != 0;
        }
        self.with_domain != 0 && self.with_domain == self.memory_nodes
    }
}

fn be32(b: &[u8], off: usize) -> Option<u32> {
    let w = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([w[0], w[1], w[2], w[3]]))
}

/// The NUL-terminated string at `off`, which must end before `end`.
fn cstr(b: &[u8], off: usize, end: usize) -> Option<&[u8]> {
    let s = b.get(off..end)?;
    s.iter().position(|&c| c == 0).map(|n| &s[..n])
}

/// Walk the tree once and report, through `f`, every `reg` entry of each `/memory` node that has a `numa-node-id`, the `reg` of each `/cpus` child that has one, and every `distance-matrix` entry of `/distance-map`
/// (a node whose `compatible` is `numa-distance-map-v1` counts too).
/// `None` when the blob is malformed, a memory node's `reg` is not a whole number of entries (the root's `#address-cells` and `#size-cells` give the entry, 2 and 1 when absent), a CPU's `reg` is not one `/cpus` `#address-cells` wide (2 when absent), or the matrix is not whole triples.
/// Items already reported before a `None` must be dropped by the caller.
pub fn numa_scan(blob: &[u8], f: &mut dyn FnMut(NumaItem)) -> Option<NumaScan> {
    if be32(blob, 0)? != FDT_MAGIC || be32(blob, 20)? < 16 {
        return None;
    }
    let end = be32(blob, 4)? as usize;
    if end < FDT_HEADER_SIZE || end > MAX_DTB_SIZE || end > blob.len() {
        return None;
    }
    let tree = &blob[..end];
    let mut off = be32(tree, 8)? as usize;
    let strings_off = be32(tree, 12)? as usize;
    let strings_end = strings_off.checked_add(be32(tree, 32)? as usize)?;
    if off >= end || strings_end > end {
        return None;
    }

    let (mut ac, mut sc) = (2u32, 1u32);
    let mut cpus = false;
    let mut cpu_ac = 2u32;
    let mut cpu_reg: &[u8] = &[];
    let mut cpu_domain: Option<u32> = None;
    let mut depth = 0usize;
    let mut scan = NumaScan::default();
    let mut memory = false;
    let mut map = false;
    let mut reg: &[u8] = &[];
    let mut domain: Option<u32> = None;
    let mut matrix: Option<&[u8]> = None;
    loop {
        let tok = be32(tree, off)?;
        off += 4;
        match tok {
            FDT_BEGIN_NODE => {
                let name = cstr(tree, off, end)?;
                depth += 1;
                if depth == 2 {
                    (reg, domain, matrix) = (&[], None, None);
                    memory = name == b"memory" || name.starts_with(b"memory@");
                    map = name == b"distance-map";
                    cpus = name == b"cpus";
                    cpu_ac = 2;
                }
                if depth == 3 {
                    (cpu_reg, cpu_domain) = (&[], None);
                }
                off = align4_checked(off + name.len() + 1)?;
            }
            FDT_END_NODE => {
                if depth == 0 {
                    return None;
                }
                if depth == 3 && cpus {
                    if let Some(d) = cpu_domain {
                        let width = if cfg!(feature = "dtb-numa-cpu-width-canary") { ac } else { cpu_ac };
                        if !matches!(width, 1 | 2) || cpu_reg.len() != width as usize * 4 {
                            return None;
                        }
                        f(NumaItem::Cpu { reg: cells_at(cpu_reg, 0, width)?, domain: d });
                    }
                }
                if depth == 2 {
                    cpus = false;
                    if memory {
                        scan.memory_nodes += 1;
                        if let Some(d) = domain {
                            scan.with_domain += 1;
                            let entry = (ac as usize + sc as usize) * 4;
                            if !matches!(ac, 1 | 2) || !matches!(sc, 1 | 2) || reg.len() % entry != 0 {
                                return None;
                            }
                            for i in 0..reg.len() / entry {
                                let base = cells_at(reg, i * entry, ac)?;
                                let len = cells_at(reg, i * entry + ac as usize * 4, sc)?;
                                f(NumaItem::Memory { base, len, domain: d });
                            }
                        }
                    }
                    if let (true, Some(m)) = (map, matrix) {
                        if m.len() % 12 != 0 {
                            return None;
                        }
                        for t in m.chunks_exact(12) {
                            let w = |i: usize| u32::from_be_bytes([t[i], t[i + 1], t[i + 2], t[i + 3]]);
                            f(NumaItem::Distance { from: w(0), to: w(4), distance: w(8) });
                        }
                    }
                    (memory, map) = (false, false);
                }
                depth -= 1;
            }
            FDT_PROP => {
                let len = be32(tree, off)? as usize;
                let name = strings_off.checked_add(be32(tree, off + 4)? as usize)?;
                off += 8;
                let val = tree.get(off..off.checked_add(len)?)?;
                if name < strings_end && (depth == 1 || depth == 2 || (depth == 3 && cpus)) {
                    let word = || (len == 4).then(|| u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
                    match (depth, cstr(tree, name, strings_end)?) {
                        (1, b"#address-cells") => ac = word().unwrap_or(0),
                        (1, b"#size-cells") => sc = word().unwrap_or(0),
                        (2, b"#address-cells") if cpus => cpu_ac = word().unwrap_or(0),
                        (3, b"reg") => cpu_reg = val,
                        (3, b"numa-node-id") => cpu_domain = word(),
                        (2, b"device_type") => memory |= val.starts_with(b"memory\0"),
                        (2, b"reg") => reg = val,
                        (2, b"numa-node-id") => domain = word(),
                        (2, b"compatible") => map |= compatible_has(val, b"numa-distance-map-v1"),
                        (2, b"distance-matrix") => matrix = Some(val),
                        _ => {}
                    }
                }
                off = align4_checked(off + len)?;
            }
            FDT_NOP => {}
            FDT_END => return if depth == 0 { Some(scan) } else { None },
            _ => return None,
        }
    }
}
