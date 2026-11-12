// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

// ---------------------------------------------------------------
// Energy model tables: operating-points-v2, idle-states
// ---------------------------------------------------------------

/// CPUs [`dtb_energy`] records, in document order (the same bound as
/// [`MAX_CPU_REG`]).
pub const DT_ENERGY_CPUS: usize = MAX_CPU_REG;
/// OPP tables it records.
pub const DT_ENERGY_TABLES: usize = 4;
/// OPPs per table it records.
pub const DT_ENERGY_OPPS: usize = 16;
/// Idle-state nodes it records.
pub const DT_ENERGY_IDLE: usize = 8;
/// `cpu-idle-states` entries per CPU it records.
pub const DT_ENERGY_CPU_IDLE: usize = 4;
/// Bytes of an `idle-state-name` it keeps.
pub const DT_ENERGY_NAME: usize = 16;

/// One enabled `device_type = "cpu"` node, as far as the energy model cares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtCpuEnergy {
    /// Its `reg`: the hart id on riscv64, the MPIDR affinity on aarch64 (one
    /// or two cells). The kernel turns it into the logical CPU the energy
    /// model's masks name: a node's place in the document is not its logical
    /// number (the boot CPU is logical 0).
    pub reg: u64,
    /// Phandle its `operating-points-v2` names, 0 if it has none.
    pub opp_table: u32,
    /// `capacity-dmips-mhz`, 0 if absent.
    pub capacity_dmips_mhz: u32,
    /// Phandles of its `cpu-idle-states`, shallowest first.
    pub idle_states: [u32; DT_ENERGY_CPU_IDLE],
    /// Entries used in `idle_states`.
    pub n_idle: u8,
}

/// One OPP node of an `operating-points-v2` table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtOpp {
    /// `opp-hz` (its first value), Hz.
    pub hz: u64,
    /// `opp-microwatt`, summed over its cells (one per supply); 0 if absent.
    pub microwatt: u64,
    /// `opp-microvolt`, first supply: the target voltage, microvolts; 0 if
    /// absent or malformed (not one cell, nor three or more). The lower
    /// bound cell is not kept: an OPP is run at its target.
    pub uv: u32,
    /// The first supply's upper bound, the ceiling this OPP may be run under;
    /// equal to `uv` for a one-cell property.
    pub uv_max: u32,
}

impl DtOpp {
    /// All zero.
    pub const EMPTY: Self = Self { hz: 0, microwatt: 0, uv: 0, uv_max: 0 };
}

/// One node whose `compatible` names `operating-points-v2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtOppTable {
    /// Its phandle.
    pub phandle: u32,
    /// `opp-shared`: every CPU naming the table shares its clock.
    pub shared: bool,
    /// Its OPP children not marked `status = "disabled"`, document order.
    pub opps: [DtOpp; DT_ENERGY_OPPS],
    /// Entries used in `opps`.
    pub n_opps: u8,
    /// More OPPs than [`DT_ENERGY_OPPS`] were present.
    pub truncated: bool,
}

/// One node whose `compatible` names `arm,idle-state` or `riscv,idle-state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtIdleState {
    /// Its phandle.
    pub phandle: u32,
    /// `idle-state-name`, truncated; empty if absent.
    pub name: [u8; DT_ENERGY_NAME],
    /// Bytes used in `name`.
    pub name_len: u8,
    /// `entry-latency-us`.
    pub entry_latency_us: u32,
    /// `exit-latency-us`.
    pub exit_latency_us: u32,
    /// `min-residency-us`.
    pub min_residency_us: u32,
    /// `arm,psci-suspend-param` / `riscv,sbi-suspend-param`: the PSCI
    /// `power_state` / the SBI HSM `suspend_type` that enters the state. Both
    /// bindings make it mandatory, so `None` (absent, or not one cell) is a
    /// state the firmware cannot be asked to enter.
    pub suspend_param: Option<u32>,
    /// `local-timer-stop`: the CPU's local timer stops in this state, so a
    /// wake-up armed on it is lost.
    pub local_timer_stop: bool,
}

/// Everything [`dtb_energy`] read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtEnergy {
    /// CPU nodes, document order.
    pub cpus: [DtCpuEnergy; DT_ENERGY_CPUS],
    /// Entries used in `cpus`.
    pub n_cpus: u8,
    /// OPP tables, document order.
    pub tables: [DtOppTable; DT_ENERGY_TABLES],
    /// Entries used in `tables`.
    pub n_tables: u8,
    /// Idle-state nodes, document order.
    pub idle: [DtIdleState; DT_ENERGY_IDLE],
    /// Entries used in `idle`.
    pub n_idle: u8,
    /// Some CPU, table or idle state did not fit and was dropped.
    pub truncated: bool,
}

impl DtEnergy {
    const EMPTY_CPU: DtCpuEnergy =
        DtCpuEnergy { reg: 0, opp_table: 0, capacity_dmips_mhz: 0, idle_states: [0; DT_ENERGY_CPU_IDLE], n_idle: 0 };
    const EMPTY_TABLE: DtOppTable = DtOppTable {
        phandle: 0,
        shared: false,
        opps: [DtOpp::EMPTY; DT_ENERGY_OPPS],
        n_opps: 0,
        truncated: false,
    };
    const EMPTY_IDLE: DtIdleState = DtIdleState {
        phandle: 0,
        name: [0; DT_ENERGY_NAME],
        name_len: 0,
        entry_latency_us: 0,
        exit_latency_us: 0,
        min_residency_us: 0,
        suspend_param: None,
        local_timer_stop: false,
    };
    /// Nothing read.
    pub const EMPTY: Self = Self {
        cpus: [Self::EMPTY_CPU; DT_ENERGY_CPUS],
        n_cpus: 0,
        tables: [Self::EMPTY_TABLE; DT_ENERGY_TABLES],
        n_tables: 0,
        idle: [Self::EMPTY_IDLE; DT_ENERGY_IDLE],
        n_idle: 0,
        truncated: false,
    };

    /// The CPUs read.
    pub fn cpus(&self) -> &[DtCpuEnergy] {
        &self.cpus[..self.n_cpus as usize]
    }
    /// The tables read.
    pub fn tables(&self) -> &[DtOppTable] {
        &self.tables[..self.n_tables as usize]
    }
    /// The idle states read.
    pub fn idle_states(&self) -> &[DtIdleState] {
        &self.idle[..self.n_idle as usize]
    }
}

/// Deepest node nesting [`dtb_energy`] follows; a deeper node ends the scan
/// with what was read so far.
pub(super) const ENERGY_SCAN_DEPTH: usize = 16;

/// What one open node has said so far. An FDT puts every property of a node
/// before its first subnode, so a node's kind is settled by the time a child
/// opens (which is how an OPP is told apart: a child of a table).
#[derive(Clone, Copy)]
struct EnergyNode {
    is_cpu: bool,
    is_table: bool,
    is_idle: bool,
    is_opp: bool,
    disabled: bool,
    shared: bool,
    phandle: u32,
    reg: u64,
    opp_table: u32,
    cap: u32,
    idle: [u32; DT_ENERGY_CPU_IDLE],
    n_idle: u8,
    hz: u64,
    uw: u64,
    uv: [u32; 3],
    entry: u32,
    exit: u32,
    resid: u32,
    suspend: Option<u32>,
    timer_stop: bool,
    name: [u8; DT_ENERGY_NAME],
    name_len: u8,
}

impl EnergyNode {
    const EMPTY: Self = Self {
        is_cpu: false,
        is_table: false,
        is_idle: false,
        is_opp: false,
        disabled: false,
        shared: false,
        phandle: 0,
        reg: 0,
        opp_table: 0,
        cap: 0,
        idle: [0; DT_ENERGY_CPU_IDLE],
        n_idle: 0,
        hz: 0,
        uw: 0,
        uv: [0; 3],
        entry: 0,
        exit: 0,
        resid: 0,
        suspend: None,
        timer_stop: false,
        name: [0; DT_ENERGY_NAME],
        name_len: 0,
    };
}

/// Read the tables an energy model is built from: every enabled CPU node's
/// `reg`, `operating-points-v2`, `capacity-dmips-mhz` and `cpu-idle-states`; every
/// `operating-points-v2` table (its `phandle`, `opp-shared`, and per enabled
/// OPP child `opp-hz`, `opp-microwatt` and `opp-microvolt`); every `arm,idle-state` /
/// `riscv,idle-state` node (`phandle`, `idle-state-name`,
/// `entry-latency-us`, `exit-latency-us`, `min-residency-us`,
/// `arm,psci-suspend-param` / `riscv,sbi-suspend-param`, `local-timer-stop`).
/// Phandles are left unresolved; `azos_energy::dt` resolves them.
///
/// Nodes are recognised by their properties (`device_type = "cpu"`,
/// `compatible`), not their names, through the same bounded [`TokCursor`]
/// [`dtb_irq_triggers`] uses. Not read: `opp-supported-hw` filtering,
/// `dynamic-power-coefficient` (no power is derived from it), the supplies
/// after the first of an `opp-microvolt`, `domain-idle-states`. `None` only for a blob this cannot read; a DTB
/// with none of these nodes gives an empty [`DtEnergy`].
///
/// Not called by any default build: only the kernel's `energy` feature
/// reaches it, so the default image's code is unchanged by its existence.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_energy(ptr: *const u8) -> Option<DtEnergy> {
    let mut c = unsafe { TokCursor::new(ptr) }?;
    let mut out = DtEnergy::EMPTY;
    let mut st = [EnergyNode::EMPTY; ENERGY_SCAN_DEPTH];
    // OPPs read for the table node at `pending_depth`, committed at its end.
    let mut pending = DtEnergy::EMPTY_TABLE;
    let mut pending_depth = usize::MAX;
    let mut depth = 0usize;
    loop {
        match unsafe { c.next() } {
            Some(Tok::Begin) => {
                depth += 1;
                if depth >= ENERGY_SCAN_DEPTH {
                    break;
                }
                st[depth] = EnergyNode::EMPTY;
                st[depth].is_opp = st[depth - 1].is_table;
            }
            Some(Tok::End) => {
                if depth == 0 {
                    break;
                }
                let n = st[depth];
                if n.is_opp && !n.disabled {
                    if pending_depth != depth - 1 {
                        pending = DtEnergy::EMPTY_TABLE;
                        pending_depth = depth - 1;
                    }
                    if (pending.n_opps as usize) < DT_ENERGY_OPPS {
                        pending.opps[pending.n_opps as usize] = DtOpp { hz: n.hz, microwatt: n.uw, uv: n.uv[0], uv_max: n.uv[2] };
                        pending.n_opps += 1;
                    } else {
                        pending.truncated = true;
                    }
                } else if n.is_table {
                    let mut t = if pending_depth == depth { pending } else { DtEnergy::EMPTY_TABLE };
                    t.phandle = n.phandle;
                    t.shared = n.shared;
                    if (out.n_tables as usize) < DT_ENERGY_TABLES {
                        out.tables[out.n_tables as usize] = t;
                        out.n_tables += 1;
                    } else {
                        out.truncated = true;
                    }
                    pending_depth = usize::MAX;
                } else if n.is_cpu && !n.disabled {
                    // A disabled CPU (the JH7110's S7 monitor core) is no CPU
                    // of this boot, as `dtb_cpu_regs` drops it too.
                    if (out.n_cpus as usize) < DT_ENERGY_CPUS {
                        out.cpus[out.n_cpus as usize] = DtCpuEnergy {
                            reg: n.reg,
                            opp_table: n.opp_table,
                            capacity_dmips_mhz: n.cap,
                            idle_states: n.idle,
                            n_idle: n.n_idle,
                        };
                        out.n_cpus += 1;
                    } else {
                        out.truncated = true;
                    }
                } else if n.is_idle {
                    if (out.n_idle as usize) < DT_ENERGY_IDLE {
                        out.idle[out.n_idle as usize] = DtIdleState {
                            phandle: n.phandle,
                            name: n.name,
                            name_len: n.name_len,
                            entry_latency_us: n.entry,
                            exit_latency_us: n.exit,
                            min_residency_us: n.resid,
                            suspend_param: n.suspend,
                            local_timer_stop: n.timer_stop,
                        };
                        out.n_idle += 1;
                    } else {
                        out.truncated = true;
                    }
                }
                depth -= 1;
            }
            Some(Tok::Prop(name, off, len)) => {
                if depth == 0 || depth >= ENERGY_SCAN_DEPTH {
                    continue;
                }
                let n = &mut st[depth];
                unsafe {
                    if c.name_is(name, b"device_type") {
                        n.is_cpu = c.bytes(off, len).split(|&b| b == 0).next() == Some(&b"cpu"[..]);
                    } else if c.name_is(name, b"compatible") {
                        let v = c.bytes(off, len);
                        n.is_table = compatible_has(v, b"operating-points-v2");
                        n.is_idle = compatible_has(v, b"arm,idle-state") || compatible_has(v, b"riscv,idle-state");
                    } else if c.name_is(name, b"status") {
                        n.disabled = c.bytes(off, len).split(|&b| b == 0).next() == Some(&b"disabled"[..]);
                    } else if len == 4 && (c.name_is(name, b"phandle") || c.name_is(name, b"linux,phandle")) {
                        n.phandle = c.be32(off, 0);
                    } else if c.name_is(name, b"reg") && (len == 4 || len == 8) {
                        n.reg = if len == 8 {
                            ((c.be32(off, 0) as u64) << 32) | c.be32(off, 1) as u64
                        } else {
                            c.be32(off, 0) as u64
                        };
                    } else if c.name_is(name, b"opp-shared") {
                        n.shared = true;
                    } else if len == 4 && c.name_is(name, b"operating-points-v2") {
                        n.opp_table = c.be32(off, 0);
                    } else if len == 4 && c.name_is(name, b"capacity-dmips-mhz") {
                        n.cap = c.be32(off, 0);
                    } else if c.name_is(name, b"cpu-idle-states") {
                        let k = (len / 4).min(DT_ENERGY_CPU_IDLE);
                        for i in 0..k {
                            n.idle[i] = c.be32(off, i);
                        }
                        n.n_idle = k as u8;
                    } else if c.name_is(name, b"opp-hz") {
                        n.hz = if len >= 8 {
                            ((c.be32(off, 0) as u64) << 32) | c.be32(off, 1) as u64
                        } else if len >= 4 {
                            c.be32(off, 0) as u64
                        } else {
                            0
                        };
                    } else if c.name_is(name, b"opp-microwatt") {
                        let mut s = 0u64;
                        for i in 0..len / 4 {
                            s = s.saturating_add(c.be32(off, i) as u64);
                        }
                        n.uw = s;
                    } else if c.name_is(name, b"opp-microvolt") {
                        // `<target>` or `<target min max>` per supply; the
                        // first supply is the one read.
                        n.uv = match len / 4 {
                            1 => [c.be32(off, 0); 3],
                            0 | 2 => [0; 3],
                            _ => [c.be32(off, 0), c.be32(off, 1), c.be32(off, 2)],
                        };
                    } else if len == 4 && c.name_is(name, b"entry-latency-us") {
                        n.entry = c.be32(off, 0);
                    } else if len == 4 && c.name_is(name, b"exit-latency-us") {
                        n.exit = c.be32(off, 0);
                    } else if len == 4 && c.name_is(name, b"min-residency-us") {
                        n.resid = c.be32(off, 0);
                    } else if len == 4
                        && (c.name_is(name, b"arm,psci-suspend-param") || c.name_is(name, b"riscv,sbi-suspend-param"))
                    {
                        n.suspend = Some(c.be32(off, 0));
                    } else if c.name_is(name, b"local-timer-stop") {
                        n.timer_stop = true;
                    } else if c.name_is(name, b"idle-state-name") {
                        let v = c.bytes(off, len);
                        let s = v.split(|&b| b == 0).next().unwrap_or(&[]);
                        let k = s.len().min(DT_ENERGY_NAME);
                        n.name[..k].copy_from_slice(&s[..k]);
                        n.name_len = k as u8;
                    }
                }
            }
            Some(Tok::Nop) => {}
            None => break,
        }
    }
    Some(out)
}
