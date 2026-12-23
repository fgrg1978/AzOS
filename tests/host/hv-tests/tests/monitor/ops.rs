// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The machine under the monitor: one PE, 128 KiB of RAM, an SMMUv3, a GIC with an ITS, and firmware. Same functions as
//! crates/core/hyp-mon/src/arch/ops.rs.

use super::sysreg::{Fgt, Reg, HCR_TVM};
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};

pub const PARANGE: u8 = 2;
pub const SMMU: u64 = 0x0905_0000;
pub const ITS: u64 = 0x0808_0000;
pub const RD: u64 = 0x080a_0000;
pub const RD_STRIDE: u64 = 0x2_0000;
pub const RAM: u64 = 0x4400_0000;
pub const RAM_BYTES: u64 = 0x2_0000;
pub const HCR_VM: u64 = 1;
/// Where the monitor has firmware start a PE.
pub const SECONDARY_ENTRY: u64 = 0x4100_0800;

const SMMU_IDR0: u64 = SMMU;
const SMMU_IDR1: u64 = SMMU + 0x04;
const SMMU_IDR5: u64 = SMMU + 0x14;
const SMMU_CR0: u64 = SMMU + 0x20;
const SMMU_CR0ACK: u64 = SMMU + 0x24;
const SMMU_STRTAB_BASE: u64 = SMMU + 0x80;
const SMMU_CMDQ_PROD: u64 = SMMU + 0x98;
const SMMU_CMDQ_CONS: u64 = SMMU + 0x9c;
const SMMU_EVTQ_BASE: u64 = SMMU + 0xa0;
const SMMU_EVTQ_PROD: u64 = SMMU + 0x1_00a8;
const GITS_CTLR: u64 = ITS;
const GITS_TYPER: u64 = ITS + 0x08;
const GITS_CBASER: u64 = ITS + 0x80;
const GITS_CWRITER: u64 = ITS + 0x88;
const GITS_CREADR: u64 = ITS + 0x90;
const GITS_BASER1: u64 = ITS + 0x108;
const GITS_BASER2: u64 = ITS + 0x110;

pub struct Machine {
    pub mmfr0: u64,
    pub mmfr1: u64,
    pub mmfr3: u64,
    pub mpidr: u64,
    /// The exception taken from EL1.
    pub esr: u64,
    pub elr: u64,
    pub far: u64,
    pub hpfar: u64,
    pub spsr: u64,
    /// Exceptions handed back to EL1: vector offset, `ESR_EL1`, `FAR_EL1`.
    pub reflected: Vec<(u64, u64, u64)>,
    /// `TTBR1_EL1`, `TCR_EL1`, `SCTLR_EL1`.
    pub walk: (u64, u64, u64),
    /// What the monitor wrote for the kernel.
    pub el1_writes: Vec<(Reg, u64)>,
    pub hcrx_cleared: bool,
    pub tcr2_cleared: bool,
    pub hfgwtr: u64,
    pub hcr: u64,
    pub vttbr: u64,
    /// The PE has the monitor's vectors, and EL1 its grant.
    pub vectors: bool,
    pub granted: bool,
    /// Firmware's answers, 0 once they run out, and the calls it got.
    pub smc_answers: VecDeque<i64>,
    pub smcs: Vec<[u64; 4]>,
    /// The SMMU and the ITS take no more commands.
    pub stuck: bool,
    pub stream_table: u64,
    pub its_cmds: Vec<[u64; 4]>,
    /// The stores the monitor carried out for a trapped instruction.
    pub stores: Vec<(u64, u8, u64)>,
    pub wiped: Vec<u64>,
    regs: BTreeMap<u64, u64>,
    ram: Vec<u64>,
}

impl Machine {
    fn new() -> Machine {
        // The two tables an ITS asks for, 8 bytes an entry, at registers of its choosing.
        let regs = BTreeMap::from([(GITS_BASER1, 1 << 56 | 7 << 48), (GITS_BASER2, 4 << 56 | 7 << 48)]);
        Machine {
            mmfr0: 1 << 56 | u64::from(PARANGE), // FEAT_FGT
            mmfr1: 1 << 40 | 1 << 28,            // FEAT_HCX, FEAT_XNX
            mmfr3: 0,
            mpidr: 0x8000_0000,
            esr: 0,
            elr: 0,
            far: 0,
            hpfar: 0,
            spsr: 0,
            reflected: Vec::new(),
            walk: (0, 0, 0),
            el1_writes: Vec::new(),
            hcrx_cleared: false,
            tcr2_cleared: false,
            hfgwtr: 0,
            hcr: 0,
            vttbr: 0,
            vectors: false,
            granted: false,
            smc_answers: VecDeque::new(),
            smcs: Vec::new(),
            stuck: false,
            stream_table: 0,
            its_cmds: Vec::new(),
            stores: Vec::new(),
            wiped: Vec::new(),
            regs,
            ram: vec![0; (RAM_BYTES / 8) as usize],
        }
    }

    fn reg(&self, pa: u64) -> u64 {
        self.regs.get(&pa).copied().unwrap_or(0)
    }

    fn word(&mut self, pa: u64) -> Option<&mut u64> {
        pa.checked_sub(RAM).and_then(|off| self.ram.get_mut((off / 8) as usize))
    }

    /// Both units go through what is queued.
    fn run_units(&mut self) {
        if self.stuck {
            return;
        }
        let prod = self.reg(SMMU_CMDQ_PROD);
        self.regs.insert(SMMU_CMDQ_CONS, prod);
        let queue = self.reg(GITS_CBASER) & 0x000f_ffff_ffff_f000;
        let (mut at, end) = (self.reg(GITS_CREADR), self.reg(GITS_CWRITER));
        while at != end {
            // SAFETY: the monitor's queue page, a static of this process, which `GITS_CBASER` names.
            self.its_cmds.push(unsafe { std::ptr::read_volatile((queue + at) as *const [u64; 4]) });
            at = (at + 32) % 4096;
        }
        self.regs.insert(GITS_CREADR, at);
    }
}

thread_local!(static MACHINE: RefCell<Machine> = RefCell::new(Machine::new()));

pub fn with<R>(f: impl FnOnce(&mut Machine) -> R) -> R {
    MACHINE.with(|m| f(&mut m.borrow_mut()))
}

pub fn stick(on: bool) {
    with(|m| {
        m.stuck = on;
        m.run_units();
    });
}

pub fn poke(pa: u64, v: u64) {
    with(|m| *m.word(pa).expect("in RAM") = v);
}

pub fn peek(pa: u64) -> u64 {
    with(|m| *m.word(pa).expect("in RAM"))
}

/// The SMMU stopped a device: `rec` lands in the queue the monitor gave it.
pub fn dma_fault(rec: [u64; 4]) {
    with(|m| {
        let (queue, at) = (m.reg(SMMU_EVTQ_BASE) & 0x000f_ffff_ffff_ffe0, m.reg(SMMU_EVTQ_PROD));
        // SAFETY: the monitor's queue page, a static of this process, and a record the monitor has not read.
        unsafe { std::ptr::write_volatile((queue + at * 32) as *mut [u64; 4], rec) };
        m.regs.insert(SMMU_EVTQ_PROD, at + 1);
    });
}

pub fn mmfr0() -> u64 {
    with(|m| m.mmfr0)
}
pub fn mmfr1() -> u64 {
    with(|m| m.mmfr1)
}
pub fn mmfr3() -> u64 {
    with(|m| m.mmfr3)
}
pub fn dfr0() -> u64 {
    0
}
pub fn pfr1() -> u64 {
    0
}
pub fn host_ata() -> u64 {
    0 // This model reports no MTE.
}
pub fn mpidr() -> u64 {
    with(|m| m.mpidr)
}
pub fn esr() -> u64 {
    with(|m| m.esr)
}
pub fn elr() -> u64 {
    with(|m| m.elr)
}
pub fn skip_insn() {
    with(|m| m.elr += 4);
}
pub fn set_vectors() {
    with(|m| m.vectors = true);
}
pub fn write_hcr(v: u64) {
    with(|m| m.hcr = v);
}
pub fn grant_el1() {
    with(|m| m.granted = true);
}
pub fn el1_walk() -> (u64, u64, u64) {
    with(|m| m.walk)
}
pub fn install_walk(ttbr1: u64, tcr: u64) {
    with(|m| (m.walk.0, m.walk.1) = (ttbr1, tcr));
}
pub fn clear_hcrx() {
    with(|m| m.hcrx_cleared = true);
}
pub fn clear_tcr2() {
    with(|m| m.tcr2_cleared = true);
}
pub fn write_fgt(f: &Fgt) {
    with(|m| m.hfgwtr = f.hfgwtr);
}
pub fn trap_fgt(bits: u64) {
    with(|m| m.hfgwtr |= bits);
}
pub fn trap_tvm() {
    with(|m| m.hcr |= HCR_TVM);
}
pub fn write_el1(r: Reg, v: u64) {
    with(|m| m.el1_writes.push((r, v)));
}

pub fn smc(x: [u64; 4]) -> u64 {
    with(|m| {
        m.smcs.push(x);
        m.smc_answers.pop_front().unwrap_or(0) as u64
    })
}
pub fn pe_slots() -> u64 {
    &raw const super::mmu::HYP_PE_SLOTS as u64
}
pub fn secondary_entry() -> u64 {
    SECONDARY_ENTRY
}

pub struct Abort {
    pub far: u64,
    pub hpfar: u64,
    pub elr: u64,
    pub spsr: u64,
}

pub fn abort() -> Abort {
    with(|m| Abort { far: m.far, hpfar: m.hpfar, elr: m.elr, spsr: m.spsr })
}
pub fn enter_el1_vector(offset: u64, esr: u64, a: &Abort) {
    with(|m| m.reflected.push((offset, esr, a.far)));
}
pub fn park() -> ! {
    panic!("the monitor parked the PE")
}

pub fn enable_s2(_vtcr: u64, vttbr: u64) {
    with(|m| {
        m.vttbr = vttbr;
        m.hcr |= HCR_VM;
    });
}
pub fn switch_s2(_vtcr: u64, vttbr: u64) {
    with(|m| m.vttbr = vttbr);
}
pub fn flush_s2() {}
pub fn sync_code(_pa: u64) {}
pub fn clean(_addr: u64, _len: u64) {}
pub fn drop_line(_addr: u64) {}
pub fn publish() {}

pub fn wipe_page(pa: u64) {
    with(|m| {
        m.wiped.push(pa);
        for w in 0..512 {
            if let Some(word) = m.word(pa + w * 8) {
                *word = 0;
            }
        }
    });
}

/// Aligned as the type asks: a host linker may not give a static 64 KiB, and the pending table is only named, never read.
pub fn pa<T>(p: *const T) -> u64 {
    (p as u64).next_multiple_of(std::mem::align_of::<T>() as u64)
}

pub fn read32(pa: u64) -> u32 {
    with(|m| match pa {
        SMMU_IDR0 => 1 | 1 << 1 | 2 << 2,   // S2P, S1P, AArch64 tables
        SMMU_IDR1 => 8 << 21 | 7 << 16 | 8, // 256 commands, 128 events, 256 streams
        SMMU_IDR5 => 1 << 4 | 5,            // 4 KiB granule, 48 bits
        SMMU_CR0ACK => m.reg(SMMU_CR0) as u32,
        GITS_CTLR => m.reg(GITS_CTLR) as u32 | 1 << 31, // quiescent
        _ => m.reg(pa) as u32,
    })
}

pub fn read64(pa: u64) -> u64 {
    with(|m| match pa {
        GITS_TYPER => 1 | 1 << 19, // physical LPIs, targets by redistributor address, collections in memory
        _ => match m.word(pa) {
            Some(w) => *w,
            None => m.reg(pa),
        },
    })
}

pub fn write32(pa: u64, v: u32) {
    with(|m| {
        m.regs.insert(pa, u64::from(v));
        m.run_units();
    });
}

pub fn write64(pa: u64, v: u64) {
    with(|m| {
        if pa == SMMU_STRTAB_BASE {
            m.stream_table = v;
        }
        m.regs.insert(pa, v);
        m.run_units();
    });
}

pub fn store(pa: u64, size: u8, v: u64) {
    with(|m| m.stores.push((pa, size, v)));
}

pub fn swap_word(pa: u64, expected: u64, new: u64) -> Result<u64, u64> {
    with(|m| {
        let w = m.word(pa).expect("in RAM");
        if *w != expected {
            return Err(*w);
        }
        *w = new;
        Ok(expected)
    })
}

/// # Safety
/// Any bytes make a `T`.
pub unsafe fn read_ram<T: Copy>(pa: u64) -> T {
    with(|m| {
        let (off, len) = ((pa - RAM) as usize, std::mem::size_of::<T>());
        assert!(off + len <= m.ram.len() * 8, "in RAM");
        // SAFETY: `len` bytes of `ram` from `off` (checked), of which any make a `T`.
        unsafe { std::ptr::read_unaligned((m.ram.as_ptr() as *const u8).add(off) as *const T) }
    })
}
