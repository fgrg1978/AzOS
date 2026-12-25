// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The vCPU block the EL2 stub reads and writes. Offsets here are the assembly's. The stub sees the block as physical Device memory.

use core::mem::{offset_of, size_of};

use azos_arch_api::{Exit, MmioDone, RAW_ARM_IRQ};

use super::vgic::MAX_LRS;
use super::vtimer::Cnthctl;
use super::{decode_esr, psci};

/// Pairs, in the order the stub's `stp` / `ldp` uses.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct El1 {
    pub sctlr: u64,
    pub ttbr0: u64,
    pub ttbr1: u64,
    pub tcr: u64,
    pub mair: u64,
    pub amair: u64,
    pub vbar: u64,
    pub contextidr: u64,
    pub cpacr: u64,
    pub esr: u64,
    pub far: u64,
    pub afsr0: u64,
    pub afsr1: u64,
    pub par: u64,
    pub tpidr_el1: u64,
    pub tpidr_el0: u64,
    pub tpidrro_el0: u64,
    pub sp_el0: u64,
    pub sp_el1: u64,
    pub elr_el1: u64,
    pub spsr_el1: u64,
    pub csselr: u64,
    pub actlr: u64,
    pub cntkctl: u64,
    pub mdscr: u64,
    pub _pad: u64,
    /// `APIA`, `APIB`, `APDA`, `APDB`, `APGA`, low word then high. Saved only when [`feat::PAUTH`] is set.
    pub pac: [u64; 10],
}

/// Host state while a guest runs. Only the stub reads or writes it.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Host {
    pub el1: El1,
    /// `ELR_EL2` of the `HVC`. `spsr` is the matching `SPSR_EL2`.
    pub elr: u64,
    pub spsr: u64,
    pub hcr: u64,
    pub cptr: u64,
    pub mdcr: u64,
    pub cntvoff: u64,
    pub cnthctl: u64,
    pub cntv_ctl: u64,
    pub cntv_cval: u64,
    pub _pad0: u64,
    pub fpcr: u64,
    pub fpsr: u64,
    pub fp: [u128; 32],
}

/// One cache line, so cleaning the block does not touch a neighbour.
#[repr(C, align(64))]
pub struct Block {
    /// Guest `x0`..`x30`. `gpr[31]` pads the array to whole pairs.
    pub gpr: [u64; 32],
    /// `ELR_EL2` the guest resumes at. `pstate` is `SPSR_EL2`.
    pub pc: u64,
    pub pstate: u64,

    /// `ESR_EL2`, or [`RAW_ARM_IRQ`] when the exit is a physical interrupt.
    pub esr: u64,
    pub far: u64,
    pub hpfar: u64,
    pub _r0: u64,

    pub hcr: u64,
    pub vttbr: u64,
    pub vtcr: u64,
    pub vmpidr: u64,
    pub cptr: u64,
    pub mdcr: u64,
    pub cntvoff: u64,
    pub cnthctl: u64,
    pub ich_hcr: u64,
    pub ich_vmcr: u64,
    /// How many list registers this CPU interface has.
    pub nlr: u64,
    /// `ICH_VTR_EL2.PREbits`, the field itself: bits minus one.
    pub prebits: u64,

    pub feat: u64,
    /// Guest virtual timer. Loaded on entry, read back on exit.
    pub cntv_ctl: u64,
    pub cntv_cval: u64,
    /// The Spectre-BHB clear the exit runs before it returns to the host (`mitigations::GUEST_EXIT_*`).
    pub bhb: u64,

    /// `ICH_LR<n>_EL2`. `ap0r` / `ap1r` follow. Loaded on entry, read back on exit.
    pub lr: [u64; MAX_LRS],
    pub ap0r: [u64; 4],
    pub ap1r: [u64; 4],

    pub guest: El1,
    pub fpcr: u64,
    pub fpsr: u64,
    pub fp: [u128; 32],

    pub host: Host,
}

/// Byte offsets the stub's assembly uses.
pub mod off {
    use super::{offset_of, Block, Host};

    pub const GPR: usize = offset_of!(Block, gpr);
    pub const PC: usize = offset_of!(Block, pc);
    pub const PSTATE: usize = offset_of!(Block, pstate);
    pub const ESR: usize = offset_of!(Block, esr);
    pub const FAR: usize = offset_of!(Block, far);
    pub const HPFAR: usize = offset_of!(Block, hpfar);
    pub const HCR: usize = offset_of!(Block, hcr);
    pub const VTTBR: usize = offset_of!(Block, vttbr);
    pub const VTCR: usize = offset_of!(Block, vtcr);
    pub const VMPIDR: usize = offset_of!(Block, vmpidr);
    pub const CPTR: usize = offset_of!(Block, cptr);
    pub const MDCR: usize = offset_of!(Block, mdcr);
    pub const CNTVOFF: usize = offset_of!(Block, cntvoff);
    pub const CNTHCTL: usize = offset_of!(Block, cnthctl);
    pub const ICH_HCR: usize = offset_of!(Block, ich_hcr);
    pub const ICH_VMCR: usize = offset_of!(Block, ich_vmcr);
    pub const NLR: usize = offset_of!(Block, nlr);
    pub const PREBITS: usize = offset_of!(Block, prebits);
    pub const FEAT: usize = offset_of!(Block, feat);
    pub const CNTV_CTL: usize = offset_of!(Block, cntv_ctl);
    pub const CNTV_CVAL: usize = offset_of!(Block, cntv_cval);
    pub const BHB: usize = offset_of!(Block, bhb);
    pub const LR: usize = offset_of!(Block, lr);
    pub const AP0R: usize = offset_of!(Block, ap0r);
    pub const AP1R: usize = offset_of!(Block, ap1r);
    pub const GUEST: usize = offset_of!(Block, guest);
    pub const FPCR: usize = offset_of!(Block, fpcr);
    pub const FP: usize = offset_of!(Block, fp);
    pub const HOST: usize = offset_of!(Block, host);
    pub const HOST_EL1: usize = HOST + offset_of!(Host, el1);
    pub const HOST_ELR: usize = HOST + offset_of!(Host, elr);
    pub const HOST_HCR: usize = HOST + offset_of!(Host, hcr);
    pub const HOST_MDCR: usize = HOST + offset_of!(Host, mdcr);
    pub const HOST_CNTHCTL: usize = HOST + offset_of!(Host, cnthctl);
    pub const HOST_CNTV_CVAL: usize = HOST + offset_of!(Host, cntv_cval);
    pub const HOST_FPCR: usize = HOST + offset_of!(Host, fpcr);
    pub const HOST_FP: usize = HOST + offset_of!(Host, fp);
}

// `stp` / `ldp` reach only 504 bytes from a base, so each region has its own. `add` immediates stop at 4095.
const _: () = {
    assert!(off::GPR == 0);
    assert!(off::PC == 32 * 8 && off::PSTATE == off::PC + 8);
    assert!(off::FAR == off::ESR + 8 && off::HPFAR == off::FAR + 8);
    assert!(off::CNTV_CVAL == off::CNTV_CTL + 8);
    assert!(off::AP1R == off::AP0R + 4 * 8);
    assert!(off::GUEST % 8 == 0 && off::HOST_EL1 % 8 == 0);
    assert!(off::FP % 16 == 0 && off::HOST_FP % 16 == 0);
    assert!(off::FPCR + 8 + 8 == off::FP);
    assert!(off::HOST_ELR == off::HOST_EL1 + size_of::<El1>());
    assert!(off::HOST_HCR == off::HOST_ELR + 16);
    assert!(off::HOST_MDCR == off::HOST_HCR + 16);
    assert!(off::HOST_CNTHCTL == off::HOST_MDCR + 16);
    assert!(off::HOST_CNTV_CVAL == off::HOST_CNTHCTL + 16);
    assert!(off::HOST_FPCR == off::HOST_CNTV_CVAL + 16 && off::HOST_FPCR % 16 == 0);
    assert!(off::FPCR % 16 == 0);
    assert!(size_of::<El1>() == 36 * 8);
    assert!(size_of::<Block>() < 4096);
    assert!(size_of::<Block>() % 64 == 0);
};

/// Bits of `Block::feat`.
pub mod feat {
    /// Keys are swapped and the guest may use them.
    pub const PAUTH: u64 = 1 << 0;
    /// Guest SVE traps. The host keeps no SVE state.
    pub const SVE: u64 = 1 << 1;
    /// Guest SME traps. The host keeps no SME state.
    pub const SME: u64 = 1 << 2;
}

/// [`feat`] bits from `ID_AA64ISAR1_EL1`, `ID_AA64ISAR2_EL1`, `ID_AA64PFR0_EL1` and `ID_AA64PFR1_EL1`.
pub const fn features_from_ids(isar1: u64, isar2: u64, pfr0: u64, pfr1: u64) -> u64 {
    // APA [7:4], API [11:8]: address authentication; GPA [27:24], GPI [31:28]: generic. ISAR2: GPA3 [11:8], APA3 [15:12].
    let pauth = isar1 & 0xFF00_0FF0 != 0 || isar2 & 0xFF00 != 0;
    let sve = (pfr0 >> 32) & 0xF != 0;
    let sme = (pfr1 >> 24) & 0xF != 0;
    (pauth as u64) * feat::PAUTH | (sve as u64) * feat::SVE | (sme as u64) * feat::SME
}

/// `ID_AA64PFR0_EL1.GIC` is 1 or more. A GICv2 machine is refused. This does not drive `GICH`.
pub const fn gic_v3_sysregs(pfr0: u64) -> bool {
    (pfr0 >> 24) & 0xF != 0
}

pub mod hcr {
    /// Stage-2 translation.
    pub const VM: u64 = 1 << 0;
    /// Set/way maintenance is upgraded to clean and invalidate.
    pub const SWIO: u64 = 1 << 1;
    /// Physical FIQ, IRQ and SError are taken to EL2 while the guest runs.
    pub const FMO: u64 = 1 << 3;
    pub const IMO: u64 = 1 << 4;
    pub const AMO: u64 = 1 << 5;
    /// Broadcast guest barriers and maintenance. A vCPU moves between CPUs, so a local op cannot stay local.
    pub const FB: u64 = 1 << 9;
    /// Upgrade barrier shareability to inner shareable.
    pub const BSU_IS: u64 = 1 << 10;
    /// `WFI` traps. The guest's idle is the host's to schedule.
    pub const TWI: u64 = 1 << 13;
    /// `SMC` traps. Guest PSCI is emulated and is not sent to firmware.
    pub const TSC: u64 = 1 << 19;
    /// EL1 is AArch64.
    pub const RW: u64 = 1 << 31;
    /// Pointer-authentication key access and instructions do not trap.
    pub const APK: u64 = 1 << 40;
    pub const API: u64 = 1 << 41;

    /// What `_azos_drop_to_el1` leaves: EL1 AArch64, nothing trapped, no stage 2.
    pub const HOST: u64 = RW;

    pub const fn guest(features: u64) -> u64 {
        let base = RW | VM | SWIO | FMO | IMO | AMO | FB | BSU_IS | TWI | TSC;
        if features & super::feat::PAUTH != 0 { base | APK | API } else { base }
    }
}

/// `CPTR_EL2` with E2H clear: RES1 bits, plus the traps a guest runs under.
pub mod cptr {
    /// RES1 bits only, nothing trapped. The word `_azos_drop_to_el1` writes.
    pub const HOST: u64 = 0x22FF;
    /// SVE traps. The host keeps no SVE state. `TSM` is the same for SME.
    pub const TZ: u64 = 1 << 8;
    pub const TSM: u64 = 1 << 12;

    pub const fn guest(features: u64) -> u64 {
        let mut v = HOST;
        if features & super::feat::SVE != 0 {
            v |= TZ;
        }
        if features & super::feat::SME != 0 {
            v |= TSM;
        }
        v
    }
}

/// Fields of `SPSR` / `PSTATE`.
mod pstate {
    /// `M[3:0]`; bit 4 set: AArch32.
    pub const MODE: u64 = 0xF;
    pub const AARCH32: u64 = 1 << 4;
    pub const EL1T: u64 = 0b0100;
    pub const SSBS: u64 = 1 << 12;
    pub const PAN: u64 = 1 << 22;
    pub const DIT: u64 = 1 << 24;
    pub const NZCV: u64 = 0xF << 28;
}

/// `SCTLR_EL1.SPAN`: an exception to EL1 leaves `PSTATE.PAN` alone. `DSSBS`: it sets `SSBS`.
const SCTLR_SPAN: u64 = 1 << 23;
const SCTLR_DSSBS: u64 = 1 << 44;

/// A trapped instruction this machine does not have, for the guest to take as undefined.
/// FP, pointer authentication, `LD64B`, SVE and SME (ESR_EL2.EC 0x07, 0x09, 0x0A, 0x19, 0x1D) from any level;
/// from EL0 also a system register or an AArch32 coprocessor access. EC 0 is the stub's word for an AArch32 trap.
pub const fn undefined_here(esr: u64, spsr: u64) -> bool {
    let ec = (esr >> 26) & 0x3F;
    if esr == RAW_ARM_IRQ || (cfg!(feature = "canary-guest-sve-fatal") && ec == 0x19) {
        return false;
    }
    let aarch32 = spsr & pstate::AARCH32 != 0;
    let el0 = aarch32 || spsr & pstate::MODE == 0;
    matches!(ec, 0x07 | 0x09 | 0x0A | 0x19 | 0x1D) || (el0 && matches!(ec, 0x03..=0x06 | 0x08 | 0x0C | 0x18)) || (aarch32 && ec == 0)
}

/// Every performance-monitor register traps. The cycle counter is the host's. A guest write to `PMCR_EL0` or `PMCNTENCLR_EL0` would stop it.
pub const MDCR_GUEST: u64 = (1 << 6) | (1 << 5);

/// First guest instruction: EL1h, DAIF masked.
pub const PSTATE_EL1H_MASKED: u64 = 0x3C5;

/// RES1, MMU and caches off. A literal of `sysregs::SCTLR_EL1_BOOT`: host tests compile this file alone.
pub const SCTLR_EL1_RESET: u64 = 0x30D5_0838;

/// FP and SIMD usable at EL1 and EL0.
pub const CPACR_EL1_RESET: u64 = 0x30_0000;

#[derive(Copy, Clone, Debug)]
pub struct Start {
    /// Index in the VM. Becomes MPIDR via [`psci::mpidr_of`].
    pub vcpu: u8,
    pub entry_pc: u64,
    pub entry_arg: u64,
    pub vttbr: u64,
    pub vtcr: u64,
    pub cntvoff: u64,
    /// How many list registers the CPU interface has. `prebits` is `ICH_VTR_EL2.PREbits`.
    pub nlr: usize,
    pub prebits: u64,
    pub features: u64,
}

impl Block {
    pub fn start(&mut self, s: &Start) {
        // SAFETY: every field is an integer or an array of them: all-zero is valid.
        unsafe { core::ptr::write_bytes(self as *mut Block, 0, 1) };
        self.gpr[0] = s.entry_arg;
        self.pc = s.entry_pc;
        self.pstate = PSTATE_EL1H_MASKED;
        self.guest.sctlr = SCTLR_EL1_RESET;
        self.guest.cpacr = CPACR_EL1_RESET;
        self.hcr = hcr::guest(s.features);
        self.vttbr = s.vttbr;
        self.vtcr = s.vtcr;
        self.vmpidr = psci::mpidr_of(s.vcpu as usize);
        self.cptr = cptr::guest(s.features);
        self.mdcr = MDCR_GUEST;
        self.cntvoff = s.cntvoff;
        self.cnthctl = Cnthctl::GUEST.bits();
        self.nlr = s.nlr.clamp(1, MAX_LRS) as u64;
        self.prebits = s.prebits;
        self.feat = s.features;
    }

    /// A load's value goes to its register, sign-extended as `ESR_EL2.ISS` asks, and the guest steps past the instruction.
    pub fn complete(&mut self, done: MmioDone) {
        let a = done.access;
        if !a.write && a.reg < 31 {
            let iss = self.esr & 0x01FF_FFFF;
            let bits = a.size as u32 * 8;
            let mut v = done.value;
            if bits < 64 {
                v &= (1u64 << bits) - 1;
                // SSE (bit 21): sign-extend the loaded value.
                if iss & (1 << 21) != 0 && v & (1u64 << (bits - 1)) != 0 {
                    v |= !0u64 << bits;
                }
            }
            // SF (bit 15) clear: a `Wt` destination, whose upper half is zero.
            if iss & (1 << 15) == 0 {
                v &= 0xFFFF_FFFF;
            }
            self.gpr[a.reg as usize] = v;
        }
        self.pc = self.pc.wrapping_add(a.insn_len as u64);
    }

    /// `Resume` means the exit was handled here. `Report` goes to the monitor. A store fills `mmio_value`.
    pub fn after_exit(&mut self, mmio_value: &mut u64) -> Step {
        let exit = decode_esr(self.esr, self.far, self.hpfar);
        match exit {
            Exit::Wait => {
                // `ELR_EL2` points at the `WFI`, so the guest resumes at the next instruction.
                self.pc = self.pc.wrapping_add(4);
                Step::Report(exit)
            }
            Exit::Mmio(a) => {
                if a.write {
                    let raw = if a.reg < 31 { self.gpr[a.reg as usize] } else { 0 };
                    *mmio_value = if a.size >= 8 { raw } else { raw & ((1u64 << (a.size as u32 * 8)) - 1) };
                }
                Step::Report(exit)
            }
            _ if pmu_trap(self.esr).is_none() && undefined_here(self.esr, self.pstate) => {
                self.take_undefined();
                Step::Resume
            }
            Exit::SysReg { .. } => match pmu_trap(self.esr) {
                Some(t) => {
                    if t.read && t.rt < 31 {
                        self.gpr[t.rt as usize] = 0;
                    }
                    self.pc = self.pc.wrapping_add(4);
                    Step::Resume
                }
                None => Step::Report(exit),
            },
            _ => Step::Report(exit),
        }
    }

    /// Exception entry to the guest's EL1 for an undefined instruction, as the CPU does it.
    fn take_undefined(&mut self) {
        let old = self.pstate;
        let vector = match (old & pstate::AARCH32 != 0, old & pstate::MODE) {
            (true, _) => 0x600,
            (false, 0) => 0x400,
            (false, pstate::EL1T) => 0x000,
            (false, _) => 0x200,
        };
        // EC 0, and IL as the trap had it (the stub gives no syndrome for an AArch32 trap: a 32-bit instruction).
        let il = if self.esr == 0 { 1 << 25 } else { self.esr & 1 << 25 };
        let g = &mut self.guest;
        (g.elr_el1, g.spsr_el1, g.esr) = (self.pc, old, il);
        self.pc = g.vbar.wrapping_add(vector);
        self.pstate = PSTATE_EL1H_MASKED
            | old & (pstate::NZCV | pstate::DIT | pstate::PAN)
            | if g.sctlr & SCTLR_SPAN == 0 { pstate::PAN } else { 0 }
            | if g.sctlr & SCTLR_DSSBS != 0 { pstate::SSBS } else { 0 };
    }

    pub fn exit_was_irq(&self) -> bool {
        self.esr == RAW_ARM_IRQ
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Handled here. Enter the guest again.
    Resume,
    /// Hand to the monitor.
    Report(Exit),
}

pub use super::sysreg::{sysreg_trap, SysregTrap};

/// `PMCR_EL0`..`PMOVSSET_EL0` (`CRn` 9, `CRm` 12..14, `Op1` 3, and the `EL1` enable pair and `PMMIR_EL1` at `Op1` 0) and `PMEVCNTR<n>_EL0` / `PMEVTYPER<n>_EL0` / `PMCCFILTR_EL0` (`CRn` 14, `CRm` 8..15). The guest sees a PMU with no counters.
pub const fn pmu_trap(esr: u64) -> Option<SysregTrap> {
    let Some(t) = sysreg_trap(esr) else { return None };
    if t.op0 != 3 {
        return None;
    }
    let pm_block = t.crn == 9 && t.crm >= 12 && t.crm <= 14 && (t.op1 == 3 || t.op1 == 0);
    let pm_events = t.crn == 14 && t.op1 == 3 && t.crm >= 8;
    if pm_block || pm_events { Some(t) } else { None }
}

/// EC of an `SMC`. `SMC` leaves `ELR_EL2` on the instruction. `HVC` leaves it after.
pub const fn is_smc(esr: u64) -> bool {
    (esr >> 26) & 0x3F == 0x17
}
