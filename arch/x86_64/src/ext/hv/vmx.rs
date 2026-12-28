// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The VMCS is opaque, so the VMCB image stays the vCPU's state and is copied in at each entry.
//! Unrestricted guest is required: the PVH boot CPU starts with paging off.

use super::cpuid::Leaf;
use super::ept;
use super::exit::{self, Exit};
use super::inject::{vector, EXITINTINFO_VALID, RFLAGS_IF};
use super::mmio::{self, Mode, OFF_INSN_BYTES, OFF_INSN_LEN};
use super::msr;
use super::probe::SvmCaps;
use super::svm::{code, cr4, ctl, efer, icpt, off, GuestRegs, Vmcb};
use super::vcpu::{Claim, VcpuMem, PAGE};

/// Bits 14:13 are the width (0 = 16, 1 = 64, 2 = 32, 3 = natural), bits 11:10 the type.
pub mod field {
    pub const VPID: u32 = 0x0000;

    pub const GUEST_ES_SEL: u32 = 0x0800;
    pub const GUEST_CS_SEL: u32 = 0x0802;
    pub const GUEST_SS_SEL: u32 = 0x0804;
    pub const GUEST_DS_SEL: u32 = 0x0806;
    pub const GUEST_FS_SEL: u32 = 0x0808;
    pub const GUEST_GS_SEL: u32 = 0x080A;
    pub const GUEST_LDTR_SEL: u32 = 0x080C;
    pub const GUEST_TR_SEL: u32 = 0x080E;

    pub const HOST_ES_SEL: u32 = 0x0C00;
    pub const HOST_CS_SEL: u32 = 0x0C02;
    pub const HOST_SS_SEL: u32 = 0x0C04;
    pub const HOST_DS_SEL: u32 = 0x0C06;
    pub const HOST_FS_SEL: u32 = 0x0C08;
    pub const HOST_GS_SEL: u32 = 0x0C0A;
    pub const HOST_TR_SEL: u32 = 0x0C0C;

    pub const MSR_BITMAP: u32 = 0x2004;
    pub const EXIT_MSR_STORE_ADDR: u32 = 0x2006;
    pub const EXIT_MSR_LOAD_ADDR: u32 = 0x2008;
    pub const ENTRY_MSR_LOAD_ADDR: u32 = 0x200A;
    pub const TSC_OFFSET: u32 = 0x2010;
    pub const EPT_POINTER: u32 = 0x201A;
    pub const GUEST_PHYS_ADDR: u32 = 0x2400;
    pub const VMCS_LINK_POINTER: u32 = 0x2800;
    pub const GUEST_DEBUGCTL: u32 = 0x2802;
    pub const GUEST_PAT: u32 = 0x2804;
    pub const GUEST_EFER: u32 = 0x2806;
    pub const GUEST_PDPTE0: u32 = 0x280A;
    pub const GUEST_PDPTE1: u32 = 0x280C;
    pub const GUEST_PDPTE2: u32 = 0x280E;
    pub const GUEST_PDPTE3: u32 = 0x2810;
    pub const HOST_PAT: u32 = 0x2C00;
    pub const HOST_EFER: u32 = 0x2C02;

    pub const PIN_BASED: u32 = 0x4000;
    pub const PROC_BASED: u32 = 0x4002;
    pub const EXCEPTION_BITMAP: u32 = 0x4004;
    pub const PF_ERROR_MASK: u32 = 0x4006;
    pub const PF_ERROR_MATCH: u32 = 0x4008;
    pub const CR3_TARGET_COUNT: u32 = 0x400A;
    pub const EXIT_CTLS: u32 = 0x400C;
    pub const EXIT_MSR_STORE_COUNT: u32 = 0x400E;
    pub const EXIT_MSR_LOAD_COUNT: u32 = 0x4010;
    pub const ENTRY_CTLS: u32 = 0x4012;
    pub const ENTRY_MSR_LOAD_COUNT: u32 = 0x4014;
    pub const ENTRY_INT_INFO: u32 = 0x4016;
    pub const ENTRY_ERROR_CODE: u32 = 0x4018;
    pub const ENTRY_INSN_LEN: u32 = 0x401A;
    pub const PROC_BASED2: u32 = 0x401E;

    pub const INSN_ERROR: u32 = 0x4400;
    pub const EXIT_REASON: u32 = 0x4402;
    pub const EXIT_INT_INFO: u32 = 0x4404;
    pub const EXIT_INT_ERROR: u32 = 0x4406;
    pub const IDT_VECTORING_INFO: u32 = 0x4408;
    pub const IDT_VECTORING_ERROR: u32 = 0x440A;
    pub const EXIT_INSN_LEN: u32 = 0x440C;

    pub const GUEST_ES_LIMIT: u32 = 0x4800;
    pub const GUEST_CS_LIMIT: u32 = 0x4802;
    pub const GUEST_SS_LIMIT: u32 = 0x4804;
    pub const GUEST_DS_LIMIT: u32 = 0x4806;
    pub const GUEST_FS_LIMIT: u32 = 0x4808;
    pub const GUEST_GS_LIMIT: u32 = 0x480A;
    pub const GUEST_LDTR_LIMIT: u32 = 0x480C;
    pub const GUEST_TR_LIMIT: u32 = 0x480E;
    pub const GUEST_GDTR_LIMIT: u32 = 0x4810;
    pub const GUEST_IDTR_LIMIT: u32 = 0x4812;
    pub const GUEST_ES_AR: u32 = 0x4814;
    pub const GUEST_CS_AR: u32 = 0x4816;
    pub const GUEST_SS_AR: u32 = 0x4818;
    pub const GUEST_DS_AR: u32 = 0x481A;
    pub const GUEST_FS_AR: u32 = 0x481C;
    pub const GUEST_GS_AR: u32 = 0x481E;
    pub const GUEST_LDTR_AR: u32 = 0x4820;
    pub const GUEST_TR_AR: u32 = 0x4822;
    pub const GUEST_INTERRUPTIBILITY: u32 = 0x4824;
    pub const GUEST_ACTIVITY: u32 = 0x4826;
    pub const GUEST_SYSENTER_CS: u32 = 0x482A;
    pub const HOST_SYSENTER_CS: u32 = 0x4C00;

    pub const CR0_GUEST_HOST_MASK: u32 = 0x6000;
    pub const CR4_GUEST_HOST_MASK: u32 = 0x6002;
    pub const CR0_READ_SHADOW: u32 = 0x6004;
    pub const CR4_READ_SHADOW: u32 = 0x6006;
    pub const EXIT_QUALIFICATION: u32 = 0x6400;

    pub const GUEST_CR0: u32 = 0x6800;
    pub const GUEST_CR3: u32 = 0x6802;
    pub const GUEST_CR4: u32 = 0x6804;
    pub const GUEST_ES_BASE: u32 = 0x6806;
    pub const GUEST_CS_BASE: u32 = 0x6808;
    pub const GUEST_SS_BASE: u32 = 0x680A;
    pub const GUEST_DS_BASE: u32 = 0x680C;
    pub const GUEST_FS_BASE: u32 = 0x680E;
    pub const GUEST_GS_BASE: u32 = 0x6810;
    pub const GUEST_LDTR_BASE: u32 = 0x6812;
    pub const GUEST_TR_BASE: u32 = 0x6814;
    pub const GUEST_GDTR_BASE: u32 = 0x6816;
    pub const GUEST_IDTR_BASE: u32 = 0x6818;
    pub const GUEST_DR7: u32 = 0x681A;
    pub const GUEST_RSP: u32 = 0x681C;
    pub const GUEST_RIP: u32 = 0x681E;
    pub const GUEST_RFLAGS: u32 = 0x6820;
    pub const GUEST_PENDING_DBG: u32 = 0x6822;
    pub const GUEST_SYSENTER_ESP: u32 = 0x6824;
    pub const GUEST_SYSENTER_EIP: u32 = 0x6826;

    pub const HOST_CR0: u32 = 0x6C00;
    pub const HOST_CR3: u32 = 0x6C02;
    pub const HOST_CR4: u32 = 0x6C04;
    pub const HOST_FS_BASE: u32 = 0x6C06;
    pub const HOST_GS_BASE: u32 = 0x6C08;
    pub const HOST_TR_BASE: u32 = 0x6C0A;
    pub const HOST_GDTR_BASE: u32 = 0x6C0C;
    pub const HOST_IDTR_BASE: u32 = 0x6C0E;
    pub const HOST_SYSENTER_ESP: u32 = 0x6C10;
    pub const HOST_SYSENTER_EIP: u32 = 0x6C12;
    pub const HOST_RSP: u32 = 0x6C14;
    pub const HOST_RIP: u32 = 0x6C16;
}

pub mod reason {
    pub const EXCEPTION_NMI: u32 = 0;
    pub const EXTERNAL_INTERRUPT: u32 = 1;
    pub const TRIPLE_FAULT: u32 = 2;
    pub const INIT_SIGNAL: u32 = 3;
    pub const STARTUP_IPI: u32 = 4;
    pub const INTERRUPT_WINDOW: u32 = 7;
    pub const NMI_WINDOW: u32 = 8;
    pub const CPUID: u32 = 10;
    pub const HLT: u32 = 12;
    pub const INVD: u32 = 13;
    pub const RDPMC: u32 = 15;
    pub const VMCALL: u32 = 18;
    /// Every VMX instruction from here through `VMX_INSN_LAST` exits unconditionally.
    pub const VMX_INSN_FIRST: u32 = 19;
    pub const VMX_INSN_LAST: u32 = 27;
    pub const CR_ACCESS: u32 = 28;
    pub const IO_INSTRUCTION: u32 = 30;
    pub const RDMSR: u32 = 31;
    pub const WRMSR: u32 = 32;
    pub const INVALID_GUEST_STATE: u32 = 33;
    pub const MSR_LOAD_FAILURE: u32 = 34;
    pub const MWAIT: u32 = 36;
    pub const MONITOR: u32 = 39;
    pub const MACHINE_CHECK_ENTRY: u32 = 41;
    pub const EPT_VIOLATION: u32 = 48;
    pub const EPT_MISCONFIG: u32 = 49;
    pub const INVEPT: u32 = 50;
    pub const INVVPID: u32 = 53;
    pub const WBINVD: u32 = 54;
    pub const XSETBV: u32 = 55;
    pub const VMFUNC: u32 = 59;
    /// `VM_EXIT_REASON` bit 31: the entry failed (the guest state or the MSR list).
    pub const ENTRY_FAILURE: u32 = 1 << 31;
}

pub mod bits {
    pub const PIN_EXTERNAL_INTERRUPT: u32 = 1 << 0;
    pub const PIN_NMI: u32 = 1 << 3;
    /// NMI blocking is tracked for the guest.
    pub const PIN_VIRTUAL_NMI: u32 = 1 << 5;

    pub const PROC_INTERRUPT_WINDOW: u32 = 1 << 2;
    pub const PROC_TSC_OFFSET: u32 = 1 << 3;
    pub const PROC_HLT: u32 = 1 << 7;
    pub const PROC_MWAIT: u32 = 1 << 10;
    pub const PROC_RDPMC: u32 = 1 << 11;
    pub const PROC_CR8_LOAD: u32 = 1 << 19;
    pub const PROC_CR8_STORE: u32 = 1 << 20;
    pub const PROC_NMI_WINDOW: u32 = 1 << 22;
    pub const PROC_UNCOND_IO: u32 = 1 << 24;
    pub const PROC_MSR_BITMAPS: u32 = 1 << 28;
    pub const PROC_MONITOR: u32 = 1 << 29;
    pub const PROC_SECONDARY: u32 = 1 << 31;

    pub const PROC2_EPT: u32 = 1 << 1;
    pub const PROC2_VPID: u32 = 1 << 5;
    pub const PROC2_WBINVD: u32 = 1 << 6;
    /// Paging off and real mode. Without it the PVH boot CPU cannot enter.
    pub const PROC2_UNRESTRICTED_GUEST: u32 = 1 << 7;
    pub const PROC2_INVPCID: u32 = 1 << 12;

    pub const EXIT_SAVE_DEBUG: u32 = 1 << 2;
    pub const EXIT_HOST_64: u32 = 1 << 9;
    pub const EXIT_SAVE_PAT: u32 = 1 << 18;
    pub const EXIT_LOAD_PAT: u32 = 1 << 19;
    pub const EXIT_SAVE_EFER: u32 = 1 << 20;
    pub const EXIT_LOAD_EFER: u32 = 1 << 21;

    pub const ENTRY_LOAD_DEBUG: u32 = 1 << 2;
    /// Guest `EFER.LMA`.
    pub const ENTRY_IA32E: u32 = 1 << 9;
    pub const ENTRY_LOAD_PAT: u32 = 1 << 14;
    pub const ENTRY_LOAD_EFER: u32 = 1 << 15;
}

pub mod cap_msr {
    pub const BASIC: u32 = 0x480;
    pub const PIN: u32 = 0x481;
    pub const PROC: u32 = 0x482;
    pub const EXIT: u32 = 0x483;
    pub const ENTRY: u32 = 0x484;
    pub const CR0_FIXED0: u32 = 0x486;
    pub const CR0_FIXED1: u32 = 0x487;
    pub const CR4_FIXED0: u32 = 0x488;
    pub const CR4_FIXED1: u32 = 0x489;
    pub const PROC2: u32 = 0x48B;
    pub const EPT_VPID: u32 = 0x48C;
    pub const TRUE_PIN: u32 = 0x48D;
    pub const TRUE_PROC: u32 = 0x48E;
    pub const TRUE_EXIT: u32 = 0x48F;
    pub const TRUE_ENTRY: u32 = 0x490;
}

const CR0_PE: u64 = 1 << 0;
const CR0_PG: u64 = 1 << 31;
const CR4_PAE: u64 = 1 << 5;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Caps {
    pub basic: u64,
    pub pin: u64,
    pub proc: u64,
    pub proc2: u64,
    pub exit: u64,
    pub entry: u64,
    pub ept_vpid: u64,
    pub cr0_fixed0: u64,
    pub cr0_fixed1: u64,
    pub cr4_fixed0: u64,
    pub cr4_fixed1: u64,
}

impl Caps {
    /// Legacy control MSRs force the CR3 and CR8 exits on. This backend refuses that.
    pub fn read(mut rd: impl FnMut(u32) -> u64) -> Caps {
        let basic = rd(cap_msr::BASIC);
        let t = basic & (1 << 55) != 0;
        let proc = rd(if t { cap_msr::TRUE_PROC } else { cap_msr::PROC });
        let proc2 = if proc >> 32 & bits::PROC_SECONDARY as u64 != 0 { rd(cap_msr::PROC2) } else { 0 };
        let ept_vpid = if proc2 >> 32 & (bits::PROC2_EPT | bits::PROC2_VPID) as u64 != 0 { rd(cap_msr::EPT_VPID) } else { 0 };
        Caps {
            basic,
            pin: rd(if t { cap_msr::TRUE_PIN } else { cap_msr::PIN }),
            proc,
            proc2,
            exit: rd(if t { cap_msr::TRUE_EXIT } else { cap_msr::EXIT }),
            entry: rd(if t { cap_msr::TRUE_ENTRY } else { cap_msr::ENTRY }),
            ept_vpid,
            cr0_fixed0: rd(cap_msr::CR0_FIXED0),
            cr0_fixed1: rd(cap_msr::CR0_FIXED1),
            cr4_fixed0: rd(cap_msr::CR4_FIXED0),
            cr4_fixed1: rd(cap_msr::CR4_FIXED1),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Missing {
    /// `IA32_VMX_BASIC[55]`: no `TRUE_*` control MSRs.
    TrueControls,
    Pin(u32),
    Proc(u32),
    Proc2(u32),
    Exit(u32),
    Entry(u32),
    /// `EPT_VPID_CAP` has no 4-level write-back walk.
    Ept,
    Invept,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Controls {
    /// `IA32_VMX_BASIC[30:0]`, the first word of the VMXON region and of every VMCS.
    pub revision: u32,
    pub pin: u32,
    pub proc: u32,
    pub proc2: u32,
    pub exit: u32,
    pub entry: u32,
    pub vpid: bool,
    pub invvpid_single: bool,
    pub invept_single: bool,
    /// Never set. The monitor does not read accessed/dirty flags.
    pub ept_ad: bool,
    pub cr0_forced: u64,
    pub cr0_fixed1: u64,
    /// `VMXE`, hidden from the guest.
    pub cr4_forced: u64,
    pub cr4_fixed1: u64,
}

/// SDM vol. 3, 31.5.1: bits 31:0 must be 1, bits 63:32 may be.
const fn adjust(msr: u64, want: u32, optional: u32) -> Result<u32, u32> {
    let (must, may) = (msr as u32, (msr >> 32) as u32);
    if want & !may != 0 {
        return Err(want & !may);
    }
    Ok(want | (optional & may) | must)
}

impl Controls {
    pub fn resolve(c: &Caps) -> Result<Controls, Missing> {
        use bits::*;
        if c.basic & (1 << 55) == 0 {
            return Err(Missing::TrueControls);
        }
        let pin = adjust(c.pin, PIN_EXTERNAL_INTERRUPT | PIN_NMI | PIN_VIRTUAL_NMI, 0).map_err(Missing::Pin)?;
        let proc = adjust(
            c.proc,
            PROC_HLT | PROC_MWAIT | PROC_RDPMC | PROC_MONITOR | PROC_TSC_OFFSET | PROC_CR8_LOAD | PROC_CR8_STORE | PROC_UNCOND_IO
                | PROC_MSR_BITMAPS | PROC_SECONDARY,
            0,
        )
        .map_err(Missing::Proc)?;
        let proc2 = adjust(
            c.proc2,
            PROC2_EPT | PROC2_UNRESTRICTED_GUEST | PROC2_WBINVD,
            PROC2_VPID | PROC2_INVPCID,
        )
        .map_err(Missing::Proc2)?;
        let exit = adjust(
            c.exit,
            EXIT_HOST_64 | EXIT_SAVE_DEBUG | EXIT_SAVE_PAT | EXIT_LOAD_PAT | EXIT_SAVE_EFER | EXIT_LOAD_EFER,
            0,
        )
        .map_err(Missing::Exit)?;
        let entry = adjust(c.entry, ENTRY_LOAD_DEBUG | ENTRY_LOAD_PAT | ENTRY_LOAD_EFER, 0).map_err(Missing::Entry)?;
        if c.ept_vpid & (1 << 6) == 0 || c.ept_vpid & (1 << 14) == 0 {
            return Err(Missing::Ept);
        }
        if c.ept_vpid & (1 << 20) == 0 || c.ept_vpid & (1 << 25 | 1 << 26) == 0 {
            return Err(Missing::Invept);
        }
        // VPIDs need INVVPID (single- or all-context) to be flushed.
        let vpid = proc2 & PROC2_VPID != 0 && c.ept_vpid & (1 << 32) != 0 && c.ept_vpid & (1 << 41 | 1 << 42) != 0;
        let proc2 = if vpid { proc2 } else { proc2 & !PROC2_VPID };
        Ok(Controls {
            revision: (c.basic & 0x7FFF_FFFF) as u32,
            pin,
            proc,
            proc2,
            exit,
            entry,
            vpid,
            invvpid_single: c.ept_vpid & (1 << 41) != 0,
            invept_single: c.ept_vpid & (1 << 25) != 0,
            ept_ad: false,
            // Unrestricted guest lifts PE and PG; what is left forced is the guest's to keep set.
            cr0_forced: c.cr0_fixed0 & !(CR0_PE | CR0_PG),
            cr0_fixed1: c.cr0_fixed1,
            cr4_forced: c.cr4_fixed0,
            cr4_fixed1: c.cr4_fixed1,
        })
    }
}

pub trait VmcsIo {
    fn read(&mut self, field: u32) -> u64;
    fn write(&mut self, field: u32, value: u64);
}

/// RAX too: the stub swaps it with the rest. Field order is the run stub's offsets.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(C)]
pub struct VmxRegs {
    pub rax: u64,
    pub g: GuestRegs,
}

/// Taken at entry. A vCPU moves between CPUs, and the per-CPU bases differ.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct HostState {
    pub cr0: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub cs: u16,
    pub ss: u16,
    pub ds: u16,
    pub es: u16,
    pub fs: u16,
    pub gs: u16,
    pub tr: u16,
    pub fs_base: u64,
    pub gs_base: u64,
    pub tr_base: u64,
    pub gdtr_base: u64,
    pub idtr_base: u64,
    pub sysenter_cs: u32,
    pub sysenter_esp: u64,
    pub sysenter_eip: u64,
    pub pat: u64,
    pub efer: u64,
    pub rip: u64,
}

pub trait VmxCpu: VmcsIo {
    fn host_state(&mut self) -> HostState;
    fn rdmsr(&mut self, msr: u32) -> u64;
    fn cr2(&mut self) -> u64;
    fn set_cr2(&mut self, v: u64);
    fn dr6(&mut self) -> u64;
    fn set_dr6(&mut self, v: u64);
    fn vmclear(&mut self, pa: u64) -> bool;
    fn vmptrld(&mut self, pa: u64) -> bool;
    /// `false`: VMfail, the translations were not dropped.
    fn invept(&mut self, single: bool, eptp: u64) -> bool;
    /// `false`: VMfail, the translations were not dropped.
    fn invvpid(&mut self, single: bool, vpid: u16) -> bool;
    fn enter(&mut self, regs: &mut VmxRegs, launched: bool) -> bool;
    /// The exit sets `GDTR`/`IDTR` limits to `0xFFFF` and `TR`'s to `0x67`, below the TSS I/O bitmap.
    fn after_exit(&mut self);
    fn take_nmi(&mut self);
    fn take_machine_check(&mut self);
    fn io_failed(&mut self) -> bool;
}

/// Four 1 KiB regions. A set bit exits.
pub const MSR_BITMAP_BYTES: usize = PAGE;

const fn bitmap_bit(msr: u32, write: bool) -> Option<(usize, u32)> {
    let (base, first) = match msr {
        0..=0x1FFF => (0, 0),
        0xC000_0000..=0xC000_1FFF => (1024, 0xC000_0000),
        _ => return None,
    };
    let n = (msr - first) as usize;
    Some((base + if write { 2048 } else { 0 } + n / 8, (n % 8) as u32))
}

fn allow(bm: &mut [u8; MSR_BITMAP_BYTES], msr: u32, rd: bool, wr: bool) {
    if rd {
        if let Some((b, bit)) = bitmap_bit(msr, false) {
            bm[b] &= !(1 << bit);
        }
    }
    if wr {
        if let Some((b, bit)) = bitmap_bit(msr, true) {
            bm[b] &= !(1 << bit);
        }
    }
}

pub fn build_msr_bitmap(bm: &mut [u8; MSR_BITMAP_BYTES]) {
    bm.fill(0xFF);
    for m in msr::PASSTHROUGH {
        allow(bm, m, true, true);
    }
    allow(bm, msr::MSR_TSC, true, false);
}

pub fn msr_intercepted(bm: &[u8; MSR_BITMAP_BYTES], msr: u32, write: bool) -> bool {
    match bitmap_bit(msr, write) {
        Some((b, bit)) => bm[b] >> bit & 1 != 0,
        None => true,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(C)]
pub struct MsrEntry {
    pub index: u32,
    pub reserved: u32,
    pub value: u64,
}

/// No VMCS field. The CPU swaps them through the MSR lists.
pub const LISTED: [(u32, usize); 5] = [
    (msr::MSR_STAR, off::STAR),
    (msr::MSR_LSTAR, off::LSTAR),
    (msr::MSR_CSTAR, off::CSTAR),
    (msr::MSR_SFMASK, off::SFMASK),
    (msr::MSR_KERNEL_GS_BASE, off::KERNEL_GS_BASE),
];

#[repr(C, align(4096))]
pub struct Extra {
    pub guest: [MsrEntry; LISTED.len()],
    pub host: [MsrEntry; LISTED.len()],
    /// The VMCS does not outlive an entry, so the PAE PDPTE words live here.
    pub pdpte: [u64; 4],
}

const _: () = assert!(core::mem::size_of::<Extra>() == PAGE);
const _: () = assert!(core::mem::offset_of!(Extra, host) % 16 == 0);

pub const EXTRA_PAGES: usize = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Site {
    pub vmcs_pa: u64,
    pub extra_pa: u64,
    pub msr_bitmap_pa: u64,
}

struct Seg {
    img: usize,
    sel: u32,
    limit: u32,
    ar: u32,
    base: u32,
}

const SEGS: [Seg; 8] = [
    Seg { img: off::ES, sel: field::GUEST_ES_SEL, limit: field::GUEST_ES_LIMIT, ar: field::GUEST_ES_AR, base: field::GUEST_ES_BASE },
    Seg { img: off::CS, sel: field::GUEST_CS_SEL, limit: field::GUEST_CS_LIMIT, ar: field::GUEST_CS_AR, base: field::GUEST_CS_BASE },
    Seg { img: off::SS, sel: field::GUEST_SS_SEL, limit: field::GUEST_SS_LIMIT, ar: field::GUEST_SS_AR, base: field::GUEST_SS_BASE },
    Seg { img: off::DS, sel: field::GUEST_DS_SEL, limit: field::GUEST_DS_LIMIT, ar: field::GUEST_DS_AR, base: field::GUEST_DS_BASE },
    Seg { img: off::FS, sel: field::GUEST_FS_SEL, limit: field::GUEST_FS_LIMIT, ar: field::GUEST_FS_AR, base: field::GUEST_FS_BASE },
    Seg { img: off::GS, sel: field::GUEST_GS_SEL, limit: field::GUEST_GS_LIMIT, ar: field::GUEST_GS_AR, base: field::GUEST_GS_BASE },
    Seg { img: off::LDTR, sel: field::GUEST_LDTR_SEL, limit: field::GUEST_LDTR_LIMIT, ar: field::GUEST_LDTR_AR, base: field::GUEST_LDTR_BASE },
    Seg { img: off::TR, sel: field::GUEST_TR_SEL, limit: field::GUEST_TR_LIMIT, ar: field::GUEST_TR_AR, base: field::GUEST_TR_BASE },
];

pub const AR_UNUSABLE: u32 = 1 << 16;

/// VMCB flags nibble (bits 11:8) sits in VMX access rights 15:12.
pub const fn ar_from_attrib(attrib: u16, usable: bool) -> u32 {
    (attrib as u32 & 0xFF) | (attrib as u32 & 0xF00) << 4 | if usable { 0 } else { AR_UNUSABLE }
}

pub const fn attrib_from_ar(ar: u32) -> u16 {
    if ar & AR_UNUSABLE != 0 { 0 } else { ((ar & 0xFF) | (ar >> 4 & 0xF00)) as u16 }
}

/// CS and TR stay usable. The LDT is unusable at selector 0.
fn usable(img: usize, selector: u16, attrib: u16) -> bool {
    match img {
        off::CS | off::TR => true,
        off::LDTR => selector != 0 && attrib & 0x80 != 0,
        _ => attrib & 0x80 != 0,
    }
}

/// Bit 0 alone is `STI` blocking. Bits 1 and 0 together are `MOV SS`. Bit 3 is NMI blocking.
fn interruptibility_of(state: u32, rflags: u64, injecting_nmi: bool) -> u32 {
    let movss = state & 2;
    let sti = if state & 1 != 0 && movss == 0 && rflags & RFLAGS_IF != 0 { 1 } else { 0 };
    // The CPU's NMI-blocking bit must match the injection or the entry fails its check.
    let nmi = if injecting_nmi { 0 } else { state & 8 };
    sti | movss | nmi | (state & 4)
}

fn state_of(interruptibility: u32) -> u32 {
    let w = interruptibility & 0xF;
    if w & 3 != 0 { w | 1 } else { w }
}

/// `INT_CTL[7:0]`, SVM's `V_TPR`.
const TPR_MASK: u32 = 0xFF;

const RFLAGS_TF: u64 = 1 << 8;
const PENDING_DBG_BS: u64 = 1 << 14;

const EVENT_TYPE_SHIFT: u32 = 8;
const EVENT_TYPE_MASK: u32 = ctl::EVENT_TYPE;
const EVENT_TYPE_SOFT_INTR: u32 = 4 << EVENT_TYPE_SHIFT;
const EVENT_TYPE_PRIV_SOFT_EXC: u32 = 5 << EVENT_TYPE_SHIFT;
const EVENT_TYPE_SOFT_EXC: u32 = 6 << EVENT_TYPE_SHIFT;
const EVENT_TYPE_NMI: u32 = 2 << EVENT_TYPE_SHIFT;
/// Vector 7:0, type 10:8, error-code valid 11, valid 31. Shared with SVM `EVENT_INJ`.
const EVENT_SHARED: u32 = 0xFFF | 1 << 31;

/// Every field, every entry. The VMCS was `VMCLEAR`ed.
pub fn load<I: VmcsIo + ?Sized>(io: &mut I, k: &Controls, site: &Site, host: &HostState, img: &Vmcb, x: &Extra) {
    use field::*;
    fn w<I: VmcsIo + ?Sized>(io: &mut I, f: u32, v: u64) {
        io.write(f, v);
    }

    let efer_img = img.rd64(off::EFER);
    let ia32e = efer_img & efer::LMA != 0;
    let mut proc = k.proc;
    if img.window_requested() {
        proc |= bits::PROC_INTERRUPT_WINDOW;
    }
    if img.rd32(off::INTERCEPT_W3) & icpt::IRET != 0 {
        proc |= bits::PROC_NMI_WINDOW;
    }
    w(io, PIN_BASED, k.pin as u64);
    w(io, PROC_BASED, proc as u64);
    w(io, PROC_BASED2, k.proc2 as u64);
    w(io, EXIT_CTLS, k.exit as u64);
    w(io, ENTRY_CTLS, (k.entry | if ia32e { bits::ENTRY_IA32E } else { 0 }) as u64);
    w(io, EXCEPTION_BITMAP, img.rd32(off::INTERCEPT_EXCEPTIONS) as u64);
    w(io, PF_ERROR_MASK, 0);
    w(io, PF_ERROR_MATCH, 0);
    w(io, CR3_TARGET_COUNT, 0);
    w(io, MSR_BITMAP, site.msr_bitmap_pa);
    w(io, VMCS_LINK_POINTER, u64::MAX);
    w(io, TSC_OFFSET, img.rd64(off::TSC_OFFSET));
    w(io, EPT_POINTER, ept::eptp(img.rd64(off::NESTED_CR3), k.ept_ad));
    if k.vpid {
        w(io, VPID, img.rd32(off::GUEST_ASID) as u16 as u64);
    }


    let (g, h) = (site.extra_pa + core::mem::offset_of!(Extra, guest) as u64, site.extra_pa + core::mem::offset_of!(Extra, host) as u64);
    w(io, ENTRY_MSR_LOAD_ADDR, g);
    w(io, ENTRY_MSR_LOAD_COUNT, LISTED.len() as u64);
    w(io, EXIT_MSR_STORE_ADDR, g);
    w(io, EXIT_MSR_STORE_COUNT, LISTED.len() as u64);
    w(io, EXIT_MSR_LOAD_ADDR, h);
    w(io, EXIT_MSR_LOAD_COUNT, LISTED.len() as u64);


    for s in &SEGS {
        let (sel, attrib, limit, base) = img.segment(s.img);
        w(io, s.sel, sel as u64);
        w(io, s.limit, limit as u64);
        w(io, s.ar, ar_from_attrib(attrib, usable(s.img, sel, attrib)) as u64);
        w(io, s.base, base);
    }
    let (_, _, gl, gb) = img.segment(off::GDTR);
    w(io, GUEST_GDTR_LIMIT, gl as u64);
    w(io, GUEST_GDTR_BASE, gb);
    let (_, _, il, ib) = img.segment(off::IDTR);
    w(io, GUEST_IDTR_LIMIT, il as u64);
    w(io, GUEST_IDTR_BASE, ib);

    let cr0 = img.rd64(off::CR0);
    let cr4 = img.rd64(off::CR4);
    let (real0, real4) = ((cr0 | k.cr0_forced) & k.cr0_fixed1, (cr4 | k.cr4_forced) & k.cr4_fixed1 & !GUEST_KEYS);
    w(io, GUEST_CR0, real0);
    w(io, GUEST_CR3, img.rd64(off::CR3));
    w(io, GUEST_CR4, real4);
    w(io, CR0_GUEST_HOST_MASK, k.cr0_forced);
    w(io, CR4_GUEST_HOST_MASK, cr4_owned(k));
    // A write that clears a forced CR0 bit exits. Forced CR4 (`VMXE`) reads as the guest set it.
    w(io, CR0_READ_SHADOW, real0 & k.cr0_forced);
    w(io, CR4_READ_SHADOW, cr4 & cr4_owned(k) & !PKS);
    w(io, GUEST_DR7, img.rd64(off::DR7));
    w(io, GUEST_RSP, img.rd64(off::RSP));
    w(io, GUEST_RIP, img.rd64(off::RIP));
    w(io, GUEST_RFLAGS, img.rd64(off::RFLAGS));
    w(io, GUEST_SYSENTER_CS, img.rd64(off::SYSENTER_CS) & 0xFFFF_FFFF);
    w(io, GUEST_SYSENTER_ESP, img.rd64(off::SYSENTER_ESP));
    w(io, GUEST_SYSENTER_EIP, img.rd64(off::SYSENTER_EIP));
    w(io, GUEST_PAT, img.rd64(off::G_PAT));
    // `SVME` is the image's (the service keeps it set); VMX reserves the bit.
    w(io, GUEST_EFER, efer_img & !efer::SVME);
    w(io, GUEST_DEBUGCTL, 0);
    w(io, GUEST_ACTIVITY, 0);
    let ev = img.rd32(off::EVENT_INJ);
    let injecting = ev & ctl::EVENT_VALID != 0;
    let rflags = img.rd64(off::RFLAGS);
    let blocking = interruptibility_of(img.rd32(off::INT_STATE), rflags, injecting && ev & EVENT_TYPE_MASK == EVENT_TYPE_NMI);
    w(io, GUEST_INTERRUPTIBILITY, blocking as u64);
    // SDM 26.3.1.5: an STI or MOV SS shadow under `RFLAGS.TF` needs the single-step pending, or the entry fails.
    let single_step = blocking & 3 != 0 && rflags & RFLAGS_TF != 0;
    w(io, GUEST_PENDING_DBG, if single_step { PENDING_DBG_BS } else { 0 });
    let pae_paging = cr0 & CR0_PG != 0 && cr4 & CR4_PAE != 0 && !ia32e;
    if pae_paging {
        for (f, v) in [GUEST_PDPTE0, GUEST_PDPTE1, GUEST_PDPTE2, GUEST_PDPTE3].into_iter().zip(x.pdpte) {
            w(io, f, v);
        }
    }

    // The event to inject: same layout; a software event takes its length.
    if injecting {
        let t = ev & EVENT_TYPE_MASK;
        w(io, ENTRY_INT_INFO, (ev & EVENT_SHARED) as u64);
        w(io, ENTRY_ERROR_CODE, img.rd32(off::EVENT_INJ_ERR) as u64);
        let soft = (EVENT_TYPE_SOFT_INTR..=EVENT_TYPE_SOFT_EXC).contains(&t);
        w(io, ENTRY_INSN_LEN, if soft { img.rd32(off::EVENT_INJ_ERR) as u64 } else { 0 });
    } else {
        w(io, ENTRY_INT_INFO, 0);
        w(io, ENTRY_ERROR_CODE, 0);
        w(io, ENTRY_INSN_LEN, 0);
    }


    w(io, HOST_CR0, host.cr0);
    w(io, HOST_CR3, host.cr3);
    w(io, HOST_CR4, host.cr4);
    w(io, HOST_CS_SEL, host.cs as u64);
    w(io, HOST_SS_SEL, host.ss as u64);
    w(io, HOST_DS_SEL, host.ds as u64);
    w(io, HOST_ES_SEL, host.es as u64);
    w(io, HOST_FS_SEL, host.fs as u64);
    w(io, HOST_GS_SEL, host.gs as u64);
    w(io, HOST_TR_SEL, host.tr as u64);
    w(io, HOST_FS_BASE, host.fs_base);
    w(io, HOST_GS_BASE, host.gs_base);
    w(io, HOST_TR_BASE, host.tr_base);
    w(io, HOST_GDTR_BASE, host.gdtr_base);
    w(io, HOST_IDTR_BASE, host.idtr_base);
    w(io, HOST_SYSENTER_CS, host.sysenter_cs as u64);
    w(io, HOST_SYSENTER_ESP, host.sysenter_esp);
    w(io, HOST_SYSENTER_EIP, host.sysenter_eip);
    w(io, HOST_PAT, host.pat);
    w(io, HOST_EFER, host.efer);
    w(io, HOST_RIP, host.rip);
}


#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct RawExit {
    /// Bit 31: the entry failed.
    pub reason: u32,
    pub qualification: u64,
    pub gpa: u64,

    pub intr_info: u32,
    pub rip: u64,
    pub insn_len: u32,
}

/// Far from every SVM code, so the service's table never mistakes one for a real exit.
pub const OTHER_BASE: u64 = 0x10_0000;

/// VMX only: virtual-NMI blocking ended, after the handler's `IRET` (SVM's `IRET` intercept exits before it).
pub const NMI_WINDOW: u64 = OTHER_BASE + reason::NMI_WINDOW as u64;


pub fn to_svm(e: &RawExit) -> (u64, u64, u64) {
    let q = e.qualification;
    if e.reason & reason::ENTRY_FAILURE != 0 {
        return (code::INVALID, q, 0);
    }
    match e.reason {
        reason::EXCEPTION_NMI if e.intr_info & ctl::EVENT_VALID != 0 && e.intr_info & EVENT_TYPE_MASK == EVENT_TYPE_NMI => {
            (code::NMI, 0, 0)
        }
        reason::EXCEPTION_NMI if e.intr_info & ctl::EVENT_VALID != 0 => (code::EXCEPTION_BASE + (e.intr_info & 0xFF) as u64, 0, 0),
        reason::EXTERNAL_INTERRUPT => (code::INTR, 0, 0),
        reason::TRIPLE_FAULT => (code::SHUTDOWN, 0, 0),
        reason::INIT_SIGNAL | reason::STARTUP_IPI => (code::INIT, 0, 0),
        reason::INTERRUPT_WINDOW => (code::VINTR, 0, 0),
        reason::NMI_WINDOW => (NMI_WINDOW, 0, 0),
        reason::RDPMC => (code::RDPMC, 0, 0),
        reason::CPUID => (code::CPUID, 0, 0),
        reason::HLT => (code::HLT, 0, 0),
        reason::INVD => (code::INVD, 0, 0),
        reason::VMCALL => (code::VMMCALL, 0, 0),
        // A VMX instruction is `#UD`, the same answer SVM gives `VMRUN`.
        r if (reason::VMX_INSN_FIRST..=reason::VMX_INSN_LAST).contains(&r) => (code::VMRUN, 0, 0),
        reason::INVEPT | reason::INVVPID | reason::VMFUNC => (code::VMRUN, 0, 0),
        reason::IO_INSTRUCTION => {
            // Size 1 / 2 / 4 bytes in bits 2:0 as 0 / 1 / 3; direction 3 (1 = IN);
            // string 4; rep 5; port 31:16. SVM: IN in bit 0, string 2, rep 3,
            // the size as a one-hot at 4 / 5 / 6, the port at 31:16.
            let size = match q & 7 {
                0 => 1 << 4,
                1 => 1 << 5,
                _ => 1 << 6,
            };
            let info1 = (q >> 3 & 1) | (q >> 4 & 1) << 2 | (q >> 5 & 1) << 3 | size | (q >> 16 & 0xFFFF) << 16;
            (code::IOIO, info1, e.rip.wrapping_add(e.insn_len as u64))
        }
        reason::RDMSR => (code::MSR, 0, 0),
        reason::WRMSR => (code::MSR, 1, 0),
        reason::MWAIT => (code::MWAIT, 0, 0),
        reason::MONITOR => (code::MONITOR, 0, 0),
        reason::WBINVD => (code::WBINVD, 0, 0),
        reason::XSETBV => (code::XSETBV, 0, 0),
        reason::INVALID_GUEST_STATE | reason::MSR_LOAD_FAILURE | reason::MACHINE_CHECK_ENTRY => (code::INVALID, q, 0),
        reason::EPT_VIOLATION => {
            // Qualification: bit 1 write, bit 2 instruction fetch, bits 5:3
            // the entry's own read/write/execute (any: the page is mapped),
            // bit 7 the guest linear address is valid, bit 8 the access was to
            // the final address and not to a paging structure. SVM: P bit 0,
            // W bit 1, ID bit 4, "final translation" bit 32.
            let present = (q >> 3 & 7 != 0) as u64;
            let final_translation = (q >> 7 & 1 != 0 && q >> 8 & 1 != 0) as u64;
            (code::NPF, present | (q >> 1 & 1) << 1 | (q >> 2 & 1) << 4 | final_translation << 32, e.gpa)
        }
        other => (OTHER_BASE + other as u64, q, 0),
    }
}


pub fn decode(e: &RawExit) -> Exit {
    let (c, i1, i2) = to_svm(e);
    exit::svm(c, i1, i2)
}

/// `entered` false: the exit says why, and the guest state is left as it was.
pub fn store<I: VmcsIo + ?Sized>(io: &mut I, img: &mut Vmcb, regs: &VmxRegs, k: &Controls, x: &mut Extra) {
    use field::*;
    let r = RawExit {
        reason: io.read(EXIT_REASON) as u32,
        qualification: io.read(EXIT_QUALIFICATION),
        gpa: io.read(GUEST_PHYS_ADDR),
        intr_info: io.read(EXIT_INT_INFO) as u32,
        rip: io.read(GUEST_RIP),
        insn_len: io.read(EXIT_INSN_LEN) as u32,
    };
    let (c, i1, i2) = to_svm(&r);
    img.wr64(off::EXIT_CODE, c);
    img.wr64(off::EXIT_INFO_1, i1);
    img.wr64(off::EXIT_INFO_2, i2);
    if r.reason & reason::ENTRY_FAILURE != 0 {
        // The event stays queued; nothing ran.
        return;
    }
    // The event went in with this entry (the CPU clears the valid bit).
    img.wr32(off::EVENT_INJ, img.rd32(off::EVENT_INJ) & !ctl::EVENT_VALID);

    for s in &SEGS {
        let sel = io.read(s.sel) as u16;
        let attrib = attrib_from_ar(io.read(s.ar) as u32);
        img.set_segment(s.img, sel, attrib, io.read(s.limit) as u32, io.read(s.base));
    }
    img.set_segment(off::GDTR, 0, 0, io.read(GUEST_GDTR_LIMIT) as u32, io.read(GUEST_GDTR_BASE));
    img.set_segment(off::IDTR, 0, 0, io.read(GUEST_IDTR_LIMIT) as u32, io.read(GUEST_IDTR_BASE));
    let ss_ar = io.read(GUEST_SS_AR) as u32;
    img.wr8(off::CPL, (ss_ar >> 5 & 3) as u8);

    let real0 = io.read(GUEST_CR0);
    let real4 = io.read(GUEST_CR4);
    img.wr64(off::CR0, real0);
    img.wr64(off::CR3, io.read(GUEST_CR3));
    // The guest sees VMXE as it wrote it (never set), the rest as it is.
    img.wr64(off::CR4, real4 & !cr4_owned(k) | io.read(CR4_READ_SHADOW) & cr4_owned(k));
    img.wr64(off::DR7, io.read(GUEST_DR7));
    img.wr64(off::RSP, io.read(GUEST_RSP));
    // `ICEBP` exits before it runs; the `#DB` it raises is a trap, after it.
    let icebp = r.reason == reason::EXCEPTION_NMI && r.intr_info & EVENT_TYPE_MASK == EVENT_TYPE_PRIV_SOFT_EXC;
    img.wr64(off::RIP, if icebp { r.rip.wrapping_add(r.insn_len as u64) } else { r.rip });
    img.wr64(off::RFLAGS, io.read(GUEST_RFLAGS));
    img.wr64(off::RAX, regs.rax);
    img.wr64(off::SYSENTER_CS, io.read(GUEST_SYSENTER_CS));
    img.wr64(off::SYSENTER_ESP, io.read(GUEST_SYSENTER_ESP));
    img.wr64(off::SYSENTER_EIP, io.read(GUEST_SYSENTER_EIP));
    img.wr64(off::G_PAT, io.read(GUEST_PAT));
    let efer_now = io.read(GUEST_EFER);
    img.wr64(off::EFER, efer_now | efer::SVME);
    img.wr32(off::INT_STATE, state_of(io.read(GUEST_INTERRUPTIBILITY) as u32));
    // The CPU stored the guest's listed MSRs at the exit.
    for (i, (_, o)) in LISTED.into_iter().enumerate() {
        // SAFETY: `i` is in range; the CPU wrote the entry at the exit.
        let e = unsafe { core::ptr::read_volatile(&x.guest[i]) };
        img.wr64(o, e.value);
    }
    img.wr64(off::NEXT_RIP, r.rip.wrapping_add(r.insn_len as u64));
    if real0 & CR0_PG != 0 && real4 & CR4_PAE != 0 && efer_now & efer::LMA == 0 {
        for (slot, f) in x.pdpte.iter_mut().zip([GUEST_PDPTE0, GUEST_PDPTE1, GUEST_PDPTE2, GUEST_PDPTE3]) {
            *slot = io.read(f);
        }
    }

    // A software event has no error code. Its length rides in that word so it can be delivered again.
    let idt = io.read(IDT_VECTORING_INFO) as u32;
    if idt & EXITINTINFO_VALID != 0 {
        let t = idt & EVENT_TYPE_MASK;
        let err = if (EVENT_TYPE_SOFT_INTR..=EVENT_TYPE_SOFT_EXC).contains(&t) {
            r.insn_len
        } else {
            io.read(IDT_VECTORING_ERROR) as u32
        };
        img.wr32(off::EXIT_INT_INFO, idt & EVENT_SHARED);
        img.wr32(off::EXIT_INT_INFO_ERR, err);
    } else {
        img.wr32(off::EXIT_INT_INFO, 0);
        img.wr32(off::EXIT_INT_INFO_ERR, 0);
    }
}

/// 0 = RAX, 1 = RCX, 2 = RDX, 3 = RBX, 5 = RBP, 6 = RSI, 7 = RDI, 8..15. RSP (4) lives in the VMCS.
fn gpr(regs: &mut VmxRegs, n: u32) -> Option<&mut u64> {
    let g = &mut regs.g;
    Some(match n {
        0 => &mut regs.rax,
        1 => &mut g.rcx,
        2 => &mut g.rdx,
        3 => &mut g.rbx,
        5 => &mut g.rbp,
        6 => &mut g.rsi,
        7 => &mut g.rdi,
        8 => &mut g.r8,
        9 => &mut g.r9,
        10 => &mut g.r10,
        11 => &mut g.r11,
        12 => &mut g.r12,
        13 => &mut g.r13,
        14 => &mut g.r14,
        15 => &mut g.r15,
        _ => return None,
    })
}

/// A guest that only touches `CR8` must still let the thread see a stop request.
const MAX_INLINE: u32 = 64;

const PKS: u64 = crate::mmu::ptwin::CR4_PKS;
const GUEST_KEYS: u64 = cr4::PKE | PKS;

/// The forced bits and the two protection-key controls belong to the host.
const fn cr4_owned(k: &Controls) -> u64 {
    k.cr4_forced | GUEST_KEYS
}

/// The #GP(0) goes in with the next entry and `RIP` stays on the `MOV`.
fn gp_inline<I: VmcsIo + ?Sized>(io: &mut I) {
    let gp = super::inject::vector::GP as u64 | ctl::EVENT_EXCEPTION as u64 | ctl::EVENT_ERR as u64 | ctl::EVENT_VALID as u64;
    io.write(field::ENTRY_INT_INFO, gp);
    io.write(field::ENTRY_ERROR_CODE, 0);
}

/// `MOV` to or from `CR8`, and a `MOV` to `CR4` that enables protection keys. Qualification: CR 3:0, access 5:4 (0 to CR, 1
/// from CR), register 11:8. `false`: not one of them.
fn emulate_cr<I: VmcsIo + ?Sized>(io: &mut I, img: &mut Vmcb, regs: &mut VmxRegs) -> bool {
    let q = io.read(field::EXIT_QUALIFICATION);
    let (cr, ty, reg) = ((q & 0xF) as u32, (q >> 4 & 3) as u32, (q >> 8 & 0xF) as u32);
    let mut value = |io: &mut I| if reg == 4 { io.read(field::GUEST_RSP) } else { gpr(regs, reg).map_or(0, |r| *r) };
    if cr == 4 && ty == 0 && value(io) & GUEST_KEYS != 0 {
        gp_inline(io);
        return true;
    }
    if cr != 8 || ty > 1 {
        return false;
    }
    let tpr = img.rd32(off::INT_CTL);
    if ty == 0 {
        let v = value(io);
        if v >> 4 != 0 {
            gp_inline(io);
            return true;
        }
        img.wr32(off::INT_CTL, tpr & !TPR_MASK | v as u32);
    } else if reg == 4 {
        io.write(field::GUEST_RSP, (tpr & 0xF) as u64);
    } else if let Some(r) = gpr(regs, reg) {
        *r = (tpr & 0xF) as u64;
    }
    let rip = io.read(field::GUEST_RIP).wrapping_add(io.read(field::EXIT_INSN_LEN));
    io.write(field::GUEST_RIP, rip);
    true
}

/// VMX records no instruction bytes. Anything but a data access to an unmapped GPA leaves the length 0.
fn record_insn(img: &mut Vmcb, mem: &dyn mmio::GuestMem) {
    img.wr8(OFF_INSN_LEN, 0);
    let (c, i1) = (img.rd64(off::EXIT_CODE), img.rd64(off::EXIT_INFO_1));
    let present = i1 & 1 != 0;
    let fetch = i1 & 1 << 4 != 0;
    let final_translation = i1 & 1 << 32 != 0;
    if c != code::NPF || present || fetch || !final_translation {
        return;
    }
    let Some(mode) = Mode::of(img) else { return };
    let Some((bytes, n)) = mmio::fetch(img, mem, mode, true) else { return };
    for (k, b) in bytes[..n].iter().enumerate() {
        img.wr8(OFF_INSN_BYTES + k, *b);
    }
    img.wr8(OFF_INSN_LEN, n as u8);
}


fn failed(img: &mut Vmcb, why: u64) {
    img.wr64(off::EXIT_CODE, code::INVALID);
    img.wr64(off::EXIT_INFO_1, why);
    img.wr64(off::EXIT_INFO_2, 0);
}

/// A hardware refusal is an `INVALID` exit. `EXITINFO1` is the instruction error, or `0xFFFF_0000` plus our code.
pub fn run(
    c: &mut dyn VmxCpu,
    k: &Controls,
    site: &Site,
    v: &mut VcpuMem,
    x: &mut Extra,
    claim: &Claim,
    cpu: usize,
    read_phys: ept::ReadPhys<'_>,
) {
    claim.enter(v, cpu);
    let VcpuMem { vmcb: img, run, .. } = v;
    let flush = img.rd8(off::TLB_CTL) != 0;

    // The CPU reads these around an opaque call. Volatile so the stores are not sunk past it.
    for (i, (m, o)) in LISTED.into_iter().enumerate() {
        // SAFETY: `i` is in range; a plain store to memory this entry owns.
        unsafe { core::ptr::write_volatile(&mut x.guest[i], MsrEntry { index: m, reserved: 0, value: img.rd64(o) }) };
        let host_value = c.rdmsr(m);
        // SAFETY: as above.
        unsafe { core::ptr::write_volatile(&mut x.host[i], MsrEntry { index: m, reserved: 0, value: host_value }) };
    }
    let host = c.host_state();
    let host_cr2 = c.cr2();
    c.set_cr2(img.rd64(off::CR2));
    let mut regs = VmxRegs { rax: img.rd64(off::RAX), g: run.regs };

    let mut outcome = Outcome::Refused(REFUSED_SETUP);
    if c.vmclear(site.vmcs_pa) && c.vmptrld(site.vmcs_pa) {
        load(c, k, site, &host, img, x);
        if !c.io_failed() {
            let fresh = !flush
                || (c.invept(k.invept_single, ept::eptp(img.rd64(off::NESTED_CR3), k.ept_ad))
                    && (!k.vpid || c.invvpid(k.invvpid_single, img.rd32(off::GUEST_ASID) as u16)));
            outcome = if fresh { enter_loop(c, img, &mut regs) } else { Outcome::Refused(REFUSED_FLUSH) };
        }
    }
    claim.leave_saving(&mut run.dr, cpu);

    img.wr64(off::CR2, c.cr2());
    c.set_cr2(host_cr2);
    match outcome {
        Outcome::Refused(why) => failed(img, why),
        Outcome::Exited { yielded } => {
            run.regs = regs.g;
            store(c, img, &regs, k, x);
            if c.io_failed() {
                failed(img, REFUSED_READ);
            } else {
                if img.rd64(off::EXIT_CODE) == code::DB {
                    // VMX leaves `DR6` alone and reports the cause in the qualification; SVM writes the VMCB's.
                    let dr6 = dr6_after_db(c.dr6(), c.read(field::EXIT_QUALIFICATION));
                    c.set_dr6(dr6);
                    run.dr[4] = dr6;
                }
                record_insn(img, &ept::GuestRam { root: img.rd64(off::NESTED_CR3), read_phys });
                if yielded {
                    // Hand the hart back as if a physical interrupt had ended the entry.
                    img.wr64(off::EXIT_CODE, code::INTR);
                    img.wr64(off::EXIT_INFO_1, 0);
                    img.wr64(off::EXIT_INFO_2, 0);
                }
            }
        }
    }
    // Inactive on this CPU: the thread may be on another one next time.
    c.vmclear(site.vmcs_pa);
}

/// `DR6` as native `#DB` delivery leaves it (SDM vol. 3, 18.2.3), from a `#DB` exit qualification:
/// `B0`-`B3` replaced, `BD` and `BS` added, `BLD` and `RTM` (active low) cleared when reported.
pub const fn dr6_after_db(dr6: u64, qualification: u64) -> u64 {
    const ACTIVE_LOW: u64 = 0xFFFF_0FF0;
    let p = qualification & (0xF | 1 << 11 | 1 << 13 | 1 << 14 | 1 << 16);
    (((dr6 & !0xF) | ACTIVE_LOW | p) ^ (p & ACTIVE_LOW)) & !(1 << 12)
}

/// Our `INVALID` exit: the VMCS could not be made current or written.
pub const REFUSED_SETUP: u64 = 0xFFFF_0000;
/// The VMCS could not be read back after the exit.
pub const REFUSED_READ: u64 = 0xFFFF_0001;
/// `INVEPT` or `INVVPID` failed: entering would run on stale translations.
pub const REFUSED_FLUSH: u64 = 0xFFFF_0002;

enum Outcome {
    /// `yielded`: the cap on inline exits was reached.
    Exited { yielded: bool },

    Refused(u64),
}

/// `VMRESUME` while the exit is a `CR8` access this module serves itself.
fn enter_loop(c: &mut dyn VmxCpu, img: &mut Vmcb, regs: &mut VmxRegs) -> Outcome {
    let mut launched = false;
    for n in 0..MAX_INLINE {
        if !c.enter(regs, launched) {
            return Outcome::Refused(c.read(field::INSN_ERROR));
        }
        launched = true;
        c.after_exit();
        let r = c.read(field::EXIT_REASON) as u32;
        if r == reason::EXCEPTION_NMI {
            let info = c.read(field::EXIT_INT_INFO) as u32;
            if info & ctl::EVENT_VALID != 0 && info & EVENT_TYPE_MASK == EVENT_TYPE_NMI {
                c.take_nmi();
            } else if info & ctl::EVENT_VALID != 0 && info & EVENT_TYPE_MASK == ctl::EVENT_EXCEPTION
                && info & 0xFF == vector::MC as u32
            {
                c.take_machine_check();
            }
        }
        if r & 0xFFFF == reason::MACHINE_CHECK_ENTRY {
            c.take_machine_check();
        }
        if r == reason::CR_ACCESS && emulate_cr(c, img, regs) {
            if n + 1 == MAX_INLINE {
                return Outcome::Exited { yielded: true };
            }
            continue;
        }
        return Outcome::Exited { yielded: false };
    }
    Outcome::Exited { yielded: true }
}

/// The host leaf as a guest may see it: without the enable-INVPCID control, `INVPCID` (leaf 7 `EBX` bit 10) is #UD in VMX non-root.
pub fn guest_leaf(k: &Controls, leaf: u32, sub: u32, mut l: Leaf) -> Leaf {
    if leaf == 7 && sub == 0 && k.proc2 & bits::PROC2_INVPCID == 0 {
        l.ebx &= !(1 << crate::cpu::features::bit::INVPCID);
    }
    l
}

/// VPIDs stand in for ASIDs. NRIP is always on. Flush is by VPID.
pub const fn svm_caps() -> SvmCaps {
    SvmCaps {
        revision: 0,
        nasid: 1 << 16,
        npt: true,
        svm_lock: false,
        nrips: true,
        vmcb_clean: false,
        flush_by_asid: true,
        decode_assists: false,
        pause_filter: false,
        vgif: false,
    }
}

/// Base 15:0 at bits 31:16, 23:16 at 39:32, 31:24 at 63:56 of the low word, 63:32 in the high word.
pub const fn tss_base(lo: u64, hi: u64) -> u64 {
    (lo >> 16 & 0xFF_FFFF) | (lo >> 56 & 0xFF) << 24 | (hi & 0xFFFF_FFFF) << 32
}
