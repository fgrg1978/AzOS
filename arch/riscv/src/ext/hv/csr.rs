// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! H-extension CSR numbers and fields (privileged spec 1.12, RV64).
//!
//! Access is by number. The assembler accepts `hstatus` and the rest only with feature `h`, and this build leaves that off. `cpu.rs` writes `stimecmp` as 0x14d for the same reason.

pub const HSTATUS: u16 = 0x600;
pub const HEDELEG: u16 = 0x602;
pub const HIDELEG: u16 = 0x603;
pub const HIE: u16 = 0x604;
pub const HTIMEDELTA: u16 = 0x605;
pub const HCOUNTEREN: u16 = 0x606;
pub const HGEIE: u16 = 0x607;
pub const HENVCFG: u16 = 0x60A;
/// Smstateen (`hstateen0`): VS-mode state the guest may touch.
pub const HSTATEEN0: u16 = 0x60C;
pub const HTVAL: u16 = 0x643;
pub const HIP: u16 = 0x644;
pub const HVIP: u16 = 0x645;
pub const HTINST: u16 = 0x64A;
pub const HGATP: u16 = 0x680;
pub const HGEIP: u16 = 0xE12;

pub const VSSTATUS: u16 = 0x200;
pub const VSIE: u16 = 0x204;
pub const VSTVEC: u16 = 0x205;
pub const VSSCRATCH: u16 = 0x240;
pub const VSEPC: u16 = 0x241;
pub const VSCAUSE: u16 = 0x242;
pub const VSTVAL: u16 = 0x243;
pub const VSIP: u16 = 0x244;
// AIA: the guest's `siselect`, `sireg`, and `stopei` while V=1. From HS they hit the file `hstatus.VGEIN` selects.
pub const VSISELECT: u16 = 0x250;
pub const VSIREG: u16 = 0x251;
/// Sstc timer compare. A guest `stimecmp` with V=1 lands here.
pub const VSTIMECMP: u16 = 0x24D;
pub const VSATP: u16 = 0x280;

// No `vs` copy of `scounteren` or `senvcfg`. The monitor swaps the real CSRs per vCPU.
pub const SCOUNTEREN: u16 = 0x106;
pub const SENVCFG: u16 = 0x10A;

/// Set when a trap into HS left a guest virtual address in `stval`.
pub const HSTATUS_GVA: u64 = 1 << 6;
/// 1: the trap came from a guest, and `sret` returns to one. `sstatus.SPP` is VS (1) or VU (0).
pub const HSTATUS_SPV: u64 = 1 << 7;
/// Privilege a hypervisor load/store (`HLV`/`HSV`) runs at.
pub const HSTATUS_SPVP: u64 = 1 << 8;
/// AIA guest-interrupt file for `siselect`/`sireg`/`stopei`, and the source of `hip.VSEIP`. 0 is none. Bits 17:12, at most GEILEN (63).
pub const HSTATUS_VGEIN_SHIFT: u32 = 12;
pub const HSTATUS_VGEIN: u64 = 0x3F << HSTATUS_VGEIN_SHIFT;
/// `HLV`/`HSV` allowed from U-mode.
pub const HSTATUS_HU: u64 = 1 << 9;
/// Trap guest `sfence.vma`/`satp` (VTVM), `wfi` (VTW), and `sret` (VTSR).
pub const HSTATUS_VTVM: u64 = 1 << 20;
pub const HSTATUS_VTW: u64 = 1 << 21;
pub const HSTATUS_VTSR: u64 = 1 << 22;

pub const HGATP_MODE_SHIFT: u32 = 60;
pub const HGATP_MODE_BARE: u64 = 0;
pub const HGATP_MODE_SV39X4: u64 = 8;
pub const HGATP_MODE_SV48X4: u64 = 9;
pub const HGATP_VMID_SHIFT: u32 = 44;
/// VMID is 14 bits on RV64. A hart may implement fewer.
pub const HGATP_VMID_MASK: u64 = 0x3FFF << HGATP_VMID_SHIFT;
pub const HGATP_PPN_MASK: u64 = (1 << 44) - 1;

pub const VSSIP: u64 = 1 << 2;
pub const VSTIP: u64 = 1 << 6;
pub const VSEIP: u64 = 1 << 10;
/// Supervisor guest-external interrupt. `hip`/`hie` only; cannot be injected.
pub const SGEIP: u64 = 1 << 12;

// A clear bit turns that guest access into a virtual-instruction exception (Smstateen / AIA).
/// Guest may use `senvcfg`.
pub const HSTATEEN0_ENVCFG: u64 = 1 << 62;
/// Guest may use IMSIC `stopei` and the interrupt-file registers.
pub const HSTATEEN0_IMSIC: u64 = 1 << 58;
/// Guest may use the remaining AIA state (`stopi`, `siph`, ...).
pub const HSTATEEN0_AIA: u64 = 1 << 59;
/// Guest may use `siselect` and `sireg`.
pub const HSTATEEN0_ISEL: u64 = 1 << 60;

/// Guest Sstc: `vstimecmp` is live and `hip.VSTIP` tracks it.
pub const HENVCFG_STCE: u64 = 1 << 63;

/// Guest may read `time`.
pub const HCOUNTEREN_TM: u64 = 1 << 1;

pub const SCAUSE_INTERRUPT: u64 = 1 << 63;
pub const EXC_INST_MISALIGNED: u64 = 0;
pub const EXC_INST_ACCESS: u64 = 1;
pub const EXC_ILLEGAL_INSTRUCTION: u64 = 2;
pub const EXC_BREAKPOINT: u64 = 3;
pub const EXC_LOAD_MISALIGNED: u64 = 4;
pub const EXC_LOAD_ACCESS: u64 = 5;
pub const EXC_STORE_MISALIGNED: u64 = 6;
pub const EXC_STORE_ACCESS: u64 = 7;
pub const EXC_ECALL_VU: u64 = 8;
pub const EXC_ECALL_VS: u64 = 10;
pub const EXC_INST_PAGE_FAULT: u64 = 12;
pub const EXC_LOAD_PAGE_FAULT: u64 = 13;
pub const EXC_STORE_PAGE_FAULT: u64 = 15;
pub const EXC_INST_GUEST_PAGE_FAULT: u64 = 20;
pub const EXC_LOAD_GUEST_PAGE_FAULT: u64 = 21;
pub const EXC_VIRTUAL_INSTRUCTION: u64 = 22;
pub const EXC_STORE_GUEST_PAGE_FAULT: u64 = 23;

/// Delegated to the guest through `hedeleg`: every exception its own code can raise. One left out ends the vCPU, so a guest user program could stop the machine.
/// Guest-page faults 20, 21, and 23, the VS ecall (10), and virtual-instruction (22) cannot be delegated. Those are the exits the monitor has to see.
pub const HEDELEG_GUEST: u64 = (1 << EXC_INST_MISALIGNED)
    | (1 << EXC_INST_ACCESS)
    | if cfg!(feature = "canary-guest-illegal-fatal") { 0 } else { 1 << EXC_ILLEGAL_INSTRUCTION }
    | (1 << EXC_BREAKPOINT)
    | (1 << EXC_LOAD_MISALIGNED)
    | (1 << EXC_LOAD_ACCESS)
    | (1 << EXC_STORE_MISALIGNED)
    | (1 << EXC_STORE_ACCESS)
    | (1 << EXC_ECALL_VU)
    | (1 << EXC_INST_PAGE_FAULT)
    | (1 << EXC_LOAD_PAGE_FAULT)
    | (1 << EXC_STORE_PAGE_FAULT);

/// VSSIP, VSTIP, and VSEIP are delivered to the guest.
pub const HIDELEG_GUEST: u64 = VSSIP | VSTIP | VSEIP;
