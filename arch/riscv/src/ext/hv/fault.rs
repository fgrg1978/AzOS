// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A guest page fault (cause 20, 21 or 23) is a G-stage refusal: GPA is `htval << 2` plus the low two bits of `stval`.
//! `htinst` is the faulting load or store already decoded, so MMIO emulation does not fetch the guest instruction.

use super::csr::{self, SCAUSE_INTERRUPT};
use super::gstage::Access;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemOp {
    pub kind: MemKind,
    pub width: u8,
    /// A load sign-extends (`lb`/`lh`/`lw`; `ld` and the unsigned loads do not).
    pub signed: bool,
    /// Floating-point load/store: `rd`/`rs2` index the f registers.
    pub fp: bool,
    pub rd: u8,
    pub rs2: u8,
    /// Bytes of the original instruction (2 compressed, 4): how far to advance the guest PC once the access is emulated.
    pub insn_len: u8,
    /// Offset of the faulting address from the base register, for an access that straddles pages.
    pub addr_offset: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemKind {
    Load,
    Store,
    Atomic,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultInsn {
    /// `htinst` is 0: the hardware gave nothing. Fetch the instruction.
    NoInfo,
    Mem(MemOp),
    /// VS-stage page-walk read, or its A/D update (`write`): the guest page table sits in unmapped guest memory.
    Implicit { write: bool },
    Other(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestFault {
    pub access: Access,
    pub gpa: u64,
    /// Guest virtual address when `hstatus.GVA` is set.
    pub gva: Option<u64>,
    pub insn: FaultInsn,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    /// Host interrupt while the guest ran. `code` is the interrupt number. Re-enable interrupts and let the normal trap path take it.
    Interrupt(u64),
    /// `ecall` from the guest kernel (VS-mode): an SBI call to emulate.
    VsEcall,
    GuestPageFault(GuestFault),
    /// `wfi` under `VTW`, `sfence.vma` under `VTVM`, or a CSR the guest may not touch. `stval` holds the instruction bits.
    VirtualInstruction { insn: u64 },
    Exception(u64),
}

pub const fn fault_gpa(htval: u64, stval: u64) -> u64 {
    (htval << 2) | (stval & 3)
}

pub const fn decode_htinst(htinst: u64) -> FaultInsn {
    if htinst == 0 {
        return FaultInsn::NoInfo;
    }
    if htinst & 1 == 0 {
        // Pseudoinstruction: the VS-stage walk's implicit load (0x2000 for 4 bytes, 0x3000 for 8) or store (bit 5 set).
        return match htinst {
            0x2000 | 0x3000 => FaultInsn::Implicit { write: false },
            0x2020 | 0x3020 => FaultInsn::Implicit { write: true },
            _ => FaultInsn::Other(htinst),
        };
    }
    // Transformed instruction. Bit 0 is set so it is never 0. Bit 1 is set when the original was 32-bit. Decoded with bits 1:0 forced to 0b11.
    let insn = htinst | 3;
    let insn_len = if htinst & 2 != 0 { 4 } else { 2 };
    let funct3 = (insn >> 12) & 7;
    let rd = ((insn >> 7) & 0x1F) as u8;
    let rs2 = ((insn >> 20) & 0x1F) as u8;
    let addr_offset = ((insn >> 15) & 0x1F) as u8;
    let (kind, fp, width, signed) = match insn & 0x7F {
        0x03 => (MemKind::Load, false, 1u8 << (funct3 & 3), funct3 & 4 == 0),
        0x07 => (MemKind::Load, true, 1u8 << (funct3 & 3), false),
        0x23 => (MemKind::Store, false, 1u8 << (funct3 & 3), false),
        0x27 => (MemKind::Store, true, 1u8 << (funct3 & 3), false),
        0x2F => (MemKind::Atomic, false, 1u8 << (funct3 & 3), false),
        _ => return FaultInsn::Other(htinst),
    };
    FaultInsn::Mem(MemOp { kind, width, signed, fp, rd, rs2, insn_len, addr_offset })
}

pub const fn decode(scause: u64, stval: u64, htval: u64, htinst: u64, hstatus: u64) -> Exit {
    if scause & SCAUSE_INTERRUPT != 0 {
        return Exit::Interrupt(scause & !SCAUSE_INTERRUPT);
    }
    let access = match scause {
        csr::EXC_INST_GUEST_PAGE_FAULT => Access::Fetch,
        csr::EXC_LOAD_GUEST_PAGE_FAULT => Access::Load,
        csr::EXC_STORE_GUEST_PAGE_FAULT => Access::Store,
        csr::EXC_ECALL_VS => return Exit::VsEcall,
        csr::EXC_VIRTUAL_INSTRUCTION => return Exit::VirtualInstruction { insn: stval },
        other => return Exit::Exception(other),
    };
    Exit::GuestPageFault(GuestFault {
        access,
        gpa: fault_gpa(htval, stval),
        gva: if hstatus & csr::HSTATUS_GVA != 0 { Some(stval) } else { None },
        insn: decode_htinst(htinst),
    })
}
