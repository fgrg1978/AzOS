// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per-CPU operations cannot block and IRQs arrive between tasks, so masking pairs need no virtual flag depth.
//! `SUM` has no effect on server pointers. Boot enables `rdtime` on every hart, while cycle and instret require PMU access.

use crate::{Insn, Rewrite};

const SYSTEM: u32 = 0x73;
const EBREAK: u32 = 0x0010_0073;
const CSR_SSTATUS: u32 = 0x100;
const CSR_TIME: u32 = 0xc01;
/// `sstatus.SIE`, also the 5-bit immediate of `csrrci`/`csrrsi`.
pub const SR_SIE: u32 = 0x2;
/// `addi x0, x0, 0`.
pub const NOP: u32 = 0x0000_0013;

/// Instruction length from `lo`: 2 or 4 bytes, or 0 for 48-bit and longer encodings.
pub fn len(lo: u16) -> usize {
    match lo & 0x1f {
        l if l & 0x3 != 0x3 => 2,
        0x1f => 0,
        _ => 4,
    }
}

/// `addi rd, zero, SIE`.
pub fn li_sie(rd: u32) -> u32 {
    (SR_SIE << 20) | (rd << 7) | 0x13
}

/// What the ring-3 rewrite does with the 32-bit instruction `insn`.
pub fn classify(insn: u32) -> Insn {
    // Privileged instructions use the SYSTEM major opcode.
    if insn & 0x7f != SYSTEM {
        return Insn::Keep;
    }
    let rd = (insn >> 7) & 0x1f;
    let rs1 = (insn >> 15) & 0x1f;
    match ((insn >> 12) & 0x7, insn >> 20) {
        // Keep Linux BUG/WARN breakpoints because the kernel delivers them as user faults too.
        (0, _) if insn == EBREAK => Insn::Keep,
        (2, CSR_TIME) if rs1 == 0 => Insn::Keep,
        (7, CSR_SSTATUS) if rs1 == SR_SIE && rd != 0 => Insn::Rewrite(li_sie(rd), Rewrite::IrqSave),
        (6, CSR_SSTATUS) | (7, CSR_SSTATUS) if rs1 == SR_SIE && rd == 0 => Insn::Rewrite(NOP, Rewrite::SstatusWrite),
        (2, CSR_SSTATUS) | (3, CSR_SSTATUS) if rd == 0 && rs1 != 0 => Insn::Rewrite(NOP, Rewrite::SstatusWrite),
        // A used sstatus read needs real IRQ state. Linux ecall would target SBI instead of AzOS.
        _ => Insn::Refuse,
    }
}
