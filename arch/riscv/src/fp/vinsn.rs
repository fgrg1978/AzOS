// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The instructions that need `sstatus.VS` on (RVV 1.0): OP-V, OP-VE (vector crypto), the vector widths of
//! LOAD-FP/STORE-FP, and a CSR instruction naming a vector CSR. No compressed encoding is a vector instruction.

const OP_V: u32 = 0x57;
const OP_VE: u32 = 0x77;
const LOAD_FP: u32 = 0x07;
const STORE_FP: u32 = 0x27;
const SYSTEM: u32 = 0x73;

/// `vstart`, `vxsat`, `vxrm`, `vcsr`, `vl`, `vtype`, `vlenb`.
pub const VECTOR_CSRS: [u32; 7] = [0x008, 0x009, 0x00A, 0x00F, 0xC20, 0xC21, 0xC22];

pub const fn is_vector(insn: u32) -> bool {
    if insn & 3 != 3 {
        return false;
    }
    let funct3 = (insn >> 12) & 7;
    match insn & 0x7F {
        OP_V | OP_VE => true,
        // Widths 1-4 are FLH/FLW/FLD/FLQ and their stores.
        LOAD_FP | STORE_FP => matches!(funct3, 0 | 5 | 6 | 7),
        // funct3 0 is ECALL/EBREAK/xRET/WFI/SFENCE, 4 is the hypervisor loads and stores.
        SYSTEM => funct3 != 0 && funct3 != 4 && is_vector_csr(insn >> 20),
        _ => false,
    }
}

const fn is_vector_csr(csr: u32) -> bool {
    let mut i = 0;
    while i < VECTOR_CSRS.len() {
        if VECTOR_CSRS[i] == csr {
            return true;
        }
        i += 1;
    }
    false
}

/// A task's vector area: this header, then `32 * vlenb` register bytes.
pub const AREA_HEADER: usize = 64;
/// Whole-register moves have no alignment rule past the element; the header keeps the registers on a cache line.
pub const AREA_ALIGN: usize = 64;
/// RVV 1.0: VLEN is a power of two no wider than 2^16 bits.
pub const MAX_VLEN_BYTES: usize = 8192;

pub const fn vlenb_ok(vlenb: usize) -> bool {
    vlenb.is_power_of_two() && vlenb <= MAX_VLEN_BYTES
}

/// 0 for a width the save cannot take.
pub const fn area_bytes(vlenb: usize) -> usize {
    if vlenb_ok(vlenb) { AREA_HEADER + 32 * vlenb } else { 0 }
}
