// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! riscv64 first-use decode (arch/riscv/src/fp/vinsn.rs): which illegal instruction takes the vector unit, and the
//! size of a task's vector area. Encodings from the RVV 1.0 and base ISA tables.

use super::vinsn::{area_bytes, is_vector, vlenb_ok, AREA_HEADER, MAX_VLEN_BYTES, VECTOR_CSRS};

fn csr_insn(csr: u32, funct3: u32) -> u32 {
    (csr << 20) | (funct3 << 12) | (10 << 7) | 0x73
}

#[test]
fn vector_arithmetic_config_and_crypto_take_the_unit() {
    // vsetvli t0, a0, e32, m1, ta, ma
    assert!(is_vector(0x0D05_72D7));
    // vadd.vv v1, v2, v3 (OP-V, funct3 OPIVV)
    assert!(is_vector((1 << 25) | (2 << 20) | (3 << 15) | (1 << 7) | 0x57));
    // An OP-VE encoding (vector crypto).
    assert!(is_vector((0x51 << 25) | (2 << 20) | (2 << 12) | (1 << 7) | 0x77));
}

#[test]
fn vector_widths_of_load_fp_and_store_fp_take_the_unit_and_scalar_widths_do_not() {
    // vle32.v v0, (a0); vse8.v v0, (a0)
    assert!(is_vector(0x0205_6007));
    assert!(is_vector(0x0205_0027));
    for width in [0u32, 5, 6, 7] {
        assert!(is_vector((width << 12) | (10 << 15) | 0x07), "load width {width}");
        assert!(is_vector((width << 12) | (10 << 15) | 0x27), "store width {width}");
    }
    // flh/flw/fld/flq and fsh/fsw/fsd/fsq belong to the F/D first use.
    for width in 1u32..=4 {
        assert!(!is_vector((width << 12) | (10 << 15) | 0x07), "load width {width}");
        assert!(!is_vector((width << 12) | (10 << 15) | 0x27), "store width {width}");
    }
}

#[test]
fn only_the_vector_csrs_take_the_unit() {
    for csr in VECTOR_CSRS {
        for funct3 in [1u32, 2, 3, 5, 6, 7] {
            assert!(is_vector(csr_insn(csr, funct3)), "csr {csr:#x} funct3 {funct3}");
        }
    }
    // csrr a0, vlenb, as an assembler emits it.
    assert!(is_vector(0xC220_2573));
    // fflags, frm, fcsr, cycle, time, sstatus: not vector.
    for csr in [0x001u32, 0x002, 0x003, 0xC00, 0xC01, 0x100] {
        assert!(!is_vector(csr_insn(csr, 2)), "csr {csr:#x}");
    }
    // ECALL and an HLV.B (funct3 4) whose rs2 field happens to spell 0xC22.
    assert!(!is_vector(0x0000_0073));
    assert!(!is_vector(csr_insn(0xC22, 4)));
    assert!(!is_vector(csr_insn(0xC22, 0)));
}

#[test]
fn compressed_and_other_opcodes_never_take_the_unit() {
    // c.fld, c.fsd, c.nop, and a 32-bit OP / LOAD / STORE.
    for insn in [0x2000u32, 0xA000, 0x0001, 0x00B5_0533, 0x0005_3503, 0x00A5_3023] {
        assert!(!is_vector(insn), "{insn:#x}");
    }
    // A vector opcode in the high half of a compressed parcel is still compressed.
    assert!(!is_vector(0x0057_0000 | 0x2000));
}

#[test]
fn the_area_holds_every_register_at_every_allowed_width() {
    for vlenb in [4usize, 16, 32, 64, 128, MAX_VLEN_BYTES] {
        assert!(vlenb_ok(vlenb));
        assert_eq!(area_bytes(vlenb), AREA_HEADER + 32 * vlenb);
    }
    // VLEN=512 (vlenb 64): the old fixed table stopped at 32.
    assert_eq!(area_bytes(64), 64 + 2048);
    for bad in [0usize, 3, 24, 2 * MAX_VLEN_BYTES] {
        assert!(!vlenb_ok(bad));
        assert_eq!(area_bytes(bad), 0, "vlenb {bad}");
    }
}
