// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kit stubs: one per symbol of the kit's table, at the end of a module's
//! text, each an indirect jump through its word of the kit table at the end
//! of the module's data. An import resolves to its stub, so the relocated
//! text depends on where the module is placed and nothing else: the host
//! writes its kit functions' addresses into the table, which stays data.

use azos_lx_loader::Isa;

/// Bytes of one stub.
pub const STUB_LEN: u64 = 16;
/// Bytes of one kit table word.
pub const WORD_LEN: u64 = 8;

/// The stub at `at` that jumps through the word at `word`; `None` when the
/// word is out of the ISA's reach of the stub.
pub fn stub(isa: Isa, at: u64, word: u64) -> Option<[u8; STUB_LEN as usize]> {
    let mut b = [0u8; STUB_LEN as usize];
    match isa {
        Isa::X86_64 => {
            // jmp qword [rip + disp32], then int3.
            let disp = i32::try_from((word as i64).wrapping_sub(at as i64 + 6)).ok()?;
            b[..2].copy_from_slice(&[0xff, 0x25]);
            b[2..6].copy_from_slice(&disp.to_le_bytes());
            b[6..].fill(0xcc);
        }
        Isa::Aarch64 => {
            // adrp x16, word; ldr x16, [x16, #lo12]; br x16; udf.
            let pages = ((word & !0xfff) as i64).wrapping_sub((at & !0xfff) as i64) >> 12;
            if !(-(1 << 20)..(1 << 20)).contains(&pages) || word % WORD_LEN != 0 {
                return None;
            }
            let p = pages as u32;
            let adrp = 0x9000_0010 | ((p & 3) << 29) | (((p >> 2) & 0x7_ffff) << 5);
            let ldr = 0xf940_0210 | ((((word & 0xfff) / WORD_LEN) as u32) << 10);
            for (i, w) in [adrp, ldr, 0xd61f_0200, 0].into_iter().enumerate() {
                b[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
        }
        Isa::Riscv64 => {
            // auipc t3, hi; ld t3, lo(t3); jr t3; ebreak.
            let off = (word as i64).wrapping_sub(at as i64);
            let hi = (off + 0x800) >> 12;
            let lo = off - (hi << 12);
            if !(-(1 << 19)..(1 << 19)).contains(&hi) {
                return None;
            }
            let t3 = 28u32;
            let auipc = 0x17 | (t3 << 7) | ((hi as u32) << 12);
            let ld = 0x03 | (t3 << 7) | (3 << 12) | (t3 << 15) | (((lo as u32) & 0xfff) << 20);
            let jr = 0x67 | (t3 << 15);
            for (i, w) in [auipc, ld, jr, 0x0010_0073].into_iter().enumerate() {
                b[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
        }
    }
    Some(b)
}
