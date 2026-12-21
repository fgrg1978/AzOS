// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One stub per kit symbol of the module's minor, at the end of the text. Each is an indirect jump through its word of the kit table at the end of the data.
//! An import resolves to its stub, so the relocated text depends on where the module sits and on nothing else. The host writes kit addresses into the table. The table stays data.

use azos_relobj::Isa;

pub const STUB_LEN: u64 = 16;
pub const WORD_LEN: u64 = 8;

/// Stub at `at` that jumps through the word at `word`. `None` when `word` is beyond this ISA's reach from the stub.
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

/// Stub at `at` as a direct branch to `target`. For a host whose kit addresses stay fixed for the module's life (the kernel): no table word, and no writable pointer on the path.
/// A relative branch when `target` is in reach. Otherwise the address is a literal in the text (`movabs r11`, `ldr x16, #8`). On x86_64 the far jump goes through the module's own [`RETPOLINE_R11`] when that thunk is in reach. `None` on riscv64 past `auipc` reach, and the table stub stays.
pub fn direct(isa: Isa, at: u64, target: u64, retpoline: Option<u64>) -> Option<[u8; STUB_LEN as usize]> {
    let mut b = [0u8; STUB_LEN as usize];
    match isa {
        Isa::X86_64 => {
            b.fill(0xcc);
            if let Ok(rel) = i32::try_from((target as i64).wrapping_sub(at as i64 + 5)) {
                b[0] = 0xe9;
                b[1..5].copy_from_slice(&rel.to_le_bytes());
            } else {
                // movabs r11, target; then jmp retpoline, else jmp r11.
                b[..2].copy_from_slice(&[0x49, 0xbb]);
                b[2..10].copy_from_slice(&target.to_le_bytes());
                let thunk = retpoline.filter(|_| !cfg!(feature = "far-stub-bare-canary"));
                match thunk.and_then(|r| i32::try_from((r as i64).wrapping_sub(at as i64 + 15)).ok()) {
                    Some(rel) => {
                        b[10] = 0xe9;
                        b[11..15].copy_from_slice(&rel.to_le_bytes());
                    }
                    None => b[10..13].copy_from_slice(&[0x41, 0xff, 0xe3]),
                }
            }
        }
        Isa::Aarch64 => {
            let pages = ((target & !0xfff) as i64).wrapping_sub((at & !0xfff) as i64) >> 12;
            // x16: a `bti c` landing pad takes a `br` through x16 or x17.
            let words = if (-(1 << 20)..(1 << 20)).contains(&pages) {
                let p = pages as u32;
                let adrp = 0x9000_0010 | ((p & 3) << 29) | (((p >> 2) & 0x7_ffff) << 5);
                let add = 0x9100_0210 | (((target & 0xfff) as u32) << 10);
                [adrp, add, 0xd61f_0200, 0]
            } else {
                [0x5800_0050, 0xd61f_0200, target as u32, (target >> 32) as u32]
            };
            for (i, w) in words.into_iter().enumerate() {
                b[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
        }
        Isa::Riscv64 => {
            let off = (target as i64).wrapping_sub(at as i64);
            let hi = (off + 0x800) >> 12;
            if !(-(1 << 19)..(1 << 19)).contains(&hi) {
                return None;
            }
            let lo = off - (hi << 12);
            let t3 = 28u32;
            let auipc = 0x17 | (t3 << 7) | ((hi as u32) << 12);
            let jalr = 0x67 | (t3 << 15) | (((lo as u32) & 0xfff) << 20);
            for (i, w) in [auipc, jalr, 0x0010_0073, 0x0010_0073].into_iter().enumerate() {
                b[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
        }
    }
    Some(b)
}

/// Thunk LLVM emits under `-Z retpoline`: a jump to `r11` through the retpoline sequence.
pub const RETPOLINE_R11: &[u8] = b"__llvm_retpoline_r11";

/// Whether `code` from [`direct`] is a bare indirect branch (x86_64 `jmp r11`).
pub fn branches_indirectly(isa: Isa, code: &[u8]) -> bool {
    isa == Isa::X86_64 && code.get(10..13) == Some(&[0x41, 0xff, 0xe3])
}

/// Whether the first bytes of `code` are a landing pad an indirect call may enter (`endbr64`; `bti c`, `bti jc`, `paciasp`, or `pacibsp`).
/// Ring 0 calls the entry and the class exports indirectly. IBT and BTI fault on any other first instruction. On riscv64 this is true: that kernel does not enable Zicfilp.
pub fn landing_pad(isa: Isa, code: &[u8]) -> bool {
    match isa {
        Isa::X86_64 => code.starts_with(&[0xf3, 0x0f, 0x1e, 0xfa]),
        Isa::Aarch64 => code
            .get(..4)
            .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
            .is_some_and(|w| [0xd503_245f, 0xd503_24df, 0xd503_233f, 0xd503_237f].contains(&w)),
        Isa::Riscv64 => true,
    }
}
