// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One instruction in `.azos_keys`: a branch into the class mask test, or the ISA nop.
//! Both encodings are valid. The target checks the mask again, so a kernel that never patches still traces.

/// A `.azos_keys` entry, matching the `asm!` in `azos_trace`: 24 bytes, 8-aligned.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeySite {
    pub site: u64,
    pub target: u64,
    pub key: u32,
    pub kind: u32,
}

/// riscv64: `jal zero, target` / `addi zero, zero, 0`.
pub const KIND_RV_JAL: u32 = 1;
/// aarch64: `b target` / `nop`.
pub const KIND_A64_B: u32 = 2;
/// x86_64: `jmp rel32`, or the five-byte nop [`X86_NOP5`], written by the `int3` sequence (`azos_mm::text_poke::write_bp5`).
/// The architecture names no instruction another CPU may fetch while those bytes change.
pub const KIND_X86_JMP: u32 = 7;

/// Boot-once PAN (`A64_PAN=probe`, not a trace key). This site is `msr PAN, #0`; [`KIND_A64_PAN_SET`] is `msr PAN, #1`. Linked as `b target`, correct before any patch.
/// Patched once, on the boot CPU before secondaries: the `msr` when FEAT_PAN is present, a nop otherwise. MSR is not on the ARM ARM list of instructions another PE may run while the word changes (B2.2.5). B and NOP are. [`KEY_A64_PAN`] is >= 32, and the trace patcher only rewrites keys below 32.
pub const KIND_A64_PAN_CLR: u32 = 3;
pub const KIND_A64_PAN_SET: u32 = 4;
pub const KEY_A64_PAN: u32 = 64;
/// aarch64 `msr PAN, #0`. MSR immediate: op1 0, CRn 4, CRm #imm, op2 4.
pub const A64_MSR_PAN_0: u32 = 0xd500_409f;
pub const A64_MSR_PAN_1: u32 = 0xd500_419f;

/// Boot-once alternative, not a trace key. Linked as the safe form: a branch to the LR/SC or LL/SC fallback ([`KEY_SPIN_CAS`]), or a nop ([`KEY_SPIN_WAIT`], [`KEY_SPIN_RELAX`]).
/// Bits 0..32 of `target` are the replacement (`amocas.w.aq a1, a0, (s0)`, `casa`, `wrs.nto`, `pause`); bits 32..64 are the linked word, or 0 when that word is a branch. Patched once on the boot CPU, before any secondary, and only if the probe found the extension.
pub const KIND_RV_ALT: u32 = 5;
/// aarch64 form of [`KIND_RV_ALT`]. The linked branch is `b`.
pub const KIND_A64_ALT: u32 = 6;
/// Atomic sites: Zacas `amocas` on riscv64, LSE `cas*` and `swp*` on aarch64.
pub const KEY_SPIN_CAS: u32 = 65;
/// Wait-hint sites (Zawrs `wrs.nto`).
pub const KEY_SPIN_WAIT: u32 = 66;
/// Relax sites (Zihintpause `pause`).
pub const KEY_SPIN_RELAX: u32 = 67;

/// riscv64 `nop` (`addi x0, x0, 0`), the 4-byte encoding. Never `c.nop`.
pub const RV_NOP: u32 = 0x0000_0013;
pub const A64_NOP: u32 = 0xd503_201f;
/// x86_64 `nopl 0x0(%rax,%rax,1)`, Linux's `BYTES_NOP5`. A CPU is never mid-instruction here when the bytes become a `jmp`.
pub const X86_NOP5: [u8; 5] = [0x0f, 0x1f, 0x44, 0x00, 0x00];

const RV_JAL_OPCODE: u32 = 0x6f;
const A64_B_OPCODE: u32 = 0x1400_0000;

/// `jal x0, to` at `from`. The offset is signed, even, and inside ±1 MiB.
pub fn rv_jal(from: u64, to: u64) -> Option<u32> {
    let off = to.wrapping_sub(from) as i64;
    if off & 1 != 0 || !(-(1 << 20)..(1 << 20)).contains(&off) {
        return None;
    }
    let o = off as u32;
    Some(((o >> 20) & 1) << 31 | ((o >> 1) & 0x3ff) << 21 | ((o >> 11) & 1) << 20 | ((o >> 12) & 0xff) << 12 | RV_JAL_OPCODE)
}

pub fn rv_jal_offset(w: u32) -> Option<i64> {
    if w & 0xfff != RV_JAL_OPCODE {
        return None; // not JAL, or rd != x0
    }
    let imm = ((w >> 31) & 1) << 20 | ((w >> 21) & 0x3ff) << 1 | ((w >> 20) & 1) << 11 | ((w >> 12) & 0xff) << 12;
    Some(((imm << 11) as i32 >> 11) as i64)
}

/// `b to` at `from`. The offset is signed, a multiple of 4, and inside ±128 MiB.
pub fn a64_b(from: u64, to: u64) -> Option<u32> {
    let off = to.wrapping_sub(from) as i64;
    if off & 3 != 0 || !(-(1 << 27)..(1 << 27)).contains(&off) {
        return None;
    }
    Some(A64_B_OPCODE | ((off >> 2) as u32 & 0x03ff_ffff))
}

pub fn a64_b_offset(w: u32) -> Option<i64> {
    if w & 0xfc00_0000 != A64_B_OPCODE {
        return None;
    }
    Some((((w & 0x03ff_ffff) << 6) as i32 >> 4) as i64)
}

/// `jmp rel32` at `from`. The displacement is measured from the end of the five bytes and has to fit in a signed 32-bit field.
pub fn x86_jmp(from: u64, to: u64) -> Option<[u8; 5]> {
    let rel = to.wrapping_sub(from.wrapping_add(5)) as i64;
    let rel = i32::try_from(rel).ok()?;
    let mut b = [0xe9, 0, 0, 0, 0];
    b[1..].copy_from_slice(&rel.to_le_bytes());
    Some(b)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SiteError {
    /// Not 4-byte aligned. A compressed riscv64 site, or a corrupt entry.
    Misaligned,
    Kind,
    Range,
    /// Neither this site's nop nor its branch.
    Unexpected,
}

impl KeySite {
    pub fn word(&self, on: bool) -> Result<u32, SiteError> {
        if self.site & 3 != 0 {
            return Err(SiteError::Misaligned);
        }
        match (self.kind, on) {
            (KIND_RV_JAL, false) => Ok(RV_NOP),
            (KIND_RV_JAL, true) => rv_jal(self.site, self.target).ok_or(SiteError::Range),
            (KIND_A64_B, false) => Ok(A64_NOP),
            (KIND_A64_B, true) => a64_b(self.site, self.target).ok_or(SiteError::Range),
            _ => Err(SiteError::Kind),
        }
    }

    /// `Ok(true)` means the branch, `Ok(false)` the nop. Any other word was not written by this patcher.
    pub fn state(&self, word: u32) -> Result<bool, SiteError> {
        let on = self.word(true)?;
        let off = self.word(false)?;
        if word == on {
            Ok(true)
        } else if word == off {
            Ok(false)
        } else {
            Err(SiteError::Unexpected)
        }
    }

    /// Five bytes: the `jmp` when `on`, otherwise [`X86_NOP5`]. The site may sit at any address. The `int3` sequence never needs one atomic store.
    pub fn x86_bytes(&self, on: bool) -> Result<[u8; 5], SiteError> {
        match (self.kind, on) {
            (KIND_X86_JMP, false) => Ok(X86_NOP5),
            (KIND_X86_JMP, true) => x86_jmp(self.site, self.target).ok_or(SiteError::Range),
            _ => Err(SiteError::Kind),
        }
    }

    pub fn x86_state(&self, bytes: &[u8; 5]) -> Result<bool, SiteError> {
        if *bytes == self.x86_bytes(true)? {
            Ok(true)
        } else if *bytes == self.x86_bytes(false)? {
            Ok(false)
        } else {
            Err(SiteError::Unexpected)
        }
    }

    pub fn pan_word(&self, present: bool) -> Result<u32, SiteError> {
        if self.site & 3 != 0 {
            return Err(SiteError::Misaligned);
        }
        match (self.kind, present) {
            (KIND_A64_PAN_CLR, true) => Ok(A64_MSR_PAN_0),
            (KIND_A64_PAN_SET, true) => Ok(A64_MSR_PAN_1),
            (KIND_A64_PAN_CLR | KIND_A64_PAN_SET, false) => Ok(A64_NOP),
            _ => Err(SiteError::Kind),
        }
    }

    /// Linked `b` into the slow path. The boot patch overwrites this word and nothing else.
    pub fn pan_linked(&self) -> Result<u32, SiteError> {
        match self.kind {
            KIND_A64_PAN_CLR | KIND_A64_PAN_SET => a64_b(self.site, self.target).ok_or(SiteError::Range),
            _ => Err(SiteError::Kind),
        }
    }
}

impl KeySite {
    /// Replacement word. A riscv64 site may sit at 2 mod 4; it is written in halves before any other hart runs. aarch64 sites are 4-aligned.
    pub fn alt_word(&self) -> Result<u32, SiteError> {
        match self.kind {
            KIND_RV_ALT if self.site & 1 != 0 => Err(SiteError::Misaligned),
            KIND_A64_ALT if self.site & 3 != 0 => Err(SiteError::Misaligned),
            KIND_RV_ALT | KIND_A64_ALT => Ok(self.target as u32),
            _ => Err(SiteError::Kind),
        }
    }

    /// True when `word` is still the linked form: the recorded word, or a branch (`jal zero`, `b`, or `bl`) if that word was stored as 0. The boot patch overwrites only that word.
    pub fn alt_is_linked(&self, word: u32) -> Result<bool, SiteError> {
        self.alt_word()?;
        let linked = (self.target >> 32) as u32;
        Ok(match (self.kind, linked) {
            (KIND_RV_ALT, 0) => rv_jal_offset(word).is_some(),
            // `b`, or `bl` to a shared fallback (bit 31 set).
            (KIND_A64_ALT, 0) => a64_b_offset(word & 0x7fff_ffff).is_some(),
            (_, l) => word == l,
        })
    }
}

pub fn parse(bytes: &[u8]) -> Option<impl Iterator<Item = KeySite> + '_> {
    const N: usize = core::mem::size_of::<KeySite>();
    if bytes.len() % N != 0 {
        return None;
    }
    Some(bytes.chunks_exact(N).map(|c| {
        let u64_at = |o: usize| u64::from_le_bytes(c[o..o + 8].try_into().unwrap());
        let u32_at = |o: usize| u32::from_le_bytes(c[o..o + 4].try_into().unwrap());
        KeySite { site: u64_at(0), target: u64_at(8), key: u32_at(16), kind: u32_at(20) }
    }))
}

const _: () = assert!(core::mem::size_of::<KeySite>() == 24);
