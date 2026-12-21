// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Microcode updates (Kconfig `X86_UCODE_LOAD`). This file picks the Intel or AMD patch for this CPU and writes it through an MSR.
//! `kernel/src/entry/x86_64/ext/ucode.rs` finds the image in the boot modules, checks the signature and records the result.
//! Parsing stays pure. Host tests live in `tests/host/x86-platform-tests` (`ucode_tests.rs`). Only the hardware half runs `wrmsr`.
//!
//! # The image
//!
//! The boot module (PVH `-initrd`, or `module_path: boot():/UCODE.BIN` on the Limine ESP; `make ucode` in mk/firmware.mk) is an `RSIG` (`azos_crypto::sig`) followed by the payload it signs:
//!
//! ```text
//! payload  0   8  magic "AZUCODE\0"
//!          8   4  version (1)
//!         12   4  sections that follow
//! section  0   4  tag: "INTL" (concatenated intel-ucode files)
//!                      "AMDC" (concatenated microcode_amd*.bin containers)
//!          4   4  body length in bytes
//!          8   8  zero
//!         16   n  body, then zero padding to a 16-byte boundary
//! ```
//!
//! The Ed25519 `RSIG` is 112 bytes. With the 16-byte headers and the padding, every body stays 16-byte aligned in a page-aligned module. Intel updates are multiples of 1 KiB, so the data sits where `IA32_BIOS_UPDT_TRIG` wants it.
//!
//! # Choosing a patch
//!
//! Linux matches the same way in `arch/x86/kernel/cpu/microcode/`.
//!
//! Intel names a CPU by CPUID.1:EAX and a platform-flag mask, `1 << IA32_PLATFORM_ID[52:50]`, in the header or in an extended-signature row. The flags are both 0, or they intersect. A match is written only after the usual checks: header and loader version 1, sizes that agree, header and data dwords summing to 0, the extended table summing to 0, and each extended row's signature + flags + checksum equal to the header's.
//!
//! An AMD equivalence table maps CPUID.1:EAX to an id. A patch applies when its `processor_rev_id` is that id, for family `0xF + processor_rev_id[15:12]`. The CPU checks the patch signature. This file checks the container layout.
//!
//! The newest patch for this CPU is the one that loads, and only when it is newer than the revision already in force. A downgrade is never written.

use crate::cpu::features::Vendor;

/// Magic at the start of the payload, after the `RSIG`.
pub const MAGIC: [u8; 8] = *b"AZUCODE\0";
/// Payload version this parser accepts.
pub const VERSION: u32 = 1;
/// Size of the payload header.
pub const HEADER_LEN: usize = 16;
/// Section header size. Bodies are padded out to a multiple of this.
pub const SECTION_LEN: usize = 16;
/// Tag for a section of concatenated Intel updates.
pub const TAG_INTEL: [u8; 4] = *b"INTL";
/// Tag for a section of concatenated AMD containers.
pub const TAG_AMD: [u8; 4] = *b"AMDC";

/// Vendor, signature, platform flag and running revision. Enough to match a patch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuSig {
    pub vendor: Vendor,
    /// CPUID.1:EAX.
    pub sig: u32,
    /// Intel platform flag: `1 << IA32_PLATFORM_ID[52:50]`. Zero on AMD, and on Intel before family 6 model 5, which has no such MSR.
    pub pf: u32,
    /// Revision in force. Intel reads `IA32_BIOS_SIGN_ID[63:32]`. AMD reads `MSR_AMD64_PATCH_LEVEL[31:0]`.
    pub rev: u32,
}

/// One patch in the payload that names this CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Patch {
    /// Byte offset from the start of the payload. Intel: the 48-byte update header. AMD: the patch header after the section header.
    pub off: usize,
    /// Length in bytes.
    pub len: usize,
    /// Revision the patch installs.
    pub rev: u32,
}

/// What the payload can do for this CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    /// Newest patch that is also newer than the revision in force.
    Load(Patch),
    /// This CPU has patches, but none newer than the revision in force. `newest` is the highest of them.
    Current { newest: u32 },
    /// No patch names this CPU.
    None,
}

/// Why a payload was refused. Any of these rejects the whole image. It was signed, so a bad section is a broken build, not a patch to skip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Payload header or a section header. Magic, version, a length past the end, an unknown tag, or a reserved word that was not zero.
    Section,
    /// An Intel update header failed its version or size check.
    IntelHeader,
    /// An Intel update's header and data do not sum to zero.
    IntelChecksum,
    /// Extended signature table: size, count, checksum, or a row that does not balance against the header.
    IntelExtTable,
    /// AMD container magic, or the equivalence table's type or size.
    AmdContainer,
    /// An AMD patch section is shorter than a header, or runs past the container.
    AmdPatch,
}

impl Error {
    pub const fn label(self) -> &'static str {
        match self {
            Error::Section => "the image's header or a section header is malformed",
            Error::IntelHeader => "an Intel update's header is malformed",
            Error::IntelChecksum => "an Intel update's checksum does not hold",
            Error::IntelExtTable => "an Intel update's extended signature table does not hold",
            Error::AmdContainer => "an AMD container's header or equivalence table is malformed",
            Error::AmdPatch => "an AMD patch section is malformed",
        }
    }
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off.checked_add(4)?)?.try_into().ok()?))
}

fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off.checked_add(2)?)?.try_into().ok()?))
}

/// Call `f(tag, offset, body)` for every section. Offsets are from the start of `payload`.
/// Headers are checked, and a bad image is refused, before `f` runs.
pub fn for_each_section(payload: &[u8], mut f: impl FnMut([u8; 4], usize, &[u8]) -> Result<(), Error>) -> Result<(), Error> {
    if payload.len() < HEADER_LEN || payload[..8] != MAGIC || u32_at(payload, 8) != Some(VERSION) {
        return Err(Error::Section);
    }
    let count = u32_at(payload, 12).ok_or(Error::Section)?;
    // Structure first. A truncated image is refused before any section is trusted.
    let walk = |f: &mut dyn FnMut([u8; 4], usize, &[u8]) -> Result<(), Error>| -> Result<(), Error> {
        let mut off = HEADER_LEN;
        for _ in 0..count {
            let h = payload.get(off..off + SECTION_LEN).ok_or(Error::Section)?;
            let tag: [u8; 4] = h[..4].try_into().map_err(|_| Error::Section)?;
            let len = u32_at(h, 4).ok_or(Error::Section)? as usize;
            if (tag != TAG_INTEL && tag != TAG_AMD) || h[8..].iter().any(|&b| b != 0) {
                return Err(Error::Section);
            }
            let body = off + SECTION_LEN;
            let end = body.checked_add(len).ok_or(Error::Section)?;
            let next = end.checked_next_multiple_of(SECTION_LEN).ok_or(Error::Section)?;
            if next > payload.len() {
                return Err(Error::Section);
            }
            f(tag, body, &payload[body..end])?;
            off = next;
        }
        if off == payload.len() { Ok(()) } else { Err(Error::Section) }
    };
    walk(&mut |_, _, _| Ok(()))?;
    walk(&mut f)
}

/// Patch for `cpu` in `payload` (the bytes after the `RSIG`). Only that vendor's sections are parsed. Hygon takes AMD's.
pub fn select(payload: &[u8], cpu: &CpuSig) -> Result<Choice, Error> {
    let want = match cpu.vendor {
        Vendor::Intel => TAG_INTEL,
        Vendor::Amd | Vendor::Hygon => TAG_AMD,
        Vendor::Unknown => return for_each_section(payload, |_, _, _| Ok(())).map(|()| Choice::None),
    };
    // Newest patch for this CPU, whether or not it is newer than the revision in force.
    let mut best: Option<Patch> = None;
    let mut keep = |p: Patch| {
        if best.is_none_or(|b| p.rev > b.rev) {
            best = Some(p);
        }
    };
    for_each_section(payload, |tag, base, body| {
        if tag != want {
            return Ok(());
        }
        if tag == TAG_INTEL {
            intel::scan(body, cpu.sig, cpu.pf, |off, len, rev| keep(Patch { off: base + off, len, rev }))
        } else {
            amd::scan(body, cpu.sig, |off, len, rev| keep(Patch { off: base + off, len, rev }))
        }
    })?;
    Ok(match best {
        Some(p) if p.rev > cpu.rev => Choice::Load(p),
        Some(p) => Choice::Current { newest: p.rev },
        None => Choice::None,
    })
}

/// Display family from CPUID.1:EAX. The extended family is added when the base family is 0xF.
pub const fn family(sig: u32) -> u32 {
    let base = (sig >> 8) & 0xF;
    if base == 0xF { base + ((sig >> 20) & 0xFF) } else { base }
}

/// Display model from CPUID.1:EAX. Family 6 and 0xF fold in the extended model.
pub const fn model(sig: u32) -> u32 {
    let base = (sig >> 4) & 0xF;
    let f = (sig >> 8) & 0xF;
    if f == 0x6 || f == 0xF { base | ((sig >> 16) & 0xF) << 4 } else { base }
}

/// Platform flag from `IA32_PLATFORM_ID` (MSR 0x17). Bits 52:50 pick one bit of the mask.
/// A part before family 6 model 5 has no such MSR, so the flag is 0. Same rule as Linux `intel_collect_cpu_info`.
pub const fn intel_platform_flag(sig: u32, platform_id: u64) -> u32 {
    if model(sig) >= 5 || family(sig) > 6 { 1 << ((platform_id >> 50) & 7) } else { 0 }
}

/// Whether this CPU's (`sig`, `pf`) names the update's (`sig2`, `pf2`).
/// Platform flags match when both are 0, or when they share a bit.
pub const fn intel_sig_matches(sig: u32, pf: u32, sig2: u32, pf2: u32) -> bool {
    sig == sig2 && ((pf == 0 && pf2 == 0) || pf & pf2 != 0)
}

/// Intel update layout. SDM Vol. 3A §10.11, and Linux `microcode_intel.h`.
pub mod intel {
    use super::{u32_at, Error};

    /// Fixed prefix of every Intel update.
    pub const HEADER: usize = 48;
    /// Sizes used when the header leaves data size and total size at 0, the oldest format.
    const DEFAULT_DATA: usize = 2000;
    const DEFAULT_TOTAL: usize = 2048;
    /// Extended-signature header, and one row, in bytes.
    const EXT_HEADER: usize = 20;
    const EXT_ROW: usize = 12;

    /// Header fields the loader reads.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Header {
        pub rev: u32,
        pub sig: u32,
        pub cksum: u32,
        pub pf: u32,
        pub data_size: usize,
        pub total_size: usize,
    }

    /// Header at the front of `b`. A size of 0 means the old defaults. The result has to fit in `b`.
    pub fn header(b: &[u8]) -> Result<Header, Error> {
        let w = |off| u32_at(b, off).ok_or(Error::IntelHeader);
        let (hdrver, rev, sig, cksum, ldrver, pf) = (w(0)?, w(4)?, w(12)?, w(16)?, w(20)?, w(24)?);
        let (data, total) = match w(28)? as usize {
            0 => (DEFAULT_DATA, DEFAULT_TOTAL),
            d => (d, w(32)? as usize),
        };
        if hdrver != 1 || ldrver != 1 || data % 4 != 0 || total % 4 != 0
            || data.checked_add(HEADER).is_none_or(|n| n > total) || total > b.len()
        {
            return Err(Error::IntelHeader);
        }
        Ok(Header { rev, sig, cksum, pf, data_size: data, total_size: total })
    }

    /// Extended signature table of update `u`, or empty when there is none. The layout is checked.
    fn ext_table<'a>(u: &'a [u8], h: &Header) -> Result<&'a [u8], Error> {
        let t = &u[HEADER + h.data_size..h.total_size];
        if t.is_empty() {
            return Ok(t);
        }
        let count = u32_at(t, 0).ok_or(Error::IntelExtTable)? as usize;
        if t.len() < EXT_HEADER || (t.len() - EXT_HEADER) % EXT_ROW != 0
            || count.checked_mul(EXT_ROW).and_then(|n| n.checked_add(EXT_HEADER)) != Some(t.len())
        {
            return Err(Error::IntelExtTable);
        }
        Ok(t)
    }

    /// Rows of a table from [`ext_table`], as `(sig, pf, cksum)`.
    fn ext_rows(t: &[u8]) -> impl Iterator<Item = (u32, u32, u32)> + '_ {
        let rows = if t.is_empty() { &t[..0] } else { &t[EXT_HEADER..] };
        rows.chunks_exact(EXT_ROW).map(|r| {
            let w = |o: usize| u32::from_le_bytes([r[o], r[o + 1], r[o + 2], r[o + 3]]);
            (w(0), w(4), w(8))
        })
    }

    /// Whether update `u` names (`sig`, `pf`), in the header or in the extended table.
    pub fn matches(u: &[u8], h: &Header, sig: u32, pf: u32) -> Result<bool, Error> {
        if super::intel_sig_matches(sig, pf, h.sig, h.pf) {
            return Ok(true);
        }
        Ok(ext_rows(ext_table(u, h)?).any(|(s, p, _)| super::intel_sig_matches(sig, pf, s, p)))
    }

    /// Sum of the dwords in `b`. The length is a multiple of 4.
    fn sum(b: &[u8]) -> u32 {
        b.chunks_exact(4).fold(0u32, |a, w| a.wrapping_add(u32::from_le_bytes([w[0], w[1], w[2], w[3]])))
    }

    /// Checks before a write. Header and data dwords sum to 0. The extended table sums to 0, and each row's `sig + pf + cksum` equals the header's.
    pub fn check(u: &[u8], h: &Header) -> Result<(), Error> {
        // Canary (`x86-ucode-canary`): the checksum is not computed, so an
        // update with a corrupted byte passes; `a_corrupted_update_is_refused`
        // must fail.
        if !cfg!(feature = "x86-ucode-canary") && sum(&u[..HEADER + h.data_size]) != 0 {
            return Err(Error::IntelChecksum);
        }
        let t = ext_table(u, h)?;
        if t.is_empty() {
            return Ok(());
        }
        if sum(t) != 0 {
            return Err(Error::IntelExtTable);
        }
        let own = h.sig.wrapping_add(h.pf).wrapping_add(h.cksum);
        if ext_rows(t).any(|(s, p, c)| s.wrapping_add(p).wrapping_add(c) != own) {
            return Err(Error::IntelExtTable);
        }
        Ok(())
    }

    /// Call `f(offset, total_size, rev)` for each update in `body` that names this CPU and passes [`check`].
    /// A header that does not parse fails the whole body.
    pub fn scan(body: &[u8], sig: u32, pf: u32, mut f: impl FnMut(usize, usize, u32)) -> Result<(), Error> {
        let mut off = 0;
        while off < body.len() {
            let u = &body[off..];
            let h = header(u)?;
            let u = &u[..h.total_size];
            if matches(u, &h, sig, pf)? {
                check(u, &h)?;
                f(off, h.total_size, h.rev);
            }
            off += h.total_size;
        }
        Ok(())
    }
}

/// AMD container layout (`microcode_amd*.bin`). Linux reads the same files in `arch/x86/kernel/cpu/microcode/amd.c`.
pub mod amd {
    use super::{u16_at, u32_at, Error};

    /// First dword of a container.
    pub const MAGIC: u32 = 0x0041_4d44;
    /// Container header: magic, equivalence-table type, size of that table.
    const CONTAINER_HEADER: usize = 12;
    const EQUIV_TABLE_TYPE: u32 = 0;
    /// A patch section starts with type 1 and a size, then the patch itself.
    const PATCH_TYPE: u32 = 1;
    const SECTION_HEADER: usize = 8;
    /// One equivalence row: installed CPU (CPUID.1:EAX), errata mask, errata compare, equivalence id, reserved half.
    const EQUIV_ROW: usize = 16;
    /// AMD patch header (`microcode_header_amd`). `patch_id` is at byte 4, `processor_rev_id` at byte 24.
    pub const PATCH_HEADER: usize = 64;

    /// Equivalence id for CPUID.1:EAX `sig` in table `t` (rows only).
    /// The table ends at its length, or at a row whose installed CPU is 0.
    pub fn equiv_id(t: &[u8], sig: u32) -> Option<u16> {
        t.chunks_exact(EQUIV_ROW)
            .map(|r| (u32::from_le_bytes([r[0], r[1], r[2], r[3]]), u16::from_le_bytes([r[12], r[13]])))
            .take_while(|&(cpu, _)| cpu != 0)
            .find(|&(cpu, _)| cpu == sig)
            .map(|(_, id)| id)
    }

    /// Family the patch claims: `0xF + processor_rev_id[15:12]`.
    pub const fn patch_family(rev_id: u16) -> u32 {
        0xF + (rev_id as u32 >> 12)
    }

    /// Call `f(offset, len, patch_id)` for each patch in `body` (containers packed back to back) that belongs to CPUID.1:EAX `sig`.
    /// The patch's `processor_rev_id` has to be the CPU's equivalence id, and the family has to match.
    /// A container with no row for the CPU is still walked, so the next container can be found.
    pub fn scan(body: &[u8], sig: u32, mut f: impl FnMut(usize, usize, u32)) -> Result<(), Error> {
        let family = super::family(sig);
        let mut off = 0;
        while off < body.len() {
            let c = &body[off..];
            if u32_at(c, 0) != Some(MAGIC) || u32_at(c, 4) != Some(EQUIV_TABLE_TYPE) {
                return Err(Error::AmdContainer);
            }
            let eq_len = u32_at(c, 8).ok_or(Error::AmdContainer)? as usize;
            let eq_end = CONTAINER_HEADER.checked_add(eq_len).ok_or(Error::AmdContainer)?;
            if eq_len < EQUIV_ROW || eq_end > c.len() {
                return Err(Error::AmdContainer);
            }
            let id = equiv_id(&c[CONTAINER_HEADER..eq_end], sig);
            let mut p = eq_end;
            while p < c.len() && u32_at(c, p) == Some(PATCH_TYPE) {
                let len = u32_at(c, p + 4).ok_or(Error::AmdPatch)? as usize;
                let start = p + SECTION_HEADER;
                let end = start.checked_add(len).ok_or(Error::AmdPatch)?;
                if len < PATCH_HEADER || end > c.len() {
                    return Err(Error::AmdPatch);
                }
                let rev_id = u16_at(c, start + 24).ok_or(Error::AmdPatch)?;
                if id == Some(rev_id) && patch_family(rev_id) == family {
                    f(off + start, len, u32_at(c, start + 4).ok_or(Error::AmdPatch)?);
                }
                p = end;
            }
            // What follows is the next container, or the end. The loop head checks the magic.
            off += p;
        }
        Ok(())
    }
}

/// Intel platform-id MSR. Bits 52:50 feed [`intel_platform_flag`].
pub const MSR_IA32_PLATFORM_ID: u32 = 0x17;
/// Intel trigger MSR. Write the linear address of the update data, not the header.
pub const MSR_IA32_BIOS_UPDT_TRIG: u32 = 0x79;
/// Revision in force. Intel calls this `IA32_BIOS_SIGN_ID`. AMD calls it `MSR_AMD64_PATCH_LEVEL`.
pub const MSR_UCODE_REV: u32 = 0x8B;
/// AMD loader MSR. Write the linear address of the patch.
pub const MSR_AMD64_PATCH_LOADER: u32 = 0xC001_0020;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod hw {
    use super::*;
    use crate::cpu::features::{decode_ident, read_cpuid};
    use crate::cpu::{rdmsr, wrmsr};

    /// CPUID.1:ECX[31]. A hypervisor owns the microcode, so this path does not touch an MSR. Linux skips the load in a guest too.
    pub fn hypervisor() -> bool {
        read_cpuid().l1_ecx & (1 << 31) != 0
    }

    /// Revision currently loaded. On Intel, write 0 to `IA32_BIOS_SIGN_ID`, run CPUID.1, then read the high half.
    pub fn revision(vendor: Vendor) -> u32 {
        match vendor {
            Vendor::Intel => {
                wrmsr(MSR_UCODE_REV, 0);
                let _ = core::arch::x86_64::__cpuid(1);
                (rdmsr(MSR_UCODE_REV) >> 32) as u32
            }
            Vendor::Amd | Vendor::Hygon => rdmsr(MSR_UCODE_REV) as u32,
            Vendor::Unknown => 0,
        }
    }

    /// This CPU: vendor and signature from CPUID, platform flag and revision from MSRs.
    /// Both MSRs exist on every part this loader knows. An unknown vendor reads neither.
    pub fn this_cpu() -> CpuSig {
        let r = read_cpuid();
        let vendor = decode_ident(&r).vendor;
        // `intel_platform_flag(sig, 0)` is non-zero only on parts that have the MSR. Read it only then.
        let pf = match vendor {
            Vendor::Intel if intel_platform_flag(r.l1_eax, 0) != 0 => intel_platform_flag(r.l1_eax, rdmsr(MSR_IA32_PLATFORM_ID)),
            _ => 0,
        };
        CpuSig { vendor, sig: r.l1_eax, pf, rev: revision(vendor) }
    }

    /// Load the patch at linear address `va` (`len` bytes, what [`select`] chose) and return the revision read back.
    /// When the CPU accepts the patch, that revision is the patch's own.
    ///
    /// # Safety
    /// `va` is mapped and holds the whole patch; this CPU's interrupts are
    /// off, and its sibling threads are not loading at the same time.
    pub unsafe fn write(vendor: Vendor, va: usize, len: usize) -> u32 {
        match vendor {
            Vendor::Intel => {
                // wbinvd first, as Linux does, for state the update rewrites. The MSR takes the data address, past the 48-byte header.
                // SAFETY: CPL0; wbinvd only costs time.
                unsafe { core::arch::asm!("wbinvd", options(nostack, preserves_flags)) };
                wrmsr(MSR_IA32_BIOS_UPDT_TRIG, (va + intel::HEADER) as u64);
            }
            Vendor::Amd | Vendor::Hygon => {
                wrmsr(MSR_AMD64_PATCH_LOADER, va as u64);
                // Family 17h (Zen 1 and 2) can keep a stale translation of the patch buffer. Drop it after the load.
                if family(read_cpuid().l1_eax) == 0x17 {
                    // SAFETY: CPL0; invlpg drops one translation.
                    unsafe { core::arch::asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags)) };
                    let last = va + len.max(1) - 1;
                    if last >> 12 != va >> 12 {
                        // SAFETY: as above.
                        unsafe { core::arch::asm!("invlpg [{}]", in(reg) last, options(nostack, preserves_flags)) };
                    }
                }
            }
            Vendor::Unknown => return 0,
        }
        revision(vendor)
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use hw::{hypervisor, revision, this_cpu, write};
