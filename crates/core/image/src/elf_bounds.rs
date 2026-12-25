// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Bounds checks for the `PT_LOAD` headers of a ring-3 ELF.
//!
//! Split out of `process.rs` for one reason: that file cannot be built for the host
//! (PTE flags, the physical allocator, inline assembly). These rejections
//! fire only on a malformed or hostile image, which a QEMU boot of a good
//! binary never hits, so "it boots" says nothing about them. The module
//! depends only on `azos_abi`'s version rule, which is why
//! `tests/host/sched-wake-tests` and the fuzz target can build it and poke
//! the edges.
//!
//! The loader calls this. It does not keep a second copy. [`SegLimits`]
//! carries `vmm::USER_GUARD_LIMIT`, `process::USER_LOW_MAX`, and
//! `mmu::PAGE_SIZE` from their own definitions.
//!
//! `panic = "abort"` and `overflow-checks = true`: a wrapping add reboots
//! the board. `exec` is reachable from ring 3 with attacker-chosen
//! `p_vaddr`, `p_memsz`, and `p_offset`. Additions here are `checked_` or
//! `saturating_`. A bad image returns `Reject` and must not reset the board.

use azos_abi::version::{Version, VersionError};

/// Address limits the loader enforces. Passed in so this module owns none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegLimits {
    /// `vmm::USER_GUARD_LIMIT`: lowest VA a real user image uses.
    pub guard_limit: usize,
    /// `process::USER_LOW_MAX`: ceiling for the image and the `brk` heap.
    pub low_max: usize,
    /// `mmu::PAGE_SIZE`. A power of two.
    pub page_size: usize,
}

/// Pages an accepted segment occupies, plus its unaligned end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegRange {
    /// First page to map (`p_vaddr`, rounded down).
    pub va_start: usize,
    /// One past the last page to map (`p_vaddr + p_memsz`, rounded up).
    pub va_end: usize,
    /// `p_vaddr + p_memsz`, unaligned. The next segment starts at or after this.
    pub seg_end: usize,
}

/// Why a `PT_LOAD` was refused. One variant per bound, so a test can name
/// the check that fired. Refused for the wrong reason means the bound
/// under test never ran.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegReject {
    /// `p_vaddr` is below `guard_limit` (the null-guard region).
    NullGuard,
    /// `p_vaddr` is at or above `low_max` (kernel MMIO, stack, or vDSO).
    StartAboveLowMax,
    /// `p_vaddr + p_memsz` overflows `usize`, or lands past `low_max`.
    EndOutOfRange,
    /// `p_filesz > p_memsz`. The ELF spec leaves this case unspecified.
    FileSizeOverMemSize,
    /// `p_offset + p_filesz` overflows, or runs past the end of the blob.
    FileRangeOutOfBlob,
    /// Starts below the previous segment's end.
    Descending,
    /// `p_align` is below the kernel's page: linked for a smaller granule.
    UnderAligned,
    /// Shares the previous segment's last page, with different [`seg_perms`].
    /// One page-table entry cannot hold both. Their union would make
    /// read-only data executable or writable.
    SharedPageMixedPerms,
    /// An executable file range covers a byte of the ELF header or the
    /// program header table ([`check_exec_headers`]).
    ExecMapsHeaders,
    /// A position-independent foreign image whose whole span, at the fixed
    /// load base, does not fit between the null guard and the lowest address
    /// something else owns ([`DynPlacement`]), or whose headers cannot be summed.
    Span,
}

/// `PF_X` and `PF_W` in a program header's `p_flags`.
pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;

/// Permissions the loader gives a `PT_LOAD`, from `p_flags`. Writable is
/// never executable (`RWX` maps read-write). Read-only is never executable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegPerms {
    ReadOnly,
    ReadExec,
    ReadWrite,
}

/// [`SegPerms`] for a header's `p_flags`.
pub fn seg_perms(p_flags: u32) -> SegPerms {
    if p_flags & PF_W != 0 {
        SegPerms::ReadWrite
    } else if p_flags & PF_X != 0 {
        SegPerms::ReadExec
    } else {
        SegPerms::ReadOnly
    }
}

/// Was a segment laid out for pages of `page_size` or larger? An image linked
/// for a smaller page is refused even where its segments happen not to share
/// one: whether it loads must not depend on the sizes of its sections.
pub fn check_align(p_align: u64, page_size: usize) -> Result<(), SegReject> {
    if p_align < page_size as u64 && !cfg!(feature = "elf-under-aligned-canary") {
        return Err(SegReject::UnderAligned);
    }
    Ok(())
}

/// May a segment mapped `perms` at `p_vaddr` follow one mapped `prev` that
/// ended, unaligned, at `prev_seg_end`?
///
/// A page takes the permissions of the one segment it belongs to. A page
/// both segments touch would need two permission sets in one page-table
/// entry. Mapping that page with their union made `.rodata` on the last
/// `.text` page executable. A shared page is allowed only when both
/// segments map the same way. Linkers put a different permission on its
/// own page (lld with no script, and GNU ld), so a well-formed image still
/// loads. Segments arrive in ascending order ([`check_pt_load`]), so only
/// the previous one can share this segment's first page.
///
/// `prev` is `None` on the first loaded segment.
pub fn check_page_sharing(
    prev_seg_end: usize,
    prev: Option<SegPerms>,
    p_vaddr: usize,
    perms: SegPerms,
    page_size: usize,
) -> Result<(), SegReject> {
    let Some(prev) = prev else { return Ok(()) };
    if cfg!(feature = "elf-mixed-page-canary") || prev == perms || prev_seg_end == 0 {
        return Ok(());
    }
    let mask = !(page_size - 1);
    if (prev_seg_end - 1) & mask == p_vaddr & mask {
        return Err(SegReject::SharedPageMixedPerms);
    }
    Ok(())
}

/// May a segment with `p_flags` and file range
/// `p_offset..p_offset+p_filesz` be mapped, when the ELF and program
/// headers end at `headers_end` in the file?
///
/// [`seg_perms`] `ReadExec` whose file range covers the headers is refused.
/// Headers are not code. A text segment that includes them was built by
/// folding every read-only byte into the RX segment, `.rodata` included
/// (lld `--no-rosegment`, GNU ld without `-z separate-code`), so that data
/// would be executable. A streamed exec never sees section headers, so
/// the program headers are the only signature available. A script that
/// keeps the headers out but still puts `.rodata` in the text segment is
/// caught by `tools/lint/elf_page_perms.py`. lld's default
/// (every native image) and GNU ld `-z separate-code` leave the headers in
/// a read-only segment, or in none. Kconfig `ELF_REFUSE_EXEC_HEADERS`
/// chooses whether the loader asks.
pub fn check_exec_headers(
    p_flags: u32,
    p_offset: usize,
    p_filesz: usize,
    headers_end: usize,
) -> Result<(), SegReject> {
    if seg_perms(p_flags) == SegPerms::ReadExec && p_filesz != 0 && p_offset < headers_end {
        return Err(SegReject::ExecMapsHeaders);
    }
    Ok(())
}

/// `p_type` of a `PT_NOTE` segment.
pub const PT_NOTE: u32 = 4;

/// `p_type` of `PT_GNU_STACK`. `p_memsz` is the stack the image asks for.
/// lld writes `-z stack-size` there (a native image's `build.rs`, for
/// example `userspace/services/toolbox/build.rs`). No such header, or
/// `p_memsz == 0`, means the default. A Linux image may carry a toolchain
/// default (zig writes 16 MiB into every binary); see [`foreign_stack_bytes`].
/// The header lives in the program header table, so the first
/// `STREAM_HDR_BYTES` of a streamed image include it. A note in the middle
/// of the file would not.
pub const PT_GNU_STACK: u32 = 0x6474_e551;

/// Why a stack request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StackReject {
    /// Rounded up to whole pages, the request is over `USER_STACK_MAX_KB`.
    /// The value is that rounded size.
    OverMax(usize),
}

/// User stack in bytes when `PT_GNU_STACK` asks for `memsz`. `0` selects
/// `default`. Any other request is rounded up to pages and refused above
/// `max`. `memsz` comes from the image, so the rounding saturates
/// ([`page_up`]) and a huge value cannot wrap into a size that would pass.
pub fn stack_bytes(memsz: usize, page_size: usize, default: usize, max: usize) -> Result<usize, StackReject> {
    if memsz == 0 {
        return Ok(default);
    }
    let bytes = page_up(memsz, page_size);
    if bytes > max {
        return Err(StackReject::OverMax(bytes));
    }
    Ok(bytes)
}

/// User stack of a foreign image (no AZOS ABI note: a Linux program).
/// Linux sizes the main thread from `RLIMIT_STACK` and does not refuse an
/// exec because of `PT_GNU_STACK`. Toolchains write a default there (zig:
/// 16 MiB in every binary), so the request is clamped to `max`. A native
/// image is built for this tree. An over-ceiling request is its bug, and
/// [`stack_bytes`] refuses it.
pub fn foreign_stack_bytes(memsz: usize, page_size: usize, default: usize, max: usize) -> usize {
    stack_bytes(memsz.min(max), page_size, default, max).unwrap_or(max)
}

/// What the image's AZOS ABI note says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbiNote {
    /// This ABI's note type: the `major.minor` the image was built against.
    Built(Version),
    /// Pre-freeze note type, and the plain number it names.
    PreV1(u32),
    /// Named `AZOS`, either type, but the descriptor is not 4 bytes.
    Malformed,
}

/// Why the ABI walk refused the image, by name, so it is not loaded as a
/// foreign image with no report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbiRefusal {
    /// Built before the ABI froze at 1.0. The note names this number.
    PreFreeze(u32),
    /// Built against a different major.
    Major(Version),
    /// Built against a newer minor than this kernel serves.
    Newer(Version),
    /// The AZOS note does not have a note's shape.
    Malformed,
}

impl core::fmt::Display for AbiRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            AbiRefusal::PreFreeze(n) => write!(f, "built before the ABI froze (its note names {n})"),
            AbiRefusal::Major(v) => write!(f, "built for ABI {v}, another major"),
            AbiRefusal::Newer(v) => write!(f, "built for ABI {v}, a newer minor"),
            AbiRefusal::Malformed => write!(f, "its ABI note is malformed"),
        }
    }
}

/// The `e_flags` bits of an image that ring 3 of this machine cannot run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IsaRefusal(pub u32);

impl core::fmt::Display for IsaRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "compiled for ISA features this machine does not give ring 3 (e_flags {:#x})", self.0)
    }
}

/// Whether a machine whose images may carry `allowed` runs one built with
/// `e_flags`. A bit nobody defined is refused like one that is missing. The
/// RISC-V float ABI is a two-bit field: soft is 0, so it always passes, and
/// quad (6) keeps a bit over an allowed double (4).
pub const fn isa_served(e_flags: u32, allowed: u32) -> Result<(), IsaRefusal> {
    match e_flags & !allowed {
        0 => Ok(()),
        more => Err(IsaRefusal(more)),
    }
}

/// ABI note in the `PT_NOTE` at byte `ph` of `elf`, when some note named
/// `AZOS` has type `note_type` or `pre_v1_type`. `None` if that note is
/// absent or the segment does not parse. Every offset is checked: the
/// header is attacker-chosen.
pub fn abi_note(elf: &[u8], ph: usize, note_type: u32, pre_v1_type: u32) -> Option<AbiNote> {
    let rd64 = |at: usize| -> Option<u64> {
        let b = elf.get(at..at.checked_add(8)?)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Some(u64::from_le_bytes(a))
    };
    let off = usize::try_from(rd64(ph.checked_add(8)?)?).ok()?;
    let len = usize::try_from(rd64(ph.checked_add(32)?)?).ok()?;
    let seg = elf.get(off..off.checked_add(len)?)?;
    let mut at = 0usize;
    while at.checked_add(12)? <= seg.len() {
        let w = |i: usize| u32::from_le_bytes([seg[at + i], seg[at + i + 1], seg[at + i + 2], seg[at + i + 3]]);
        let (namesz, descsz, ty) = (w(0) as usize, w(4) as usize, w(8));
        let name_at = at + 12;
        let desc_at = name_at.checked_add(namesz.checked_add(3)? & !3)?;
        let next = desc_at.checked_add(descsz.checked_add(3)? & !3)?;
        if next > seg.len() {
            return None;
        }
        if (ty == note_type || ty == pre_v1_type) && seg.get(name_at..name_at + namesz) == Some(b"AZOS\0".as_slice()) {
            if descsz != 4 {
                return Some(AbiNote::Malformed);
            }
            let w = u32::from_le_bytes([seg[desc_at], seg[desc_at + 1], seg[desc_at + 2], seg[desc_at + 3]]);
            return Some(if ty == note_type { AbiNote::Built(Version::from_word(w)) } else { AbiNote::PreV1(w) });
        }
        at = next;
    }
    None
}

/// Whether a kernel serving `abi` runs an image whose note is `note`.
/// Same major, and a minor no newer (`Version::serves`). Canary
/// `abi-pre-v1-loaded-canary`: a note of the pre-freeze type is read as this
/// ABI's.
pub fn abi_served(note: AbiNote, abi: Version) -> Result<(), AbiRefusal> {
    let built = match note {
        AbiNote::Built(v) => v,
        AbiNote::PreV1(n) if cfg!(feature = "abi-pre-v1-loaded-canary") => Version::from_word(n),
        AbiNote::PreV1(n) => return Err(AbiRefusal::PreFreeze(n)),
        AbiNote::Malformed => return Err(AbiRefusal::Malformed),
    };
    match abi.serves(built) {
        Ok(()) => Ok(()),
        Err(VersionError::Newer) => Err(AbiRefusal::Newer(built)),
        Err(_) => Err(AbiRefusal::Major(built)),
    }
}

/// A sealed system image (`azos_abi::SYSIMAGE_NOTE_TYPE`): its SHA-256 and
/// the window `[base, base + len)` its read-only frames occupy. Both what a
/// client note names and what the kernel maps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SysImage {
    pub digest: [u8; 32],
    pub base: u64,
    pub len: u32,
}

impl SysImage {
    /// `usize` bounds of the window. `None` if the range wraps.
    pub fn window(&self) -> Option<(usize, usize)> {
        let base = usize::try_from(self.base).ok()?;
        Some((base, base.checked_add(self.len as usize)?))
    }
}

/// Why an image that names a system image was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SysImageRefusal {
    /// This kernel maps no system image. Built without one, or the file was
    /// missing or refused at boot.
    NoImage,
    /// Digest, base, or length differ.
    Mismatch,
    /// The descriptor has the wrong shape, the flags are not zero, or a
    /// second note follows.
    Malformed,
    /// The note follows a `PT_LOAD`. Every segment is checked against the
    /// window, so the window has to come first.
    AfterLoad,
    /// Some segment overlaps the window.
    Overlap,
}

impl core::fmt::Display for SysImageRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            SysImageRefusal::NoImage => "it names a system image and this kernel maps none",
            SysImageRefusal::Mismatch => "it names another system image",
            SysImageRefusal::Malformed => "its system-image note is malformed",
            SysImageRefusal::AfterLoad => "its system-image note follows a loaded segment",
            SysImageRefusal::Overlap => "a segment overlaps the system-image window",
        })
    }
}

/// System image a note descriptor names. `None` unless the descriptor is
/// [`azos_abi::SYSIMAGE_NOTE_DESC_LEN`] bytes and the flags are zero.
pub fn sysimage_note(desc: &[u8]) -> Option<SysImage> {
    if desc.len() != azos_abi::SYSIMAGE_NOTE_DESC_LEN {
        return None;
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&desc[..32]);
    let base = rd64(desc, 32);
    let len = rd32(desc, 40);
    (rd32(desc, 44) == 0).then_some(SysImage { digest, base, len })
}

/// The system images one build may seal: one for the programs on the leaf
/// crates, one for the programs on `std`.
pub const SYSIMAGES: usize = 2;

/// The images a kernel maps. `None` is one it does not.
pub type SysImages = [Option<SysImage>; SYSIMAGES];

/// May an image whose note names `named` run on a kernel that maps `loaded`?
/// It gets the one it names, never another.
/// Canaries: `sysimage-note-ignored-canary` lets a client run on a kernel
/// that maps no image; `sysimage-digest-unchecked-canary` takes the note's
/// window without comparing the digest.
pub fn sysimage_served(named: SysImage, loaded: SysImages) -> Result<SysImage, SysImageRefusal> {
    if loaded.iter().all(|i| i.is_none()) {
        return if cfg!(feature = "sysimage-note-ignored-canary") { Ok(named) } else { Err(SysImageRefusal::NoImage) };
    }
    let served = |have: &SysImage| {
        let digest_ok = named.digest == have.digest || cfg!(feature = "sysimage-digest-unchecked-canary");
        digest_ok && named.base == have.base && named.len == have.len && have.window().is_some()
    };
    loaded.into_iter().flatten().find(served).ok_or(SysImageRefusal::Mismatch)
}

/// A system image's file as the kernel maps it. Read-only data from `base`, text from
/// `text` through `base + len`, both whole pages. The window's file bytes
/// start at offset `page`, one page of file per page of VA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SysImageFile {
    pub base: usize,
    pub text: usize,
    pub len: usize,
}

/// Why boot refused a system image's file. The kernel then does not map that
/// image, and every client of it is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SysImageFileRefusal {
    /// The build compiled in no digest, so it has no system image.
    NotBuilt,
    /// The volume has no such file, or it does not read whole.
    Missing,
    /// SHA-256 is not the digest the build compiled in.
    Digest,
    /// Not exactly one read-only segment and one read-execute segment,
    /// page for page from offset `page`, inside the user range.
    Layout,
}

impl core::fmt::Display for SysImageFileRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            SysImageFileRefusal::NotBuilt => "the build has no system image",
            SysImageFileRefusal::Missing => "the file is missing or unreadable",
            SysImageFileRefusal::Digest => "the file is not the image this build sealed",
            SysImageFileRefusal::Layout => "the file is not laid out as a system image",
        })
    }
}

/// Whether `file` (SHA-256 `digest`) is the system image the build sealed
/// (`expected`), laid out for `machine` under `limits`. Canary
/// `sysimage-boot-unverified-canary`: any digest is taken.
pub fn sysimage_file(
    file: &[u8],
    digest: &[u8; 32],
    expected: Option<[u8; 32]>,
    machine: u16,
    limits: SegLimits,
) -> Result<SysImageFile, SysImageFileRefusal> {
    let expected = expected.ok_or(SysImageFileRefusal::NotBuilt)?;
    if *digest != expected && !cfg!(feature = "sysimage-boot-unverified-canary") {
        return Err(SysImageFileRefusal::Digest);
    }
    let bad = SysImageFileRefusal::Layout;
    let hdr = parse_header(file, machine).ok_or(bad)?;
    let page = limits.page_size;
    let mut loads = [(0u32, 0usize, 0usize, 0usize, 0usize); 2];
    let mut n = 0usize;
    for i in 0..hdr.phnum {
        let ph = i.checked_mul(hdr.phentsize).and_then(|x| x.checked_add(hdr.phoff)).ok_or(bad)?;
        if ph.checked_add(56).map_or(true, |e| e > file.len()) {
            return Err(bad);
        }
        if rd32(file, ph) != PT_LOAD {
            continue;
        }
        if n == 2 {
            return Err(bad);
        }
        let (flags, off, va) = (rd32(file, ph + 4), rd64(file, ph + 8) as usize, rd64(file, ph + 16) as usize);
        let (filesz, memsz) = (rd64(file, ph + 32) as usize, rd64(file, ph + 40) as usize);
        loads[n] = (flags, off, va, filesz, memsz);
        n += 1;
    }
    let [(rf, roff, base, rsz, rmem), (xf, xoff, text, xsz, xmem)] = loads;
    let in_file = |off: usize, va: usize, sz: usize| {
        va.checked_sub(base).and_then(|d| page.checked_add(d)) == Some(off)
            && off.checked_add(sz).is_some_and(|e| e <= file.len())
    };
    let end = text.checked_add(xsz).map(|e| page_up(e, page)).ok_or(bad)?;
    let ok = n == 2
        && rf == PF_R_FLAG
        && xf == PF_R_FLAG | PF_X
        && rsz == rmem
        && xsz == xmem
        && base % page == 0
        && text % page == 0
        && base >= limits.guard_limit
        && base.checked_add(rsz).is_some_and(|e| e <= text)
        && end <= limits.low_max
        && in_file(roff, base, rsz)
        && in_file(xoff, text, xsz)
        && file.len() == page + (end - base);
    if !ok {
        return Err(bad);
    }
    Ok(SysImageFile { base, text, len: end - base })
}

/// `PF_R` in a program header's `p_flags`.
pub const PF_R_FLAG: u32 = 4;

/// Each `AZOS` note in the `PT_NOTE` at byte `ph` of `elf`, in order, as
/// `(type, descriptor)`. `None` if the segment or a note does not parse.
/// Earlier notes were already given to `f`.
fn azos_notes(elf: &[u8], ph: usize, f: &mut dyn FnMut(u32, &[u8]) -> Result<(), WalkReject>) -> Option<Result<(), WalkReject>> {
    let off = usize::try_from(get64(elf, ph.checked_add(8)?)?).ok()?;
    let len = usize::try_from(get64(elf, ph.checked_add(32)?)?).ok()?;
    let seg = elf.get(off..off.checked_add(len)?)?;
    let mut at = 0usize;
    while at.checked_add(12)? <= seg.len() {
        let (namesz, descsz, ty) = (rd32(seg, at) as usize, rd32(seg, at + 4) as usize, rd32(seg, at + 8));
        let name_at = at + 12;
        let desc_at = name_at.checked_add(namesz.checked_add(3)? & !3)?;
        let next = desc_at.checked_add(descsz.checked_add(3)? & !3)?;
        if next > seg.len() {
            return None;
        }
        if seg.get(name_at..name_at + namesz) == Some(azos_abi::ABI_NOTE_NAME.as_slice()) {
            if let Err(e) = f(ty, &seg[desc_at..desc_at + descsz]) {
                return Some(Err(e));
            }
        }
        at = next;
    }
    Some(Ok(()))
}

fn get64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

/// Outcome of checking one `PT_LOAD` header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegCheck {
    /// `p_memsz == 0`. Nothing to map, and not a refusal.
    Empty,
    /// Accepted. Map `va_start..va_end`.
    Load(SegRange),
    /// Refuse the image, not just this header.
    Reject(SegReject),
}

/// Round `a` up to a multiple of `page_size`, saturating.
///
/// `a + page_size - 1` wraps when `a` is within a page of `usize::MAX`.
/// With `overflow-checks` that panic resets the board, and an ELF field
/// is what trips it. Saturation yields `usize::MAX & !(page_size - 1)`,
/// which the caller's range check then rejects.
#[inline]
pub fn page_up(a: usize, page_size: usize) -> usize {
    debug_assert!(page_size.is_power_of_two());
    a.saturating_add(page_size - 1) & !(page_size - 1)
}

/// Check one `PT_LOAD` against `lim` and the previous segment's end.
///
/// `prev_seg_end` is the `seg_end` of the last accepted segment, or 0 for
/// the first. `p_vaddr >= prev_seg_end` keeps segments ascending and
/// non-overlapping. The mapper's page-reuse path assumes that order. Out
/// of order, a later segment's file bytes could overwrite a page already
/// mapped for an earlier one. Segments may abut, so the test is `>=`.
pub fn check_pt_load(
    p_offset: usize,
    p_vaddr: usize,
    p_filesz: usize,
    p_memsz: usize,
    elf_len: usize,
    prev_seg_end: usize,
    lim: SegLimits,
) -> SegCheck {
    if p_memsz == 0 {
        return SegCheck::Empty;
    }

    // Faults below `guard_limit` are already refused (`handle_demand_fault`,
    // `handle_cow_fault`), so a jump through null dies. That holds only if
    // nothing maps the page first. `p_vaddr = 0` is a legal ELF; loading it
    // would hand out a live page zero and a null dereference would succeed.
    // A native image starts at its `--image-base` (sdk/targets: 0x200000).
    // A static Linux image starts at the toolchain base, 0x10000 at the
    // lowest. Keep `<`: 0x10000 is both the guard limit and that lowest
    // segment.
    if p_vaddr < lim.guard_limit {
        return SegCheck::Reject(SegReject::NullGuard);
    }
    if p_vaddr >= lim.low_max {
        return SegCheck::Reject(SegReject::StartAboveLowMax);
    }
    if p_vaddr < prev_seg_end {
        return SegCheck::Reject(SegReject::Descending);
    }
    if p_filesz > p_memsz {
        return SegCheck::Reject(SegReject::FileSizeOverMemSize);
    }

    let seg_end = match p_vaddr.checked_add(p_memsz) {
        Some(v) if v <= lim.low_max => v,
        _ => return SegCheck::Reject(SegReject::EndOutOfRange),
    };
    match p_offset.checked_add(p_filesz) {
        Some(src_end) if src_end <= elf_len => {}
        _ => return SegCheck::Reject(SegReject::FileRangeOutOfBlob),
    }

    SegCheck::Load(SegRange {
        va_start: p_vaddr & !(lim.page_size - 1),
        va_end: page_up(seg_end, lim.page_size),
        seg_end,
    })
}

// `process::load_elf_into` and `tests/fuzz/elf-fuzz` read headers only
// through the code below. Facts come from [`ImageParams`]: no kernel crate,
// no Kconfig value, no `cfg(target_arch)`. One host build covers all three
// machine types.

/// `e_machine` values a native image is built for.
pub const EM_RISCV: u16 = 0xf3;
pub const EM_AARCH64: u16 = 0xb7;
pub const EM_X86_64: u16 = 0x3e;

/// `p_type` of a loadable segment (`PT_LOAD`).
pub const PT_LOAD: u32 = 1;

/// Alignment `machine` requires of an entry point. RISC-V fetches on 2-byte
/// boundaries (compressed instructions). AArch64 instructions are 4 bytes;
/// this check stays at 2, looser than the instruction. x86_64 may start an
/// instruction on any byte, and `_start` is often odd, so the alignment is 1.
pub const fn entry_align(machine: u16) -> u64 {
    if machine == EM_X86_64 && !cfg!(feature = "elf-entry-align-canary") { 1 } else { 2 }
}

/// Inputs the walk is given. It does not name these itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageParams {
    /// `e_machine` of this kernel build.
    pub machine: u16,
    /// `e_flags` bits an image may carry here ([`isa_served`]).
    pub isa_flags: u32,
    pub limits: SegLimits,
    /// Kconfig `ELF_REFUSE_EXEC_HEADERS`. See [`check_exec_headers`].
    pub refuse_exec_headers: bool,
    /// ABI note type, the pre-freeze type, and the version this build serves.
    /// See [`abi_note`].
    pub abi_note_type: u32,
    pub abi_note_type_pre_v1: u32,
    pub abi: Version,
    /// System-image note type, and the images this kernel maps. With none it
    /// refuses every image that names one.
    pub sysimage_note_type: u32,
    pub sysimages: SysImages,
    /// Placement of a foreign `ET_DYN` image. `None`: the Linux personality is
    /// off, and such an image stays refused at the null guard.
    pub foreign_dyn: Option<DynPlacement>,
    /// How far a native `ET_DYN` image is moved from its link address: a multiple of the page size and of
    /// every segment alignment, from [`aslr_steps`]. 0 keeps it where it was linked.
    pub aslr_delta: usize,
}

/// Where a foreign `ET_DYN` image is loaded. It carries no link address of its
/// own (every segment at `p_vaddr` from 0), so the kernel gives it a fixed base:
/// Kconfig `LX_ET_DYN_BASE`, taken from the Linux personality. A native
/// `ET_DYN` is not placed by the walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DynPlacement {
    /// Load bias: a multiple of the page size. A segment at `p_vaddr` lands at
    /// `base + p_vaddr`, the entry at `base + e_entry`.
    pub base: usize,
    /// Lowest address the image's span may not reach: [`span_ceiling`].
    pub ceiling: usize,
}

/// The lowest of the addresses a loaded span must stay under: the Linux mmap
/// area (`azos_sched::user_mmap_area`), the bottom of the stack region, and
/// the vDSO. Canary `elf-span-mmap-canary` leaves the mmap area out.
pub const fn span_ceiling(mmap_floor: usize, stack_floor: usize, vdso_base: usize) -> usize {
    let mut c = if cfg!(feature = "elf-span-mmap-canary") { usize::MAX } else { mmap_floor };
    if stack_floor < c {
        c = stack_floor;
    }
    if vdso_base < c {
        c = vdso_base;
    }
    c
}

/// ELF header fields the loader reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElfHeader {
    pub e_type: u16,
    pub e_flags: u32,
    pub entry: u64,
    pub phoff: usize,
    pub phentsize: usize,
    pub phnum: usize,
}

fn rd16(d: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([d[o], d[o + 1]])
}
fn rd32(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]])
}
fn rd64(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3], d[o + 4], d[o + 5], d[o + 6], d[o + 7]])
}

/// ELF header of `elf`, or `None` if it is not a little-endian 64-bit image
/// for `machine` whose program-header entries hold the 56 bytes the walk reads.
///
/// The machine has to be the ISA this kernel was built for. A RISC-V kernel
/// does not take an AArch64 image, whatever name the file arrived under.
pub fn parse_header(elf: &[u8], machine: u16) -> Option<ElfHeader> {
    if elf.len() < 64 || elf[0..4] != [0x7f, b'E', b'L', b'F'] {
        return None;
    }
    if elf[4] != 2 || elf[5] != 1 {
        return None; // ELFCLASS64, ELFDATA2LSB
    }
    if rd16(elf, 18) != machine && !cfg!(feature = "elf-machine-canary") {
        return None;
    }
    let hdr = ElfHeader {
        e_type: rd16(elf, 16),
        e_flags: rd32(elf, 48),
        entry: rd64(elf, 24),
        phoff: rd64(elf, 32) as usize,
        phentsize: rd16(elf, 54) as usize,
        phnum: rd16(elf, 56) as usize,
    };
    if hdr.phentsize < 56 || hdr.phnum == 0 {
        return None;
    }
    Some(hdr)
}

/// What [`image_span`] reads from the program headers of an `ET_DYN` image.
struct Span {
    lo: usize,
    hi: usize,
    /// Largest `p_align` of a `PT_LOAD`.
    align: usize,
    native: bool,
    /// Names a system image, whose window is fixed.
    sysimage: bool,
}

/// The lowest and highest address of the `PT_LOAD` segments of `elf`, as linked. `Ok(None)` when a program header is
/// outside the blob; `Err` when a segment's end wraps.
fn image_span(elf: &[u8], hdr: ElfHeader, p: &ImageParams) -> Result<Option<Span>, SegReject> {
    let mut s = Span { lo: usize::MAX, hi: 0, align: 0, native: false, sysimage: false };
    for i in 0..hdr.phnum {
        let Some(ph) = ph_at(elf, hdr, i) else { return Ok(None) };
        match rd32(elf, ph) {
            PT_NOTE => {
                s.native |= abi_note(elf, ph, p.abi_note_type, p.abi_note_type_pre_v1).is_some();
                azos_notes(elf, ph, &mut |ty, _| {
                    s.sysimage |= ty == p.sysimage_note_type;
                    Ok(())
                });
            }
            PT_LOAD if rd64(elf, ph + 40) != 0 => {
                let vaddr = rd64(elf, ph + 16) as usize;
                let Some(end) = vaddr.checked_add(rd64(elf, ph + 40) as usize) else { return Err(SegReject::Span) };
                s.lo = s.lo.min(vaddr);
                s.hi = s.hi.max(end);
                s.align = s.align.max(rd64(elf, ph + 48) as usize);
            }
            _ => {}
        }
    }
    Ok(Some(s))
}

/// Load bias of the image `elf`. A native `ET_DYN` image takes `p.aslr_delta` (checked against the null guard and
/// the end of the low area, and 0 when the image names a system image). A foreign `ET_DYN` image whose lowest
/// segment lies under the null guard takes `p.foreign_dyn`'s base. Every other image: 0.
/// The whole span `[base + lowest p_vaddr, base + highest p_vaddr + p_memsz)` is
/// checked here, before the first segment is mapped, against the null guard
/// and [`DynPlacement::ceiling`]: a segment accepted one at a time could still
/// leave a later one over the stack or the mmap area.
/// Canary `lx-dyn-bias-canary`: no foreign bias, the image is refused at the guard.
pub fn load_bias(elf: &[u8], hdr: ElfHeader, p: &ImageParams) -> Result<usize, SegReject> {
    if hdr.e_type != ET_DYN || (p.foreign_dyn.is_none() && p.aslr_delta == 0) {
        return Ok(0);
    }
    let Some(span) = image_span(elf, hdr, p)? else { return Ok(0) };
    if span.native {
        return native_bias(&span, p);
    }
    let Some(place) = p.foreign_dyn else { return Ok(0) };
    if cfg!(feature = "lx-dyn-bias-canary") || span.hi == 0 || span.lo >= p.limits.guard_limit {
        return Ok(0);
    }
    let fits = place.base % p.limits.page_size == 0
        && place.base.checked_add(span.lo).is_some_and(|start| start >= p.limits.guard_limit)
        && place.base.checked_add(page_up(span.hi, p.limits.page_size)).is_some_and(|end| end <= place.ceiling);
    if fits { Ok(place.base) } else { Err(SegReject::Span) }
}

fn native_bias(span: &Span, p: &ImageParams) -> Result<usize, SegReject> {
    let d = p.aslr_delta;
    if d == 0 || span.hi == 0 || span.sysimage {
        return Ok(0);
    }
    let aligned = d % p.limits.page_size == 0 && (span.align <= 1 || d % span.align == 0);
    let fits = span.lo.checked_add(d).is_some_and(|start| start >= p.limits.guard_limit)
        && page_up(span.hi, p.limits.page_size).checked_add(d).is_some_and(|end| end <= p.limits.low_max);
    if aligned && fits { Ok(d) } else { Err(SegReject::Span) }
}

/// The displacements a native `ET_DYN` image can take: `Some((step, count))` where `delta = k * step` for `k` in
/// `0..count`. `step` is `want` raised to the page size and to the segments' alignment; `count` is how many steps
/// leave the image's end under the end of the low area (`SegLimits::low_max`). `None` for a foreign or
/// fixed-address image, one that names a system image, or one with no room for a second place.
pub fn aslr_steps(elf: &[u8], hdr: ElfHeader, p: &ImageParams, want: usize) -> Option<(usize, usize)> {
    if hdr.e_type != ET_DYN {
        return None;
    }
    let span = image_span(elf, hdr, p).ok()??;
    if !span.native || span.sysimage || span.hi == 0 || span.lo < p.limits.guard_limit {
        return None;
    }
    let step = want.max(p.limits.page_size).max(span.align).checked_next_power_of_two()?;
    let room = p.limits.low_max.checked_sub(page_up(span.hi, p.limits.page_size))?;
    let count = room / step + 1;
    (count > 1).then_some((step, count))
}

/// The displacement for `word`, 64 uniform bits: `step * k`, `k` in `0..count`. 0 when `count` is 1 or less.
pub fn pick_delta(word: u64, step: usize, count: usize) -> usize {
    if count <= 1 {
        return 0;
    }
    let word = if cfg!(feature = "aslr-fixed-seed-canary") { 0x5555_5555_5555_5555 } else { word };
    let k = ((u128::from(word) * count as u128) >> 64) as usize;
    k * step
}

/// One accepted `PT_LOAD`: its header fields and the pages it maps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    pub flags: u32,
    pub offset: usize,
    pub vaddr: usize,
    pub filesz: usize,
    pub range: SegRange,
}

/// Why the header walk refused an image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalkReject {
    /// A program header or a note falls outside the blob, or `e_phoff + i * e_phentsize`
    /// overflows. The image is refused whole. Loading only the headers that
    /// happened to fit would leave a half-built address space.
    ProgramTable,
    /// Compiled for something this machine lacks. Said before any segment.
    Isa(IsaRefusal),
    /// The ABI note names a version this build does not serve.
    Abi(AbiRefusal),
    /// Names a system image this kernel does not map, or overlaps its window.
    SysImage(SysImageRefusal),
    /// An `AZOS` note of a critical type (`azos_abi::NOTE_TYPE_OPTIONAL`
    /// clear) this kernel does not know. Canary `note-unknown-ignored-canary`.
    UnknownNote(u32),
    Segment(SegReject),
}

/// What the headers said once the walk has finished.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalkEnd {
    /// The entry lies in the file-backed part of a segment the loader maps
    /// executable, and it has the ISA's instruction alignment. Only a segment
    /// that passed [`check_pt_load`] sets this, so the address also sits inside
    /// guard limit..`low_max`. It is the one ELF address not checked on its
    /// own, and it becomes the user PC.
    pub entry_ok: bool,
    /// `p_memsz` of `PT_GNU_STACK`. 0 means no header, or no request.
    pub stack_req: usize,
    /// The image carries the ABI note, so it was built for this ABI. Its stack
    /// request is held to the ceiling instead of clamped.
    pub native: bool,
    /// The system image the note names, as this kernel maps it. The loader
    /// maps that window.
    pub sysimage: Option<SysImage>,
    /// The image carries [`azos_abi::WIDE_VA_NOTE_TYPE`]: it takes addresses past [`azos_abi::USER_VA_BITS`].
    pub wide_va: bool,
    /// Load bias of the segments and the entry ([`load_bias`]); 0 for every
    /// image the walk does not place.
    pub bias: usize,
    /// `e_entry` plus the bias: the user PC.
    pub entry: u64,
}

/// Accepted `PT_LOAD` segments, in the order the loader maps them. The first
/// refusal ends the iterator with `Err`. After the last segment,
/// [`finish`](Self::finish) has the rest of what the headers said.
///
/// `elf` may be only the header bytes when `file_len` is the real file
/// length. Each segment's file range is bounded by `file_len`. Each program
/// header is bounded by `elf.len()`.
pub struct SegWalk<'a> {
    elf: &'a [u8],
    file_len: usize,
    hdr: ElfHeader,
    p: ImageParams,
    next: usize,
    done: bool,
    prev_seg_end: usize,
    prev_perms: Option<SegPerms>,
    headers_end: usize,
    entry_ok: bool,
    stack_req: usize,
    native: bool,
    sysimage: Option<SysImage>,
    wide_va: bool,
    bias: usize,
    unplaced: Option<SegReject>,
}

impl<'a> SegWalk<'a> {
    pub fn new(elf: &'a [u8], file_len: usize, hdr: ElfHeader, p: ImageParams) -> Self {
        let (bias, unplaced) = match load_bias(elf, hdr, &p) {
            Ok(b) => (b, None),
            Err(r) => (0, Some(r)),
        };
        SegWalk {
            elf,
            file_len,
            hdr,
            p,
            next: 0,
            done: false,
            // 0: no previous segment, so the first load is not descending.
            // Later loads must start at or after this ([`check_pt_load`]).
            prev_seg_end: 0,
            prev_perms: None,
            // File offset where the ELF header and program header table end
            // ([`check_exec_headers`]). Saturating, so a wild `e_phoff` only
            // widens the span an executable segment must not cover.
            headers_end: hdr
                .phoff
                .saturating_add(hdr.phentsize.saturating_mul(hdr.phnum))
                .max(64),
            entry_ok: false,
            stack_req: 0,
            native: false,
            sysimage: None,
            wide_va: false,
            bias,
            unplaced,
        }
    }

    /// Header summary once the iterator is exhausted.
    pub fn finish(&self) -> WalkEnd {
        WalkEnd {
            entry_ok: self.entry_ok && self.hdr.entry % entry_align(self.p.machine) == 0,
            stack_req: self.stack_req,
            native: self.native,
            sysimage: self.sysimage,
            wide_va: self.wide_va,
            bias: self.bias,
            entry: self.hdr.entry.saturating_add(self.bias as u64),
        }
    }

    /// One `AZOS` note. ABI types are handled on their own. A system-image
    /// note is checked against what this kernel maps. Any other critical
    /// type is refused.
    fn note(&mut self, ty: u32, desc: &[u8]) -> Result<(), WalkReject> {
        let p = self.p;
        if ty == p.abi_note_type || ty == p.abi_note_type_pre_v1 {
            return Ok(());
        }
        if ty == p.sysimage_note_type {
            if self.sysimage.is_some() {
                return Err(WalkReject::SysImage(SysImageRefusal::Malformed));
            }
            if self.prev_perms.is_some() {
                return Err(WalkReject::SysImage(SysImageRefusal::AfterLoad));
            }
            let named = sysimage_note(desc).ok_or(WalkReject::SysImage(SysImageRefusal::Malformed))?;
            self.sysimage = Some(sysimage_served(named, p.sysimages).map_err(WalkReject::SysImage)?);
            return Ok(());
        }
        if ty == azos_abi::WIDE_VA_NOTE_TYPE {
            self.wide_va = true;
            return Ok(());
        }
        if ty & azos_abi::NOTE_TYPE_OPTIONAL == 0 && !cfg!(feature = "note-unknown-ignored-canary") {
            return Err(WalkReject::UnknownNote(ty));
        }
        Ok(())
    }

    fn advance(&mut self) -> Result<Option<Segment>, WalkReject> {
        let elf = self.elf;
        if self.next == 0 {
            isa_served(self.hdr.e_flags, self.p.isa_flags).map_err(WalkReject::Isa)?;
        }
        if let Some(r) = self.unplaced.take() {
            return Err(WalkReject::Segment(r));
        }
        while self.next < self.hdr.phnum {
            let i = self.next;
            self.next += 1;
            // Only the first 56 bytes of an entry are read, whatever `e_phentsize` is.
            let ph = i
                .checked_mul(self.hdr.phentsize)
                .and_then(|x| self.hdr.phoff.checked_add(x))
                .ok_or(WalkReject::ProgramTable)?;
            if ph.checked_add(56).map_or(true, |end| end > elf.len()) {
                return Err(WalkReject::ProgramTable);
            }
            let p_type = rd32(elf, ph);
            // Another major, a newer minor, or a pre-freeze build is refused
            // by name: its calls would mean something else. No note is fine.
            // A Linux program or a hand-assembled test has none.
            if p_type == PT_NOTE {
                // A note past the bytes at hand may name a system image or a critical type: it is never skipped.
                let (at, len) = (rd64(elf, ph + 8), rd64(elf, ph + 32));
                if at.checked_add(len).is_none_or(|end| end > elf.len() as u64) {
                    return Err(WalkReject::ProgramTable);
                }
                let note = abi_note(elf, ph, self.p.abi_note_type, self.p.abi_note_type_pre_v1);
                if let Some(n) = note {
                    abi_served(n, self.p.abi).map_err(WalkReject::Abi)?;
                    self.native = true;
                }
                if let Some(Err(e)) = azos_notes(elf, ph, &mut |ty, desc| self.note(ty, desc)) {
                    return Err(e);
                }
                continue;
            }
            if p_type == PT_GNU_STACK {
                self.stack_req = rd64(elf, ph + 40) as usize;
                continue;
            }
            if p_type != PT_LOAD {
                continue;
            }
            let flags = rd32(elf, ph + 4);
            let offset = rd64(elf, ph + 8) as usize;
            let vaddr = (rd64(elf, ph + 16) as usize).saturating_add(self.bias);
            let filesz = rd64(elf, ph + 32) as usize;
            let memsz = rd64(elf, ph + 40) as usize;
            let range = match check_pt_load(offset, vaddr, filesz, memsz, self.file_len, self.prev_seg_end, self.p.limits) {
                SegCheck::Empty => continue,
                SegCheck::Reject(r) => return Err(WalkReject::Segment(r)),
                SegCheck::Load(r) => r,
            };
            if let Some((lo, hi)) = self.sysimage.and_then(|s| s.window()) {
                if range.va_start < hi && range.va_end > lo && !cfg!(feature = "sysimage-overlap-canary") {
                    return Err(WalkReject::SysImage(SysImageRefusal::Overlap));
                }
            }
            check_align(rd64(elf, ph + 48), self.p.limits.page_size).map_err(WalkReject::Segment)?;
            let perms = seg_perms(flags);
            check_page_sharing(self.prev_seg_end, self.prev_perms, vaddr, perms, self.p.limits.page_size)
                .map_err(WalkReject::Segment)?;
            if self.p.refuse_exec_headers {
                check_exec_headers(flags, offset, filesz, self.headers_end).map_err(WalkReject::Segment)?;
            }
            self.prev_seg_end = range.seg_end;
            self.prev_perms = Some(perms);
            // The entry has to sit in the file-backed part of a segment the
            // loader maps executable. `p_memsz` is too loose: the tail is
            // zero-filled BSS, and an entry there would fetch zeros. `PF_X`
            // alone is too loose: a writable segment is mapped without
            // execute, so an `RWX` header advertises X and faults on fetch.
            // Match the mapper, not the header bits.
            if flags & PF_X != 0 && flags & PF_W == 0 {
                let e = (self.hdr.entry as usize).saturating_add(self.bias);
                if e >= vaddr && e < vaddr.saturating_add(filesz) {
                    self.entry_ok = true;
                }
            }
            return Ok(Some(Segment { flags, offset, vaddr, filesz, range }));
        }
        Ok(None)
    }
}

impl Iterator for SegWalk<'_> {
    type Item = Result<Segment, WalkReject>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        match self.advance() {
            Ok(Some(s)) => Some(Ok(s)),
            Ok(None) => {
                self.done = true;
                None
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

/// What the mapper's copy loop does with the page at `va` of a segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageCopy {
    /// No file byte of the segment falls in this page.
    Nothing,
    /// `n` bytes, from blob offset `src` to page offset `dest`.
    Copy { dest: usize, src: usize, n: usize },
    /// File bytes land here, but the copy would leave the blob or the page,
    /// or it would overflow. The mapper skips the page. A segment
    /// [`check_pt_load`] accepted never takes this path.
    Skipped,
}

/// How a segment's file bytes land in `[va, va + page_size)`, limited by a
/// blob of `blob_len` bytes.
///
/// If the segment starts mid-page (`vaddr > va`, `.rodata` sharing the last
/// `.text` page), the bytes go at `vaddr - va`, not at 0. Offset 0 would
/// overwrite the previous segment's code.
pub fn page_copy(va: usize, vaddr: usize, offset: usize, filesz: usize, page_size: usize, blob_len: usize) -> PageCopy {
    let page_end = va.saturating_add(page_size);
    let seg_file_end = vaddr.saturating_add(filesz);
    let copy_start = va.max(vaddr);
    let copy_end = page_end.min(seg_file_end);
    if copy_start >= copy_end {
        return PageCopy::Nothing;
    }
    let dest = if cfg!(feature = "elf-page-copy-canary") { 0 } else { copy_start - va };
    let src = offset.saturating_add(copy_start - vaddr);
    let n = copy_end - copy_start;
    match (src.checked_add(n), dest.checked_add(n)) {
        (Some(src_end), Some(dst_end)) if src_end <= blob_len && dst_end <= page_size => PageCopy::Copy { dest, src, n },
        _ => PageCopy::Skipped,
    }
}

/// Page-bounded runs for file bytes `chunk_off..chunk_off + chunk_len`.
/// Each call is `run(page, in_page, src, len)`: `page` is the page base,
/// `in_page` the offset in that page, `src` an index into the chunk. Only
/// segments [`SegWalk`] accepted get a run. A `PT_LOAD` it skipped
/// (`p_memsz == 0`) or refused maps no page, so none of its `p_filesz`
/// bytes are written. Returns false when the walk refuses the headers or
/// `run` does.
///
/// `process::fill_elf_segments` uses this for an image larger than the exec
/// bounce buffer, after `load_elf_hdr` mapped the pages from these headers.
pub fn fill_runs(
    hdr: &[u8],
    file_len: usize,
    header: ElfHeader,
    params: ImageParams,
    chunk_off: usize,
    chunk_len: usize,
    mut run: impl FnMut(usize, usize, usize, usize) -> bool,
) -> bool {
    let page = params.limits.page_size;
    let mut seg_runs = |vaddr: usize, offset: usize, filesz: usize| -> bool {
        let lo = chunk_off.max(offset);
        let hi = chunk_off.saturating_add(chunk_len).min(offset.saturating_add(filesz));
        let mut x = lo;
        while x < hi {
            let va = vaddr.wrapping_add(x - offset);
            let base = va & !(page - 1);
            let len = (page - (va - base)).min(hi - x);
            if !run(base, va - base, x - chunk_off, len) {
                return false;
            }
            x += len;
        }
        true
    };
    if cfg!(feature = "elf-fill-canary") {
        // Every `PT_LOAD`, walked here rather than through [`SegWalk`].
        for i in 0..header.phnum {
            let Some(ph) = i.checked_mul(header.phentsize).and_then(|x| header.phoff.checked_add(x)) else { return false };
            if ph.checked_add(56).map_or(true, |end| end > hdr.len()) || rd32(hdr, ph) != PT_LOAD {
                continue;
            }
            if !seg_runs(rd64(hdr, ph + 16) as usize, rd64(hdr, ph + 8) as usize, rd64(hdr, ph + 32) as usize) {
                return false;
            }
        }
        return true;
    }
    let mut walk = SegWalk::new(hdr, file_len, header, params);
    for seg in &mut walk {
        let Ok(seg) = seg else { return false };
        if !seg_runs(seg.vaddr, seg.offset, seg.filesz) {
            return false;
        }
    }
    true
}

// A native image (it carries the ABI note) is `ET_DYN` or `ET_EXEC`.
// `ET_DYN` is a static PIE whose only dynamic relocations are the machine's
// `R_*_RELATIVE`, each on a word of a writable segment, so it can run at
// any base. With `USER_ASLR` the loader moves it by a distance
// ([`aslr_steps`]) and relocates it ([`apply_relocs`]) before it runs; at the
// linked address nothing is applied: lld did, for that address
// (`--apply-dynamic-relocs` in sdk/targets).
// `ET_EXEC` is fixed, loaded where it was linked (already inside the user
// range, like every image the walk accepts), never relocated, and it cannot
// use a system image. Neither asks for a dynamic linker.
// `tools/lint/elf_relocs.py` holds built images to the same rules.

/// `e_type` of a fixed-address image, and of a position-independent one.
pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;
/// `p_type` of the dynamic table, and of a dynamic-linker request.
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;

/// `p_type` of `PT_GNU_RELRO`: the range of a writable segment that is read-only once relocated.
pub const PT_GNU_RELRO: u32 = 0x6474_e552;

/// `*word = base + addend`. The only dynamic relocation a native image has.
pub const R_RISCV_RELATIVE: u32 = 3;
pub const R_AARCH64_RELATIVE: u32 = 1027;
pub const R_X86_64_RELATIVE: u32 = 8;

/// Bytes in one `Elf64_Rela`, and in one `Elf64_Dyn`.
const RELA_ENT: usize = 24;
const DYN_ENT: usize = 16;
/// Bytes in one `DT_RELR` entry.
const RELR_ENT: usize = 8;

const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_PLTRELSZ: u64 = 2;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_RELAENT: u64 = 9;
const DT_REL: u64 = 17;
const DT_RELSZ: u64 = 18;
const DT_TEXTREL: u64 = 22;
const DT_JMPREL: u64 = 23;
const DT_FLAGS: u64 = 30;
const DT_RELRSZ: u64 = 35;
const DT_RELR: u64 = 36;
const DT_RELRENT: u64 = 37;
const DF_TEXTREL: u64 = 4;

/// `R_*_RELATIVE` for `machine`. Any other machine matches nothing.
pub const fn relative_type(machine: u16) -> u32 {
    match machine {
        EM_RISCV => R_RISCV_RELATIVE,
        EM_AARCH64 => R_AARCH64_RELATIVE,
        EM_X86_64 => R_X86_64_RELATIVE,
        _ => u32::MAX,
    }
}

/// Why a native image fails the relocation contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocReject {
    /// `e_type` is neither `ET_DYN` nor `ET_EXEC`.
    ElfType(u16),
    /// Asks for a dynamic linker (`PT_INTERP`). There isn't one.
    Interp,
    /// A foreign image asks for a dynamic linker; only static foreign images run.
    ForeignInterp,
    /// The tag of another relocation or a library (`DT_NEEDED`, PLT, `DT_REL`, text relocations).
    Form(u64),
    /// Not this machine's `R_*_RELATIVE`.
    Type(u32),
    /// The relocated word sits outside every writable segment.
    Target(u64),
    /// The dynamic table or the relocation table cannot be read whole.
    Table,
    /// `PT_GNU_RELRO` is repeated, or does not sit inside one writable `PT_LOAD`.
    Relro,
}

impl core::fmt::Display for RelocReject {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RelocReject::ElfType(t) => write!(f, "e_type {t} is not an executable"),
            RelocReject::Interp => write!(f, "it asks for a dynamic linker"),
            RelocReject::ForeignInterp => write!(f, "a foreign image asks for a dynamic linker; only static foreign images run"),
            RelocReject::Form(tag) => write!(f, "dynamic tag {tag} is not a relative relocation"),
            RelocReject::Type(t) => write!(f, "relocation type {t} is not the relative one"),
            RelocReject::Target(at) => write!(f, "relocation at {at:#x} is outside a writable segment"),
            RelocReject::Table => write!(f, "its relocation table does not read"),
            RelocReject::Relro => write!(f, "its PT_GNU_RELRO is repeated or outside a writable segment"),
        }
    }
}

/// Byte offset of program header `i`, if the whole entry lies in `elf`.
fn ph_at(elf: &[u8], hdr: ElfHeader, i: usize) -> Option<usize> {
    let ph = i.checked_mul(hdr.phentsize)?.checked_add(hdr.phoff)?;
    (ph.checked_add(56)? <= elf.len()).then_some(ph)
}

/// `p_type` of the GNU properties: one note of type [`NT_GNU_PROPERTY`].
pub const PT_GNU_PROPERTY: u32 = 0x6474_e553;
const NT_GNU_PROPERTY: u32 = 5;

/// The property whose bit 0 says that every object of the image carries landing pads: the linker keeps only the bits all of them
/// have (aarch64 BTI, x86_64 IBT, riscv64 unlabeled landing pads).
const fn feature_1_and(machine: u16) -> u32 {
    if machine == EM_X86_64 { 0xc000_0002 } else { 0xc000_0000 }
}

/// Did the linker mark the whole image as built with landing pads? `None` for properties that do not read: present, and outside
/// `elf`, cut short or repeated.
pub fn landing_pads(elf: &[u8], hdr: ElfHeader) -> Option<bool> {
    let mut found = None;
    for i in 0..hdr.phnum {
        let ph = ph_at(elf, hdr, i)?;
        if rd32(elf, ph) != PT_GNU_PROPERTY {
            continue;
        }
        let (off, len) = (usize::try_from(rd64(elf, ph + 8)).ok()?, usize::try_from(rd64(elf, ph + 32)).ok()?);
        let note = elf.get(off..off.checked_add(len)?)?;
        if found.is_some() || note.len() < 16 || rd32(note, 0) != 4 || rd32(note, 8) != NT_GNU_PROPERTY || note[12..16] != *b"GNU\0" {
            return None;
        }
        let mut props = note.get(16..16usize.checked_add(rd32(note, 4) as usize)?)?;
        let mut pads = false;
        while !props.is_empty() {
            if props.len() < 8 {
                return None;
            }
            let size = rd32(props, 4) as usize;
            let data = props.get(8..8usize.checked_add(size)?)?;
            if rd32(props, 0) == feature_1_and(rd16(elf, 18)) {
                if size != 4 {
                    return None;
                }
                pads = rd32(data, 0) & 1 != 0;
            }
            // Each property is padded to 8 bytes; the last one's padding may be left out.
            props = props.get(8 + size.checked_next_multiple_of(8)?..).unwrap_or(&[]);
        }
        found = Some(pads);
    }
    Some(found.unwrap_or(false))
}

/// What the loader does with the text of an image, by its landing pads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PadsVerdict {
    Guard,
    Plain,
    /// The properties do not read, so they claim nothing: unguarded, and said so.
    PlainUnread,
    /// The same with Kconfig `ELF_REFUSE_BAD_PROPERTIES`.
    Refuse,
}

pub fn pads_verdict(elf: &[u8], hdr: ElfHeader, refuse_unread: bool) -> PadsVerdict {
    match landing_pads(elf, hdr) {
        Some(true) => PadsVerdict::Guard,
        Some(false) => PadsVerdict::Plain,
        None if refuse_unread => PadsVerdict::Refuse,
        None => PadsVerdict::PlainUnread,
    }
}

/// No image has a `PT_INTERP`, and a native one is `ET_DYN` or `ET_EXEC`. Canaries: `elf-etype-canary` (any
/// `e_type`), `foreign-interp-canary` (a foreign image may ask for a linker).
pub fn check_native_layout(elf: &[u8], hdr: ElfHeader, native: bool) -> Result<(), RelocReject> {
    if native && !matches!(hdr.e_type, ET_DYN | ET_EXEC) && !cfg!(feature = "elf-etype-canary") {
        return Err(RelocReject::ElfType(hdr.e_type));
    }
    if !native && cfg!(feature = "foreign-interp-canary") {
        return Ok(());
    }
    for i in 0..hdr.phnum {
        let ph = ph_at(elf, hdr, i).ok_or(RelocReject::Table)?;
        if rd32(elf, ph) == PT_INTERP {
            return Err(if native { RelocReject::Interp } else { RelocReject::ForeignInterp });
        }
    }
    if native {
        relro_header(elf, hdr)?;
    }
    Ok(())
}

/// The `[va, va + memsz)` of the one `PT_GNU_RELRO` header, if there is one. Two headers, a range
/// that wraps, or one that is not inside a writable `PT_LOAD` refuse the image.
fn relro_header(elf: &[u8], hdr: ElfHeader) -> Result<Option<(usize, usize)>, RelocReject> {
    let mut found = None;
    for i in 0..hdr.phnum {
        let ph = ph_at(elf, hdr, i).ok_or(RelocReject::Table)?;
        if rd32(elf, ph) != PT_GNU_RELRO {
            continue;
        }
        let (va, memsz) = (rd64(elf, ph + 16), rd64(elf, ph + 40));
        let end = va.checked_add(memsz).ok_or(RelocReject::Relro)?;
        if found.is_some() || (memsz != 0 && !in_writable(elf, hdr, va, memsz)) || end > usize::MAX as u64 {
            return Err(RelocReject::Relro);
        }
        found = Some((va as usize, memsz as usize));
    }
    Ok(found.filter(|&(_, memsz)| memsz != 0))
}

/// The part of a native image the loader makes read-only once it is relocated, in whole granules.
/// `left_writable` counts the bytes of the `PT_GNU_RELRO` range that fall in a partial granule at
/// either end and remain outside the seal. Native admission requires this count to be zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelroRange {
    /// First page sealed, including a leading partial page when its prefix is padding.
    pub start: usize,
    /// One past the last byte sealed: the range's end, rounded down to the granule.
    pub end: usize,
    /// Bytes of the range outside `[start, end)`.
    pub left_writable: usize,
}

/// The range the loader seals for the image `elf`, `granule` being the kernel's translation granule
/// (a power of two). `None` for an image without `PT_GNU_RELRO`, for a foreign one (a foreign
/// program relocates itself inside its RELRO and is left to seal it), or when `PT_GNU_RELRO` is
/// empty. The range comes from the program headers of the image the loader validated, never from
/// a later datum. Canary `relro-writable-canary`: the headers are ignored.
pub fn relro_range(elf: &[u8], hdr: ElfHeader, granule: usize, native: bool) -> Result<Option<RelroRange>, RelocReject> {
    if !native || cfg!(feature = "relro-writable-canary") {
        return Ok(None);
    }
    if !granule.is_power_of_two() {
        return Err(RelocReject::Relro);
    }
    let Some((va, memsz)) = relro_header(elf, hdr)? else { return Ok(None) };
    let end = va + memsz;
    let mask = granule - 1;
    let first = va & !mask;
    // LLD can start both RELRO and its LOAD midway through a page. Padding before the
    // first loaded byte may be sealed. Never extend the seal over another segment.
    let prefix_used = (0..hdr.phnum).filter_map(|i| ph_at(elf, hdr, i)).any(|ph| {
        let base = rd64(elf, ph + 16);
        let size = rd64(elf, ph + 40);
        rd32(elf, ph) == PT_LOAD && size != 0 && base < va as u64 && base.saturating_add(size) > first as u64
    });
    let start = if first != va && prefix_used { first.checked_add(granule).ok_or(RelocReject::Relro)? } else { first };
    let end_down = (end & !mask).max(start);
    let sealed_bytes = end_down.saturating_sub(start.max(va));
    Ok(Some(RelroRange { start, end: end_down, left_writable: memsz - sealed_bytes }))
}

impl RelroRange {
    /// A native image may run only if its entire RELRO can be sealed at the actual load address.
    pub fn placed(self, delta: usize) -> Result<(usize, usize), RelocReject> {
        if self.left_writable != 0 {
            return Err(RelocReject::Relro);
        }
        Ok((self.start.checked_add(delta).ok_or(RelocReject::Relro)?, self.end.checked_add(delta).ok_or(RelocReject::Relro)?))
    }
}

/// The longest run of whole pages that hold no file byte: a writable segment's pages past its last file byte, without those
/// another segment or the sealed RELRO has a part in. `(0, 0)`: none.
pub fn zero_run(elf: &[u8], file_len: usize, hdr: ElfHeader, p: ImageParams) -> (usize, usize) {
    let relro = relro_range(elf, hdr, p.limits.page_size, true).ok().flatten();
    let relro = relro.and_then(|r| r.placed(load_bias(elf, hdr, &p).ok()?).ok()).unwrap_or((0, 0));
    let segments = || SegWalk::new(elf, file_len, hdr, p).map_while(Result::ok).enumerate();
    let mut best = (0, 0);
    for (i, s) in segments().filter(|(_, s)| seg_perms(s.flags) == SegPerms::ReadWrite) {
        let filled = page_up(s.vaddr.saturating_add(s.filesz), p.limits.page_size);
        let taken = segments().filter(|&(j, _)| j != i).map(|(_, o)| (o.range.va_start, o.range.va_end)).chain([relro]);
        let run = taken.fold((filled, s.range.va_end), |(lo, hi), (from, to)| {
            if from >= hi || to <= lo {
                (lo, hi)
            } else if from > lo {
                (lo, from)
            } else {
                (to, hi)
            }
        });
        if run.1.saturating_sub(run.0) > best.1 - best.0 {
            best = run;
        }
    }
    best
}

/// `[at, at + len)` sits in a writable `PT_LOAD` of `elf`.
fn in_writable(elf: &[u8], hdr: ElfHeader, at: u64, len: u64) -> bool {
    (0..hdr.phnum).filter_map(|i| ph_at(elf, hdr, i)).any(|ph| {
        let (va, memsz) = (rd64(elf, ph + 16), rd64(elf, ph + 40));
        rd32(elf, ph) == PT_LOAD
            && rd32(elf, ph + 4) & PF_W != 0
            && at >= va
            && at.checked_add(len).is_some_and(|end| end <= va.saturating_add(memsz))
    })
}

/// `[va, va + len)` sits in the file-backed part of one `PT_LOAD`.
/// Only those bytes are read. An address the image names is not passed to
/// `read` until the headers place it inside the image.
fn in_file_backed(elf: &[u8], hdr: ElfHeader, va: usize, len: usize) -> bool {
    (0..hdr.phnum).filter_map(|i| ph_at(elf, hdr, i)).any(|ph| {
        let (seg_va, filesz) = (rd64(elf, ph + 16) as usize, rd64(elf, ph + 32) as usize);
        rd32(elf, ph) == PT_LOAD
            && va >= seg_va
            && va.checked_add(len).is_some_and(|end| end <= seg_va.saturating_add(filesz))
    })
}

/// `read(va, buf)` of [`check_relocs`]: the loaded bytes at `va` into `buf`; false when they are not all there.
pub type RelocRead<'a> = dyn FnMut(usize, &mut [u8]) -> bool + 'a;

/// What the dynamic table names: the `Elf64_Rela` table and the `DT_RELR` table, as link addresses and byte sizes.
struct RelocTables {
    rela: usize,
    relasz: usize,
    relr: usize,
    relrsz: usize,
}

/// The relocation tables of a native `ET_DYN` image, read through `read`; `None` without a dynamic table or without
/// relocations. Another kind of relocation, a library or a text relocation is [`RelocReject::Form`].
fn reloc_tables(elf: &[u8], hdr: ElfHeader, read: &mut RelocRead<'_>) -> Result<Option<RelocTables>, RelocReject> {
    let dynamic = (0..hdr.phnum)
        .filter_map(|i| ph_at(elf, hdr, i))
        .find(|&ph| rd32(elf, ph) == PT_DYNAMIC)
        .map(|ph| (rd64(elf, ph + 16) as usize, rd64(elf, ph + 40) as usize));
    let Some((dyn_va, dyn_len)) = dynamic else { return Ok(None) };
    let dyn_len = dyn_len - dyn_len % DYN_ENT;
    if !in_file_backed(elf, hdr, dyn_va, dyn_len) {
        return Err(RelocReject::Table);
    }
    let (mut rela, mut relasz, mut relaent) = (None, 0usize, RELA_ENT);
    let (mut relr, mut relrsz, mut relrent) = (None, 0usize, RELR_ENT);
    let mut e = [0u8; DYN_ENT];
    for k in 0..dyn_len / DYN_ENT {
        let at = dyn_va.checked_add(k * DYN_ENT).ok_or(RelocReject::Table)?;
        if !read(at, &mut e) {
            return Err(RelocReject::Table);
        }
        let (tag, val) = (rd64(&e, 0), rd64(&e, 8));
        match tag {
            DT_NULL => break,
            DT_RELA => rela = Some(val as usize),
            DT_RELASZ => relasz = val as usize,
            DT_RELAENT => relaent = val as usize,
            DT_RELR => relr = Some(val as usize),
            DT_RELRSZ => relrsz = val as usize,
            DT_RELRENT => relrent = val as usize,
            DT_FLAGS if val & DF_TEXTREL == 0 => {}
            DT_NEEDED | DT_PLTRELSZ | DT_REL | DT_RELSZ | DT_TEXTREL | DT_JMPREL | DT_FLAGS => {
                return Err(RelocReject::Form(tag));
            }
            _ => {}
        }
    }
    if relasz == 0 && relrsz == 0 {
        return Ok(None);
    }
    let rela_ok = relasz == 0
        || rela.is_some_and(|t| relaent == RELA_ENT && relasz % RELA_ENT == 0 && in_file_backed(elf, hdr, t, relasz));
    let relr_ok = relrsz == 0
        || relr.is_some_and(|t| relrent == RELR_ENT && relrsz % RELR_ENT == 0 && in_file_backed(elf, hdr, t, relrsz));
    if !rela_ok || !relr_ok {
        return Err(RelocReject::Table);
    }
    Ok(Some(RelocTables { rela: rela.unwrap_or(0), relasz, relr: relr.unwrap_or(0), relrsz }))
}

/// Every dynamic relocation of a native `ET_DYN` image, in table order: `f(va, addend, read)` with the link address
/// of the relocated word and, for an `Elf64_Rela`, its addend (`None` for an entry of the `DT_RELR` table, whose
/// addend is the word's own contents). Each `Elf64_Rela` is `machine`'s `R_*_RELATIVE`. Returns how many there were.
/// A foreign or fixed-address image has none. Canary `elf-reloc-type-canary`: any type passes.
fn each_reloc(
    elf: &[u8],
    hdr: ElfHeader,
    machine: u16,
    native: bool,
    read: &mut RelocRead<'_>,
    f: &mut dyn FnMut(usize, Option<u64>, &mut RelocRead<'_>) -> Result<(), RelocReject>,
) -> Result<usize, RelocReject> {
    if !native || hdr.e_type != ET_DYN {
        return Ok(0);
    }
    let Some(t) = reloc_tables(elf, hdr, read)? else { return Ok(0) };
    let relative = relative_type(machine);
    let mut count = 0usize;
    let mut buf = [0u8; 16 * RELA_ENT];
    let mut done = 0usize;
    while done < t.relasz {
        let n = buf.len().min(t.relasz - done);
        let at = t.rela.checked_add(done).ok_or(RelocReject::Table)?;
        if !read(at, &mut buf[..n]) {
            return Err(RelocReject::Table);
        }
        for r in buf[..n].chunks_exact(RELA_ENT) {
            let (offset, ty, addend) = (rd64(r, 0), rd64(r, 8) as u32, rd64(r, 16));
            if ty != relative && !cfg!(feature = "elf-reloc-type-canary") {
                return Err(RelocReject::Type(ty));
            }
            f(usize::try_from(offset).map_err(|_| RelocReject::Target(offset))?, Some(addend), read)?;
            count += 1;
        }
        done += n;
    }
    let mut words = [0u8; 16 * RELR_ENT];
    let (mut done, mut next) = (0usize, 0usize);
    while done < t.relrsz {
        let n = words.len().min(t.relrsz - done);
        let at = t.relr.checked_add(done).ok_or(RelocReject::Table)?;
        if !read(at, &mut words[..n]) {
            return Err(RelocReject::Table);
        }
        for w in words[..n].chunks_exact(RELR_ENT) {
            let entry = rd64(w, 0);
            if entry & 1 == 0 {
                let va = usize::try_from(entry).map_err(|_| RelocReject::Target(entry))?;
                f(va, None, read)?;
                count += 1;
                next = va.checked_add(RELR_ENT).ok_or(RelocReject::Target(entry))?;
            } else {
                for bit in 1..64usize {
                    if entry >> bit & 1 != 0 {
                        let va = (bit - 1)
                            .checked_mul(RELR_ENT)
                            .and_then(|o| next.checked_add(o))
                            .ok_or(RelocReject::Target(entry))?;
                        f(va, None, read)?;
                        count += 1;
                    }
                }
                next = next.checked_add(63 * RELR_ENT).ok_or(RelocReject::Target(entry))?;
            }
        }
        done += n;
    }
    Ok(count)
}

/// Native `ET_DYN` only. Every dynamic relocation, `Elf64_Rela` or `DT_RELR`, is `machine`'s
/// `R_*_RELATIVE` on a word of a writable segment, and the dynamic table names no other
/// kind. `read(va, buf)` copies the loaded bytes at `va` into `buf`, and
/// returns false when they are not all there ([`read_loaded`] for a whole
/// file). A foreign or fixed-address image is not relocated, so it is not
/// read. Returns the count on
/// success. Canary `elf-reloc-type-canary`: any type passes.
pub fn check_relocs(
    elf: &[u8],
    hdr: ElfHeader,
    machine: u16,
    native: bool,
    read: &mut RelocRead<'_>,
) -> Result<usize, RelocReject> {
    each_reloc(elf, hdr, machine, native, read, &mut |va, _, _| {
        if in_writable(elf, hdr, va as u64, 8) { Ok(()) } else { Err(RelocReject::Target(va as u64)) }
    })
}

/// Move a checked native `ET_DYN` image by `delta`: each relocated word becomes its target's address plus `delta`
/// (`addend + delta` for an `Elf64_Rela`, the word's contents plus `delta` for a `DT_RELR` entry, read through
/// `read` at the link address). `write(va + delta, word)` stores it, and returns false when it cannot. The image
/// is relocated before it is sealed read-only, and only words of writable segments are written: text is the same
/// bytes at every displacement. Returns how many words were written; 0 for a `delta` of 0.
pub fn apply_relocs(
    elf: &[u8],
    hdr: ElfHeader,
    machine: u16,
    delta: usize,
    read: &mut RelocRead<'_>,
    write: &mut dyn FnMut(usize, u64) -> bool,
) -> Result<usize, RelocReject> {
    if delta == 0 {
        return Ok(0);
    }
    each_reloc(elf, hdr, machine, true, read, &mut |va, addend, read| {
        if !in_writable(elf, hdr, va as u64, 8) {
            return Err(RelocReject::Target(va as u64));
        }
        let word = match addend {
            Some(a) => a,
            None => {
                let mut old = [0u8; 8];
                if !read(va, &mut old) {
                    return Err(RelocReject::Table);
                }
                u64::from_le_bytes(old)
            }
        };
        let at = va.checked_add(delta).ok_or(RelocReject::Target(va as u64))?;
        if write(at, word.wrapping_add(delta as u64)) { Ok(()) } else { Err(RelocReject::Target(va as u64)) }
    })
}

/// [`check_relocs`] `read` for a whole image in `elf`. Copies the bytes at
/// `va` from the one file-backed `PT_LOAD` that holds all of them.
pub fn read_loaded(elf: &[u8], hdr: ElfHeader, va: usize, out: &mut [u8]) -> bool {
    for ph in (0..hdr.phnum).filter_map(|i| ph_at(elf, hdr, i)) {
        let (off, seg_va, filesz) = (rd64(elf, ph + 8) as usize, rd64(elf, ph + 16) as usize, rd64(elf, ph + 32) as usize);
        if rd32(elf, ph) != PT_LOAD || va < seg_va || va - seg_va >= filesz || out.len() > filesz - (va - seg_va) {
            continue;
        }
        let Some(src) = off.checked_add(va - seg_va).and_then(|s| elf.get(s..s.checked_add(out.len())?)) else {
            return false;
        };
        out.copy_from_slice(src);
        return true;
    }
    false
}
