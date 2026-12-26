// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Request ids and response layouts. The kernel keeps the loader's physical base ([`Snapshot::image_phys`]) and runs from that address.
//! An id marked `[verify]` was not checked against `limine.h`. Responses are read through [`VirtMem`]. Nothing here casts a response to a struct.

/// Limine's common request magic. [verify]
pub const COMMON_MAGIC: [u64; 2] = [0xc7b1_dd30_df4c_8b88, 0x0a82_e883_a194_f07b];

/// First two words of the base-revision tag. The third word is the revision. [verify]
pub const BASE_REVISION_MAGIC: [u64; 2] = [0xf956_2b2d_5c95_a6c8, 0x6a7b_3849_4453_6bdc];
/// Base revision this kernel is written against. [verify]
pub const BASE_REVISION: u64 = 3;

/// Marker words for `.limine_requests_start`. The loader scans that section and nowhere else. [verify]
pub const REQUESTS_START_MARKER: [u64; 4] = [
    0xf6b8_f4b3_9de7_d1ae,
    0xfab9_1a69_40fc_b9cf,
    0x785c_6ed0_15d3_e316,
    0x181e_920a_7852_b9d9,
];
/// Marker words for `.limine_requests_end`. [verify]
pub const REQUESTS_END_MARKER: [u64; 2] = [0xadc0_e053_1bb1_0d03, 0x9572_709f_3176_4c62];

pub const fn request_id(a: u64, b: u64) -> [u64; 4] {
    [COMMON_MAGIC[0], COMMON_MAGIC[1], a, b]
}

/// Request ids. Each one still needs a check against `limine.h`. [verify]
pub const ID_MEMMAP: [u64; 4] = request_id(0x67cf_3d9d_378a_806f, 0xe304_acdf_c50c_3c62);
pub const ID_HHDM: [u64; 4] = request_id(0x48dc_f1cb_8ad2_b852, 0x6398_4e95_9a98_244b);
pub const ID_FRAMEBUFFER: [u64; 4] = request_id(0x9d58_27dc_d881_dd75, 0xa314_8604_f6fa_b11b);
pub const ID_RSDP: [u64; 4] = request_id(0xc5e7_7b6b_397e_7b43, 0x2763_7845_accd_cf3c);
pub const ID_SMBIOS: [u64; 4] = request_id(0x9e90_46f1_1e09_5391, 0xaa4a_520f_efbd_e5ee);
pub const ID_SMP: [u64; 4] = request_id(0x95a6_7b81_9a1b_857e, 0xa0b6_1b72_3b6a_73e0);
pub const ID_EFI_SYSTEM_TABLE: [u64; 4] = request_id(0x5ceb_a516_3eaa_f6d6, 0x0a69_8161_0cf6_5fcc);
pub const ID_KERNEL_ADDRESS: [u64; 4] = request_id(0x71ba_7686_3cc5_5f63, 0xb264_4a48_c516_a487);
/// Executable-file request: the kernel's own file.
pub const ID_EXECUTABLE_FILE: [u64; 4] = request_id(0xad97_e90e_83f1_ed67, 0x31eb_5d1c_5ff2_3b69);
/// Module request, the files named by `module_path:` in limine.conf.
/// Both words were checked in v10 `BOOTX64.EFI`, which compares them as immediates.
pub const ID_MODULE: [u64; 4] = request_id(0x3e7e_2797_02be_32af, 0xca1c_4f3b_d128_0cee);

/// `LIMINE_MEMMAP_*` types. [verify] A type this kernel does not know, from a newer spec, is treated as reserved.
pub const MEMMAP_USABLE: u64 = 0;
pub const MEMMAP_RESERVED: u64 = 1;
pub const MEMMAP_ACPI_RECLAIMABLE: u64 = 2;
pub const MEMMAP_ACPI_NVS: u64 = 3;
pub const MEMMAP_BAD_MEMORY: u64 = 4;
pub const MEMMAP_BOOTLOADER_RECLAIMABLE: u64 = 5;
pub const MEMMAP_EXECUTABLE_AND_MODULES: u64 = 6;
pub const MEMMAP_FRAMEBUFFER: u64 = 7;

/// Most seed bytes copied out of the EFI random-seed table. The pool takes at most this many.
pub use crate::ext::bootseed::MAX as EFI_SEED_MAX;
/// The loader's table is wiped over at most this many bytes; the size field is clamped to it.
pub const EFI_SEED_WIPE_MAX: u32 = 1024;
/// UEFI 2.x system-table signature, "IBI SYST".
const EFI_ST_SIGNATURE: u64 = 0x5453_5953_2049_4249;
/// `LINUX_EFI_RANDOM_SEED_TABLE_GUID` 1ce1e5bc-7ceb-42f2-81e5-8aadf180f57b in memory order. Loaders that follow
/// the Linux EFI stub's convention (systemd-boot, the stub itself) install it.
pub const EFI_RANDOM_SEED_GUID: [u8; 16] =
    [0xbc, 0xe5, 0xe1, 0x1c, 0xeb, 0x7c, 0xf2, 0x42, 0x81, 0xe5, 0x8a, 0xad, 0xf1, 0x80, 0xf5, 0x7b];
const MAX_CONFIG_TABLES: u64 = 512;

/// How far below the link address the loader's virtual base may sit. The ELF headers live in front of the first section.
pub const MAX_HEADERS_BEFORE_IMAGE: u64 = 0x10_0000;

/// Headroom over what QEMU's loader actually returns: a few dozen entries.
pub const MAX_MMAP: usize = 256;
pub const MAX_CPUS: usize = azos_limits::NR_CPUS;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MmapEntry {
    pub base: u64,
    pub length: u64,
    pub kind: u64,
}

/// Framebuffer the loader programmed. `phys` is already a physical address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FbInfo {
    pub phys: u64,
    pub width: u64,
    pub height: u64,
    pub pitch: u64,
    pub bpp: u16,
    pub red_size: u8,
    pub red_shift: u8,
    pub green_size: u8,
    pub green_shift: u8,
    pub blue_size: u8,
    pub blue_shift: u8,
}

impl FbInfo {
    pub const fn bytes(&self) -> u64 {
        self.pitch.saturating_mul(self.height)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmpInfo {
    pub bsp_lapic_id: u32,
    pub x2apic: bool,
    /// CPUs the loader reported. The count may be higher than `MAX_CPUS`.
    pub count: u64,
    /// LAPIC ids for the first `min(count, MAX_CPUS)` CPUs, in the loader's order.
    pub lapic_ids: [u32; MAX_CPUS],
}

impl SmpInfo {
    pub const EMPTY: SmpInfo = SmpInfo { bsp_lapic_id: 0, x2apic: false, count: 0, lapic_ids: [0; MAX_CPUS] };

    pub fn listed(&self) -> &[u32] {
        &self.lapic_ids[..self.count.min(MAX_CPUS as u64) as usize]
    }

    /// Reported past `MAX_CPUS`: neither read nor listed.
    pub fn over_limit(&self) -> u64 {
        self.count.saturating_sub(MAX_CPUS as u64)
    }
}

/// Copied out of bootloader memory. Boot later gives that memory back, or reserves it.
#[derive(Clone, Copy, Debug)]
pub struct Snapshot {
    pub loaded_revision: u64,
    pub hhdm: u64,
    pub kernel_phys: u64,
    pub kernel_virt: u64,
    /// Physical address where the loader placed the image's link address.
    pub image_phys: u64,
    pub memmap: [MmapEntry; MAX_MMAP],
    pub n_memmap: usize,
    /// Physical address of the ACPI RSDP. 0 means the loader found none.
    pub rsdp: u64,
    /// Physical address of an SMBIOS entry point. 0 means none.
    pub smbios32: u64,
    pub smbios64: u64,
    pub fb: Option<FbInfo>,
    /// Framebuffers the loader reported. Only the first one is kept.
    pub fb_count: u64,
    pub smp: Option<SmpInfo>,
    pub efi_seed: Option<EfiSeed>,
    /// GPT GUIDs of the disk and the partition the kernel's file is on, as on the medium. Zero where the disk has none. `None`: it is on no disk.
    pub boot_part: Option<([u8; 16], [u8; 16])>,
    /// `(physical address, bytes)`, in the loader's order.
    pub modules: [(u64, u64); super::bootinfo::MAX_MODULES],
    pub n_modules: usize,
    pub modules_dropped: u64,
    /// Why an optional response was dropped. Boot continues without it.
    pub fb_error: Option<&'static str>,
    pub smp_error: Option<&'static str>,
    pub module_error: Option<&'static str>,
    pub efi_seed_error: Option<&'static str>,
}

/// The loader's EFI random-seed table, copied. The caller wipes `wipe_len` bytes at `bits_phys` once it has the copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EfiSeed {
    pub bytes: [u8; EFI_SEED_MAX],
    pub len: usize,
    pub bits_phys: u64,
    pub wipe_len: u32,
}

impl Snapshot {
    pub const EMPTY: Snapshot = Snapshot {
        loaded_revision: 0,
        hhdm: 0,
        kernel_phys: 0,
        kernel_virt: 0,
        image_phys: 0,
        memmap: [MmapEntry { base: 0, length: 0, kind: 0 }; MAX_MMAP],
        n_memmap: 0,
        rsdp: 0,
        smbios32: 0,
        smbios64: 0,
        fb: None,
        fb_count: 0,
        smp: None,
        efi_seed: None,
        boot_part: None,
        modules: [(0, 0); super::bootinfo::MAX_MODULES],
        n_modules: 0,
        modules_dropped: 0,
        fb_error: None,
        smp_error: None,
        module_error: None,
        efi_seed_error: None,
    };

    pub fn memmap(&self) -> &[MmapEntry] {
        &self.memmap[..self.n_memmap]
    }

    pub fn modules(&self) -> &[(u64, u64)] {
        &self.modules[..self.n_modules]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The base-revision tag is not Limine's, so this loader did not start the kernel.
    NotLimine,
    UnsupportedRevision,
    NoMemmap,
    NoHhdm,
    NoKernelAddress,
    /// The image was slid (KASLR). It is position-dependent and cannot run there.
    KernelMoved,
    Bad(&'static str),
}

/// `read` returns `len` bytes at `va`, or `None` if any byte in that range is unmapped.
pub trait VirtMem {
    fn read(&self, va: u64, len: usize) -> Option<&[u8]>;
}

fn u64_at<M: VirtMem>(m: &M, va: u64) -> Option<u64> {
    let b = m.read(va, 8)?;
    Some(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}
fn u32_at<M: VirtMem>(m: &M, va: u64) -> Option<u32> {
    let b = m.read(va, 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
fn u16_at<M: VirtMem>(m: &M, va: u64) -> Option<u16> {
    let b = m.read(va, 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}
fn u8_at<M: VirtMem>(m: &M, va: u64) -> Option<u8> {
    m.read(va, 1).map(|b| b[0])
}

/// Word 2 is 0 when the revision we asked for is supported. Word 1 is the loaded revision.
/// A loader older than that field leaves the magic in word 1, and the revision is 0. [verify]
pub fn check_base_revision(words: [u64; 3]) -> Result<u64, Error> {
    if words[0] != BASE_REVISION_MAGIC[0] {
        return Err(Error::NotLimine);
    }
    if words[2] != 0 {
        return Err(Error::UnsupportedRevision);
    }
    Ok(if words[1] == BASE_REVISION_MAGIC[1] { 0 } else { words[1] })
}

/// At base revision 3 a firmware-table address is physical. Older loaders return an HHDM virtual address.
/// Subtract `hhdm` when the value sits at or above it.
pub fn normalize_pa(addr: u64, hhdm: u64) -> u64 {
    if addr != 0 && hhdm != 0 && addr >= hhdm { addr - hhdm } else { addr }
}

/// Whether the loader maps a memory-map region of this type into the HHDM. At base revision 3 only these four
/// types are mapped, and nothing else, not even below 4 GiB. Firmware tables usually sit in the others.
pub const fn hhdm_maps(kind: u64) -> bool {
    matches!(kind, MEMMAP_USABLE | MEMMAP_BOOTLOADER_RECLAIMABLE | MEMMAP_EXECUTABLE_AND_MODULES | MEMMAP_FRAMEBUFFER)
}

/// True when every byte of `[pa, pa + len)` lies in memory-map regions the loader maps into the HHDM.
/// Regions may be adjacent; the range may span several.
pub fn hhdm_covers(map: &[MmapEntry], pa: u64, len: u64) -> bool {
    let Some(end) = pa.checked_add(len) else { return false };
    let mut at = pa;
    while at < end {
        let region = map.iter().find(|e| hhdm_maps(e.kind) && e.base <= at && at - e.base < e.length);
        let Some(e) = region else { return false };
        at = e.base + e.length;
    }
    true
}

/// Bootloader-reclaimable, executable-and-modules, and framebuffer stay reserved.
/// Parked APs are still running in the first two, and the framebuffer is device memory.
pub fn e820_kind(kind: u64) -> u32 {
    use super::bootinfo::{E820_ACPI, E820_NVS, E820_RAM, E820_RESERVED, E820_UNUSABLE};
    match kind {
        MEMMAP_USABLE => E820_RAM,
        MEMMAP_ACPI_RECLAIMABLE => E820_ACPI,
        MEMMAP_ACPI_NVS => E820_NVS,
        MEMMAP_BAD_MEMORY => E820_UNUSABLE,
        _ => E820_RESERVED,
    }
}

/// Adjacent ranges of the same type are merged. The loader splits RAM around memory it still owns.
/// Returns `(stored, dropped)`.
pub fn to_e820(map: &[MmapEntry], out: &mut [super::bootinfo::MemEntry]) -> (usize, usize) {
    use super::bootinfo::MemEntry;
    let (mut n, mut dropped) = (0usize, 0usize);
    for e in map.iter().filter(|e| e.length != 0) {
        let kind = e820_kind(e.kind);
        if n > 0 && out[n - 1].kind == kind && out[n - 1].addr.saturating_add(out[n - 1].size) == e.base {
            out[n - 1].size = out[n - 1].size.saturating_add(e.length);
        } else if n < out.len() {
            out[n] = MemEntry { addr: e.base, size: e.length, kind, reserved: 0 };
            n += 1;
        } else {
            dropped += 1;
        }
    }
    (n, dropped)
}

/// Response pointers once the loader has run. 0 means that request went unanswered. Includes the base-revision words.
#[derive(Clone, Copy, Debug, Default)]
pub struct Responses {
    pub base_revision: [u64; 3],
    pub memmap: u64,
    pub hhdm: u64,
    pub framebuffer: u64,
    pub rsdp: u64,
    pub smbios: u64,
    pub smp: u64,
    pub kernel_address: u64,
    pub module: u64,
    pub efi_system_table: u64,
    pub executable_file: u64,
}

fn parse_memmap<M: VirtMem>(m: &M, resp: u64, snap: &mut Snapshot) -> Result<(), Error> {
    // memmap response: revision at 0, entry_count at 8, array of entry pointers at 16
    let count = u64_at(m, resp + 8).ok_or(Error::Bad("memmap response"))?;
    let arr = u64_at(m, resp + 16).ok_or(Error::Bad("memmap response"))?;
    if count == 0 || count as usize > MAX_MMAP || arr == 0 {
        return Err(Error::Bad("memmap entry count"));
    }
    for i in 0..count {
        let p = u64_at(m, arr + i * 8).filter(|&p| p != 0).ok_or(Error::Bad("memmap entry pointer"))?;
        // entry: base at 0, length at 8, type at 16
        let base = u64_at(m, p).ok_or(Error::Bad("memmap entry"))?;
        let length = u64_at(m, p + 8).ok_or(Error::Bad("memmap entry"))?;
        let kind = u64_at(m, p + 16).ok_or(Error::Bad("memmap entry"))?;
        if base.checked_add(length).is_none() {
            return Err(Error::Bad("memmap entry wraps"));
        }
        snap.memmap[i as usize] = MmapEntry { base, length, kind };
    }
    snap.n_memmap = count as usize;
    Ok(())
}

fn parse_framebuffer<M: VirtMem>(m: &M, resp: u64, hhdm: u64, snap: &mut Snapshot) -> Result<(), Error> {
    // framebuffer response: revision at 0, count at 8, array of pointers at 16
    let count = u64_at(m, resp + 8).ok_or(Error::Bad("framebuffer response"))?;
    snap.fb_count = count;
    if count == 0 {
        return Ok(());
    }
    let arr = u64_at(m, resp + 16).ok_or(Error::Bad("framebuffer response"))?;
    let p = u64_at(m, arr).filter(|&p| p != 0).ok_or(Error::Bad("framebuffer pointer"))?;
    // framebuffer: address 0, width 8, height 16, pitch 24, bpp (u16) 32,
    // memory_model 34, red size/shift 35/36, green 37/38, blue 39/40. [verify]
    let rd = |off: u64| u64_at(m, p + off).ok_or(Error::Bad("framebuffer"));
    let (address, width, height, pitch) = (rd(0)?, rd(8)?, rd(16)?, rd(24)?);
    let bpp = u16_at(m, p + 32).ok_or(Error::Bad("framebuffer"))?;
    let model = u8_at(m, p + 34).ok_or(Error::Bad("framebuffer"))?;
    let mut c = [0u8; 6];
    for (i, slot) in c.iter_mut().enumerate() {
        *slot = u8_at(m, p + 35 + i as u64).ok_or(Error::Bad("framebuffer"))?;
    }
    if model != 1 {
        return Err(Error::Bad("framebuffer memory model is not RGB"));
    }
    if width == 0 || height == 0 || !matches!(bpp, 15 | 16 | 24 | 32) {
        return Err(Error::Bad("framebuffer geometry"));
    }
    let row = width.checked_mul(bpp.div_ceil(8) as u64).ok_or(Error::Bad("framebuffer geometry"))?;
    if pitch < row || pitch.checked_mul(height).is_none() {
        return Err(Error::Bad("framebuffer pitch"));
    }
    if address < hhdm || address - hhdm == 0 {
        return Err(Error::Bad("framebuffer address below the HHDM"));
    }
    snap.fb = Some(FbInfo {
        phys: address - hhdm,
        width,
        height,
        pitch,
        bpp,
        red_size: c[0],
        red_shift: c[1],
        green_size: c[2],
        green_shift: c[3],
        blue_size: c[4],
        blue_shift: c[5],
    });
    Ok(())
}

/// Writes in place: `lapic_ids` is `NR_CPUS` words.
fn parse_smp<M: VirtMem>(m: &M, resp: u64, info: &mut SmpInfo) -> Result<(), Error> {
    // smp response: revision at 0, flags (u32) at 8, bsp_lapic_id (u32) at 12, cpu_count at 16,
    // cpu pointer array at 24. smp info: processor_id (u32) at 0, lapic_id (u32) at 4.
    let flags = u32_at(m, resp + 8).ok_or(Error::Bad("smp response"))?;
    let bsp = u32_at(m, resp + 12).ok_or(Error::Bad("smp response"))?;
    let count = u64_at(m, resp + 16).ok_or(Error::Bad("smp response"))?;
    let arr = u64_at(m, resp + 24).ok_or(Error::Bad("smp response"))?;
    if count == 0 || arr == 0 {
        return Err(Error::Bad("smp cpu count"));
    }
    (info.bsp_lapic_id, info.x2apic, info.count) = (bsp, flags & 1 != 0, count);
    for i in 0..count.min(MAX_CPUS as u64) {
        let p = u64_at(m, arr + i * 8).filter(|&p| p != 0).ok_or(Error::Bad("smp cpu pointer"))?;
        info.lapic_ids[i as usize] = u32_at(m, p + 4).ok_or(Error::Bad("smp cpu"))?;
    }
    Ok(())
}

fn parse_modules<M: VirtMem>(m: &M, resp: u64, hhdm: u64, snap: &mut Snapshot) -> Result<(), Error> {
    // module response: revision at 0, module_count at 8, pointer array at 16.
    // file: revision at 0, address at 8, size at 16. Path and media fields follow and are left unread.
    let count = u64_at(m, resp + 8).ok_or(Error::Bad("module response"))?;
    if count == 0 {
        return Ok(());
    }
    let arr = u64_at(m, resp + 16).filter(|&a| a != 0).ok_or(Error::Bad("module response"))?;
    let keep = count.min(snap.modules.len() as u64);
    for i in 0..keep {
        let p = u64_at(m, arr + i * 8).filter(|&p| p != 0).ok_or(Error::Bad("module pointer"))?;
        let address = u64_at(m, p + 8).ok_or(Error::Bad("module"))?;
        let size = u64_at(m, p + 16).ok_or(Error::Bad("module"))?;
        let pa = normalize_pa(address, hhdm);
        if size == 0 || pa == 0 || pa.checked_add(size).is_none() {
            return Err(Error::Bad("module address or size"));
        }
        snap.modules[i as usize] = (pa, size);
    }
    snap.n_modules = keep as usize;
    snap.modules_dropped = count - keep;
    Ok(())
}

/// `LIMINE_MEDIA_TYPE_TFTP`.
const MEDIA_TYPE_TFTP: u32 = 2;

/// `gpt_disk_uuid` and `gpt_part_uuid` of the kernel's file: response pointer at 8, then the fields at 64 and 80 of `limine_file`. Zero on a medium without a GPT.
/// `None` for a file that came over the network (`media_type`, at 40). The loader does not tell a RAM disk from a disk.
fn parse_boot_part<M: VirtMem>(m: &M, resp: u64) -> Option<([u8; 16], [u8; 16])> {
    let file = u64_at(m, resp.checked_add(8)?).filter(|&p| p != 0)?;
    let guid = |at: u64| -> Option<[u8; 16]> { m.read(file.checked_add(at)?, 16)?.try_into().ok() };
    let (disk, part) = (guid(64)?, guid(80)?);
    let media_type = u32_at(m, file.checked_add(40)?)?;
    (media_type != MEDIA_TYPE_TFTP).then_some((disk, part))
}

/// `len` bytes at physical `pa` through the loader's HHDM, only where the loader maps it.
fn hhdm_read<'a, M: VirtMem>(m: &'a M, map: &[MmapEntry], hhdm: u64, pa: u64, len: u64) -> Result<&'a [u8], Error> {
    if !hhdm_covers(map, pa, len) {
        return Err(Error::Bad("efi table not mapped by the loader"));
    }
    let va = hhdm.checked_add(pa).ok_or(Error::Bad("efi table address"))?;
    m.read(va, len as usize).ok_or(Error::Bad("efi table"))
}

/// The loader's EFI system table, then its configuration tables, then the Linux random-seed table.
/// `Ok(None)` when the firmware lists no such table. Each range is read only where the loader maps the HHDM
/// (`hhdm_covers`): firmware tables normally sit in reserved or runtime memory, which it leaves unmapped.
fn parse_efi_seed<M: VirtMem>(m: &M, map: &[MmapEntry], resp: u64, hhdm: u64) -> Result<Option<EfiSeed>, Error> {
    let read = |pa: u64, len: u64| hhdm_read(m, map, hhdm, pa, len);
    let word = |pa: u64| read(pa, 8).map(|b| u64::from_le_bytes(b.try_into().unwrap_or([0; 8])));
    // efi system table response: revision at 0, address at 8
    let st = normalize_pa(u64_at(m, resp + 8).ok_or(Error::Bad("efi system table response"))?, hhdm);
    if st == 0 {
        return Err(Error::Bad("efi system table address"));
    }
    // system table: signature at 0, NumberOfTableEntries at 104, ConfigurationTable at 112
    if word(st)? != EFI_ST_SIGNATURE {
        return Err(Error::Bad("efi system table signature"));
    }
    let n = word(st + 104)?;
    let tables = word(st + 112)?;
    if n == 0 || n > MAX_CONFIG_TABLES || tables == 0 {
        return Ok(None);
    }
    // configuration table entry: GUID at 0, VendorTable at 16, 24 bytes each
    let entries = read(tables, n * 24).map_err(|_| Error::Bad("efi configuration table"))?;
    for e in entries.chunks_exact(24) {
        if e[..16] != EFI_RANDOM_SEED_GUID {
            continue;
        }
        let vendor = u64::from_le_bytes(e[16..24].try_into().unwrap_or([0; 8]));
        if vendor == 0 {
            return Err(Error::Bad("efi random seed table address"));
        }
        // linux_efi_random_seed: size (u32) at 0, bits at 4
        let head = read(vendor, 4).map_err(|_| Error::Bad("efi random seed table"))?;
        let size = u32::from_le_bytes(head.try_into().unwrap_or([0; 4])).min(EFI_SEED_WIPE_MAX);
        let take = (size as usize).min(EFI_SEED_MAX);
        if take == 0 {
            return Ok(None);
        }
        let all = read(vendor, 4 + size as u64).map_err(|_| Error::Bad("efi random seed table"))?;
        let mut bytes = [0u8; EFI_SEED_MAX];
        bytes[..take].copy_from_slice(&all[4..4 + take]);
        return Ok(Some(EfiSeed { bytes, len: take, bits_phys: vendor + 4, wipe_len: size }));
    }
    Ok(None)
}

/// The memory map, the HHDM, and the kernel address are required. Anything else stays empty when the loader omitted it.
/// `link_virt` is `_text_start`: `KERNEL_VA_OFFSET` plus the link base from the script.
/// Fills `snap` in place, which is partial on an error: by value it would be copied on the boot stack.
pub fn parse_into<M: VirtMem>(m: &M, r: &Responses, link_virt: u64, snap: &mut Snapshot) -> Result<(), Error> {
    *snap = Snapshot::EMPTY;
    snap.loaded_revision = check_base_revision(r.base_revision)?;

    if r.hhdm == 0 {
        return Err(Error::NoHhdm);
    }
    snap.hhdm = u64_at(m, r.hhdm + 8).filter(|&h| h != 0).ok_or(Error::Bad("hhdm response"))?;

    if r.kernel_address == 0 {
        return Err(Error::NoKernelAddress);
    }
    // kernel-address response: revision at 0, physical_base at 8, virtual_base at 16
    snap.kernel_phys = u64_at(m, r.kernel_address + 8).ok_or(Error::Bad("kernel address response"))?;
    snap.kernel_virt = u64_at(m, r.kernel_address + 16).ok_or(Error::Bad("kernel address response"))?;
    // The loader's virtual base is the link address, or a little below it where the ELF headers sit.
    // Any larger gap is a KASLR slide.
    if snap.kernel_virt > link_virt || link_virt - snap.kernel_virt >= MAX_HEADERS_BEFORE_IMAGE {
        return Err(Error::KernelMoved);
    }
    snap.image_phys = snap.kernel_phys + (link_virt - snap.kernel_virt);

    if r.memmap == 0 {
        return Err(Error::NoMemmap);
    }
    parse_memmap(m, r.memmap, snap)?;

    if r.rsdp != 0 {
        // rsdp response: revision at 0, address at 8
        let a = u64_at(m, r.rsdp + 8).ok_or(Error::Bad("rsdp response"))?;
        snap.rsdp = normalize_pa(a, snap.hhdm);
    }
    if r.smbios != 0 {
        // smbios response: revision at 0, entry_32 at 8, entry_64 at 16
        let a32 = u64_at(m, r.smbios + 8).ok_or(Error::Bad("smbios response"))?;
        let a64 = u64_at(m, r.smbios + 16).ok_or(Error::Bad("smbios response"))?;
        snap.smbios32 = normalize_pa(a32, snap.hhdm);
        snap.smbios64 = normalize_pa(a64, snap.hhdm);
    }
    // A bad optional answer is dropped. The reason string is kept for the log.
    if r.framebuffer != 0 {
        if let Err(Error::Bad(why)) = parse_framebuffer(m, r.framebuffer, snap.hhdm, snap) {
            snap.fb = None;
            snap.fb_error = Some(why);
        }
    }
    if r.smp != 0 {
        if let Err(e) = parse_smp(m, r.smp, snap.smp.insert(SmpInfo::EMPTY)) {
            snap.smp = None;
            if let Error::Bad(why) = e {
                snap.smp_error = Some(why);
            }
        }
    }
    if r.module != 0 {
        if let Err(Error::Bad(why)) = parse_modules(m, r.module, snap.hhdm, snap) {
            snap.n_modules = 0;
            snap.module_error = Some(why);
        }
    }
    if r.executable_file != 0 {
        snap.boot_part = parse_boot_part(m, r.executable_file);
    }
    if r.efi_system_table != 0 {
        match parse_efi_seed(m, snap.memmap(), r.efi_system_table, snap.hhdm) {
            Ok(seed) => snap.efi_seed = seed,
            Err(Error::Bad(why)) => snap.efi_seed_error = Some(why),
            Err(_) => {}
        }
    }
    Ok(())
}
