// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! MBR and GPT partition tables. A volume finds its partitions here, and the
//! block layer publishes from the same parse. What the checks accept is
//! written up in `azos_drv_block::partition`.
//!
//! It uses nothing but `core`, so a host test can pull it in with `#[path]`.


pub const SECTOR: usize = 512;

/// Partitions the kernel will publish. A topology cannot name more than this.
pub const MAX_PARTS: usize = 16;

/// GPT entries read at most. UEFI's minimum array is 128 entries of 128 bytes.
pub const GPT_MAX_ENTRIES: u32 = 128;

/// MBR type byte for a Linux swap partition.
pub const MBR_SWAP: u8 = 0x82;

/// Linux swap GPT type, 0657FD6D-A4AB-43C4-84E5-0933C86F1BC8, in the order an
/// entry stores it (the first three fields are little-endian).
pub const GPT_SWAP_GUID: [u8; 16] =
    [0x6D, 0xFD, 0x57, 0x06, 0xAB, 0xA4, 0xC4, 0x43, 0x84, 0xE5, 0x09, 0x33, 0xC8, 0x6F, 0x1B, 0xC8];

/// AzOS records GPT type, 653ED7AA-51CA-43D8-9AF7-54775962C612, in on-disk
/// order (the first three fields are little-endian).
pub const GPT_RECORDS_GUID: [u8; 16] =
    [0xAA, 0xD7, 0x3E, 0x65, 0xCA, 0x51, 0xD8, 0x43, 0x9A, 0xF7, 0x54, 0x77, 0x59, 0x62, 0xC6, 0x12];

/// `mbr_type` written for a [`GPT_RECORDS_GUID`] entry. `0xEE` is the
/// protective MBR type, and an MBR that contains it is parsed as GPT, so a
/// real MBR partition never carries this value.
pub const MBR_RECORDS: u8 = 0xEE;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scheme {
    /// No table. A bare filesystem, or a medium with nothing on it.
    None,
    Mbr,
    Gpt,
}

/// `sectors` sectors of 512 bytes, starting at LBA `start`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Partition {
    pub start: u64,
    pub sectors: u64,
    /// MBR type byte. A GPT entry stores 0, or [`MBR_SWAP`] / [`MBR_RECORDS`]
    /// when its type GUID is the swap or records GUID.
    pub mbr_type: u8,
}

impl Partition {
    /// Swap, from either an MBR type byte or a GPT type GUID.
    pub const fn is_swap(&self) -> bool {
        self.mbr_type == MBR_SWAP
    }
    /// AzOS records partition. GPT only. An MBR parse never sets [`MBR_RECORDS`].
    pub const fn is_records(&self) -> bool {
        self.mbr_type == MBR_RECORDS
    }
}

const NO_PART: Partition = Partition { start: 0, sectors: 0, mbr_type: 0 };

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Table {
    pub scheme: Scheme,
    pub parts: [Partition; MAX_PARTS],
    pub count: usize,
}

impl Table {
    const fn empty(scheme: Scheme) -> Self {
        Table { scheme, parts: [NO_PART; MAX_PARTS], count: 0 }
    }
    pub fn get(&self, i: usize) -> Option<Partition> {
        if i < self.count { Some(self.parts[i]) } else { None }
    }
    pub fn swap_index(&self) -> Option<usize> {
        self.parts[..self.count].iter().position(Partition::is_swap)
    }
    pub fn records_index(&self) -> Option<usize> {
        self.parts[..self.count].iter().position(Partition::is_records)
    }
    fn push(&mut self, p: Partition) -> Result<(), PartError> {
        if self.count >= MAX_PARTS {
            return Err(PartError::TooMany);
        }
        self.parts[self.count] = p;
        self.count += 1;
        Ok(())
    }
}

/// Why a table that was actually present was rejected. No table at all is [`Scheme::None`], not an error.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PartError {
    /// The sector read failed.
    Io,
    /// An entry runs past the medium, starts at LBA 0, or is empty.
    OutOfRange,
    /// Two entries cover the same sector.
    Overlap,
    /// More used entries than [`MAX_PARTS`].
    TooMany,
    /// Protective MBR, but the GPT header is missing or malformed.
    BadGptHeader,
    /// Header CRC32 does not match the bytes on the sector.
    BadHeaderCrc,
    /// Entry-array CRC32 does not match.
    BadEntriesCrc,
    /// A second entry of type [`GPT_RECORDS_GUID`].
    TwoRecords,
    /// The backup header is not on the last sector, or it disagrees with the
    /// primary. See [`verify_backup`].
    BadBackup,
}

fn le16(b: &[u8], o: usize) -> u16 { u16::from_le_bytes([b[o], b[o + 1]]) }
fn le32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) }
fn le64(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}

/// CRC-32 with the IEEE 802.3 polynomial, reflected, which is the UEFI one.
/// Bitwise on purpose. It runs once at boot over at most 32 KiB, and a 1 KiB
/// lookup table would cost more than it saves.
pub fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    crc = !crc;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// LBA 0 looks like a FAT12/16/32 boot sector, so it is not a partition table.
///
/// Same checks a FAT driver makes before trusting a BPB. A jump, a power-of-two
/// sector size from 512 to 4096, a non-zero power-of-two cluster size, and the
/// bytes `FAT` at the FAT12/16 offset (54) or the FAT32 offset (82). MBR boot
/// code does not pass all four.
fn is_fat_boot_sector(s: &[u8; SECTOR]) -> bool {
    let jump = s[0] == 0xE9 || (s[0] == 0xEB && s[2] == 0x90);
    let bps = le16(s, 11);
    let spc = s[13];
    let bps_ok = (512..=4096).contains(&bps) && bps.is_power_of_two();
    let spc_ok = spc != 0 && spc.is_power_of_two();
    let fat_str = &s[54..57] == b"FAT" || &s[82..85] == b"FAT";
    jump && bps_ok && spc_ok && fat_str
}

fn accept(t: &mut Table, p: Partition, lo: u64, hi_excl: u64) -> Result<(), PartError> {
    let end = p.start.checked_add(p.sectors).ok_or(PartError::OutOfRange)?;
    if p.sectors == 0 || p.start < lo || end > hi_excl {
        return Err(PartError::OutOfRange);
    }
    for q in &t.parts[..t.count] {
        // `end` was checked just above, and each earlier entry was checked the same way, so neither add overflows.
        if p.start < q.start + q.sectors && q.start < end {
            return Err(PartError::Overlap);
        }
    }
    t.push(p)
}

/// Parse the table on a medium of `capacity` sectors. `read` fetches one.
///
/// A bad signature, a FAT boot sector, or a partition status other than
/// `0x00` or `0x80` comes back as [`Scheme::None`]. A table that is present
/// but broken is an error.
pub fn parse<F>(capacity: u64, read: &mut F) -> Result<Table, PartError>
where
    F: FnMut(u64, &mut [u8; SECTOR]) -> Result<(), ()>,
{
    let mut s0 = [0u8; SECTOR];
    read(0, &mut s0).map_err(|()| PartError::Io)?;
    if s0[510] != 0x55 || s0[511] != 0xAA || is_fat_boot_sector(&s0) {
        return Ok(Table::empty(Scheme::None));
    }
    // MBR partition entries start at byte 446.
    for i in 0..4 {
        let st = s0[446 + 16 * i];
        if st != 0x00 && st != 0x80 {
            return Ok(Table::empty(Scheme::None));
        }
    }
    if (0..4).any(|i| s0[446 + 16 * i + 4] == 0xEE) {
        return parse_gpt(capacity, read);
    }
    let mut t = Table::empty(Scheme::Mbr);
    for i in 0..4 {
        let e = &s0[446 + 16 * i..446 + 16 * (i + 1)];
        let ty = e[4];
        let start = le32(e, 8) as u64;
        let sectors = le32(e, 12) as u64;
        if ty == 0 && start == 0 && sectors == 0 {
            continue;
        }
        if ty == 0 {
            // Type 0 means unused only when the range is empty too. A range with type 0 is malformed.
            return Err(PartError::OutOfRange);
        }
        accept(&mut t, Partition { start, sectors, mbr_type: ty }, 1, capacity)?;
    }
    Ok(t)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct GptHeader {
    my_lba: u64,
    alternate_lba: u64,
    first_usable: u64,
    last_usable: u64,
    disk_guid: [u8; 16],
    entries_lba: u64,
    n_entries: u32,
    esize: u32,
    entries_crc: u32,
}

/// Load the GPT header at `lba` and check signature, size, CRC, own LBA, and
/// the usable range. The entry-array CRC covers exactly `n_entries * esize`
/// bytes, not the padded sectors those entries sit in.
fn read_gpt_header<F>(lba: u64, capacity: u64, read: &mut F) -> Result<GptHeader, PartError>
where
    F: FnMut(u64, &mut [u8; SECTOR]) -> Result<(), ()>,
{
    let mut h = [0u8; SECTOR];
    read(lba, &mut h).map_err(|()| PartError::Io)?;
    if &h[0..8] != b"EFI PART" {
        return Err(PartError::BadGptHeader);
    }
    let hsize = le32(&h, 12) as usize;
    if !(92..=SECTOR).contains(&hsize) {
        return Err(PartError::BadGptHeader);
    }
    let stored = le32(&h, 16);
    let mut hc = h;
    hc[16..20].copy_from_slice(&[0; 4]);
    if crc32_update(0, &hc[..hsize]) != stored {
        return Err(PartError::BadHeaderCrc);
    }
    let mut disk_guid = [0u8; 16];
    disk_guid.copy_from_slice(&h[56..72]);
    let g = GptHeader {
        my_lba: le64(&h, 24),
        alternate_lba: le64(&h, 32),
        first_usable: le64(&h, 40),
        last_usable: le64(&h, 48),
        disk_guid,
        entries_lba: le64(&h, 72),
        n_entries: le32(&h, 80),
        esize: le32(&h, 84),
        entries_crc: le32(&h, 88),
    };
    if g.my_lba != lba
        || g.first_usable < 2
        || g.first_usable > g.last_usable
        || g.last_usable >= capacity
        || g.entries_lba < 2
        || g.n_entries > GPT_MAX_ENTRIES
        || !(128..=512).contains(&g.esize)
        || g.esize % 8 != 0
    {
        return Err(PartError::BadGptHeader);
    }
    let bytes = (g.n_entries as u64) * (g.esize as u64); // capped above, at most 128 entries times 512 bytes
    let n_sectors = bytes.div_ceil(SECTOR as u64);
    let array_end = g.entries_lba.checked_add(n_sectors).ok_or(PartError::BadGptHeader)?;
    if array_end > capacity {
        return Err(PartError::BadGptHeader);
    }
    let mut crc = 0u32;
    let mut left = bytes as usize;
    let mut buf = [0u8; SECTOR];
    for k in 0..n_sectors {
        read(g.entries_lba + k, &mut buf).map_err(|()| PartError::Io)?;
        let take = left.min(SECTOR);
        crc = crc32_update(crc, &buf[..take]);
        left -= take;
    }
    if crc != g.entries_crc {
        return Err(PartError::BadEntriesCrc);
    }
    Ok(g)
}

fn parse_gpt<F>(capacity: u64, read: &mut F) -> Result<Table, PartError>
where
    F: FnMut(u64, &mut [u8; SECTOR]) -> Result<(), ()>,
{
    let GptHeader { first_usable, last_usable, entries_lba, n_entries, esize, .. } =
        read_gpt_header(1, capacity, read)?;
    let mut buf = [0u8; SECTOR];
    // `read_gpt_header` already checked the array CRC. `esize` is a multiple
    // of 8, not of 512, so an entry can straddle two sectors and is gathered
    // a byte at a time.
    let mut t = Table::empty(Scheme::Gpt);
    let mut ent = [0u8; 512];
    let mut have_sector = u64::MAX;
    for i in 0..n_entries as u64 {
        let off = i * esize as u64;
        for j in 0..48u64 {
            // Type GUID, unique GUID, first LBA, last LBA. Nothing past byte 48 matters here.
            let byte = off + j;
            let sec = entries_lba + byte / SECTOR as u64;
            if sec != have_sector {
                read(sec, &mut buf).map_err(|()| PartError::Io)?;
                have_sector = sec;
            }
            ent[j as usize] = buf[(byte % SECTOR as u64) as usize];
        }
        if ent[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let first = le64(&ent, 32);
        let last = le64(&ent, 40);
        if last < first {
            return Err(PartError::OutOfRange);
        }
        let sectors = (last - first).checked_add(1).ok_or(PartError::OutOfRange)?;
        let hi = last_usable.checked_add(1).ok_or(PartError::OutOfRange)?;
        let mbr_type = if ent[0..16] == GPT_SWAP_GUID {
            MBR_SWAP
        } else if ent[0..16] == GPT_RECORDS_GUID {
            if t.records_index().is_some() {
                return Err(PartError::TwoRecords);
            }
            MBR_RECORDS
        } else {
            0
        };
        accept(&mut t, Partition { start: first, sectors, mbr_type }, first_usable, hi)?;
    }
    Ok(t)
}

/// Compare the backup GPT with the primary on a medium of `capacity` sectors.
///
/// UEFI puts the backup header on the last sector, and the primary's
/// `AlternateLBA` has to name that sector. The backup must pass the same
/// header checks, point its alternate back at LBA 1, keep its entry array
/// past the usable range, and describe the same disk, usable range, and
/// array (count, entry size, CRC) as the primary. A mismatch is
/// [`PartError::BadBackup`]. One of the two copies changed, and this will
/// not guess which. A backup that fails its own header or CRC check keeps
/// that error.
pub fn verify_backup<F>(capacity: u64, read: &mut F) -> Result<(), PartError>
where
    F: FnMut(u64, &mut [u8; SECTOR]) -> Result<(), ()>,
{
    let p = read_gpt_header(1, capacity, read)?;
    let last = capacity.checked_sub(1).ok_or(PartError::BadBackup)?;
    if p.alternate_lba != last {
        return Err(PartError::BadBackup);
    }
    let b = read_gpt_header(last, capacity, read)?;
    let same = b.alternate_lba == 1
        && b.entries_lba > b.last_usable
        && (b.first_usable, b.last_usable, b.disk_guid) == (p.first_usable, p.last_usable, p.disk_guid)
        && (b.n_entries, b.esize, b.entries_crc) == (p.n_entries, p.esize, p.entries_crc);
    if same { Ok(()) } else { Err(PartError::BadBackup) }
}
