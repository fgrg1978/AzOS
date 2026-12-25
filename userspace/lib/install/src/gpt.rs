// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The partition table of an installed disk: the system's volume, its swap where the build has one, and the records of the machine. The rest of the disk belongs to no partition.

use azos_devif::block::guid_from_text;
use azos_drv_api::block::sectors_per_block;
use azos_drv_api::partition::{crc32_update, Guid, GPT_RECORDS_GUID, GPT_SWAP_GUID, SECTOR};

/// Every partition starts on one of these: 1 MiB, past the first table of any disk.
const ALIGN: u64 = 2048;
const ENTRIES: usize = 128;
const ENTRY: usize = 128;
const ARRAY: usize = ENTRIES * ENTRY;
/// What the kernel keeps in the records partition.
pub const RECORDS_SECTORS: u64 = 16;

const ESP_GUID: Guid = match guid_from_text(b"c12a7328-f81f-11d2-ba4b-00a0c93ec93b") {
    Some(g) => g,
    None => panic!("not a GUID"),
};

/// In sectors of 512 bytes, whatever the disk's block is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    kind: Guid,
    name: &'static str,
    pub first: u64,
    /// 0: the disk has no such partition.
    pub sectors: u64,
}

/// The disk's own GUID and those of its partitions, as [`Layout`] orders them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ids {
    pub disk: Guid,
    pub parts: [Guid; 3],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// Sectors in a block.
    per: u64,
    blocks: u64,
    pub system: Part,
    pub swap: Part,
    pub records: Part,
}

impl Layout {
    /// A disk of `sectors` with a system of `system` sectors and `swap` of swap. `None` when it does not fit, or for a block no driver has.
    pub fn plan(sectors: u64, block_shift: u8, system: u64, swap: u64) -> Option<Layout> {
        let per = u64::from(sectors_per_block(block_shift)?);
        let blocks = sectors / per;
        let usable = blocks.checked_sub(1 + array_blocks(per))? * per;
        let mut end = ALIGN;
        let mut put = |kind, name, sectors: u64| {
            let first = end.checked_next_multiple_of(ALIGN)?;
            let sectors = sectors.checked_next_multiple_of(per)?;
            end = first.checked_add(sectors)?;
            (end <= usable).then_some(Part { kind, name, first, sectors })
        };
        Some(Layout {
            system: put(ESP_GUID, "AZOS SYSTEM", system)?,
            swap: put(GPT_SWAP_GUID, "AZOS SWAP", swap)?,
            records: put(GPT_RECORDS_GUID, "AZOS RECORDS", RECORDS_SECTORS)?,
            per,
            blocks,
        })
    }

    fn block(&self) -> usize {
        self.per as usize * SECTOR
    }

    /// The first table, from sector 0 on: how many bytes of `out` it is. Until its first sector is on the disk, no reader sees a table.
    pub fn primary(&self, ids: &Ids, out: &mut [u8]) -> usize {
        let block = self.block();
        let len = 2 * block + ARRAY;
        let out = &mut out[..len];
        out.fill(0);
        // One entry over the whole disk, so that nothing that reads only the old kind of table takes it for free space.
        let mbr = &mut out[446..462];
        mbr[1..8].copy_from_slice(&[0, 2, 0, 0xEE, 0xFF, 0xFF, 0xFF]);
        mbr[8..12].copy_from_slice(&1u32.to_le_bytes());
        mbr[12..16].copy_from_slice(&u32::try_from(self.blocks - 1).unwrap_or(u32::MAX).to_le_bytes());
        out[510..512].copy_from_slice(&[0x55, 0xAA]);
        let (head, array) = out[block..].split_at_mut(block);
        self.array(ids, array);
        self.header(ids, 1, self.blocks - 1, 2, array, head);
        len
    }

    /// The second table: its first sector, and how many bytes of `out` it is.
    pub fn backup(&self, ids: &Ids, out: &mut [u8]) -> (u64, usize) {
        let at = self.blocks - 1 - array_blocks(self.per);
        let len = ARRAY + self.block();
        let out = &mut out[..len];
        out.fill(0);
        let (array, head) = out.split_at_mut(ARRAY);
        self.array(ids, array);
        self.header(ids, self.blocks - 1, 1, at, array, head);
        (at * self.per, len)
    }

    fn array(&self, ids: &Ids, out: &mut [u8]) {
        let parts = [self.system, self.swap, self.records].into_iter().zip(ids.parts).filter(|(p, _)| p.sectors != 0);
        for ((p, id), e) in parts.zip(out.chunks_exact_mut(ENTRY)) {
            e[..16].copy_from_slice(&p.kind);
            e[16..32].copy_from_slice(&id);
            e[32..40].copy_from_slice(&(p.first / self.per).to_le_bytes());
            e[40..48].copy_from_slice(&((p.first + p.sectors) / self.per - 1).to_le_bytes());
            for (to, c) in e[56..].chunks_exact_mut(2).zip(p.name.encode_utf16()) {
                to.copy_from_slice(&c.to_le_bytes());
            }
        }
    }

    /// The header on block `here`, whose array starts at block `array_at`.
    fn header(&self, ids: &Ids, here: u64, other: u64, array_at: u64, array: &[u8], out: &mut [u8]) {
        const LEN: usize = 92;
        let blocks = array_blocks(self.per);
        out[..8].copy_from_slice(b"EFI PART");
        for (at, v) in [(24, here), (32, other), (40, 2 + blocks), (48, self.blocks - 2 - blocks), (72, array_at)] {
            out[at..at + 8].copy_from_slice(&v.to_le_bytes());
        }
        for (at, v) in [(8, 0x1_0000), (12, LEN as u32), (80, ENTRIES as u32), (84, ENTRY as u32), (88, crc32_update(0, array))] {
            out[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        out[56..72].copy_from_slice(&ids.disk);
        let crc = crc32_update(0, &out[..LEN]);
        out[16..20].copy_from_slice(&crc.to_le_bytes());
    }
}

const fn array_blocks(per: u64) -> u64 {
    ARRAY.div_ceil(per as usize * SECTOR) as u64
}
