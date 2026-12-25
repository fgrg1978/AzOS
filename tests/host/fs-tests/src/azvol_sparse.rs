// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Crafted azvol metadata with valid checksums, shared with the fuzz target.

#[expect(dead_code, reason = "the harness uses the volume engine and on-disk layout")]
#[expect(unused_imports, reason = "the harness uses the volume engine and on-disk layout")]
#[path = "../../../../crates/fs/src/azvol/mod.rs"]
mod azvol;

use crate::blk_units::BlkUnit;
use azvol::crc32c::crc32c;
use azvol::layout::{self, Extent, InodeDisk, Kind, Superblock, INODE_SIZE, SB_SLOTS};
use azvol::{DevError, FormatOptions, Volume, BLOCK_SIZE};

const BLOCKS: u64 = 256;
const A: u64 = 2;
const B: u64 = 3;
const FILE: u64 = 4;

#[derive(Clone)]
struct MemDev(Vec<u8>);

impl BlkUnit for MemDev {
    type Err = DevError;

    fn unit_count(&self) -> u64 { BLOCKS }

    fn unit_read(&mut self, first: u64, buf: &mut [u8]) -> Result<(), DevError> {
        let at = first as usize * BLOCK_SIZE;
        buf.copy_from_slice(self.0.get(at..at + buf.len()).ok_or(DevError)?);
        Ok(())
    }

    fn unit_write(&mut self, first: u64, buf: &[u8]) -> Result<(), DevError> {
        let at = first as usize * BLOCK_SIZE;
        self.0.get_mut(at..at + buf.len()).ok_or(DevError)?.copy_from_slice(buf);
        Ok(())
    }

    fn unit_flush(&mut self) -> Result<(), DevError> { Ok(()) }
}

block_dev_of_units!(MemDev);

impl MemDev {
    fn block(&self, n: u64) -> &[u8] {
        &self.0[n as usize * BLOCK_SIZE..(n as usize + 1) * BLOCK_SIZE]
    }

    fn block_mut(&mut self, n: u64) -> &mut [u8] {
        &mut self.0[n as usize * BLOCK_SIZE..(n as usize + 1) * BLOCK_SIZE]
    }

    fn sb(&self) -> Superblock {
        SB_SLOTS.iter().filter_map(|&n| Superblock::decode(self.block(n)).ok())
            .max_by_key(|s| s.generation).unwrap()
    }

    fn inode(&self, ino: u64) -> InodeDisk {
        let at = ino as usize * INODE_SIZE;
        InodeDisk::decode(&self.block(first_block(&self.sb().itable))[at..at + INODE_SIZE]).unwrap()
    }

    fn edit_data(&mut self, n: u64, edit: impl FnOnce(&mut [u8])) {
        let geo = self.sb().geo;
        edit(self.block_mut(n));
        let c = crc32c(self.block(n));
        let (idx, off) = geo.table_loc(n);
        layout::wr32(self.block_mut(geo.csum_start + idx), off, c);
    }

    #[cfg(test)]
    fn edit_sb(&mut self, edit: impl FnOnce(&mut Superblock)) {
        let mut sb = self.sb();
        edit(&mut sb);
        sb.encode(self.block_mut(SB_SLOTS[(sb.generation & 1) as usize]));
    }

    #[cfg(test)]
    fn edit_inode(&mut self, ino: u64, edit: impl FnOnce(&mut InodeDisk)) {
        let table = first_block(&self.sb().itable);
        self.edit_data(table, |b| {
            let at = ino as usize * INODE_SIZE;
            let slot = &mut b[at..at + INODE_SIZE];
            let mut d = InodeDisk::decode(slot).unwrap();
            edit(&mut d);
            d.encode(slot);
        });
    }
}

fn first_block(d: &InodeDisk) -> u64 {
    assert_eq!(d.level, 0);
    assert!(d.count > 0);
    Extent::decode(&d.root).disk_blk
}

fn fresh() -> MemDev {
    let opts = FormatOptions { block_count: None, label: b"sparse", uuid: [8; 16], time_ns: 0 };
    let mut v = Volume::format(MemDev(vec![0; BLOCKS as usize * BLOCK_SIZE]), &opts).unwrap();
    assert_eq!(v.create(1, b"a", Kind::Dir, 0o755).unwrap(), A);
    assert_eq!(v.create(1, b"b", Kind::Dir, 0o755).unwrap(), B);
    assert_eq!(v.create(1, b"f", Kind::File, 0o644).unwrap(), FILE);
    v.write(FILE, 0, b"old").unwrap();
    v.snapshot_create(b"before").unwrap();
    v.write(FILE, 0, b"new").unwrap();
    v.commit().unwrap();
    v.into_device()
}

#[cfg(test)]
mod tests {
    use super::*;
    use azvol::layout::{IndexEnt, NodeHdr, BS, ENTRY_SIZE, MAX_FILE_BYTES, NODE_CAP};
    use azvol::snap::{DeadEnt, SnapRec, DEAD_REC_SIZE, SNAP_REC_SIZE};
    use azvol::Error;

    #[test]
    fn directory_length_refused() {
        let mut dev = fresh();
        dev.edit_inode(1, |d| {
            d.size = MAX_FILE_BYTES;
            d.count = 0;
        });
        assert_eq!(Volume::mount(dev).err(), Some(Error::Corrupt("metadata file length")));
    }

    #[test]
    fn directory_high_extent_refused() {
        let mut dev = fresh();
        dev.edit_inode(1, |d| {
            d.size = MAX_FILE_BYTES;
            let mut e = Extent::decode(&d.root);
            e.file_blk = MAX_FILE_BYTES / BS - 1;
            d.root[..ENTRY_SIZE].copy_from_slice(&e.encode());
        });
        assert_eq!(Volume::mount(dev).err(), Some(Error::Corrupt("metadata file hole")));
    }

    #[test]
    fn partial_directory_refused() {
        let mut dev = fresh();
        dev.edit_inode(1, |d| d.size -= 1);
        assert_eq!(Volume::mount(dev).err(), Some(Error::Corrupt("directory size")));
    }

    #[test]
    fn child_directory_hole_refused() {
        let mut dev = fresh();
        dev.edit_inode(A, |d| d.size = 2 * BS);
        let mut v = Volume::mount(dev).unwrap();
        assert_eq!(v.lookup(A, b"missing").err(), Some(Error::Corrupt("metadata file length")));
        assert_eq!(v.readdir(A).err(), Some(Error::Corrupt("metadata file length")));
        assert_eq!(v.check(false).err(), Some(Error::Corrupt("metadata file length")));
    }

    #[test]
    fn inode_table_length_refused() {
        let mut dev = fresh();
        dev.edit_sb(|sb| {
            sb.inode_slots = 1 << 40;
            sb.itable.size = sb.inode_slots * INODE_SIZE as u64;
        });
        assert_eq!(Volume::mount(dev.clone()).err(), Some(Error::Corrupt("metadata file length")));
        let bitmap = dev.sb().geo.bitmap_start;
        dev.block_mut(bitmap)[0] ^= 1;
        assert_eq!(Volume::mount(dev).err(), Some(Error::Corrupt("metadata file length")));
    }

    #[test]
    fn snapshot_table_length_refused() {
        let mut dev = fresh();
        dev.edit_sb(|sb| sb.snaptab.size = BS + SNAP_REC_SIZE as u64);
        assert_eq!(Volume::mount(dev).err(), Some(Error::Corrupt("metadata file length")));
    }

    #[test]
    fn dead_list_length_refused() {
        let mut dev = fresh();
        dev.edit_sb(|sb| sb.deadlist.size = BS + DEAD_REC_SIZE as u64);
        assert_eq!(Volume::mount(dev).err(), Some(Error::Corrupt("metadata file length")));
    }

    #[test]
    fn retained_inode_table_refused() {
        let mut dev = fresh();
        let tab = first_block(&dev.sb().snaptab);
        dev.edit_data(tab, |b| {
            let mut r = SnapRec::decode(&b[..SNAP_REC_SIZE]).unwrap();
            r.inode_slots = 1 << 40;
            r.itable.size = r.inode_slots * INODE_SIZE as u64;
            r.encode(b);
        });
        let mut v = Volume::mount(dev.clone()).unwrap();
        let id = v.snapshots()[0].id;
        assert_eq!(v.snapshot_open(id).err(), Some(Error::Corrupt("metadata file length")));
        assert_eq!(v.check(false).err(), Some(Error::Corrupt("metadata file length")));
        let bitmap = dev.sb().geo.bitmap_start;
        dev.block_mut(bitmap)[0] ^= 1;
        assert_eq!(Volume::mount(dev).err(), Some(Error::Corrupt("metadata file length")));
    }

    #[test]
    fn sparse_regular_file_survives() {
        let mut v = Volume::mount(fresh()).unwrap();
        v.truncate(FILE, MAX_FILE_BYTES).unwrap();
        v.commit().unwrap();
        let mut v = Volume::mount(v.into_device()).unwrap();
        let mut tail = [1; 16];
        assert_eq!(v.read(FILE, MAX_FILE_BYTES - 16, &mut tail).unwrap(), 16);
        assert_eq!(tail, [0; 16]);
        assert!(v.check(true).unwrap().is_clean());
    }

    #[test]
    fn oversized_regular_file_refused() {
        let mut dev = fresh();
        dev.edit_inode(FILE, |d| d.size = u64::MAX);
        let mut v = Volume::mount(dev).unwrap();
        assert_eq!(v.stat(FILE).err(), Some(Error::Corrupt("file too large")));
    }

    #[test]
    fn extent_budget_refuses_repeats() {
        let mut dev = fresh();
        let sb = dev.sb();
        let n = (sb.geo.block_count - sb.geo.data_start) as u32;
        dev.edit_inode(1, |d| {
            let e = Extent { file_blk: 0, disk_blk: sb.geo.data_start, nblocks: n, flags: 0, gen: sb.generation };
            d.count = 2;
            d.size = 2 * n as u64 * BS;
            d.root[..ENTRY_SIZE].copy_from_slice(&e.encode());
            d.root[ENTRY_SIZE..2 * ENTRY_SIZE].copy_from_slice(&Extent { file_blk: n as u64, ..e }.encode());
        });
        assert_eq!(Volume::mount(dev).err(), Some(Error::Corrupt("extent blocks exceed volume")));
    }

    #[test]
    fn leaf_budget_refuses_repeats() {
        let mut dev = fresh();
        let sb = dev.sb();
        assert!(NODE_CAP as u64 > sb.geo.block_count - sb.geo.data_start);
        let node = first_block(&dev.inode(FILE));
        dev.edit_data(node, |b| {
            NodeHdr { level: 0, count: NODE_CAP as u16, self_blk: node, gen: sb.generation, owner: FILE }.encode(b)
        });
        dev.edit_inode(FILE, |d| {
            d.level = 1;
            d.root[..ENTRY_SIZE].copy_from_slice(&IndexEnt { key: 0, child: node, child_gen: sb.generation }.encode());
        });
        let mut v = Volume::mount(dev).unwrap();
        assert_eq!(v.stat(FILE).err(), Some(Error::Corrupt("extent tree larger than the volume")));
    }

    #[test]
    fn tree_budget_refuses_repeats() {
        let mut dev = fresh();
        let sb = dev.sb();
        let n = (sb.geo.block_count - sb.geo.data_start) as u32;
        dev.edit_inode(FILE, |d| {
            let e = Extent { file_blk: 0, disk_blk: sb.geo.data_start, nblocks: n, flags: 0, gen: sb.generation };
            d.size = n as u64 * BS;
            d.root[..ENTRY_SIZE].copy_from_slice(&e.encode());
        });
        let mut v = Volume::mount(dev).unwrap();
        assert_eq!(v.check(false).err(), Some(Error::Corrupt("tree blocks exceed volume")));
    }

    #[test]
    fn dead_budget_refuses_repeats() {
        let mut dev = fresh();
        let sb = dev.sb();
        let id = SnapRec::decode(dev.block(first_block(&sb.snaptab))).unwrap().gen;
        let e = DeadEnt { disk_blk: sb.geo.data_start, nblocks: (sb.geo.block_count - sb.geo.data_start) as u32, born: id, died: sb.generation };
        dev.edit_data(first_block(&sb.deadlist), |b| {
            e.encode(&mut b[..DEAD_REC_SIZE]);
            e.encode(&mut b[DEAD_REC_SIZE..2 * DEAD_REC_SIZE]);
        });
        dev.edit_sb(|s| s.deadlist.size = (2 * DEAD_REC_SIZE) as u64);
        assert_eq!(Volume::mount(dev).err(), Some(Error::Corrupt("dead blocks exceed volume")));
    }

    /// What `mkazvol.py verify` says of `dev`; `name` is the caller's own, for its image file.
    fn tool_verify(name: &str, dev: &MemDev) -> (bool, String) {
        let path = std::env::temp_dir().join(format!("azvol-{name}-{}.img", std::process::id()));
        std::fs::write(&path, &dev.0).unwrap();
        let tool = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tools/image/mkazvol.py");
        let out = std::process::Command::new("python3").arg(tool).arg("verify").arg(&path).output();
        std::fs::remove_file(&path).unwrap();
        let out = out.expect("python3 must be on PATH");
        (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
    }

    /// [`fresh`] without its snapshot, which the tool does not read.
    fn without_snapshot() -> Volume<MemDev> {
        let mut v = Volume::mount(fresh()).unwrap();
        let id = v.snapshots()[0].id;
        v.snapshot_delete(id).unwrap();
        v
    }

    /// The places kept in an extent and in an inode are refused by both readers, by name in the engine.
    ///
    /// Mutants: `azvol-origin-ignored`, `azvol-secret-as-corrupt`, `azvol-inode-word-ignored`, `azvol-tool-origin-ignored`,
    /// `azvol-tool-secret-ignored`, `azvol-tool-word-ignored`.
    #[test]
    fn reserved_places_are_refused() {
        let mut v = without_snapshot();
        // The snapshot's feature bit goes with the next change, not with the deletion.
        v.write(FILE, 0, b"one").unwrap();
        v.commit().unwrap();
        let dev = v.into_device();
        let (ok, said) = tool_verify("reserved", &dev);
        assert!(ok, "the control: {said}");
        let slot = |at: usize, word: u32| {
            let mut bad = dev.clone();
            let table = first_block(&bad.sb().itable);
            bad.edit_data(table, |b| layout::wr32(b, FILE as usize * INODE_SIZE + at, word));
            bad
        };
        let flags = 64 + 20;
        let kind = u32::from(layout::KIND_RESERVED_SECRET) | 1 << 16;
        let cases = [
            (slot(flags, layout::EXT_RESERVED_OUTSIDE), "extent flags", "unsupported extent"),
            (slot(flags, 1 << layout::EXT_RESERVED_ORIGIN_SHIFT), "extent flags", "unsupported extent"),
            (slot(flags, 1 << 31), "extent flags", "unsupported extent"),
            (slot(52, kind), "inode kind", "unsupported kind"),
            (slot(60, 1), "inode flags", "unsupported flags"),
        ];
        for (n, (bad, engine, tool)) in cases.into_iter().enumerate() {
            let (ok, said) = tool_verify("reserved", &bad);
            assert!(!ok && said.contains(tool), "case {n}: {said}");
            assert_eq!(Volume::mount(bad).and_then(|mut v| v.check(true)).err(), Some(Error::Unsupported(engine)), "case {n}");
        }
    }

    /// The header of a sealed secret has a place for each field and none over another. Mutant: `azvol-secret-counter-moved`.
    #[test]
    fn secret_header_fields_are_apart() {
        use layout::{SECRET_ALG, SECRET_COUNTER, SECRET_HDR, SECRET_LEN, SECRET_OWNER, SECRET_PROGRAM};
        let fields = [(SECRET_OWNER, 8), (SECRET_PROGRAM, 32), (SECRET_COUNTER, 8), (SECRET_LEN, 4), (SECRET_ALG, 4)];
        let end = fields.iter().fold(0, |at, &(start, len)| {
            assert_eq!(start, at);
            start + len
        });
        assert_eq!((end, SECRET_HDR), (56, 64), "the last eight bytes are zero");
    }

    #[test]
    fn mkazvol_refuses_same_holes() {
        let mut v = without_snapshot();
        v.truncate(FILE, MAX_FILE_BYTES).unwrap();
        v.commit().unwrap();
        let dev = v.into_device();
        let verify = |dev: &MemDev| tool_verify("sparse", dev);
        let (ok, said) = verify(&dev);
        assert!(ok, "a sparse regular file is legal: {said}");
        assert!(Volume::mount(dev.clone()).unwrap().check(true).unwrap().is_clean());
        let cases: [(fn(&mut MemDev), &str); 5] = [
            (|d| d.edit_inode(A, |i| i.size = MAX_FILE_BYTES), "metadata file length"),
            (|d| d.edit_inode(1, |i| i.size -= 1), "directory size"),
            (|d| d.edit_inode(1, |i| {
                let mut e = Extent::decode(&i.root);
                e.file_blk = MAX_FILE_BYTES / BS - 1;
                i.size = MAX_FILE_BYTES;
                i.root[..ENTRY_SIZE].copy_from_slice(&e.encode());
            }), "metadata file hole"),
            (|d| d.edit_sb(|sb| {
                sb.inode_slots = 1 << 40;
                sb.itable.size = sb.inode_slots * INODE_SIZE as u64;
            }), "metadata file length"),
            (|d| {
                let block = first_block(&d.inode(1));
                d.edit_data(block, |b| layout::wr64(b, 0, 1));
            }, "named twice"),
        ];
        for (edit, want) in cases {
            let mut bad = dev.clone();
            edit(&mut bad);
            let (ok, said) = verify(&bad);
            assert!(!ok && said.contains(want), "{want}: {said}");
        }
    }

    #[test]
    fn rename_refuses_parent_cycle() {
        let mut dev = fresh();
        dev.edit_inode(B, |d| d.link = B);
        let mut v = Volume::mount(dev).unwrap();
        assert_eq!(v.rename(1, b"a", B, b"a"), Err(Error::Corrupt("directory parent cycle")));
        assert_eq!(v.lookup(1, b"a").unwrap().ino, A);
    }
}

/// Each triple edits one byte of a selected metadata block. Repair its checksum
/// so changed lengths and extent records reach the engine.
#[cfg(fuzzing)]
pub fn azvol_image(data: &[u8]) {
    static BASE: std::sync::OnceLock<MemDev> = std::sync::OnceLock::new();
    let Some((&selector, edits)) = data.split_first() else { return };
    let mut dev = BASE.get_or_init(fresh).clone();
    let sb = dev.sb();
    let table = first_block(&sb.itable);
    let root = dev.inode(1);
    let patch = |b: &mut [u8]| {
        for edit in edits.chunks_exact(3).take(BLOCK_SIZE) {
            let at = u16::from_le_bytes([edit[0], edit[1]]) as usize % BLOCK_SIZE;
            b[at] = edit[2];
        }
    };
    match selector % 6 {
        0 => {
            let b = dev.block_mut(SB_SLOTS[(sb.generation & 1) as usize]);
            patch(b);
            layout::wr32(b, layout::sbo::CRC, 0);
            let c = crc32c(b);
            layout::wr32(b, layout::sbo::CRC, c);
        }
        1 => dev.edit_data(table, patch),
        2 => dev.edit_data(first_block(&sb.snaptab), patch),
        3 => dev.edit_data(first_block(&sb.deadlist), patch),
        4 => dev.edit_data(first_block(&root), patch),
        _ => patch(dev.block_mut(sb.geo.bitmap_start)),
    }
    if let Ok(mut v) = Volume::mount(dev) {
        let _ = v.lookup(1, b"absent");
        let _ = v.readdir(1);
        let _ = v.readdir(A);
        let _ = v.check(true);
        for s in v.snapshots() {
            if let Ok(mut view) = v.snapshot_open(s.id) {
                let _ = view.readdir(&mut v, 1);
            }
        }
    }
}
