// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::{serial, vfs};
use vfs::{DirEnt, FileStat, FileSystem, FsErr, InodeKey, StatFs};

const AT: &str = "/lnk";
const DATA: &[u8] = b"abc";

/// Names `d` (a directory whose one entry is `f`) and `d/f`, and keeps every `*_beneath` default.
struct Linky;

fn key(name: &[u8]) -> InodeKey {
    let mut k = InodeKey { bytes: [0; vfs::INODE_KEY_LEN] };
    k.bytes[..name.len()].copy_from_slice(name);
    k
}

fn file(size: u64, is_dir: bool) -> FileStat {
    FileStat { size, is_dir, cookie: 0, mode: 0, uid: 0, gid: 0, nlink: 1, atime: 0, mtime: 0, ctime: 0 }
}

impl FileSystem for Linky {
    fn fs_type(&self) -> u32 { 0x4C4E }
    fn mount(&self) -> Result<(), FsErr> { Ok(()) }
    fn sync(&self) -> Result<(), FsErr> { Ok(()) }
    fn key_for(&self, name: &[u8]) -> Option<InodeKey> {
        matches!(name, b"d" | b"d/f").then(|| key(name))
    }
    fn stat(&self, k: &InodeKey) -> Result<FileStat, FsErr> {
        if *k == key(b"d") { Ok(file(0, true)) } else if *k == key(b"d/f") { Ok(file(DATA.len() as u64, false)) } else { Err(FsErr::NotFound) }
    }
    fn read_all(&self, k: &InodeKey, _: &FileStat, dst: &mut [u8]) -> Result<usize, FsErr> { self.read_at(k, 0, dst) }
    fn write_all(&self, _: &InodeKey, _: &[u8]) -> Result<(), FsErr> { Err(FsErr::Io) }
    fn unlink(&self, _: &InodeKey) -> Result<(), FsErr> { Err(FsErr::Io) }
    fn read_at(&self, k: &InodeKey, offset: u64, dst: &mut [u8]) -> Result<usize, FsErr> {
        if *k != key(b"d/f") { return Ok(0); }
        let from = (offset as usize).min(DATA.len());
        let n = (DATA.len() - from).min(dst.len());
        dst[..n].copy_from_slice(&DATA[from..from + n]);
        Ok(n)
    }
    fn write_at(&self, _: &InodeKey, _: u64, _: &[u8]) -> Result<usize, FsErr> { Err(FsErr::Io) }
    fn write_inside(&self, _: &InodeKey, _: u64, _: &[u8]) -> Result<usize, FsErr> { Err(FsErr::Io) }
    fn readdir_each(&self, dir: &[u8], cookie: u64, each: vfs::DirEach<'_>) -> Result<bool, FsErr> {
        if dir != b"d" { return Err(FsErr::NotFound); }
        if cookie > 0 { return Ok(true); }
        let mut out = DirEnt::new();
        out.name[0] = b'f';
        out.name_len = 1;
        out.is_dir = false;
        out.size = DATA.len() as u64;
        Ok(each(&out, 1))
    }
    fn statfs(&self) -> Result<StatFs, FsErr> {
        Ok(StatFs { fs_type: 0x4C4E, block_size: 512, blocks: 8, blocks_free: 4, files: 2, files_free: 0, name_max: 64 })
    }
}

fn mounted() {
    super::vfs_root_once();
    static FS: Linky = Linky;
    super::mounted_anew(AT.as_bytes(), &FS);
}

fn open_beneath(root: &[u8], rel: &[u8]) -> bool {
    let mut t = vfs::ScratchFds::new();
    let fd = vfs::vfs_open_at(&mut t, root, rel, vfs::O_RDONLY);
    if fd < 0 {
        return false;
    }
    let mut b = [0u8; 8];
    let n = vfs::vfs_read(&mut t, fd, b.as_mut_ptr(), 8);
    vfs::vfs_close(&mut t, fd);
    assert_eq!(&b[..n.max(0) as usize], DATA, "the open served the file whole");
    true
}

/// **Canary.** `beneath-default-open-canary`: the defaults drop the floor,
/// and every refusal below is an answer.
#[test]
fn a_backend_without_the_floor_serves_only_a_caller_rooted_at_or_above_the_mount() {
    let _g = serial();
    mounted();
    let mut e = DirEnt::new();
    assert!(vfs::vfs_stat_beneath(b"/lnk/d", b"/lnk/d/f").is_err());
    assert_eq!(vfs::vfs_readdir_beneath(b"/lnk/d", b"/lnk/d", 0, &mut e).err(), Some(FsErr::Denied));
    assert_eq!(vfs::vfs_statfs_beneath(b"/lnk/d", b"/lnk/d/f").err(), Some(FsErr::Denied));
    assert!(!open_beneath(b"/lnk/d", b"f"));
    for root in [&b"/lnk"[..], b"/"] {
        assert_eq!(vfs::vfs_stat_beneath(root, b"/lnk/d/f").map(|st| st.size), Ok(DATA.len() as u64), "rooted at {}", String::from_utf8_lossy(root));
        assert_eq!(vfs::vfs_readdir_beneath(root, b"/lnk/d", 0, &mut e), Ok(Some(1)));
        assert_eq!(&e.name[..e.name_len], b"f");
        assert_eq!(vfs::vfs_statfs_beneath(root, b"/lnk/d/f").map(|s| s.blocks), Ok(8));
    }
    assert!(open_beneath(b"/lnk", b"d/f"));
    assert!(open_beneath(b"/", b"lnk/d/f"));
}

/// **Canary.** `mutate-floor-canary`: every op is rooted at the mount, and
/// the refusals beneath `/lnk/d` become the backend's answers.
#[test]
fn a_change_by_name_through_a_backend_that_follows_links_is_refused_beneath_a_floor() {
    let _g = serial();
    mounted();
    assert_eq!(vfs::vfs_mkdir_beneath(b"/lnk/d", b"/lnk/d/g"), Err(FsErr::Denied));
    assert_eq!(vfs::vfs_rmdir_beneath(b"/lnk/d", b"/lnk/d/g"), Err(FsErr::Denied));
    assert_eq!(vfs::vfs_rename_beneath(b"/lnk/d", b"/lnk/d/f", b"/lnk/d/g"), Err(FsErr::Denied));
    assert_eq!(vfs::vfs_unlink_beneath(b"/lnk/d", b"/lnk/d/f"), Err(FsErr::Invalid));
    assert_eq!(vfs::vfs_truncate_beneath(b"/lnk/d", b"/lnk/d/f", 0), Err(FsErr::Invalid));
    assert_eq!(vfs::vfs_mkdir_beneath(b"/lnk", b"/lnk/d/g"), Err(FsErr::Unsupported));
    assert_eq!(vfs::vfs_rmdir_beneath(b"/lnk", b"/lnk/d/g"), Err(FsErr::Unsupported));
    assert_eq!(vfs::vfs_rename_beneath(b"/lnk", b"/lnk/d/f", b"/lnk/d/g"), Err(FsErr::Unsupported));
    assert_eq!(vfs::vfs_unlink_beneath(b"/lnk", b"/lnk/d/f"), Err(FsErr::Io));
    assert_eq!(vfs::vfs_truncate_beneath(b"/lnk", b"/lnk/d/f", 0), Err(FsErr::Unsupported));
}
