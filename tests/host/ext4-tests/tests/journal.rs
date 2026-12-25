// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A volume that was not unmounted. The changes are real ones: `debugfs` edits an image, and what differs becomes the transactions of a
//! journal written here. The oracles are the edited images themselves and `e2fsck`'s own replay.

use azos_ext4::{BlockSource, Error, Inode, IoError, MountError, Replayed, Slot, Volume, PATH_MAX, ROOT_INO};
use azos_ext4_tests::{big, e2fsprogs, image, list, mount, read_all, Mem, Spec, EXT4};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;

const MAGIC: [u8; 4] = [0xC0, 0x3B, 0x39, 0x98];
const RECOVER: u32 = 0x4;

const K1: Spec = Spec { name: "jbd2-1k", block: 1024, inode: 256, features: EXT4, extended: "", mib: 8, htree: false };
const K4: Spec = Spec { name: "jbd2-4k", block: 4096, inode: 256, features: EXT4, extended: "", mib: 8, htree: false };

fn dir() -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join("journal");
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().unwrap())
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

/// CRC-32C from `seed`, bit by bit and with no final inversion: written apart from the one under test.
fn crc(seed: u32, data: &[u8]) -> u32 {
    data.iter().fold(seed, |c, &b| (0..8).fold(c ^ b as u32, |c, _| if c & 1 != 0 { c >> 1 ^ 0x82F6_3B78 } else { c >> 1 }))
}

/// Run `cmds` on `img` and give the image back, with what the commands printed. `name` keeps the tests' files apart.
fn debugfs(img: &[u8], name: &str, cmds: &str) -> (Vec<u8>, String) {
    let (at, script) = (dir().join(format!("{name}.img")), dir().join(format!("{name}.cmd")));
    std::fs::write(&at, img).unwrap();
    std::fs::write(&script, cmds).unwrap();
    let out = Command::new(e2fsprogs().join("debugfs"))
        .env("E2FSPROGS_FAKE_TIME", "1700000000")
        .args(["-w", "-f"])
        .arg(&script)
        .arg(&at)
        .output()
        .expect("run debugfs");
    assert!(out.status.success(), "debugfs {cmds}: {}", String::from_utf8_lossy(&out.stderr));
    (std::fs::read(&at).unwrap(), String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The image after `e2fsck` replayed its journal and did nothing else.
fn e2fsck_replays(img: &[u8], name: &str) -> Vec<u8> {
    let at = dir().join(format!("{name}-fsck.img"));
    std::fs::write(&at, img).unwrap();
    let out = Command::new(e2fsprogs().join("e2fsck"))
        .env("E2FSPROGS_FAKE_TIME", "1700000000")
        .env("E2FSCK_CONFIG", "/dev/null")
        .args(["-y", "-E", "journal_only"])
        .arg(&at)
        .output()
        .expect("run e2fsck");
    assert!(matches!(out.status.code(), Some(0 | 1)), "e2fsck {name}: {}", String::from_utf8_lossy(&out.stdout));
    let img = std::fs::read(&at).unwrap();
    assert_eq!(le32(&img, 1024 + 0x60) & RECOVER, 0, "{name}: e2fsck replayed nothing");
    img
}

/// The volume's blocks of a file, by its path or `<inode>`, in order.
fn blocks(img: &[u8], name: &str, file: &str) -> Vec<u64> {
    let (_, out) = debugfs(img, &format!("{name}-blocks"), &format!("blocks {file}\n"));
    let line = out.lines().find(|l| l.split_whitespace().next().is_some_and(|w| w.parse::<u64>().is_ok())).expect("a list of blocks");
    line.split_whitespace().map(|w| w.parse().unwrap()).collect()
}

fn slots(n: usize) -> &'static mut [Slot] {
    Box::leak(vec![Slot::FREE; n].into_boxed_slice())
}

fn replaying(img: Vec<u8>) -> Result<Volume<Mem>, MountError> {
    Volume::mount_replaying(Mem(img), slots(4096))
}

/// Every name of the volume with what it holds: the names of a directory, the bytes of a file, the target of a link.
fn dump(v: &mut Volume<Mem>) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![(String::new(), v.inode(ROOT_INO).unwrap())];
    while let Some((path, i)) = stack.pop() {
        let holds = if i.is_dir() {
            let names = list(v, &i).unwrap();
            for (n, ino) in &names {
                let child: Inode = v.inode(*ino).unwrap();
                stack.push((format!("{path}/{}", String::from_utf8_lossy(n)), child));
            }
            format!("{names:?}").into_bytes()
        } else if i.is_symlink() {
            let mut t = vec![0u8; PATH_MAX];
            let n = v.readlink(&i, &mut t).unwrap();
            t.truncate(n);
            t
        } else {
            read_all(v, &i).unwrap()
        };
        out.insert(path, holds);
    }
    out
}

fn dump_clean(img: &[u8]) -> BTreeMap<String, Vec<u8>> {
    dump(&mut mount(img.to_vec()).expect("a clean image"))
}

type Change = (u64, Vec<u8>);

fn differing(a: &[u8], b: &[u8], bs: usize) -> Vec<Change> {
    a.chunks(bs).zip(b.chunks(bs)).enumerate().filter(|(_, (a, b))| a != b).map(|(i, (_, b))| (i as u64, b.to_vec())).collect()
}

#[derive(Clone, Copy, Debug)]
struct Format {
    /// 0, 2 or 3.
    sums: u32,
    wide: bool,
    async_commit: bool,
}

const V3: Format = Format { sums: 3, wide: true, async_commit: false };
const FORMATS: [Format; 6] = [
    V3,
    Format { sums: 3, wide: false, async_commit: false },
    Format { sums: 2, wide: true, async_commit: false },
    Format { sums: 2, wide: false, async_commit: false },
    Format { sums: 0, wide: true, async_commit: false },
    Format { sums: 0, wide: false, async_commit: false },
];

/// A journal being written on an image.
struct Log {
    base: Vec<u8>,
    bs: usize,
    fmt: Format,
    /// Where each block of the journal is.
    at: Vec<u64>,
    seed: u32,
    pos: usize,
    seq: u32,
    /// Every block written, in order.
    writes: Vec<(usize, Vec<u8>)>,
    /// How many of `writes` there were after each commit.
    commits: Vec<usize>,
}

impl Log {
    /// `start` counts from the log's end when negative.
    fn new(img: &[u8], name: &str, bs: usize, fmt: Format, start: i32, seq: u32) -> Log {
        let mut base = img.to_vec();
        let at = blocks(img, name, "<8>");
        let jsb = at[0] as usize * bs;
        assert_eq!((&base[jsb..jsb + 4], be32(&base, jsb + 0x10) as usize), (&MAGIC[..], at.len()), "the journal is where debugfs says");
        let pos = if start < 0 { at.len() - start.unsigned_abs() as usize } else { start as usize };
        let sums = match fmt.sums {
            0 => 0,
            2 => 0x8,
            _ => 0x10,
        };
        put32(&mut base, jsb + 0x18, seq);
        put32(&mut base, jsb + 0x1C, pos as u32);
        put32(&mut base, jsb + 0x28, 1 | (fmt.wide as u32) << 1 | (fmt.async_commit as u32) << 2 | sums);
        base[jsb + 0x50] = if fmt.sums == 0 { 0 } else { 4 };
        let seed = crc(!0, &base[jsb + 0x30..jsb + 0x40]);
        let mut log = Log { base, bs, fmt, at, seed, pos, seq, writes: vec![], commits: vec![] };
        log.seal_super();
        let incompat = le32(&log.base, 1024 + 0x60) | RECOVER;
        log.base[1024 + 0x60..1024 + 0x64].copy_from_slice(&incompat.to_le_bytes());
        let c = crc(!0, &log.base[1024..1024 + 0x3FC]);
        log.base[1024 + 0x3FC..1024 + 0x400].copy_from_slice(&c.to_le_bytes());
        log
    }

    /// Change a word of the journal's superblock.
    fn set_super(&mut self, off: usize, v: u32) {
        let jsb = self.at[0] as usize * self.bs;
        put32(&mut self.base, jsb + off, v);
        self.seal_super();
    }

    fn seal_super(&mut self) {
        let jsb = self.at[0] as usize * self.bs;
        put32(&mut self.base, jsb + 0xFC, 0);
        if self.fmt.sums != 0 {
            let c = crc(!0, &self.base[jsb..jsb + 1024]);
            put32(&mut self.base, jsb + 0xFC, c);
        }
    }

    fn header(&self, kind: u32) -> Vec<u8> {
        let mut b = vec![0u8; self.bs];
        b[..4].copy_from_slice(&MAGIC);
        put32(&mut b, 4, kind);
        put32(&mut b, 8, self.seq);
        b
    }

    fn push(&mut self, mut b: Vec<u8>, sum_at: Option<usize>) {
        if let Some(at) = sum_at.filter(|_| self.fmt.sums != 0) {
            put32(&mut b, at, 0);
            let c = crc(self.seed, &b);
            put32(&mut b, at, c);
        }
        self.writes.push((self.pos, b));
        self.pos = if self.pos + 1 == self.at.len() { 1 } else { self.pos + 1 };
    }

    fn transaction(&mut self, changes: &[Change], revokes: &[u64]) {
        let tail = self.bs - 4;
        let room = if self.fmt.sums == 0 { self.bs } else { tail };
        let width = if self.fmt.wide { 8 } else { 4 };
        for part in revokes.chunks((room - 16) / width) {
            let mut b = self.header(5);
            put32(&mut b, 12, (16 + part.len() * width) as u32);
            for (i, r) in part.iter().enumerate() {
                b[16 + i * width..16 + (i + 1) * width].copy_from_slice(&r.to_be_bytes()[8 - width..]);
            }
            self.push(b, Some(tail));
        }
        let high = if self.fmt.wide { 4 } else { 0 };
        let tag = match self.fmt.sums {
            3 => 16,
            2 => 10 + high,
            _ => 8 + high,
        };
        // The first tag of a descriptor is followed by the journal's UUID.
        for part in changes.chunks((room - 12 - 16) / tag) {
            let mut b = self.header(1);
            let mut copies = Vec::new();
            let mut off = 12;
            for (i, (to, data)) in part.iter().enumerate() {
                let mut copy = data.clone();
                let mut flags = 0;
                if copy[..4] == MAGIC {
                    copy[..4].fill(0);
                    flags |= 0x1;
                }
                flags |= if i > 0 { 0x2 } else { 0 } | if i + 1 == part.len() { 0x8 } else { 0 };
                let sum = crc(crc(self.seed, &self.seq.to_be_bytes()), &copy);
                put32(&mut b, off, *to as u32);
                if self.fmt.sums == 3 {
                    put32(&mut b, off + 4, flags);
                    put32(&mut b, off + 12, sum);
                } else {
                    put32(&mut b, off + 4, if self.fmt.sums == 2 { sum << 16 } else { 0 } | flags);
                }
                if self.fmt.wide {
                    put32(&mut b, off + 8, (to >> 32) as u32);
                }
                off += tag + if i == 0 { 16 } else { 0 };
                copies.push(copy);
            }
            self.push(b, Some(tail));
            for c in copies {
                self.push(c, None);
            }
        }
        let commit = self.header(2);
        self.push(commit, Some(16));
        self.commits.push(self.writes.len());
        self.seq = self.seq.wrapping_add(1);
    }

    fn offset(&self, write: usize) -> usize {
        self.at[self.writes[write].0] as usize * self.bs
    }

    /// The medium when the first `n` blocks had reached it.
    fn cut(&self, n: usize) -> Vec<u8> {
        let mut img = self.base.clone();
        for (i, (_, b)) in self.writes[..n].iter().enumerate() {
            let at = self.offset(i);
            img[at..at + self.bs].copy_from_slice(b);
        }
        img
    }

    fn whole(&self) -> Vec<u8> {
        self.cut(self.writes.len())
    }
}

/// Images of the same volume, each with one more batch of changes in place, and those changes.
fn history(spec: &Spec, name: &str) -> (Vec<Vec<u8>>, Vec<Vec<Change>>) {
    let host = dir().join(format!("{name}.new"));
    std::fs::write(&host, big()[..40_000].iter().map(|b| b ^ 0x5A).collect::<Vec<u8>>()).unwrap();
    let host = host.display();
    let mut states = vec![image(&dir(), spec)];
    for cmds in [
        format!("mkdir /added\ncd /added\nwrite {host} new.bin\n"),
        "rm /hello.txt\nsymlink /added/link /fast\n".to_string(),
        format!("cd /deep\nwrite {host} again.bin\nrm /added/new.bin\n"),
    ] {
        let next = debugfs(states.last().unwrap(), name, &cmds).0;
        states.push(next);
    }
    let bs = spec.block as usize;
    let changes: Vec<_> = states.windows(2).map(|w| differing(&w[0], &w[1], bs)).collect();
    assert!(changes.iter().all(|c| !c.is_empty()), "every batch changes the volume");
    (states, changes)
}

fn log_of(states: &[Vec<u8>], changes: &[Vec<Change>], name: &str, spec: &Spec, fmt: Format, start: i32, seq: u32) -> Log {
    let mut log = Log::new(&states[0], name, spec.block as usize, fmt, start, seq);
    for c in changes {
        log.transaction(c, &[]);
    }
    log
}

#[test]
fn dirty_volume_reads_like_e2fsck() {
    for spec in [&K1, &K4] {
        // Not the volume's own name: `image` writes that file, for any test.
        let (states, changes) = history(spec, &format!("dirty-{}", spec.name));
        let want = dump_clean(&states[3]);
        assert_ne!(want, dump_clean(&states[0]));
        for (n, fmt) in FORMATS.into_iter().enumerate() {
            let img = log_of(&states, &changes, spec.name, spec, fmt, 1, 7).whole();
            assert_eq!(mount(img.clone()).err(), Some(MountError::NeedsRecovery), "no room to replay");
            let mut v = replaying(img.clone()).unwrap_or_else(|e| panic!("{} {fmt:?}: {e:?}", spec.name));
            assert_eq!(v.replayed().map(|r| r.transactions), Some(3), "{} {fmt:?}", spec.name);
            assert!(dump(&mut v) == want, "{} {fmt:?}: another tree", spec.name);
            assert!(v.into_source().0 == img, "the medium was written");
            let fscked = e2fsck_replays(&img, &format!("{}-{n}", spec.name));
            assert!(dump_clean(&fscked) == want, "{} {fmt:?}: e2fsck reads this journal otherwise", spec.name);
        }
    }
}

/// The ring's end is inside a transaction, the sequence number wraps too, and an earlier lap's blocks lie after the cut.
/// **Canary** `jbd2-uncommitted-canary`: the first cut inside a transaction shows some of it.
#[test]
fn log_cut_at_every_block() {
    let (states, changes) = history(&K1, "cuts");
    let want: Vec<_> = states.iter().map(|s| dump_clean(s)).collect();
    let mut lap = log_of(&states, &changes, "cuts", &K1, V3, 1, u32::MAX - 40);
    for _ in 0..4 {
        for c in &changes { lap.transaction(c, &[]); }
    }
    let used = lap.whole();
    let mut earlier = states.clone();
    // The volume as it was, with the log area of an earlier lap.
    for (at, _) in &lap.writes {
        let o = lap.at[*at] as usize * 1024;
        earlier[0][o..o + 1024].copy_from_slice(&used[o..o + 1024]);
    }
    for (fmt, start) in [(V3, -9), (V3, 3), (FORMATS[2], -2), (FORMATS[4], -9)] {
        let log = log_of(&earlier, &changes, "cuts", &K1, fmt, start, u32::MAX - 1);
        for n in 0..=log.writes.len() {
            let done = log.commits.iter().filter(|c| **c <= n).count();
            let mut v = replaying(log.cut(n)).unwrap_or_else(|e| panic!("{fmt:?} from {start}, cut at {n}: {e:?}"));
            assert_eq!(v.replayed().unwrap().transactions as usize, done, "{fmt:?} from {start}, cut at {n}");
            assert!(dump(&mut v) == want[done], "{fmt:?} from {start}, cut at {n}: not the tree of {done} transactions");
        }
    }
}

/// The block being written when the power went holds its first sector only.
#[test]
fn torn_last_block_ends_log() {
    let (states, changes) = history(&K1, "torn");
    let want: Vec<_> = states.iter().map(|s| dump_clean(s)).collect();
    let log = log_of(&states, &changes, "torn", &K1, V3, -9, 100);
    for n in 0..log.writes.len() {
        let mut img = log.cut(n);
        let at = log.offset(n);
        img[at..at + 512].copy_from_slice(&log.writes[n].1[..512]);
        img[at + 512..at + 1024].fill(0xEE);
        let done = log.commits.iter().filter(|c| **c <= n).count();
        let mut v = replaying(img).unwrap_or_else(|e| panic!("block {n} torn: {e:?}"));
        assert!(dump(&mut v) == want[done], "block {n} torn: not the tree of {done} transactions");
    }
}

/// A log whose copies go to the data blocks of `big.bin`, which every state reads whole.
struct Data {
    img: Vec<u8>,
    blocks: Vec<u64>,
}

fn data(name: &str) -> Data {
    let img = image(&dir(), &Spec { name: "jbd2-data", ..K1 });
    let blocks = blocks(&img, name, "/big.bin");
    assert_eq!(blocks.len(), big().len().div_ceil(1024), "an extent file in the inode: no index block in the list");
    Data { img, blocks }
}

impl Data {
    fn read(&self, log: &Log, room: usize) -> (Vec<u8>, Replayed) {
        let mut v = Volume::mount_replaying(Mem(log.whole()), slots(room)).unwrap();
        let i = v.resolve(b"big.bin", true).unwrap();
        (read_all(&mut v, &i).unwrap(), v.replayed().unwrap())
    }
}

fn with(mut bytes: Vec<u8>, block: usize, copy: &[u8]) -> Vec<u8> {
    let end = bytes.len().min((block + 1) * 1024);
    bytes[block * 1024..end].copy_from_slice(&copy[..end - block * 1024]);
    bytes
}

/// A block that was metadata, freed and given to a file: the file's bytes were written in place, and the old copies are still in the log.
/// **Canary** `jbd2-revoke-ignored-canary`: the file reads the old copy.
#[test]
fn revoked_copy_is_not_read() {
    let d = data("revoke");
    let (old, new) = (vec![0xAA; 1024], vec![0xBB; 1024]);
    let x = d.blocks[10];
    for fmt in FORMATS {
        let mut log = Log::new(&d.img, "revoke", 1024, fmt, -4, 9);
        log.transaction(&[(x, old.clone()), (d.blocks[11], old.clone())], &[]);
        log.transaction(&[(d.blocks[12], new.clone())], &[x, 1 << 20]);
        let want = with(with(big(), 11, &old), 12, &new);
        assert!(d.read(&log, 64).0 == want, "{fmt:?}: revoked in a later transaction");
        // Its own transaction's copy too, wherever the revoke block stands.
        log.transaction(&[(d.blocks[11], new.clone())], &[d.blocks[11]]);
        assert!(d.read(&log, 64).0 == with(big(), 12, &new), "{fmt:?}: revoked in its own transaction");
        // Logged again later: the revoke is over.
        log.transaction(&[(x, new.clone())], &[]);
        assert!(d.read(&log, 64).0 == with(with(big(), 12, &new), 10, &new), "{fmt:?}: a copy after the revoke");
    }
}

#[test]
fn escaped_block_keeps_its_magic() {
    let d = data("escape");
    let mut copy = vec![0x11; 1024];
    copy[..4].copy_from_slice(&MAGIC);
    for fmt in FORMATS {
        let mut log = Log::new(&d.img, "escape", 1024, fmt, 1, 9);
        log.transaction(&[(d.blocks[7], copy.clone())], &[]);
        assert!(d.read(&log, 64).0 == with(big(), 7, &copy), "{fmt:?}");
        // Reads that start inside the magic.
        let mut v = replaying(log.whole()).unwrap();
        let i = v.resolve(b"big.bin", true).unwrap();
        for off in 0..5 {
            let mut b = [0u8; 6];
            assert_eq!(v.read(&i, 7 * 1024 + off as u64, &mut b), Ok(6));
            assert_eq!(b, copy[off..off + 6], "{fmt:?} at {off}");
        }
    }
}

/// Copies and revokes of 300 blocks at random, in a table barely large enough, against a plain model.
#[test]
fn many_transactions_match_a_model() {
    let d = data("model");
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut rnd = |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % n as u64) as usize
    };
    let mut log = Log::new(&d.img, "model", 1024, V3, -100, 1);
    let mut want: Vec<Option<Vec<u8>>> = vec![None; d.blocks.len()];
    for t in 0..14u8 {
        let mut changes = Vec::new();
        let mut revokes = Vec::new();
        for (i, w) in want.iter_mut().enumerate() {
            match rnd(8) {
                0 => {
                    let c = vec![t + 1; 1024];
                    changes.push((d.blocks[i], c.clone()));
                    *w = Some(c);
                }
                1 | 2 => {
                    revokes.push(d.blocks[i]);
                    *w = None;
                }
                _ => {}
            }
        }
        log.transaction(&changes, &revokes);
    }
    let held = want.iter().flatten().count();
    let bytes = want.iter().enumerate().fold(big(), |b, (i, w)| w.iter().fold(b, |b, c| with(b, i, c)));
    // Enough for every block at once: one slot in eight is free.
    let room = (d.blocks.len() * 8).div_ceil(7);
    let (got, replayed) = d.read(&log, room);
    assert!(got == bytes, "not what the model holds");
    assert_eq!(replayed, Replayed { transactions: 14, blocks: held as u32 });
}

#[test]
fn journal_past_slots_is_refused() {
    let d = data("room");
    let mut log = Log::new(&d.img, "room", 1024, V3, 1, 1);
    let changes: Vec<Change> = d.blocks[..15].iter().map(|&b| (b, vec![1; 1024])).collect();
    log.transaction(&changes[..14], &[]);
    assert_eq!(d.read(&log, 16).1.blocks, 14);
    // The same blocks again need no more room.
    log.transaction(&changes[..14], &[]);
    assert_eq!(d.read(&log, 16).1.blocks, 14);
    log.transaction(&changes[14..], &[]);
    let r = Volume::mount_replaying(Mem(log.whole()), slots(16));
    assert_eq!(r.err(), Some(MountError::JournalTooLarge));
}

/// A commit block that does not match: the last one is a write that did not finish, one with a transaction after it is damage.
/// **Canary** `jbd2-damage-is-end-canary`: the volume mounts without what the later transactions changed.
#[test]
fn damage_before_the_end_refuses() {
    let (states, changes) = history(&K1, "commit");
    let want: Vec<_> = states.iter().map(|s| dump_clean(s)).collect();
    for fmt in FORMATS {
        let log = log_of(&states, &changes, "commit", &K1, fmt, -9, 50);
        for t in 0..3 {
            let mut img = log.whole();
            // Without checksums only a block that is not a commit block any more can be told.
            let at = log.offset(log.commits[t] - 1) + if fmt.sums == 0 { 0 } else { 100 };
            img[at] ^= 0xFF;
            match replaying(img) {
                Ok(mut v) => {
                    assert_eq!(t, 2, "{fmt:?}: damage in transaction {t} went unnoticed");
                    assert!(dump(&mut v) == want[2], "{fmt:?}: not the tree before the last transaction");
                }
                Err(e) => assert_eq!((t < 2, e), (true, MountError::JournalDamaged(50 + t as u32)), "{fmt:?}"),
            }
        }
    }
}

/// **Canary** `jbd2-copy-csum-canary`: the damaged copy is read.
#[test]
fn a_damaged_copy_is_refused() {
    let d = data("copy");
    for sums in [2, 3] {
        for async_commit in [false, true] {
            let fmt = Format { sums, wide: true, async_commit };
            let mut log = Log::new(&d.img, "copy", 1024, fmt, 1, 5);
            log.transaction(&[(d.blocks[1], vec![1; 1024])], &[]);
            log.transaction(&[(d.blocks[2], vec![2; 1024])], &[]);
            let copy = log.commits[1] - 2;
            log.writes[copy].1[77] ^= 1;
            let r = replaying(log.whole());
            if async_commit {
                // The commit may have reached the medium before the copy: the transaction never finished.
                assert_eq!(r.ok().and_then(|v| v.replayed()).map(|r| r.transactions), Some(1), "{fmt:?}");
            } else {
                assert_eq!(r.err(), Some(MountError::JournalDamaged(6)), "{fmt:?}");
            }
            log.transaction(&[(d.blocks[3], vec![3; 1024])], &[]);
            assert_eq!(replaying(log.whole()).err(), Some(MountError::JournalDamaged(6)), "{fmt:?}: a transaction follows");
        }
    }
}

#[test]
fn unread_journal_features_are_refused() {
    let d = data("features");
    let log = |fmt: Format, incompat: Option<u32>| {
        let mut log = Log::new(&d.img, "features", 1024, fmt, 1, 5);
        log.transaction(&[(d.blocks[1], vec![1; 1024])], &[]);
        if let Some(i) = incompat { log.set_super(0x28, i); }
        log
    };
    let refused = |l: &Log| replaying(l.whole()).err();
    assert_eq!(refused(&log(V3, Some(0x33))), Some(MountError::JournalFeature(0x20)), "fast commits");
    assert_eq!(refused(&log(V3, Some(0x53))), Some(MountError::JournalFeature(0x40)), "a bit no one knows");
    assert_eq!(refused(&log(V3, Some(0x1B))), Some(MountError::JournalFeature(0x18)), "two checksum formats");
    let plain = Format { sums: 0, wide: false, async_commit: true };
    assert_eq!(refused(&log(plain, None)), Some(MountError::JournalFeature(0x4)), "asynchronous commits without checksums");

    for (off, v) in [(0x0C, 4096), (0x10, 1 << 20), (0x14, 0), (0x1C, 1 << 20)] {
        let mut l = log(V3, None);
        l.set_super(off, v);
        assert_eq!(refused(&l), Some(MountError::Journal), "superblock word {off:#x}");
    }
    let mut l = log(V3, None);
    let jsb = l.at[0] as usize * 1024;
    l.base[jsb + 0x100] ^= 1;
    assert_eq!(refused(&l), Some(MountError::Journal), "the superblock's checksum");

    // Nothing in the log: the volume is as it stands.
    let mut l = log(V3, None);
    l.set_super(0x1C, 0);
    assert_eq!(replaying(l.whole()).unwrap().replayed(), Some(Replayed { transactions: 0, blocks: 0 }));
}

/// A copy for a block past the volume's end never becomes a read.
#[test]
fn copy_outside_volume_is_refused() {
    let d = data("outside");
    let mut log = Log::new(&d.img, "outside", 1024, V3, 1, 5);
    log.transaction(&[(8 * 1024, vec![1; 1024])], &[]);
    assert_eq!(replaying(log.whole()).err(), Some(MountError::Journal));
}

/// Journals `debugfs` writes, replayed here and by `e2fsck`.
#[test]
fn journals_of_another_writer_agree() {
    let d = data("other");
    let host = dir().join("other.bin");
    std::fs::write(&host, [[0x41u8; 1024], [0x43; 1024], [0x44; 1024]].concat()).unwrap();
    let (host, b) = (host.display(), &d.blocks);
    for (n, open) in ["jo", "jo -c -v 2", "jo -c -v 3"].into_iter().enumerate() {
        let cmds = format!(
            "{open}\njw -b {},{},{} {host}\njw -r {}\njw -b {},{},{} {host}\njc\n",
            b[0], b[1], b[2], b[1], b[2], b[3], b[4]
        );
        let (img, _) = debugfs(&d.img, "other", &cmds);
        assert_ne!(le32(&img, 1024 + 0x60) & RECOVER, 0, "{open}: debugfs left no journal to replay");
        let mut v = replaying(img.clone()).unwrap_or_else(|e| panic!("{open}: {e:?}"));
        assert_eq!(v.replayed(), Some(Replayed { transactions: 3, blocks: 4 }), "{open}");
        let fscked = e2fsck_replays(&img, &format!("other-{n}"));
        let want = dump_clean(&fscked);
        assert!(want != dump_clean(&d.img) && dump(&mut v) == want, "{open}: not what e2fsck replays");
    }
}

/// Counts the bytes read as file contents, which is how the replay reads copies.
struct Counting(Mem, Rc<Cell<usize>>, Rc<Cell<usize>>);

impl BlockSource for Counting {
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<(), IoError> {
        self.0.read_at(off, buf)
    }
    fn read_data(&mut self, off: u64, buf: &mut [u8]) -> Result<(), IoError> {
        self.1.set(self.1.get() + buf.len());
        self.0.read_at(off, buf)
    }
    fn stream_end(&mut self) {
        self.2.set(self.2.get() + 1);
    }
    fn len(&self) -> u64 {
        self.0.len()
    }
}

/// The mount reads the copies it will serve, once each: a journal that wrote the same blocks many times is not read whole.
/// Canary (by hand): `check_copies` checking every tag: 20 times the bytes, and the damaged old copy refuses the mount.
#[test]
fn replaced_copies_are_not_read() {
    let d = data("once");
    let mut log = Log::new(&d.img, "once", 1024, V3, -30, 5);
    for t in 0..20u8 {
        let changes: Vec<Change> = d.blocks[..10].iter().map(|&b| (b, vec![t; 1024])).collect();
        log.transaction(&changes, &[]);
    }
    log.transaction(&[], &[d.blocks[3]]);
    // Two copies nobody reads: one replaced, one revoked.
    log.writes[1].1[9] ^= 1;
    let last = log.commits[19] - 1 - 10 + 3;
    log.writes[last].1[9] ^= 1;
    let read = Rc::new(Cell::new(0));
    let ends = Rc::new(Cell::new(0));
    let v = Volume::mount_replaying(Counting(Mem(log.whole()), read.clone(), ends.clone()), slots(64)).unwrap();
    assert_eq!(v.replayed(), Some(Replayed { transactions: 21, blocks: 9 }));
    assert_eq!(read.get(), 9 * 1024);
    assert_eq!(ends.get(), 1, "what the long reads borrowed goes back at the end of the replay");
    // And when the replay refuses the volume.
    let commit = log.commits[3] - 1;
    log.writes[commit].1[100] ^= 1;
    assert!(Volume::mount_replaying(Counting(Mem(log.whole()), read, ends.clone()), slots(64)).is_err());
    assert_eq!(ends.get(), 2);
}

struct Failing(Rc<Vec<u8>>, Rc<Cell<u32>>);

impl BlockSource for Failing {
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<(), IoError> {
        self.1.set(self.1.get().checked_sub(1).ok_or(IoError)?);
        let off = off as usize;
        buf.copy_from_slice(self.0.get(off..off + buf.len()).ok_or(IoError)?);
        Ok(())
    }
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
}

/// A read that fails is `Io`: never the end of the log, which would mount an older volume.
#[test]
fn failed_log_read_is_io() {
    let d = data("failing");
    let mut log = Log::new(&d.img, "failing", 1024, V3, -3, 5);
    for t in 0..3 {
        log.transaction(&[(d.blocks[t], vec![1; 1024]), (d.blocks[t + 9], vec![2; 1024])], &[d.blocks[20]]);
    }
    let img = Rc::new(log.whole());
    for budget in 0..10_000 {
        match Volume::mount_replaying(Failing(img.clone(), Rc::new(Cell::new(budget))), slots(64)) {
            Ok(v) => {
                assert_eq!(v.replayed(), Some(Replayed { transactions: 3, blocks: 6 }));
                assert!(budget > 30, "the replay reads the log");
                return;
            }
            Err(MountError::Io) => {}
            // The root inode is the last thing the mount reads, and answers one error for everything.
            Err(e) => assert_eq!(e, MountError::Root, "budget {budget}"),
        }
    }
    panic!("the mount never finished");
}

/// Bytes changed at random in the log and its superblock: a typed answer, never a panic or a walk without end.
#[test]
fn mangled_journals_never_panic() {
    let d = data("mangled");
    let mut state = 88_172_645_463_325_252u64;
    let mut rnd = |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % n as u64) as usize
    };
    // Without checksums every changed byte is believed.
    let mut log = Log::new(&d.img, "mangled", 1024, FORMATS[4], -4, 5);
    for t in 0..4 {
        let changes: Vec<Change> = (0..6).map(|i| (d.blocks[t * 6 + i], vec![t as u8; 1024])).collect();
        log.transaction(&changes, &[d.blocks[40 + t]]);
    }
    let img = log.whole();
    for case in 0..600 {
        let mut bad = img.clone();
        for _ in 0..1 + rnd(4) {
            // The first 64 bytes of a block are where its numbers are.
            let at = if rnd(3) == 0 { log.at[0] as usize * 1024 } else { log.offset(rnd(log.writes.len())) } + rnd(64);
            bad[at] = rnd(256) as u8;
        }
        let r = std::panic::catch_unwind(move || {
            if let Ok(mut v) = replaying(bad) {
                let _: Result<usize, Error> = azos_ext4_tests::walk(&mut v);
            }
        });
        assert!(r.is_ok(), "case {case}: the replay panicked");
    }
}
