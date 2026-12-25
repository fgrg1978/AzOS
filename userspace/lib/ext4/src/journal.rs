// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The journal (jbd2) of a volume that was not unmounted, replayed in memory: a map from each block a committed transaction wrote to its
//! copy in the log, which every later read goes through. The medium is never written.
//! Layout: docs.kernel.org/filesystems/ext4/journal.html. Numbers are big-endian here and nowhere else in the format.

use crate::map::Run;
use crate::{csum, BlockSource, Error, Inode, MountError, Volume};

const MAGIC: u32 = 0xC03B_3998;
const DESCRIPTOR: u32 = 1;
const COMMIT: u32 = 2;
const SUPER_V1: u32 = 3;
const SUPER_V2: u32 = 4;
const REVOKE: u32 = 5;

const INCOMPAT_REVOKE: u32 = 0x1;
const INCOMPAT_64BIT: u32 = 0x2;
const INCOMPAT_ASYNC_COMMIT: u32 = 0x4;
const INCOMPAT_CSUM_V2: u32 = 0x8;
const INCOMPAT_CSUM_V3: u32 = 0x10;
/// Any other bit refuses the mount: fast commits (0x20) are records of their own, not blocks.
const INCOMPAT_READ: u32 = INCOMPAT_REVOKE | INCOMPAT_64BIT | INCOMPAT_ASYNC_COMMIT | INCOMPAT_CSUM_V2 | INCOMPAT_CSUM_V3;

const SUPER_BYTES: usize = 1024;
const SUPER_CHECKSUM: usize = 0xFC;
const CSUM_TYPE_CRC32C: u8 = 4;

const HEADER: usize = 12;
/// A revoke block's first number, after the header and the count of bytes used.
const REVOKE_FIRST: usize = 16;
const COMMIT_CHECKSUM: usize = 0x10;

const TAG_MAX: usize = 16;
const TAG_UUID: usize = 16;
const TAG_ESCAPED: u32 = 0x1;
const TAG_SAME_UUID: u32 = 0x2;
const TAG_LAST: u32 = 0x8;

/// Bit of [`Slot::from`]: the copy's first word was the magic, stored as zeros.
const ESCAPED: u64 = 1 << 63;

/// One replayed block: the volume's block `to` is read at `from`. The mount is given an array of them, which bounds the journal it takes.
#[derive(Clone, Copy)]
pub struct Slot {
    to: u64,
    /// 0 in a free slot: block 0 holds no log.
    from: u64,
}

impl Slot {
    pub const FREE: Slot = Slot { to: 0, from: 0 };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Replayed {
    pub transactions: u32,
    /// Blocks of the volume read from the log.
    pub blocks: u32,
}

/// Open addressing with linear probing. At least one slot in eight stays free, so every probe ends.
pub(crate) struct Replay {
    slots: &'static mut [Slot],
    used: usize,
}

impl Replay {
    pub(crate) fn none() -> Self {
        Replay { slots: &mut [], used: 0 }
    }

    pub(crate) fn over(slots: &'static mut [Slot]) -> Self {
        slots.fill(Slot::FREE);
        Replay { slots, used: 0 }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.used == 0
    }

    fn home(&self, to: u64) -> usize {
        ((to.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32) % self.slots.len() as u64) as usize
    }

    /// The slot of `to`, or the free one where it would go. The table has a free slot.
    fn probe(&self, to: u64) -> usize {
        let mut i = self.home(to);
        while self.slots[i].from != 0 && self.slots[i].to != to {
            i = (i + 1) % self.slots.len();
        }
        i
    }

    /// Where the volume's block `to` is, and whether its first word was escaped.
    pub(crate) fn find(&self, to: u64) -> Option<(u64, bool)> {
        if self.used == 0 {
            return None;
        }
        let s = self.slots[self.probe(to)];
        (s.from != 0).then_some((s.from & !ESCAPED, s.from & ESCAPED != 0))
    }

    /// `false` when there is no room.
    fn put(&mut self, to: u64, from: u64, escaped: bool) -> bool {
        // Before the probe, which needs a free slot.
        let full = (self.used + 1) * 8 > self.slots.len() * 7;
        if full && self.find(to).is_none() {
            return false;
        }
        let i = self.probe(to);
        self.used += (self.slots[i].from == 0) as usize;
        self.slots[i] = Slot { to, from: from | if escaped { ESCAPED } else { 0 } };
        true
    }

    fn remove(&mut self, to: u64) {
        if self.find(to).is_none() {
            return;
        }
        let n = self.slots.len();
        let mut hole = self.probe(to);
        let mut i = hole;
        // Close the gap: a later slot of the same run moves into it unless its home lies after it.
        loop {
            i = (i + 1) % n;
            let s = self.slots[i];
            if s.from == 0 {
                break;
            }
            if (i + n - self.home(s.to)) % n >= (i + n - hole) % n {
                self.slots[hole] = s;
                hole = i;
            }
        }
        self.slots[hole] = Slot::FREE;
        self.used -= 1;
    }

    /// Every replayed block lies inside a volume of `blocks`.
    pub(crate) fn within(&self, blocks: u64) -> bool {
        self.slots.iter().all(|s| s.from == 0 || s.to < blocks)
    }
}

/// Give a copy whose first word was escaped that word back. `buf` starts `off` bytes into the block.
pub(crate) fn unescape(off: usize, buf: &mut [u8]) {
    for (b, m) in buf.iter_mut().zip(MAGIC.to_be_bytes().iter().skip(off)) {
        *b = *m;
    }
}

/// 0 past the end: every caller's offset is inside its block.
fn be32(b: &[u8], off: usize) -> u32 {
    b.get(off..off + 4).map_or(0, |s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn be16(b: &[u8], off: usize) -> u32 {
    be32(b, off) >> 16
}

fn unread(e: Error) -> MountError {
    if e == Error::Io { MountError::Io } else { MountError::Journal }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sums {
    None,
    V2,
    V3,
}

/// The log inside the journal's file. Its blocks are numbered from the file's start, and `first..end` is a ring.
struct Log {
    ino: Inode,
    first: u32,
    end: u32,
    sums: Sums,
    seed: u32,
    /// Block numbers have a high half.
    wide: bool,
    async_commit: bool,
    /// The last piece of the file mapped, from its block `run_at`.
    run_at: u32,
    run: Run,
}

impl Log {
    fn next(&self, at: u32) -> u32 {
        if at + 1 >= self.end { self.first } else { at + 1 }
    }

    /// The two bytes more of `V2` are in the format as written by every tool, though not in its description.
    fn tag_bytes(&self) -> usize {
        match self.sums {
            Sums::V3 => TAG_MAX,
            Sums::V2 => 10 + if self.wide { 4 } else { 0 },
            Sums::None => 8 + if self.wide { 4 } else { 0 },
        }
    }

    /// Bytes a descriptor or a revoke block has for its contents: the checksum takes the last four.
    fn room(&self, bs: usize) -> usize {
        if self.sums == Sums::None { bs } else { bs - 4 }
    }

    /// Does the checksum of the log block `b` of type `kind` match?
    fn whole(&self, kind: u32, b: &[u8]) -> bool {
        if self.sums == Sums::None {
            return true;
        }
        let at = if kind == COMMIT { COMMIT_CHECKSUM } else { b.len() - 4 };
        let c = csum(csum(self.seed, &b[..at]), &[0; 4]);
        csum(c, &b[at + 4..]) == be32(b, at)
    }

    /// What the checksum of a copy in transaction `seq` starts from.
    fn copy_seed(&self, seq: u32) -> u32 {
        csum(self.seed, &seq.to_be_bytes())
    }

    /// Is `c`, the checksum of a whole copy, the one its tag says?
    fn copy_whole(&self, sum: u32, c: u32) -> bool {
        match self.sums {
            Sums::None => true,
            _ if cfg!(feature = "jbd2-copy-csum-canary") => true,
            Sums::V2 => c & 0xFFFF == sum,
            Sums::V3 => c == sum,
        }
    }
}

struct Head {
    kind: u32,
    seq: u32,
    /// Where the block is on the volume.
    pblk: u64,
}

struct Tag {
    to: u64,
    escaped: bool,
    sum: u32,
}

/// Position in a descriptor's tags.
struct Tags {
    off: usize,
    last: bool,
}

impl Tags {
    const START: Tags = Tags { off: HEADER, last: false };
}

/// Copies checked in one read.
const BATCH: usize = 16;

/// Copies side by side in the log, from the volume's block `at`: each one's checksum and transaction.
struct Batch {
    at: u64,
    n: usize,
    of: [(u32, u32); BATCH],
}

enum Next {
    /// The log ends before this transaction.
    End,
    /// Committed, `used` blocks long, the next one at `next`.
    Committed { next: u32, used: u32, revokes: bool },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pass {
    Copies,
    Revokes,
}

impl<S: BlockSource> Volume<S> {
    /// Fill `map` with what the journal in inode `inum` committed. `map` serves no read until this returns, so the log is read as it is on the medium.
    pub(crate) fn replay_journal(&mut self, inum: u32, map: &mut Replay) -> Result<Replayed, MountError> {
        let mut done = Replayed { transactions: 0, blocks: 0 };
        let Some((mut log, mut at, mut seq)) = self.open_log(inum)? else { return Ok(done) };
        // The ring holds no more than its length, so the walk ends whatever its blocks say.
        let mut left = log.end - log.first;
        let (first, room) = (at, left);
        while let Next::Committed { next, used, revokes } = self.transaction(&mut log, at, seq, left)? {
            self.apply(&mut log, at, seq, used, Pass::Copies, map)?;
            // A revoke covers its own transaction's copies and every earlier one, never a later one.
            if revokes && !cfg!(feature = "jbd2-revoke-ignored-canary") {
                self.apply(&mut log, at, seq, used, Pass::Revokes, map)?;
            }
            done.transactions += 1;
            at = next;
            left -= used;
            seq = seq.wrapping_add(1);
        }
        done.blocks = map.used as u32;
        // An asynchronous commit had its copies checked before it counted.
        if log.sums != Sums::None && !log.async_commit {
            self.check_copies(&mut log, first, room - left, map)?;
        }
        Ok(done)
    }

    /// The log, its first block and that block's transaction. `None` when it is empty.
    fn open_log(&mut self, inum: u32) -> Result<Option<(Log, u32, u32)>, MountError> {
        let bs = self.sb.block_size as usize;
        let ino = self.inode(inum).map_err(unread)?;
        if !ino.is_file() || ino.readable().is_err() || !self.sb.features.has_journal() {
            return Err(MountError::Journal);
        }
        let mut log = Log {
            ino,
            first: 0,
            end: 0,
            sums: Sums::None,
            seed: 0,
            wide: false,
            async_commit: false,
            run_at: 0,
            run: Run { start: None, len: 0 },
        };
        let head = self.head(&mut log, 0)?.ok_or(MountError::Journal)?;
        let b = &self.blk[..SUPER_BYTES];
        let incompat = match head.kind {
            SUPER_V1 => 0,
            SUPER_V2 => be32(b, 0x28),
            _ => return Err(MountError::Journal),
        };
        let sums = incompat & (INCOMPAT_CSUM_V2 | INCOMPAT_CSUM_V3);
        log.sums = match sums {
            0 => Sums::None,
            INCOMPAT_CSUM_V2 => Sums::V2,
            INCOMPAT_CSUM_V3 => Sums::V3,
            both => return Err(MountError::JournalFeature(both)),
        };
        log.async_commit = incompat & INCOMPAT_ASYNC_COMMIT != 0;
        // A commit that may reach the medium before its blocks proves nothing without their checksums.
        let unproven = if log.async_commit && sums == 0 { INCOMPAT_ASYNC_COMMIT } else { 0 };
        let refused = incompat & !INCOMPAT_READ | unproven;
        if refused != 0 {
            return Err(MountError::JournalFeature(refused));
        }
        if sums != 0 {
            let c = csum(csum(!0, &b[..SUPER_CHECKSUM]), &[0; 4]);
            if b[0x50] != CSUM_TYPE_CRC32C || csum(c, &b[SUPER_CHECKSUM + 4..]) != be32(b, SUPER_CHECKSUM) {
                return Err(MountError::Journal);
            }
        }
        log.wide = incompat & INCOMPAT_64BIT != 0;
        log.seed = csum(!0, &b[0x30..0x40]);
        log.end = be32(b, 0x10);
        log.first = be32(b, 0x14);
        let (seq, start) = (be32(b, 0x18), be32(b, 0x1C));
        if be32(b, 0x0C) as usize != bs
            || log.end as u64 > log.ino.size / bs as u64
            || log.first == 0
            || log.first >= log.end
            || start >= log.end
            || (start != 0 && start < log.first)
        {
            return Err(MountError::Journal);
        }
        Ok((start != 0).then_some((log, start, seq)))
    }

    /// Where the log's block `at` is on the volume. Overwrites `self.blk`.
    fn log_block(&mut self, log: &mut Log, at: u32) -> Result<u64, MountError> {
        if at.wrapping_sub(log.run_at) >= log.run.len {
            log.run = self.map(&log.ino, at).map_err(unread)?;
            log.run_at = at;
        }
        let start = log.run.start.ok_or(MountError::Journal)?;
        Ok(start + (at - log.run_at) as u64)
    }

    fn load_log(&mut self, log: &mut Log, at: u32) -> Result<u64, MountError> {
        let pblk = self.log_block(log, at)?;
        self.load_block(pblk).map_err(unread)?;
        Ok(pblk)
    }

    /// Load the log's block `at` and its header. `None` when it has none.
    fn head(&mut self, log: &mut Log, at: u32) -> Result<Option<Head>, MountError> {
        let pblk = self.load_log(log, at)?;
        let b = &self.blk;
        Ok((be32(b, 0) == MAGIC).then(|| Head { kind: be32(b, 4), seq: be32(b, 8), pblk }))
    }

    fn next_tag(&mut self, log: &Log, pblk: u64, t: &mut Tags) -> Result<Option<Tag>, MountError> {
        let n = log.tag_bytes();
        if t.last || t.off + n > log.room(self.sb.block_size as usize) {
            return Ok(None);
        }
        let mut raw = [0u8; TAG_MAX];
        self.read_blocks(pblk, t.off, &mut raw[..n]).map_err(unread)?;
        let (flags, sum) = if log.sums == Sums::V3 { (be32(&raw, 4), be32(&raw, 12)) } else { (be16(&raw, 6), be16(&raw, 4)) };
        let high = if log.wide { (be32(&raw, 8) as u64) << 32 } else { 0 };
        t.off += n + if flags & TAG_SAME_UUID == 0 { TAG_UUID } else { 0 };
        t.last = flags & TAG_LAST != 0;
        Ok(Some(Tag { to: high | be32(&raw, 0) as u64, escaped: flags & TAG_ESCAPED != 0, sum }))
    }

    /// Follow transaction `seq` from `start` to its commit block, checking every block of it but the copies, which only an asynchronous
    /// commit needs checked to count. `left` blocks of the ring are not read yet.
    fn transaction(&mut self, log: &mut Log, start: u32, seq: u32, left: u32) -> Result<Next, MountError> {
        let bs = self.sb.block_size as usize;
        let (mut at, mut used) = (start, 0);
        let (mut copies_whole, mut revokes) = (true, false);
        while used < left {
            let ours = |h: &Head| h.seq == seq && matches!(h.kind, DESCRIPTOR | COMMIT | REVOKE);
            let Some(h) = self.head(log, at)?.filter(ours) else {
                if cfg!(feature = "jbd2-uncommitted-canary") && used > 0 {
                    return Ok(Next::Committed { next: at, used, revokes });
                }
                // The usual end: the log was cut here, or never written further. One block more tells a lost block from it.
                return self.cut(log, at, seq, (left - used).min(2));
            };
            if !log.whole(h.kind, &self.blk[..bs]) {
                return self.cut(log, at, seq, left - used);
            }
            let here = at;
            at = log.next(at);
            used += 1;
            match h.kind {
                COMMIT if copies_whole => return Ok(Next::Committed { next: at, used, revokes }),
                // Only an asynchronous commit can be on the medium before the copies it covers.
                COMMIT if log.async_commit => return self.cut(log, here, seq, left - used + 1),
                COMMIT => return Err(MountError::JournalDamaged(seq)),
                REVOKE => revokes = true,
                _ => {
                    let mut tags = Tags::START;
                    while let Some(tag) = self.next_tag(log, h.pblk, &mut tags)? {
                        if used == left {
                            return Ok(Next::End);
                        }
                        if log.async_commit {
                            self.load_log(log, at)?;
                            copies_whole &= log.copy_whole(tag.sum, csum(log.copy_seed(seq), &self.blk[..bs]));
                        }
                        at = log.next(at);
                        used += 1;
                    }
                }
            }
        }
        Ok(Next::End)
    }

    /// The log breaks at `at`, inside transaction `seq`. A crash leaves nothing after that. If the log goes on within `blocks` blocks from
    /// there, a transaction that did commit is damaged, and what it changed may be half in place: refused.
    fn cut(&mut self, log: &mut Log, mut at: u32, seq: u32, blocks: u32) -> Result<Next, MountError> {
        let bs = self.sb.block_size as usize;
        for _ in 1..blocks {
            at = log.next(at);
            let Some(h) = self.head(log, at)? else { continue };
            // Blocks of an earlier lap of the ring have a lower number.
            let ahead = h.seq.wrapping_sub(seq);
            let goes_on = match h.kind {
                COMMIT => ahead != 0 || !log.async_commit,
                DESCRIPTOR | REVOKE => ahead != 0,
                _ => false,
            };
            if goes_on && ahead <= blocks && log.whole(h.kind, &self.blk[..bs]) && !cfg!(feature = "jbd2-damage-is-end-canary") {
                return Err(MountError::JournalDamaged(seq));
            }
        }
        Ok(Next::End)
    }

    /// Put what the committed transaction at `at` says into `map`: its copies, or on a second pass its revokes.
    fn apply(&mut self, log: &mut Log, mut at: u32, seq: u32, used: u32, pass: Pass, map: &mut Replay) -> Result<(), MountError> {
        let bs = self.sb.block_size as usize;
        let mut n = 0;
        while n < used {
            let h = self.head(log, at)?.ok_or(MountError::JournalDamaged(seq))?;
            at = log.next(at);
            n += 1;
            if h.kind == REVOKE && pass == Pass::Revokes {
                let end = be32(&self.blk, HEADER) as usize;
                if end < REVOKE_FIRST || end > log.room(bs) {
                    return Err(MountError::JournalDamaged(seq));
                }
                let width = if log.wide { 8 } else { 4 };
                for r in self.blk[REVOKE_FIRST..end].chunks_exact(width) {
                    let to = r.iter().fold(0u64, |v, &b| v << 8 | b as u64);
                    map.remove(to);
                }
            }
            if h.kind == DESCRIPTOR {
                let mut tags = Tags::START;
                while let Some(tag) = self.next_tag(log, h.pblk, &mut tags)? {
                    if pass == Pass::Copies {
                        let from = self.log_block(log, at)?;
                        if !map.put(tag.to, from, tag.escaped) {
                            return Err(MountError::JournalTooLarge);
                        }
                    }
                    at = log.next(at);
                    n += 1;
                }
            }
        }
        Ok(())
    }
}

impl<S: BlockSource> Volume<S> {
    /// Check the copies `map` reads from, in the `used` blocks of committed transactions from `at`. A copy a later one replaced, or a
    /// revoke took out, is never read: not by a client, and not here.
    fn check_copies(&mut self, log: &mut Log, mut at: u32, used: u32, map: &Replay) -> Result<(), MountError> {
        let mut batch = Batch { at: 0, n: 0, of: [(0, 0); BATCH] };
        let mut n = 0;
        while n < used {
            let h = self.head(log, at)?.ok_or(MountError::Journal)?;
            at = log.next(at);
            n += 1;
            if h.kind != DESCRIPTOR {
                continue;
            }
            let mut tags = Tags::START;
            while let Some(tag) = self.next_tag(log, h.pblk, &mut tags)? {
                let from = self.log_block(log, at)?;
                at = log.next(at);
                n += 1;
                if map.find(tag.to).is_none_or(|(live, _)| live != from) {
                    continue;
                }
                if batch.n == BATCH || batch.at + batch.n as u64 != from {
                    self.check_batch(log, &batch)?;
                    (batch.at, batch.n) = (from, 0);
                }
                batch.of[batch.n] = (tag.sum, h.seq);
                batch.n += 1;
            }
        }
        self.check_batch(log, &batch)
    }

    fn check_batch(&mut self, log: &Log, batch: &Batch) -> Result<(), MountError> {
        let bs = self.sb.block_size as usize;
        let of = &batch.of[..batch.n];
        let (mut i, mut filled, mut c) = (0, 0, 0);
        let mut damaged = None;
        self.src
            .stream(batch.at * bs as u64, (of.len() * bs) as u64, &mut |mut piece: &[u8]| {
                while let (Some(&(sum, seq)), false) = (of.get(i), piece.is_empty()) {
                    if filled == 0 {
                        c = log.copy_seed(seq);
                    }
                    let (now, later) = piece.split_at(piece.len().min(bs - filled));
                    c = csum(c, now);
                    filled += now.len();
                    piece = later;
                    if filled == bs {
                        if !log.copy_whole(sum, c) {
                            damaged = damaged.or(Some(seq));
                        }
                        (i, filled) = (i + 1, 0);
                    }
                }
            })
            .map_err(|_| MountError::Io)?;
        match damaged {
            Some(seq) => Err(MountError::JournalDamaged(seq)),
            None if i < of.len() => Err(MountError::Io),
            None => Ok(()),
        }
    }
}

/// What a run of blocks from `pblk` reads: how many in one piece, and where when they were replayed.
pub(crate) fn piece(replay: &Replay, pblk: u64, blocks: u64) -> (u64, Option<(u64, bool)>) {
    if let Some(copy) = replay.find(pblk) {
        return (1, Some(copy));
    }
    let mut n = 1;
    while n < blocks && replay.find(pblk + n).is_none() {
        n += 1;
    }
    (n, None)
}

const _: () = assert!(SUPER_BYTES <= crate::MAX_BLOCK);
