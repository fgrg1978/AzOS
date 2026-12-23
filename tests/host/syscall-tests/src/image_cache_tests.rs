// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `read_verified` against a medium whose stamp the test controls. The digest answered is the SHA-256 of the bytes in the buffer.

use crate::file_ops::{ContentStamp, FileOps};
use crate::image_cache::{self, read_verified};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Mutex;

/// One file. `epoch` stands for the volume's write epoch; `stamps` off is a
/// backend with no stamps (tmpfs).
struct Medium {
    bytes: Mutex<Vec<u8>>,
    epoch: AtomicU64,
    stamps: AtomicBool,
    /// Rewrite the file (and move the epoch) after the next read copied it
    /// out: a write that lands while the image is read.
    write_during_read: Mutex<Option<Vec<u8>>>,
    hashed_reads: AtomicU32,
    plain_reads: AtomicU32,
    /// The stamp's backend: 1 is `/fat`, 2 the removable volume.
    fs: AtomicU32,
}

impl Medium {
    const fn new() -> Self {
        Medium {
            bytes: Mutex::new(Vec::new()),
            epoch: AtomicU64::new(1),
            stamps: AtomicBool::new(true),
            write_during_read: Mutex::new(None),
            hashed_reads: AtomicU32::new(0),
            plain_reads: AtomicU32::new(0),
            fs: AtomicU32::new(1),
        }
    }
    fn reset(&self, bytes: &[u8]) {
        *self.bytes.lock().unwrap() = bytes.to_vec();
        self.epoch.fetch_add(1, Ordering::SeqCst);
        self.stamps.store(true, Ordering::SeqCst);
        self.fs.store(1, Ordering::SeqCst);
        *self.write_during_read.lock().unwrap() = None;
        self.hashed_reads.store(0, Ordering::SeqCst);
        self.plain_reads.store(0, Ordering::SeqCst);
    }
    /// The rewrite of an image in place: same cluster, same size, new bytes.
    fn rewrite(&self, bytes: &[u8]) {
        *self.bytes.lock().unwrap() = bytes.to_vec();
        self.epoch.fetch_add(1, Ordering::SeqCst);
    }
    /// Another medium behind the same stamp: no epoch moves (a card swapped
    /// in a reader that reports nothing).
    fn swap_silently(&self, bytes: &[u8]) {
        *self.bytes.lock().unwrap() = bytes.to_vec();
    }
    fn copy_out(&self, dst: &mut [u8]) -> usize {
        let n = {
            let b = self.bytes.lock().unwrap();
            if b.len() >= dst.len() { return 0; }
            dst[..b.len()].copy_from_slice(&b);
            b.len()
        };
        if let Some(new) = self.write_during_read.lock().unwrap().take() {
            // The new bytes landed over what was copied, then the epoch moved.
            dst[..new.len()].copy_from_slice(&new);
            self.rewrite(&new);
        }
        n
    }
}

impl FileOps for Medium {
    fn open_at(&self, _: &[u8], _: &[u8], _: azos_abi::fs::OpenFlags) -> i64 { -1 }
    fn close(&self, _: i32) -> i64 { -1 }
    fn read(&self, _: i32, _: azos_abi::fs::Place, _: &mut [u8]) -> i64 { -1 }
    fn write(&self, _: i32, _: azos_abi::fs::Place, _: &[u8]) -> i64 { -1 }
    fn dup(&self, _: i32) -> i64 { -1 }
    fn mkdir(&self, _: &[u8], _: &[u8]) -> i64 { -1 }
    fn unlink(&self, _: &[u8], _: &[u8]) -> i64 { -1 }
    fn release_all(&self, _: u32) -> usize { 0 }
    fn read_whole(&self, _: &[u8], dst: &mut [u8]) -> usize {
        self.plain_reads.fetch_add(1, Ordering::SeqCst);
        self.copy_out(dst)
    }
    fn read_whole_with(&self, _: &[u8], dst: &mut [u8], sink: &mut dyn FnMut(&[u8])) -> usize {
        self.hashed_reads.fetch_add(1, Ordering::SeqCst);
        let n = self.copy_out(dst);
        // In runs, as the kernel's does.
        for run in dst[..n].chunks(700) { sink(run); }
        n
    }
    fn content_stamp(&self, _: &[u8]) -> Option<ContentStamp> {
        if !self.stamps.load(Ordering::SeqCst) { return None; }
        let size = self.bytes.lock().unwrap().len() as u64;
        Some(ContentStamp { fs: self.fs.load(Ordering::SeqCst), epoch: self.epoch.load(Ordering::SeqCst), id: 3, size })
    }
}

static M: Medium = Medium::new();
const PATH: &[u8] = b"/fat/TOOLBOX.ELF";

fn image(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(13).wrapping_add(seed)).collect()
}

fn sha(b: &[u8]) -> [u8; 32] { azos_caps::seccomp::image_digest(b) }

fn start(bytes: &[u8]) -> super::harness::SerialGuard {
    // The suite's one lock: the digest table is process-wide, and the exec
    // tests use it too.
    let g = super::harness::serial();
    image_cache::clear();
    M.reset(bytes);
    g
}

/// **The first read hashes in the same pass and remembers; the second
/// takes the digest without hashing.** Same bytes, same stamp.
#[test]
fn a_repeat_read_of_unchanged_bytes_hits() {
    let img = image(1, 5000);
    let _g = start(&img);
    let mut buf = vec![0u8; 8192];
    let a = read_verified(&M, PATH, &mut buf).unwrap();
    assert!(!a.hit);
    assert_eq!(a.digest, sha(&img));
    assert_eq!(M.hashed_reads.load(Ordering::SeqCst), 1, "a miss hashes while it reads");
    let b = read_verified(&M, PATH, &mut buf).unwrap();
    assert!(b.hit);
    assert_eq!(b.digest, sha(&buf[..b.total]));
    assert_eq!(M.hashed_reads.load(Ordering::SeqCst), 1, "a hit does not hash");
}

/// **A file rewritten in place (same cluster, same size) is never run
/// under its old digest.** The epoch moved, so the cached digest no longer
/// applies; the new bytes are hashed.
///
/// **Canary.** `digest-cache-stale-canary` (the epoch is ignored): the old
/// digest comes back for the new bytes.
#[test]
fn a_rewritten_file_is_hashed_again() {
    let img = image(2, 5000);
    let _g = start(&img);
    let mut buf = vec![0u8; 8192];
    assert!(!read_verified(&M, PATH, &mut buf).unwrap().hit);
    let new = image(3, 5000);
    M.rewrite(&new);
    let v = read_verified(&M, PATH, &mut buf).unwrap();
    assert!(!v.hit, "the old digest must not serve new bytes");
    assert_eq!(v.digest, sha(&new));
    assert_eq!(&buf[..v.total], &new[..]);
}

/// **A write that lands while a hit reads the image: the bytes read are
/// hashed, never given the cached digest.** Otherwise the profile picked
/// for the old bytes would be applied to bytes nobody verified.
///
/// **Canary.** `digest-recheck-canary` (no stamp check after the read):
/// the cached digest of the old bytes comes back.
#[test]
fn a_write_during_a_hit_is_hashed() {
    let img = image(4, 5000);
    let _g = start(&img);
    let mut buf = vec![0u8; 8192];
    assert!(!read_verified(&M, PATH, &mut buf).unwrap().hit);
    let new = image(5, 5000);
    *M.write_during_read.lock().unwrap() = Some(new.clone());
    let v = read_verified(&M, PATH, &mut buf).unwrap();
    assert_eq!(&buf[..v.total], &new[..]);
    assert!(!v.hit);
    assert_eq!(v.digest, sha(&new), "the digest of what is in the buffer");
}

/// A cached file changes between lookup and reading its first header. The refusal must name the new bytes.
#[test]
fn streamed_refusal_identifies_read_bytes() {
    let old = image(1, 200);
    let new = image(2, old.len());
    let _g = start(&old);
    let old_stamp = M.content_stamp(PATH).unwrap();
    image_cache::remember(&old_stamp, &sha(&old));
    let mut header = [0; 32];
    let mut chunk = [0; 16];
    let mut off = 0;
    let v = image_cache::read_verified_stream(&M, PATH, Some(old_stamp), new.len(), &mut header, &mut chunk, |dst| {
        if off == 0 { M.rewrite(&new); }
        dst.copy_from_slice(&new[off..off + dst.len()]);
        off += dst.len();
        dst.len()
    }).unwrap();
    assert_eq!(&header[..], &new[..header.len()]);
    assert!(!v.hit && v.stamp.is_none());
    assert_eq!(v.digest, sha(&new));
}

/// **A write that lands while a miss reads: the digest of what was read is
/// answered, and nothing is remembered under either stamp.**
#[test]
fn a_write_during_a_miss_is_not_remembered() {
    let img = image(6, 5000);
    let _g = start(&img);
    let mut buf = vec![0u8; 8192];
    let new = image(7, 5000);
    *M.write_during_read.lock().unwrap() = Some(new.clone());
    let v = read_verified(&M, PATH, &mut buf).unwrap();
    assert!(!v.hit);
    assert_eq!(v.digest, sha(&buf[..v.total]));
    assert_eq!(image_cache::live_entries(), 0);
    // The next read is a miss again, of the new bytes.
    let w = read_verified(&M, PATH, &mut buf).unwrap();
    assert!(!w.hit);
    assert_eq!(w.digest, sha(&new));
}

/// **A file system with no stamps is never cached.** (tmpfs.)
#[test]
fn no_stamp_no_cache() {
    let img = image(8, 3000);
    let _g = start(&img);
    M.stamps.store(false, Ordering::SeqCst);
    let mut buf = vec![0u8; 8192];
    for _ in 0..3 {
        let v = read_verified(&M, PATH, &mut buf).unwrap();
        assert!(!v.hit);
        assert_eq!(v.digest, sha(&img));
    }
    assert_eq!(image_cache::live_entries(), 0);
}

/// **A file that does not fit is refused, cached or not** (the whole-file
/// rule of `read_whole`).
#[test]
fn a_file_that_does_not_fit_is_refused() {
    let img = image(9, 9000);
    let _g = start(&img);
    let mut buf = vec![0u8; 8192];
    assert_eq!(read_verified(&M, PATH, &mut buf), Err(-1));
}

/// **The table is bounded and replaces the least recently used entry.**
#[test]
fn the_table_replaces_the_least_recently_used() {
    let _g = start(&image(10, 100));
    let st = |id: u64| ContentStamp { fs: 1, epoch: 1_000_000, id, size: 100 };
    let slots = azos_limits::EXEC_DIGEST_SLOTS;
    for id in 0..slots as u64 {
        image_cache::remember(&st(id), &[id as u8; 32]);
    }
    // Touch 0, so 1 is now the oldest.
    assert_eq!(image_cache::digest_for(&st(0)), Some([0u8; 32]));
    let new = st(slots as u64);
    image_cache::remember(&new, &[99u8; 32]);
    assert_eq!(image_cache::live_entries(), slots);
    assert_eq!(image_cache::digest_for(&st(1)), None, "the LRU entry went");
    assert_eq!(image_cache::digest_for(&st(0)), Some([0u8; 32]));
    assert_eq!(image_cache::digest_for(&new), Some([99u8; 32]));
    // A lookup at a later epoch drops every entry of that backend.
    let later = ContentStamp { epoch: 1_000_001, ..st(0) };
    assert_eq!(image_cache::digest_for(&later), None);
    assert_eq!(image_cache::live_entries(), 0);
}

#[test]
fn exec_limits_fifth_digest() {
    let _g = start(&[]);
    let stamp = |id| ContentStamp { fs: 1, epoch: 1, id, size: 100 };
    for id in 0..5 {
        image_cache::remember(&stamp(id), &[id as u8; 32]);
    }
    let first = (azos_limits::EXEC_DIGEST_SLOTS >= 5).then_some([0; 32]);
    assert_eq!(image_cache::digest_for(&stamp(0)), first);
    assert_eq!(image_cache::digest_for(&stamp(4)), Some([4; 32]));
}

#[test]
fn exec_limits_image_sizes() {
    assert_eq!(core::mem::size_of::<ExecBounce>(), azos_limits::EXEC_BOUNCE_KB * 1024);
    assert_eq!(STREAM_MAX_BYTES, azos_limits::EXEC_STREAM_MAX_MB * 1024 * 1024);
}

#[test]
fn exec_limits_config_ranges() {
    let suite = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let status = std::process::Command::new("python3")
        .arg(suite.join("exec_limits.py"))
        .current_dir(suite.join("../../.."))
        .status()
        .expect("run Kconfig range checks");
    assert!(status.success());
}

/// Restores Kconfig `EXEC_REMOVABLE_REHASH` when a test that flips it ends.
struct Rehash;
impl Drop for Rehash {
    fn drop(&mut self) {
        image_cache::set_rehash_removable(azos_limits::EXEC_REMOVABLE_REHASH);
    }
}

/// **An image on a removable volume is hashed on every read.** A card
/// swapped under a mounted volume moves no epoch: the clone that has one
/// image rewritten in place keeps the stamp (same cluster, same size, same
/// epoch). The second read gets the second card's digest, and the bytes it
/// hashed are the bytes in the buffer.
///
/// **Canary.** `digest-removable-trusted-canary` (the stamp is trusted
/// although the option says it is not): the first card's digest comes back
/// for the second card's bytes.
#[test]
fn a_silent_card_swap_on_a_removable_volume_is_hashed() {
    let img = image(5, 5000);
    let _g = start(&img);
    let _r = Rehash;
    image_cache::set_rehash_removable(true);
    M.fs.store(2, Ordering::SeqCst);
    let mut buf = vec![0u8; 8192];
    let a = read_verified(&M, PATH, &mut buf).unwrap();
    assert_eq!(a.digest, sha(&img));
    let clone = image(6, 5000);
    M.swap_silently(&clone);
    let b = read_verified(&M, PATH, &mut buf).unwrap();
    assert!(!b.hit, "no digest is taken on a removable volume's word");
    assert_eq!(b.digest, sha(&buf[..b.total]));
    assert_eq!(b.digest, sha(&clone));
    assert_eq!(image_cache::live_entries(), 0, "nothing was remembered for it");
    assert!(image_cache::frames_for(&ContentStamp { fs: 2, epoch: 1, id: 3, size: 5000 }).is_none());
}

/// **Without `EXEC_REMOVABLE_REHASH` a removable volume's stamp is trusted
/// like `/fat`'s**: the repeat read hits (the cost the option adds is gone,
/// and so is its protection against a silent swap).
#[test]
fn without_the_option_a_removable_stamp_is_trusted() {
    let img = image(7, 5000);
    let _g = start(&img);
    let _r = Rehash;
    image_cache::set_rehash_removable(false);
    M.fs.store(2, Ordering::SeqCst);
    let mut buf = vec![0u8; 8192];
    assert!(!read_verified(&M, PATH, &mut buf).unwrap().hit);
    assert!(read_verified(&M, PATH, &mut buf).unwrap().hit);
}

/// **A retired removable volume takes its digests with it, and only its
/// own.** `forget_fs` drops every entry of that backend; `/fat`'s stay.
///
/// **Canary.** `image-forget-noop-canary`: `forget_fs` drops nothing.
#[test]
fn a_retired_volume_forgets_its_digests_and_leaves_the_boot_volumes() {
    let img = image(8, 5000);
    let _g = start(&img);
    let _r = Rehash;
    image_cache::set_rehash_removable(false);
    let mut buf = vec![0u8; 8192];
    image_cache::remember(&ContentStamp { fs: 1, epoch: 9, id: 4, size: 1 }, &[1; 32]);
    M.fs.store(2, Ordering::SeqCst);
    read_verified(&M, PATH, &mut buf).unwrap();
    assert_eq!(image_cache::live_entries(), 2);
    assert_eq!(image_cache::forget_fs(crate::file_ops::STAMP_FS_REMOVABLE), 1);
    assert_eq!(image_cache::live_entries(), 1);
    assert!(!read_verified(&M, PATH, &mut buf).unwrap().hit, "the retired volume's digest is gone");
    assert!(image_cache::digest_for(&ContentStamp { fs: 1, epoch: 9, id: 4, size: 1 }).is_some());
}
