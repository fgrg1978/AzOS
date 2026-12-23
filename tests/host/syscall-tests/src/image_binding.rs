// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Ring 3 starts only images a seccomp profile is bound to. These tests drive the check `spawn` and `execve` share.

use super::harness::serial;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

const NOT_SHIPPED: &[u8] = b"\x7fELF bytes that no image profile is bound to";

/// Compiled in with the image table, so both come from one instant. A missing file is a compile error.
const SHIPPED_UHELLO: &[u8] =
    include_bytes!(concat!(env!("AZOS_OUT"), "/build/uhello.elf"));

static REFUSALS: Mutex<Vec<(u8, u32)>> = Mutex::new(Vec::new());
static SUMMARIES: Mutex<Vec<(u8, u32)>> = Mutex::new(Vec::new());
static NOW: AtomicU64 = AtomicU64::new(0);
const WINDOW: u64 = 1_000;

fn refusal_hook(action_code: u8, digest_head: u32) {
    REFUSALS.lock().unwrap_or_else(|e| e.into_inner()).push((action_code, digest_head));
}

fn summary_hook(kind: u8, count: u32) {
    SUMMARIES.lock().unwrap_or_else(|e| e.into_inner()).push((kind, count));
}

fn clock() -> u64 {
    NOW.load(Ordering::SeqCst)
}

fn refusals() -> Vec<(u8, u32)> {
    REFUSALS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn summaries() -> Vec<(u8, u32)> {
    SUMMARIES.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// The recorder and the per-task bound installed, both logs empty, the clock
/// at 0.
fn arm() {
    __cap_deny_limiter_clear_for_tests();
    REFUSALS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    SUMMARIES.lock().unwrap_or_else(|e| e.into_inner()).clear();
    NOW.store(0, Ordering::SeqCst);
    set_cap_deny_limiter(clock, WINDOW, summary_hook);
    set_exec_refused_recorder(refusal_hook);
}

fn disarm() {
    __exec_refused_recorder_clear_for_tests();
    __cap_deny_limiter_clear_for_tests();
}

fn digest_head(bytes: &[u8]) -> u32 {
    let d = azos_caps::seccomp::image_digest(bytes);
    u32::from_be_bytes([d[0], d[1], d[2], d[3]])
}

/// One `SAFETY_EXEC_REFUSED` record carries the ring-3 action and the digest's first four bytes.
/// **Canary.** Make `exec_image_is_bound_by_digest` return `true` first: the image is bound and nothing is recorded.
#[test]
fn an_image_no_profile_is_bound_to_is_refused_and_recorded() {
    let _g = serial();
    arm();
    assert!(!exec_image_is_bound(NOT_SHIPPED), "an unbound image was taken for a shipped one");
    assert_eq!(refusals(), vec![(EXEC_REFUSED_ACTION_RING3, digest_head(NOT_SHIPPED))]);
    disarm();
}

/// **Canary.** Make `exec_image_is_bound_by_digest` return `false` unconditionally: the shipped image is refused.
#[test]
fn a_shipped_image_is_bound_and_nothing_is_recorded() {
    let _g = serial();
    arm();
    let d = azos_caps::seccomp::image_digest(SHIPPED_UHELLO);
    assert!(
        azos_caps::seccomp::image_for_digest(&d).is_some(),
        "$AZOS_OUT/build/uhello.elf (sha256 {:02x}{:02x}{:02x}{:02x}..) is in no row of $AZOS_OUT/build/image_hashes.rs: \
         the two were compiled from different `make` runs ($AZOS_OUT/build/ was rewritten while this crate \
         compiled, or the table was made from a configuration that does not enable uhello). Run \
         `make host-image-table`, then the tests again; this is not a binding failure.",
        d[0], d[1], d[2], d[3]
    );
    assert!(exec_image_is_bound(SHIPPED_UHELLO), "a shipped image was refused");
    assert!(refusals().is_empty(), "a shipped image was recorded as refused: {:?}", refusals());
    disarm();
}

/// **Bounded.** A ring-3 loop of refused images writes at most
/// `DENIAL_RECORDS_PER_WINDOW` records per window; the rest come out as one
/// summary under `DENIAL_KIND_EXEC_REFUSED`. Every image is still refused.
///
/// **Canary.** Call the recorder without `admit_denial_record` in
/// `record_exec_refused_recorded`: twenty records.
#[test]
fn a_loop_of_refused_images_is_bounded_under_its_own_kind() {
    let _g = serial();
    arm();
    for _ in 0..20 {
        assert!(!exec_image_is_bound(NOT_SHIPPED));
    }
    assert_eq!(refusals().len(), DENIAL_RECORDS_PER_WINDOW as usize, "the refusal loop was not bounded");
    NOW.store(WINDOW, Ordering::SeqCst);
    cap_denial_flush_pending();
    assert_eq!(summaries(), vec![(DENIAL_KIND_EXEC_REFUSED, 16)]);
    disarm();
}

/// **Bounded.** A loop of images that ask for a dynamic linker writes at most `DENIAL_RECORDS_PER_WINDOW`
/// records per window, each carrying the interpreter action and the digest head; the rest come out as one
/// summary under `DENIAL_KIND_EXEC_REFUSED`.
///
/// **Canary.** Make `record_interp_refused` call the recorder without the denial bound, or pass
/// `EXEC_REFUSED_ACTION_RING3`: this test goes red.
#[test]
fn interpreter_refusals_are_bounded() {
    let _g = serial();
    arm();
    let digest = azos_caps::seccomp::image_digest(NOT_SHIPPED);
    for _ in 0..20 {
        record_interp_refused(&digest);
    }
    let head = digest_head(NOT_SHIPPED);
    assert_eq!(refusals(), vec![(EXEC_REFUSED_ACTION_INTERP, head); DENIAL_RECORDS_PER_WINDOW as usize]);
    NOW.store(WINDOW, Ordering::SeqCst);
    cap_denial_flush_pending();
    assert_eq!(summaries(), vec![(DENIAL_KIND_EXEC_REFUSED, 20 - DENIAL_RECORDS_PER_WINDOW)]);
    disarm();
}

/// A file system whose one file is [`NOT_SHIPPED`], with a content stamp, so
/// the image is read through the verified-image cache.
struct StampedDisk { hashed: std::sync::atomic::AtomicU32 }
impl crate::file_ops::FileOps for StampedDisk {
    fn open_at(&self, _: &[u8], _: &[u8], _: azos_abi::fs::OpenFlags) -> i64 { -1 }
    fn close(&self, _: i32) -> i64 { -1 }
    fn read(&self, _: i32, _: azos_abi::fs::Place, _: &mut [u8]) -> i64 { -1 }
    fn write(&self, _: i32, _: azos_abi::fs::Place, _: &[u8]) -> i64 { -1 }
    fn dup(&self, _: i32) -> i64 { -1 }
    fn mkdir(&self, _: &[u8], _: &[u8]) -> i64 { -1 }
    fn unlink(&self, _: &[u8], _: &[u8]) -> i64 { -1 }
    fn release_all(&self, _: u32) -> usize { 0 }
    fn read_whole(&self, _: &[u8], dst: &mut [u8]) -> usize {
        dst[..NOT_SHIPPED.len()].copy_from_slice(NOT_SHIPPED);
        NOT_SHIPPED.len()
    }
    fn read_whole_with(&self, p: &[u8], dst: &mut [u8], sink: &mut dyn FnMut(&[u8])) -> usize {
        self.hashed.fetch_add(1, Ordering::SeqCst);
        let n = self.read_whole(p, dst);
        sink(&dst[..n]);
        n
    }
    fn content_stamp(&self, _: &[u8]) -> Option<crate::file_ops::ContentStamp> {
        Some(crate::file_ops::ContentStamp { fs: 7, epoch: 1, id: 3, size: NOT_SHIPPED.len() as u64 })
    }
}
static STAMPED: StampedDisk = StampedDisk { hashed: std::sync::atomic::AtomicU32::new(0) };

/// **A cached digest changes no refusal (SPAWNCACHE).** An image no
/// profile is bound to, read by path twice: the second read takes its digest
/// from the verified-image cache (no hash pass), and the digest is refused and
/// recorded exactly as the first, under the same head.
#[test]
fn a_cached_digest_of_an_unbound_image_is_refused_again() {
    let _g = serial();
    arm();
    crate::image_cache::clear();
    STAMPED.hashed.store(0, Ordering::SeqCst);
    let mut buf = [0u8; 256];
    for _ in 0..2 {
        let v = crate::image_cache::read_verified(&STAMPED, b"/fat/NOPE.ELF", &mut buf).expect("read");
        assert!(!exec_image_is_bound_by_digest(&v.digest));
    }
    assert_eq!(STAMPED.hashed.load(Ordering::SeqCst), 1, "the second read was a cache hit");
    let head = digest_head(NOT_SHIPPED);
    assert_eq!(refusals(), vec![(EXEC_REFUSED_ACTION_RING3, head); 2]);
    crate::image_cache::clear();
    disarm();
}
