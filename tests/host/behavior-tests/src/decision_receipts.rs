// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::flight_recorder;
use super::log_storage_mock as fsmock;
use super::logger::*;

/// One refusal with no image is four records, the parts of the compact receipt.
const PARTS: usize = 4;

fn rt_yes() -> bool { true }
fn rt_no() -> bool { false }

/// Records on the storage after the header, decoded.
fn on_disk() -> Vec<LogRecord> {
    let bytes = fsmock::file_bytes(0);
    bytes[LOG_FILE_HEADER_BYTES..]
        .chunks(LOG_RECORD_SIZE)
        .map(|c| LogRecord::decode(c.try_into().unwrap()))
        .collect()
}

/// A non-RT refusal is on storage when the sink returns, and decodes to the rule, subject and numbers.
/// **Canary.** Skip `push_durable_group` in `log_decision_provenance_durable`: no record, red.
/// **Canary.** Swap two fields in `ProvenanceRecord::to_compact`: the decode assertions go red.
#[test]
fn a_refusal_is_one_record_on_the_storage_with_its_numbers() {
    let _g = flight_recorder::begin(0);
    logger_set_rt_probe(rt_no);
    logger_init().expect("mount succeeds");
    // rule 0 (deadline admission), verdict 1 (refuse), tid 7.
    // 5000/10000 us asked, 2000 us free, reason 2 packed above bit 32.
    let day = 86_400_000_000_000u64;
    let n = [5_000, day, 2_000 | 2u64 << 32];
    decision_refusal_sink(&azos_decision::ProvenanceRecord::new(0, 1, 7, n));
    let recs = on_disk();
    assert_eq!(recs.len(), PARTS, "one receipt, its parts together");
    assert!(recs.iter().all(|r| r.kind == LOG_EVT_SAFETY_VIOLATION));
    assert_eq!((recs[0].payload[0], recs[0].payload[1], recs[0].payload[2]), (SAFETY_DECISION_REFUSED, 0, 1));
    let parts: Vec<&[u8]> = recs.iter().map(|r| &r.payload[..]).collect();
    let q = azos_decision::ProvenanceRecord::from_compact(&parts).unwrap();
    assert_eq!((q.rule, q.verdict, q.subject, q.n), (0, 1, 7, n));
    assert_ne!(q.session_id, 0, "the receipt names its boot");
    logger_shutdown();
}

/// An RT caller's refusal stays on the ring until a non-RT flush; the caller does not write storage.
/// **Canary.** `log_decision_refusal_durable` calls `logger_flush_now` instead of `logger_flush`:
/// the storage assertion goes red.
#[test]
fn an_rt_callers_refusal_is_queued_not_written() {
    let _g = flight_recorder::begin(0);
    logger_init().expect("mount succeeds");
    logger_set_rt_probe(rt_yes);
    decision_refusal_sink(&azos_decision::ProvenanceRecord::new(0, 1, 7, [1, 2, 3]));
    logger_set_rt_probe(rt_no);
    assert_eq!(fsmock::file_bytes(0).len(), LOG_FILE_HEADER_BYTES,
               "the RT caller wrote to the storage itself");
    assert_eq!(logger_ring_len(), PARTS, "the refusal was not queued");
    logger_flush().expect("the flusher's flush");
    let recs = on_disk();
    assert_eq!(recs.len(), PARTS);
    assert_eq!(recs[0].payload[0], SAFETY_DECISION_REFUSED);
    logger_shutdown();
}

/// Inside a SpinLock the refusal is queued, with no wake, until the flusher writes it.
/// **Canary.** Drop the `may_block` test from `atomic_caller`: red.
#[test]
fn a_refusal_in_a_spinlock_section_is_queued_for_the_flusher() {
    static LOCK: azos_sync::SpinLock<()> = azos_sync::SpinLock::new(());
    let _g = flight_recorder::begin(0);
    logger_set_rt_probe(rt_no);
    logger_init().expect("mount succeeds");
    azos_sync::waitqueue::set_caller_tid(7);
    let locked = LOCK.lock();
    decision_refusal_sink(&azos_decision::ProvenanceRecord::new(0, 1, 7, [1, 2, 3]));
    assert_eq!(fsmock::file_bytes(0).len(), LOG_FILE_HEADER_BYTES,
               "the caller wrote to the storage holding a SpinLock");
    assert_eq!(logger_ring_len(), PARTS, "the refusal was not queued");
    assert!(durable_record_pending(), "the record is owed to the medium");
    drop(locked);
    logger_flusher_pass();
    assert_eq!(on_disk().len(), PARTS, "the flusher wrote it");
    assert!(!durable_record_pending());

    decision_refusal_sink(&azos_decision::ProvenanceRecord::new(0, 1, 7, [1, 2, 3]));
    assert_eq!(on_disk().len(), 2 * PARTS, "out of the section the caller writes");

    logger_canary_atomic_flush(true);
    let locked = LOCK.lock();
    decision_refusal_sink(&azos_decision::ProvenanceRecord::new(0, 1, 7, [1, 2, 3]));
    drop(locked);
    logger_canary_atomic_flush(false);
    assert_eq!(on_disk().len(), 3 * PARTS, "the canary did not put the old behaviour back");
    azos_sync::waitqueue::set_caller_tid(u32::MAX);
    logger_shutdown();
}

/// A boot path under the lock still writes: no flusher may exist yet, and the boot may halt next.
/// **Canary.** Drop the `caller_tid` test from `atomic_caller`: red.
#[test]
fn a_boot_path_under_a_lock_still_writes_its_record() {
    static LOCK: azos_sync::SpinLock<()> = azos_sync::SpinLock::new(());
    let _g = flight_recorder::begin(0);
    logger_set_rt_probe(rt_no);
    logger_init().expect("mount succeeds");
    for tid in [0, u32::MAX] {
        azos_sync::waitqueue::set_caller_tid(tid);
        let _locked = LOCK.lock();
        log_safety_violation_durable(SAFETY_ESTOP, 2, 0).expect("written in the caller");
    }
    azos_sync::waitqueue::set_caller_tid(u32::MAX);
    assert_eq!(on_disk().len(), 2);
    logger_shutdown();
}

/// A latch record under a SpinLock stays owed until the flusher writes it; deferral may delay it, not lose it.
/// **Canary.** Skip the latch tracking in `log_safety_violation_durable`: the pending assertion goes red.
#[test]
fn a_latch_record_in_a_spinlock_section_stays_pinned_for_the_flusher() {
    static LOCK: azos_sync::SpinLock<()> = azos_sync::SpinLock::new(());
    let _g = flight_recorder::begin(0);
    logger_set_rt_probe(rt_no);
    logger_init().expect("mount succeeds");
    let (durable_before, _, _) = logger_latch_stats();
    azos_sync::waitqueue::set_caller_tid(7);
    let locked = LOCK.lock();
    assert_eq!(log_safety_violation_durable(SAFETY_ESTOP, 2, 0), Err(LogStorageError::Deferred));
    drop(locked);
    azos_sync::waitqueue::set_caller_tid(u32::MAX);
    assert!(logger_latch_stats().2, "the latch record is not pending");
    logger_flusher_pass();
    let (durable, _, pending) = logger_latch_stats();
    assert_eq!((durable - durable_before, pending), (1, false));
    assert_eq!(on_disk()[0].payload[0], SAFETY_ESTOP);
    logger_shutdown();
}

/// The drain waits only as long as allowed: an unserved flusher returns false and the record stays owed.
/// **Canary.** Return from `logger_drain` without its wait: storage goes red.
/// **Canary.** Ignore `expired`: the first call never returns.
#[test]
fn a_power_off_drain_is_bounded_and_ends_with_the_record_written() {
    use std::cell::Cell;
    let _g = flight_recorder::begin(0);
    logger_init().expect("mount succeeds");
    logger_set_rt_probe(rt_yes);
    decision_refusal_sink(&azos_decision::ProvenanceRecord::new(0, 1, 7, [1, 2, 3]));
    logger_set_rt_probe(rt_no);
    let looks = Cell::new(0);
    assert!(!logger_drain(&|| looks.get() >= 3, &|| looks.set(looks.get() + 1)));
    assert_eq!(fsmock::file_bytes(0).len(), LOG_FILE_HEADER_BYTES);
    assert!(logger_drain(&|| false, &|| { logger_flusher_pass(); }));
    assert_eq!(on_disk().len(), PARTS, "the drain ended with the record on the storage");
    logger_shutdown();
}

/// While held, a flusher pass leaves the ring alone and only the drain writes it.
/// **Canary.** Skip the `LOG_FLUSHER_HELD` test: the first assertion goes red,
/// and the drain canary stops discriminating.
#[test]
fn a_held_flusher_writes_only_for_the_drain() {
    let _g = flight_recorder::begin(0);
    logger_init().expect("mount succeeds");
    logger_set_rt_probe(rt_yes);
    decision_refusal_sink(&azos_decision::ProvenanceRecord::new(0, 1, 7, [1, 2, 3]));
    logger_set_rt_probe(rt_no);
    logger_hold_flusher();
    logger_flusher_pass();
    assert_eq!(fsmock::file_bytes(0).len(), LOG_FILE_HEADER_BYTES, "a held flusher wrote");
    assert!(logger_drain(&|| false, &|| { logger_flusher_pass(); }));
    assert_eq!(on_disk().len(), PARTS);
    logger_shutdown();
}

/// An image and a topology row add a fifth record; with no image that part is not written.
/// **Canary.** Skip the image part in `to_compact`: the count goes red.
/// **Canary.** Write the row at bytes 12..16 of part 2: the decoded row goes red.
#[test]
fn a_refusal_with_provenance_is_its_parts_and_the_image() {
    let _g = flight_recorder::begin(0);
    logger_set_rt_probe(rt_no);
    logger_init().expect("mount succeeds");
    let mut p = azos_decision::ProvenanceRecord::new(2, 1, 9, [11, 22, 33]);
    p.image_hash_prefix = 0x0123_4567_89AB_CDEF;
    p.topology_row_id = 4;
    p.set_authority(5, 6); // not durable in the compact form
    decision_refusal_sink(&p);
    let recs = on_disk();
    assert_eq!(recs.len(), PARTS + 1, "four parts + the image");
    assert_eq!((recs[0].payload[0], recs[1].payload[0]), (SAFETY_DECISION_REFUSED, SAFETY_DECISION_PROVENANCE));
    let parts: Vec<&[u8]> = recs.iter().map(|r| &r.payload[..]).collect();
    let q = azos_decision::ProvenanceRecord::from_compact(&parts).unwrap();
    assert_eq!((q.rule, q.verdict, q.subject, q.n), (2, 1, 9, [11, 22, 33]));
    assert_eq!((q.image_hash_prefix, q.topology_row_id), (0x0123_4567_89AB_CDEF, 4));
    assert_eq!((q.warrant, q.parent), (0, 0), "the authority does not fit the compact form");
    logger_shutdown();
    drop(_g);
    let _g2 = flight_recorder::begin(0);
    logger_init().expect("mount succeeds");
    decision_refusal_sink(&azos_decision::ProvenanceRecord::new(2, 1, 9, [11, 22, 33]));
    assert_eq!(on_disk().len(), PARTS, "an image part with nothing in it was written");
    logger_shutdown();
}
