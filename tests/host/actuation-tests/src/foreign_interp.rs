// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::logger::*;
use crate::{medium, tests::fresh};
use beh_test_drivers::clint::{clear_test_time, set_test_time, TIMER_FREQ};

fn counts() -> Vec<(u32, u32)> {
    let mut result = Vec::new();
    for file in medium::durable() {
        for bytes in file[LOG_FILE_HEADER_BYTES..].chunks_exact(LOG_RECORD_SIZE) {
            let r = LogRecord::decode(bytes.try_into().unwrap());
            if r.kind == LOG_EVT_SAFETY_VIOLATION && r.payload[..2] == [SAFETY_EXEC_REFUSED, 10] {
                result.push((u32::from_le_bytes(r.payload[4..8].try_into().unwrap()),
                             u32::from_le_bytes(r.payload[8..12].try_into().unwrap())));
            }
        }
    }
    result.sort_unstable();
    result
}

#[test]
fn exec_loop_coalesces_by_digest() {
    let _g = fresh();
    let mut a = [0; 32];
    a[..4].copy_from_slice(&0x01020304u32.to_be_bytes());
    let mut b = a;
    b[31] = 1;
    set_test_time(1);
    for _ in 0..20 {
        record_foreign_interp(&a);
    }
    record_foreign_interp(&b);
    logger_flusher_pass();
    assert!(counts().is_empty());

    set_test_time(TIMER_FREQ);
    record_foreign_interp(&a);
    record_foreign_interp(&a);
    logger_flusher_pass();
    let head = 0x01020304;
    assert_eq!(counts(), [(head, 1), (head, 20)]);

    set_test_time(2 * TIMER_FREQ);
    logger_flusher_pass();
    logger_flusher_pass();
    assert_eq!(counts(), [(head, 1), (head, 2), (head, 20)]);
    clear_test_time();
}

#[test]
fn drain_retries_interp_refusals() {
    let _g = fresh();
    set_test_time(1);
    for _ in 0..ORDINARY_QUEUE_LIMIT {
        assert!(log_safety_violation_admitted(SAFETY_EXEC_REFUSED, 9, 0));
    }
    record_foreign_interp(&[0x42; 32]);
    set_test_time(TIMER_FREQ);
    record_foreign_interp(&[0x42; 32]);
    assert!(!logger_drain(&|| true, &|| {}));
    assert!(counts().is_empty());

    let passes = std::cell::Cell::new(0);
    assert!(logger_drain(&|| passes.get() >= 4, &|| {
        logger_flusher_pass();
        passes.set(passes.get() + 1);
    }));
    assert_eq!(counts(), [(0x42424242, 1), (0x42424242, 1)]);
    clear_test_time();
}

/// With no recorder medium a refusal is not owed: a power-off must not wait for it. It is written once a recorder opens.
/// Mutation: drop the `logger_active` test of `publish_interp_refusals`.
#[test]
fn inactive_recorder_owes_no_refusal() {
    let _g = fresh();
    set_test_time(1);
    logger_shutdown();
    record_foreign_interp(&[0x42; 32]);
    assert!(logger_drain(&|| false, &|| panic!("waited for a recorder that is not open")));
    logger_init().unwrap();
    logger_drain(&|| true, &|| {});
    logger_flusher_pass();
    assert_eq!(counts(), [(0x42424242, 1)]);
    clear_test_time();
}

/// Ring 3 picks the images, so the table is small: one more in the same second is dropped and counted.
#[test]
fn refusal_table_stays_small() {
    let _g = fresh();
    set_test_time(1);
    let dropped = logger_analytics().events_dropped;
    for i in 0..20u8 {
        record_foreign_interp(&[i; 32]);
    }
    assert_eq!(logger_analytics().events_dropped, dropped + 4);
    set_test_time(TIMER_FREQ);
    logger_flusher_pass();
    assert_eq!(counts().len(), 16);
    record_foreign_interp(&[0x55; 32]);
    assert_eq!(logger_analytics().events_dropped, dropped + 4, "a published row is free again");
    clear_test_time();
}
