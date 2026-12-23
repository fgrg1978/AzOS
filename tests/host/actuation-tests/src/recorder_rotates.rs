// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The recorder's file ends under it (unlinked, cut or renamed away): it goes on in the next file, and says so.
use crate::logger::*;
use crate::tests::fresh;
use std::sync::Mutex;

struct Medium {
    files: Vec<Vec<u8>>,
    ended: Vec<bool>,
    closed: Vec<bool>,
    serials: Vec<u32>,
    /// Serial of every open asked for, refused or not.
    attempts: Vec<u32>,
    /// The next this many opens are refused.
    opens_fail: usize,
    /// An ended file still takes writes into its cache and refuses only the sync.
    soft: bool,
    writes: usize,
    /// The header write for this file fails.
    fail_header_for: Option<usize>,
    /// The write with this number takes only this many bytes.
    short_at: Option<(usize, usize)>,
    /// Every whole-record write from this write number on takes seven bytes.
    tear_from: Option<usize>,
    /// The write after a short one fails, as the medium that cut it does.
    fail_next: bool,
}

impl Medium {
    const EMPTY: Medium = Medium {
        files: Vec::new(), ended: Vec::new(), closed: Vec::new(), serials: Vec::new(), attempts: Vec::new(),
        opens_fail: 0, soft: false, writes: 0, fail_header_for: None, short_at: None, tear_from: None, fail_next: false,
    };
}

static M: Mutex<Medium> = Mutex::new(Medium::EMPTY);

fn with<R>(f: impl FnOnce(&mut Medium) -> R) -> R {
    f(&mut M.lock().unwrap_or_else(|e| e.into_inner()))
}

struct Ends;
static ENDS: Ends = Ends;

impl LogStorage for Ends {
    fn open(&self, serial: u32) -> Result<LogHandle, LogStorageError> {
        with(|m| {
            m.attempts.push(serial);
            if m.opens_fail > 0 {
                m.opens_fail -= 1;
                return Err(LogStorageError::Io);
            }
            m.files.push(Vec::new());
            m.ended.push(false);
            m.closed.push(false);
            m.serials.push(serial);
            Ok(LogHandle((m.files.len() - 1) as u32))
        })
    }
    fn write(&self, h: LogHandle, buf: &[u8]) -> Result<usize, LogStorageError> {
        with(|m| {
            let n = m.writes;
            m.writes += 1;
            if m.ended[h.0 as usize] && !m.soft {
                return Err(LogStorageError::Gone);
            }
            let file = h.0 as usize;
            if (m.fail_header_for == Some(file) && m.files[file].is_empty()) || m.fail_next {
                m.fail_next = false;
                return Err(LogStorageError::Io);
            }
            let take = match m.short_at {
                Some((file, len)) if file == h.0 as usize && !m.files[file].is_empty() => {
                    m.short_at = None;
                    len.min(buf.len())
                }
                _ if m.tear_from.is_some_and(|from| n >= from) && buf.len() % LOG_RECORD_SIZE == 0 => 7,
                _ => buf.len(),
            };
            m.fail_next = take < buf.len();
            m.files[h.0 as usize].extend_from_slice(&buf[..take]);
            Ok(take)
        })
    }
    fn fsync(&self, h: LogHandle) -> Result<(), LogStorageError> {
        with(|m| if m.ended[h.0 as usize] { Err(LogStorageError::Gone) } else { Ok(()) })
    }
    fn close(&self, h: LogHandle) -> Result<(), LogStorageError> {
        with(|m| m.closed[h.0 as usize] = true);
        Ok(())
    }
}

fn begin() -> std::sync::MutexGuard<'static, ()> {
    let g = fresh();
    logger_shutdown();
    with(|m| *m = Medium::EMPTY);
    logger_set_storage(&ENDS);
    logger_init().expect("the host medium mounts");
    g
}

/// Safety records of one kind in a file: the `detail` of each.
fn details(file: &[u8], code: u8) -> Vec<u32> {
    file.get(LOG_FILE_HEADER_BYTES..).unwrap_or(&[]).chunks_exact(LOG_RECORD_SIZE)
        .map(|r| LogRecord::decode(r.try_into().unwrap()))
        .filter(|r| r.kind == LOG_EVT_SAFETY_VIOLATION && r.payload[0] == code)
        .map(|r| u32::from_le_bytes(r.payload[4..8].try_into().unwrap()))
        .collect()
}

fn end_newest() {
    with(|m| *m.ended.last_mut().expect("a file is open") = true);
}

const MARK: u8 = SAFETY_ENVELOPE_REFUSED;

#[test]
fn an_ended_file_rotates() {
    let _g = begin();
    assert!(log_safety_violation_durable(MARK, 0, 1).is_ok());
    end_newest();
    assert!(log_safety_violation_durable(MARK, 0, 2).is_ok(), "the record is durable in the next file");
    let files = with(|m| m.files.clone());
    assert_eq!(files.len(), 2, "a second file was opened");
    assert_eq!(details(&files[0], MARK), vec![1]);
    assert_eq!(details(&files[1], MARK), vec![2], "the record that met the dead handle is in the new file");
}

#[test]
fn rotation_leaves_a_record() {
    let _g = begin();
    let _ = log_safety_violation_durable(MARK, 0, 1);
    end_newest();
    let _ = log_safety_violation_durable(MARK, 0, 2);
    let (files, serials) = with(|m| (m.files.clone(), m.serials.clone()));
    assert_eq!(details(&files[1], SAFETY_LOG_HANDLE_ENDED), vec![serials[0]], "one record names the file that ended");
    assert!(details(&files[0], SAFETY_LOG_HANDLE_ENDED).is_empty());
}

#[test]
fn rotation_after_rotation() {
    let _g = begin();
    for n in 1..=3u32 {
        assert!(log_safety_violation_durable(MARK, 0, n).is_ok());
        end_newest();
    }
    assert!(log_safety_violation_durable(MARK, 0, 4).is_ok());
    let files = with(|m| m.files.clone());
    assert_eq!(files.len(), 4, "each end opens one file");
    assert_eq!(details(&files[3], MARK), vec![4]);
}

#[test]
fn a_live_file_stays() {
    let _g = begin();
    for n in 1..=5u32 {
        assert!(log_safety_violation_durable(MARK, 0, n).is_ok());
    }
    assert_eq!(with(|m| m.files.len()), 1);
    assert!(details(&with(|m| m.files[0].clone()), SAFETY_LOG_HANDLE_ENDED).is_empty());
}

#[test]
fn a_refused_open_errs() {
    let _g = begin();
    let _ = log_safety_violation_durable(MARK, 0, 1);
    end_newest();
    with(|m| m.opens_fail = 1);
    assert!(log_safety_violation_durable(MARK, 0, 2).is_err(), "no file took the record");
}

#[test]
fn an_ended_sync_rotates() {
    let _g = begin();
    assert!(log_safety_violation_durable(MARK, 0, 1).is_ok());
    end_newest();
    with(|m| m.soft = true);
    assert!(log_safety_violation_durable(MARK, 0, 2).is_ok(), "the sync that met the dead handle is not the end");
    let files = with(|m| m.files.clone());
    assert_eq!(files.len(), 2);
    assert_eq!(details(&files[1], MARK), vec![2], "the record is durable in the next file");
}

/// The file the retry opens ended in half a record: the next one takes the records, and that file is closed there.
/// **Mutant** `log-gone-retry-tears`: the retry's tear is not looked at, red.
#[test]
fn a_torn_retry_rotates_again() {
    let _g = begin();
    assert!(log_safety_violation_durable(MARK, 0, 1).is_ok());
    end_newest();
    // Tear the first record after the replacement file's header.
    with(|m| m.short_at = Some((1, 7)));
    assert!(log_safety_violation_durable(MARK, 0, 2).is_ok());
    let (files, closed) = with(|m| (m.files.clone(), m.closed.clone()));
    assert_eq!(files.len(), 3, "a third file took the record");
    assert!(details(&files[1], MARK).is_empty());
    assert_eq!(files[1].len(), LOG_FILE_HEADER_BYTES + 7, "the half record is its last word");
    assert!(closed[1], "closed, nothing follows the half record");
    assert_eq!(details(&files[2], MARK), vec![2]);
}

/// A medium that tears every write is bounded: the recorder is left without a file and the next flush opens one.
/// **Mutant** `log-rotations-unbounded`: the bound is not taken, the loop does not end (the test times out), red.
#[test]
fn a_tearing_medium_is_bounded() {
    let _g = begin();
    assert!(log_safety_violation_durable(MARK, 0, 1).is_ok());
    end_newest();
    with(|m| m.tear_from = Some(0));
    assert!(log_safety_violation_durable(MARK, 0, 2).is_err());
    let (n, closed) = with(|m| (m.files.len(), m.closed.clone()));
    assert_eq!(n, 4, "one file for each of the three rotations");
    assert!(closed[1] && closed[2] && closed[3], "every torn file was closed");
    with(|m| m.tear_from = None);
    assert!(log_safety_violation_durable(MARK, 0, 3).is_ok());
    let files = with(|m| m.files.clone());
    assert_eq!(files.len(), 5);
    assert_eq!(details(&files[4], MARK), vec![2, 3], "the record the torn files never took, and the next");
}

/// A refused open is asked for again at the next flush, under the same serial.
/// **Mutant** `log-open-serial-burned`: the serial moves on before the open, red.
#[test]
fn a_refused_open_is_retried() {
    let _g = begin();
    assert!(log_safety_violation_durable(MARK, 0, 1).is_ok());
    end_newest();
    with(|m| m.opens_fail = 2);
    assert!(log_safety_violation_durable(MARK, 0, 2).is_err());
    assert!(log_safety_violation_durable(MARK, 0, 3).is_err());
    assert!(log_safety_violation_durable(MARK, 0, 4).is_ok(), "the third ask opens");
    let (attempts, files) = with(|m| (m.attempts.clone(), m.files.clone()));
    assert_eq!(attempts[1..], [attempts[1]; 3], "three asks, one serial");
    assert_eq!(files.len(), 2);
    assert_eq!(details(&files[1], MARK), vec![2, 3, 4], "nothing the failed asks held is lost");
}

/// The failure is recorded once and the recovery says how many asks it took.
/// **Mutant** `log-open-fail-silent`: no record of the failure, red.
#[test]
fn a_failed_open_is_recorded() {
    let _g = begin();
    assert!(log_safety_violation_durable(MARK, 0, 1).is_ok());
    end_newest();
    with(|m| m.opens_fail = 3);
    for n in 2..=4u32 {
        assert!(log_safety_violation_durable(MARK, 0, n).is_err());
    }
    assert!(log_safety_violation_durable(MARK, 0, 5).is_ok());
    let (files, serials, attempts) = with(|m| (m.files.clone(), m.serials.clone(), m.attempts.clone()));
    assert_eq!(details(&files[1], SAFETY_LOG_OPEN_FAILED), vec![attempts[1]], "once, with the serial it keeps trying");
    assert_eq!(details(&files[1], SAFETY_LOG_OPEN_RECOVERED), vec![0], "no record was lost");
    let recovered = files[1][LOG_FILE_HEADER_BYTES..].chunks_exact(LOG_RECORD_SIZE)
        .map(|r| LogRecord::decode(r.try_into().unwrap()))
        .find(|r| r.kind == LOG_EVT_SAFETY_VIOLATION && r.payload[0] == SAFETY_LOG_OPEN_RECOVERED)
        .expect("a recovery record");
    assert_eq!(recovered.payload[1], 3, "the failed asks");
    assert_eq!(serials[1], attempts[1]);
}

/// The flusher asks less and less often; a durable caller asks every time.
/// **Mutant** `log-open-no-backoff`: every pass asks, red.
#[test]
fn the_flusher_backs_off() {
    let _g = begin();
    assert!(log_safety_violation_durable(MARK, 0, 1).is_ok());
    end_newest();
    with(|m| m.opens_fail = usize::MAX);
    assert!(log_safety_violation_durable(MARK, 0, 2).is_err());
    let before = with(|m| m.attempts.len());
    for n in 0..40u32 {
        log_safety_violation(MARK, 0, 100 + n);
        logger_flusher_pass();
    }
    let by_flusher = with(|m| m.attempts.len()) - before;
    assert!(by_flusher >= 3, "it does ask again: {by_flusher}");
    assert!(by_flusher <= 12, "and not on every pass: {by_flusher}");
    let before = with(|m| m.attempts.len());
    for n in 0..5u32 {
        assert!(log_safety_violation_durable(MARK, 0, 200 + n).is_err());
    }
    assert_eq!(with(|m| m.attempts.len()) - before, 5, "a durable caller asks every time");
}

/// A header that does not write leaves no open handle behind.
/// **Mutant** `log-header-leaks-handle`: the handle is not closed, red.
#[test]
fn a_failed_header_closes() {
    let _g = begin();
    assert!(log_safety_violation_durable(MARK, 0, 1).is_ok());
    end_newest();
    with(|m| m.fail_header_for = Some(1));
    assert!(log_safety_violation_durable(MARK, 0, 2).is_err());
    let closed = with(|m| m.closed.clone());
    assert_eq!(closed.len(), 2);
    assert!(closed[1], "the file whose header failed was closed");
}

/// A wrap notice is queued once for a serial however many times its open is asked for.
/// **Mutant** `log-wrap-notice-repeats`: every ask queues it, red.
#[test]
fn a_retry_notes_wrap_once() {
    let _g = begin();
    set_serial_for_test(LOG_SERIAL_WRAP);
    assert!(log_safety_violation_durable(MARK, 0, 1).is_ok());
    end_newest();
    with(|m| m.opens_fail = 3);
    for n in 2..=4u32 {
        assert!(log_safety_violation_durable(MARK, 0, n).is_err());
    }
    assert!(log_safety_violation_durable(MARK, 0, 5).is_ok());
    let notices: usize = with(|m| m.files.clone()).iter().map(|f| details(f, SAFETY_LOG_WRAPPED).len()).sum();
    assert_eq!(notices, 1, "the rotation's own, no more");
}
