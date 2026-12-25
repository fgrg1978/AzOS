// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The stop state the recorder keeps outside the log: when it is written, in which order, and what a reboot finds.
use crate::logger::*;
use crate::tests::fresh;
use std::sync::Mutex;

struct Medium {
    files: Vec<Vec<u8>>,
    events: Vec<&'static str>,
    copies: [Vec<u8>; 2],
    state_writes: Vec<(u8, Vec<u8>)>,
    /// `stop_state_pending` as each state write saw it.
    pending_in_write: Vec<bool>,
    fail_state: bool,
    opens_fail: usize,
}

impl Medium {
    const EMPTY: Medium = Medium {
        files: Vec::new(), events: Vec::new(), copies: [Vec::new(), Vec::new()], state_writes: Vec::new(), pending_in_write: Vec::new(),
        fail_state: false, opens_fail: 0,
    };
}

static M: Mutex<Medium> = Mutex::new(Medium::EMPTY);

fn with<R>(f: impl FnOnce(&mut Medium) -> R) -> R {
    f(&mut M.lock().unwrap_or_else(|e| e.into_inner()))
}

struct Host;
static HOST: Host = Host;

impl LogStorage for Host {
    fn open(&self, _serial: u32) -> Result<LogHandle, LogStorageError> {
        with(|m| {
            m.events.push("open");
            if m.opens_fail > 0 {
                return Err(LogStorageError::Io);
            }
            m.files.push(Vec::new());
            Ok(LogHandle((m.files.len() - 1) as u32))
        })
    }
    fn write(&self, h: LogHandle, buf: &[u8]) -> Result<usize, LogStorageError> {
        with(|m| {
            m.events.push("write");
            m.files[h.0 as usize].extend_from_slice(buf);
            Ok(buf.len())
        })
    }
    fn fsync(&self, _h: LogHandle) -> Result<(), LogStorageError> {
        Ok(())
    }
    fn close(&self, _h: LogHandle) -> Result<(), LogStorageError> {
        Ok(())
    }
    fn write_state(&self, copy: u8, bytes: &[u8]) -> Result<(), LogStorageError> {
        with(|m| {
            if m.fail_state {
                return Err(LogStorageError::Io);
            }
            m.events.push("state");
            m.pending_in_write.push(stop_state_pending());
            m.copies[copy as usize] = bytes.to_vec();
            m.state_writes.push((copy, bytes.to_vec()));
            Ok(())
        })
    }
}

/// Boot's view of the medium: the two copies, and no log file.
struct Reads;

impl LogReplaySource for Reads {
    fn state(&mut self, copy: u8, buf: &mut [u8; STOP_STATE_BYTES]) -> Result<Option<usize>, LogStorageError> {
        Ok(with(|m| {
            let c = &m.copies[copy as usize];
            (!c.is_empty()).then(|| {
                buf[..c.len()].copy_from_slice(c);
                c.len()
            })
        }))
    }
    fn list(&mut self, _f: &mut dyn FnMut(u32)) -> Result<(), LogStorageError> {
        Ok(())
    }
    fn open(&mut self, _serial: u32) -> Result<(), LogStorageError> {
        Err(LogStorageError::Unavailable)
    }
    fn read(&mut self, _buf: &mut [u8]) -> Result<usize, LogStorageError> {
        Err(LogStorageError::Unavailable)
    }
    fn close(&mut self) {}
}

fn begin() -> std::sync::MutexGuard<'static, ()> {
    let g = fresh();
    logger_shutdown();
    with(|m| *m = Medium::EMPTY);
    logger_set_storage(&HOST);
    logger_init().expect("the host medium mounts");
    g
}

fn newest() -> Option<(u32, StopState)> {
    let decode = |c: &Vec<u8>| StopState::decode(c);
    with(|m| newest_state(decode(&m.copies[0]), decode(&m.copies[1])))
}

/// The sequence uses all of its 24 bits.
fn pin(b: u8) -> OperatorPin {
    OperatorPin { fp: [b; OPERATOR_KEY_FP_BYTES], sequence: u32::from(b) << 16 | 0x0102 }
}

const STOP: u8 = crate::estop::ESTOP_ACTION_LOOP_STALL;

#[test]
fn a_stop_reaches_the_state() {
    let _g = begin();
    assert!(log_safety_violation_durable(SAFETY_ESTOP, STOP, 0).is_ok());
    assert_eq!(newest().expect("a state is written").1.latch, Some(STOP));
}

/// **Mutant** `stop-state-latch-kept`: a release leaves the latch in the state, red.
#[test]
fn a_release_clears_the_state() {
    let _g = begin();
    let _ = log_safety_violation_durable(SAFETY_ESTOP, STOP, 0);
    assert!(log_safety_violation_durable(SAFETY_ESTOP, crate::estop::ESTOP_ACTION_RELEASED, 0).is_ok());
    assert_eq!(newest().unwrap().1.latch, None);
}

/// The state is on the medium before the batch that carries the stop: a reset between the two boots latched.
/// The order is checked on the mock's event list; a mutant cannot move the call, so none is listed.
#[test]
fn the_state_precedes_the_log() {
    let _g = begin();
    with(|m| m.events.clear());
    let _ = log_safety_violation_durable(SAFETY_ESTOP, STOP, 0);
    let events = with(|m| m.events.clone());
    let state = events.iter().position(|e| *e == "state").expect("a state write");
    let write = events.iter().position(|e| *e == "write").expect("a log write");
    assert!(state < write, "{events:?}");
}

/// A state that did not land makes the durable call fail, keeps the change pending, and the flusher writes it later with an empty queue.
/// **Mutant** `stop-state-error-lost`: the write's failure ignored, red.
#[test]
fn a_failed_state_write_errs() {
    let _g = begin();
    with(|m| m.fail_state = true);
    assert!(log_safety_violation_durable(SAFETY_ESTOP, STOP, 0).is_err(), "the caller is told it is not durable");
    assert!(stop_state_pending());
    assert!(durable_record_pending(), "and nothing says the stop is durable");
    with(|m| m.fail_state = false);
    logger_flusher_pass();
    assert!(!stop_state_pending());
    assert_eq!(newest().unwrap().1.latch, Some(STOP));
}

/// The state does not wait for a file: with no log open the stop still reaches the medium.
/// **Mutant** `stop-state-needs-file`: the write placed after the check for an open file, red.
#[test]
fn a_stop_needs_no_file() {
    let _g = fresh();
    logger_shutdown();
    with(|m| *m = Medium::EMPTY);
    with(|m| m.opens_fail = 1000);
    logger_set_storage(&HOST);
    assert!(logger_init().is_err(), "no file opens");
    let _ = log_safety_violation_durable(SAFETY_ESTOP, STOP, 0);
    logger_flusher_pass();
    assert_eq!(newest().expect("the state is written").1.latch, Some(STOP));
}

/// **Mutant** `stop-state-pin-after`: the pin set only after the flush, red.
#[test]
fn a_pin_reaches_the_state() {
    let _g = begin();
    assert!(log_operator_key_pin_durable(&pin(9)).is_ok());
    assert_eq!(newest().unwrap().1.pin, Some(pin(9)));
}

/// A pin whose call failed is not kept for the next flush to write.
/// **Mutant** `stop-state-pin-kept`: the pin not undone, red.
#[test]
fn a_failed_pin_is_undone() {
    let _g = begin();
    with(|m| m.fail_state = true);
    assert!(log_operator_key_pin_durable(&pin(9)).is_err());
    with(|m| m.fail_state = false);
    assert!(log_safety_violation_durable(SAFETY_ESTOP, STOP, 0).is_ok());
    assert_eq!(newest().unwrap().1.pin, None);
}

/// A stop, a release or a pin goes to both copies, one after the other, so the older never says less than the newer.
/// **Mutant** `stop-state-one-copy`: one copy written for a stop, red.
#[test]
fn both_copies_on_a_stop() {
    let _g = begin();
    with(|m| m.state_writes.clear());
    let _ = log_safety_violation_durable(SAFETY_ESTOP, STOP, 0);
    let writes = with(|m| m.state_writes.clone());
    assert_eq!(writes.len(), 2);
    assert_ne!(writes[0].0, writes[1].0, "two different copies");
    let seqs: Vec<u32> = writes.iter().map(|w| StopState::decode(&w.1).unwrap().0).collect();
    assert_eq!(seqs[1], seqs[0] + 1);
    assert_eq!(StopState::decode(&writes[0].1).unwrap().1.latch, StopState::decode(&writes[1].1).unwrap().1.latch);
}

/// The e-stop word counts: a stop that never reached the carry (a release noted after a newer stop) is still written as latched.
/// **Mutant** `stop-state-carry-only`: the state follows the carry alone, red.
#[test]
fn the_latch_follows_the_word() {
    let _g = begin();
    let _ = crate::estop::estop_stop(STOP, 0);
    let _ = logger_flush();
    assert!(newest().expect("a state").1.latch.is_some());
}

/// A reboot: the replay finds the stop, the next session writes above its sequence number and keeps the stop, and the serial it opens is written before the file.
/// **Mutant** `stop-state-seq-restarts`: the sequence number restarted at 1, red.
#[test]
fn a_reboot_keeps_the_stop() {
    let _g = begin();
    let _ = log_safety_violation_durable(SAFETY_ESTOP, STOP, 0);
    let before = newest().unwrap().0;
    logger_shutdown();
    let replay = replay_boot(&mut Reads);
    assert_eq!(replay.latch, BootLatch::Armed(STOP));
    assert_eq!(replay.state_seq, before);
    logger_seed_boot_state(&replay);
    with(|m| m.events.clear());
    logger_init().expect("the host medium mounts");
    let (seq, state) = newest().unwrap();
    assert!(seq > before, "{seq} above {before}");
    assert_eq!(state.latch, Some(STOP));
    assert_eq!(state.next_serial, replay.next_serial + 1);
    let events = with(|m| m.events.clone());
    assert!(events.iter().position(|e| *e == "state") < events.iter().position(|e| *e == "open"), "the serial is on the medium first");
}

/// Shutdown clears the carries, and the state on the medium does not follow them.
/// **Mutant** `stop-state-shutdown-writes`: the state written after the carries are cleared, red.
#[test]
fn shutdown_keeps_the_state() {
    let _g = begin();
    let _ = log_safety_violation_durable(SAFETY_ESTOP, STOP, 0);
    let _ = log_operator_key_pin_durable(&pin(3));
    logger_shutdown();
    let _ = logger_flush();
    let state = newest().unwrap().1;
    assert_eq!((state.latch, state.pin), (Some(STOP), Some(pin(3))));
}

#[test]
fn a_copy_round_trips() {
    let state = StopState { latch: Some(5), nonce: u64::MAX - 3, pin: Some(pin(4)), next_serial: 77 };
    let mut raw = [0u8; STOP_STATE_BYTES];
    state.encode(12, &mut raw);
    assert_eq!(StopState::decode(&raw), Some((12, state)));
}

/// **Mutant** `stop-state-crc-unchecked`: the checksum not compared, red.
#[test]
fn a_flipped_byte_is_refused() {
    let state = StopState { latch: None, nonce: 9, pin: None, next_serial: 1 };
    let mut raw = [0u8; STOP_STATE_BYTES];
    state.encode(3, &mut raw);
    for at in 0..STOP_STATE_BYTES {
        let mut bad = raw;
        bad[at] ^= 0x10;
        assert_eq!(StopState::decode(&bad), None, "byte {at}");
    }
    assert_eq!(StopState::decode(&raw[..STOP_STATE_BYTES - 1]), None, "a short copy");
}

/// While the state of a stop is being written, the stop is not durable: the marker and the pending check wait for the last sync.
/// **Mutant** `stop-state-pending-early`: the change counted as written before the writes, red.
#[test]
fn a_stop_pends_while_written() {
    let _g = begin();
    with(|m| m.pending_in_write.clear());
    let _ = log_safety_violation_durable(SAFETY_ESTOP, STOP, 0);
    let seen = with(|m| m.pending_in_write.clone());
    assert_eq!(seen, vec![true, true], "both copies were written with the change pending");
    assert!(!stop_state_pending(), "and it is done after the last sync");
}
