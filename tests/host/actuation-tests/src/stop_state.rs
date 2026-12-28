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
    anchor: Anchor,
    /// The index may be asked: only [`vouch`] does, so any other flush that asks it panics.
    asked: bool,
    extends: usize,
    extend_fails: bool,
    renewed: usize,
    /// Run in the middle of the next extend, as another task would.
    during: Option<fn()>,
    /// What a power cut leaves after each step, and with the write of that step half done.
    cuts: Vec<Cut>,
    stopped: bool,
    nonce: u64,
    sure: u64,
}

#[derive(Clone)]
struct Cut {
    copies: [Vec<u8>; 2],
    anchor: Anchor,
    /// A stop was reported durable, and no release was begun since.
    stopped: bool,
    /// The highest nonce reported durable.
    nonce: u64,
    /// The highest nonce the index vouched for before the step.
    sure: u64,
}

impl Medium {
    fn cut(&mut self, copies: [Vec<u8>; 2]) {
        self.cuts.push(Cut { copies, anchor: self.anchor, stopped: self.stopped, nonce: self.nonce, sure: self.sure });
    }

    const EMPTY: Medium = Medium {
        files: Vec::new(), events: Vec::new(), copies: [Vec::new(), Vec::new()], state_writes: Vec::new(), pending_in_write: Vec::new(),
        fail_state: false, opens_fail: 0, anchor: Anchor::None, asked: false, extends: 0, extend_fails: false,
        renewed: 0, during: None, cuts: Vec::new(), stopped: false, nonce: 0, sure: 0,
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
            let mut half = m.copies.clone();
            half[copy as usize] = bytes[..40].iter().copied().chain(m.copies[copy as usize].iter().copied().skip(40)).collect();
            m.cut(half);
            m.copies[copy as usize] = bytes.to_vec();
            let whole = m.copies.clone();
            m.cut(whole);
            m.state_writes.push((copy, bytes.to_vec()));
            Ok(())
        })
    }
    fn anchor(&self) -> Anchor {
        with(|m| {
            assert!(m.asked, "a flush waits for the TPM");
            m.anchor
        })
    }
    fn extend_anchor(&self, data: &Digest) -> bool {
        // With no lock of the recorder held: a stop pressed meanwhile lands.
        if let Some(f) = with(|m| m.during.take()) {
            f();
        }
        with(|m| {
            assert!(m.asked, "a flush waits for the TPM");
            m.extends += 1;
            match m.anchor {
                Anchor::Value(old) if !m.extend_fails => {
                    m.anchor = Anchor::Value(extended(&old, data));
                    let copies = m.copies.clone();
                    m.cut(copies);
                    true
                }
                _ => false,
            }
        })
    }
    fn renew_anchor(&self) -> Option<Digest> {
        with(|m| {
            assert!(m.asked);
            m.renewed += 1;
            m.anchor = Anchor::Value([0; 32]);
        });
        Some([0; 32])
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
    fn anchor(&mut self) -> Anchor {
        with(|m| m.anchor)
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
    let state = StopState { latch: Some(5), nonce: u64::MAX - 3, pin: Some(pin(4)), next_serial: 77, no_key_change: true };
    let mut raw = [0u8; STOP_STATE_BYTES];
    state.encode(12, &[0; 32], &mut raw);
    assert_eq!(StopState::decode(&raw), Some((12, state)));
}

/// **Mutant** `stop-state-crc-unchecked`: the checksum not compared, red.
#[test]
fn a_flipped_byte_is_refused() {
    let state = StopState { latch: None, nonce: 9, pin: None, next_serial: 1, no_key_change: false };
    let mut raw = [0u8; STOP_STATE_BYTES];
    state.encode(3, &[0; 32], &mut raw);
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

const RELEASED: u8 = crate::estop::ESTOP_ACTION_RELEASED;

/// A session on a medium whose stop state an index vouches for, on a new machine.
fn begin_anchored() -> std::sync::MutexGuard<'static, ()> {
    let g = fresh();
    logger_shutdown();
    with(|m| *m = Medium { anchor: Anchor::Value([0; 32]), ..Medium::EMPTY });
    logger_set_storage(&HOST);
    restart();
    vouch();
    g
}

fn boot() -> BootReplay {
    replay_boot(&mut Reads)
}

/// The machine starts on what the medium and the index hold now.
fn restart() -> BootReplay {
    logger_shutdown();
    let r = boot();
    logger_seed_boot_state(&r);
    logger_init().expect("the host medium mounts");
    r
}

/// The kernel's task, until it has nothing left to do or has to try later.
fn vouch() -> VouchStep {
    with(|m| m.asked = true);
    let step = loop {
        match stop_state_vouch() {
            VouchStep::Again => {}
            step => break step,
        }
    };
    with(|m| m.asked = false);
    step
}

fn stop() {
    assert!(log_safety_violation_durable(SAFETY_ESTOP, STOP, 0).is_ok(), "a stop does not wait for the TPM");
}

fn release() {
    assert!(log_safety_violation_durable(SAFETY_ESTOP, RELEASED, 0).is_ok());
}

/// What the index vouches for is the whole answer, and a session that changes nothing asks it nothing.
/// **Mutant** `stop-anchor-not-extended`: the index is never extended, red.
#[test]
fn anchored_state_decides_boot() {
    let _g = begin_anchored();
    assert_eq!((boot().latch, boot().distrust), (BootLatch::Released, false));
    stop();
    let _ = log_operator_key_pin_durable(&pin(6));
    let _ = log_release_nonce_floor_durable(30);
    assert_eq!(vouch(), VouchStep::Idle);
    let r = boot();
    assert_eq!((r.latch, r.operator_key_pin, r.release_nonce_floor, r.distrust), (BootLatch::Armed(STOP), Some(pin(6)), 30, false));
    let extends = with(|m| m.extends);
    assert_eq!(restart(), r);
    assert_eq!((vouch(), with(|m| m.extends)), (VouchStep::Idle, extends));
    assert_eq!((boot().latch, boot().distrust), (BootLatch::Armed(STOP), false), "the serial that moved is vouched for too");
}

#[test]
fn operator_pin_defers_tpm() {
    let _g = begin_anchored();
    let (asked, extends) = (stop_state_vouch_requests(), with(|m| m.extends));
    assert!(logger_defer_io(|| {
        assert!(log_operator_key_pin_durable(&pin(6)).is_ok());
    }));
    logger_flusher_pass();
    assert_eq!(with(|m| m.extends), extends);
    assert_ne!(stop_state_vouch_requests(), asked);
    assert_eq!(vouch(), VouchStep::Idle);
    assert_eq!(with(|m| m.extends), extends + 1);
    assert_eq!(boot().operator_key_pin, Some(pin(6)));
}

const CHANGE: KeyChange = KeyChange { act: azos_decision::numbers::KeyAct::SshKeySet, subject: 7, key: 9 };

/// **From before the intent is in the log until its end is there, every boot is sent to the log, whatever write is half done. The stop
/// is what it was, and an intent whose mark is not on the medium is not kept.**
///
/// Mutants `key-mark-unwritten`, `key-mark-late`, `key-mark-not-closed`, `key-mark-lost-in-copy`.
#[test]
fn open_key_change_marks_state() {
    let _g = begin();
    restart();
    assert!(!boot().may_hold_key_change, "nothing is open");
    with(|m| {
        m.events.clear();
        m.cuts.clear();
    });
    assert!(key_change_begin(&CHANGE));
    let events = with(|m| m.events.clone());
    assert_eq!(events[..2], ["state", "write"], "the mark is there before the intent");
    let (marked, cuts) = with(|m| (m.copies.clone(), std::mem::take(&mut m.cuts)));
    assert_eq!(cuts.len(), 2, "one write, half done and whole");
    for cut in cuts {
        with(|m| m.copies = cut.copies);
        let r = boot();
        assert_eq!((r.may_hold_key_change, r.latch), (true, BootLatch::Released), "a torn mark holds no machine");
    }
    with(|m| m.copies = marked);
    let r = boot();
    assert_eq!((r.may_hold_key_change, r.latch, r.distrust), (true, BootLatch::Released, false));
    key_change_end(&CHANGE, true);
    assert!(boot().may_hold_key_change, "the end is in the log and the state does not say so yet");
    logger_flusher_pass();
    let r = boot();
    assert_eq!((r.may_hold_key_change, r.latch, r.distrust), (false, BootLatch::Released, false));

    with(|m| m.fail_state = true);
    assert!(!key_change_begin(&CHANGE));
    with(|m| m.fail_state = false);
    key_change_end(&CHANGE, false);
}

/// **Beside an index a torn copy latches the machine, so a change of a key writes no stop state there and every boot reads the log.**
///
/// Mutants `key-mark-beside-index`, `key-mark-vouched-skips`.
#[test]
fn vouched_state_takes_no_mark() {
    let _g = begin_anchored();
    restart();
    assert!(boot().may_hold_key_change);
    with(|m| m.events.clear());
    assert!(key_change_begin(&CHANGE));
    key_change_end(&CHANGE, true);
    logger_flusher_pass();
    let events = with(|m| m.events.clone());
    assert!(events.contains(&"write") && !events.contains(&"state"), "{events:?}");
    let r = boot();
    assert_eq!((r.may_hold_key_change, r.latch, r.distrust), (true, BootLatch::Released, false));
}

/// **A stop state that is lost, damaged in either copy or without the mark sends the boot to the log.**
///
/// Mutants `key-mark-damaged-trusted`, `key-mark-lost-skips`.
#[test]
fn damaged_state_reads_the_log() {
    let damages: [fn(&mut Vec<u8>); 3] = [|c| c[60] ^= 1, |c| c.truncate(50), |c| c.clear()];
    for anchored in [false, true] {
        let _g = if anchored { begin_anchored() } else { begin() };
        restart();
        let good = with(|m| m.copies.clone());
        assert_eq!(boot().may_hold_key_change, anchored);
        for copy in 0..2 {
            for damage in damages {
                with(|m| {
                    m.copies = good.clone();
                    damage(&mut m.copies[copy]);
                });
                assert!(boot().may_hold_key_change, "copy {copy}, anchored {anchored}");
            }
        }
        with(|m| m.copies = [Vec::new(), Vec::new()]);
        assert!(boot().may_hold_key_change, "both lost");
    }
}

/// The stop is durable before the TPM is asked: the storage panics when any flush asks it ([`Medium::asked`]), and one
/// pressed in the middle of an extend is on the medium when that call returns.
/// **Mutant** `stop-anchor-asked-first`: the write asks for the index's value first, red.
#[test]
fn a_stop_outruns_the_tpm() {
    let _g = begin_anchored();
    let _ = log_release_nonce_floor_durable(7);
    with(|m| m.during = Some(|| {
        stop();
        assert!(!stop_state_pending());
        assert!(boot().latch.latches(), "a cut now starts the machine latched");
    }));
    assert_eq!(vouch(), VouchStep::Idle);
    let r = boot();
    assert_eq!((r.latch, r.release_nonce_floor, r.distrust), (BootLatch::Armed(STOP), 7, false));
}

/// Power lost at every step of a stop, a warrant and a release, the write of that step half done or whole. A stop that was
/// reported holds, a machine starts released only on what the index vouches for, and a floor that may be behind is said.
/// **Mutants** `stop-anchor-unasked`, `stop-anchor-safe-overwritten`: red.
#[test]
fn a_cut_never_releases() {
    let _g = begin_anchored();
    with(|m| m.cuts.clear());
    for round in 1..=3u64 {
        for late in [false, true] {
            let nonce = round * 10 + u64::from(late);
            stop();
            with(|m| m.stopped = true);
            if !late { vouch(); }
            assert!(log_release_nonce_floor_durable(nonce).is_ok());
            with(|m| (m.stopped, m.nonce) = (false, nonce));
            release();
            vouch();
            with(|m| m.sure = nonce);
        }
    }
    let cuts = with(|m| std::mem::take(&mut m.cuts));
    assert!(cuts.len() > 30, "{} steps", cuts.len());
    for (i, cut) in cuts.iter().enumerate() {
        with(|m| (m.copies, m.anchor) = (cut.copies.clone(), cut.anchor));
        let r = boot();
        assert!(!cut.stopped || r.latch.latches(), "step {i}: a stop is lost: {r:?}");
        assert!(r.distrust || r.release_nonce_floor >= cut.nonce, "step {i}: the floor {} went back: {r:?}", cut.nonce);
        assert!(!r.distrust || r.latch.latches(), "step {i}: {r:?}");
        assert!(r.release_nonce_floor >= cut.sure, "step {i}: a floor the index vouched for is lost: {r:?}");
    }
}

/// A copy that does not check out next to the vouched one may have been a stop.
/// **Mutant** `stop-anchor-torn-trusted`: the vouched copy is the answer all the same, red.
#[test]
fn a_damaged_copy_latches() {
    let _g = begin_anchored();
    let _ = log_release_nonce_floor_durable(8);
    vouch();
    stop();
    let last = newest().unwrap().0;
    with(|m| m.copies.iter_mut().filter(|c| StopState::decode(c).is_some_and(|(s, _)| s == last)).for_each(|c| c[60] ^= 1));
    let r = boot();
    assert_eq!((r.latch, r.distrust, r.release_nonce_floor), (BootLatch::Unvouched, true, 8));
}

/// The pair of an earlier, released session written back over a stop starts the machine latched, with nothing taken from it.
/// **Mutant** `stop-anchor-floor-believed`: the floor of a copy nobody vouches for is taken, red.
#[test]
fn older_pair_written_back_latches() {
    let _g = begin_anchored();
    let _ = log_release_nonce_floor_durable(90);
    let _ = log_operator_key_pin_durable(&pin(2));
    let before = with(|m| m.copies.clone());
    stop();
    vouch();
    with(|m| m.copies = before);
    let r = boot();
    assert_eq!((r.latch, r.distrust), (BootLatch::Unvouched, true));
    assert_eq!((r.release_nonce_floor, r.operator_key_pin), (0, None));
}

/// A copy made elsewhere, over the value the index holds and with a higher sequence number, releases nothing, and names
/// neither a floor no nonce passes nor another key.
/// **Mutant** `stop-anchor-newer-wins`: the newest copy is the answer, red.
#[test]
fn forged_copy_only_latches() {
    let _g = begin_anchored();
    let _ = log_release_nonce_floor_durable(12);
    let _ = log_operator_key_pin_durable(&pin(4));
    vouch();
    let (seq, held) = newest().unwrap();
    let Anchor::Value(now) = with(|m| m.anchor) else { panic!("an index") };
    for latch in [None, Some(STOP)] {
        let mut raw = [0u8; STOP_STATE_BYTES];
        StopState { latch, nonce: u64::MAX, pin: Some(pin(9)), ..held }.encode(seq + 1, &now, &mut raw);
        let kept = with(|m| m.copies.iter().position(|c| StopState::decode(c).is_some_and(|(s, _)| s == seq)).unwrap());
        with(|m| m.copies[1 - kept] = raw.to_vec());
        let r = boot();
        assert!(r.latch.latches() && r.distrust, "{latch:?}: {r:?}");
        assert_eq!((r.release_nonce_floor, r.operator_key_pin), (12, Some(pin(4))), "what is vouched for stays");
    }
}

/// An index a loader update left behind, or a TPM that is gone: every start is latched and distrusted, and says so again on
/// the following one, until a release; then the index is made usable again if there is one.
/// **Mutant** `stop-anchor-distrust-vouched`: the boot that started latched brings the index up to its own state, red.
#[test]
fn release_renews_a_lost_anchor() {
    let _g = begin_anchored();
    logger_shutdown();
    with(|m| m.anchor = Anchor::Lost);
    for start in 0..2 {
        let r = restart();
        assert!(r.latch.latches() && r.distrust, "start {start}: {r:?}");
        assert_eq!((vouch(), with(|m| m.renewed)), (VouchStep::Idle, 0));
    }
    release();
    assert_eq!((vouch(), with(|m| m.renewed)), (VouchStep::Idle, 1));
    assert_eq!((boot().latch, boot().distrust), (BootLatch::Released, false));
}

/// A boot that made a stop up from an old pair is not vouched for by the boot itself: the start after it is distrusted too.
#[test]
fn made_up_stop_stays_unvouched() {
    let _g = begin_anchored();
    let before = with(|m| m.copies.clone());
    stop();
    vouch();
    with(|m| m.copies = before);
    for _ in 0..2 {
        assert!(restart().distrust);
        assert_eq!(vouch(), VouchStep::Idle);
    }
}

/// A blank medium in a machine whose index was used is not a new machine.
/// **Mutant** `stop-anchor-blank-fresh`: a blank medium is always new, red.
#[test]
fn blank_medium_is_not_new() {
    let _g = begin_anchored();
    with(|m| m.copies = [Vec::new(), Vec::new()]);
    assert!(boot().latch.latches() && boot().distrust);
    for (anchor, latch, distrust) in [(Anchor::Value([0; 32]), BootLatch::NoRecord, false), (Anchor::Lost, BootLatch::Unreadable, true)] {
        with(|m| m.anchor = anchor);
        assert_eq!((boot().latch, boot().distrust), (latch, distrust), "{anchor:?}");
    }
}

/// An extend that fails is tried again later, and until it is taken the machine starts latched.
#[test]
fn failed_extend_is_tried_again() {
    let _g = begin_anchored();
    let _ = log_release_nonce_floor_durable(5);
    with(|m| m.extend_fails = true);
    assert_eq!(vouch(), VouchStep::Retry);
    assert_eq!((boot().latch, boot().distrust), (BootLatch::Unvouched, true));
    with(|m| m.extend_fails = false);
    assert_eq!(vouch(), VouchStep::Idle);
    assert_eq!((boot().latch, boot().release_nonce_floor), (BootLatch::Released, 5));
}

pub(crate) mod warrants {
    use super::*;
    use crate::estop::{self, Release, ReleaseDenial, ReleaseTarget};
    use ed25519_dalek::{Signer, SigningKey};

    pub(crate) const DEVICE: [u8; 16] = *b"unvouched-medium";

    pub(crate) fn signed(target: ReleaseTarget, nonce: u64) -> [u8; estop::RELEASE_SIG_BYTES] {
        let (purpose, kind, subject, arming) = match target {
            ReleaseTarget::Latch { arming } => (estop::RELEASE_PURPOSE_LATCH, 0u8, 0u16, arming),
            ReleaseTarget::LatchPastDead { arming, source } => (estop::RELEASE_PURPOSE_LATCH, source.action(), 0, arming),
            ReleaseTarget::Hold { kind, subject } => (estop::RELEASE_PURPOSE_HOLD, kind, subject, 0),
        };
        let msg = [estop::RELEASE_CONTEXT, &[purpose], &DEVICE, &[kind], &subject.to_be_bytes(), &arming.to_be_bytes(), &nonce.to_be_bytes()].concat();
        SigningKey::from_bytes(&[0x51; 32]).sign(&msg).to_bytes()
    }

    pub(crate) fn relax_signed(kind: u8, nonce: u64) -> [u8; estop::RELEASE_SIG_BYTES] {
        let msg = [estop::RELAX_CONTEXT, &DEVICE, &[kind, 0], &[0; estop::RELAX_BODY_MAX], &nonce.to_be_bytes()].concat();
        SigningKey::from_bytes(&[0x51; 32]).sign(&msg).to_bytes()
    }

    /// What `boot_latch::apply` and the boot after it do, with the arming count of a machine just switched on.
    fn start(draw: fn(&mut [u8]) -> bool) -> BootReplay {
        logger_shutdown();
        let r = start_on(boot(), draw);
        logger_init().expect("the host medium mounts");
        r
    }

    /// A start on `r`, with no recorder open yet.
    fn start_on(r: BootReplay, draw: fn(&mut [u8]) -> bool) -> BootReplay {
        estop::test_reset_operator_authority();
        estop::proof_set_state(0);
        if r.latch.latches() {
            estop::estop_activate();
        }
        if r.distrust {
            estop::distrust_recorded_warrants(draw);
        }
        estop::release_nonce_floor_seed(r.release_nonce_floor);
        logger_seed_boot_state(&r);
        estop::release_device_init(&DEVICE);
        assert!(estop::operator_authority_init(&SigningKey::from_bytes(&[0x51; 32]).verifying_key().to_bytes()));
        r
    }

    fn drawn(b: &mut [u8]) -> bool {
        b.fill(0x5A);
        true
    }

    /// The recorder's note of a release the caller reports.
    fn note(r: Result<Release, ReleaseDenial>) -> Result<Release, ReleaseDenial> {
        if r.is_ok_and(Release::cleared) {
            release();
        }
        r
    }

    /// A release recorded after a latched start is played back on a medium written elsewhere with the floor at 0: the same
    /// robot, the same arming number of a fresh start, a nonce above the floor. It frees nothing, that start or the one
    /// after, and neither does a recorded release of a held device or a relaxation. The operator's release of the number the
    /// status shows does.
    /// **Mutants** `estop-distrust-ignored`, `estop-distrust-hold-taken`, `estop-distrust-relax-taken`: red.
    #[test]
    fn recorded_release_frees_nothing() {
        let _g = begin_anchored();
        stop();
        vouch();
        assert!(!start(drawn).distrust);
        assert_eq!(estop::estop_arming(), 1, "every latched start counts from the same number");
        let hold = ReleaseTarget::Hold { kind: 1, subject: 0 };
        let (recorded, held, relaxed) = (signed(ReleaseTarget::Latch { arming: 1 }, 50), signed(hold, 51), relax_signed(7, 52));
        assert_eq!(note(estop::release_by_warrant(1, None, 50, &recorded)), Ok(Release::Cleared));
        vouch();
        let mut raw = [0u8; STOP_STATE_BYTES];
        StopState { latch: None, nonce: 0, pin: None, next_serial: 1, no_key_change: true }.encode(1, &[0; 32], &mut raw);
        with(|m| m.copies = [raw.to_vec(), raw.to_vec()]);
        for _ in 0..2 {
            let r = start(drawn);
            assert!(r.distrust && estop::estop_is_active(), "{r:?}");
            assert_eq!(r.release_nonce_floor, 0);
            assert_eq!(note(estop::release_by_warrant(1, None, 50, &recorded)), Ok(Release::NotAtArming));
            assert_eq!(estop::verify_operator_release_of(hold, 51, &held).err(), Some(ReleaseDenial::Distrusted));
            assert_eq!(estop::verify_operator_relax(7, &[], 52, &relaxed).err(), Some(ReleaseDenial::Distrusted));
            assert!(estop::estop_is_active());
            vouch();
        }
        let shown = estop::estop_arming();
        assert!(shown >> 61 == 1, "{shown:#x}");
        assert_eq!(note(estop::release_by_warrant(shown, None, 60, &signed(ReleaseTarget::Latch { arming: shown }, 60))), Ok(Release::Cleared));
        assert_eq!(vouch(), VouchStep::Idle);
        let r = start(drawn);
        assert_eq!((r.latch, r.distrust, r.release_nonce_floor), (BootLatch::Released, false, 60));
        assert!(estop::verify_operator_relax(7, &[], 52, &relaxed).is_err(), "and the floor covers what was recorded");
        assert!(estop::verify_operator_relax(7, &[], 61, &relax_signed(7, 61)).is_ok(), "warrants are judged again");
        estop::proof_set_state(0);
    }

    /// With no entropy yet there is no number to name: nothing is taken, and the number is drawn once there is some.
    /// **Mutant** `estop-distrust-undrawn-taken`: a release is judged before the number is drawn, red.
    #[test]
    fn no_entropy_takes_no_release() {
        let _g = begin_anchored();
        with(|m| m.anchor = Anchor::Lost);
        assert!(start(|_| false).distrust);
        let first = signed(ReleaseTarget::Latch { arming: 1 }, 3);
        assert_eq!(estop::release_by_warrant(1, None, 3, &first), Err(ReleaseDenial::Distrusted));
        estop::draw_arming(drawn);
        let shown = estop::estop_arming();
        assert_ne!(shown, 1);
        assert_eq!(note(estop::release_by_warrant(shown, None, 4, &signed(ReleaseTarget::Latch { arming: shown }, 4))), Ok(Release::Cleared));
        estop::draw_arming(|b| { b.fill(1); true });
        assert_eq!(estop::estop_arming(), shown, "drawn once");
        estop::proof_set_state(0);
    }

    /// A disk whose volume does not mount, or a disk taken out of a machine whose TPM vouches for its stop state: the start
    /// is latched, a recorded release frees nothing, and the start after it, on the volume, takes the operator's.
    /// **Mutants** `stop-no-volume-released`, `stop-no-volume-trusted`: red.
    #[test]
    fn no_volume_starts_latched() {
        let _g = begin_anchored();
        stop();
        vouch();
        assert!(!start(drawn).distrust);
        let recorded = signed(ReleaseTarget::Latch { arming: 1 }, 50);
        let held = with(|m| m.anchor);
        logger_shutdown();
        let unread = [NoVolume::Damaged, NoVolume::Missing, NoVolume::OnUsb, NoVolume::TwoCopies, NoVolume::Unasked, NoVolume::BadName];
        let cases = unread.map(|why| (why, Anchor::None)).into_iter();
        for (why, anchor) in cases.chain([(NoVolume::Damaged, held), (NoVolume::NoDisk, held), (NoVolume::NoDisk, Anchor::Lost)]) {
            let r = start_on(replay_no_volume(why, anchor).expect("there may be a stop"), drawn);
            assert_eq!((r.latch, r.distrust), (BootLatch::NoVolume(why), true));
            assert!(r.latch.latches() && estop::estop_is_active(), "{why:?}, {anchor:?}");
            assert_eq!(estop::estop_arming() >> 61, 1, "{why:?}, {anchor:?}: a number that a recorded release names");
            let _ = estop::release_by_warrant(1, None, 50, &recorded);
            assert!(estop::estop_is_active(), "{why:?}, {anchor:?}: a recorded release was taken");
        }
        let r = start(drawn);
        assert_eq!((r.latch, r.distrust), (BootLatch::Armed(STOP), false), "the volume is back, with its stop");
        let release_2 = signed(ReleaseTarget::Latch { arming: 1 }, 51);
        assert_eq!(note(estop::release_by_warrant(1, None, 51, &release_2)), Ok(Release::Cleared));
        estop::proof_set_state(0);
    }
}

/// The volume read may not be the one that keeps the stop: the start is latched and distrusts its floor, unless the TPM vouches for what was read.
/// **Mutants** `stop-other-partition-released`, `stop-other-partition-trusted`, `stop-other-partition-vouched`, `stop-other-partition-kernel`: red.
#[test]
fn another_partition_may_keep_the_stop() {
    for (read, latch) in [(BootLatch::Released, BootLatch::Unreadable), (BootLatch::NoRecord, BootLatch::Unreadable), (BootLatch::Armed(2), BootLatch::Armed(2))] {
        let r = BootReplay { next_serial: 7, ..BootReplay::blank(read) }.beside_another();
        assert_eq!((r.latch, r.distrust, r.next_serial), (latch, true, 7), "{read:?}");
    }
    let _g = begin_anchored();
    vouch();
    logger_shutdown();
    let read = boot();
    assert!(read.vouch.is_some() && !read.distrust && !read.latch.latches(), "{read:?}");
    assert_eq!(read.beside_another(), read, "the TPM vouches for the volume that was read");
    with(|m| m.anchor = Anchor::Lost);
    let lost = boot();
    assert!(lost.distrust && lost.beside_another() == lost, "{lost:?}");
    let board = include_str!("../../../../kernel/src/boot/board.rs");
    assert!(board.contains("    let boot_replay = if super::boot_part::names_differ() {\n") && board.contains("        boot_replay.beside_another()\n"));
    assert!(board.find("boot_replay.beside_another()").unwrap() < board.find("boot_latch::apply(boot_replay);").unwrap());
}

/// A machine with no disk, whose TPM vouches for nothing, never kept a stop.
/// **Mutant** `stop-no-disk-latched`: red.
#[test]
fn no_disk_by_design_runs() {
    assert_eq!(replay_no_volume(NoVolume::NoDisk, Anchor::None), None);
}

/// Each cause has words of its own, they fit the trusted screen, and they say to restart, not to release.
/// **Mutants** `no-volume-usb-as-missing`, `no-volume-ended-held`, `no-volume-http-untold`: red.
#[test]
fn no_volume_says_why() {
    use NoVolume::*;
    let plane = include_str!("../../../../crates/drivers/fb/src/plane.rs");
    assert!(plane.contains("pub const LINES: usize = 5;") && plane.contains("pub const COLS: usize = 40;"));
    let mut told = std::collections::BTreeSet::new();
    for (why, act) in [
        (NoDisk, "Put the system disk back"),
        (Damaged, "Repair it"),
        (Missing, "Put it back"),
        (OnUsb, "Remove the stick"),
        (TwoCopies, "Remove one of the two copies"),
        (Unasked, "Remove the disks that are not the system's"),
        (BadName, "take azos.part= out"),
    ] {
        for ended in [false, true] {
            let lines = why.screen(ended);
            assert!(lines.iter().all(|l| l.len() <= 40 && l.is_ascii()), "{why:?}: {lines:?}");
            let text = lines.join(" ");
            assert!(text.contains(act) && text.contains("restart"), "{why:?}: {text}");
            assert!(!text.to_lowercase().contains("release"), "{why:?} speaks of a release: {text}");
            assert_eq!(text.contains("Started over HTTP? Use PXE instead."), why == Missing, "{why:?}");
            assert_eq!(text.contains("Only outputs that move things are held."), !ended, "{why:?}");
            assert_eq!(text.starts_with("START ENDED"), ended, "{why:?}");
            assert!(told.insert(text), "{why:?} says what another cause says");
        }
    }
}

/// The start says it on the console when it latches, and again once there is a screen. A halt for want of a topology brings the
/// screen up first: the boot would only do so after it.
/// **Mutants** `no-volume-screen-silent`, `no-volume-halt-dark`, `no-volume-halt-silent`, `no-volume-key-promised`: red.
#[test]
fn no_volume_reaches_the_screen() {
    let latch = include_str!("../../../../crates/core/actuation/src/boot_latch.rs");
    assert!(latch.contains("ESTOP restored: no system volume. {} {} {} {}\", what, then, last, holds)"));
    assert!(latch.contains("if !matches!(replay.latch, BootLatch::NoVolume(_)) {\n            azos_records::kwarn!(\"[SAFETY] only a release signed"),
        "a start that takes no release says how to sign one");
    let order = |src: &str, steps: &[&str]| {
        let at: Vec<usize> = steps.iter().map(|s| src.find(s).unwrap_or_else(|| panic!("{s} is gone"))).collect();
        assert!(at.is_sorted(), "{steps:?}");
    };
    order(include_str!("../../../../kernel/src/boot/sched_init.rs"),
        &["install_topology(num_cpus);", "boot::fb::init();", "boot::show_no_volume(false);", "azos_sched::init();"]);
    let topology = include_str!("../../../../kernel/src/boot/topology.rs");
    let halt = topology.split("fn halt_without_topology(").nth(1).and_then(|b| b.split("\n}\n").next()).unwrap();
    order(halt, &["super::fb::init();", "super::show_no_volume(true);", "[TOPO] HALTED", "loop {"]);
    let board = include_str!("../../../../kernel/src/boot/board.rs");
    let start = board.split("pub(crate) fn start_without_recorder(").nth(1).and_then(|b| b.split("\n}\n").next()).unwrap();
    assert!(start.contains("*NO_VOLUME.lock() = Some((why, replay.is_some()));"));
    let show = board.split("pub(super) fn show_no_volume(").nth(1).and_then(|b| b.split("\n}\n").next()).unwrap();
    assert!(show.contains("trusted_screen::notice(&lines.map(str::as_bytes), ended)"));
    assert!(show.contains("if ended || (!shown && cfg!(feature = \"fb-console\")) {"));
}

/// A question on the trusted screen takes the place of the notice, and its end brings the notice back while the latch stands.
/// Every question ends in the one `clear`.
/// **Mutants** `no-volume-notice-lost`, `no-volume-notice-outlives-latch`, `usb-code-number-lost`, `first-user-code-number-lost`: red.
#[test]
fn no_volume_notice_outlasts_a_question() {
    let body = |src: &'static str, name: &str| src.split(name).nth(1).and_then(|b| b.split("\n}\n").next()).unwrap();
    let board = include_str!("../../../../kernel/src/boot/board.rs");
    let standing = body(board, "pub(super) fn standing_notice(");
    assert!(standing.contains("(latched && azos_actuation::estop::estop_is_active()).then(|| why.screen(false))"));
    assert!(body(board, "pub(super) fn show_no_volume(").contains("else { standing_notice() };"));
    let screen = include_str!("../../../../kernel/src/boot/trusted_screen.rs");
    let clear = body(screen, "pub(super) fn clear(shown: Shown)");
    assert!(clear.contains("let notice = super::board::standing_notice().map("), "the notice does not come back");
    assert!(clear.contains("azos_fb::trusted::clear(number, notice.as_ref()."), "what another put there is taken down");
    let ends = |src: &str, end: &str| src.contains(end) && src.matches("trusted_screen::clear(").count() == 1 && !src.contains("azos_fb::trusted");
    let usb = include_str!("../../../../kernel/src/boot/usb/gate.rs");
    assert!(ends(usb, "ASKED.lock().take();\n        if let Some(shown) = shown {\n            trusted_screen::clear(shown);"));
    assert!(usb.contains("        self.withdraw();\n        let shown = ask(&code, at, left_ms)?;\n        *ASKED.lock() = Some(shown);"));
    let installer = include_str!("../../../../kernel/src/boot/install_target.rs");
    assert!(ends(installer, "trusted_screen::clear(shown);") && installer.contains("(u.about, u.until, u.shown, "));
    let identity = include_str!("../../../../kernel/src/boot/identity.rs");
    assert!(ends(identity, "SHOWN.lock().take();\n    if let Some(shown) = shown {\n        trusted_screen::clear(shown);"));
    assert!(identity.contains("        *SHOWN.lock() = shown;"));
}

/// The first user's code is shown once there is a screen, after the notice, which would cover it.
/// **Mutant** `first-user-code-under-notice`: red.
#[test]
fn first_users_code_reaches_the_screen() {
    let init = include_str!("../../../../kernel/src/boot/sched_init.rs");
    let steps = ["boot::keys::install_keystore_roots();", "boot::fb::init();", "boot::show_no_volume(false);", "boot::identity::show_code();", "azos_sched::init();"];
    let at: Vec<usize> = steps.iter().map(|s| init.find(s).unwrap_or_else(|| panic!("{s} is gone"))).collect();
    assert!(at.is_sorted(), "{steps:?}");
    assert!(!include_str!("../../../../kernel/src/boot/keys.rs").contains("show_code"));
}

/// A boot that mounted no volume starts on [`replay_no_volume`], whatever the reason, and with the TPM's word.
/// **Mutants** `stop-no-volume-unasked`, `stop-no-volume-mount-only`, `stop-no-volume-kernel-none`, `stop-no-holder-released`: red.
#[test]
fn kernel_latches_with_no_volume() {
    let devices = include_str!("../../../../kernel/src/boot/devices.rs");
    let from = devices.find("let mounted = disk && match azos_fs::fat32_mount() {").expect("the mount decides");
    let (mount, after) = devices[from..].split_once("\n    };\n").unwrap();
    let (ok, err) = mount.split_once("\n        Err(()) => {").expect("one arm for each mount that failed");
    assert!(ok.contains("install_flight_recorder();") && ok.ends_with("            true\n        }"));
    assert!(err.ends_with("            false\n        }") && !err.contains("true\n"));
    assert!(after.contains("    if !mounted {\n        start_without_recorder(boot::boot_part::no_volume(disk));\n    }\n"),
        "a boot partition that no disk, or more than one, holds starts released");
    let board = include_str!("../../../../kernel/src/boot/board.rs");
    let start = board.split("pub(crate) fn start_without_recorder(").nth(1).and_then(|b| b.split("\n}\n").next()).unwrap();
    assert!(start.contains("#[cfg(feature = \"tpm\")]\n    let anchor = super::tpm::stop_anchor();"));
    assert!(start.contains("replay_no_volume(why, anchor)") && start.contains("boot_latch::apply(replay);"));
}

/// The kernel's storage and its boot reader ask the TPM for the same index; one it cannot read, or a machine without the TPM
/// its image expects, is lost, never absent; and the calls run in a task of their own.
/// **Mutants** `stop-anchor-kernel-none`, `stop-anchor-unplugged-absent`: red.
#[test]
fn kernel_wires_the_anchor() {
    let board = include_str!("../../../../kernel/src/boot/board.rs");
    assert_eq!(board.matches("super::tpm::stop_anchor()").count(), 3);
    assert!(board.contains("super::tpm::stop_anchor_extend(data)") && board.contains("super::tpm::stop_anchor_renew()"));
    let tpm = include_str!("../../../../kernel/src/boot/tpm.rs");
    let install = &tpm[tpm.find("fn install_stop_anchor(").unwrap()..tpm.find("type Provision").unwrap()];
    assert!(install.find("STOP_ANCHOR.store(true").unwrap() < install.find("stop_anchor_provision(Binding::provision)").unwrap());
    assert!(tpm.contains(".flatten().map_or(Anchor::Lost, Anchor::Value)"));
    let missing = &tpm[tpm.find("fn missing()").unwrap()..tpm.find("fn updates_note()").unwrap()];
    assert!(missing.contains("    install_stop_anchor();"), "a TPM taken out leaves the medium at its word");
    assert!(tpm.contains("task_create(\"stop-vouch\", stop_vouch_task"));
    assert!(include_str!("../../../../kernel/src/tasks/create.rs").contains("tpm::create_stop_vouch_task();"));
}
