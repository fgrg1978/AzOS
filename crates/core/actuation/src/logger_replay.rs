// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Boot replay of the recorder's files: the newest log by the directory listing, and what it says about the latch, the nonce floor and the key pin.
use super::*;

// At boot, the last `SAFETY_ESTOP` in the durable record decides whether the machine starts latched. A session that ended latched starts latched. A log file that exists but cannot be read also starts latched (fail safe). No volume and no log file is a fresh boot. A latch a power cycle clears is one anyone at the plug can clear. The durable e-stop write exists for the reset that follows it.
// Run before `logger_init`. That call does not know `next_serial` unless this scan already ran (`logger_seed_next_serial`, [`BootReplay::next_serial`]). Read-only, and not part of `LogStorage`: the recorder's seam stays append-only. `replay_boot` is a pure function of what the four reads return.

/// `SAFETY_ESTOP` action code of the record written when boot replay restores the latch. `detail` carries the action code that was replayed, or [`ESTOP_RESTORED_UNREADABLE`]. It latches like any source, so a machine reset again before anyone clears it stays stopped.
pub const ESTOP_ACTION_RESTORED: u8 = 5;

/// `detail` of a restore record whose cause was a recorder that could not be read, rather than a recorded stop.
pub const ESTOP_RESTORED_UNREADABLE: u32 = 0xFFFF_FFFF;

/// ... or a stop state the TPM does not vouch for ([`BootLatch::Unvouched`]).
pub const ESTOP_RESTORED_UNVOUCHED: u32 = 0xFFFF_FFFE;

/// What one `SAFETY_ESTOP` record says about the latch after it: `Some(true)` latched, `Some(false)` released, `None` nothing at all. 3 is the operator clear and 7 the boot self-check's synthetic record, which is not a stop. Everything else latches: 0/1/2 are the sources, 4 is a refused clear and, in records written before 6 existed, the ring-3 stop (both are only written while the latch holds), 5 is a restore, 6 is the ring-3 stop, 14 (`ESTOP_ACTION_COMMANDER_LOST`) is a dead motor commander's SAFE STOP, recorded and never latched, and a code added later is a stop until someone says otherwise.
pub const fn estop_action_latches(action: u8) -> Option<bool> {
    match action {
        crate::estop::ESTOP_ACTION_RELEASED => Some(false),
        7 => None,
        crate::estop::ESTOP_ACTION_COMMANDER_LOST => None,
        _ => Some(true),
    }
}

/// Serial the file `name` holds when it is `LOGnnnnn.BIN` (any case), or `None` for any other name. The one reading of the recorder's file names: the boot listing and the refusal of ring 3 both use it.
pub fn log_serial_of_name(name: &[u8]) -> Option<u32> {
    if name.len() != 12 || !name[..3].eq_ignore_ascii_case(b"LOG") || name[8] != b'.' || !name[9..].eq_ignore_ascii_case(b"BIN") {
        return None;
    }
    let mut serial = 0u32;
    for &c in &name[3..8] {
        if !c.is_ascii_digit() {
            return None;
        }
        serial = serial * 10 + u32::from(c - b'0');
    }
    Some(serial)
}

/// What the directory listing says about the session files.
struct Names {
    count: u32,
    lowest: u32,
    top: u32,
}

/// One pass over the listing. `Ok(None)` on a blank medium. A listing that fails is not a blank medium.
fn scan_names(src: &mut dyn LogReplaySource) -> Result<Option<Names>, LogStorageError> {
    let mut seen: Option<Names> = None;
    src.list(&mut |serial| match &mut seen {
        None => seen = Some(Names { count: 1, lowest: serial, top: serial }),
        Some(n) => {
            n.count += 1;
            n.lowest = n.lowest.min(serial);
            n.top = n.top.max(serial);
        }
    })?;
    Ok(seen)
}

/// The highest existing name below `below`: the file a walk reads after `below`, whatever names are missing between.
fn name_below(src: &mut dyn LogReplaySource, below: u32) -> Result<Option<u32>, LogStorageError> {
    let mut best: Option<u32> = None;
    src.list(&mut |serial| {
        if serial < below && best.is_none_or(|b| serial > b) {
            best = Some(serial);
        }
    })?;
    Ok(best)
}

/// The serial the walk reads after `serial`: the highest existing name below it in the same lap, else the end of the lap before. A header serial is `lap * LOG_SERIAL_WRAP + name`, so a name is compared with the name of `serial`, not with `serial`.
fn serial_below(src: &mut dyn LogReplaySource, serial: u32) -> Result<Option<u32>, LogStorageError> {
    let name = serial % LOG_SERIAL_WRAP;
    let base = serial - name;
    if let Some(below) = name_below(src, name)? {
        return Ok(Some(base + below));
    }
    if base == 0 {
        return Ok(None);
    }
    Ok(name_below(src, LOG_SERIAL_WRAP)?.filter(|&top| top > name).map(|top| base - LOG_SERIAL_WRAP + top))
}

/// Serial the header names (version 2), or the file's own name for version 1. `Ok(None)` for an empty file (a crash between creating it and the header).
fn header_serial(src: &mut dyn LogReplaySource, name: u32) -> Result<Option<u32>, LogStorageError> {
    src.open(name)?;
    let mut hdr = [0u8; LOG_FILE_HEADER_BYTES];
    let got = read_full(src, &mut hdr);
    src.close();
    let got = got?;
    if got == 0 {
        return Ok(None);
    }
    if got != LOG_FILE_HEADER_BYTES || &hdr[0..4] != LOG_FILE_MAGIC {
        return Err(LogStorageError::Io);
    }
    let version = u16::from_le_bytes([hdr[4], hdr[5]]);
    Ok(Some(if version >= 2 { u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) } else { name }))
}

/// Newest session serial, or `Ok(None)` on a blank medium. Found from the directory listing, never by probing names, so a missing file hides nothing. Until [`LOG_SERIAL_WRAP`] it is the highest name. A name is missing before the wrap, or after it when a file was removed. The lowest file's header says whether the run has wrapped (a file that does not read counts as not wrapped: the walk meets it anyway), and a wrapped run with a name missing cannot be told apart from its older lap, so it is an error (boot starts latched). Once every name exists, names below the cut hold the newer lap. Header serials fall at the cut. A bisection on "not below file 0's serial" finds it in `log2(LOG_SERIAL_WRAP)` header reads. An empty file counts as the newest (the one being opened).
fn replay_newest(src: &mut dyn LogReplaySource) -> Result<Option<u32>, LogStorageError> {
    let Some(names) = scan_names(src)? else { return Ok(None) };
    if names.count < LOG_SERIAL_WRAP {
        if header_serial(src, names.lowest).ok().flatten().is_some_and(|s| s >= LOG_SERIAL_WRAP) {
            return Err(LogStorageError::Io);
        }
        return Ok(Some(names.top));
    }
    if cfg!(feature = "wrap-tail-canary") {
        return Ok(Some(names.top));
    }
    let first = header_serial(src, 0)?.unwrap_or(u32::MAX);
    let (mut lo, mut hi) = (0u32, LOG_SERIAL_WRAP);
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if header_serial(src, mid)?.is_none_or(|s| s >= first) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    match header_serial(src, lo)? {
        Some(serial) => Ok(Some(serial)),
        None => {
            let before = header_serial(src, (lo + LOG_SERIAL_WRAP - 1) % LOG_SERIAL_WRAP)?;
            Ok(Some(before.map_or(lo, |s| s.wrapping_add(1))))
        }
    }
}

pub trait LogReplaySource {
    /// Calls `f` with the name number of every session file in the log directory, in any order, and returns when the directory is whole read. No `/LOG` directory is an empty listing. Any other failure is an `Err`: names that may exist and could not be listed are not a blank medium.
    fn list(&mut self, f: &mut dyn FnMut(u32)) -> Result<(), LogStorageError>;
    /// Reads copy `copy` of the stop state into `buf` and returns its length: `Ok(None)` when the copy does not exist. A source that keeps no stop state answers `Err(Unavailable)`, and boot then decides from the log files alone.
    fn state(&mut self, copy: u8, buf: &mut [u8; STOP_STATE_BYTES]) -> Result<Option<usize>, LogStorageError> {
        let _ = (copy, buf);
        Err(LogStorageError::Unavailable)
    }
    /// As [`LogStorage::anchor`].
    fn anchor(&mut self) -> Anchor {
        Anchor::None
    }
    fn open(&mut self, serial: u32) -> Result<(), LogStorageError>;
    /// Read from the open file into `buf`. A short read is valid. `Ok(0)` only at end of file.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, LogStorageError>;
    fn close(&mut self);
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootLatch {
    /// No log file at all: a blank medium. Boot released.
    NoRecord,
    /// The record holds no e-stop, or its last one was cleared. Boot released.
    Released,
    /// The last e-stop was never cleared; carries its action code. Boot latched.
    Armed(u8),
    /// A log file exists and could not be read. Boot latched.
    Unreadable,
    /// The medium holds a stop state the TPM's index does not vouch for: an older one written back, one made elsewhere, or
    /// an index lost to a loader or kernel update or with the TPM. Boot latched.
    Unvouched,
}

impl BootLatch {
    pub const fn latches(self) -> bool {
        matches!(self, BootLatch::Armed(_) | BootLatch::Unreadable | BootLatch::Unvouched)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootReplay {
    pub latch: BootLatch,
    /// Serial the new session's `logger_init` must open: one past the highest serial on the medium, so a new session never reuses or truncates a file that may still hold bytes. `0` on a blank medium.
    pub next_serial: u32,
    /// Highest operator-release nonce durably recorded before this boot, or `0` when none was (a blank or unreadable medium included). That is the value `safety::RELEASE_NONCE_FLOOR` already has for a fresh process, so seeding with `0` is a no-op.
    pub release_nonce_floor: u64,
    /// Newest release-key fingerprint durably recorded before this boot
    /// ([`SAFETY_OPERATOR_KEY`]), or `None` when no boot ever pinned one.
    pub operator_key_pin: Option<OperatorPin>,
    /// Sequence number of the stop state this came from, `0` when it came from the log files.
    pub state_seq: u32,
    /// The machine starts latched on a medium its TPM does not vouch for, so the floor may be behind releases that were
    /// recorded: [`crate::estop::distrust_recorded_warrants`].
    pub distrust: bool,
    /// Where the index and the copies stand, for the first write.
    pub vouch: Option<Vouch>,
}
struct FileScan {
    /// The last latch-relevant `SAFETY_ESTOP` action.
    estop: Option<u8>,
    /// The last `SAFETY_RELEASE_NONCE` value.
    nonce: Option<u64>,
    /// The last `SAFETY_OPERATOR_KEY` fingerprint.
    key_pin: Option<OperatorPin>,
    /// The serial the header names (version 2).
    serial: Option<u32>,
    /// The file opens with the state it carried forward, and all of it is on the medium. Nothing in an older file can change what this one says.
    snapshot: bool,
}

impl FileScan {
    const EMPTY: FileScan =
        FileScan { estop: None, nonce: None, key_pin: None, serial: None, snapshot: false };
}

impl BootReplay {
    /// A medium that yielded no file: `latch`, serial 0, no nonce floor, no pinned key.
    pub const fn blank(latch: BootLatch) -> BootReplay {
        BootReplay { latch, next_serial: 0, release_nonce_floor: 0, operator_key_pin: None, state_seq: 0, distrust: false, vouch: None }
    }

    /// There may be a stop on a medium this boot cannot read, and a floor of release nonces with it.
    pub const UNREAD: BootReplay = BootReplay { distrust: true, ..BootReplay::blank(BootLatch::Unreadable) };
}

/// What a boot with no volume to replay starts from. A disk (`disk`) whose volume does not mount may hold a stop. With no
/// disk, an anchor says that this machine keeps its stop state somewhere. `None`: a machine that never kept one.
pub fn replay_no_volume(disk: bool, anchor: Anchor) -> Option<BootReplay> {
    (disk || anchor != Anchor::None).then_some(BootReplay::UNREAD)
}

/// Boot latch, next serial, and operator-release nonce floor, one walk down from the highest existing serial. Newest file first. The walk continues until the latch, the nonce, and the key pin are answered, or a file opens with the state it carried forward ([`FileScan::snapshot`]): that file says what the older ones would, so the walk ends. Every file the recorder writes opens that way. Files without it are read down to [`REPLAY_MAX_FILES`], and a latch that walk has not ruled out is held.
pub fn replay_boot(src: &mut dyn LogReplaySource) -> BootReplay {
    if let Some(from_state) = replay_stop_state(src) {
        return from_state;
    }
    let tail = match replay_newest(src) {
        Ok(Some(tail)) => tail,
        Ok(None) => return BootReplay::blank(BootLatch::NoRecord),
        Err(_) => return BootReplay::blank(BootLatch::Unreadable),
    };
    let next_serial = tail.wrapping_add(1);
    let mut serial = tail;
    let mut walked = 0u32;
    let mut latch: Option<BootLatch> = None;
    let mut nonce_floor: Option<u64> = None;
    let mut key_pin: Option<OperatorPin> = None;
    loop {
        walked += 1;
        match scan_open_log_file_for_boot(src, serial) {
            // Bad magic, a short header, or an I/O failure fails the latch safe. It does not touch the nonce or key answers: an unreadable file's release history was never trusted, and a nonce this walk cannot see cannot be replayed by someone who could not read it either.
            Err(_) if latch.is_none() => latch = Some(BootLatch::Unreadable),
            Err(_) => {}
            // An older lap of the names: this lineage's history ends above it. The newest file is found by its name.
            Ok(file) if walked > 1 && file.serial.is_some_and(|s| s != serial) => break,
            Ok(file) => {
                if latch.is_none() {
                    if let Some(action) = file.estop {
                        latch = Some(match estop_action_latches(action) {
                            Some(true) => BootLatch::Armed(action),
                            _ => BootLatch::Released,
                        });
                    }
                }
                nonce_floor = nonce_floor.or(file.nonce);
                key_pin = key_pin.or(file.key_pin);
                if file.snapshot && !cfg!(feature = "replay-snapshot-canary") { break; }
            }
        }
        if latch.is_some() && nonce_floor.is_some() && key_pin.is_some() { break; }
        if walked >= REPLAY_MAX_FILES {
            // No snapshot in the newest files: the latch may sit in a file this walk will not read, so it cannot be ruled out.
            latch = latch.or(Some(BootLatch::Unreadable));
            break;
        }
        match serial_below(src, serial) {
            Ok(Some(below)) => serial = below,
            Ok(None) => break,
            Err(_) => {
                latch = latch.or(Some(BootLatch::Unreadable));
                break;
            }
        }
    }
    BootReplay {
        latch: latch.unwrap_or(BootLatch::Released),
        next_serial,
        release_nonce_floor: nonce_floor.unwrap_or(0),
        operator_key_pin: key_pin,
        state_seq: 0,
        distrust: false,
        vouch: None,
    }
}

// REQ: SC-ESTOP-007
pub fn replay_boot_latch(src: &mut dyn LogReplaySource) -> BootLatch {
    replay_boot(src).latch
}

/// The last latch-relevant `SAFETY_ESTOP` action, the last
/// `SAFETY_RELEASE_NONCE` value and the last `SAFETY_OPERATOR_KEY` pin found
/// in `serial`'s file, one read pass.
fn scan_open_log_file_for_boot(
    src: &mut dyn LogReplaySource, serial: u32,
) -> Result<FileScan, LogStorageError> {
    src.open(serial)?;
    let found = scan_open_log_file_body(src);
    src.close();
    found
}

fn scan_open_log_file_body(
    src: &mut dyn LogReplaySource,
) -> Result<FileScan, LogStorageError> {
    let mut hdr = [0u8; LOG_FILE_HEADER_BYTES];
    let got = read_full(src, &mut hdr)?;
    if got == 0 {
        // Empty: a crash between `open` and the header, the only way a file this module creates is completely empty. Nothing was erased. The file below still holds what it held. Not corruption, so the latch is not failed safe. The walk falls through to the file below.
        return Ok(FileScan::EMPTY);
    }
    if got != LOG_FILE_HEADER_BYTES || &hdr[0..4] != LOG_FILE_MAGIC {
        // Short, or the wrong magic: corruption. Fail safe (the `Err` arm in `replay_boot`).
        return Err(LogStorageError::Io);
    }
    // Sixteen records per read. A full tail is 32 768 records, and one read per record is a block-device round trip at boot.
    let mut chunk = [0u8; LOG_RECORD_SIZE * 16];
    let mut scan = FileScan::EMPTY;
    let version = u16::from_le_bytes([hdr[4], hdr[5]]);
    let carried = hdr[6] as usize;
    if version >= 2 {
        scan.serial = Some(u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]));
    }
    let mut seen = 0usize;
    loop {
        let got = read_full(src, &mut chunk)?;
        // `chunks_exact` drops a trailing partial record, the write a reset cut short. The decision uses the last whole one.
        for raw in chunk[..got].chunks_exact(LOG_RECORD_SIZE) {
            seen += 1;
            let mut buf = [0u8; LOG_RECORD_SIZE];
            buf.copy_from_slice(raw);
            let rec = LogRecord::decode(&buf);
            if rec.kind != LOG_EVT_SAFETY_VIOLATION { continue; }
            if rec.payload[0] == SAFETY_ESTOP && estop_action_latches(rec.payload[1]).is_some() {
                if rec.flags & LOG_FLAG_HISTORY != 0 {
                    continue;
                }
                scan.estop = Some(rec.payload[1]);
            } else if rec.payload[0] == SAFETY_RELEASE_NONCE {
                let lo = u32::from_le_bytes(rec.payload[4..8].try_into().unwrap()) as u64;
                let hi = u32::from_le_bytes(rec.payload[8..12].try_into().unwrap()) as u64;
                scan.nonce = Some(scan.nonce.unwrap_or(0).max((hi << 32) | lo));
            } else if rec.payload[0] == SAFETY_OPERATOR_KEY {
                scan.key_pin = Some(OperatorPin::from_payload(&rec.payload));
            }
        }
        if got < chunk.len() {
            scan.snapshot = version >= 2 && seen >= carried;
            return Ok(scan);
        }
    }
}

/// Fill `buf`, retrying short reads. Fewer bytes only at end of file.
fn read_full(src: &mut dyn LogReplaySource, buf: &mut [u8]) -> Result<usize, LogStorageError> {
    let mut got = 0;
    while got < buf.len() {
        let n = src.read(&mut buf[got..])?;
        if n == 0 {
            break;
        }
        got += n;
    }
    Ok(got)
}

/// One copy of the stop state as the medium gave it.
enum CopyRead {
    /// No such copy, or one never written.
    Absent,
    Valid(u32, StopState, [u8; STOP_STATE_BYTES]),
    /// There, and not a whole checked copy.
    Torn,
    /// The read failed twice.
    Unreadable,
}

fn read_copy(src: &mut dyn LogReplaySource, copy: u8) -> Option<CopyRead> {
    let mut buf = [0u8; STOP_STATE_BYTES];
    let mut failed = false;
    loop {
        match src.state(copy, &mut buf) {
            Err(LogStorageError::Unavailable) => return None,
            Err(_) if !failed => failed = true,
            Err(_) => return Some(CopyRead::Unreadable),
            Ok(None) => return Some(CopyRead::Absent),
            Ok(Some(n)) => {
                let raw = &buf[..n.min(STOP_STATE_BYTES)];
                if raw.iter().all(|&b| b == 0) {
                    return Some(CopyRead::Absent);
                }
                return Some(match StopState::decode(raw) {
                    Some((seq, state)) => CopyRead::Valid(seq, state, buf),
                    None => CopyRead::Torn,
                });
            }
        }
    }
}

/// What a boot decides from the stop state: `None` when the source keeps none. The newest valid copy is the whole answer, with no listing and no walk. A copy that does not read next to it moves the serial one on, and one that failed to read starts the machine latched. No valid copy is [`replay_state_lost`]. With an anchor, [`replay_vouched`] decides.
fn replay_stop_state(src: &mut dyn LogReplaySource) -> Option<BootReplay> {
    let a = read_copy(src, 0)?;
    let b = read_copy(src, 1)?;
    let held = match src.anchor() {
        Anchor::None => None,
        Anchor::Value(v) => Some(Some(v)),
        Anchor::Lost => Some(None),
    };
    let damaged = [&a, &b].iter().any(|c| matches!(c, CopyRead::Torn | CopyRead::Unreadable));
    if let Some(held) = held {
        return Some(replay_vouched(src, &[a, b], held, damaged));
    }
    let valid = |c: &CopyRead| match c {
        CopyRead::Valid(seq, state, _) => Some((*seq, *state)),
        _ => None,
    };
    let Some((seq, state)) = newest_state(valid(&a), valid(&b)) else {
        return Some(replay_state_lost(src, damaged));
    };
    let unreadable = matches!(a, CopyRead::Unreadable) || matches!(b, CopyRead::Unreadable);
    let latch = match state.latch {
        Some(action) => BootLatch::Armed(action),
        None if unreadable => BootLatch::Unreadable,
        None => BootLatch::Released,
    };
    Some(BootReplay {
        latch,
        next_serial: state.next_serial.wrapping_add(u32::from(damaged)),
        release_nonce_floor: state.nonce,
        operator_key_pin: state.pin,
        state_seq: seq,
        distrust: false,
        vouch: None,
    })
}

/// With an anchor holding `held` (`None`: it cannot be used), the newest copy is the whole answer when the anchor vouches for it and no other is damaged. Anything else starts the machine latched and distrusted ([`BootReplay::distrust`]): a change cut before the anchor took it, a pair written back or made elsewhere, a medium erased after the anchor was used. The floor and the pin then come from the copy the anchor still vouches for, or are none: what somebody else wrote could name a floor no release passes, or another key.
fn replay_vouched(src: &mut dyn LogReplaySource, copies: &[CopyRead; 2], held: Option<Digest>, damaged: bool) -> BootReplay {
    let valid = |i: usize| match &copies[i] {
        CopyRead::Valid(seq, state, raw) => Some((*seq, *state, StopState::written_over(raw))),
        _ => None,
    };
    let newest_of = |keep: &dyn Fn(usize) -> bool| (0..2).filter(|&i| keep(i)).max_by_key(|&i| valid(i).map(|(seq, ..)| seq));
    let vouched = |i: usize| valid(i).zip(held).is_some_and(|((_, state, over), held)| extended(&over, &state.facts()) == held);
    let Some(last) = newest_of(&|i| valid(i).is_some()) else {
        let new_machine = held == Some([0; 32]) && !damaged;
        let lost = replay_state_lost(src, !new_machine);
        let distrust = lost.latch.latches();
        let vouch = Some(Vouch::partial(held, None, None, distrust));
        return if distrust { BootReplay { release_nonce_floor: 0, operator_key_pin: None, distrust, vouch, ..lost } } else { BootReplay { vouch, ..lost } };
    };
    let safe = newest_of(&vouched);
    let both = [valid(0), valid(1)];
    let known = both.iter().flatten();
    let next_serial = known.clone().map(|c| c.1.next_serial).max().unwrap_or(0).wrapping_add(u32::from(damaged));
    let state_seq = known.clone().map(|c| c.0).max().unwrap_or(0);
    let base = safe.and_then(valid);
    let latch = |action: Option<u8>, none: BootLatch| action.map_or(none, BootLatch::Armed);
    if let (Some((_, state, over)), Some(held), true) = (base, held, safe == Some(last) && !damaged) {
        return BootReplay {
            latch: latch(state.latch, BootLatch::Released),
            next_serial,
            release_nonce_floor: state.nonce,
            operator_key_pin: state.pin,
            state_seq,
            distrust: false,
            vouch: Some(Vouch::whole(held, over, last as u8, state)),
        };
    }
    BootReplay {
        latch: latch(known.clone().find_map(|c| c.1.latch), BootLatch::Unvouched),
        next_serial,
        release_nonce_floor: base.map_or(0, |c| c.1.nonce),
        operator_key_pin: base.and_then(|c| c.1.pin),
        state_seq,
        distrust: true,
        vouch: Some(Vouch::partial(held, safe.map(|i| i as u8), Some(last as u8), true)),
    }
}

/// Files the lost-state boot reads back for a floor and a pin, stopping at one that carries the whole state.
const REPLAY_LOST_FILES: u32 = 8;

/// No valid stop state. With no log file either, and no damaged copy, the medium is blank. Otherwise the state was lost: the machine starts latched, the next serial follows the highest name, and the floor and the pin are what the newest file carries, a lower bound.
fn replay_state_lost(src: &mut dyn LogReplaySource, damaged: bool) -> BootReplay {
    let names = match scan_names(src) {
        Ok(Some(names)) => names,
        Ok(None) if !damaged => return BootReplay::blank(BootLatch::NoRecord),
        Ok(None) | Err(_) => return BootReplay::blank(BootLatch::Unreadable),
    };
    let (mut nonce, mut pin) = (None, None);
    let mut at = names.top;
    for _ in 0..REPLAY_LOST_FILES {
        if let Ok(file) = scan_open_log_file_for_boot(src, at) {
            nonce = nonce.or(file.nonce);
            pin = pin.or(file.key_pin);
            if file.snapshot {
                break;
            }
        }
        match name_below(src, at) {
            Ok(Some(below)) => at = below,
            _ => break,
        }
    }
    BootReplay {
        latch: BootLatch::Unreadable,
        next_serial: names.top.wrapping_add(1),
        release_nonce_floor: nonce.unwrap_or(0),
        operator_key_pin: pin,
        state_seq: 0,
        distrust: false,
        vouch: None,
    }
}
