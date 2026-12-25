// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The stop state a boot trusts, kept apart from the log: the latch, the release-nonce floor, the pinned release key and the serial the recorder opens next. Two fixed-size copies, each with a sequence number and a checksum, overwritten in place. The log files are history.

use super::*;

/// Bytes of one copy.
pub const STOP_STATE_BYTES: usize = 64;
/// Copies on the medium: 0 and 1.
pub const STOP_STATE_COPIES: u8 = 2;

const STATE_MAGIC: &[u8; 4] = b"AZSS";
const STATE_VERSION: u16 = 1;
const PIN_AT: usize = 26;
/// The sequence of the change that brought the pinned key, 24 bits.
const PIN_SEQ_AT: usize = PIN_AT + OPERATOR_KEY_FP_BYTES;
const CRC_AT: usize = STOP_STATE_BYTES - 4;
const _: () = assert!(PIN_SEQ_AT + 3 <= CRC_AT);

/// What a boot needs of the last session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StopState {
    /// The action code of the stop that is still latched.
    pub latch: Option<u8>,
    pub nonce: u64,
    pub pin: Option<OperatorPin>,
    /// One past the highest serial the recorder opened or is about to open.
    pub next_serial: u32,
}

impl StopState {
    pub fn encode(&self, seq: u32, out: &mut [u8; STOP_STATE_BYTES]) {
        out.fill(0);
        out[0..4].copy_from_slice(STATE_MAGIC);
        out[4..6].copy_from_slice(&STATE_VERSION.to_le_bytes());
        if let Some(action) = self.latch {
            out[6] = 1;
            out[7] = action;
        }
        out[8..12].copy_from_slice(&seq.to_le_bytes());
        out[12..16].copy_from_slice(&self.next_serial.to_le_bytes());
        out[16..24].copy_from_slice(&self.nonce.to_le_bytes());
        if let Some(pin) = &self.pin {
            out[24] = 1;
            out[PIN_AT..PIN_SEQ_AT].copy_from_slice(&pin.fp);
            out[PIN_SEQ_AT..PIN_SEQ_AT + 3].copy_from_slice(&pin.sequence.to_le_bytes()[..3]);
        }
        let crc = azos_common::crc32c::crc32c(&out[..CRC_AT]);
        out[CRC_AT..].copy_from_slice(&crc.to_le_bytes());
    }

    /// The sequence number and the state of one copy, or `None` for anything that is not a whole, checked copy.
    pub fn decode(raw: &[u8]) -> Option<(u32, StopState)> {
        if raw.len() != STOP_STATE_BYTES || &raw[0..4] != STATE_MAGIC {
            return None;
        }
        if u16::from_le_bytes([raw[4], raw[5]]) != STATE_VERSION {
            return None;
        }
        let crc = u32::from_le_bytes(raw[CRC_AT..].try_into().ok()?);
        if crc != azos_common::crc32c::crc32c(&raw[..CRC_AT]) {
            return None;
        }
        let flag = |b: u8| match b {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        };
        let latch = flag(raw[6])?.then_some(raw[7]);
        let pin = flag(raw[24])?.then(|| {
            let mut fp = [0u8; OPERATOR_KEY_FP_BYTES];
            fp.copy_from_slice(&raw[PIN_AT..PIN_SEQ_AT]);
            OperatorPin { fp, sequence: u32::from_le_bytes([raw[PIN_SEQ_AT], raw[PIN_SEQ_AT + 1], raw[PIN_SEQ_AT + 2], 0]) }
        });
        let state = StopState {
            latch,
            nonce: u64::from_le_bytes(raw[16..24].try_into().ok()?),
            pin,
            next_serial: u32::from_le_bytes(raw[12..16].try_into().ok()?),
        };
        Some((u32::from_le_bytes(raw[8..12].try_into().ok()?), state))
    }

    /// The facts a boot must not lose, without the serial.
    fn same_stop_facts(&self, other: &StopState) -> bool {
        self.latch.is_some() == other.latch.is_some() && self.nonce == other.nonce && self.pin == other.pin
    }
}

/// The newer of two decoded copies, by sequence number.
pub fn newest_state(a: Option<(u32, StopState)>, b: Option<(u32, StopState)>) -> Option<(u32, StopState)> {
    match (a, b) {
        (Some(x), Some(y)) => Some(if y.0 <= x.0 { x } else { y }),
        (x, None) => x,
        (None, y) => y,
    }
}

/// What the recorder holds now. The latch is held when the carry says so or the e-stop word does (the carry is a plain store, and a release can note after a newer stop). The action of a stop already held is kept. The floor never goes down and a pin never goes away. `next_serial` is the serial the next open will use, plus one when that open follows at once.
pub(super) fn current_stop_state(last: Option<&StopState>, next_serial: u32) -> StopState {
    let carried = LATCH_CARRY.load(Ordering::Relaxed);
    let word_held = crate::estop::estop_state() & 1 != 0;
    let kept = last.and_then(|l| l.latch);
    let latch = if carried & LATCH_SET != 0 {
        Some(kept.unwrap_or(carried as u8))
    } else if word_held {
        Some(kept.unwrap_or(ESTOP_ACTION_RESTORED))
    } else {
        None
    };
    let floor = NONCE_CARRY.load(Ordering::Relaxed).max(last.map_or(0, |l| l.nonce));
    let pin = (*KEY_PIN_CARRY.lock()).or(last.and_then(|l| l.pin));
    StopState { latch, nonce: floor, pin, next_serial: next_serial.max(last.map_or(0, |l| l.next_serial)) }
}

/// Counts every change of what the state holds, bumped after the carry it follows.
static STATE_GEN: AtomicU32 = AtomicU32::new(0);
/// The change count the state on the medium covers: read before the carries, stored after the last sync.
static STATE_WRITTEN: AtomicU32 = AtomicU32::new(0);
/// After [`logger_shutdown`] the carries are cleared and nothing is written.
pub(super) static STATE_OFF: AtomicBool = AtomicBool::new(false);
/// Sequence number a boot's replay found, so the first write of this session goes above it.
pub(super) static STATE_SEQ_SEED: AtomicU32 = AtomicU32::new(0);
/// State writes that failed in a row.
static STATE_FAILS: AtomicU32 = AtomicU32::new(0);

/// Mark the state changed. Called after a carry is.
pub(super) fn stop_state_changed() {
    STATE_GEN.fetch_add(1, Ordering::AcqRel);
}

/// A change is not on the medium yet: a latch, a floor or a pin is not durable while this holds, including during the writes of its own state.
pub fn stop_state_pending() -> bool {
    STATE_GEN.load(Ordering::Acquire) != STATE_WRITTEN.load(Ordering::Acquire) && !STATE_OFF.load(Ordering::Acquire)
}

/// After two failed writes the flusher asks on every 2nd, 4th ... 64th pass. A durable caller asks every time.
pub(super) fn state_retry_due(pass: u32) -> bool {
    let fails = STATE_FAILS.load(Ordering::Relaxed);
    fails < 2 || pass % (1u32 << (fails - 1).min(6)) == 0
}

/// Write the state when it differs from the last write. A change of the latch, the floor or the pin goes to both copies, one after the other, each synced: the older copy then never says less than the newer. A change of the serial alone goes to one, the one that is not the newest. Called with the flush claim held, before anything depends on a file being open. `next_serial` is on the medium before the file it names is created.
pub(super) fn commit_stop_state(storage: &'static dyn LogStorage, st: &mut Flush, next_serial: u32) -> Result<(), LogStorageError> {
    if STATE_OFF.load(Ordering::Acquire) {
        return Ok(());
    }
    // Read before the carries: a change after the read leaves the count ahead of what this write covers.
    let gen = STATE_GEN.load(Ordering::Acquire);
    let now = current_stop_state(st.stop_state.as_ref(), next_serial);
    let first = st.stop_state.is_none();
    let facts = st.stop_state.as_ref().is_none_or(|l| !l.same_stop_facts(&now));
    if !first && !facts && st.stop_state.as_ref().is_some_and(|l| l.next_serial == now.next_serial) {
        STATE_WRITTEN.store(gen, Ordering::Release);
        return Ok(());
    }
    let writes = if facts || first { STOP_STATE_COPIES } else { 1 };
    let mut seq = st.state_seq.max(STATE_SEQ_SEED.load(Ordering::Relaxed));
    for _ in 0..writes {
        seq = seq.wrapping_add(1);
        let mut raw = [0u8; STOP_STATE_BYTES];
        now.encode(seq, &mut raw);
        if let Err(e) = storage.write_state((seq & 1) as u8, &raw) {
            LOG_FLUSH_ERRORS.fetch_add(1, Ordering::Relaxed);
            STATE_FAILS.fetch_add(1, Ordering::Relaxed);
            return Err(e);
        }
        st.state_seq = seq;
    }
    st.stop_state = Some(now);
    STATE_FAILS.store(0, Ordering::Relaxed);
    STATE_WRITTEN.store(gen, Ordering::Release);
    Ok(())
}
