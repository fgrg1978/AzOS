// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The stop state a boot trusts, kept apart from the log: the latch, the release-nonce floor, the pinned release key and the serial the recorder opens next. Two fixed-size copies, each with a sequence number and a checksum, overwritten in place. The log files are history.

use super::*;
use azos_crypto::sha256::Sha256;
pub use azos_crypto::sha256::{chained as extended, Digest};

/// Bytes of one copy.
pub const STOP_STATE_BYTES: usize = 128;
/// Copies on the medium: 0 and 1.
pub const STOP_STATE_COPIES: u8 = 2;

const STATE_MAGIC: &[u8; 4] = b"AZSS";
const STATE_VERSION: u16 = 2;
/// 1: [`StopState::no_key_change`]. No byte here makes a copy invalid.
const NO_KEY_CHANGE_AT: usize = 25;
const PIN_AT: usize = 26;
/// The sequence of the change that brought the pinned key, 24 bits.
const PIN_SEQ_AT: usize = PIN_AT + OPERATOR_KEY_FP_BYTES;
const CRC_AT: usize = STOP_STATE_BYTES - 4;
const OVER_AT: usize = 64;
const _: () = assert!(PIN_SEQ_AT + 3 <= OVER_AT && OVER_AT + 32 <= CRC_AT);

/// An extend index of the TPM, which whoever changes the medium does not reach (Kconfig `STOP_STATE_TPM`). A copy of the
/// stop state is vouched for while the index holds [`extended`] of the value the copy was written over and its facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Anchor {
    /// This build or machine has none: the medium is taken at its word.
    None,
    /// Zeros while it was never extended.
    Value(Digest),
    /// There is one, and it cannot be used: nothing on the medium is vouched for.
    Lost,
}

/// What a boot needs of the last session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StopState {
    /// The action code of the stop that is still latched.
    pub latch: Option<u8>,
    pub nonce: u64,
    pub pin: Option<OperatorPin>,
    /// One past the highest serial the recorder opened or is about to open.
    pub next_serial: u32,
    /// No change of a key was begun and not ended ([`key_changes_open`]). It says whether a boot reads the log for one and nothing of
    /// a stop, so the index does not vouch for it. Never set beside an index: there every boot reads the log.
    pub no_key_change: bool,
}

impl StopState {
    /// `over`: the anchor's value before this state is extended into it, zeros with no anchor.
    pub fn encode(&self, seq: u32, over: &Digest, out: &mut [u8; STOP_STATE_BYTES]) {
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
        out[NO_KEY_CHANGE_AT] = u8::from(self.no_key_change);
        out[OVER_AT..OVER_AT + 32].copy_from_slice(over);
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
            no_key_change: raw[NO_KEY_CHANGE_AT] == 1,
        };
        Some((u32::from_le_bytes(raw[8..12].try_into().ok()?), state))
    }

    /// The anchor's value the copy `raw`, which this state was decoded from, was written over.
    pub(super) fn written_over(raw: &[u8; STOP_STATE_BYTES]) -> Digest {
        let mut over = [0; 32];
        over.copy_from_slice(&raw[OVER_AT..OVER_AT + 32]);
        over
    }

    /// What is extended into the anchor: the facts [`Self::same_stop_facts`] compares.
    pub fn facts(&self) -> Digest {
        let mut h = Sha256::new();
        h.update(b"azos-stop-state-v1");
        h.update(&[u8::from(self.latch.is_some()), u8::from(self.pin.is_some())]);
        h.update(&self.nonce.to_le_bytes());
        if let Some(pin) = &self.pin {
            h.update(&pin.fp);
            h.update(&pin.sequence.to_le_bytes());
        }
        h.finalize()
    }

    /// The facts a boot must not lose, without the serial and the mark of the keys.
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
    let no_key_change = key_changes_open().iter().all(Option::is_none);
    StopState { latch, nonce: floor, pin, next_serial: next_serial.max(last.map_or(0, |l| l.next_serial)), no_key_change }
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

/// What an index vouches for of the state on the medium. The copy it vouches for is never the one written, so a cut leaves
/// it whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vouch {
    /// What the index held when it was last read, `None` while it cannot be used.
    held: Option<Digest>,
    /// The value the last facts were written over.
    over: Digest,
    /// The copy the index vouches for.
    safe: Option<u8>,
    /// The copy written last.
    last: Option<u8>,
    /// The facts on the medium are not in the index yet.
    due: bool,
    /// The boot took a stop nothing vouched for. Nothing is extended until a release, or the state that boot made up would
    /// be the one the following boot believes.
    distrust: bool,
    /// What the boot read, where the index vouches for all of it.
    state: Option<StopState>,
}

impl Vouch {
    /// A boot whose newest copy, `copy`, is the one the index at `held` vouches for.
    pub(super) fn whole(held: Digest, over: Digest, copy: u8, state: StopState) -> Self {
        Vouch { held: Some(held), over, safe: Some(copy), last: Some(copy), due: false, distrust: false, state: Some(state) }
    }

    /// Any other boot with an anchor. `safe`: an older copy the index still vouches for.
    pub(super) fn partial(held: Option<Digest>, safe: Option<u8>, last: Option<u8>, distrust: bool) -> Self {
        Vouch { held, over: [0; 32], safe, last, due: false, distrust, state: None }
    }

    fn target(&self) -> u8 {
        self.safe.or(self.last).map_or(0, |copy| 1 - copy)
    }

    /// A state is on the medium in the copy [`Self::target`] named: over `over`, with facts of its own when `facts`.
    fn written(&mut self, over: Digest, facts: bool, released: bool) {
        let copy = self.target();
        self.over = over;
        self.last = Some(copy);
        self.due |= facts;
        self.distrust &= !released;
        if !self.due {
            self.safe = Some(copy);
        }
    }
}

/// What a boot's replay hands to the first write.
static VOUCH_SEED: SpinLock<Option<Vouch>> = SpinLock::new(None);

pub(super) fn seed_vouch(v: Option<Vouch>) {
    *VOUCH_SEED.lock() = v;
}

static VOUCH_REQ: AtomicU32 = AtomicU32::new(0);
static VOUCH_WQ: WaitQueue = WaitQueue::new();

/// Read before [`stop_state_vouch`], for [`stop_state_vouch_wait`].
pub fn stop_state_vouch_requests() -> u32 {
    VOUCH_REQ.load(Ordering::SeqCst)
}

/// Sleep until facts are written that the index does not hold, unless some were since `seen`.
pub fn stop_state_vouch_wait(seen: u32) {
    VOUCH_WQ.wait_if(|| VOUCH_REQ.load(Ordering::SeqCst) == seen);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VouchStep {
    /// Nothing to extend.
    Idle,
    /// The facts moved while the index was busy: call again.
    Again,
    /// The index or the medium did not take it: call again later.
    Retry,
}

/// Bring the index up to the facts on the medium. For a task of its own: the calls to the index may take tens of seconds,
/// and no claim, lock or other task of the recorder waits for them.
pub fn stop_state_vouch() -> VouchStep {
    let Ok(storage) = current_storage() else { return VouchStep::Idle };
    let (vouch, state) = {
        let st = LOG_FILE.acquire();
        (st.vouch, st.stop_state)
    };
    let (Some(Vouch { due: true, distrust: false, held, .. }), Some(state)) = (vouch, state) else { return VouchStep::Idle };
    let facts = state.facts();
    let now = match storage.anchor() {
        // It may have taken an earlier try whose answer was lost, so its own word decides, not the call's.
        Anchor::Value(v) if Some(v) == held => {
            storage.extend_anchor(&facts);
            match storage.anchor() {
                Anchor::Value(now) if now != v => Some(now),
                _ => None,
            }
        }
        Anchor::Value(v) => Some(v),
        // A boot that found it lost is distrusted until a release, so what is in the recorder now is good.
        Anchor::Lost => storage.renew_anchor(),
        Anchor::None => None,
    };
    let Some(now) = now else { return VouchStep::Retry };
    let mut guard = LOG_FILE.acquire();
    let st: &mut Flush = &mut guard;
    let (Some(v), Some(state)) = (&mut st.vouch, st.stop_state) else { return VouchStep::Idle };
    v.held = Some(now);
    if extended(&v.over, &state.facts()) == now {
        v.safe = v.last;
        v.due = false;
        return VouchStep::Idle;
    }
    // The index is at a value no copy was written over: write the facts of now over it.
    v.safe = None;
    match write_vouched(storage, st, state, true) {
        Ok(()) => VouchStep::Again,
        Err(_) => VouchStep::Retry,
    }
}

/// Write `now` to the copy the index does not vouch for.
fn write_vouched(storage: &'static dyn LogStorage, st: &mut Flush, now: StopState, facts: bool) -> Result<(), LogStorageError> {
    let Some(mut v) = st.vouch else { return Ok(()) };
    let over = if facts { v.held.unwrap_or([0; 32]) } else { v.over };
    write_copy(storage, st, v.target(), &now, &over)?;
    v.written(over, facts, now.latch.is_none());
    st.vouch = Some(v);
    st.stop_state = Some(now);
    if v.due && !v.distrust {
        VOUCH_REQ.fetch_add(1, Ordering::SeqCst);
        VOUCH_WQ.wake_all();
    }
    Ok(())
}

fn write_copy(storage: &'static dyn LogStorage, st: &mut Flush, copy: u8, now: &StopState, over: &Digest) -> Result<(), LogStorageError> {
    let seq = st.state_seq.max(STATE_SEQ_SEED.load(Ordering::Relaxed)).wrapping_add(1);
    let mut raw = [0u8; STOP_STATE_BYTES];
    now.encode(seq, over, &mut raw);
    if let Err(e) = storage.write_state(copy, &raw) {
        LOG_FLUSH_ERRORS.fetch_add(1, Ordering::Relaxed);
        STATE_FAILS.fetch_add(1, Ordering::Relaxed);
        return Err(e);
    }
    st.state_seq = seq;
    Ok(())
}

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

/// Write the state when it differs from the last write. A change of the latch, the floor or the pin goes to both copies, one after the other, each synced: the older copy then never says less than the newer. A change of the serial or of the mark of the keys alone goes to one, the one that is not the newest. With an anchor every change goes to one copy, the one the index does not vouch for, and [`stop_state_vouch`] extends the index afterwards: the change is on the medium, and reported so, before the TPM is asked anything. Called with the flush claim held, before anything depends on a file being open. `next_serial` is on the medium before the file it names is created.
pub(super) fn commit_stop_state(storage: &'static dyn LogStorage, st: &mut Flush, next_serial: u32) -> Result<(), LogStorageError> {
    if STATE_OFF.load(Ordering::Acquire) {
        return Ok(());
    }
    if st.stop_state.is_none() && st.vouch.is_none() {
        st.vouch = *VOUCH_SEED.lock();
        st.stop_state = st.vouch.and_then(|v| v.state);
    }
    // Read before the carries: a change after the read leaves the count ahead of what this write covers.
    let gen = STATE_GEN.load(Ordering::Acquire);
    let mut now = current_stop_state(st.stop_state.as_ref(), next_serial);
    // Beside an index a copy cut in the middle of its write starts the machine latched, which a change of a key is not worth.
    now.no_key_change &= st.vouch.is_none();
    let facts = st.stop_state.as_ref().is_none_or(|l| !l.same_stop_facts(&now));
    if !facts && st.stop_state.as_ref().is_some_and(|l| (l.next_serial, l.no_key_change) == (now.next_serial, now.no_key_change)) {
        STATE_WRITTEN.store(gen, Ordering::Release);
        return Ok(());
    }
    if st.vouch.is_some() {
        write_vouched(storage, st, now, facts)?;
    } else {
        for _ in 0..if facts { STOP_STATE_COPIES } else { 1 } {
            let seq = st.state_seq.max(STATE_SEQ_SEED.load(Ordering::Relaxed)).wrapping_add(1);
            write_copy(storage, st, (seq & 1) as u8, &now, &[0; 32])?;
        }
        st.stop_state = Some(now);
    }
    STATE_FAILS.store(0, Ordering::Relaxed);
    STATE_WRITTEN.store(gen, Ordering::Release);
    Ok(())
}
