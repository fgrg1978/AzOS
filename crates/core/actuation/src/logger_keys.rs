// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The change of a key that says who is trusted, kept before it is made. The medium holds the intent ([`key_change_begin`]) before the first write of the change, and that it is over ([`key_change_end`]) once what the medium holds is known. Every file opens with the intents nobody closed, so a boot reads the newest whole one ([`open_key_changes`]). The stop state says when there are none ([`StopState::no_key_change`]); it stops saying so before the intent is written, and says it again after the end is.

use super::*;
use azos_decision::numbers::KeyAct;

/// A change of one of the two stores: the update key chain, and the first user's SSH key. Each has one writer at a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyChange {
    pub act: KeyAct,
    /// The user, or the number of the chain's record.
    pub subject: u32,
    /// The first eight bytes of a SHA-256 ([`azos_decision::numbers::record_key_change`]).
    pub key: u64,
}

/// One change of each store that was begun and not ended.
pub type OpenKeyChanges = [Option<KeyChange>; 2];

pub(super) const BEGUN: u8 = 0;
const MADE: u8 = 1;
const NOT_MADE: u8 = 2;

static OPEN: SpinLock<OpenKeyChanges> = SpinLock::new([None; 2]);

impl KeyChange {
    fn store(&self) -> usize {
        usize::from(self.act.is_ssh())
    }

    pub(super) fn payload(&self, step: u8) -> [u8; LOG_PAYLOAD_BYTES] {
        let mut p = [0u8; LOG_PAYLOAD_BYTES];
        p[0] = SAFETY_KEY_CHANGE;
        p[1] = self.act.code() as u8 | step << 4;
        p[4..8].copy_from_slice(&self.subject.to_le_bytes());
        p[8..16].copy_from_slice(&self.key.to_le_bytes());
        p
    }

    /// Applies a [`SAFETY_KEY_CHANGE`] record to what is open. The end of a change that another one followed closes nothing.
    pub(super) fn replay(p: &[u8; LOG_PAYLOAD_BYTES], open: &mut OpenKeyChanges) {
        let Some(act) = KeyAct::from_code(p[1] & 0xF) else { return };
        let subject = u32::from_le_bytes([p[4], p[5], p[6], p[7]]);
        let c = KeyChange { act, subject, key: u64::from_le_bytes([p[8], p[9], p[10], p[11], p[12], p[13], p[14], p[15]]) };
        let slot = &mut open[c.store()];
        if p[1] >> 4 == BEGUN {
            *slot = Some(c);
        } else if *slot == Some(c) {
            *slot = None;
        }
    }
}

/// Whether the medium holds the record when this returns. False without a recorder, and for a caller that may not wait.
fn kept(payload: [u8; LOG_PAYLOAD_BYTES]) -> bool {
    let Ok(Some(at)) = push_durable(payload) else { return false };
    // As `commit_effect_record_durable`: a pass that stepped over a number still being written leaves the mark below ours.
    (0..2).any(|_| logger_flush().is_ok() && DURABLE_POS.load(Ordering::Acquire) > at)
}

/// Keeps that `c` is about to be made. False: the medium does not hold it, or the stop state does not send a boot to look.
#[must_use]
pub fn key_change_begin(c: &KeyChange) -> bool {
    // Before the push: a file opened meanwhile starts with it, and the flush writes the stop state first.
    OPEN.lock()[c.store()] = Some(*c);
    kept(c.payload(BEGUN))
}

/// `c` was made, or not, and the medium is known to say so. After the decision record of it: a cut between the two is told by the next boot.
pub fn key_change_end(c: &KeyChange, made: bool) {
    let _ = kept(c.payload(if made { MADE } else { NOT_MADE }));
    let mut open = OPEN.lock();
    if open[c.store()] == Some(*c) {
        open[c.store()] = None;
        // The flusher writes it. Until then a boot reads the log and finds the end there.
        stop_state_changed();
    }
}

/// What was begun and not ended, a boot before this one included ([`logger_seed_key_changes`]).
pub fn key_changes_open() -> OpenKeyChanges {
    *OPEN.lock()
}

/// Call with [`open_key_changes`] before [`logger_init`], whose file opens with them.
pub fn logger_seed_key_changes(open: OpenKeyChanges) {
    *OPEN.lock() = open;
}
