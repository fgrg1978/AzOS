// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `[operator]`: the key that releases the emergency stop, and the change that brought it.

use super::{hex_only, split_kv, uint_only, ParseError};
use crate::minors::Minor;
use crate::types::Topology;
use azos_crypto::key_handover::{Proof, Rotation, SEQUENCE_MAX};

/// The section so far. Each key at most once, and a change is whole or refused: half of one would read as no change at all.
#[derive(Default)]
pub(super) struct OperatorStage {
    pubkey: Option<[u8; 32]>,
    previous: Option<[u8; 32]>,
    sequence: Option<u32>,
    handover: Option<[u8; 64]>,
    accepted: Option<[u8; 64]>,
    lost: bool,
}

fn once<T>(slot: &mut Option<T>, value: Result<T, ParseError>) -> Result<(), ParseError> {
    if slot.is_some() {
        return Err(ParseError::BadValue);
    }
    *slot = Some(value?);
    Ok(())
}

impl OperatorStage {
    pub(super) fn kv(&mut self, line: &[u8]) -> Result<(), ParseError> {
        let (key, after) = split_kv(line)?;
        match key {
            b"pubkey" => once(&mut self.pubkey, hex_only(after)),
            b"previous" => once(&mut self.previous, hex_only(after)),
            b"sequence" => once(&mut self.sequence, uint_only(after, u64::from(SEQUENCE_MAX)).map(|n| n as u32)),
            b"handover" => once(&mut self.handover, hex_only(after)),
            b"accepted" => once(&mut self.accepted, hex_only(after)),
            b"lost" if !self.lost && after == b"true" => {
                self.lost = true;
                Ok(())
            }
            b"lost" => Err(ParseError::BadValue),
            _ => Err(ParseError::UnknownField),
        }
    }

    pub(super) fn commit(self, topology: &mut Topology<'_>, minor: u16) -> Result<(), ParseError> {
        let changes = self.previous.is_some() || self.sequence.is_some() || self.handover.is_some() || self.accepted.is_some() || self.lost;
        if changes && !Minor::OperatorRotation.read_by(minor) {
            return Err(ParseError::UnknownField);
        }
        let Some(key) = self.pubkey else {
            return if changes { Err(ParseError::MissingField) } else { Ok(()) };
        };
        topology.set_operator_pubkey(key);
        topology.set_operator_rotation(None);
        if !changes {
            return Ok(());
        }
        let (Some(previous), Some(sequence), Some(accepted)) = (self.previous, self.sequence, self.accepted) else {
            return Err(ParseError::MissingField);
        };
        let proof = match (self.handover, self.lost) {
            (Some(sig), false) => Proof::Handover(sig),
            (None, true) => Proof::Lost,
            (None, false) => return Err(ParseError::MissingField),
            (Some(_), true) => return Err(ParseError::BadValue),
        };
        if previous == key || previous == [0; 32] || key == [0; 32] || sequence == 0 {
            return Err(ParseError::BadValue);
        }
        topology.set_operator_rotation(Some(Rotation { previous, sequence, proof, accepted }));
        Ok(())
    }
}
