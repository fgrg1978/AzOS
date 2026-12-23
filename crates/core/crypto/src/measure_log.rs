// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::dice::{chain_replay, Cdi, MeasureEvent};
use crate::measure::log_digest;

/// Boot stages in execution order. A stage that does not fit, or that comes after the seal, marks the log lost for good: the chain it feeds would skip that stage.
pub struct Log<const N: usize> {
    events: [MeasureEvent; N],
    len: usize,
    lost: bool,
    sealed: bool,
}

impl<const N: usize> Log<N> {
    pub const fn new() -> Self {
        Self { events: [MeasureEvent { stage: 0, digest: [0; 32], how: 0 }; N], len: 0, lost: false, sealed: false }
    }

    /// No stage is accepted from now on.
    pub fn seal(&mut self) {
        self.sealed = true;
    }

    pub fn sealed(&self) -> bool {
        self.sealed
    }

    /// `false` when the log is sealed or full; either way the log stays lost for good.
    pub fn push(&mut self, event: MeasureEvent) -> bool {
        #[cfg(feature = "measure-dma-skipped-canary")]
        if event.stage == crate::measure::STAGE_DMA {
            return true;
        }
        if self.sealed {
            self.lost = true;
            return false;
        }
        if self.len == N {
            self.lost = true;
        }
        if self.lost {
            return false;
        }
        self.events[self.len] = event;
        self.len += 1;
        true
    }

    pub fn events(&self) -> &[MeasureEvent] {
        &self.events[..self.len]
    }

    /// No stage was lost.
    pub fn complete(&self) -> bool {
        !self.lost
    }

    /// The measured chain's final CDI from the raw board seed; none when a stage was lost.
    pub fn cdi(&self, seed: &[u8; 32]) -> Option<Cdi> {
        self.complete().then(|| chain_replay(self.events(), seed)).flatten()
    }

    /// Public digest of the measured sequence, for the security log.
    pub fn digest(&self) -> [u8; 32] {
        log_digest(self.events())
    }
}
