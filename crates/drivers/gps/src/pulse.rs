// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A receiver's pulse per second: the edge is the start of the second that the sentence after it names.

/// How far from a second two pulses may be, in parts of one: a counter's drift and an interrupt's delay, not a glitch.
const STEADY_PART: u64 = 1_000;

/// The rising edges of the line. All times are ticks of `hz`.
pub struct Pulse {
    hz: u64,
    last: Option<u64>,
    steady: bool,
}

impl Pulse {
    pub const fn new(hz: u64) -> Self {
        Pulse { hz, last: None, steady: false }
    }

    pub fn edge(&mut self, at: u64, high: bool) {
        if !high {
            return;
        }
        self.steady = self.last.is_some_and(|l| at.saturating_sub(l).abs_diff(self.hz) <= self.hz / STEADY_PART);
        self.last = Some(at);
    }

    /// Edges were lost: the next one starts over.
    pub fn lost(&mut self) {
        *self = Pulse::new(self.hz);
    }

    /// The edge at which it was `utc_ms`, for a sentence that arrived at `now`. `None` unless the pulses are a second apart,
    /// the sentence names a whole second, and it came within nine tenths of one after the edge, so it is this edge's.
    pub fn of(&self, utc_ms: u64, now: u64) -> Option<u64> {
        let at = self.last.filter(|&at| self.steady && now >= at && now - at < self.hz / 10 * 9)?;
        (utc_ms % 1_000 == 0).then_some(at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HZ: u64 = 10_000_000;
    const T: u64 = 1_797_940_800_000;

    fn steady() -> Pulse {
        let mut p = Pulse::new(HZ);
        for at in [HZ, HZ + HZ / 10, 2 * HZ] {
            p.edge(at, at % HZ == 0);
        }
        p
    }

    #[test]
    fn sentence_names_edge_before() {
        let p = steady();
        assert_eq!(p.of(T, 2 * HZ + HZ / 5), Some(2 * HZ));
        assert_eq!(p.of(T + 200, 2 * HZ + HZ / 5), None, "not a whole second");
        assert_eq!(p.of(T, 2 * HZ + HZ / 10 * 9), None, "it may be the next edge's");
        assert_eq!(p.of(T, 2 * HZ - 1), None, "before the edge");
    }

    /// Mutant `pps-any-edge`: two edges are a pulse per second whatever lies between them.
    #[test]
    fn unsteady_line_is_no_clock() {
        let mut p = steady();
        p.edge(2 * HZ + HZ / 2, true);
        assert_eq!(p.of(T, 2 * HZ + HZ / 2 + 1), None, "a glitch");
        p.edge(3 * HZ + HZ / 2, true);
        assert_eq!(p.of(T, 3 * HZ + HZ / 2 + 1), Some(3 * HZ + HZ / 2));
        p.lost();
        assert_eq!(p.of(T, 3 * HZ + HZ / 2 + 1), None, "edges were lost");
        let mut one = Pulse::new(HZ);
        one.edge(HZ, true);
        assert_eq!(one.of(T, HZ + 1), None, "one edge is no rate");
    }
}
