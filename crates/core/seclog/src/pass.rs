// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The sealer's pass over the security ring. Pure, so the kernel `seclog` task and the host tests share one copy.
//! A seal runs on the first pass, every `seal_s`, `urgent_s` after an urgent record, after a loss, and when forced.
//! An off-period seal is urgent and draws on its own daily budget, separate from declarations. `Pass::left` says how much of it each kind
//! of record gets. A high-value record that is not urgent, or whose budget is spent, waits `waiting_s` at most. A TPM takes at most `86400 / min(seal_s, waiting_s) + urgent_per_day + declaration_per_day` seals in a day.

use crate::ack::{Page, CLAIMS};
use crate::chain::Sealer;
use crate::{kind, Draw, Event, Hash, Held, Loss, Seal, CLASSES, FLAG_DIVERGED, PAYLOAD};
use azos_rings::region::record::{Envelope, Read, Ring};

/// TPM indexes a boot seals to.
pub trait Hw {
    /// Increment the counter. Returns the value after, or `None` when the device did not take it.
    fn increment(&mut self) -> Option<u64>;
    /// Extend the anchor with one seal's data. False when the device did not take it.
    fn extend(&mut self, data: &Hash) -> bool;
    /// Anchor value as it stands now. `None` when the read fails.
    fn read(&mut self) -> Option<Hash>;
}

/// Two clocks, and a value of one is never compared with the other's.
pub trait Host {
    /// Runs on through a sleep: the periods, the waits and the day are time that passed for whoever reads the log.
    fn now(&self) -> u64;
    /// [`now`](Host::now) without the time the machine was suspended: only for the sink's silence, since nobody beats in a sleep.
    fn awake_now(&self) -> u64;
    /// Copies, and what the cap held back, both by class, plus the subjects held most often as `(subject, count)`.
    fn tally(&self) -> ([u32; CLASSES], [u32; CLASSES], [(u32, u32); Held::SUBJECTS]);
    /// Publish one record of `kind` on the security ring. Returns its sequence number, or `None`
    /// when the ring had to drop it: a slow producer holds the slot.
    fn publish(&mut self, kind: u16, payload: &[u8]) -> Option<u64>;
    /// A seal was taken. The host prints the console line.
    fn sealed(&mut self, seal: &Seal, hardware: bool);
    fn note(&mut self, n: Note);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    /// Hardware refused a seal on every try. Later seals this boot are advisory.
    Refused,
    /// Hardware did not take this seal. Wait, then retry. Seal nothing in between.
    Retrying,
    /// The anchor read back is not the value the extend produces.
    Diverged,
    /// Between two passes the sink wrote more claims than its page can hold.
    ClaimsLapped,
    /// An urgent seal was due, and today's budget is already spent.
    UrgentBudget,
    /// The ring dropped a seal or a declaration on every try: the log lacks it.
    Unrecorded,
}

/// Publish a record the verifier needs: a log without a seal or a declaration reads as edited.
/// One the ring drops goes out again on the next index, up to `tries` times. The next pass
/// declares each index it could not use.
pub fn land(host: &mut dyn Host, tries: usize, kind: u16, payload: &[u8]) -> Option<u64> {
    let seq = (0..tries).find_map(|_| host.publish(kind, payload));
    if seq.is_none() {
        host.note(Note::Unrecorded);
    }
    seq
}

/// Periods and budgets for one pass (`SEC_LOG_SEAL_S`, `SEC_LOG_SEAL_URGENT_S`, `SEC_LOG_SEAL_WAITING_S`, `SEC_LOG_URGENT_PER_DAY`, plus the declaration budget), and the timebase rate.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub hz: u64,
    pub seal_s: u64,
    pub urgent_s: u64,
    pub waiting_s: u64,
    pub urgent_per_day: u32,
    pub declaration_per_day: u32,
}

/// Failures before later seals go advisory. The wait starts at [`HW_BACKOFF_S`] seconds and doubles each time. A busy or rate-limited TPM answers inside this many tries.
const HW_TRIES: u8 = 5;
const HW_BACKOFF_S: u64 = 1;

/// How many passes a record may sit pending before the sealer calls it lost.
const PENDING_PASSES: u32 = 3;

/// Refusals take one in this many of the day's urgent seals at most, and as many are kept for safety records. Rounded down, so that no
/// budget, however small, leaves less than half to the rest.
const PART: u32 = 4;

struct Candidate {
    state: Sealer,
    counter: u64,
    declaration: bool,
    /// What its seal is charged to. `None`: a seal of the period, or a declaration's.
    draw: Option<Draw>,
}

impl Candidate {
    fn extend(&self, hw: &mut dyn Hw, retry: bool) -> Option<Hash> {
        let data = self.state.data(self.counter);
        let expected = crate::chain::extend(&self.state.anchor(), &data);
        let readback = !cfg!(feature = "canary-extend-readback");
        if retry && readback && hw.read()? == expected {
            return Some(expected);
        }
        if hw.extend(&data) {
            return Some(hw.read().unwrap_or(expected));
        }
        (readback && hw.read() == Some(expected)).then_some(expected)
    }
}

/// Sealer state carried from pass to pass. `LOG` is how many records keep a class, keyed by sequence, so a sink-loss can name them.
pub struct Pass<const LOG: usize> {
    s: Sealer,
    cursor: u64,
    pending: u32,
    folded: [u32; CLASSES],
    declared: [u32; CLASSES],
    held_seen: [u32; CLASSES],
    classes: [u8; LOG],
    loss: Option<(u64, u64)>,
    sink_seen: u64,
    /// Sink claims not yet declared in full, stored as `(first, end)`.
    claims: [(u64, u64); CLAIMS],
    nclaims: usize,
    last_seal: u64,
    /// The oldest urgent record that no seal covers, by [`Draw`].
    urgent_since: [Option<u64>; Draw::ALL.len()],
    /// A high-value record is waiting that no seal covers yet, urgent or not.
    waiting: bool,
    /// Start of the day the urgent budget is counting.
    day: u64,
    /// The day's urgent seals so far, by [`Draw`].
    urgent_used: [u32; Draw::ALL.len()],
    declaration_used: u32,
    sealed: bool,
    /// A declaration is waiting that no seal covers yet.
    uncovered: bool,
    hw_failed: bool,
    /// Failures so far of the hardware operation in progress.
    hw_tries: u8,
    hw_retry_at: u64,
    candidate: Option<Candidate>,
    flags: u8,
    /// Last heartbeat value seen. `beat_at` is when it last changed, in [`Host::awake_now`].
    beat: u64,
    beat_at: u64,
}

impl<const LOG: usize> Pass<LOG> {
    /// Open a boot's pass. `flags` are copied onto each seal (`FLAG_UNDELETABLE`). The periods and the sink's silence count from here, each on its own clock of `host`.
    pub fn new(s: Sealer, flags: u8, host: &dyn Host) -> Self {
        let now = host.now();
        Pass {
            s,
            cursor: 0,
            pending: 0,
            folded: [0; CLASSES],
            declared: [0; CLASSES],
            held_seen: [0; CLASSES],
            classes: [0; LOG],
            loss: None,
            sink_seen: 0,
            claims: [(0, 0); CLAIMS],
            nclaims: 0,
            last_seal: now,
            urgent_since: [None; Draw::ALL.len()],
            waiting: false,
            day: now,
            urgent_used: [0; Draw::ALL.len()],
            declaration_used: 0,
            sealed: false,
            uncovered: false,
            hw_failed: false,
            hw_tries: 0,
            hw_retry_at: 0,
            candidate: None,
            flags,
            beat: 0,
            beat_at: host.awake_now(),
        }
    }

    pub fn sealer(&self) -> &Sealer {
        &self.s
    }

    pub fn sink_alive_at(&self) -> u64 {
        self.beat_at
    }

    /// May `draw` take one more of the day's `budget` of urgent seals? What is kept for safety no other record gets, and those a
    /// program can repeat get half of it: the other half is there when a device misses its deadline.
    fn left(&self, draw: Draw, budget: u32) -> bool {
        let part = budget / PART;
        let used = |d: Draw| self.urgent_used[d as usize];
        let rest = used(Draw::Common) + used(Draw::Refused);
        let total = rest + used(Draw::RepeatedSafety) + used(Draw::Safety);
        total < budget
            && match draw {
                Draw::Common => rest < budget - part,
                Draw::Refused => rest < budget - part && used(draw) < part,
                Draw::RepeatedSafety => used(draw) < part / 2,
                Draw::Safety => true,
            }
    }

    /// Fold, declare, and seal when one is due or `force`d. Returns the seal record's sequence when a seal was taken.
    pub fn run(
        &mut self, ring: &Ring, sink: Option<&Page>, hw: Option<&mut dyn Hw>, host: &mut dyn Host, cfg: &Config, force: bool,
    ) -> Option<u64> {
        let now = host.now();
        let mut declared = self.drain(ring, host, now);
        declared |= self.declare(ring, sink, host, cfg.urgent_s.saturating_mul(cfg.hz));
        if declared {
            // The declaration is in the ring now. Fold it before the seal, so the seal covers it.
            self.drain(ring, host, now);
            self.flush_loss(host);
            self.drain(ring, host, now);
            self.uncovered = true;
        }
        if self.s.unsealed() == 0 {
            return None;
        }
        if now.wrapping_sub(self.day) >= 86_400 * cfg.hz {
            (self.day, self.urgent_used, self.declaration_used) = (now, [0; Draw::ALL.len()], 0);
        }
        let since = now.wrapping_sub(self.last_seal);
        let owed = self.waiting || self.uncovered || self.candidate.is_some();
        let period = !self.sealed || since >= cfg.seal_s * cfg.hz || (owed && since >= cfg.waiting_s * cfg.hz);
        let due = Draw::ALL.map(|d| self.urgent_since[d as usize].is_some_and(|t| now.wrapping_sub(t) >= cfg.urgent_s * cfg.hz));
        // A refusal past its part wants no seal: it waits with the others that are owed one.
        let draw = Draw::ALL.into_iter().find(|&d| due[d as usize] && self.left(d, cfg.urgent_per_day));
        let wanted = self.candidate.is_some() || self.uncovered || draw.is_some() || due[Draw::Common as usize] || due[Draw::Safety as usize];
        if !(force || period || wanted) {
            return None;
        }
        if !force && hw.is_some() && !self.hw_failed && now < self.hw_retry_at {
            return None;
        }
        let mut spent = None;
        if !(force || period) {
            if since < cfg.urgent_s * cfg.hz {
                return None;
            }
            // A retry is charged as its first try was.
            let draw = match &self.candidate {
                // One of the period or of a forced pass, tried again off its period, is charged like what was admitted.
                Some(c) if !c.declaration => Some(c.draw.unwrap_or(Draw::Common)).filter(|&d| self.left(d, cfg.urgent_per_day)),
                Some(_) => None,
                // An urgent record pays for itself where the declarations have nothing left.
                None => draw.filter(|_| !self.uncovered || self.declaration_used >= cfg.declaration_per_day),
            };
            let declaration = self.candidate.as_ref().map_or(self.uncovered && draw.is_none(), |c| c.declaration);
            let used = match draw {
                Some(d) => &mut self.urgent_used[d as usize],
                None if declaration && self.declaration_used < cfg.declaration_per_day => &mut self.declaration_used,
                None => {
                    host.note(Note::UrgentBudget);
                    return None;
                }
            };
            *used += 1;
            spent = Some(draw);
        }
        let seq = self.seal(hw, host, now, cfg.hz, force);
        if seq.is_none() {
            // Nothing was sealed, so this try does not spend the day's budget.
            if let Some(draw) = spent {
                match draw {
                    Some(d) => self.urgent_used[d as usize] -= 1,
                    None => self.declaration_used -= 1,
                }
                if let Some(c) = self.candidate.as_mut() {
                    (c.declaration, c.draw) = (draw.is_none(), draw);
                }
            }
        }
        seq
    }

    /// Read and fold whatever the ring holds now. Returns whether a loss was declared.
    fn drain(&mut self, ring: &Ring, host: &mut dyn Host, now: u64) -> bool {
        let mut declared = false;
        let (mut env, mut p) = (Envelope::default(), [0u8; PAYLOAD]);
        loop {
            match ring.read(&mut self.cursor, &mut env, &mut p) {
                Read::Record => {
                    self.pending = 0;
                    let skipped = self.s.skip_to(env.seq);
                    declared |= self.note_loss(skipped, host);
                    if self.s.fold(&env, &p) {
                        let event = (env.kind == kind::EVENT).then(|| Event::decode(&p)).flatten();
                        let class = event.and_then(|e| e.class.known());
                        self.classes[(env.seq % LOG as u64) as usize] = class.map_or(0, |c| c as u8);
                        if let Some(c) = class {
                            self.folded[c as usize] += 1;
                            self.waiting |= c.high_value();
                            if let Some(e) = event.filter(Event::urgent) {
                                self.urgent_since[e.draw() as usize].get_or_insert(now);
                            }
                        }
                    }
                }
                Read::Pending if self.pending < PENDING_PASSES => {
                    self.pending += 1;
                    break;
                }
                Read::Pending => {
                    self.pending = 0;
                    ring.skip(&mut self.cursor);
                    let skipped = self.s.skip_to(self.cursor);
                    declared |= self.note_loss(skipped, host);
                }
                Read::Lost(_) | Read::Stale => {
                    let skipped = self.s.skip_to(self.cursor);
                    declared |= self.note_loss(skipped, host);
                }
                Read::Empty => break,
            }
        }
        declared
    }

    /// Remember one loss. It merges with the previous loss when the two touch. Otherwise the previous loss is published now.
    fn note_loss(&mut self, l: Option<(u64, u64)>, host: &mut dyn Host) -> bool {
        let Some((first, count)) = l else { return false };
        self.loss = Some(match self.loss {
            Some((f, c)) if f + c == first => (f, c + count),
            Some(prev) => {
                self.publish_loss(prev, host);
                (first, count)
            }
            None => (first, count),
        });
        true
    }

    fn flush_loss(&mut self, host: &mut dyn Host) {
        if let Some(l) = self.loss.take() {
            self.publish_loss(l, host);
        }
    }

    /// Publish the loss. The class counts are what producers copied, minus what a pass has already folded or declared.
    fn publish_loss(&mut self, (first, count): (u64, u64), host: &mut dyn Host) {
        let (copied, _, _) = host.tally();
        let mut by_class = [0u32; CLASSES];
        for c in 0..CLASSES {
            by_class[c] = copied[c].saturating_sub(self.folded[c]).saturating_sub(self.declared[c]);
            self.declared[c] += by_class[c];
        }
        land(host, LOG, kind::LOSS, &Loss { first, count, by_class, sink_alive: false }.encode());
    }

    /// Publish this pass's loss, what the cap held back, and any sink claims. A sink loss records whether the heartbeat moved within `stall`. Returns whether a loss was declared.
    fn declare(&mut self, ring: &Ring, sink: Option<&Page>, host: &mut dyn Host, stall: u64) -> bool {
        let mut declared = self.loss.is_some();
        self.flush_loss(host);
        let (_, held, subjects) = host.tally();
        let mut delta = [0u32; CLASSES];
        for c in 0..CLASSES {
            delta[c] = held[c].wrapping_sub(self.held_seen[c]);
        }
        if delta.iter().any(|&d| d != 0) {
            self.held_seen = held;
            land(host, LOG, kind::HELD, &Held { by_class: delta, subjects }.encode());
        }
        let Some(page) = sink else { return declared };
        let now = host.awake_now();
        let b = page.beat.load(core::sync::atomic::Ordering::Relaxed);
        if b != self.beat {
            (self.beat, self.beat_at) = (b, now);
        }
        let alive = !cfg!(feature = "canary-sink-claim-unmarked") && now.wrapping_sub(self.beat_at) < stall;
        let (oldest, head, next) = (ring.oldest(), ring.head(), self.s.next());
        let mut lapped = false;
        let mut fresh = [(0u64, 0u64); CLAIMS];
        let mut nfresh = 0;
        self.sink_seen = page.read_claims(self.sink_seen, |c| match c {
            Some((first, count)) if nfresh < CLAIMS => {
                fresh[nfresh] = (first, first.saturating_add(count));
                nfresh += 1;
            }
            _ => lapped = true,
        });
        if lapped {
            host.note(Note::ClaimsLapped);
        }
        for &(first, end) in &fresh[..nfresh] {
            // A claim over records that are not written yet is not a loss.
            if first < head && first < end {
                if self.nclaims == CLAIMS {
                    self.claims.copy_within(1.., 0);
                    self.nclaims -= 1;
                    host.note(Note::ClaimsLapped);
                }
                self.claims[self.nclaims] = (first, end.min(head));
                self.nclaims += 1;
            }
        }
        // Declare only the part the ring has dropped and this pass has read. The rest of the claim waits.
        let mut i = 0;
        while i < self.nclaims {
            let (first, end) = self.claims[i];
            let upto = end.min(oldest).min(next);
            if upto > first {
                self.publish_sink_loss(first, upto - first, alive, host);
                declared = true;
            }
            if upto >= end {
                self.claims.copy_within(i + 1..self.nclaims, i);
                self.nclaims -= 1;
            } else {
                self.claims[i].0 = first.max(upto);
                i += 1;
            }
        }
        declared
    }

    fn publish_sink_loss(&mut self, first: u64, count: u64, sink_alive: bool, host: &mut dyn Host) {
        let next = self.s.next();
        let end = first + count;
        // Classes the log still holds. Whatever falls outside that window is unknown and counted at index 0.
        let known_from = first.max(next.saturating_sub(LOG as u64));
        let known_to = end.min(next);
        let mut by_class = [0u32; CLASSES];
        let mut known = 0u64;
        for seq in known_from..known_to.max(known_from) {
            by_class[self.classes[(seq % LOG as u64) as usize] as usize] += 1;
            known += 1;
        }
        by_class[0] = by_class[0].saturating_add((count - known).min(u32::MAX as u64) as u32);
        self.s.sink_lost(first, count, &by_class, sink_alive);
        land(host, LOG, kind::SINK_LOSS, &Loss { first, count, by_class, sink_alive }.encode());
    }

    /// The seal being taken covers every record folded so far.
    fn covered_from_here(&mut self) {
        (self.urgent_since, self.waiting, self.uncovered) = ([None; Draw::ALL.len()], false, false);
    }

    /// Take a seal. Returns the record's sequence, or `None` while a retry is still due: nothing is published, and the failed extend keeps its counter.
    /// After [`HW_TRIES`] failures, or when `force`d, this seal and every later one are advisory.
    fn seal(&mut self, hw: Option<&mut dyn Hw>, host: &mut dyn Host, now: u64, hz: u64, force: bool) -> Option<u64> {
        let hw = hw.filter(|_| !self.hw_failed);
        let present = hw.is_some();
        let retry = self.candidate.is_some();
        let held = hw.and_then(|h| {
            if self.candidate.is_none() {
                let counter = h.increment()?;
                self.candidate = Some(Candidate { state: self.s, counter, declaration: self.uncovered, draw: None });
                self.covered_from_here();
            }
            self.candidate.as_ref()?.extend(h, retry)
        });
        let hardware = held.is_some();
        if present && !hardware {
            self.hw_tries += 1;
            if !force && self.hw_tries < HW_TRIES && !cfg!(feature = "canary-hw-latch") {
                self.hw_retry_at = now.saturating_add(hz.saturating_mul(HW_BACKOFF_S << (self.hw_tries - 1)));
                host.note(Note::Retrying);
                return None;
            }
            self.hw_failed = true;
            host.note(Note::Refused);
        } else if present {
            self.hw_tries = 0;
        }
        let seal = if let Some(mut candidate) = self.candidate.take() {
            let covered = candidate.state.unsealed();
            let seal = candidate.state.seal(hardware, candidate.counter, held, self.flags);
            self.s.commit_candidate(&seal, covered);
            seal
        } else {
            self.covered_from_here();
            self.s.seal(false, 0, None, self.flags)
        };
        if seal.flags & FLAG_DIVERGED != 0 {
            host.note(Note::Diverged);
        }
        let seq = land(host, LOG, kind::SEAL, &seal.encode());
        host.sealed(&seal, hardware);
        (self.last_seal, self.sealed) = (now, true);
        // The seal was taken even when the log lacks it. No sink gets past this sequence, so who
        // waits for one reports that only the console has the seal.
        Some(seq.unwrap_or(u64::MAX))
    }
}
