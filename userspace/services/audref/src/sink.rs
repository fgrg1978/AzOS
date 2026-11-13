// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the reference auditor does with the security ring: every record, in
//! order, appended to its own ring of files ([`FILES`]) in the line `logd`
//! writes, one append a period. Pure: the volume is a trait and the clock an
//! argument, so the host tests (`tests/host/audit-tests`) run this file as it
//! ships, and check what they write with the forensic verifier.
//!
//! **Where it resumes.** After a restart the newest file's last security line
//! is compared with the same record rendered from the ring
//! (`azos_logstore::store::Tail::matches`): equal, the reader resumes after
//! it; anything else (a new boot, a ring that lapped it) starts at the ring's
//! oldest record behind a seam, as `logd` does.
//!
//! **Its own losses.** When the producers lap the reader, or it gives up on a
//! record a producer never finished, it writes a line saying which records
//! (`lapped from N count M`, `unfinished record N given up`) under its own
//! module. That is its word, not the kernel's: the chain declares the losses
//! of `logd` alone, and the verifier reports the records this reader lost as
//! missing.

use azos_audit::{Envelope, Reader, Step, PAYLOAD};
use azos_logstore::stall::Stall;
use azos_logstore::store::{Anchor, Files, Store, Vol, START_FRESH, STORE_MODULE};
use azos_logstore::wire::{self, Record, LINE_MAX};

/// The auditor's files: `SECn.TXT`, resumed by the security records.
#[cfg(not(feature = "audref-shares-klog-files-canary"))]
pub const FILES: Files = Files { stem: b"SEC", anchor: Anchor::Security };
#[cfg(feature = "audref-shares-klog-files-canary")]
pub const FILES: Files = Files { stem: b"KLOG", anchor: Anchor::Security };

/// The module of the auditor's own lines (its losses).
pub const MODULE: &str = "audref";

/// Bytes of one batch: the lines a period's write carries at most.
pub const BATCH: usize = 4096;

/// The auditor's state: the files, the reader, and how far the files hold.
/// The batch is the caller's (`.bss` in the image: a period's lines are no
/// business of the stack).
pub struct Sink<'b, V: Vol> {
    vol: V,
    store: Store,
    rd: Reader,
    /// The reader's cursor as of the last write the files hold: a write the
    /// volume refused puts the reader back to it.
    committed: u64,
    stall: Stall,
    hz: u64,
    batch: &'b mut [u8; BATCH],
    n: usize,
}

impl<'b, V: Vol> Sink<'b, V> {
    /// Recover the files on `vol` (`keep` of at most `limit` bytes), and
    /// resume `rd` after their last record when the ring still is the stream
    /// it came from (true), or start it at the ring's oldest record behind a
    /// seam, writing into `batch`. `hz` is the ring's timebase, `ts` now in
    /// it.
    #[inline(never)]
    pub fn open(mut vol: V, mut rd: Reader, batch: &'b mut [u8; BATCH], hz: u64, keep: u8, limit: u64, ts: u64) -> (Sink<'b, V>, bool) {
        let (store, tail) = Store::recover(&mut vol, &FILES, keep, limit);
        let ring = *rd.ring();
        let mut resumed = false;
        if let Some(t) = &tail {
            if let Some(seq) = t.rec_seq() {
                let (mut c, mut env, mut p) = (seq, Envelope::default(), [0u8; PAYLOAD]);
                if ring.read(&mut c, &mut env, &mut p) == azos_audit::Read::Record {
                    let mut line = [0u8; LINE_MAX];
                    let n = azos_logstore::security_line(&env, &p[..(env.len as usize).min(PAYLOAD)], hz, &mut line);
                    // Canary: a restart always reads the ring afresh.
                    if t.matches(seq, &line[..n - 1]) && !cfg!(feature = "audref-resume-fresh-canary") {
                        rd.seek((seq + 1).min(ring.head()));
                        resumed = true;
                    }
                }
            }
        }
        if !resumed {
            rd.seek(ring.oldest());
        }
        let mut s = Sink { vol, store, committed: rd.cursor(), rd, stall: Stall::new(), hz, batch, n: 0 };
        let seq = s.rd.cursor().saturating_sub(1);
        let msg: &[u8] = if resumed { b"start: resumed after the last record" } else { START_FRESH };
        s.line(STORE_MODULE, seq, ts, msg);
        if !resumed {
            let n = s.n;
            s.n += azos_logstore::seam_line(seq, ts, hz, &mut s.batch[n..]);
        }
        (s, resumed)
    }

    /// The reader (the host tests').
    #[cfg(test)]
    pub fn reader(&self) -> &Reader {
        &self.rd
    }

    /// The volume (the host tests').
    #[cfg(test)]
    pub fn vol(&mut self) -> &mut V {
        &mut self.vol
    }

    fn line(&mut self, module: &str, seq: u64, ts: u64, msg: &[u8]) {
        let level = if module == MODULE { wire::LEVEL_WARN } else { wire::LEVEL_INFO };
        let r = Record::make(seq, ts, level, 0, 0, module, msg);
        let n = self.n;
        self.n += wire::line(&r, self.hz, &mut self.batch[n..]);
    }

    /// A line of the auditor's own: `what` and, after each, a number.
    fn note(&mut self, ts: u64, parts: &[(&[u8], u64)]) {
        let mut m = [0u8; 96];
        let mut k = 0;
        for (what, v) in parts {
            put(&mut m, &mut k, what);
            put_dec(&mut m, &mut k, *v);
        }
        let seq = self.rd.cursor().saturating_sub(1);
        self.line(MODULE, seq, ts, &m[..k]);
    }

    /// Write the batch, at `ts`. False (and the reader back at the last
    /// write) when the volume refused.
    fn flush(&mut self, ts: u64) -> bool {
        if self.n == 0 {
            self.committed = self.rd.cursor();
            return true;
        }
        let ok = self.store.write(&mut self.vol, &self.batch[..self.n], ts, self.hz);
        self.n = 0;
        if ok {
            self.committed = self.rd.cursor();
        } else {
            self.rd.seek(self.committed);
        }
        ok
    }

    /// One period at `ts`: every record the ring has, in as few writes as fit.
    /// False when the volume refused a write.
    pub fn drain(&mut self, ts: u64) -> bool {
        let (mut env, mut p) = (Envelope::default(), [0u8; PAYLOAD]);
        loop {
            if self.n + LINE_MAX > BATCH && !self.flush(ts) {
                return false;
            }
            match self.rd.next(&mut env, &mut p) {
                Step::Record => {
                    self.stall.clear();
                    let n = self.n;
                    self.n += azos_logstore::security_line(&env, &p[..(env.len as usize).min(PAYLOAD)], self.hz, &mut self.batch[n..]);
                }
                Step::Lapped { from, count } => self.note(ts, &[(b"lapped from ", from), (b" count ", count)]),
                Step::Stale => self.note(ts, &[(b"stale record dropped before ", self.rd.cursor())]),
                Step::Pending => {
                    let ring = *self.rd.ring();
                    let c = self.rd.cursor();
                    if self.stall.give_up(0, c, ring.head().saturating_sub(c), ring.entries(), false) {
                        self.rd.skip();
                        self.note(ts, &[(b"unfinished record ", c), (b" given up, count ", 1)]);
                        continue;
                    }
                    break;
                }
                Step::Empty => break,
            }
        }
        self.flush(ts)
    }
}

fn put(out: &mut [u8], n: &mut usize, b: &[u8]) {
    let k = b.len().min(out.len() - *n);
    out[*n..*n + k].copy_from_slice(&b[..k]);
    *n += k;
}

fn put_dec(out: &mut [u8], n: &mut usize, mut v: u64) {
    let mut d = [0u8; 20];
    let mut i = d.len();
    loop {
        i -= 1;
        d[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    put(out, n, &d[i..]);
}
