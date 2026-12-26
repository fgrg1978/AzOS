// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Resume only if the last file's security line matches the rendered ring record.
//! On a mismatch (reboot or lap), resume from the oldest held record behind a seam.
//! The verifier sees this reader's lapped or unfinished records as missing.
//! Only logd's losses are declared in the sealed chain.

use azos_audit::{Envelope, Reader, Step, PAYLOAD};
use azos_logstore::batch::{self, Lead};
use azos_logstore::stall::Stall;
use azos_logstore::store::{Anchor, Files, Store, Vol, START_FRESH, STORE_MODULE};
use azos_logstore::wire::{self, Record, LINE_MAX};

/// The auditor uses its own `SECn.TXT` rotation and resumes from a security record.
#[cfg(not(feature = "audref-shares-klog-files-canary"))]
pub const FILES: Files = Files { stem: b"SEC", anchor: Anchor::Security };
#[cfg(feature = "audref-shares-klog-files-canary")]
pub const FILES: Files = Files { stem: b"KLOG", anchor: Anchor::Security };

/// Module name for this reader's own loss reports in the exported log.
pub const MODULE: &str = "audref";

/// Maximum encoded log bytes in one batch.
pub const BATCH: usize = 4096;

/// The caller owns the batch buffer, which is too large for the stack.
pub struct Sink<'b, V: Vol> {
    vol: V,
    store: Store,
    rd: Reader,
    /// Restore this cursor if a write fails.
    committed: u64,
    stall: Stall,
    hz: u64,
    batch: &'b mut [u8; BATCH],
    n: usize,
    lead: Lead,
}

impl<'b, V: Vol> Sink<'b, V> {
    /// Recover up to `limit` bytes per file and resume after a matching tail, or start behind a seam.
    /// `hz` is the ring timebase and `ts` is in that timebase; `true` means the tail matched.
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
        let mut s = Sink { vol, store, committed: rd.cursor(), rd, stall: Stall::new(), hz, batch, n: 0, lead: Lead { len: 0, seam: false } };
        let seq = s.rd.cursor().saturating_sub(1);
        let msg: &[u8] = if resumed { b"start: resumed after the last record" } else { START_FRESH };
        s.line(STORE_MODULE, seq, ts, msg);
        if !resumed {
            let n = s.n;
            s.n += azos_logstore::seam_line(seq, ts, hz, &mut s.batch[n..]);
        }
        s.lead = Lead { len: s.n, seam: !resumed };
        (s, resumed)
    }

    #[cfg(test)]
    pub fn reader(&self) -> &Reader {
        &self.rd
    }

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

    /// Returns false and restores the last written cursor if the volume refuses the batch: its records are written again behind a seam.
    fn flush(&mut self, ts: u64) -> bool {
        if self.n == 0 {
            self.committed = self.rd.cursor();
            return true;
        }
        let seq = self.committed.saturating_sub(1);
        let ok = batch::flush(&mut self.batch[..], &mut self.n, &mut self.lead,
            |bytes| self.store.write(&mut self.vol, bytes, ts, self.hz), |out| azos_logstore::seam_line(seq, ts, self.hz, out));
        if ok {
            self.committed = self.rd.cursor();
        } else {
            self.rd.seek(self.committed);
        }
        ok
    }

    /// Drain the currently held records in as few writes as fit; return false if a write is refused.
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
