// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel sequence numbers restart each boot, so file order is the `file N` head, not those numbers.
//! Resume matches the newest anchor line to the ring. A mismatch, or a [`START_FRESH`] seam, reads every ring from its oldest record.
//! Across a seam the numbers belong to another boot and would skip records of this one.

use crate::wire::{self, Lines, LINE_MAX};

/// Module of the store's own lines (a file head, a seam), whoever writes the files.
pub const STORE_MODULE: &str = "logd";

/// Source whose last line says where a sink resumes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Anchor {
    KernelLog,
    Security,
}

#[derive(Clone, Copy, Debug)]
pub struct Files {
    pub stem: &'static [u8],
    pub anchor: Anchor,
}

impl Files {
    /// `KLOGn.TXT`, resumed by the kernel log.
    pub const KLOG: Files = Files { stem: b"KLOG", anchor: Anchor::KernelLog };

    /// NUL-terminated `<stem><hex digit>.TXT`, and its length.
    pub fn name(&self, slot: u8) -> ([u8; wire::FILE_NAME_BYTES], usize) {
        let mut n = [0u8; wire::FILE_NAME_BYTES];
        let k = self.stem.len().min(wire::FILE_NAME_BYTES - 6);
        n[..k].copy_from_slice(&self.stem[..k]);
        n[k] = b"0123456789ABCDEF"[(slot & 15) as usize];
        n[k + 1..k + 5].copy_from_slice(b".TXT");
        (n, k + 6)
    }
}

/// Written when a run read every ring from its oldest record.
pub const START_FRESH: &[u8] = b"start: from the oldest record in the ring";

pub trait Vol {
    /// Stream NUL-terminated `name` to `f`. `Ok(false)` when there is no such file, `Err` when it could not be read to its end.
    fn read_file(&mut self, name: &[u8], f: &mut dyn FnMut(&[u8])) -> Result<bool, ()>;
    /// Append `data` to NUL-terminated `name`, emptying it when `truncate`. True means durable (`fsync`).
    fn append(&mut self, name: &[u8], truncate: bool, data: &[u8]) -> bool;
}

pub struct Tail {
    /// Last anchor-source line (not the store's own, not another source's), without its newline, and its sequence number.
    rec: Option<(u64, [u8; LINE_MAX], usize)>,
    pub last_decision: Option<u64>,
    pub last_telemetry: Option<u64>,
    pub last_security: Option<u64>,
}

impl Tail {
    const EMPTY: Tail = Tail { rec: None, last_decision: None, last_telemetry: None, last_security: None };

    pub fn matches(&self, seq: u64, ring_line: &[u8]) -> bool {
        match &self.rec {
            Some((s, line, n)) => *s == seq && &line[..*n] == ring_line,
            None => false,
        }
    }
    pub fn rec_seq(&self) -> Option<u64> {
        self.rec.as_ref().map(|r| r.0)
    }
}

struct Scan {
    size: u64,
    serial: Option<u64>,
    tail: Option<Tail>,
    /// A [`START_FRESH`] line was seen. `tail` is what follows the last one.
    seam: bool,
    /// The file ends inside a line: power went during a write.
    cut: bool,
}

impl Scan {
    const EMPTY: Scan = Scan { size: 0, serial: None, tail: None, seam: false, cut: false };
}

/// `Ok(false)` when `slot` has no file. Fills `s` in place so the line buffer stays on the caller's stack.
fn scan<V: Vol>(vol: &mut V, files: &Files, slot: u8, s: &mut Scan) -> Result<bool, ()> {
    let mut lines = Lines::new();
    *s = Scan::EMPTY;
    let mut first = true;
    let (name, len) = files.name(slot);
    let ok = vol.read_file(&name[..len], &mut |chunk: &[u8]| {
        s.size += chunk.len() as u64;
        s.cut = chunk.last().map_or(s.cut, |&b| b != b'\n');
        lines.feed(chunk, &mut |text: &[u8]| {
            let Some(l) = wire::parse(text) else { return };
            if first {
                first = false;
                s.serial = wire::head_serial(&l);
            }
            // The files do not hold the record of a cut line, so the reader does not resume after it.
            if l.module.starts_with(b"@") && text.ends_with(&wire::CUT_LINE[..1]) {
                return;
            }
            let tail = s.tail.get_or_insert(Tail::EMPTY);
            // Canary: a start line is no seam.
            #[cfg(feature = "canary-logd-resume-across-seam")]
            let fresh = false;
            #[cfg(not(feature = "canary-logd-resume-across-seam"))]
            let fresh = l.module == wire::LOGD_MODULE && l.msg == START_FRESH;
            if fresh {
                s.seam = true;
                tail.rec = None;
                tail.last_decision = None;
                tail.last_telemetry = None;
                tail.last_security = None;
            } else if l.module == wire::DECISION_MODULE {
                tail.last_decision = Some(l.seq);
            } else if l.module == wire::TELEMETRY_MODULE {
                tail.last_telemetry = Some(l.seq);
            } else if l.module == wire::SECURITY_MODULE {
                tail.last_security = Some(l.seq);
            }
            let anchor = match files.anchor {
                Anchor::KernelLog => ![wire::LOGD_MODULE, wire::DECISION_MODULE, wire::TELEMETRY_MODULE, wire::SECURITY_MODULE].contains(&l.module),
                Anchor::Security => l.module == wire::SECURITY_MODULE,
            };
            if !fresh && anchor {
                let mut b = [0u8; LINE_MAX];
                b[..text.len()].copy_from_slice(text);
                tail.rec = Some((l.seq, b, text.len()));
            }
        });
    });
    ok
}

pub struct Store {
    files: Files,
    slot: u8,
    /// 0 before any file exists.
    serial: u64,
    size: u64,
    /// The open file may end inside a line.
    cut: bool,
    keep: u8,
    limit: u64,
    /// Slots whose file could not be read at recovery. It may be the newest, so this run never empties one.
    held: u16,
}

impl Store {
    /// Newest of `files` (highest serial) and what it ends with. No file starts at slot 0.
    #[inline(never)]
    pub fn recover<V: Vol>(vol: &mut V, files: &Files, keep: u8, limit: u64) -> (Store, Option<Tail>) {
        let keep = keep.clamp(1, wire::FILE_SLOTS_MAX as u8);
        let (mut s, mut p) = (Scan::EMPTY, Scan::EMPTY);
        let mut best: Option<(u8, u64)> = None;
        let mut held = 0u16;
        for slot in 0..keep {
            match scan(vol, files, slot, &mut p) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(()) => {
                    // Canary: a file that cannot be read is no file.
                    held |= u16::from(!cfg!(feature = "canary-logd-unread-slot-emptied")) << slot;
                    continue;
                }
            }
            let Some(serial) = p.serial else { continue };
            if best.map_or(true, |b| serial > b.1) {
                best = Some((slot, serial));
                core::mem::swap(&mut s, &mut p);
            }
        }
        let Some((slot, serial)) = best else {
            return (Store { files: *files, slot: 0, serial: 0, size: 0, cut: false, keep, limit, held }, None);
        };
        // A source with no line in the newest file (rotated a moment ago, or rare) is filled from older files, newest first.
        // The ring's oldest record would write those lines twice.
        let tail = s.tail.get_or_insert(Tail::EMPTY);
        let mut crossed = s.seam;
        // Canary: look no further back than the file before the newest.
        #[cfg(feature = "canary-logd-resume-one-file")]
        let reach = 2;
        #[cfg(not(feature = "canary-logd-resume-one-file"))]
        let reach = u64::from(keep);
        for back in 1..reach {
            if crossed {
                break;
            }
            if tail.rec.is_some() && tail.last_decision.is_some() && tail.last_telemetry.is_some() && tail.last_security.is_some() {
                break;
            }
            let Some(want) = serial.checked_sub(back).filter(|&w| w > 0) else { break };
            // Serial n was written to slot (n - 1) % keep: the files rotate in order.
            if scan(vol, files, ((want - 1) % u64::from(keep)) as u8, &mut p) != Ok(true) || p.serial != Some(want) {
                break;
            }
            crossed = p.seam;
            let Some(p) = &mut p.tail else { break };
            if tail.rec.is_none() {
                tail.rec = p.rec.take();
            }
            tail.last_decision = tail.last_decision.or(p.last_decision);
            tail.last_telemetry = tail.last_telemetry.or(p.last_telemetry);
            tail.last_security = tail.last_security.or(p.last_security);
        }
        let any = tail.rec.is_some() || tail.last_decision.is_some() || tail.last_telemetry.is_some() || tail.last_security.is_some();
        (Store { files: *files, slot, serial, size: s.size, cut: s.cut, keep, limit, held }, if any { s.tail } else { None })
    }

    /// Append `batch`. Opens the next file when it would not fit, with the opening line at timebase tick `ts` (in `hz`).
    /// False when the volume refused, or no slot is free of a file that could not be read. The state then says what is on it.
    pub fn write<V: Vol>(&mut self, vol: &mut V, batch: &[u8], ts: u64, hz: u64) -> bool {
        if self.serial == 0 || (self.size > 0 && self.size + batch.len() as u64 > self.limit) {
            let mut slot = if self.serial == 0 { 0 } else { (self.slot + 1) % self.keep };
            let mut serial = self.serial + 1;
            // A slot passed over takes its serial with it: a file's serial says its slot.
            while self.held & 1 << slot != 0 {
                if serial > self.serial + u64::from(self.keep) {
                    return false;
                }
                slot = (slot + 1) % self.keep;
                serial += 1;
            }
            let mut msg = [0u8; 24];
            let n = wire::file_head(serial, &mut msg);
            let rec = wire::Record::make(0, ts, wire::LEVEL_INFO, 0, 0, STORE_MODULE, &msg[..n]);
            let mut head = [0u8; LINE_MAX];
            let h = wire::line(&rec, hz, &mut head);
            let (name, len) = self.files.name(slot);
            if !vol.append(&name[..len], true, &head[..h]) {
                return false;
            }
            (self.slot, self.serial, self.size, self.cut) = (slot, serial, h as u64, false);
        }
        if batch.is_empty() {
            return true;
        }
        let (name, len) = self.files.name(self.slot);
        if self.cut {
            if !vol.append(&name[..len], false, wire::CUT_LINE) {
                return false;
            }
            self.size += wire::CUT_LINE.len() as u64;
        }
        self.cut = !vol.append(&name[..len], false, batch);
        if self.cut {
            return false;
        }
        self.size += batch.len() as u64;
        true
    }
}
