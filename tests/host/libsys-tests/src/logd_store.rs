// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `logd`'s file ring (`userspace/lib/logstore/src/store.rs`) over a scripted volume.

use crate::store::{self, Files, Store, Tail, Vol};
use crate::wire::{self, Record, LINE_MAX};
use std::collections::HashMap;

#[derive(Default)]
struct Mem {
    files: HashMap<Vec<u8>, Vec<u8>>,
    /// Refuse every append while set.
    down: bool,
    appends: usize,
    /// Files that are there and cannot be read.
    unread: Vec<Vec<u8>>,
}

impl Vol for Mem {
    fn read_file(&mut self, name: &[u8], f: &mut dyn FnMut(&[u8])) -> Result<bool, ()> {
        if self.unread.iter().any(|n| n == name) {
            return Err(());
        }
        let Some(data) = self.files.get(name) else { return Ok(false) };
        // Chunks that do not align with lines, as the real volume's chunks do.
        for c in data.chunks(7) {
            f(c);
        }
        Ok(true)
    }
    fn append(&mut self, name: &[u8], truncate: bool, data: &[u8]) -> bool {
        if self.down {
            return false;
        }
        self.appends += 1;
        let f = self.files.entry(name.to_vec()).or_default();
        if truncate {
            f.clear();
        }
        f.extend_from_slice(data);
        true
    }
}

fn rec_line(seq: u64, msg: &str) -> Vec<u8> {
    let r = Record::make(seq, seq * 10, wire::LEVEL_INFO, 0, 0, "kernel", msg.as_bytes());
    let mut b = [0u8; LINE_MAX];
    let n = wire::line(&r, 1_000_000, &mut b);
    b[..n].to_vec()
}

fn batch(from: u64, to: u64) -> Vec<u8> {
    (from..to).flat_map(|s| rec_line(s, &format!("line {s}"))).collect()
}

fn name(slot: u8) -> Vec<u8> {
    wire::file_name(slot).to_vec()
}

#[test]
fn an_empty_volume_starts_a_first_file_with_its_serial() {
    let mut v = Mem::default();
    let (mut s, tail) = Store::recover(&mut v, &Files::KLOG, 4, 1024);
    assert!(tail.is_none());
    assert!(s.write(&mut v, &batch(0, 3), 5, 1_000_000));
    let f = &v.files[&name(0)];
    let first = f.split(|&b| b == b'\n').next().unwrap();
    let l = wire::parse(first).unwrap();
    assert_eq!(wire::head_serial(&l), Some(1), "the file opens with `file 1`");
    assert_eq!(f.iter().filter(|&&b| b == b'\n').count(), 4, "head and three records");
    // Canary: skip the head line in `write` and `recover` finds no serial.
}

#[test]
fn a_full_file_rotates_and_the_ring_stays_within_its_bound() {
    let mut v = Mem::default();
    let (mut s, _) = Store::recover(&mut v, &Files::KLOG, 3, 400);
    for i in 0..40u64 {
        assert!(s.write(&mut v, &batch(i * 2, i * 2 + 2), i, 1_000_000));
    }
    assert!(v.files.len() <= 3, "never more files than LOGD_FILES_KEEP: {}", v.files.len());
    let biggest = v.files.values().map(|f| f.len()).max().unwrap();
    // A batch is not split, so a file may pass the limit by at most one batch.
    assert!(biggest <= 400 + batch(0, 2).len(), "a file holds {biggest} bytes");
    let all: Vec<u8> = v.files.values().flatten().copied().collect();
    let text = String::from_utf8_lossy(&all);
    assert!(text.contains("line 79"));
    assert!(!text.contains("line 0\n"));
    // Canary: rotate on `>=` against `keep + 1` slots and the file count assertion goes red.
}

#[test]
fn recover_picks_the_highest_serial_not_the_highest_slot_or_sequence() {
    let mut v = Mem::default();
    let (mut s, _) = Store::recover(&mut v, &Files::KLOG, 3, 300);
    // Enough writes to wrap a ring of three files.
    for i in 0..30u64 {
        assert!(s.write(&mut v, &batch(1000 + i, 1001 + i), i, 1_000_000));
    }
    let newest_slot = (0..3u8)
        .max_by_key(|&slot| {
            let f = &v.files[&name(slot)];
            let first = f.split(|&b| b == b'\n').next().unwrap();
            wire::head_serial(&wire::parse(first).unwrap()).unwrap()
        })
        .unwrap();
    // A new boot restarts sequence numbers at 0. The next writes land in the newest file.
    let (mut s2, tail) = Store::recover(&mut v, &Files::KLOG, 3, 300);
    assert!(s2.write(&mut v, &batch(0, 1), 0, 1_000_000));
    let tail = tail.expect("the newest file has records");
    assert_eq!(tail.rec_seq(), Some(1029), "the newest file's last record");
    let f = &v.files[&name(newest_slot)];
    assert!(String::from_utf8_lossy(f).ends_with("line 0\n"), "the new boot's line was appended to the newest file");
    // Canary: choose the slot with the greatest sequence number in `recover` and this goes red when sequence numbers restart.
}

/// A file that cannot be read at start may be the newest: it is never emptied for a new one.
/// Canary `canary-logd-unread-slot-emptied`: the first write or a rotation empties it.
#[test]
fn unread_log_is_never_emptied() {
    for bad in 0..3u8 {
        let mut v = Mem::default();
        let (mut s, _) = Store::recover(&mut v, &Files::KLOG, 3, 300);
        for i in 0..30u64 {
            assert!(s.write(&mut v, &batch(1000 + i, 1001 + i), i, 1_000_000));
        }
        let old = v.files[&name(bad)].clone();
        v.unread = vec![name(bad)];
        let (mut s, _) = Store::recover(&mut v, &Files::KLOG, 3, 300);
        for i in 0..30u64 {
            assert!(s.write(&mut v, &batch(i, i + 1), i, 1_000_000), "slot {bad} unread, write {i}");
        }
        assert!(v.files[&name(bad)] == old, "slot {bad} was written over");
        // The rest is a ring as before: the next start finds the newest record.
        let (_, tail) = Store::recover(&mut v, &Files::KLOG, 3, 300);
        assert_eq!(tail.and_then(|t| t.rec_seq()), Some(29), "slot {bad} unread");
    }
    // None can be read: nothing is written.
    let mut v = Mem::default();
    v.unread = (0..3).map(name).collect();
    let (mut s, tail) = Store::recover(&mut v, &Files::KLOG, 3, 300);
    assert!(tail.is_none() && !s.write(&mut v, &batch(0, 1), 0, 1_000_000));
    assert_eq!(v.appends, 0);
}

#[test]
fn the_resume_test_is_byte_for_byte() {
    let mut v = Mem::default();
    let (mut s, _) = Store::recover(&mut v, &Files::KLOG, 4, 4096);
    let mut b = batch(10, 13);
    let r = Record::make(12, 99, wire::LEVEL_INFO, 0, 0, "logd", b"start: resumed");
    let mut nb = [0u8; LINE_MAX];
    let n = wire::line(&r, 1_000_000, &mut nb);
    b.extend_from_slice(&nb[..n]);
    assert!(s.write(&mut v, &b, 0, 1_000_000));
    let (_, tail) = Store::recover(&mut v, &Files::KLOG, 4, 4096);
    let tail: Tail = tail.unwrap();
    assert_eq!(tail.rec_seq(), Some(12), "the sink's own lines are not kernel records");
    let same = rec_line(12, "line 12");
    assert!(tail.matches(12, &same[..same.len() - 1]));
    let other = rec_line(12, "line 12 but another boot");
    assert!(!tail.matches(12, &other[..other.len() - 1]), "same sequence, other content: another stream");
    assert!(!tail.matches(11, &same[..same.len() - 1]));
    // Canary: compare only the sequence number and the second assertion goes red.
}

#[test]
fn the_other_sources_resume_by_their_own_last_line() {
    let mut v = Mem::default();
    let (mut s, _) = Store::recover(&mut v, &Files::KLOG, 4, 4096);
    let mut b = batch(10, 12);
    for (seq, module) in
        [(5u64, wire::DECISION_MODULE), (40, wire::TELEMETRY_MODULE), (6, wire::DECISION_MODULE), (3, wire::SECURITY_MODULE)]
    {
        let r = Record::make(seq, 99, wire::LEVEL_INFO, 0, 0, core::str::from_utf8(module).unwrap(), b"rule=3");
        let mut nb = [0u8; LINE_MAX];
        let n = wire::line(&r, 1_000_000, &mut nb);
        b.extend_from_slice(&nb[..n]);
    }
    assert!(s.write(&mut v, &b, 0, 1_000_000));
    let (_, tail) = Store::recover(&mut v, &Files::KLOG, 4, 4096);
    let tail: Tail = tail.unwrap();
    assert_eq!(tail.rec_seq(), Some(11), "a decision or telemetry line is not a kernel log record");
    assert_eq!((tail.last_decision, tail.last_telemetry, tail.last_security), (Some(6), Some(40), Some(3)));
}

/// The search back does not stop at the three other sources, so a restart never writes a security record twice. The verifier would take the second for a reorder.
#[test]
fn a_security_line_in_an_older_file_is_found() {
    let mut v = Mem::default();
    let (mut s, _) = Store::recover(&mut v, &Files::KLOG, 4, 600);
    let one = |seq: u64, module: &[u8]| {
        let r = Record::make(seq, 99, wire::LEVEL_INFO, 0, 0, core::str::from_utf8(module).unwrap(), b"x");
        let mut nb = [0u8; LINE_MAX];
        let n = wire::line(&r, 1_000_000, &mut nb);
        nb[..n].to_vec()
    };
    assert!(s.write(&mut v, &one(9, wire::SECURITY_MODULE), 0, 1_000_000));
    let mut b = batch(10, 12);
    b.extend_from_slice(&one(5, wire::DECISION_MODULE));
    b.extend_from_slice(&one(40, wire::TELEMETRY_MODULE));
    let pad = vec![b'x'; 600];
    assert!(s.write(&mut v, &pad, 0, 1_000_000), "the padding rotates to a new file");
    assert!(s.write(&mut v, &b, 0, 1_000_000));
    let (_, tail) = Store::recover(&mut v, &Files::KLOG, 4, 600);
    assert_eq!(tail.unwrap().last_security, Some(9));
}

#[test]
fn a_refused_write_changes_nothing() {
    let mut v = Mem::default();
    let (mut s, _) = Store::recover(&mut v, &Files::KLOG, 2, 200);
    assert!(s.write(&mut v, &batch(0, 2), 0, 1_000_000));
    v.down = true;
    assert!(!s.write(&mut v, &batch(2, 4), 0, 1_000_000), "a refusal is reported");
    assert!(!s.write(&mut v, &batch(2, 40), 0, 1_000_000), "also one that would rotate");
    v.down = false;
    assert!(s.write(&mut v, &batch(2, 4), 0, 1_000_000));
    let all: Vec<u8> = v.files.values().flatten().copied().collect();
    let text = String::from_utf8_lossy(&all);
    assert_eq!(text.matches("line 2\n").count(), 1, "the refused batch left nothing behind");
    // Canary: update `size` before the append in `write` and a later rotation happens early, or the count here is two.
}

#[test]
fn a_batch_bigger_than_a_file_is_still_written() {
    let mut v = Mem::default();
    let (mut s, _) = Store::recover(&mut v, &Files::KLOG, 2, 100);
    assert!(s.write(&mut v, &batch(0, 20), 0, 1_000_000));
    assert!(s.write(&mut v, &batch(20, 40), 0, 1_000_000));
    let all: Vec<u8> = v.files.values().flatten().copied().collect();
    assert!(String::from_utf8_lossy(&all).contains("line 39"));
}

#[test]
fn files_that_are_not_ours_are_ignored() {
    let mut v = Mem::default();
    v.files.insert(name(0), b"garbage\nmore garbage\n".to_vec());
    v.files.insert(name(1), Vec::new());
    let (mut s, tail) = Store::recover(&mut v, &Files::KLOG, 4, 1024);
    assert!(tail.is_none());
    assert!(s.write(&mut v, &batch(0, 1), 0, 1_000_000));
    assert!(String::from_utf8_lossy(&v.files[&name(0)]).starts_with("0 0 0 I logd file 1"), "slot 0 is rewritten");
}

fn decision_line(seq: u64) -> Vec<u8> {
    let r = Record::make(seq, 5, wire::LEVEL_INFO, 0, 0, core::str::from_utf8(wire::DECISION_MODULE).unwrap(), b"rule=4");
    let mut b = [0u8; LINE_MAX];
    let n = wire::line(&r, 1_000_000, &mut b);
    b[..n].to_vec()
}

/// After a rotation the newest file may hold no decision line. Resume from the file before it, not the ring's oldest record.
/// **Canary.** Drop the look at the previous file in `recover` and `last_decision` is `None`.
#[test]
fn a_source_missing_from_the_newest_file_resumes_by_the_one_before() {
    let mut v = Mem::default();
    // Files of 100 bytes, so the second batch does not fit the first file.
    let (mut s, _) = Store::recover(&mut v, &Files::KLOG, 4, 100);
    let mut b = batch(10, 11);
    b.extend_from_slice(&decision_line(41));
    assert!(s.write(&mut v, &b, 0, 1_000_000));
    assert!(s.write(&mut v, &batch(11, 13), 0, 1_000_000));
    assert!(v.files.contains_key(&name(1)), "rotated into the second file");
    let (_, tail) = Store::recover(&mut v, &Files::KLOG, 4, 100);
    let tail: Tail = tail.unwrap();
    assert_eq!(tail.rec_seq(), Some(12), "the kernel log by the newest file");
    assert_eq!(tail.last_decision, Some(41), "the decisions by the file before it");
}

/// A rare source resumes from the last file that has its line, however many rotations ago.
/// **Canary** `canary-logd-resume-one-file`: look no further back than the file before the newest.
#[test]
fn a_rare_source_resumes_by_the_last_file_that_has_a_line_of_it() {
    let mut v = Mem::default();
    let (mut s, _) = Store::recover(&mut v, &Files::KLOG, 4, 100);
    let mut b = batch(10, 11);
    b.extend_from_slice(&decision_line(41));
    assert!(s.write(&mut v, &b, 0, 1_000_000));
    let mut i = 11;
    while !v.files.contains_key(&name(2)) {
        assert!(s.write(&mut v, &batch(i, i + 2), 0, 1_000_000));
        i += 2;
    }
    assert!(!v.files.contains_key(&name(3)), "two rotations since the decision, none that rewrites its file");
    let (_, tail) = Store::recover(&mut v, &Files::KLOG, 4, 100);
    assert_eq!(tail.unwrap().last_decision, Some(41));
}

/// A new boot's start line ends the walk. The previous boot's decisions are another stream. **Canary**
/// `canary-logd-resume-across-seam`: the walk crosses the seam.
#[test]
fn the_walk_back_stops_at_the_first_file_of_the_boot() {
    let mut v = Mem::default();
    let (mut s, _) = Store::recover(&mut v, &Files::KLOG, 4, 100);
    let mut b = batch(10, 11);
    b.extend_from_slice(&decision_line(41));
    assert!(s.write(&mut v, &b, 0, 1_000_000));
    // The next boot starts from the oldest record, so its start line is in the next file.
    let seam = Record::make(0, 9, wire::LEVEL_INFO, 0, 0, "logd", store::START_FRESH);
    let mut l = [0u8; LINE_MAX];
    let n = wire::line(&seam, 1_000_000, &mut l);
    let mut b = l[..n].to_vec();
    b.extend_from_slice(&batch(0, 2));
    assert!(s.write(&mut v, &b, 0, 1_000_000));
    assert!(s.write(&mut v, &batch(2, 4), 0, 1_000_000));
    let (_, tail) = Store::recover(&mut v, &Files::KLOG, 4, 100);
    let tail = tail.unwrap();
    assert_eq!(tail.last_decision, None, "boot A's decision 41 is not boot B's");
    assert_eq!(tail.rec_seq(), Some(3));
}

#[path = "../../../../userspace/lib/logstore/src/batch.rs"]
mod batch_flush;
use batch_flush::Lead;

#[test]
fn seam_leads_replay_after_failure() {
    let mut v = Mem { down: true, ..Mem::default() };
    let (mut store, _) = Store::recover(&mut v, &Files::KLOG, 4, 4096);
    let seam = b"0 0 0 I logd v1 seam\n";
    let record = rec_line(5, "replayed");
    let mut buf = seam.to_vec();
    let mut lead = Lead { len: buf.len(), seam: true };
    buf.extend_from_slice(&record);
    let mut used = buf.len();
    assert!(!batch_flush::flush(&mut buf, &mut used, &mut lead, |b| store.write(&mut v, b, 0, 1), |_| panic!("one seam is enough")));
    buf.truncate(used);
    buf.extend_from_slice(&record);
    used = buf.len();
    v.down = false;
    assert!(batch_flush::flush(&mut buf, &mut used, &mut lead, |b| store.write(&mut v, b, 0, 1), |_| panic!("nothing is repeated")));
    assert!(v.files[&name(0)].ends_with(&[seam.as_slice(), &record].concat()));
    assert_eq!((used, lead.len, lead.seam), (0, 0, false));
}

/// A cut line is closed before anything is written after it, and its record counts as not written: a resume starts at it.
/// **Mutant** `logstore-cut-record-resumed`: red.
#[test]
fn cut_line_is_closed_and_not_resumed() {
    let line = |seq: u64| {
        let r = Record::make(seq, 99, wire::LEVEL_INFO, 0, 0, core::str::from_utf8(wire::SECURITY_MODULE).unwrap(), b"v1 0011");
        let mut b = [0u8; LINE_MAX];
        let n = wire::line(&r, 1_000_000, &mut b);
        b[..n].to_vec()
    };
    let mut v = Mem::default();
    let (mut s, _) = Store::recover(&mut v, &Files::KLOG, 4, 4096);
    assert!(s.write(&mut v, &[line(4), line(5)].concat(), 0, 1_000_000));
    let f = v.files.get_mut(&name(0)).unwrap();
    f.truncate(f.len() - 3);
    let (mut s, _) = Store::recover(&mut v, &Files::KLOG, 4, 4096);
    assert!(s.write(&mut v, &batch(0, 1), 0, 1_000_000));
    assert!(v.files[&name(0)].ends_with(&[b"00~\n".as_slice(), &batch(0, 1)].concat()));
    let (_, tail) = Store::recover(&mut v, &Files::KLOG, 4, 4096);
    assert_eq!(tail.unwrap().last_security, Some(4));
}
