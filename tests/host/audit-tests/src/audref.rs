// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `audref-shares-klog-files-canary`: `the_auditors_files_verify_whole_against_the_tpm` red.
//! `audref-resume-fresh-canary`: `a_restart_writes_no_record_twice_and_skips_none` red.
//! `canary-no-overrun`: the lapped auditor's test red.

use crate::sink::{Sink, MODULE};
use azos_audit::Reader;
use azos_logstore::store::Vol;
use azos_logstore::wire;
use azos_rings::region::record::{Head, Layout, Region, RingSpec, Writer, ENV_BYTES};
use azos_seclog::chain::Sealer;
use azos_seclog::pass::{Config, Host, Hw, Note, Pass};
use azos_seclog::verify::{By, Finding};
use azos_seclog::{kind, Backend, Class, Event, Hash, Held, Seal, CLASSES, PAYLOAD};
use seclog_verify::{verify, Options, Verdict};
use std::collections::BTreeMap;

const HZ: u64 = 1000;
const LOG: usize = 64;
const CFG: Config = Config { hz: HZ, seal_s: 60, urgent_s: 5, waiting_s: 300, urgent_per_day: 3, declaration_per_day: 2 };
const KEEP: u8 = 4;
const LIMIT: u64 = 64 * 1024;

#[derive(Default)]
struct Mem {
    files: BTreeMap<Vec<u8>, Vec<u8>>,
    refuse: bool,
    /// Appends taken before the refusals start.
    takes: usize,
    /// Bytes of a refused append that stay in the file all the same.
    keeps: usize,
    /// The last refused append stayed whole.
    whole: bool,
}

fn key(name: &[u8]) -> Vec<u8> {
    name.split(|&b| b == 0).next().unwrap_or(&[]).to_vec()
}

impl Vol for &mut Mem {
    fn read_file(&mut self, name: &[u8], f: &mut dyn FnMut(&[u8])) -> Result<bool, ()> {
        match self.files.get(&key(name)) {
            Some(b) => {
                for c in b.chunks(100) {
                    f(c);
                }
                Ok(true)
            }
            None => Ok(false),
        }
    }

    fn append(&mut self, name: &[u8], truncate: bool, data: &[u8]) -> bool {
        let refused = self.refuse && self.takes == 0;
        self.takes = self.takes.saturating_sub(1);
        self.whole = self.keeps >= data.len();
        let data = if refused { &data[..self.keeps.min(data.len())] } else { data };
        if refused && data.is_empty() {
            return false;
        }
        let f = self.files.entry(key(name)).or_default();
        if truncate {
            f.clear();
        }
        f.extend_from_slice(data);
        !refused
    }
}

impl Mem {
    fn of(&self, stem: &str) -> Vec<Vec<u8>> {
        self.files.iter().filter(|(n, _)| n.starts_with(stem.as_bytes())).map(|(_, b)| b.clone()).collect()
    }

    /// Security-line sequence numbers, files ordered by their first serial.
    fn security_seqs(&self) -> Vec<u64> {
        let mut files: Vec<(u64, &Vec<u8>)> = self
            .files
            .iter()
            .filter(|(n, _)| n.starts_with(b"SEC"))
            .map(|(_, b)| {
                let first = b.split(|&c| c == b'\n').next().unwrap();
                (wire::head_serial(&wire::parse(first).unwrap()).unwrap(), b)
            })
            .collect();
        files.sort();
        let mut v = Vec::new();
        for (_, b) in files {
            for line in b.split(|&c| c == b'\n') {
                if let Some(l) = wire::parse(line) {
                    if l.module == wire::SECURITY_MODULE {
                        v.push(l.seq);
                    }
                }
            }
        }
        v
    }

    fn lines_of(&self, module: &str) -> Vec<String> {
        let mut v = Vec::new();
        for b in self.files.values() {
            for line in b.split(|&c| c == b'\n') {
                if let Some(l) = wire::parse(line) {
                    if l.module == module.as_bytes() {
                        v.push(String::from_utf8_lossy(l.msg).into_owned());
                    }
                }
            }
        }
        v
    }
}

struct Ring {
    _mem: Vec<u64>,
    region: Region,
    w: Writer,
}

impl Ring {
    fn new(entries: u32) -> Ring {
        let specs = [RingSpec { source: azos_audit::SOURCE_SECURITY, format: azos_seclog::VERSION, slot_bytes: (ENV_BYTES + PAYLOAD) as u32, entries }];
        let l = Layout::flat(&specs);
        let mut mem = vec![0u64; l.bytes().div_ceil(8) + 8];
        let base = (mem.as_mut_ptr() as usize).next_multiple_of(64) as *mut u8;
        // SAFETY: zeroed, 64-aligned, long enough, the test's own.
        let region = unsafe {
            l.format(base, HZ);
            Region::open(base, l.bytes()).unwrap()
        };
        // SAFETY: the test is the ring's one producer.
        let w = unsafe { region.writer(0).unwrap() };
        Ring { _mem: mem, region, w }
    }
}

/// Extend index and counter, kept across boots.
struct Tpm {
    anchor: Hash,
    counter: u64,
}

impl Hw for Tpm {
    fn increment(&mut self) -> Option<u64> {
        self.counter += 1;
        Some(self.counter)
    }
    fn extend(&mut self, data: &Hash) -> bool {
        self.anchor = azos_seclog::chain::extend(&self.anchor, data);
        true
    }
    fn read(&mut self) -> Option<Hash> {
        Some(self.anchor)
    }
}

struct Boot {
    ring: Ring,
    now: u64,
    copied: [u32; CLASSES],
    pass: Option<Pass<LOG>>,
}

struct Kernel<'a>(&'a Ring, u64, [u32; CLASSES]);

impl Host for Kernel<'_> {
    fn now(&self) -> u64 {
        self.1
    }
    fn awake_now(&self) -> u64 {
        self.1
    }
    fn tally(&self) -> ([u32; CLASSES], [u32; CLASSES], [(u32, u32); Held::SUBJECTS]) {
        (self.2, [0; CLASSES], [(0, 0); Held::SUBJECTS])
    }
    fn publish(&mut self, k: u16, p: &[u8]) -> Option<u64> {
        Some(publish(self.0, self.1, k, p))
    }
    fn sealed(&mut self, _: &Seal, _: bool) {}
    fn note(&mut self, _: Note) {}
}

fn publish(r: &Ring, ts: u64, k: u16, p: &[u8]) -> u64 {
    let h = Head { ts, clock: 0, kind: k, len: p.len() as u16, cpu: 0, flags: 0 };
    r.w.publish(&h, |x| x.bytes(0, p))
}

impl Boot {
    fn new(entries: u32, tpm: &Tpm, nonce: u64) -> Boot {
        let ring = Ring::new(entries);
        let a = azos_seclog::Anchor {
            backend: Backend::TpmNv,
            flags: azos_seclog::FLAG_HARDWARE,
            reason: azos_seclog::Reason::Hardware,
            nonce,
            counter: tpm.counter,
            value: tpm.anchor,
        };
        publish(&ring, 0, kind::ANCHOR, &a.encode());
        let pass = Some(Pass::new(Sealer::new(Backend::TpmNv, tpm.anchor, nonce), 0, &Kernel(&ring, 0, [0; CLASSES])));
        Boot { ring, now: 0, copied: [0; CLASSES], pass }
    }

    fn events(&mut self, n: u32) {
        for i in 0..n {
            self.copied[Class::ImageLoad as usize] += 1;
            let e = Event::of(0, 10 + i, 1, 0, Class::ImageLoad, [0; 3]);
            publish(&self.ring, self.now, kind::EVENT, &e.encode());
        }
    }

    fn pass(&mut self, tpm: &mut Tpm, secs: u64) {
        self.now += secs * HZ;
        let ring = self.ring.region.ring(0).unwrap();
        let mut p = self.pass.take().unwrap();
        let mut k = Kernel(&self.ring, self.now, self.copied);
        p.run(&ring, None, Some(tpm as &mut dyn Hw), &mut k, &CFG, false);
        self.pass = Some(p);
    }

    fn reader(&self) -> Reader {
        Reader::open(&self.ring.region).unwrap()
    }
}

/// Leaked for the process: the image keeps this buffer in `.bss`.
fn lines() -> &'static mut [u8; crate::sink::BATCH] {
    Box::leak(Box::new([0; crate::sink::BATCH]))
}

fn anchored(tpm: &Tpm) -> Options {
    Options { tpm_anchor: Some(tpm.anchor), tpm_counter: Some(tpm.counter), ..Options::default() }
}

#[test]
fn the_auditors_files_verify_whole_against_the_tpm() {
    let mut tpm = Tpm { anchor: [0; 32], counter: 0 };
    let mut b = Boot::new(64, &tpm, 5);
    b.events(5);
    b.pass(&mut tpm, 1);
    let mut mem = Mem::default();
    {
        let (mut s, resumed) = Sink::open(&mut mem, b.reader(), lines(), HZ, KEEP, LIMIT, b.now);
        assert!(!resumed, "nothing to resume on an empty volume");
        assert!(s.drain(b.now));
        b.events(3);
        b.pass(&mut tpm, 61);
        assert!(s.drain(b.now));
        assert_eq!(s.reader().cursor(), b.ring.region.ring(0).unwrap().head(), "it read every record");
    }
    assert!(mem.of("KLOG").is_empty(), "nothing in logd's files");
    let head = b.ring.region.ring(0).unwrap().head();
    assert_eq!(mem.security_seqs(), (0..head).collect::<Vec<_>>(), "every record once, in order");
    let r = verify(&mem.of("SEC"), &anchored(&tpm));
    assert_eq!(r.verdict, Verdict::Intact, "{}", seclog_verify::render(&r));
    assert!(r.summary.seals >= 2);
}

#[test]
fn a_restart_writes_no_record_twice_and_skips_none() {
    let mut tpm = Tpm { anchor: [0; 32], counter: 0 };
    let mut b = Boot::new(64, &tpm, 5);
    b.events(4);
    b.pass(&mut tpm, 1);
    let mut mem = Mem::default();
    {
        let (mut s, _) = Sink::open(&mut mem, b.reader(), lines(), HZ, KEEP, LIMIT, b.now);
        assert!(s.drain(b.now));
    }
    b.events(4);
    b.pass(&mut tpm, 61);
    {
        let (mut s, resumed) = Sink::open(&mut mem, b.reader(), lines(), HZ, KEEP, LIMIT, b.now);
        assert!(resumed, "the ring still holds the files' last record");
        assert!(s.drain(b.now));
    }
    let head = b.ring.region.ring(0).unwrap().head();
    assert_eq!(mem.security_seqs(), (0..head).collect::<Vec<_>>(), "every record once");
    let r = verify(&mem.of("SEC"), &anchored(&tpm));
    assert_eq!(r.verdict, Verdict::Intact, "{}", seclog_verify::render(&r));
}

#[test]
fn a_new_boot_is_read_from_its_first_record_behind_a_seam() {
    let mut tpm = Tpm { anchor: [0; 32], counter: 0 };
    let mut mem = Mem::default();
    let mut b = Boot::new(64, &tpm, 5);
    b.events(6);
    b.pass(&mut tpm, 1);
    {
        let (mut s, _) = Sink::open(&mut mem, b.reader(), lines(), HZ, KEEP, LIMIT, b.now);
        assert!(s.drain(b.now));
    }
    let mut c = Boot::new(64, &tpm, 6);
    c.events(2);
    c.pass(&mut tpm, 1);
    {
        let (mut s, resumed) = Sink::open(&mut mem, c.reader(), lines(), HZ, KEEP, LIMIT, c.now);
        assert!(!resumed, "another boot's ring");
        assert!(s.drain(c.now));
    }
    let r = verify(&mem.of("SEC"), &anchored(&tpm));
    assert_eq!((r.verdict, r.summary.boots), (Verdict::Intact, 2), "{}", seclog_verify::render(&r));
}

#[test]
fn a_lapped_auditor_says_which_records_and_the_verifier_reports_them_missing() {
    let mut tpm = Tpm { anchor: [0; 32], counter: 0 };
    let mut b = Boot::new(32, &tpm, 5);
    let mut mem = Mem::default();
    let (mut s, _) = Sink::open(&mut mem, b.reader(), lines(), HZ, KEEP, LIMIT, b.now);
    assert!(s.drain(b.now));
    // The sealer keeps up; the auditor does not read for 48 records.
    for _ in 0..6 {
        b.events(8);
        b.pass(&mut tpm, 61);
    }
    assert!(s.drain(b.now));
    drop(s);
    let ring = b.ring.region.ring(0).unwrap();
    let (oldest, from) = (ring.oldest(), 1);
    let lapped = mem.lines_of(MODULE);
    assert_eq!(lapped, vec![format!("lapped from {from} count {}", oldest - from)]);
    let seqs = mem.security_seqs();
    assert_eq!(seqs, [0].into_iter().chain(oldest..ring.head()).collect::<Vec<_>>(), "the anchor, then from the oldest left");
    let r = verify(&mem.of("SEC"), &anchored(&tpm));
    let gap = r.findings.iter().find_map(|f| match *f {
        Finding::Gap { first, count, by, .. } => Some((first, count, by)),
        _ => None,
    });
    assert_eq!(gap, Some((from, oldest - from, By::Nobody)), "{}", seclog_verify::render(&r));
    assert_eq!(r.verdict, Verdict::Evidence);
}

#[test]
fn a_refused_write_is_written_again_and_once() {
    let mut tpm = Tpm { anchor: [0; 32], counter: 0 };
    let mut b = Boot::new(64, &tpm, 5);
    b.events(3);
    b.pass(&mut tpm, 1);
    let mut mem = Mem::default();
    {
        let (mut s, _) = Sink::open(&mut mem, b.reader(), lines(), HZ, KEEP, LIMIT, b.now);
        s.vol().refuse = true;
        assert!(!s.drain(b.now));
        assert_eq!(s.reader().cursor(), 0, "back where the files are");
        s.vol().refuse = false;
        assert!(s.drain(b.now));
    }
    let head = b.ring.region.ring(0).unwrap().head();
    assert_eq!(mem.security_seqs(), (0..head).collect::<Vec<_>>());
}

/// A volume can answer no to a write and keep all of it, or a part that ends anywhere. The records are written again behind a seam,
/// and the files read as one honest log: the first batch of a boot, and a later one.
/// **Mutants** `logstore-repeat-without-seam`, `logstore-cut-line-open`: red.
#[test]
fn repeated_write_has_its_seam() {
    for later in [false, true] {
        for keeps in 0.. {
            let mut tpm = Tpm { anchor: [0; 32], counter: 0 };
            let mut b = Boot::new(64, &tpm, 5);
            let mut mem = Mem::default();
            let (mut s, _) = Sink::open(&mut mem, b.reader(), lines(), HZ, KEEP, LIMIT, b.now);
            if later {
                assert!(s.drain(b.now));
            }
            b.events(3);
            b.pass(&mut tpm, 1);
            // A first write opens the file too, and that append is taken.
            (s.vol().refuse, s.vol().takes, s.vol().keeps) = (true, usize::from(!later), keeps);
            assert!(!s.drain(b.now));
            let whole = s.vol().whole;
            s.vol().refuse = false;
            b.events(1);
            b.pass(&mut tpm, 61);
            assert!(s.drain(b.now));
            drop(s);
            let r = verify(&mem.of("SEC"), &anchored(&tpm));
            assert_ne!(r.verdict, Verdict::Evidence, "later {later}, {keeps} bytes kept: {}", seclog_verify::render(&r));
            assert_eq!((r.summary.boots, r.summary.seals), (1, 2), "later {later}, {keeps} bytes kept");
            if whole {
                break;
            }
        }
    }
}
