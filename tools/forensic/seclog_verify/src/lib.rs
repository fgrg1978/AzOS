// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! File serials must be consecutive; rotation can remove files only from the start.
//! A wholly rewritten export cannot be refuted without an external anchor or witness.
//! A witness line without a matching seal can also come from another console writer.
//! A crash can leave a TPM seal whose record is absent from the export.
#![forbid(unsafe_code)]
#![deny(clippy::allow_attributes_without_reason)]

use azos_seclog::text::{self, Parsed};
use azos_seclog::verify::{By, Finding, Live, Summary, Verifier};
use azos_seclog::receipt::{self, Receipt};
use azos_seclog::{kind, Event, Hash, Seal};
use std::fmt::Write as _;
use std::collections::{BTreeMap, BTreeSet};
use azos_seclog::verify::Coverage;

pub mod measure;

#[allow(dead_code, reason = "The verifier reads records through a subset of the shared wire module")]
#[path = "../../../../crates/drivers/console/src/klog/wire.rs"]
pub mod wire;

/// What a reader off the device brings.
#[derive(Default, Clone)]
pub struct Options {
    /// Current TPM extend index value (`tpm2_nvread 0x01500003`).
    pub tpm_anchor: Option<Hash>,
    /// Current TPM counter index value (`tpm2_nvread 0x01500004`).
    pub tpm_counter: Option<u64>,
    /// Each seal the console showed.
    pub witness: Vec<Witnessed>,
}

/// A console seal's boot nonce, number, head and anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Witnessed {
    pub nonce: u64,
    pub count: u32,
    pub head: Hash,
    pub anchor: Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Intact,
    /// Accounted-for gaps include rotation, declared loss and an unsealed tail; advisory seals also qualify.
    Incomplete,
    Evidence,
}

impl Verdict {
    pub fn exit_code(self) -> i32 {
        match self {
            Verdict::Intact => 0,
            Verdict::Incomplete => 1,
            Verdict::Evidence => 2,
        }
    }
}

pub struct Report {
    pub findings: Vec<Finding>,
    /// What only the off-device checks found.
    pub external: Vec<String>,
    /// What they found that an honest device also shows.
    pub notes: Vec<String>,
    pub summary: Summary,
    pub verdict: Verdict,
    pub anchored: bool,
    /// The security events the export holds, in order: what a receipt is checked against.
    pub events: Vec<Event>,
    sealed_events: Vec<Event>,
}

pub fn hex32(s: &str) -> Option<Hash> {
    let mut h = [0u8; 32];
    hex32_into(s, &mut h).then_some(h)
}

/// Decode 64 hex digits straight into `out`; `out` is zeroed when they do not parse.
pub fn hex32_into(s: &str, out: &mut Hash) -> bool {
    let s = s.trim();
    let ok = s.len() == 64
        && out.iter_mut().enumerate().all(|(i, b)| match s.get(2 * i..2 * i + 2).and_then(|d| u8::from_str_radix(d, 16).ok()) {
            Some(v) => {
                *b = v;
                true
            }
            None => false,
        });
    if !ok {
        azos_crypto::ct::secure_zero(out);
    }
    ok
}

/// Decode the seed in a file's raw bytes into `out`, with no copy on the stack. The read buffer is wiped whether or not the bytes parse.
pub fn take_seed(raw: &mut [u8], out: &mut Hash) -> bool {
    let ok = core::str::from_utf8(raw).is_ok_and(|s| hex32_into(s, out));
    if !ok {
        azos_crypto::ct::secure_zero(out);
    }
    azos_crypto::ct::secure_zero(raw);
    ok
}

fn hex(h: &Hash) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse console lines beginning `seclog: seal <n> through <seq> counter <c> nonce <hex> head <hex> anchor <hex> <backend>`.
pub fn parse_witness(capture: &str) -> Vec<Witnessed> {
    capture
        .lines()
        .filter_map(|l| {
            let t: Vec<&str> = l.trim_start_matches('\r').strip_prefix("seclog: seal ")?.split_whitespace().collect();
            (t.len() >= 11 && t[1] == "through" && t[3] == "counter" && t[5] == "nonce" && t[7] == "head" && t[9] == "anchor")
                .then_some(())?;
            Some(Witnessed {
                nonce: u64::from_str_radix(t[6], 16).ok()?,
                count: t[0].parse().ok()?,
                head: hex32(t[8])?,
                anchor: hex32(t[10])?,
            })
        })
        .collect()
}

/// The file's serial (its opening line), for the order.
fn serial(file: &[u8]) -> Option<u64> {
    let first = file.split(|&b| b == b'\n').next()?;
    wire::head_serial(&wire::parse(first)?)
}

fn logd_notice(line: &wire::Line<'_>) -> bool {
    wire::head_serial(line).is_some()
        || matches!(line.msg, b"start: from the oldest record in the ring" | b"start: resumed after the last record")
        || logd_count_notice(line.msg)
}

fn logd_count_notice(msg: &[u8]) -> bool {
    let msg = [b"klog: ".as_slice(), b"decision: ", b"telemetry: ", b"security: "]
        .iter().find_map(|prefix| msg.strip_prefix(*prefix)).unwrap_or(msg);
    [
        b"records lost: ".as_slice(), b"records dropped (stale sequence): ",
        b"records held back by LOGD_DECISIONS_PER_SEC: ", b"records held back by LOGD_TELEMETRY_PER_SEC: ",
        b"records held back for want of LOGD_TELEMETRY_KEYS: ",
    ].iter().any(|prefix| msg.strip_prefix(*prefix).is_some_and(|n| !n.is_empty() && n.iter().all(u8::is_ascii_digit)))
}

/// Check the files of an export, given their contents, in any order.
pub fn verify(files: &[Vec<u8>], opts: &Options) -> Report {
    verify_files(files.iter().enumerate().map(|(i, f)| (format!("export file {}", i + 1), f.as_slice())), opts)
}

/// As [`verify`], with the source name for diagnostics.
pub fn verify_files<'a>(files: impl Iterator<Item = (String, &'a [u8])>, opts: &Options) -> Report {
    let mut order: Vec<_> = files.collect();
    order.sort_by_key(|(_, f)| serial(f).unwrap_or(0));
    let mut external = Vec::new();
    let serials: Vec<u64> = order.iter().filter_map(|(_, f)| serial(f)).collect();
    for w in serials.windows(2) {
        if w[1] == w[0] {
            external.push(format!("files: duplicate serial {}", w[0]));
        } else if w[1] - w[0] > 1 {
            external.push(format!("files: serial {} to {} are missing between two files the export has", w[0] + 1, w[1] - 1));
        }
    }
    let mut v = Verifier::new();
    let mut findings = Vec::new();
    let mut seals: Vec<(u32, Seal)> = Vec::new();
    let mut copies: BTreeMap<Witnessed, usize> = BTreeMap::new();
    let mut unsupported: Vec<azos_seclog::FormatError> = Vec::new();
    let mut events: Vec<Event> = Vec::new();
    let mut notes = Vec::new();
    let mut pending = BTreeMap::new();
    let mut sealed_events = Vec::new();
    for (name, f) in order {
        for (index, line) in f.split_inclusive(|&b| b == b'\n').enumerate() {
            if line == wire::CUT_LINE {
                continue;
            }
            let damaged = || format!("{name}, line {} is malformed", index + 1);
            // A line with no end was cut by a crash: what is left of a record is not the record.
            let Some(l) = wire::parse(line).filter(|_| line.ends_with(b"\n")) else {
                notes.push(damaged());
                continue;
            };
            let security = l.module == wire::SECURITY_MODULE;
            if !security && l.module != wire::LOGD_MODULE {
                continue;
            }
            match text::parse(l.msg) {
                Some(Parsed::Seam) => v.seam(),
                Some(Parsed::Unsupported(e)) => {
                    if !unsupported.contains(&e) {
                        unsupported.push(e);
                    }
                }
                Some(Parsed::Record { env, payload }) if security => {
                    if let Some(s) = (env.kind == kind::SEAL).then(|| Seal::decode(&payload[..env.len as usize])).flatten() {
                        *copies.entry(shown(&s)).or_default() += 1;
                    }
                    if env.kind == kind::EVENT {
                        events.extend(Event::decode(&payload[..env.len as usize]));
                    }
                    v.record_with_coverage(&env, &payload, &mut |x| findings.push(x), &mut |record| match record {
                        Coverage::Seal { boot, seal } => seals.push((boot, seal)),
                        Coverage::Event { boot, seq, event } => { pending.insert((boot, seq), event); }
                        Coverage::Excluded { boot, first, end } => {
                            pending.retain(|&(b, seq), _| b == boot && !(first..end).contains(&seq));
                        }
                        Coverage::Verified { boot, first, through } => {
                            let later = pending.split_off(&(boot, through));
                            sealed_events.extend(pending.range((boot, first)..).map(|(_, e)| *e));
                            pending = later;
                        }
                    });
                }
                _ if !security && logd_notice(&l) => {}
                _ => notes.push(damaged()),
            }
        }
    }
    let summary = v.finish(&mut |x| findings.push(x));
    let opts = if cfg!(feature = "canary-no-external-check") { &Options::default() } else { opts };
    if opts.tpm_counter.is_some() && opts.tpm_anchor.is_none() {
        notes.push("tpm: a counter requires an anchor".into());
    }
    for e in &unsupported {
        notes.push(format!("{e}: unsupported version, those records were not checked"));
    }
    if let Some(live) = opts.tpm_anchor {
        match v.live(&live, opts.tpm_counter) {
            Live::Whole => {}
            Live::Refused => notes.push("tpm: the index holds a seal the export says it refused: it took it, and its answer was lost".to_string()),
            Live::CrashSeal { through } => notes.push(format!(
                "tpm: the index holds a seal whose record a crash lost, over the records before {through}"
            )),
            Live::Differs => external.push(format!(
                "tpm: the index holds {}{} and the export ends at {}{}: seals are missing from the export, or it was rewritten",
                hex(&live),
                opts.tpm_counter.map_or(String::new(), |c| format!(" (counter {c})")),
                summary.last_anchor.as_ref().map_or("no anchor".into(), hex),
                summary.last_counter.map_or(String::new(), |c| format!(" (counter {c})")),
            )),
        }
    }
    for (_, seal) in &seals {
        copies.entry(shown(seal)).and_modify(|n| *n = n.saturating_sub(1));
    }
    let witnessed = pair_witness(&opts.witness, &seals, copies, &mut external, &mut notes);
    let mut anchored = opts.tpm_anchor.is_some() || !witnessed.is_empty();
    if opts.tpm_anchor.is_some() || !opts.witness.is_empty() {
        let mut tails: BTreeMap<u32, (u64, u32, u32)> = BTreeMap::new();
        for (boot, s) in &seals {
            let t = tails.entry(*boot).or_insert((s.nonce, 0, 0));
            t.1 = t.1.max(s.count);
            if opts.tpm_anchor.is_some() && s.hardware() {
                t.2 = t.2.max(s.count);
            }
        }
        for (boot, (nonce, last, by_tpm)) in tails {
            let count = witnessed.get(&boot).copied().unwrap_or(0).max(by_tpm);
            if last > count {
                notes.push(format!("seals after {count} of boot {nonce:016x} are not externally anchored"));
                anchored = false;
            }
        }
    }
    let verdict = if summary.evidence > 0 || !external.is_empty() {
        Verdict::Evidence
    } else if !findings.is_empty() || !notes.is_empty() || !anchored {
        Verdict::Incomplete
    } else {
        Verdict::Intact
    };
    Report { findings, external, notes, summary, verdict, anchored, events, sealed_events }
}

impl Report {
    /// The events a verified seal covers, in order: the ones that count as evidence.
    pub fn sealed(&self) -> &[Event] {
        &self.sealed_events
    }
}

fn shown(s: &Seal) -> Witnessed {
    Witnessed { nonce: s.nonce, count: s.count, head: s.head, anchor: s.anchor }
}

/// Pair each console boot (a run of lines with one nonce and rising counts) with one export boot, in capture order:
/// two boots that printed the same seals need two boots in the export. `rereads` counts the seal copies a `logd`
/// re-read left that the verifier placed in no boot. Returns the highest witnessed count per export boot.
fn pair_witness(
    witness: &[Witnessed],
    seals: &[(u32, Seal)],
    mut rereads: BTreeMap<Witnessed, usize>,
    external: &mut Vec<String>,
    notes: &mut Vec<String>,
) -> BTreeMap<u32, u32> {
    let mut boots_of: BTreeMap<Witnessed, BTreeSet<u32>> = BTreeMap::new();
    for (boot, s) in seals {
        boots_of.entry(shown(s)).or_default().insert(*boot);
    }
    let mut claimed = BTreeSet::new();
    let mut witnessed = BTreeMap::new();
    for run in witness.chunk_by(|a, b| a.nonce == b.nonce && a.count < b.count) {
        let mut score: BTreeMap<u32, usize> = BTreeMap::new();
        for w in run {
            for &b in boots_of.get(w).into_iter().flatten().filter(|b| !claimed.contains(*b)) {
                *score.entry(b).or_default() += 1;
            }
        }
        let boot = score.iter().max_by(|x, y| x.1.cmp(y.1).then(y.0.cmp(x.0))).map(|(&b, _)| b);
        claimed.extend(boot);
        for w in run {
            match boot.filter(|b| boots_of.get(w).is_some_and(|in_boots| in_boots.contains(b))) {
                Some(b) => {
                    let count = witnessed.entry(b).or_insert(0);
                    *count = w.count.max(*count);
                }
                None if rereads.get(w).is_some_and(|&n| n > 0) => {
                    rereads.entry(*w).and_modify(|n| *n -= 1);
                    notes.push(format!("witness: seal {} of boot {:016x} is in the export only as a logd re-read; a repeated boot looks the same", w.count, w.nonce));
                }
                None => external.push(format!(
                    "witness: the console's seal {} of boot {:016x} (head {} anchor {}) is not in the export",
                    w.count,
                    w.nonce,
                    hex(&w.head),
                    hex(&w.anchor)
                )),
            }
        }
    }
    witnessed
}

/// Recorder header and record sizes match the actuation logger's format; payload starts at byte 12.
/// A decisions host test pins this layout.
pub const RECORDER_HEADER: usize = 16;
pub const RECORDER_RECORD: usize = 32;
const RECORDER_PAYLOAD: usize = 12;

/// Emit complete receipts in head order. Parts join the latest matching head missing that part
/// so interleaved records and IDs reused after reboot do not mix receipts.
pub fn recorder_receipts(file: &[u8]) -> Vec<Receipt> {
    let mut groups: Vec<(receipt::Key, u8, Vec<&[u8]>)> = Vec::new();
    for r in file.get(RECORDER_HEADER..).unwrap_or_default().chunks_exact(RECORDER_RECORD) {
        let p = &r[RECORDER_PAYLOAD..];
        let Some((key, part)) = receipt::part_of(p) else { continue };
        if part == 0 {
            groups.push((key, 1, vec![p]));
        } else if let Some(g) = groups.iter_mut().rev().find(|g| g.0 == key && g.1 & 1 << part == 0) {
            g.1 |= 1 << part;
            g.2.push(p);
        }
    }
    groups.iter().filter_map(|g| Receipt::from_parts(&g.2)).collect()
}

/// Each receipt against the export's chain.
pub fn check_receipts(r: &Report, receipts: &[Receipt]) -> Vec<(Receipt, receipt::Seal)> {
    receipts.iter().map(|x| {
        let status = match x.seal(&r.sealed_events) {
            receipt::Seal::Unverified if r.events.iter().any(|e| x.is_of(e)) => receipt::Seal::Recorded,
            status => status,
        };
        (*x, status)
    }).collect()
}

/// Render receipts, marking those outside the chain as unverified.
pub fn render_receipts(checked: &[(Receipt, receipt::Seal)]) -> String {
    let mut o = String::new();
    let bad: Vec<_> = checked.iter().filter(|c| c.1 == receipt::Seal::Unverified).collect();
    for (x, _) in &bad {
        let _ = writeln!(o, "unverified receipt: id {} rule {} verdict {} subject {} numbers {:?}: no sealed record says it", x.id, x.rule, x.verdict, x.subject, x.n);
    }
    let mut recorded = 0;
    for (r, _) in checked.iter().filter(|c| c.1 == receipt::Seal::Recorded) {
        recorded += 1;
        let _ = writeln!(o, "receipt {}: recorded, not sealed", r.id);
    }
    let _ = write!(o, "receipts {}: {} chained, {} unverified", checked.len(), checked.len() - bad.len() - recorded, bad.len());
    if recorded > 0 {
        let _ = write!(o, ", {recorded} recorded, not sealed");
    }
    o.push('\n');
    o
}

fn class_name(c: u8) -> &'static str {
    azos_seclog::Class::from_u8(c).map_or("unknown-class", |c| c.name())
}

fn describe(f: &Finding) -> String {
    match *f {
        Finding::Truncated { boot, first, explained: true } => {
            format!("boot {boot}: the export begins at record {first}; the records before it rotated out or were declared lost")
        }
        Finding::Truncated { boot, first, explained: false } => {
            format!("boot {boot}: its records before {first} are not in the export, and nobody declared them lost")
        }
        Finding::Gap { boot, first, count, by: By::Sealer } => {
            format!("boot {boot}: {count} records from {first} lost before they were sealed (the kernel declared it)")
        }
        Finding::Gap { boot, first, count, by: By::Sink } => {
            format!("boot {boot}: {count} records from {first} sealed but not written by logd (the kernel declared it)")
        }
        Finding::Gap { boot, first, count, by: By::Nobody } => {
            format!("boot {boot}: {count} records from {first} are missing, and the kernel declared no loss")
        }
        Finding::Reorder { boot, seq, after } => format!("boot {boot}: record {seq} comes after record {after}"),
        Finding::Rewrite { boot, seq } => format!("boot {boot}: the seal at {seq} does not match the records before it: one was rewritten, added or removed"),
        Finding::Unverifiable { boot, seq, declared: true } => {
            format!("boot {boot}: the seal at {seq} covers records logd lost (declared); their contents cannot be checked")
        }
        Finding::Unverifiable { boot, seq, declared: false } => format!("boot {boot}: the seal at {seq} covers records that are missing; it cannot be checked"),
        Finding::AnchorMismatch { boot, seq } => format!("boot {boot}: the seal at {seq} names an anchor the one before it does not give: a seal was forged or one is missing"),
        Finding::Diverged { boot, seq } => format!("boot {boot}: at the seal at {seq} the TPM held a value this boot did not extend: something else extended the index"),
        Finding::LinkBroken { boot } => format!("boot {boot}: its anchor is not the last seal the TPM took before it: that seal's boot is missing, or the anchor was reset"),
        Finding::CounterGap { boot, seq: u64::MAX } => format!("boot {boot}: the TPM counter at boot does not follow the last seal's: seals are missing"),
        Finding::CounterGap { boot, seq } => format!("boot {boot}: the TPM counter of the seal at {seq} does not follow the last seal's: seals are missing"),
        Finding::AnchorMissing { boot, explained: true } => format!("boot {boot}: its anchor record is among the records before the export's start"),
        Finding::AnchorMissing { boot, explained: false } => format!("boot {boot}: it has seals and no anchor record, and nobody declared it lost"),
        Finding::Unsealed { boot, count } => format!("boot {boot}: {count} records after the last seal; no seal covers them"),
        Finding::CrashSeal { boot, through } => {
            format!("boot {boot}: the TPM took a seal whose record a crash lost; it covers the records before {through}")
        }
        Finding::Advisory { boot } => format!("boot {boot}: its seals are advisory (no hardware held them)"),
        Finding::Downgrade { boot, reason } => {
            format!("boot {boot}: it seals forward-only after a boot the TPM sealed ({})", reason.name())
        }
        Finding::ClassLost { boot, class, count, sink: false, .. } => {
            format!("boot {boot}: {count} {} records lost before they were sealed (the kernel declared it)", class_name(class))
        }
        Finding::ClassLost { boot, class, count, sink: true, claimed: false } => {
            format!("boot {boot}: {count} {} records sealed and not written by logd, whose own heartbeat had stopped when the kernel declared it", class_name(class))
        }
        Finding::ClassLost { boot, class, count, sink: true, claimed: true } => format!(
            "boot {boot}: {count} {} records sealed and not written by logd, on logd's own claim: its own heartbeat was moving when the kernel declared it, and nothing else confirms it",
            class_name(class)
        ),
        Finding::Held { boot, class, count } => format!("boot {boot}: the rate cap held back {count} {} records", class_name(class)),
        Finding::Malformed { boot, seq } => format!("boot {boot}: record {seq} does not decode as its kind, or has a shape the kernel never writes"),
        Finding::Unknown { boot, seq, kind, refused: false } => {
            format!("boot {boot}: record {seq} is of kind {kind}, which a later format adds: in the chain, not read")
        }
        Finding::Unknown { boot, seq, kind, refused: true } => format!(
            "boot {boot}: record {seq} (kind {kind}) carries a trust claim this verifier does not know: refused, the seals it would vouch for are not honoured"
        ),
        Finding::DeclarationMismatch { boot, seq } => format!(
            "boot {boot}: the sink-loss declarations before the seal at {seq} do not add up to what the seal says the kernel declared: one was added or removed"
        ),
        Finding::UncoveredDeclaration { boot, seq, at_end } => format!(
            "boot {boot}: the loss declared at {seq} is covered by no seal: anyone who can write the volume can add one, and it explains nothing{}",
            if at_end { " (at the very end of the export: consistent with a crash or a live export, still not excused)" } else { "" }
        ),
    }
}

/// The report as text.
pub fn render(r: &Report) -> String {
    let mut o = String::new();
    for f in &r.findings {
        let tag = if f.is_evidence() {
            "EVIDENCE"
        } else if f.high_value_loss() {
            "LOSS"
        } else {
            "note"
        };
        let _ = writeln!(o, "{tag}: {}", describe(f));
    }
    for e in &r.external {
        let _ = writeln!(o, "EVIDENCE: {e}");
    }
    for n in &r.notes {
        let _ = writeln!(o, "note: {n}");
    }
    // Declared losses are not evidence, but losses of these classes can hide spyware.
    let mut hv: Vec<(u8, bool, bool, u64)> = Vec::new();
    for f in &r.findings {
        if let (true, Finding::ClassLost { class, count, sink, claimed, .. }) = (f.high_value_loss(), f) {
            match hv.iter_mut().find(|x| x.0 == *class && x.1 == *sink && x.2 == *claimed) {
                Some(x) => x.3 += *count as u64,
                None => hv.push((*class, *sink, *claimed, *count as u64)),
            }
        }
    }
    if !hv.is_empty() {
        let _ = writeln!(o, "high-value records declared lost:");
        for (class, sink, claimed, n) in &hv {
            let how = match (*sink, *claimed) {
                (false, _) => " (never sealed)",
                (true, false) => " (logd did not write them; its own heartbeat had stopped)",
                (true, true) => " (logd says it did not write them; it rests on logd's own heartbeat and word)",
            };
            let _ = writeln!(o, "  {} {}{}", class_name(*class), n, how);
        }
    }
    let s = &r.summary;
    let _ = writeln!(
        o,
        "boots {}, records {} ({} events), seals {} ({} checked, {} held by hardware), backend {}",
        s.boots,
        s.records,
        s.events,
        s.seals,
        s.seals_verified,
        s.seals_hardware,
        s.backend.map_or("none", |b| b.name())
    );
    if let Some(a) = &s.last_anchor {
        let _ = writeln!(o, "last anchor {}", hex(a));
        let _ = writeln!(
            o,
            "{}",
            if s.undeletable {
                "TPM indexes undeletable: a rewrite cannot be replayed into them"
            } else {
                "TPM indexes in the owner hierarchy: they show a removed seal, not a rewritten record"
            }
        );
    }
    if !r.anchored {
        let _ = writeln!(o, "not anchored: pass --tpm-anchor or --witness; offline, an export rewritten whole is consistent with itself");
    }
    let claimed = r.findings.iter().any(|f| f.high_value_loss() && matches!(f, Finding::ClassLost { sink: true, claimed: true, .. }));
    let why = if claimed { " (a high-value sink loss rests on logd's own claim and heartbeat, not on anything the kernel observed)" } else { "" };
    let _ = writeln!(o, "verdict: {:?}{why}", r.verdict);
    o
}
