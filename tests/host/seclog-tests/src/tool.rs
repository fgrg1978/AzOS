// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::{seam, tpm_boot, Boot};
use azos_seclog::{kind, Backend, Class, Seal};
use azos_seclog::verify::Finding;
use seclog_verify::{parse_witness, render, verify, Options, Verdict};

#[allow(dead_code, reason = "The host harness uses only part of the shared wire module")]
#[path = "../../../../crates/drivers/console/src/klog/wire.rs"]
mod wire;

fn put(out: &mut Vec<u8>, seq: u64, module: &str, msg: &[u8]) {
    let mut b = [0u8; wire::LINE_MAX];
    let n = wire::line_of(seq, 1000, 1_000_000, 0, wire::LEVEL_INFO, false, module.as_bytes(), msg, &mut b);
    out.extend_from_slice(&b[..n]);
}

pub(super) fn file(serial: u64, msgs: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut head = [0u8; 24];
    let n = wire::file_head(serial, &mut head);
    put(&mut out, 0, "logd", &head[..n]);
    for (i, m) in msgs.iter().enumerate() {
        put(&mut out, i as u64, "kernel", b"some kernel line");
        let seq = match azos_seclog::text::parse(m) {
            Some(azos_seclog::text::Parsed::Record { env, .. }) => env.seq,
            _ => 0,
        };
        let module = if m == &seam() { "logd" } else { "@security" };
        put(&mut out, seq, module, m);
    }
    out
}

fn hex(h: &[u8; 32]) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

fn console(b: &Boot) -> String {
    b.recs
        .iter()
        .filter(|r| r.env.kind == kind::SEAL)
        .map(|r| {
            let s = Seal::decode(&r.payload).unwrap();
            format!(
                "seclog: seal {} through {} counter {} nonce {:016x} head {} anchor {} {}\n",
                s.count,
                s.through,
                s.counter,
                s.nonce,
                hex(&s.head),
                hex(&s.anchor),
                if s.hardware() { s.backend.name() } else { "advisory" }
            )
        })
        .collect()
}

/// Power went during the last write: the file ends anywhere inside its last line, and that is no forged record.
/// **Mutant** `seclog-verify-cut-line-read`: red.
#[test]
fn tool_cut_last_line_is_no_record() {
    let b = tpm_boot([0; 32], 2);
    let whole = file(1, &b.lines());
    let last = whole[..whole.len() - 1].iter().rposition(|&c| c == b'\n').unwrap() + 1;
    for end in last..whole.len() {
        let r = verify(&[whole[..end].to_vec()], &Options::default());
        assert_eq!(r.verdict, Verdict::Incomplete, "cut at {end}: {}", render(&r));
    }
}

fn export() -> (Boot, Vec<Vec<u8>>) {
    let b1 = tpm_boot([0; 32], 2);
    let b2 = tpm_boot(b1.tpm, 2);
    let mut second = vec![seam()];
    second.extend(b2.lines());
    // File serials determine replay order even when the files are supplied newest first.
    (b2, vec![file(2, &second), file(1, &b1.lines())])
}

#[test]
fn tool_a_whole_export_matching_the_live_tpm_is_intact() {
    let (b2, files) = export();
    let r = verify(&files, &Options { tpm_anchor: Some(b2.tpm), tpm_counter: Some(b2.counter), witness: vec![] });
    assert_eq!(r.verdict, Verdict::Intact, "{}", render(&r));
    assert_eq!((r.summary.boots, r.summary.seals, r.summary.seals_verified), (2, 4, 4));
}

#[test]
fn tool_without_an_off_device_check_says_it_is_not_anchored() {
    let (_, files) = export();
    let r = verify(&files, &Options::default());
    assert_eq!(r.verdict, Verdict::Incomplete);
    assert!(render(&r).contains("not anchored"));
}

#[test]
fn tool_a_forgery_consistent_with_itself_is_refuted_by_the_live_tpm() {
    let real = tpm_boot([0; 32], 2);
    let mut forged = Boot::new(Backend::TpmNv, [0; 32]);
    forged.event(Class::Camera, 7);
    forged.seal();
    let files = vec![file(1, &forged.lines())];
    assert_eq!(verify(&files, &Options::default()).summary.evidence, 0, "offline it holds together");
    let r = verify(&files, &Options { tpm_anchor: Some(real.tpm), tpm_counter: Some(real.counter), witness: vec![] });
    assert_eq!(r.verdict, Verdict::Evidence);
    assert!(r.external[0].starts_with("tpm:"), "{:?}", r.external);
}

#[test]
fn tool_a_seal_the_console_showed_and_the_export_lacks_is_evidence() {
    let b = tpm_boot([0; 32], 3);
    let witness = parse_witness(&console(&b));
    assert_eq!(witness.len(), 3);
    let whole = vec![file(1, &b.lines())];
    assert_eq!(verify(&whole, &Options { tpm_anchor: None, tpm_counter: None, witness: witness.clone() }).verdict, Verdict::Intact);
    let cut = vec![file(1, &b.lines()[..11])];
    let r = verify(&cut, &Options { tpm_anchor: None, tpm_counter: None, witness });
    assert_eq!(r.verdict, Verdict::Evidence, "{}", render(&r));
    assert!(r.external[0].starts_with("witness:"));
}

fn forward_boot(nonce: u64, subject: u32, rounds: usize) -> Boot {
    let mut b = Boot::with_nonce(Backend::Forward, [0; 32], nonce);
    for r in 0..rounds {
        b.event(Class::Camera, subject + r as u32);
        b.seal();
    }
    b
}

/// Forward-only seals are advisory, so the best such an export gets is `Incomplete` with nothing else to say.
fn fully_anchored(r: &seclog_verify::Report) -> bool {
    r.anchored && r.external.is_empty() && r.notes.is_empty() && r.verdict == Verdict::Incomplete
}

fn witnessed(boots: &[&Boot]) -> Options {
    Options { tpm_anchor: None, tpm_counter: None, witness: parse_witness(&boots.iter().map(|b| console(b)).collect::<String>()) }
}

#[test]
fn tool_a_boot_whose_nonce_repeats_is_anchored_by_its_own_seals() {
    let (a, b) = (forward_boot(0x77, 20, 3), forward_boot(0x77, 20, 1));
    let files = vec![file(1, &a.lines()), file(2, &b.lines())];
    let r = verify(&files, &witnessed(&[&a]));
    assert!(r.notes.iter().any(|n| n.contains("seals after 0 of boot 0000000000000077")), "{:?}", r.notes);
    assert!(!r.anchored);
    assert_eq!(r.verdict, Verdict::Incomplete);
    let r = verify(&files[..1], &witnessed(&[&a]));
    assert!(r.anchored && r.notes.is_empty(), "{:?}", r.notes);
}

#[test]
fn tool_two_boots_that_printed_the_same_seals_need_two_in_the_export() {
    let (a, twin) = (forward_boot(0x77, 20, 2), forward_boot(0x77, 20, 2));
    assert_eq!(console(&a), console(&twin));
    let both = witnessed(&[&a, &twin]);
    let r = verify(&[file(1, &a.lines())], &both);
    assert_eq!(r.verdict, Verdict::Evidence, "{}", render(&r));
    assert_eq!(r.external.len(), 2, "{:?}", r.external);
    let r = verify(&[file(1, &a.lines()), file(2, &twin.lines())], &both);
    assert!(fully_anchored(&r), "{}", render(&r));
    let mut reread = vec![seam()];
    reread.extend(a.lines());
    let files = vec![file(1, &a.lines()), file(2, &reread)];
    assert!(fully_anchored(&verify(&files, &witnessed(&[&a]))));
    let r = verify(&files, &both);
    assert!(r.external.is_empty() && r.notes.iter().filter(|n| n.contains("only as a logd re-read")).count() == 2, "{}", render(&r));
    assert_eq!(r.verdict, Verdict::Incomplete);
}

#[test]
fn tool_boots_sharing_a_nonce_are_anchored_each_by_its_own_witness() {
    let (a, b) = (forward_boot(0x77, 20, 3), forward_boot(0x77, 50, 2));
    let mut second = vec![seam()];
    second.extend(b.lines());
    let files = vec![file(1, &a.lines()), file(2, &second)];
    let r = verify(&files, &witnessed(&[&a, &b]));
    assert!(fully_anchored(&r), "{}", render(&r));
    let r = verify(&files, &witnessed(&[&a]));
    assert!(!r.anchored && r.notes.iter().any(|n| n.contains("seals after 0 of boot 0000000000000077")), "{:?}", r.notes);
}

#[test]
fn tool_one_console_seal_two_boots_share_covers_only_one() {
    let a = forward_boot(0x77, 20, 1);
    let mut b = forward_boot(0x77, 20, 1);
    b.event(Class::Camera, 60);
    b.seal();
    let files = vec![file(1, &a.lines()), file(2, &b.lines())];
    let r = verify(&files, &witnessed(&[&a]));
    assert!(!r.anchored && r.notes.iter().any(|n| n.contains("seals after 0")), "{:?}", r.notes);
    assert_eq!(r.verdict, Verdict::Incomplete);
    let r = verify(&files, &witnessed(&[&b]));
    assert!(!r.anchored && r.notes.iter().any(|n| n.contains("seals after 0")), "{:?}", r.notes);
    assert!(fully_anchored(&verify(&files, &witnessed(&[&a, &b]))));
}

#[test]
fn tool_unsealed_boot_with_a_witnessed_nonce_is_incomplete() {
    let a = forward_boot(0x77, 20, 3);
    let mut b = forward_boot(0x77, 20, 0);
    b.event(Class::Camera, 90);
    // The identical anchor is buffered until the different camera event establishes boot two.
    let mut second = vec![seam()];
    second.extend(b.lines());
    let r = verify(&[file(1, &a.lines()), file(2, &second)], &witnessed(&[&a]));
    assert!(r.findings.iter().any(|f| matches!(f, Finding::Unsealed { boot: 2, .. })), "{:?}", r.findings);
    assert_eq!(r.verdict, Verdict::Incomplete);
}

#[test]
fn tool_a_live_tpm_anchors_only_the_hardware_boots() {
    let t = tpm_boot([0; 32], 2);
    let f = forward_boot(0x99, 70, 2);
    let mut second = vec![seam()];
    second.extend(f.lines());
    let files = vec![file(1, &t.lines()), file(2, &second)];
    let mut opts = Options { tpm_anchor: Some(t.tpm), tpm_counter: Some(t.counter), witness: vec![] };
    let r = verify(&files, &opts);
    assert!(r.external.is_empty(), "{}", render(&r));
    assert!(!r.anchored && r.notes.iter().any(|n| n.contains("seals after 0 of boot 0000000000000099")), "{:?}", r.notes);
    opts.witness = parse_witness(&console(&f));
    let r = verify(&files, &opts);
    assert!(r.anchored && !r.notes.iter().any(|n| n.contains("seals after")), "{:?}", r.notes);
    let r = verify(&[file(1, &t.lines())], &Options { witness: vec![], ..opts });
    assert_eq!(r.verdict, Verdict::Intact, "{}", render(&r));
}

#[test]
fn tool_finds_the_tampering_inside_files() {
    let (b2, mut files) = export();
    let mut lines: Vec<&[u8]> = files[1].split(|&b| b == b'\n').collect();
    lines.remove(6);
    files[1] = lines.join(&b'\n');
    let r = verify(&files, &Options { tpm_anchor: Some(b2.tpm), tpm_counter: Some(b2.counter), witness: vec![] });
    assert_eq!(r.verdict, Verdict::Evidence);
    assert!(render(&r).contains("EVIDENCE: boot 1: 1 records from"), "{}", render(&r));
}

#[test]
fn tool_reads_only_witness_lines_of_the_kernels_form() {
    let h = "ab".repeat(32);
    let text = format!(
        "seclog: seal 1 through 4 counter 3 nonce 00000000000000ff head {h} anchor {h} tpm-nv\n\
         x seclog: seal 1 through 4 counter 3 nonce 00000000000000ff head {h} anchor {h} tpm-nv\n\
         seclog: seal 2 through 9 counter 4 nonce 00000000000000ff head zz anchor {h}\nnoise\n"
    );
    let w = parse_witness(&text);
    assert_eq!(w.len(), 1);
    assert_eq!((w[0].count, w[0].nonce), (1, 0xff));
}

#[test]
fn tool_a_file_missing_between_two_is_evidence() {
    let (b2, mut files) = export();
    let b3 = tpm_boot(b2.tpm, 1);
    let mut third = vec![seam()];
    third.extend(b3.lines());
    files.push(file(4, &third));
    let r = verify(&files, &Options { tpm_anchor: Some(b3.tpm), tpm_counter: Some(b3.counter), witness: vec![] });
    assert_eq!(r.verdict, Verdict::Evidence, "{}", render(&r));
    assert!(r.external.iter().any(|e| e.starts_with("files: serial 3 to 3")), "{:?}", r.external);
}

/// The live counter detects cut seals even if the anchor was reset and replayed to the export's value.
#[test]
fn tool_a_replayed_anchor_is_refuted_by_the_live_counter() {
    let (b2, files) = export();
    let r = verify(&files, &Options { tpm_anchor: Some(b2.tpm), tpm_counter: Some(b2.counter + 2), witness: vec![] });
    assert_eq!(r.verdict, Verdict::Evidence, "{}", render(&r));
}

/// Accept a missing seal record after a crash only if the last export records reconstruct the live seal.
#[test]
fn tool_a_seal_a_crash_lost_matches_the_live_tpm() {
    let mut b = tpm_boot([0; 32], 2);
    b.event(Class::Usb, 9);
    let before = b.recs.len();
    b.seal();
    let file1 = file(1, &b.lines()[..before]);
    let r = verify(&[file1], &Options { tpm_anchor: Some(b.tpm), tpm_counter: Some(b.counter), witness: vec![] });
    assert_eq!(r.verdict, Verdict::Incomplete, "{}", render(&r));
    assert!(r.notes.iter().any(|n| n.contains("a crash lost")), "{:?}", r.notes);
}

#[test]
fn tool_lists_high_value_losses() {
    let mut b = tpm_boot([0; 32], 1);
    b.event(Class::Camera, 3);
    b.seal();
    let lines: Vec<_> = b.lines();
    let mut by_class = [0u32; azos_seclog::CLASSES];
    by_class[Class::Microphone as usize] = 2;
    let mut extra = lines.clone();
    let loss = azos_seclog::Loss { first: 99, count: 2, by_class, sink_alive: false };
    let mut p = [0u8; azos_seclog::PAYLOAD];
    p[..azos_seclog::Loss::LEN].copy_from_slice(&loss.encode());
    let env = azos_seclog::Envelope { seq: lines.len() as u64, ts: 1, clock: 0, source: 4, kind: kind::LOSS, len: azos_seclog::Loss::LEN as u16, cpu: 0, flags: 0 };
    let mut out = [0u8; azos_seclog::text::MSG_MAX];
    let n = azos_seclog::text::render(&env, &p, &mut out);
    extra.push(out[..n].to_vec());
    let r = verify(&[file(1, &extra)], &Options::default());
    let text = render(&r);
    assert!(text.contains("high-value records declared lost:\n  microphone 2 (never sealed)"), "{text}");
    assert!(text.contains("owner hierarchy"), "{text}");
}

/// A declaration after the last seal can also result from a crash or live export.
#[test]
fn tool_labels_final_declaration() {
    let mut b = tpm_boot([0; 32], 1);
    b.event(Class::Camera, 3);
    let lost = b.recs.len() as u64 - 1;
    b.sink_loss(lost, 1);
    let lines: Vec<_> = b.recs.iter().filter(|r| r.env.seq != lost).map(super::line).collect();
    let r = verify(&[file(1, &lines)], &Options::default());
    assert_eq!(r.verdict, Verdict::Evidence);
    assert!(render(&r).contains("consistent with a crash or a live export"), "{}", render(&r));
}

/// Report v0 exports as unsupported versions so format differences do not become evidence.
#[test]
fn tool_older_export_unsupported() {
    let ev = "0807060504030201443322113b010100010000000000000002000000000000000300000000000000efcdab000000000007000000";
    let line = format!("v0 4 1000 0 1 2 1 {ev} event microphone rule=59 verdict=1").into_bytes();
    let v0 = file(1, &[line, b"v0 seam".to_vec()]);
    let r = verify(&[v0], &Options::default());
    assert!(r.findings.is_empty() && r.summary.evidence == 0, "{:?}", r.findings);
    assert!(r.notes.iter().any(|n| n.contains("seclog format 0.0 is older than this reader's 1.0") && n.contains("unsupported version")), "{:?}", r.notes);
    assert_eq!(r.verdict, Verdict::Incomplete);
}

/// A moving heartbeat makes a high-value sink loss explicitly self-reported in the verdict.
#[test]
fn tool_verdict_rests_on_logd() {
    let mut b = tpm_boot([0; 32], 1);
    b.event(Class::Camera, 3);
    let lost = b.recs.len() as u64 - 1;
    b.sink_loss_of(lost, 1, Class::Camera as usize, true);
    b.seal();
    let lines: Vec<_> = b.recs.iter().filter(|r| r.env.seq != lost).map(super::line).collect();
    let text = render(&verify(&[file(1, &lines)], &Options::default()));
    let verdict = text.lines().find(|l| l.starts_with("verdict:")).unwrap();
    assert!(verdict.contains("logd's own claim and heartbeat"), "{text}");
    let lines: Vec<_> = b.recs.iter().map(super::line).collect();
    let text = render(&verify(&[file(1, &lines)], &Options::default()));
    assert!(text.contains("on logd's own claim: its own heartbeat was moving"), "{text}");
}

/// Regenerate `tests/fuzz/seclog-fuzz/corpus/seclog_export` with
/// `cargo test --release write_fuzz_seeds -- --ignored`.
#[test]
#[ignore = "writes the checked-in fuzz seeds"]
fn write_fuzz_seeds() {
    use crate::fuzz_entry::HEADER;
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seclog-fuzz/corpus/seclog_export");
    std::fs::create_dir_all(&dir).unwrap();
    let input = |anchor: Option<[u8; 32]>, witness: Option<&str>, files: &[Vec<u8>]| {
        let mut v = vec![anchor.is_some() as u8 | (witness.is_some() as u8) << 1];
        v.extend_from_slice(&anchor.unwrap_or([0; 32]));
        assert_eq!(v.len(), HEADER);
        for (i, f) in files.iter().enumerate() {
            if i > 0 {
                v.push(0);
            }
            v.extend_from_slice(f);
        }
        if let Some(w) = witness {
            v.push(0);
            v.extend_from_slice(w.as_bytes());
        }
        v
    };
    let put = |name: &str, v: Vec<u8>| std::fs::write(dir.join(name), v).unwrap();

    let (b2, files) = export();
    put("whole_live_tpm", input(Some(b2.tpm), None, &files));
    put("whole_unanchored", input(None, None, &files));

    let mut dropped = files.clone();
    let mut lines: Vec<&[u8]> = dropped[1].split(|&b| b == b'\n').collect();
    lines.remove(6);
    dropped[1] = lines.join(&b'\n');
    put("dropped_record", input(Some(b2.tpm), None, &dropped));

    let mut rewritten = files.clone();
    let text = String::from_utf8(rewritten[1].clone()).unwrap();
    let at = text.find("@security").unwrap() + 120;
    let flip = if text.as_bytes()[at] == b'0' { "1" } else { "0" };
    rewritten[1] = format!("{}{}{}", &text[..at], flip, &text[at + 1..]).into_bytes();
    put("rewritten_record", input(Some(b2.tpm), None, &rewritten));

    let real = tpm_boot([0; 32], 2);
    let mut forged = Boot::new(Backend::TpmNv, [0; 32]);
    forged.event(Class::Camera, 7);
    forged.seal();
    put("forged_against_live_tpm", input(Some(real.tpm), None, &[file(1, &forged.lines())]));

    let b = tpm_boot([0; 32], 3);
    put("witness_of_a_cut_tail", input(None, Some(&console(&b)), &[file(1, &b.lines()[..11])]));

    let mut fwd = Boot::new(Backend::Forward, [0; 32]);
    fwd.event(Class::Egress, 1);
    fwd.seal();
    put("forward_boot", input(None, None, &[file(1, &fwd.lines())]));

    let mut other = file(1, &b.lines()[..3]);
    other.extend_from_slice(b"1000 0 1 @security v4 7 1 0 0 0 0 aa\n");
    put("other_format_version", input(None, None, &[other]));

    let witnessed = tpm_boot([0; 32], 2);
    let capture = console(&witnessed);
    put("witness_of_a_cut_tail_extended", input(None, capture.lines().next(), &[file(1, &witnessed.lines())]));
    let mut torn = files.clone();
    torn[0].extend_from_slice(b"0 1000 0 I @security v1 12 ");
    put("torn_tail", input(Some(b2.tpm), None, &torn));
    put("maximal_counters", input(None, None, &[file(1, &maximal_counters())]));
}

fn recorder(payloads: &[[u8; 20]]) -> Vec<u8> {
    let mut f = vec![0u8; seclog_verify::RECORDER_HEADER];
    for p in payloads {
        let mut r = [0u8; seclog_verify::RECORDER_RECORD];
        r[12..].copy_from_slice(p);
        f.extend_from_slice(&r);
    }
    f
}

fn receipt(subject: u32) -> Vec<[u8; 20]> {
    use azos_seclog::receipt::{BASE_CODE, EXT_CODE, VERSION};
    let id = subject as u64 + 100;
    let part = |code: u8, n: u8, at8: u64, at16: u32| {
        let mut p = [0u8; 20];
        (p[0], p[1], p[2], p[3]) = (code, 4, 3, VERSION << 4 | n);
        p[4..8].copy_from_slice(&(id as u32).to_le_bytes());
        p[8..16].copy_from_slice(&at8.to_le_bytes());
        p[16..20].copy_from_slice(&at16.to_le_bytes());
        p
    };
    let mut head = part(BASE_CODE, 0, 0, 0);
    head[8..12].copy_from_slice(&subject.to_le_bytes());
    head[12..20].copy_from_slice(&1u64.to_le_bytes());
    vec![head, part(EXT_CODE, 1, 2, 0), part(EXT_CODE, 2, 3, 0), part(EXT_CODE, 3, 0, (id >> 32) as u32), part(EXT_CODE, 4, 0xabcd, 0)]
}

fn interleaved(a: &[[u8; 20]], b: &[[u8; 20]]) -> Vec<[u8; 20]> {
    a.iter().zip(b).flat_map(|(x, y)| [*x, *y]).collect()
}

/// Matching rule and verdict cannot vouch for a different subject absent from the chain.
/// Canary `canary-receipts-all-chained` marks every receipt as chained.
#[test]
fn tool_marks_missing_receipt_unverified() {
    let mut b = tpm_boot([0; 32], 1);
    b.event(Class::Safety, 7);
    b.seal();
    let r = verify(&[file(1, &b.lines())], &Options::default());
    let recs = seclog_verify::recorder_receipts(&recorder(&[interleaved(&receipt(7), &receipt(99)), vec![[0x1C; 20]], receipt(5)[1..].to_vec()].concat()));
    assert_eq!(recs.len(), 2, "a payload that is no receipt, and parts with no head, are not one");
    let checked = seclog_verify::check_receipts(&r, &recs);
    assert_eq!(checked.iter().map(|c| c.1).collect::<Vec<_>>(), vec![azos_seclog::receipt::Seal::Chained, azos_seclog::receipt::Seal::Unverified]);
    let text = seclog_verify::render_receipts(&checked);
    assert!(text.contains("subject 99") && text.contains("receipts 2: 1 chained, 1 unverified"), "{text}");
}

/// Without a security chain (for example with `SEC_LOG` off), receipts remain unverified.
#[test]
fn tool_no_chain_all_unverified() {
    let r = verify(&[file(1, &[])], &Options::default());
    let recs = seclog_verify::recorder_receipts(&recorder(&receipt(7)));
    assert_eq!(seclog_verify::check_receipts(&r, &recs)[0].1, azos_seclog::receipt::Seal::Unverified);
}

#[test]
fn earlier_witness_leaves_suffix_unanchored() {
    let b = tpm_boot([0; 32], 2);
    let mut witness = parse_witness(&console(&b));
    witness.truncate(1);
    let r = verify(&[file(1, &b.lines())], &Options { witness, ..Default::default() });
    assert_eq!(r.verdict, Verdict::Incomplete);
    assert!(r.notes.iter().any(|n| n.contains("seals after 1")));
}

#[test]
fn counter_without_anchor_is_incomplete() {
    let b = tpm_boot([0; 32], 1);
    let r = verify(&[file(1, &b.lines())], &Options { tpm_counter: Some(42), witness: parse_witness(&console(&b)), tpm_anchor: None });
    assert_eq!(r.verdict, Verdict::Incomplete);
}

#[test]
fn torn_lines_after_seal_located() {
    let b = tpm_boot([0; 32], 1);
    for tail in [b"0 1000 0 I @security v1 7".as_slice(), b"0 100", b"0 1000 0 I logd v1 se", b"0 1000 0 I logd v1 se\n", b"bad\n", b"0 0 0 I kernel clean text"] {
        let mut f = file(1, &b.lines());
        let line = f.iter().filter(|&&c| c == b'\n').count() + 1;
        f.extend_from_slice(tail);
        let r = verify(&[f], &Options { tpm_anchor: Some(b.tpm), ..Default::default() });
        assert_eq!(r.verdict, Verdict::Incomplete);
        assert!(r.notes[0].contains(&format!("file 1, line {line}")));
    }
}

#[test]
fn duplicate_max_serials_are_evidence() {
    let f = b"0 0 0 I logd file 18446744073709551615\n".to_vec();
    let r = verify(&[f.clone(), f], &Options::default());
    assert!(r.external.iter().any(|e| e.contains("duplicate serial")));
}

#[test]
fn event_after_seal_only_recorded() {
    let mut b = tpm_boot([0; 32], 1);
    b.event(Class::Safety, 42);
    let receipts = seclog_verify::recorder_receipts(&recorder(&receipt(42)));
    let check = |b: &Boot| {
        let r = verify(&[file(1, &b.lines())], &Options::default());
        seclog_verify::check_receipts(&r, &receipts)[0].1
    };
    assert_eq!(check(&b), azos_seclog::receipt::Seal::Recorded);
    b.seal();
    assert_eq!(check(&b), azos_seclog::receipt::Seal::Chained);
    let event = b.recs.iter_mut().find(|r| r.env.kind == kind::EVENT).unwrap();
    event.env.ts += 1;
    // The rejected span stops at its own seal; a later checked span still counts.
    assert_eq!(check(&b), azos_seclog::receipt::Seal::Chained);
    let i = b.recs.len() - 2;
    b.recs[i].env.ts += 1;
    assert_eq!(check(&b), azos_seclog::receipt::Seal::Recorded);
}

fn maximal_counters() -> Vec<Vec<u8>> {
    let boot = tpm_boot([0; 32], 2);
    let mut seals = boot.recs.iter().filter(|r| r.env.kind == kind::SEAL).cloned();
    let mut first = seals.next().unwrap();
    let mut s = Seal::decode(&first.payload).unwrap();
    s.count = u32::MAX;
    s.counter = u64::MAX;
    first.payload[..Seal::LEN].copy_from_slice(&s.encode());
    let second = seals.next().unwrap();
    let mut event = boot.recs[0].clone();
    event.env.seq = u64::MAX;
    vec![super::line(&first), super::line(&second), super::line(&event), super::line(&first)]
}

#[test]
fn impossible_counter_never_advances() {
    let r = verify(&[file(1, &maximal_counters())], &Options::default());
    assert!(r.findings.iter().any(|f| matches!(f, super::Finding::Malformed { seq: u64::MAX, .. })));
    assert_eq!(r.summary.records, 1);
}
