// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The forensic tool's own tests: files laid out as `logd` writes them (the
//! opening `file N` line, kernel log lines around the `@security` ones, the
//! seam), handed over out of order, with and without what a reader off the
//! device brings.

use super::{seam, tpm_boot, Boot};
use azos_seclog::{kind, Backend, Class, Seal};
use seclog_verify::{parse_witness, render, verify, Options, Verdict};

#[allow(dead_code)]
#[path = "../../../../crates/drivers/console/src/klog/wire.rs"]
mod wire;

fn put(out: &mut Vec<u8>, seq: u64, module: &str, msg: &[u8]) {
    let mut b = [0u8; wire::LINE_MAX];
    let n = wire::line_of(seq, 1000, 1_000_000, 0, wire::LEVEL_INFO, false, module.as_bytes(), msg, &mut b);
    out.extend_from_slice(&b[..n]);
}

/// A file of serial `serial` holding the security lines `msgs` (a seam is a
/// `logd` line), each after a kernel log line.
fn file(serial: u64, msgs: &[Vec<u8>]) -> Vec<u8> {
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

/// The console lines the kernel prints for a boot's seals.
fn console(b: &Boot) -> String {
    b.recs
        .iter()
        .filter(|r| r.env.kind == kind::SEAL)
        .map(|r| {
            let s = Seal::decode(&r.payload).unwrap();
            format!(
                "seclog: seal {} through {} counter {} nonce {:016x} head {} anchor {} tpm-nv\n",
                s.count,
                s.through,
                s.counter,
                s.nonce,
                hex(&s.head),
                hex(&s.anchor)
            )
        })
        .collect()
}

fn export() -> (Boot, Vec<Vec<u8>>) {
    let b1 = tpm_boot([0; 32], 2);
    let b2 = tpm_boot(b1.tpm, 2);
    let mut second = vec![seam()];
    second.extend(b2.lines());
    // Handed over newest first: the order is the files' serials.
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
    // The tail cut after the second seal (record 10): the third is gone.
    let cut = vec![file(1, &b.lines()[..11])];
    let r = verify(&cut, &Options { tpm_anchor: None, tpm_counter: None, witness });
    assert_eq!(r.verdict, Verdict::Evidence, "{}", render(&r));
    assert!(r.external[0].starts_with("witness:"));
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

/// A file removed between two the export has: the serials say so.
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

/// The live counter is past the export's last seal: seals were cut, even
/// when the anchor index was reset and replayed to the export's last value.
#[test]
fn tool_a_replayed_anchor_is_refuted_by_the_live_counter() {
    let (b2, files) = export();
    let r = verify(&files, &Options { tpm_anchor: Some(b2.tpm), tpm_counter: Some(b2.counter + 2), witness: vec![] });
    assert_eq!(r.verdict, Verdict::Evidence, "{}", render(&r));
}

/// The TPM took a seal and the boot ended before logd wrote its record: the
/// live values are that seal's, which the export's last records give.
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

/// The tool lists the declared losses of high-value classes on their own,
/// by class, and says what the TPM indexes prove.
#[test]
fn tool_lists_high_value_losses_by_class() {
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

/// A declaration after the last boot's last seal: evidence, labelled as what
/// a crash or a live export also gives.
#[test]
fn tool_labels_a_declaration_at_the_very_end() {
    let mut b = tpm_boot([0; 32], 1);
    b.event(Class::Camera, 3);
    let lost = b.recs.len() as u64 - 1;
    b.sink_loss(lost, 1);
    let lines: Vec<_> = b.recs.iter().filter(|r| r.env.seq != lost).map(super::line).collect();
    let r = verify(&[file(1, &lines)], &Options::default());
    assert_eq!(r.verdict, Verdict::Evidence);
    assert!(render(&r).contains("consistent with a crash or a live export"), "{}", render(&r));
}

/// An export of the previous format (v5 lines, from a kernel that wrote them) is
/// reported as an unsupported version, not as malformed records or evidence.
#[test]
fn tool_an_export_of_format_5_is_unsupported_not_evidence() {
    let ev = "0807060504030201443322113b010100010000000000000002000000000000000300000000000000efcdab000000000007000000";
    let line = format!("v5 4 1000 0 1 2 1 {ev} event microphone rule=59 verdict=1").into_bytes();
    let v5 = file(1, &[line, b"v5 seam".to_vec()]);
    let r = verify(&[v5], &Options::default());
    assert!(r.findings.is_empty() && r.summary.evidence == 0, "{:?}", r.findings);
    assert!(r.notes.iter().any(|n| n.contains("seclog format 5.0 is older than this reader's 6.0") && n.contains("unsupported version")), "{:?}", r.notes);
    assert_eq!(r.verdict, Verdict::Incomplete);
}

/// A high-value sink loss declared while logd's heartbeat moved says on the verdict
/// line that it rests on logd's own claim.
#[test]
fn tool_the_verdict_says_a_high_value_sink_loss_rests_on_logds_claim() {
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

/// Writes `tests/fuzz/seclog-fuzz/corpus/seclog_export`: the exports above and
/// their tamperings in the fuzz target's input form. Run by hand to regenerate:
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
}

/// A recorder file: its header, then one 32-byte record per payload.
fn recorder(payloads: &[[u8; 20]]) -> Vec<u8> {
    let mut f = vec![0u8; seclog_verify::RECORDER_HEADER];
    for p in payloads {
        let mut r = [0u8; seclog_verify::RECORDER_RECORD];
        r[12..].copy_from_slice(p);
        f.extend_from_slice(&r);
    }
    f
}

/// The parts of the receipt of `Boot::event(_, subject)`: head, numbers 2 and 3,
/// the clock with the id's high half, the image.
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

/// Two receipts' parts as a recorder may hold them, one after the other's.
fn interleaved(a: &[[u8; 20]], b: &[[u8; 20]]) -> Vec<[u8; 20]> {
    a.iter().zip(b).flat_map(|(x, y)| [*x, *y]).collect()
}

/// A receipt the chain holds is chained; one a volume writer appended, with
/// the same rule and verdict but a subject no sealed event has, is unverified.
///
/// **Canary.** `canary-receipts-all-chained`: every receipt reads as chained.
#[test]
fn tool_a_receipt_the_chain_lacks_is_marked_unverified() {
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

/// With the chain empty (`SEC_LOG` off: no security records) no receipt is chained.
#[test]
fn tool_without_a_chain_every_receipt_is_unverified() {
    let r = verify(&[file(1, &[])], &Options::default());
    let recs = seclog_verify::recorder_receipts(&recorder(&receipt(7)));
    assert_eq!(seclog_verify::check_receipts(&r, &recs)[0].1, azos_seclog::receipt::Seal::Unverified);
}
