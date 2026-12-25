// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

//! The measured-boot replay (`seclog_verify::measure`) over logs written as the kernel's `measure.rs` and `tpm.rs` write them.

use super::tool::file;
use super::Boot;
use azos_crypto::dice::MeasureEvent;
use azos_crypto::measure::{digest_prefix, extended, log_digest, pcr_after, pcr_closed, DmaCounts, CHAIN_RECORD, FIRMWARE_LOG_RECORD, LOG_SEALED};
use azos_decision::{Rule, Verdict as Decision};
use azos_seclog::{kind, Backend, Class, Event, Hash};
use seclog_verify::measure::{check, parse_pcr, parse_reference, Replay};
use seclog_verify::{hex32_into, take_seed, verify, Options, Verdict};

const BASE: u8 = 8;
const STAGES: [MeasureEvent; 3] = [
    MeasureEvent { stage: 1, digest: [0xa0; 32], how: 2 },
    MeasureEvent { stage: 2, digest: [0xb0; 32], how: 0 },
    MeasureEvent { stage: 3, digest: [0xc1; 32], how: 1 },
];

fn record(b: &mut Boot, verdict: Decision, subject: u32, n: [u64; 3]) {
    let e = Event::of(0, subject, Rule::MeasuredBoot as u8, verdict as u8, Class::ImageLoad, n);
    b.publish(kind::EVENT, &e.encode());
}

fn stage_record(b: &mut Boot, e: &MeasureEvent) {
    record(b, Decision::Admit, u32::from(BASE + e.stage - 1), [u64::from(e.stage), digest_prefix(&extended(e)), e.how]);
}

fn closing_record(b: &mut Boot, events: &[MeasureEvent], verdict: Decision) {
    record(b, verdict, 0, [CHAIN_RECORD, digest_prefix(&log_digest(events)), events.len() as u64]);
}

fn tpm_boot(events: &[MeasureEvent]) -> Boot {
    let mut b = Boot::new(Backend::TpmNv, [0; 32]);
    for e in events {
        stage_record(&mut b, e);
    }
    closing_record(&mut b, events, Decision::Admit);
    b.seal();
    b
}

fn replay(reference: &[MeasureEvent]) -> Replay {
    let pcrs = reference.iter().map(|e| (BASE + e.stage - 1, pcr_closed(&pcr_after(&extended(e))))).collect();
    Replay { reference: reference.to_vec(), seed: None, pcrs, pcr_base: BASE, no_tpm: false }
}

fn run(b: &Boot, r: &Replay) -> (Verdict, String) {
    let mut r = Replay { reference: r.reference.clone(), pcrs: r.pcrs.clone(), seed: r.seed, ..*r };
    let anchored = Options { tpm_anchor: Some(b.tpm), tpm_counter: Some(b.counter), witness: vec![] };
    let rep = verify(&[file(1, &b.lines())], &anchored);
    assert_eq!(rep.verdict, Verdict::Intact, "the seclog itself must verify");
    let o = check(rep.sealed(), &mut r);
    (o.verdict, o.lines.join("\n"))
}

fn digest_flip(mut events: [MeasureEvent; 3], i: usize) -> [MeasureEvent; 3] {
    events[i].digest[31] ^= 1;
    events
}

#[test]
fn intact_boot_replays_clean() {
    let (v, out) = run(&tpm_boot(&STAGES), &replay(&STAGES));
    assert_eq!((v, out.as_str()), (Verdict::Intact, "3 stages replay to the logged digest"));
}

#[test]
fn edited_digest_is_evidence() {
    for i in 0..3 {
        let edited = digest_flip(STAGES, i);
        let (v, out) = run(&tpm_boot(&STAGES), &replay(&edited));
        assert_eq!(v, Verdict::Evidence, "{out}");
    }
}

#[test]
fn a_truncated_log_is_evidence() {
    let (v, out) = run(&tpm_boot(&STAGES[..2]), &replay(&STAGES));
    assert_eq!(v, Verdict::Evidence, "{out}");
    assert!(out.contains("says none was lost"), "{out}");
}

#[test]
fn a_swapped_pair_is_evidence() {
    let swapped = [STAGES[1], STAGES[0], STAGES[2]];
    let (v, out) = run(&tpm_boot(&STAGES), &replay(&swapped));
    assert_eq!(v, Verdict::Evidence, "{out}");
}

#[test]
fn wrong_pcr_is_evidence() {
    let mut r = replay(&STAGES);
    r.pcrs[1].1[0] ^= 1;
    let (v, out) = run(&tpm_boot(&STAGES), &r);
    assert_eq!(v, Verdict::Evidence, "{out}");
    assert!(out.starts_with(&format!("PCR {} reads", BASE + 1)), "{out}");
}

#[test]
fn firmware_log_is_no_stage() {
    for (verdict, want) in [(Decision::Admit, Verdict::Intact), (Decision::Refuse, Verdict::Incomplete)] {
        let mut b = Boot::new(Backend::TpmNv, [0; 32]);
        record(&mut b, verdict, 4, [FIRMWARE_LOG_RECORD, 7, 12]);
        for e in &STAGES {
            stage_record(&mut b, e);
        }
        closing_record(&mut b, &STAGES, Decision::Admit);
        b.seal();
        let (v, out) = run(&b, &replay(&STAGES));
        assert_eq!(v, want, "{out}");
    }
}

#[test]
fn open_pcr_replays_clean() {
    let mut r = replay(&STAGES);
    r.pcrs[1].1 = pcr_after(&extended(&STAGES[1]));
    assert_eq!(run(&tpm_boot(&STAGES), &r).0, Verdict::Intact);
    r.pcrs[1].1 = pcr_closed(&r.pcrs[1].1);
    r.pcrs[1].1 = pcr_closed(&r.pcrs[1].1);
    assert_eq!(run(&tpm_boot(&STAGES), &r).0, Verdict::Evidence, "a second separator is another history");
}

#[test]
fn missing_pcr_is_not_anchored() {
    let mut r = replay(&STAGES);
    r.pcrs.pop();
    let (v, out) = run(&tpm_boot(&STAGES), &r);
    assert_eq!(v, Verdict::Incomplete, "{out}");
}

#[test]
fn other_pcr_record_is_evidence() {
    let mut b = Boot::new(Backend::TpmNv, [0; 32]);
    record(&mut b, Decision::Admit, u32::from(BASE + 5), [1, digest_prefix(&extended(&STAGES[0])), STAGES[0].how]);
    for e in &STAGES[1..] {
        stage_record(&mut b, e);
    }
    closing_record(&mut b, &STAGES, Decision::Admit);
    b.seal();
    let (v, out) = run(&b, &replay(&STAGES));
    assert_eq!(v, Verdict::Evidence, "{out}");
}

#[test]
fn double_extend_is_evidence() {
    let mut b = Boot::new(Backend::TpmNv, [0; 32]);
    stage_record(&mut b, &STAGES[0]);
    for e in &STAGES {
        stage_record(&mut b, e);
    }
    closing_record(&mut b, &STAGES, Decision::Admit);
    b.seal();
    let (v, out) = run(&b, &replay(&STAGES));
    assert_eq!(v, Verdict::Evidence, "{out}");
}

#[test]
fn dma_counts_replay_separately() {
    let counts = DmaCounts { blocked: 4, passed: 1, ..DmaCounts::default() };
    let stages = [STAGES[0], counts.measurement(true, false, false), STAGES[1], STAGES[2]];
    for (outcome, want) in [(None, Verdict::Incomplete), (Some(Decision::Refuse), Verdict::Incomplete),
                            (Some(Decision::Admit), Verdict::Intact)] {
        let mut b = Boot::new(Backend::TpmNv, [0; 32]);
        for e in &stages {
            stage_record(&mut b, e);
        }
        if let Some(verdict) = outcome {
            record(&mut b, verdict, 1, counts.record());
        }
        closing_record(&mut b, &stages, Decision::Admit);
        b.seal();
        let (verdict, report) = run(&b, &replay(&stages));
        assert_eq!(verdict, want, "{report}");
        if outcome.is_some() {
            assert!(report.contains("DMA posture 1: 4 blocked, 1 pass-through, 0 without IOMMU"), "{report}");
        }
    }
}

#[test]
fn no_tpm_needs_no_pcr() {
    let mut b = Boot::new(Backend::TpmNv, [0; 32]);
    closing_record(&mut b, &STAGES, Decision::Admit);
    b.seal();
    let r = Replay { pcrs: Vec::new(), no_tpm: true, ..replay(&STAGES) };
    assert_eq!(run(&b, &r).0, Verdict::Intact);
    assert_eq!(run(&b, &Replay { no_tpm: false, ..r }).0, Verdict::Incomplete);
}

#[test]
fn a_lost_stage_is_incomplete() {
    let mut b = Boot::new(Backend::TpmNv, [0; 32]);
    for e in &STAGES[..2] {
        stage_record(&mut b, e);
    }
    record(&mut b, Decision::Refuse, 0, [3, digest_prefix(&STAGES[2].digest), LOG_SEALED]);
    stage_record(&mut b, &STAGES[2]);
    closing_record(&mut b, &STAGES[..2], Decision::Refuse);
    b.seal();
    let (v, out) = run(&b, &replay(&STAGES));
    assert_eq!(v, Verdict::Incomplete, "{out}");
    assert!(out.contains("stage 3 was refused") && out.contains("lost stage"), "{out}");
}

#[test]
fn uncovered_records_do_not_count() {
    let mut b = Boot::new(Backend::TpmNv, [0; 32]);
    b.seal();
    for e in &STAGES {
        stage_record(&mut b, e);
    }
    closing_record(&mut b, &STAGES, Decision::Admit);
    let anchored = Options { tpm_anchor: Some(b.tpm), tpm_counter: Some(b.counter), witness: vec![] };
    let rep = verify(&[file(1, &b.lines())], &anchored);
    let o = check(rep.sealed(), &mut replay(&STAGES));
    assert_eq!((o.verdict, o.lines[0].as_str()), (Verdict::Incomplete, "no sealed measured-boot record"));
}

#[test]
fn last_boot_only_is_replayed() {
    let mut b = Boot::new(Backend::TpmNv, [0; 32]);
    let old = digest_flip(STAGES, 1);
    for e in &old {
        stage_record(&mut b, e);
    }
    closing_record(&mut b, &old, Decision::Admit);
    for e in &STAGES {
        stage_record(&mut b, e);
    }
    closing_record(&mut b, &STAGES, Decision::Admit);
    b.seal();
    assert_eq!(run(&b, &replay(&STAGES)).0, Verdict::Intact);
    assert_eq!(run(&b, &replay(&old)).0, Verdict::Evidence);
}

#[test]
fn no_closing_record_is_incomplete() {
    let mut b = Boot::new(Backend::TpmNv, [0; 32]);
    for e in &STAGES {
        stage_record(&mut b, e);
    }
    b.seal();
    let (v, out) = run(&b, &replay(&STAGES));
    assert_eq!(v, Verdict::Incomplete, "{out}");
}

#[test]
fn seed_must_derive_a_chain() {
    let b = tpm_boot(&STAGES);
    let seeded = Replay { seed: Some([0x11; 32]), ..replay(&STAGES) };
    assert_eq!(run(&b, &seeded).0, Verdict::Intact);
    let none = Replay { seed: Some([0; 32]), ..replay(&STAGES) };
    assert_eq!(run(&b, &none).0, Verdict::Incomplete);
}

#[test]
fn the_report_holds_no_secret() {
    let seed: Hash = [0x5a; 32];
    let r = Replay { seed: Some(seed), ..replay(&STAGES) };
    let wrong = digest_flip(STAGES, 0);
    let (_, out) = run(&tpm_boot(&STAGES), &Replay { reference: wrong.to_vec(), ..r });
    let cdi = azos_crypto::dice::chain_replay(&STAGES, &seed).unwrap();
    let hex: String = cdi.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    assert!(!out.contains(&hex[..16]), "{out}");
}

#[test]
fn seed_bytes_are_always_wiped() {
    let good = "5a".repeat(32);
    let mut raw = format!("{good}\n").into_bytes();
    let mut seed = [0; 32];
    assert!(take_seed(&mut raw, &mut seed));
    assert_eq!(seed, [0x5a; 32]);
    assert!(raw.iter().all(|b| *b == 0));
    for bad in [format!("{}zz", &good[..62]), good[..60].to_string(), format!("{good}00")] {
        let mut raw = bad.into_bytes();
        let mut seed = [0xff; 32];
        assert!(!take_seed(&mut raw, &mut seed));
        assert!(raw.iter().all(|b| *b == 0), "unparsed seed text stayed in its buffer");
        assert_eq!(seed, [0; 32], "a half-decoded seed stayed in its destination");
    }
    let mut raw = vec![0xff; 64];
    let mut seed = [0xff; 32];
    assert!(!take_seed(&mut raw, &mut seed));
    assert!(raw.iter().all(|b| *b == 0));
    assert_eq!(seed, [0; 32]);
}

#[test]
fn failed_seed_leaves_no_prefix() {
    let mut out = [0; 32];
    assert!(!hex32_into(&format!("{}zz", "5a".repeat(31)), &mut out));
    assert_eq!(out, [0; 32]);
}

#[test]
fn check_wipes_seed_after_use() {
    let b = tpm_boot(&STAGES);
    let anchored = Options { tpm_anchor: Some(b.tpm), tpm_counter: Some(b.counter), witness: vec![] };
    let rep = verify(&[file(1, &b.lines())], &anchored);
    let mut r = Replay { seed: Some([0x5a; 32]), ..replay(&STAGES) };
    let o = check(rep.sealed(), &mut r);
    assert_eq!(o.verdict, Verdict::Intact, "the seed was gone before the replay used it");
    assert_eq!(r.seed, Some([0; 32]), "the seed outlived the check");
}

#[test]
fn reference_and_pcr_text_parse() {
    let d = "ab".repeat(32);
    let ok = parse_reference(&format!("# release\n1 2 {d}\n2 0 {d} # config\n")).unwrap();
    assert_eq!((ok.len(), ok[1].stage, ok[0].how, ok[0].digest[0]), (2, 2, 2, 0xab));
    for bad in ["", "1 2", &format!("0 0 {d}"), &format!("1 0 {}", "00".repeat(32)), &format!("1 0 {d} x"), &format!("1 x {d}")] {
        assert!(parse_reference(bad).is_err(), "{bad:?}");
    }
    assert_eq!(parse_pcr(&format!("9={d}")), Some((9, [0xab; 32])));
    assert!(parse_pcr("9=zz").is_none() && parse_pcr(&d).is_none() && parse_pcr(&format!("999={d}")).is_none());
}
