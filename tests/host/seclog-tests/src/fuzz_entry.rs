// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Input: flags (bit 0: live TPM anchor present, bit 1: last file is console), then 32 anchor bytes.
//! Files are NUL-separated because a log line cannot contain NUL.

use azos_seclog::text::{self, Parsed};
use seclog_verify::{parse_witness, render, verify, Options, Verdict};

pub const HEADER: usize = 33;

pub fn seclog_export(data: &[u8]) -> (Verdict, usize) {
    if data.len() < HEADER {
        return (Verdict::Incomplete, 0);
    }
    let mut opts = Options::default();
    if data[0] & 1 != 0 {
        opts.tpm_anchor = Some(data[1..HEADER].try_into().expect("32 bytes"));
    }
    let mut files: Vec<Vec<u8>> = data[HEADER..].split(|&b| b == 0).map(<[u8]>::to_vec).collect();
    if data[0] & 2 != 0 && files.len() > 1 {
        let capture = files.pop().unwrap_or_default();
        opts.witness = parse_witness(&String::from_utf8_lossy(&capture));
    }
    let r = verify(&files, &opts);
    let again = verify(&files, &opts);
    assert_eq!(r.verdict, again.verdict, "the verdict depends on more than the export");
    let s = r.summary;
    assert!(s.seals_verified <= s.seals && s.seals_hardware <= s.seals);
    assert!(s.events <= s.records);
    assert_eq!(s.evidence > 0, r.findings.iter().any(|f| f.is_evidence()));
    if s.evidence > 0 || !r.external.is_empty() {
        assert_eq!(r.verdict, Verdict::Evidence);
    }
    let _ = render(&r);
    let mut checked = 0;
    for f in &files {
        for line in f.split(|&b| b == b'\n') {
            if let Some(l) = seclog_verify::wire::parse(line) {
                if l.module == seclog_verify::wire::SECURITY_MODULE && round_trip(l.msg) {
                    checked += 1;
                }
            }
        }
    }
    (r.verdict, checked)
}

/// Accepted messages must survive a render and parse round trip unchanged.
fn round_trip(msg: &[u8]) -> bool {
    let Some(Parsed::Record { env, payload }) = text::parse(msg) else { return false };
    let mut out = [0u8; text::MSG_MAX];
    let n = text::render(&env, &payload, &mut out);
    let Some(Parsed::Record { env: e2, payload: p2 }) = text::parse(&out[..n]) else {
        panic!("a rendered record does not parse");
    };
    assert_eq!((env.seq, env.ts, env.clock, env.kind, env.len, env.cpu, env.flags), (e2.seq, e2.ts, e2.clock, e2.kind, e2.len, e2.cpu, e2.flags));
    assert_eq!(payload[..env.len as usize], p2[..env.len as usize]);
    true
}

#[cfg(test)]
mod replay {
    use super::*;

    const DIR: &str = env!("CARGO_MANIFEST_DIR");

    #[test]
    fn the_checked_in_exports_replay_clean() {
        let n = azos_fuzz_replay::replay(DIR, "seclog", "seclog_export", |b| {
            seclog_export(b);
        });
        assert!(n >= 3, "{n} inputs");
    }

    /// Each seed must receive the verdict for its log state.
    /// has. The tampered ones are red under `canary-no-gap-check` and
    /// `canary-no-chain-check`, the off-device ones under
    /// `canary-no-external-check`.
    #[test]
    fn the_seeds_keep_the_verdicts_of_what_they_are() {
        let want = [
            ("whole_live_tpm", Verdict::Intact),
            ("witness_of_a_cut_tail_extended", Verdict::Incomplete),
            ("torn_tail", Verdict::Incomplete),
            ("maximal_counters", Verdict::Evidence),
            ("whole_unanchored", Verdict::Incomplete),
            ("dropped_record", Verdict::Evidence),
            ("rewritten_record", Verdict::Evidence),
            ("forged_against_live_tpm", Verdict::Evidence),
            ("witness_of_a_cut_tail", Verdict::Evidence),
        ];
        let seeds = azos_fuzz_replay::inputs(DIR, "seclog", "seclog_export");
        for (name, v) in want {
            let (_, b) = seeds.iter().find(|(p, _)| p.ends_with(name)).unwrap_or_else(|| panic!("no seed {name}"));
            let (verdict, checked) = seclog_export(b);
            assert_eq!(verdict, v, "{name}");
            assert!(checked > 0, "{name} contained no records that round-tripped");
        }
    }
}
