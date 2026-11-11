// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `decision_replay [--strict] LOG...`: recompute every decision of an exported
//! decision log (full-form records, back to back). Exit 0 no mismatch, 1 a
//! mismatch, 2 with `--strict` a record that cannot be re-derived, 3 a usage,
//! read or format error.

use decision_replay::{render, replay_log, summarize};

fn usage(why: &str) -> ! {
    eprintln!("decision_replay: {why}\nusage: decision_replay [--strict] LOG...");
    std::process::exit(3);
}

fn main() {
    let mut strict = false;
    let mut files = Vec::new();
    for a in std::env::args().skip(1) {
        match a.as_str() {
            "--strict" => strict = true,
            f if f.starts_with("--") => usage(&format!("unknown option {f}")),
            f => files.push(f.to_string()),
        }
    }
    if files.is_empty() {
        usage("no log given");
    }
    let (mut mismatched, mut not_derivable) = (0, 0);
    for f in &files {
        let bytes = match std::fs::read(f) {
            Ok(b) => b,
            Err(e) => usage(&format!("cannot read {f}: {e}")),
        };
        let rs = match replay_log(&bytes) {
            Ok(r) => r,
            Err(e) => usage(&format!("{f}: record {} does not decode: {:?}", e.index, e.why)),
        };
        let mut out = String::new();
        for r in &rs {
            render(r, &mut out);
        }
        print!("{out}");
        let s = summarize(&rs);
        println!(
            "{f}: {} records: {} match, {} consistent, {} not re-derivable, {} mismatch",
            s.records, s.matched, s.consistent, s.not_derivable, s.mismatched
        );
        mismatched += s.mismatched;
        not_derivable += s.not_derivable;
    }
    std::process::exit(if mismatched > 0 { 1 } else if strict && not_derivable > 0 { 2 } else { 0 });
}
