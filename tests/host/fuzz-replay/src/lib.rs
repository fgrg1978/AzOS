// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use std::path::{Path, PathBuf};

fn files_in(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut v: Vec<PathBuf> = rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.is_file()).collect();
    v.sort();
    v
}

/// Inputs checked in for `target` of `tests/fuzz/<fuzz_crate>-fuzz`, from a host-test crate at `manifest_dir`.
pub fn inputs(manifest_dir: &str, fuzz_crate: &str, target: &str) -> Vec<(PathBuf, Vec<u8>)> {
    let root = Path::new(manifest_dir).join("../../fuzz").join(format!("{fuzz_crate}-fuzz"));
    ["corpus", "regressions"]
        .iter()
        .flat_map(|set| files_in(&root.join(set).join(target)))
        .map(|p| {
            let b = std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            (p, b)
        })
        .collect()
}

/// Panics when there is no checked-in input: an empty directory or a wrong path would pass having run nothing.
pub fn replay(manifest_dir: &str, fuzz_crate: &str, target: &str, mut entry: impl FnMut(&[u8])) -> usize {
    let all = inputs(manifest_dir, fuzz_crate, target);
    assert!(!all.is_empty(), "no checked-in input for {fuzz_crate}:{target}");
    for (p, b) in &all {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| entry(b)));
        if let Err(e) = r {
            eprintln!("replay input that failed: {}", p.display());
            std::panic::resume_unwind(e);
        }
    }
    all.len()
}

/// xorshift64*: the same inputs on every run of a suite.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed | 1)
    }

    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }
}

/// One to four byte-level edits of `base`: overwrite, bit flip, boundary byte, cut, random tail, swap.
pub fn mutate(r: &mut Rng, base: &[u8]) -> Vec<u8> {
    let mut v = base.to_vec();
    for _ in 0..1 + r.below(4) {
        match r.below(6) {
            0 if !v.is_empty() => { let i = r.below(v.len()); v[i] = r.next() as u8; }
            1 if !v.is_empty() => { let i = r.below(v.len()); v[i] ^= 1 << r.below(8); }
            2 if !v.is_empty() => { let i = r.below(v.len()); v[i] = [0x00, 0xFF, 0x7F, 0x80][r.below(4)]; }
            3 => { let n = r.below(v.len() + 1); v.truncate(n); }
            4 => { for _ in 0..1 + r.below(32) { v.push(r.next() as u8); } }
            _ if v.len() >= 2 => { let (i, j) = (r.below(v.len()), r.below(v.len())); v.swap(i, j); }
            _ => {}
        }
    }
    v
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A bounded fuzz run without the fuzzer: `rounds` mutations of the checked-in inputs, from a fixed seed.
/// A panic is re-raised after the failing input is printed in hex, ready to be kept under regressions/.
pub fn bounded(manifest_dir: &str, fuzz_crate: &str, target: &str, rounds: usize, mut entry: impl FnMut(&[u8])) -> usize {
    let all = inputs(manifest_dir, fuzz_crate, target);
    assert!(!all.is_empty(), "no checked-in input for {fuzz_crate}:{target}");
    let mut r = Rng::new(0x5EED_F022 ^ rounds as u64);
    for _ in 0..rounds {
        let at = r.below(all.len());
        let v = mutate(&mut r, &all[at].1);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| entry(&v)));
        if let Err(e) = res {
            eprintln!("bounded run input that failed ({fuzz_crate}:{target}): {}", hex(&v));
            std::panic::resume_unwind(e);
        }
    }
    rounds
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bounded_run_is_the_same_every_time_and_reports_a_panic() {
        let run = || {
            let mut seen = Vec::new();
            bounded(env!("CARGO_MANIFEST_DIR"), "net", "tcp_segment", 50, |b| seen.push(b.to_vec()));
            seen
        };
        let a = run();
        assert_eq!(a.len(), 50);
        assert_eq!(a, run());
        assert!(a.windows(2).any(|w| w[0] != w[1]), "the inputs vary");
        let r = std::panic::catch_unwind(|| bounded(env!("CARGO_MANIFEST_DIR"), "net", "tcp_segment", 5, |_| panic!("entry")));
        assert!(r.is_err());
        let r = std::panic::catch_unwind(|| bounded(env!("CARGO_MANIFEST_DIR"), "no-such", "target", 5, |_| {}));
        assert!(r.is_err(), "no input is a failure");
    }

    #[test]
    fn a_target_with_no_input_is_a_failure_not_a_pass() {
        assert!(inputs(env!("CARGO_MANIFEST_DIR"), "no-such", "target").is_empty());
        let r = std::panic::catch_unwind(|| replay(env!("CARGO_MANIFEST_DIR"), "no-such", "target", |_| {}));
        assert!(r.is_err());
    }

    #[test]
    fn a_panic_in_the_entry_propagates() {
        let r = std::panic::catch_unwind(|| replay(env!("CARGO_MANIFEST_DIR"), "net", "tcp_segment", |_| panic!("entry")));
        assert!(r.is_err());
    }
}
