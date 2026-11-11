// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host-suite replay of the inputs `tools/gate/fuzz.sh` replays: every file of
//! `tests/fuzz/<crate>-fuzz/corpus/<target>` and `.../regressions/<target>`.
//!
//! A replay that finds no input is a failure, as in `fuzz.sh`: an empty
//! directory (or a wrong path) would otherwise pass having run nothing.

use std::path::{Path, PathBuf};

fn files_in(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut v: Vec<PathBuf> = rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.is_file()).collect();
    v.sort();
    v
}

/// The inputs checked in for `target` of the fuzz crate `tests/fuzz/<fuzz_crate>-fuzz`,
/// seen from a host-test crate at `manifest_dir` (`tests/host/<name>`).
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

/// Run `entry` over every input of `target`; returns how many there were.
/// A panic names the input that caused it.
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

#[cfg(test)]
mod tests {
    use super::*;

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
