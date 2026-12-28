// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The rules with one writer, which takes an enum: nobody records them with a bare number.

use std::path::{Path, PathBuf};

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()) {
        if e.is_dir() && !e.ends_with("target") {
            sources(&e, out);
        } else if e.extension().is_some_and(|x| x == "rs") {
            out.push(e);
        }
    }
}

/// Written by `record_fallback` and by the functions of `azos_decision::numbers`.
const ONE_WRITER: [&str; 10] = ["HardeningFallback", "MsiVector", "Ring3Dma", "PinRestore", "Durability", "Purge", "BootChain", "CpuRefused",
    "UsbAuthorize", "AccelAdmission"];

/// Does a `record*(` call of `src` name one of them, up to the first `;`?
fn writes_by_number(src: &str) -> bool {
    ["record(", "record_receipt(", "record_keyed(", "Receipt::new(", "ProvenanceRecord::new("].iter().any(|call| {
        src.match_indices(call).any(|(at, _)| {
            let args = &src[at + call.len()..];
            args[..args.find([';', '{']).unwrap_or(args.len())].split("Rule::").skip(1).any(|r| ONE_WRITER.iter().any(|w| r.strip_prefix(w).is_some_and(|t| !t.starts_with(char::is_alphanumeric))))
        })
    })
}

/// The numbers are part of the record format: one per meaning, and none ever changes. 5 is free, 18 to 21 and 24 are reserved.
#[test]
fn guard_numbers_are_fixed() {
    use azos_decision::Guard as G;
    let all = [
        (G::Smep, 1), (G::Smap, 2), (G::Pan, 3), (G::FloorAdvisory, 4), (G::RootVacuous, 6), (G::RootVacuousRefused, 7),
        (G::NvPassword, 8), (G::PageTablePool, 9), (G::InterruptRemapping, 10), (G::FloorUnmeasured, 11), (G::SeclogAdvisory, 12),
        (G::SeclogRefused, 13), (G::HandleMaskUnseeded, 14), (G::BootRecordLost, 15), (G::KeyFloorOnVolume, 16), (G::PcidErratum, 17),
        (G::NicByOrder, 22),
        (G::BelowLevel, 23), (G::TpmMissing, 24), (G::FloorUnreadable, 25), (G::CpuGaps, 26),
        (G::SeedMissing, 27), (G::SshKeyUncounted, 28),
    ];
    for (i, &(guard, n)) in all.iter().enumerate() {
        assert_eq!(guard as u32, n, "{guard:?}");
        assert!(all[..i].iter().all(|&(_, m)| m != n), "{n} has two owners");
        // A new variant does not compile here until it is in the list above.
        match guard {
            G::Smep | G::Smap | G::Pan | G::FloorAdvisory | G::RootVacuous | G::RootVacuousRefused | G::NvPassword | G::PageTablePool
            | G::InterruptRemapping | G::FloorUnmeasured | G::SeclogAdvisory | G::SeclogRefused | G::HandleMaskUnseeded
            | G::BootRecordLost | G::KeyFloorOnVolume | G::PcidErratum | G::NicByOrder | G::BelowLevel | G::TpmMissing
            | G::FloorUnreadable | G::CpuGaps | G::SeedMissing | G::SshKeyUncounted => {}
        }
    }
}

#[test]
fn one_writer_takes_the_enum() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let mut files = Vec::new();
    for dir in ["crates", "kernel", "userspace"] {
        sources(&root.join(dir), &mut files);
    }
    let by_number: Vec<_> = files.iter()
        .filter(|f| !f.ends_with("crates/core/decision/src/lib.rs") && !f.ends_with("crates/core/decision/src/numbers.rs"))
        .filter(|f| writes_by_number(&std::fs::read_to_string(f).unwrap_or_default()))
        .collect();
    assert!(files.iter().any(|f| f.ends_with("kernel/src/boot/tpm.rs")), "the scan reads the kernel");
    assert!(by_number.is_empty(), "a bare number: {by_number:?}");
    assert!(writes_by_number("azos_decision::record(\n    Rule::HardeningFallback, Verdict::Refuse, 13, [0; 3]);"), "the scan sees one");
}

#[test]
fn why_names_count_attempts() {
    use azos_decision::{Guard, ProvenanceRecord, Rule, Verdict};
    for (guard, code) in [(Guard::SshKeyUncounted, 0), (Guard::SshKeyUncounted, 19), (Guard::PageTablePool, 6)] {
        let rec = ProvenanceRecord::new(Rule::HardeningFallback as u8, Verdict::Refuse as u8, guard as u32, [2, 3, code]);
        let (mut line, mut chain) = (String::new(), String::new());
        rec.write_line(&mut line).unwrap();
        rec.write_chain(&mut chain).unwrap();
        for output in [line, chain] {
            assert!(output.contains("isa=2"));
            if guard == Guard::SshKeyUncounted {
                assert!(output.contains(&format!("tries=3 code={code}")), "{output}");
            } else {
                assert!(!output.contains("tries=") && !output.contains("code="), "{output}");
            }
        }
    }
}
