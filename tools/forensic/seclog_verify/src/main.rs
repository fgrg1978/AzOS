// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Check an exported security log: a `KLOGn.TXT` file or a directory of them. Exit 0 intact, 1 incomplete, 2 evidence of tampering or a counter supplied alone, 3 usage or read errors.
//! `--boot-reference FILE` (lines `stage how digest-hex`, from the release) replays the measured boot against the last boot's sealed records; `--pcr INDEX=HEX` (repeat per boot stage, or `--no-tpm` on a board without one), `--pcr-base N` (default: this build's `TPM_PCR_BASE`) and `--seed FILE` (64 hex digits) refine it. The exit code is the worse of the two checks.
//! `--receipts` (`/LOG/LOGnnnnn.BIN`): a durable refusal is chained when the sealed chain holds its event, else unverified (appended, refused before the chain existed, or written with `SEC_LOG` off). Does not change the exit code: a receipt can be unmatched honestly.
#![forbid(unsafe_code)]

use seclog_verify::measure::{self, parse_pcr, parse_reference, Replay};
use seclog_verify::{check_receipts, hex32, parse_witness, recorder_receipts, render, render_receipts, take_seed, verify_files, Options};
use std::path::Path;

fn usage(why: &str) -> ! {
    usage_exit(why, 3)
}

fn usage_exit(why: &str, code: i32) -> ! {
    eprintln!("seclog_verify: {why}\nusage: seclog_verify [--tpm-anchor HEX [--tpm-counter N]] [--witness CAPTURE] [--receipts LOGFILE]... [--boot-reference FILE [--pcr INDEX=HEX]... [--no-tpm] [--pcr-base N] [--seed FILE]] EXPORT...");
    std::process::exit(code);
}

fn read(p: &Path, files: &mut Vec<(String, Vec<u8>)>) {
    if p.is_dir() {
        let Ok(rd) = std::fs::read_dir(p) else { usage(&format!("cannot read {}", p.display())) };
        let mut names: Vec<_> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
        names.sort();
        for n in names {
            let f = n.file_name().map(|f| f.to_string_lossy().to_ascii_uppercase()).unwrap_or_default();
            if f.starts_with("KLOG") && f.ends_with(".TXT") {
                read(&n, files);
            }
        }
    } else {
        match std::fs::read(p) {
            Ok(b) => files.push((p.display().to_string(), b)),
            Err(e) => usage(&format!("cannot read {}: {e}", p.display())),
        }
    }
}

fn text(path: &str) -> String {
    String::from_utf8(std::fs::read(path).unwrap_or_else(|e| usage(&format!("cannot read {path}: {e}"))))
        .unwrap_or_else(|_| usage(&format!("{path} is not text")))
}

fn main() {
    let mut opts = Options::default();
    let mut boot = Replay { reference: Vec::new(), seed: None, pcrs: Vec::new(), pcr_base: azos_limits::TPM_PCR_BASE as u8, no_tpm: false };
    let mut with_boot_options = false;
    let mut seed_file: Option<String> = None;
    let mut files = Vec::new();
    let mut receipts = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--tpm-anchor" => {
                let v = args.next().unwrap_or_else(|| usage("--tpm-anchor needs a value"));
                opts.tpm_anchor = Some(hex32(&v).unwrap_or_else(|| usage("--tpm-anchor takes 64 hex digits")));
            }
            "--tpm-counter" => {
                let v = args.next().unwrap_or_else(|| usage("--tpm-counter needs a value"));
                opts.tpm_counter = Some(v.parse().unwrap_or_else(|_| usage("--tpm-counter takes a decimal number")));
            }
            "--witness" => {
                let v = args.next().unwrap_or_else(|| usage("--witness needs a file"));
                let text = std::fs::read(&v).unwrap_or_else(|e| usage(&format!("cannot read {v}: {e}")));
                opts.witness.extend(parse_witness(&String::from_utf8_lossy(&text)));
            }
            "--receipts" => {
                let v = args.next().unwrap_or_else(|| usage("--receipts needs a file"));
                let bytes = std::fs::read(&v).unwrap_or_else(|e| usage(&format!("cannot read {v}: {e}")));
                receipts.extend(recorder_receipts(&bytes));
            }
            "--boot-reference" => {
                let v = args.next().unwrap_or_else(|| usage("--boot-reference needs a file"));
                boot.reference = parse_reference(&text(&v)).unwrap_or_else(|e| usage(&format!("{v}: {e}")));
            }
            "--seed" => {
                let v = args.next().unwrap_or_else(|| usage("--seed needs a file"));
                seed_file = Some(v);
                with_boot_options = true;
            }
            "--pcr" => {
                let v = args.next().unwrap_or_else(|| usage("--pcr needs INDEX=HEX"));
                boot.pcrs.push(parse_pcr(&v).unwrap_or_else(|| usage("--pcr takes INDEX=64 hex digits")));
                with_boot_options = true;
            }
            "--pcr-base" => {
                let v = args.next().unwrap_or_else(|| usage("--pcr-base needs a number"));
                boot.pcr_base = v.parse().unwrap_or_else(|_| usage("--pcr-base takes a decimal number"));
                with_boot_options = true;
            }
            "--no-tpm" => {
                boot.no_tpm = true;
                with_boot_options = true;
            }
            "-h" | "--help" => usage("check an exported security log"),
            _ => read(Path::new(&a), &mut files),
        }
    }
    if opts.tpm_counter.is_some() && opts.tpm_anchor.is_none() {
        usage_exit("--tpm-counter requires --tpm-anchor", 2);
    }
    if (with_boot_options && boot.reference.is_empty()) || (boot.no_tpm && !boot.pcrs.is_empty()) {
        usage("the boot options need --boot-reference, and --no-tpm takes no --pcr");
    }
    if files.is_empty() {
        usage("no export given");
    }
    if let Some(path) = &seed_file {
        let mut raw = std::fs::read(path).unwrap_or_else(|e| usage(&format!("cannot read {path}: {e}")));
        if !take_seed(&mut raw, boot.seed.insert([0; 32])) {
            usage("--seed holds 64 hex digits");
        }
    }
    let r = verify_files(files.iter().map(|(path, data)| (path.clone(), data.as_slice())), &opts);
    print!("{}", render(&r));
    if !receipts.is_empty() {
        print!("{}", render_receipts(&check_receipts(&r, &receipts)));
    }
    let mut verdict = r.verdict;
    if !boot.reference.is_empty() {
        let o = measure::check(r.sealed(), &mut boot);
        for l in &o.lines {
            println!("measured boot: {l}");
        }
        verdict = verdict.max(o.verdict);
    }
    std::process::exit(verdict.exit_code());
}
