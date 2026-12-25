// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A frame a DMA unmap gave up goes back to the allocator only after the flush that covers the unmap: every kernel
//! function that both unmaps from a DMA domain and frees a frame also settles the domain. The helpers that do both
//! (`unmap_and_free`, `bind::release`, `MapLog::unmap_all`) are tested for the order elsewhere; this scan finds a new
//! caller that unmaps and frees by hand. It reads one function at a time: an unmap and a free in two functions are
//! the driver's own pages and are not seen here.

use std::path::{Path, PathBuf};

const FREES: [&str; 4] = ["free_page(", "free_run(", ".free(", "PageSource::free("];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() && p.file_name().is_some_and(|n| n != "target") {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

fn without_comments(src: &str) -> String {
    src.lines().map(|l| l.split("//").next().unwrap_or("")).collect::<Vec<_>>().join("\n")
}

/// Each `fn` with a body: its name and the text between its braces.
fn bodies(src: &str) -> Vec<(String, &str)> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(i) = src[at..].find("fn ").map(|i| at + i) {
        at = i + 3;
        let name: String = src[at..].chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
        let (Some(open), semi) = (src[at..].find('{'), src[at..].find(';')) else { continue };
        if name.is_empty() || semi.is_some_and(|s| s < open) {
            continue;
        }
        let start = at + open;
        let mut depth = 0;
        let end = src[start..]
            .char_indices()
            .find(|&(_, c)| {
                depth += (c == '{') as i32 - (c == '}') as i32;
                depth == 0
            })
            .map_or(src.len(), |(k, _)| start + k);
        out.push((name, &src[start..end]));
    }
    out
}

/// Of a function that unmaps and frees: does it leave the domain unsettled?
fn unsettled(body: &str) -> Option<bool> {
    let both = body.contains(".unmap(") && FREES.iter().any(|p| body.contains(p));
    both.then(|| !body.contains("settle("))
}

/// Functions under `crates/` and `kernel/` of files that use azos_dma, that unmap and free without settling.
fn unsettled_frees() -> (Vec<String>, usize) {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let mut files = Vec::new();
    rust_files(&repo.join("crates"), &mut files);
    rust_files(&repo.join("kernel"), &mut files);
    let (mut bad, mut seen) = (Vec::new(), 0);
    for f in files {
        let src = std::fs::read_to_string(&f).unwrap();
        if !src.contains("azos_dma") && !src.contains("DmaDomain") {
            continue;
        }
        let src = without_comments(&src);
        for (name, body) in bodies(&src) {
            if let Some(owed) = unsettled(body) {
                seen += 1;
                if owed {
                    bad.push(format!("{}: fn {name}", f.strip_prefix(&repo).unwrap_or(&f).display()));
                }
            }
        }
    }
    (bad, seen)
}

/// **Mutation.** Dropping `dma.settle()` from `pci_rings::Rings::release` lists that function here.
#[test]
fn every_free_after_unmap_settles() {
    let (bad, seen) = unsettled_frees();
    assert!(seen >= 2, "the scan found {seen} functions that unmap and free; it reads nothing");
    assert!(bad.is_empty(), "frames freed with the domain's flush maybe still owed:\n{}", bad.join("\n"));
}

#[test]
fn scan_sees_an_unsettled_free() {
    let src = "fn bad(d: &Dma) { d.unmap(b, 4096); free_page(pa); }\nfn good(d: &Dma) { d.unmap(b, 1); d.settle(); x.free(pa, 1); }\n\
               fn by_source(d: &Dma) { d.unmap(b, 1); azos_dma::PageSource::free(&P, pa, 1); }";
    let hits: Vec<_> = bodies(src).into_iter().filter(|(_, b)| unsettled(b) == Some(true)).map(|(n, _)| n).collect();
    assert_eq!(hits, ["bad", "by_source"]);
}
