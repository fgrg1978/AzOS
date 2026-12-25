// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#[test]
fn refused_dma_free_is_reported() {
    use azos_dma::PageSource;
    let pa = azos_mm::dma_pages::DmaPages.alloc(4096).expect("no run");
    azos_mm::dma_pages::DmaPages.free(pa, 4096);
    assert!(!azos_mm::pmm::reported_bad_frees().contains(&(pa as usize, 1)), "a free the allocator took is no bad free");
    azos_mm::dma_pages::DmaPages.free(pa, 0);
    assert_eq!(azos_mm::pmm::reported_bad_frees().last(), Some(&(pa as usize, 0)), "a refused free taints the next crash entry");
}

/// A refused run is not offered again: by then the frames may be another owner's.
#[test]
fn refused_run_is_offered_once() {
    use azos_dma::PageSource;
    let pa = azos_mm::dma_pages::DmaPages.alloc(4096).expect("no run");
    let before = azos_mm::pmm::free_tries();
    azos_mm::dma_pages::DmaPages.free(pa, 0);
    assert_eq!(azos_mm::pmm::free_tries() - before, 1);
    azos_mm::dma_pages::DmaPages.free(pa, 4096);
}

const SHARED: &str = "crates/core/mm/src/dma_pages.rs";

/// Lines of `text` that take pages beside [`SHARED`]: another `PageSource`, or a driver that allocates or frees frames itself.
fn private_page_sources(path: &str, text: &str) -> Vec<String> {
    let driver = path.starts_with("crates/drivers/") || path == "kernel/src/boot/usb.rs";
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim_start().starts_with("//"))
        .filter(|(_, l)| {
            let own_source = l.contains("impl") && l.contains("PageSource for") && path != SHARED;
            let raw_pmm = driver && ["pmm::alloc", "pmm::free", "pmm::try_free"].iter().any(|c| l.contains(c));
            own_source || raw_pmm
        })
        .map(|(i, l)| format!("{path}:{}: {}", i + 1, l.trim()))
        .collect()
}

fn sources(root: &std::path::Path, dir: &str, out: &mut Vec<(String, String)>) {
    let Ok(entries) = std::fs::read_dir(root.join(dir)) else { return };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let rel = format!("{dir}/{name}");
        if e.path().is_dir() {
            if !matches!(name.as_str(), "tests" | "target" | "third_party") {
                sources(root, &rel, out);
            }
        } else if name.ends_with(".rs") {
            out.push((rel, std::fs::read_to_string(e.path()).unwrap_or_default()));
        }
    }
}

/// Every DMA driver and the kernel take pages from `azos_mm::dma_pages::DmaPages` only.
#[test]
fn one_page_source_for_drivers() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let mut files = Vec::new();
    for dir in ["crates", "kernel", "arch", "micro", "userspace"] {
        sources(&root, dir, &mut files);
    }
    assert!(files.iter().any(|(p, _)| p == SHARED), "scan did not reach {SHARED}");
    let found: Vec<String> = files.iter().flat_map(|(p, t)| private_page_sources(p, t)).collect();
    assert!(found.is_empty(), "pages taken beside {SHARED}:\n{}", found.join("\n"));
}

/// The scan itself: a copied source and a driver's own frame call are named; the shared source, comments and the allocator are not.
#[test]
fn private_page_source_is_named() {
    assert_eq!(private_page_sources("crates/drivers/x/src/a.rs", "struct P;\nimpl azos_dma::PageSource for P {}\n").len(), 1);
    assert_eq!(private_page_sources("kernel/src/boot/usb.rs", "let p = azos_mm::pmm::alloc_page();\n").len(), 1);
    assert_eq!(private_page_sources("crates/drivers/x/src/a.rs", "azos_mm::pmm::free_run(a, 1);\n").len(), 1);
    assert!(private_page_sources(SHARED, "impl azos_dma::PageSource for DmaPages {\n    pmm::free_run(a, n);\n").is_empty());
    assert!(private_page_sources("crates/drivers/x/src/a.rs", "// pmm::alloc_page\n").is_empty());
    assert!(private_page_sources("crates/core/mm/src/pmm.rs", "pub fn free_run() { pmm::free_page(a) }\n").is_empty());
}
