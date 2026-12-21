// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `hwbus.ids` grammar as build.rs reads it. Canaries: `ids-dma-ignored-canary`,
//! `ids-dma-disagree-canary`, `ids-dma-unconditional-canary` (one row each must fail).

mod pattern {
    pub use azos_hwbus::pattern::*;
}
#[path = "../../../../crates/drivers/hwbus/id_files.rs"]
mod id_files;
#[path = "../../../../crates/drivers/hwbus/native_ids.rs"]
mod native_ids;

use native_ids::{drivers, lit, parse_line, read, symbols, Config, Native};

fn line(text: &str, cfg: Option<&Config>) -> Result<Option<Native>, String> {
    parse_line(text, "t:1", cfg)
}

fn maps(text: &str, cfg: Option<&Config>) -> bool {
    line(text, cfg).unwrap().expect("a kept line").maps_dma
}

fn config(on: &[&str], off: &[&str]) -> Config {
    on.iter().map(|s| (s.to_string(), "y".to_string())).chain(off.iter().map(|s| (s.to_string(), "n".to_string()))).collect()
}

#[test]
fn dma_option_is_parsed() {
    assert!(maps("nvme pciclass:010802:ffffff dma", None));
    assert!(!maps("nvme pciclass:010802:ffffff", None));
    let n = line("e1000e pci:8086:* boot dma # comment dma=X", None).unwrap().unwrap();
    assert!(n.boot && n.maps_dma && n.dma.as_deref() == Some("dma"));
    assert!(lit(&azos_hwbus::Pattern::parse(&n.pattern).unwrap()).contains("crate::pattern::ANY"));
    assert!(line("e1000e pci:8086:10d3 dma dma", None).err().unwrap().contains("`dma` given twice"));
    assert!(line("e1000e pci:8086:10d3 dma=", None).err().unwrap().contains("unknown option"));
    assert!(line("# only a comment", None).unwrap().is_none());
}

#[test]
fn dma_lines_must_agree() {
    let both = |a: &str, b: &str| {
        let cfg = config(&["A"], &[]);
        let lines: Vec<Native> = [a, b].iter().map(|l| line(l, Some(&cfg)).unwrap().unwrap()).collect();
        drivers(&lines).map(|d| (d.len(), d[0].1.iter().all(|l| l.maps_dma)))
    };
    assert_eq!(both("nvme pci:1:2 dma", "nvme pci:1:3 dma"), Ok((1, true)));
    assert!(both("nvme pci:1:2 dma", "nvme pci:1:3").unwrap_err().contains("disagree on `dma`"));
    assert!(both("nvme pci:1:2 dma=A", "nvme pci:1:3 dma").unwrap_err().contains("disagree on `dma`"));
    assert_eq!(both("nvme pci:1:2 dma", "ahci pci:1:3"), Ok((2, true)));
}

#[test]
fn dma_symbol_follows_the_config() {
    let cfg = config(&["A"], &["B"]);
    assert!(maps("nvme pci:1:2 dma=A", Some(&cfg)));
    assert!(!maps("nvme pci:1:2 dma=B", Some(&cfg)));
    assert!(maps("nvme pci:1:2 dma=B|A", Some(&cfg)));
    assert!(!maps("nvme pci:1:2 dma=C", Some(&cfg)));
    assert!(maps("nvme pci:1:2 dma=B", None));
    assert!(line("nvme pci:1:2 dma=A if=B", Some(&cfg)).unwrap().is_none());
    assert_eq!(symbols("nvme pci:1:2 dma=A|B if=C # dma=Z\nahci pci:1:3 boot"), ["A", "B", "C"]);
}

#[test]
fn the_tree_ids_files_parse() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let native = read(&root);
    let records = drivers(&native).unwrap();
    assert_eq!(records.len(), azos_hwbus::DRIVERS.len());
    for (name, lines) in records {
        let d = azos_hwbus::DRIVERS.iter().find(|d| d.name == name).unwrap();
        assert_eq!(d.dma, lines[0].maps_dma, "{name}");
    }
}
