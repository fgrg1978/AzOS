// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The coded numbers of every rule against `record_numbers.tsv`, and no number with two meanings in one family.

use azos_decision::numbers::{ExecBasis, ExecSite, FAMILIES};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const TABLE: &str = include_str!("record_numbers.tsv");

/// The lines of `src` that hold `marker` inside the block `first` opens, comments cut and `|` arms joined to the line they continue.
fn lines(src: &str, first: &str, marker: &str) -> Vec<String> {
    let all: Vec<&str> = src.lines().collect();
    let block = if first == "*" {
        &all[..]
    } else {
        let opens: Vec<usize> = (0..all.len()).filter(|&i| all[i].trim() == first).collect();
        assert_eq!(opens.len(), 1, "`{first}` opens one block");
        let indent = all[opens[0]].len() - all[opens[0]].trim_start().len();
        let rest = &all[opens[0] + 1..];
        let close = format!("{}}}", " ".repeat(indent));
        &rest[..rest.iter().position(|l| l.starts_with(&close)).expect("the block closes")]
    };
    let mut out: Vec<String> = Vec::new();
    for l in block.iter().map(|l| l.split("//").next().unwrap_or("").trim()).filter(|l| !l.is_empty()) {
        match out.last_mut() {
            Some(before) if l.starts_with('|') => {
                before.push(' ');
                before.push_str(l);
            }
            _ => out.push(l.to_string()),
        }
    }
    out.retain(|l| l.contains(marker) && !l.starts_with('#'));
    out
}

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The integer literal `text` starts with, and what follows it.
fn literal(text: &str) -> Option<(u64, &str)> {
    let end = text.find(|c: char| !is_word(c)).unwrap_or(text.len());
    let word = text[..end].replace('_', "");
    let digits = ["u64", "u32", "u8"].iter().find_map(|s| word.strip_suffix(*s)).unwrap_or(&word);
    let n = match digits.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => digits.parse(),
    };
    Some((n.ok()?, &text[end..]))
}

/// The first integer of `text`, shifted if it says so: `(48u64, 0)` is 48, `2 << 32 | line as u64` is 2^33.
fn value(text: &str) -> Option<u64> {
    let mut before = ' ';
    let at = text.char_indices().find(|&(_, c)| {
        let starts = c.is_ascii_digit() && !is_word(before);
        before = c;
        starts
    })?;
    let (n, rest) = literal(&text[at.0..])?;
    match rest.trim_start().strip_prefix("<<") {
        Some(by) => Some(n << literal(by.trim_start())?.0),
        None => Some(n),
    }
}

/// What a line gives a number to: a constant, a variant, or the last names of the paths of a pattern, joined by a dot.
fn name(text: &str) -> String {
    if let Some((_, c)) = text.split_once("const ") {
        return c.split(':').next().unwrap_or("").trim().to_string();
    }
    let words: Vec<&str> = text.split(|c: char| !is_word(c) && c != ':').filter(|w| !w.is_empty()).collect();
    let paths: Vec<&str> = words.iter().filter_map(|w| w.rsplit_once("::")).map(|(_, last)| last).collect();
    match words.first() {
        _ if !paths.is_empty() => paths.join("."),
        Some(w) if !w.starts_with(|c: char| c.is_ascii_digit()) => w.to_string(),
        _ => String::new(),
    }
}

/// Name and number of each line; a variant without a number is one more than the last.
fn numbered(lines: &[String]) -> Vec<(String, Option<u64>)> {
    let mut next = 0;
    lines.iter()
        .map(|l| {
            let (left, right) = l.split_once("=>").or_else(|| l.split_once('=')).map_or((l.as_str(), None), |(a, b)| (a, Some(b)));
            let who = name(left);
            let n = match right {
                Some(r) => value(r),
                None if who.is_empty() => value(l),
                None => Some(next),
            };
            next = n.map_or(next, |n| n + 1);
            (who, n)
        })
        .collect()
}

struct Owned {
    family: &'static str,
    file: &'static str,
    first: &'static str,
    marker: &'static str,
    numbers: Vec<(String, Option<u64>)>,
    retired: Vec<(String, u64)>,
}

fn owned() -> Vec<Owned> {
    let mut out: Vec<Owned> = Vec::new();
    for l in TABLE.lines().filter(|l| !l.starts_with(['#', '='])) {
        let f: Vec<&str> = l.split('\t').collect();
        match f[..] {
            ["@", family, file, first, marker] => out.push(Owned { family, file, first, marker, numbers: vec![], retired: vec![] }),
            ["", who, n] => out.last_mut().expect("a family first").numbers.push((who.to_string(), (n != "-").then(|| n.parse().unwrap()))),
            ["", who, n, "retired"] => out.last_mut().expect("a family first").retired.push((who.to_string(), n.parse().unwrap())),
            _ => panic!("not a row: {l}"),
        }
    }
    out
}

#[test]
fn shared_numbers_are_pinned() {
    let mut pinned: BTreeMap<&str, Vec<(&str, u64)>> = BTreeMap::new();
    let mut retired: Vec<(&str, u64)> = Vec::new();
    for l in TABLE.lines().filter(|l| l.starts_with('=')) {
        let f: Vec<&str> = l.split('\t').collect();
        let n = f[3].parse().unwrap();
        match f.get(4) {
            None => pinned.entry(f[1]).or_default().push((f[2], n)),
            Some(&"retired") => retired.push((f[1], n)),
            Some(what) => panic!("{what}: {l}"),
        }
    }
    let built: BTreeMap<&str, Vec<(&str, u64)>> = FAMILIES.iter().map(|&(name, all)| (name, all.to_vec())).collect();
    assert_eq!(built, pinned);
    assert!(!retired.is_empty());
    for (family, n) in retired {
        assert!(built[family].iter().all(|&(_, used)| used != n), "{family}: {n} is given again");
    }
}

#[test]
fn owned_numbers_are_pinned() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let families = owned();
    assert!(families.len() > 40, "the table is read");
    for o in &families {
        let src = std::fs::read_to_string(root.join(o.file)).unwrap_or_else(|e| panic!("{}: {e}", o.file));
        assert_eq!(numbered(&lines(&src, o.first, o.marker)), o.numbers, "{} in {}", o.family, o.file);
    }
}

#[test]
fn no_number_twice() {
    let mut seen: BTreeMap<&str, BTreeSet<u64>> = BTreeMap::new();
    for o in &owned() {
        for (who, n) in o.numbers.iter().filter_map(|(who, n)| Some((who, (*n)?))).chain(o.retired.iter().map(|(who, n)| (who, *n))) {
            assert!(seen.entry(o.family).or_default().insert(n), "{}: {n} has two meanings, one is {who}", o.family);
        }
    }
    let highest = seen["cap-denial reason, below 32"].last();
    assert!(highest.is_some_and(|&n| n < 32), "CapError::code reached DenialWhy's numbers");
}

/// Three crates number the steps of one field.
#[test]
fn install_steps_have_one_owner() {
    let blocks: Vec<BTreeSet<u64>> = owned()
        .iter()
        .filter(|o| o.family == "package-install reason, refused")
        .map(|o| o.numbers.iter().map(|(who, n)| n.unwrap_or_else(|| panic!("{who} has no step"))).collect())
        .collect();
    let all: BTreeSet<u64> = blocks.iter().flatten().copied().collect();
    assert_eq!(blocks.iter().map(BTreeSet::len).sum::<usize>(), all.len(), "a step has two owners");
    assert_eq!((blocks.len(), all.first(), all.last()), (3, Some(&1), Some(&68)));
}

/// The pin reads numbers: another spelling of the same number is not a change.
#[test]
fn spelling_is_not_pinned() {
    let read = |l: &str| numbered(&[l.to_string()]).remove(0);
    let is = |who: &str, n| (who.to_string(), n);
    assert_eq!(read("Refusal::Format => (49u64, 0),"), read("Refusal::Format => (0x31, NONE),"));
    assert_eq!(read("Why::Bind(line) => 3 << 32 | line as u64,"), is("Bind", Some(3 << 32)));
    assert_eq!(read("Refusal::Boot(BootWhy::Binding) => (Step::Volume.number(), 4),"), is("Boot.Binding", Some(4)));
    assert_eq!(read("pub const MIC_ENDED: u32 = 6;"), is("MIC_ENDED", Some(6)));
    assert_eq!(read("Error::Tpm(rc) => u64::from(rc),"), is("Tpm", None));
    let listed = ["Short = 1,", "Magic,"].map(String::from);
    assert_eq!(numbered(&listed), [is("Short", Some(1)), is("Magic", Some(2))]);
}

/// The public table says what every number of an `exec-grant` record means, and no other.
#[test]
fn exec_row_names_every_number() {
    let doc = include_str!("../../../../Documentation/observability.md");
    let row = doc.lines().find(|l| l.contains("| `exec-grant` |")).expect("the rule's row");
    let (basis, site) = row.rsplit("| ").next().and_then(|cell| cell.split_once("Site:")).expect("the basis, then the site");
    let said = |text: &str| -> BTreeSet<u64> { text.split(|c: char| !c.is_ascii_digit()).filter_map(|n| n.parse().ok()).collect() };
    let coded = |all: &[(&str, u64)]| -> BTreeSet<u64> { all.iter().map(|&(_, n)| n).collect() };
    assert_eq!(said(basis), coded(ExecBasis::ALL));
    assert_eq!(said(site), coded(ExecSite::ALL));
}

#[test]
fn only_grants_admit() {
    use ExecBasis::*;
    assert!([Image, Package, OwnRow].iter().all(|b| b.admitted()));
    assert!([NoGrant, Unbound, NotLinuxRow, NoRow, BelowSecFloor, ModuleUnlisted, ModuleFloor, ModuleUnconfirmed, OtherPrincipal, RowRefused, NotAdministrator, OrderRefused, NoPassphrase].iter().all(|b| !b.admitted()));
}
