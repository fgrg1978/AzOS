// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A `node` row `swap.NAME` is the right to swap the area of one `[swap.NAME]` row: `WRITE` alone, never lent, and only on a row that names a volume. The spelling and the rights are refused at parse; the row is checked at admission, where the rows are all known.
//! Canary `swap-grant-any-row-canary`: admission lets a grant name a row that has no volume.

use azos_abi::cap::CapPerms;
use azos_topology::{parse_caps, AdmissionError, ParseError, RowKind, Topology};

const DATA: &str = "[volume.data]\npartition = \"gpt:00000002-0000-0000-0000-000000000000\"\nmount = \"/data\"\n";

fn parse(body: &str) -> Result<Box<Topology<'static>>, ParseError> {
    let text: &'static str = Box::leak(format!("format = 1\n{body}").into_boxed_str());
    let mut t = Box::new(Topology::empty());
    azos_topology::parse_sched(crate::topo_rows::SCHED.as_bytes(), &mut t)?;
    parse_caps(text.as_bytes(), &mut t)?;
    Ok(t)
}

fn task(target: &str, perm: &str, extra: &str) -> String {
    format!("[task.SH.ELF]\ncaps = [ {{ kind = \"node\", target = \"{target}\", perm = \"{perm}\"{extra} }} ]\n")
}

/// **A swap grant parses, whole.**
#[test]
fn a_swap_grant_parses() {
    let t = parse(&task("swap.main", "w", "")).unwrap();
    let c = t.caps_of(&t.tasks()[0]);
    assert_eq!((c.len(), c[0].target.as_str(), c[0].perms == CapPerms::WRITE, c[0].transfer), (1, "swap.main", true, false));
}

/// **Only `WRITE`, never lent, and only a spelling a row can have.** Every refusal is `BadValue`, at parse.
///
/// **Canary.** Drop the swap arm of the check in `cap_spec_from_inline`: each refusal below parses as a launch grant or is refused as one, never as a swap grant, and the first test goes red.
#[test]
fn any_other_swap_grant_refused() {
    let long = format!("swap.{}", "a".repeat(25));
    for (target, perm, extra) in [
        ("swap.main", "r", ""),
        ("swap.main", "rw", ""),
        ("swap.main", "x", ""),
        ("swap.main", "w", ", transfer = true"),
        ("swap.", "w", ""),
        ("swap.a/b", "w", ""),
        ("swap.a.b", "w", ""),
        (long.as_str(), "w", ""),
        ("main", "w", ""),
    ] {
        assert_eq!(parse(&task(target, perm, extra)).err(), Some(ParseError::BadValue), "{target} {perm} {extra}");
    }
}

/// **The row must exist and name a volume**: a grant on a row nobody wrote, on one in the partition form or on one whose volume is no plain azvol row is refused at admission.
///
/// **Canary.** `swap-grant-any-row-canary`.
#[test]
fn grant_needs_backed_row() {
    let bad = Err(AdmissionError::BadRow(RowKind::Swap));
    let grant = task("swap.main", "w", "");
    let admit = |rows: &str| parse(&format!("{rows}{grant}")).unwrap().admission_check();
    assert_eq!(admit(""), bad, "no row");
    assert_eq!(admit("[swap.main]\npartition = \"gpt:00000003-0000-0000-0000-000000000000\"\n"), bad, "the partition form");
    assert_eq!(admit(&format!("[swap.other]\nvolume = \"data\"\n{DATA}")), bad, "another row");
    assert_eq!(admit(&format!("[swap.main]\nvolume = \"data\"\n{DATA}read_only = true\n")), bad, "a read-only volume");
    assert_eq!(admit(&format!("[swap.main]\nvolume = \"data\"\n{DATA}")), Ok(()));
}
