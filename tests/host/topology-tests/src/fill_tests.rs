// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A package row named like a deferred row takes its place when the package is the one the row names and
//! the row stays inside what the deferred row declares; a refusal, or a rollback, puts the deferred row back.

use azos_topology::install::{Fill, FillWhy};
use azos_topology::parser::{CAPS_FORMAT_MAX, CAPS_FORMAT_MINOR};
use azos_topology::types::{InstallMode, FILLS_MAX};
use azos_topology::{parse_caps, parse_caps_filling, AdmissionError, ParseError, Topology};

use crate::topo_rows::{parse_with, SCHED};

const SLOT_CAPS: &str = "caps = [ { kind = \"node\", target = \"/fat\", perm = \"r\" } ]\n";

fn header() -> String {
    format!("format = \"{CAPS_FORMAT_MAX}.{CAPS_FORMAT_MINOR}\"\n")
}

fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

fn base(filler: &str) -> Box<Topology<'static>> {
    base_with(filler, SLOT_CAPS)
}

/// The deferred row SVC.ELF with `keys` (its grants included) between FIRST.ELF and LAST.ELF.
fn base_with(filler: &str, keys: &str) -> Box<Topology<'static>> {
    let text = format!(
        "{}[task.FIRST.ELF]\n{SLOT_CAPS}[task.SVC.ELF]\ninstall = \"deferred\"\nfilled_by = {filler}\nstart = true\n{keys}\
         [task.LAST.ELF]\n{SLOT_CAPS}",
        header()
    );
    let (t, r) = parse_with(SCHED, leak(text));
    assert_eq!(r, Ok(()));
    t
}

fn package(body: &str) -> &'static str {
    leak(format!("{}[task.SVC.ELF]\nstart = true\n{body}", header()))
}

fn digest_of(name: &[u8]) -> Option<[u8; 32]> {
    (name == b"SVC.ELF").then_some([7; 32])
}

fn fill_as(t: &mut Topology<'static>, signer: &'static [u8], text: &'static str) -> Result<(), ParseError> {
    parse_caps_filling(text.as_bytes(), t, &Fill { signer, digest_of: &digest_of })
}

const VENDOR: &str = "{ signer = \"vendor\" }";

fn slot_of(t: &Topology<'_>) -> usize {
    t.tasks().iter().position(|r| r.name.as_bytes() == b"SVC.ELF").unwrap()
}

#[test]
fn fill_replaces_row_in_place() {
    let mut t = base(VENDOR);
    let (len, slot) = (t.tasks_len(), slot_of(&t));
    assert_eq!(fill_as(&mut t, b"vendor", package(SLOT_CAPS)), Ok(()));
    assert_eq!((t.tasks_len(), slot_of(&t)), (len, slot));
    let row = &t.tasks()[slot];
    assert!(row.filled && row.install == InstallMode::Required && row.filled_by.is_none());
    assert_eq!(t.tasks().iter().filter(|r| r.name.as_bytes() == b"SVC.ELF").count(), 1);
    assert_eq!(t.caps_of(row).len(), 1);
    assert_eq!(t.fills_len(), 1);
    assert_eq!(t.fill_slot(0), Some(slot));
}

#[test]
fn fill_names_the_wrong_signer() {
    let mut t = base(VENDOR);
    let mark = t.checkpoint();
    assert_eq!(fill_as(&mut t, b"other", package(SLOT_CAPS)), Err(ParseError::FillRefused(FillWhy::Filler)));
    t.rollback(mark);
    assert_eq!(t.tasks()[slot_of(&t)].install, InstallMode::Deferred);
}

#[test]
fn fill_digest_must_match() {
    let hex = "07".repeat(32);
    let mut t = base(&format!("{{ image_sha256 = \"{hex}\" }}"));
    assert_eq!(fill_as(&mut t, b"anyone", package(SLOT_CAPS)), Ok(()));
    let hex = "08".repeat(32);
    let mut t = base(&format!("{{ image_sha256 = \"{hex}\" }}"));
    assert_eq!(fill_as(&mut t, b"anyone", package(SLOT_CAPS)), Err(ParseError::FillRefused(FillWhy::Filler)));
}

#[test]
fn fill_may_not_widen_grants() {
    for body in [
        "caps = [ { kind = \"node\", target = \"/fat\", perm = \"rw\" } ]\n",
        "caps = [ { kind = \"node\", target = \"/other\", perm = \"r\" } ]\n",
        "caps = [ { kind = \"node\", target = \"/fat\", perm = \"r\" }, { kind = \"node\", target = \"/x\", perm = \"r\" } ]\n",
    ] {
        let mut t = base(VENDOR);
        assert_eq!(fill_as(&mut t, b"vendor", package(body)), Err(ParseError::FillRefused(FillWhy::Envelope)), "{body}");
    }
    let mut t = base(VENDOR);
    assert_eq!(fill_as(&mut t, b"vendor", package("caps = []\n")), Ok(()), "fewer grants are fine");
}

#[test]
fn fill_may_not_change_row() {
    for key in ["instances = 4", "mem_pages = 100000", "priority = 1", "mem = \"locked\""] {
        let mut t = base(VENDOR);
        let body = format!("{key}\n{SLOT_CAPS}");
        assert_eq!(fill_as(&mut t, b"vendor", package(&body)), Err(ParseError::FillRefused(FillWhy::Envelope)), "{key}");
    }
}

/// What the supervisor and the timers do with the row is the slot's: a filler restates `restart` and `timer_slack`, and
/// runs no more instances than the slot, whatever their frames add up to.
///
/// Mutants `fill-restart-free`, `fill-slack-free`, `fill-instances-free`.
#[test]
fn fill_keeps_restart_and_slack() {
    let outside = Err(ParseError::FillRefused(FillWhy::Envelope));
    for key in ["restart = \"always\"", "restart = \"no\"", "timer_slack = true"] {
        let mut t = base(VENDOR);
        assert_eq!(fill_as(&mut t, b"vendor", package(&format!("{key}\n{SLOT_CAPS}"))), outside, "{key}");
    }
    let mut t = base(VENDOR);
    assert_eq!(fill_as(&mut t, b"vendor", package(&format!("restart = \"on-failure\"\ntimer_slack = false\n{SLOT_CAPS}"))), Ok(()));

    let slot = format!("mem_pages = 32\n{SLOT_CAPS}");
    let mut t = base_with(VENDOR, &slot);
    assert_eq!(fill_as(&mut t, b"vendor", package(&format!("instances = 4\nmem_pages = 8\n{SLOT_CAPS}"))), outside,
               "1 x 32 pages does not admit 4 x 8");
    let mut t = base_with(VENDOR, &format!("instances = 4\nmem_pages = 8\n{SLOT_CAPS}"));
    assert_eq!(fill_as(&mut t, b"vendor", package(&format!("instances = 2\nmem_pages = 8\n{SLOT_CAPS}"))), Ok(()), "fewer instances");
    let mut t = base_with(VENDOR, &format!("instances = 4\nmem_pages = 8\n{SLOT_CAPS}"));
    assert_eq!(fill_as(&mut t, b"vendor", package(&format!("instances = 1\nmem_pages = 32\n{SLOT_CAPS}"))), outside,
               "each instance's frames are bounded, not their product");
}

/// With the freezer a filler restates the slot's wake sources and closure and adds none: an equal entry is no repeated
/// row, a new one is outside the slot.
///
/// Mutants `fill-wake-free`, `fill-closure-free`.
#[test]
fn fill_restates_wake_sources() {
    host_needs!(azos_limits::SUSPEND_FREEZER, "CONFIG_SUSPEND_FREEZER=y");
    let irq = |thaws: &str| format!("caps = [ {{ kind = \"device\", target = \"irq.33\", perm = \"r\", thaws = \"{thaws}\" }} ]\n");
    let slot = format!("wake_closure = [\"SVC.ELF\"]\n{}", irq("FIRST.ELF"));
    let outside = Err(ParseError::FillRefused(FillWhy::Envelope));

    let mut t = base_with(VENDOR, &slot);
    let wakes = t.wakes().len();
    assert_eq!(fill_as(&mut t, b"vendor", package(&slot)), Ok(()), "the slot's own source and closure");
    assert_eq!(t.wakes().len(), wakes, "restated, not added");

    let mut t = base_with(VENDOR, &slot);
    assert_eq!(fill_as(&mut t, b"vendor", package(&irq("LAST.ELF"))), outside, "a source the slot never declared");
    let mut t = base_with(VENDOR, &slot);
    assert_eq!(fill_as(&mut t, b"vendor", package(&format!("wake_closure = [\"SVC.ELF\", \"LAST.ELF\"]\n{}", irq("FIRST.ELF")))),
               outside, "another closure");
    let mut t = base_with(VENDOR, &irq("FIRST.ELF"));
    assert_eq!(fill_as(&mut t, b"vendor", package(&slot)), outside, "a closure the slot has not");
    let mut t = base_with(VENDOR, &slot);
    assert_eq!(fill_as(&mut t, b"vendor", package("caps = [ { kind = \"device\", target = \"irq.33\", perm = \"r\" } ]\n")), Ok(()),
               "fewer sources");
}

#[test]
fn fill_preserves_cpu_share_ceiling() {
    host_needs!(azos_limits::SCHED_DOMAIN_SHARE, "CONFIG_SCHED_DOMAIN_SHARE=y");
    let slot_keys = "cpu_weight = 100\ncpu_max_us = 25000\ncpu_period_us = 100000\n";
    for keys in [
        "",
        "cpu_weight = 200\ncpu_max_us = 25000\ncpu_period_us = 100000\n",
        "cpu_weight = 100\ncpu_max_us = 50000\ncpu_period_us = 100000\n",
        "cpu_weight = 100\ncpu_max_us = 25000\ncpu_period_us = 50000\n",
        slot_keys,
    ] {
        let text = format!(
            "{}[task.SVC.ELF]\ninstall = \"deferred\"\nfilled_by = {VENDOR}\nstart = true\n{slot_keys}{SLOT_CAPS}",
            header()
        );
        let (mut t, result) = parse_with(SCHED, leak(text));
        assert_eq!(result, Ok(()));
        let expected = if keys == slot_keys { Ok(()) } else { Err(ParseError::FillRefused(FillWhy::Envelope)) };
        assert_eq!(fill_as(&mut t, b"vendor", package(&format!("{keys}{SLOT_CAPS}"))), expected, "{keys}");
    }
}

#[test]
fn fill_package_row_not_deferred() {
    let mut t = base(VENDOR);
    let body = format!("install = \"deferred\"\nfilled_by = {VENDOR}\n{SLOT_CAPS}");
    assert_eq!(fill_as(&mut t, b"vendor", package(&body)), Err(ParseError::FillRefused(FillWhy::Shape)));
}

#[test]
fn rollback_restores_deferred_row() {
    let mut t = base(VENDOR);
    let mark = t.checkpoint();
    let (len, slot) = (t.tasks_len(), slot_of(&t));
    assert_eq!(fill_as(&mut t, b"vendor", package(SLOT_CAPS)), Ok(()));
    t.rollback(mark);
    let row = &t.tasks()[slot];
    assert_eq!((t.tasks_len(), t.fills_len()), (len, 0));
    assert!(row.install == InstallMode::Deferred && !row.filled && row.filled_by.is_some());
}

#[test]
fn a_row_is_filled_once() {
    let mut t = base(VENDOR);
    assert_eq!(fill_as(&mut t, b"vendor", package(SLOT_CAPS)), Ok(()));
    assert_eq!(
        fill_as(&mut t, b"vendor", package(SLOT_CAPS)),
        Err(ParseError::Admission(AdmissionError::DuplicateTask))
    );
}

#[test]
fn plain_parse_keeps_duplicate_rule() {
    let mut t = base(VENDOR);
    assert_eq!(parse_caps(package(SLOT_CAPS).as_bytes(), &mut t), Err(ParseError::Admission(AdmissionError::DuplicateTask)));
}

#[test]
fn fills_are_limited() {
    let mut text = header();
    for i in 0..=FILLS_MAX {
        text.push_str(&format!("[task.S{i:02}.ELF]\ninstall = \"deferred\"\nfilled_by = {VENDOR}\n{SLOT_CAPS}"));
    }
    let (mut t, r) = parse_with(SCHED, leak(text));
    assert_eq!(r, Ok(()));
    let digest = |_: &[u8]| Some([7u8; 32]);
    for i in 0..=FILLS_MAX {
        let pkg = leak(format!("{}[task.S{i:02}.ELF]\n{SLOT_CAPS}", header()));
        let r = parse_caps_filling(pkg.as_bytes(), &mut t, &Fill { signer: b"vendor", digest_of: &digest });
        if i < FILLS_MAX {
            assert_eq!(r, Ok(()), "{i}");
        } else {
            assert_eq!(r, Err(ParseError::FillRefused(FillWhy::Room)));
        }
    }
}
