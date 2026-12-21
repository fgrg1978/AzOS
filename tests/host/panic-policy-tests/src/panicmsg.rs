// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The crash-log entry's tail and the report's message line: bounded, valid UTF-8, no Display code on the reset path.

#[path = "../../../../crates/core/recovery/src/panicmsg.rs"]
mod pm;

use core::cell::Cell;
use core::fmt;
use core::panic::Location;
use pm::{reset_line, tail, OverflowNote, NO_SLOT, OVERFLOW, WITHHELD};

/// Counts its Display calls: a Display that waits on a lock a parked CPU holds would hang the reset path there.
struct Recorder<'a>(&'a Cell<u32>);

impl fmt::Display for Recorder<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.set(self.0.get() + 1);
        f.write_str("ran")
    }
}

fn at(loc: &Location<'_>) -> String {
    format!(" at {}:{}", loc.file(), loc.line())
}

fn written(buf: &[u8], pos: usize, n: usize) -> &str {
    core::str::from_utf8(&buf[pos..pos + n]).unwrap()
}

#[test]
fn reset_entry_skips_display() {
    let calls = Cell::new(0);
    let loc = Location::caller();
    let mut buf = [0u8; 128];
    let n = tail(&mut buf, 3, Some(loc), &format_args!("[RT-IO] {}", Recorder(&calls)), false);
    assert_eq!(calls.get(), 0);
    assert_eq!(written(&buf, 3, n), format!("{}\n", at(loc)));
}

#[test]
fn contained_entry_formats_message() {
    let calls = Cell::new(0);
    let loc = Location::caller();
    let mut buf = [0u8; 128];
    let n = tail(&mut buf, 0, Some(loc), &format_args!("[RT-IO] {}", Recorder(&calls)), true);
    assert_eq!(calls.get(), 1);
    assert_eq!(written(&buf, 0, n), format!("{} [RT-IO] ran\n", at(loc)));
}

#[test]
fn reset_entry_keeps_literal_message() {
    let loc = Location::caller();
    let mut buf = [0u8; 128];
    let n = tail(&mut buf, 0, Some(loc), &format_args!("explicit panic"), false);
    assert_eq!(written(&buf, 0, n), format!("{} explicit panic\n", at(loc)));
}

#[test]
fn format_args_message_lands_verbatim() {
    let mut buf = [0u8; 128];
    buf[..4].copy_from_slice(b"at: ");
    let pc = std::hint::black_box(0x8020_1abcu64);
    let n = tail(&mut buf, 4, None, &format_args!("kernel stack overflow: pc {pc:#x}, depth {}", 42), true);
    assert_eq!(written(&buf, 4, n), " kernel stack overflow: pc 0x80201abc, depth 42\n");
    assert_eq!(&buf[..4], b"at: ");
}

#[test]
fn reset_line_withholds_arguments_message() {
    let calls = Cell::new(0);
    assert_eq!(reset_line(&format_args!("tid {}", Recorder(&calls))), WITHHELD);
    assert_eq!(calls.get(), 0);
    assert_eq!(reset_line(&format_args!("explicit panic")), "explicit panic");
}

#[test]
fn long_message_ends_with_newline() {
    let mut buf = [0xAAu8; 32];
    let pos = 10;
    let n = tail(&mut buf, pos, None, &format_args!("{}-{}", "x".repeat(40), 7), true);
    assert_eq!(pos + n, 32);
    assert_eq!(buf[pos], b' ');
    assert!(buf[pos + 1..31].iter().all(|&b| b == b'x'));
    assert_eq!(buf[31], b'\n');
}

#[test]
fn last_byte_writes_newline_only() {
    let mut buf = [0u8; 16];
    assert_eq!(tail(&mut buf, 15, None, &format_args!("abc"), true), 1);
    assert_eq!(buf[15], b'\n');
    assert_eq!(tail(&mut buf, 16, None, &format_args!("abc"), true), 0);
    assert_eq!(tail(&mut buf, 99, None, &format_args!("abc"), true), 0);
}

#[test]
fn multibyte_cut_stops_before() {
    // 5 bytes of room: " ab" then 'é' (2 bytes) fits, the 3-byte '€' does not.
    let mut buf = [0u8; 6];
    let n = tail(&mut buf, 0, None, &format_args!("ab{}{}", 'é', '€'), true);
    assert_eq!(written(&buf, 0, n), " abé\n");
}

#[test]
fn nothing_lands_after_cut_piece() {
    // "€" is cut away; the later "z" would fit in the byte left but must not follow the gap.
    let mut buf = [0u8; 5];
    let n = tail(&mut buf, 0, None, &format_args!("ab{}{}", '€', 'z'), true);
    assert_eq!(written(&buf, 0, n), " ab\n");
}

struct Swallows;

impl fmt::Display for Swallows {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        assert!(f.write_str("abc€").is_err());
        f.write_str("z")
    }
}

#[test]
fn display_ignoring_cut_cannot_splice() {
    let mut buf = [0u8; 6];
    let n = tail(&mut buf, 0, None, &format_args!("{}", Swallows), true);
    assert_eq!(written(&buf, 0, n), " abc\n");
}

fn line_of(note: &OverflowNote, hart: usize, room: usize) -> String {
    let mut buf = vec![0u8; room];
    let n = note.line(hart, &mut buf);
    String::from_utf8(buf[..n].to_vec()).unwrap()
}

#[test]
fn overflow_note_prints_stack_end() {
    let note = OverflowNote::new();
    note.note(1, 0xffff_ffe2_b751_4894, 0xffff_ffbf_c000_fff0, 7, 0xffff_ffbf_c000_ffff);
    assert_eq!(line_of(&note, 1, 128),
               "pc 0xffffffe2b7514894, sp 0xffffffbfc000fff0, below the stack of slot 7, fault at 0xffffffbfc000ffff");
}

#[test]
fn overflow_note_stays_in_window() {
    let note = OverflowNote::new();
    note.note(0, 0x10, 0x20, NO_SLOT, 0x30);
    assert_eq!(line_of(&note, 0, 128), "pc 0x10, sp 0x20, no stack slot, fault at 0x30");
}

#[test]
fn note_is_overflowing_harts_alone() {
    let note = OverflowNote::new();
    assert_eq!(line_of(&note, 0, 128), "");
    note.note(2, 1, 2, 3, 4);
    assert_eq!(line_of(&note, 0, 128), "");
    assert_ne!(line_of(&note, 2, 128), "");
}

#[test]
fn first_overflow_keeps_its_note() {
    let note = OverflowNote::new();
    note.note(1, 0xa, 0xb, 1, 0xc);
    note.note(2, 0xd, 0xe, 2, 0xf);
    assert_eq!(line_of(&note, 2, 128), "");
    assert_eq!(line_of(&note, 1, 128), "pc 0xa, sp 0xb, below the stack of slot 1, fault at 0xc");
}

#[test]
fn overflow_line_cut_to_buffer() {
    let note = OverflowNote::new();
    note.note(0, usize::MAX, usize::MAX, 5, usize::MAX);
    let full = line_of(&note, 0, 128);
    for room in 0..full.len() {
        let cut = line_of(&note, 0, room);
        assert!(cut.len() <= room);
        assert!(full.starts_with(&cut), "{cut:?} is not a prefix of {full:?}");
    }
}

/// The text of `fn name(` up to the closing brace at column 0.
fn body<'a>(src: &'a str, name: &str) -> &'a str {
    let at = src.find(&format!("fn {name}(")).unwrap_or_else(|| panic!("fn {name} not found"));
    let rest = &src[at..];
    &rest[..rest.find("\n}\n").unwrap_or(rest.len())]
}

/// Every report that prints claims the console before it quiesces, with or without `PANIC_QUIESCE`.
fn claims_before_quiesce(src: &str, name: &str) -> bool {
    let b = body(src, name);
    matches!((b.find("claim_console();"), b.find("quiesce(hart)")), (Some(c), Some(q)) if c < q)
}

const PANIC_RS: &str = include_str!("../../../../kernel/src/panic.rs");
const OVERFLOW_RS: &str = include_str!("../../../../kernel/src/entry/kstack_overflow.rs");

#[test]
fn panic_and_halt_claim_console() {
    assert!(claims_before_quiesce(PANIC_RS, "panic"));
    assert!(claims_before_quiesce(PANIC_RS, "halt_begin"));
}

#[test]
fn halt_skipping_claim_is_caught() {
    let without = PANIC_RS.replacen("    freeze();\n    claim_console();\n    if let Some(stop)", "    freeze();\n    if let Some(stop)", 1);
    assert_ne!(without, PANIC_RS);
    assert!(!claims_before_quiesce(&without, "halt_begin"));
    let late = PANIC_RS.replacen("    claim_console();\n    if let Some(stop)", "    let s = quiesce(hart);\n    claim_console();\n    if let Some(stop)", 1);
    assert!(!claims_before_quiesce(&late, "halt_begin"));
}

/// The reset path withholds a message with arguments, so the overflow's panic message is a bare literal.
fn overflow_panic_is_literal(src: &str) -> bool {
    let at = src.find("panic!(").expect("the overflow trap panics");
    let args = &src[at + "panic!(".len()..];
    let args = &args[..args.find(");").unwrap()];
    args.starts_with('"') && args.ends_with('"') && !args.contains('{') && !args[1..args.len() - 1].contains('"')
}

#[test]
fn overflow_message_is_literal() {
    assert!(overflow_panic_is_literal(OVERFLOW_RS));
    assert_eq!(reset_line(&format_args!("kernel stack overflow")), "kernel stack overflow");
}

#[test]
fn overflow_message_with_args_caught() {
    let formatted = OVERFLOW_RS.replacen("panic!(\"kernel stack overflow\")", "panic!(\"kernel stack overflow: pc {:#x}\", pc)", 1);
    assert_ne!(formatted, OVERFLOW_RS);
    assert!(!overflow_panic_is_literal(&formatted));
}

#[test]
fn trap_stores_note_report_prints() {
    assert_eq!(line_of(&OVERFLOW, 0, 128), "", "no overflow yet: the report prints no detail line");
    assert!(OVERFLOW_RS.contains("OVERFLOW.note(ARCH.hart_id(), pc, sp, slot, addr);"));
    assert!(body(PANIC_RS, "panic").contains("OVERFLOW.line(hart, &mut detail)"));
    assert!(!body(&PANIC_RS.replacen("OVERFLOW.line(hart", "OVERFLOW.line(usize::MAX", 1), "panic").contains("OVERFLOW.line(hart"));
}
