// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Isa {
    Aarch64,
    X86_64,
}

impl Isa {
    fn is_pad(self, ins: &str) -> bool {
        let ins = ins.trim();
        match self {
            // HINT #34/#36/#38 are `bti c`/`j`/`jc`. The `bti` mnemonic also covers bare `bti`.
            Isa::Aarch64 => {
                let ins = ins.split_whitespace().collect::<Vec<_>>().join(" ");
                ins.starts_with("bti") || ["hint #34", "hint #36", "hint #38"].iter().any(|h| ins.starts_with(h))
            }
            Isa::X86_64 => ins.starts_with("endbr64"),
        }
    }
}

/// One global symbol without a pad that is not exempt.
#[derive(Debug, PartialEq, Eq)]
pub struct Missing {
    pub symbol: String,
    pub line: usize,
    pub found: String,
}

fn asm_line(raw: &str) -> String {
    let mut s = raw.trim();
    // `global_asm!` lines look like `"  .globl foo",` or `"foo:",`.
    if let Some(r) = s.strip_prefix('"') {
        s = r.trim_end_matches(',').trim_end().trim_end_matches('"');
    }
    let s = s.trim_end_matches("\\n").trim_end_matches("\\n\\");
    // `#` starts a comment only at the beginning of a line. Mid-line it is an aarch64 immediate.
    let s = match s.find("//") {
        Some(i) => &s[..i],
        None => s,
    };
    let s = s.trim();
    if s.starts_with('#') || s.starts_with(';') {
        return String::new();
    }
    s.to_string()
}

struct Sections {
    cur: bool,
    stack: Vec<bool>,
}

impl Sections {
    fn exec_of(line: &str) -> Option<bool> {
        let l = line.trim();
        let name_exec = |name: &str, flags: Option<&str>| match flags {
            Some(f) => f.contains('x'),
            None => name.starts_with(".text"),
        };
        for dir in [".section", ".pushsection"] {
            if let Some(rest) = l.strip_prefix(dir) {
                if !rest.starts_with(' ') && !rest.starts_with('\t') {
                    continue;
                }
                let mut it = rest.trim().splitn(3, ',');
                let name = it.next().unwrap_or("").trim();
                let flags = it.next().map(|f| f.trim().trim_matches('"'));
                return Some(name_exec(name, flags));
            }
        }
        match l.split_whitespace().next() {
            Some(".text") => Some(true),
            Some(".data") | Some(".bss") | Some(".rodata") => Some(false),
            _ => None,
        }
    }
}

/// Globals in executable 64-bit code whose first instruction is not a landing pad.
pub fn scan(text: &str, isa: Isa, exempt: &BTreeSet<&str>) -> Vec<Missing> {
    check(text, isa, exempt).1
}

/// [`scan`], plus every global the walk actually looked at.
pub fn check(text: &str, isa: Isa, exempt: &BTreeSet<&str>) -> (Vec<String>, Vec<Missing>) {
    let mut checked = Vec::new();
    let lines: Vec<(usize, String)> = text.lines().enumerate().map(|(n, l)| (n + 1, asm_line(l))).collect();
    // One `.globl` can name several symbols.
    let mut globals = BTreeSet::new();
    for (_, l) in &lines {
        for dir in [".globl", ".global"] {
            if let Some(rest) = l.strip_prefix(dir) {
                if rest.starts_with(' ') || rest.starts_with('\t') {
                    for n in rest.split(',') {
                        let n = n.trim().trim_matches('"');
                        if !n.is_empty() {
                            globals.insert(n.to_string());
                        }
                    }
                }
            }
        }
    }
    let mut sec = Sections { cur: true, stack: Vec::new() };
    let mut mode64 = true;
    let mut out = Vec::new();
    for (i, (lineno, l)) in lines.iter().enumerate() {
        if l.starts_with(".code16") || l.starts_with(".code32") {
            mode64 = false;
        } else if l.starts_with(".code64") {
            mode64 = true;
        }
        if l.starts_with(".pushsection") {
            sec.stack.push(sec.cur);
        }
        if l.starts_with(".popsection") {
            sec.cur = sec.stack.pop().unwrap_or(true);
        }
        if let Some(e) = Sections::exec_of(l) {
            sec.cur = e;
        }
        let Some(name) = l.strip_suffix(':') else { continue };
        let name = name.trim();
        if !globals.contains(name) || !sec.cur || !mode64 || exempt.contains(name) {
            continue;
        }
        checked.push(name.to_string());
        let mut found = String::from("<end of file>");
        for (_, nl) in lines.iter().skip(i + 1) {
            let nl = nl.as_str();
            // Skip blanks, directives, and a second label on the same entry.
            if nl.is_empty() || nl.starts_with('.') || nl.ends_with(':') {
                continue;
            }
            found = nl.to_string();
            break;
        }
        if !isa.is_pad(&found) {
            out.push(Missing { symbol: name.to_string(), line: *lineno, found });
        }
    }
    (checked, out)
}

/// The canary rows: blank the pad after `label` so the scan must name that symbol.
pub fn without_pad_after(text: &str, label: &str, isa: Isa) -> String {
    let mut seen = false;
    let mut done = false;
    text.lines()
        .map(|l| {
            if !seen && l.trim() == label {
                seen = true;
            } else if seen && !done && isa.is_pad(&asm_line(l)) {
                done = true;
                return String::new();
            }
            l.to_string()
        })
        .collect::<Vec<_>>()
        .join("\n")
}
