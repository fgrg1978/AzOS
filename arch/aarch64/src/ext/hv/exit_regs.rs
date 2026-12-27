// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The guest exit to EL2 read as data flow, from its first instruction to its `eret`: every general and SIMD register the host gets
//! back, and every system register the exit writes, holds a host value or zero, on every path through it.

const STUB: &str = include_str!("stub.rs");

/// Block words only the host writes. Every other word of the block is the guest's.
fn host_word(name: &str) -> bool {
    name.starts_with("host_") || matches!(name, "feat" | "nlr" | "prebits" | "bhb")
}

/// Read at EL2, `MPIDR_EL1` is the physical one: a guest's reads go to `VMPIDR_EL2`.
const HOST_SYSREGS: [&str; 1] = ["MPIDR_EL1"];

type Macro = (String, Vec<String>, Vec<String>);

fn bind(body: &[String], params: &[String], args: &[String]) -> Vec<String> {
    let mut order: Vec<usize> = (0..params.len()).collect();
    order.sort_by_key(|&k| core::cmp::Reverse(params[k].len()));
    body.iter()
        .map(|l| {
            let mut l = l.clone();
            for &k in &order {
                l = l.replace(&format!("\\{}", params[k]), &args[k]);
            }
            l.replace("\\()", "")
        })
        .collect()
}

fn expand(lines: &[String], macros: &[Macro]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let l = &lines[i];
        if let Some(head) = l.strip_prefix(".irp ") {
            let mut parts = head.split(',').map(|p| p.trim().to_string());
            let var = parts.next().expect("the .irp variable");
            let end = i + lines[i..].iter().position(|l| l == ".endr").expect(".endr");
            for v in parts {
                out.extend(expand(&bind(&lines[i + 1..end], core::slice::from_ref(&var), &[v]), macros));
            }
            i = end + 1;
            continue;
        }
        let word = l.split_whitespace().next().unwrap_or("");
        match macros.iter().find(|m| m.0 == word) {
            Some((_, params, body)) => {
                let args: Vec<String> =
                    l[word.len()..].split(',').map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).collect();
                assert_eq!(args.len(), params.len(), "{l}");
                out.extend(expand(&bind(body, params, &args), macros));
            }
            None => out.push(l.clone()),
        }
        i += 1;
    }
    out
}

/// The stub's assembly, comments dropped, macros and `.irp` expanded.
fn asm(stub: &str) -> Vec<String> {
    const OPEN: &str = "global_asm!(r#\"";
    let start = stub.find(OPEN).expect("the stub's assembly") + OPEN.len();
    let end = start + stub[start..].find("\"#,").expect("its end");
    let lines: Vec<String> = stub[start..end]
        .lines()
        .map(|l| l.split("//").next().unwrap_or("").trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    let (mut macros, mut rest, mut i) = (Vec::new(), Vec::new(), 0);
    while i < lines.len() {
        if let Some(head) = lines[i].strip_prefix(".macro ") {
            let (name, params) = head.split_once(' ').unwrap_or((head, ""));
            let params: Vec<String> = params.split(',').map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect();
            let end = i + lines[i..].iter().position(|l| l == ".endm").expect(".endm");
            macros.push((name.to_string(), params, lines[i + 1..end].to_vec()));
            i = end + 1;
        } else {
            rest.push(lines[i].clone());
            i += 1;
        }
    }
    expand(&rest, &macros)
}

fn operands(rest: &str) -> Vec<&str> {
    let (mut out, mut depth, mut from) = (Vec::new(), 0i32, 0);
    for (k, c) in rest.char_indices() {
        match c {
            '[' | '(' => depth += 1,
            ']' | ')' => depth -= 1,
            ',' if depth == 0 => {
                out.push(rest[from..k].trim());
                from = k + 1;
            }
            _ => {}
        }
    }
    if !rest[from..].trim().is_empty() {
        out.push(rest[from..].trim());
    }
    out
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Reg {
    X(usize),
    Q(usize),
    Sp,
    None,
}

fn reg(s: &str) -> Reg {
    if s == "sp" {
        return Reg::Sp;
    }
    match (s.chars().next(), s.get(1..).and_then(|t| t.parse::<usize>().ok())) {
        (Some('x' | 'w'), Some(k)) if k < 31 => Reg::X(k),
        (Some('q'), Some(k)) if k < 32 => Reg::Q(k),
        _ => Reg::None,
    }
}

/// The `{name}` of a memory operand or an immediate.
fn word(op: &str) -> Option<&str> {
    let a = op.find('{')?;
    let b = a + op[a..].find('}')?;
    Some(&op[a + 1..b])
}

fn base(mem: &str) -> Reg {
    reg(mem.trim_start_matches('[').split([',', ']']).next().unwrap_or("").trim())
}

/// Which registers may hold a guest value. `ptr[k]`: `Some("")` when `xk` is the block's address, `Some(word)` when it is that word's.
#[derive(Clone, PartialEq)]
struct State {
    x: u32,
    q: u32,
    ptr: Vec<Option<String>>,
}

impl State {
    fn guest() -> Self {
        State { x: (1 << 31) - 1, q: u32::MAX, ptr: vec![None; 31] }
    }

    fn join(&mut self, o: &State) -> bool {
        let before = self.clone();
        self.x |= o.x;
        self.q |= o.q;
        for (a, b) in self.ptr.iter_mut().zip(&o.ptr) {
            if a != b {
                *a = None;
            }
        }
        *self != before
    }

    fn guest_in(&self, r: Reg) -> bool {
        match r {
            Reg::X(k) => (self.x >> k) & 1 != 0,
            Reg::Q(k) => (self.q >> k) & 1 != 0,
            Reg::Sp | Reg::None => false,
        }
    }

    fn set(&mut self, r: Reg, guest: bool, ptr: Option<String>) {
        match r {
            Reg::X(k) => {
                self.x = (self.x & !(1 << k)) | (u32::from(guest) << k);
                self.ptr[k] = ptr;
            }
            Reg::Q(k) => self.q = (self.q & !(1 << k)) | (u32::from(guest) << k),
            Reg::Sp | Reg::None => {}
        }
    }

    /// A load through `mem` brings a guest value unless it reads a host word of the block.
    fn loads_guest(&self, mem: &str) -> bool {
        let Reg::X(k) = base(mem) else { return true };
        if self.guest_in(Reg::X(k)) {
            return true;
        }
        match self.ptr[k].as_deref() {
            Some("") => !word(mem).is_some_and(host_word),
            Some(w) => !host_word(w),
            None => true,
        }
    }
}

fn split(line: &str) -> (&str, &str) {
    line.split_once(char::is_whitespace).map_or((line, ""), |(m, r)| (m, r.trim()))
}

fn step(s: &mut State, line: &str, bad: &mut Vec<String>) {
    let (m, rest) = split(line);
    let o = operands(rest);
    match m {
        _ if line.ends_with(':') || m.starts_with('.') => {}
        "mov" => {
            let src = reg(o[1]);
            let ptr = match src {
                Reg::X(k) => s.ptr[k].clone(),
                Reg::Sp => Some(String::new()),
                _ => None,
            };
            let guest = s.guest_in(src);
            if reg(o[0]) == Reg::Sp && guest {
                bad.push(line.to_string());
            }
            s.set(reg(o[0]), guest, ptr);
        }
        "movz" => s.set(reg(o[0]), false, None),
        "movk" | "cmp" | "tst" | "str" | "stp" | "dsb" | "isb" | "hint" | "eret" | "b" | "tbz" | "tbnz" | "cbz" | "cbnz" => {}
        _ if m.starts_with("b.") => {}
        "mrs" => s.set(reg(o[0]), !HOST_SYSREGS.contains(&o[1]), None),
        "msr" if s.guest_in(reg(o[1])) => bad.push(line.to_string()),
        "msr" => {}
        "ldr" => {
            let guest = s.loads_guest(o[1]);
            s.set(reg(o[0]), guest, None);
        }
        "ldp" => {
            let guest = s.loads_guest(o[2]);
            s.set(reg(o[0]), guest, None);
            s.set(reg(o[1]), guest, None);
        }
        "add" | "sub" | "subs" | "and" | "ands" | "orr" | "eor" | "bic" | "lsl" | "lsr" => {
            let a = reg(o[1]);
            let guest = s.guest_in(a) || o.get(2).is_some_and(|b| s.guest_in(reg(b)));
            let ptr = match a {
                Reg::X(k) if m == "add" && s.ptr[k].as_deref() == Some("") => o.get(2).and_then(|b| word(b)).map(str::to_string),
                _ => None,
            };
            s.set(reg(o[0]), guest, ptr);
        }
        // SMCCC 1.1: x0-x3 come back with the firmware's results, x4-x17 as they were.
        "smc" => (0..4).for_each(|k| s.set(Reg::X(k), false, None)),
        _ => panic!("the exit runs an instruction this reading does not model: {line}"),
    }
}

fn successors(lines: &[String], i: usize) -> Vec<usize> {
    let (m, rest) = split(&lines[i]);
    let target = |t: &str| -> usize {
        if t == ". + 4" {
            return i + 1;
        }
        if let Some(n) = t.strip_suffix('f').filter(|n| n.parse::<u32>().is_ok()) {
            let label = format!("{n}:");
            return i + 1 + lines[i + 1..].iter().position(|x| *x == label).expect("a forward local label");
        }
        let label = format!("{t}:");
        lines.iter().position(|x| *x == label).unwrap_or_else(|| panic!("{}: a branch out of the exit", lines[i]))
    };
    match m {
        "eret" => vec![],
        "b" => vec![target(rest)],
        "tbz" | "tbnz" | "cbz" | "cbnz" => vec![i + 1, target(operands(rest).last().expect("a target"))],
        _ if m.starts_with("b.") => vec![i + 1, target(rest)],
        _ => vec![i + 1],
    }
}

/// What may still hold a guest value at the exit's `eret`, and the writes of a guest value outside the block.
struct Leak {
    x: u32,
    q: u32,
    bad: Vec<String>,
}

fn exit_leaks(stub: &str) -> Leak {
    let all = asm(stub);
    let from = all.iter().position(|l| l == "azos_hv_gexit_sync:").expect("the synchronous exit");
    let to = from + all[from..].iter().position(|l| l == "eret").expect("its eret");
    let lines = &all[from..=to];
    let common = lines.iter().position(|l| l == "azos_hv_gexit:").expect("the common exit");
    let mut at: Vec<Option<State>> = vec![None; lines.len()];
    at[0] = Some(State::guest());
    at[common] = Some(State::guest());
    let (mut work, mut bad) = (vec![0, common], Vec::new());
    while let Some(i) = work.pop() {
        let mut s = at[i].clone().expect("a state");
        step(&mut s, &lines[i], &mut bad);
        for n in successors(lines, i) {
            let changed = match at[n].as_mut() {
                Some(t) => t.join(&s),
                None => true,
            };
            if at[n].is_none() {
                at[n] = Some(s.clone());
            }
            if changed {
                work.push(n);
            }
        }
    }
    bad.sort();
    bad.dedup();
    let end = at[lines.len() - 1].clone().expect("the eret is reached");
    Leak { x: end.x, q: end.q, bad }
}

fn names(mask: u32, prefix: char) -> Vec<String> {
    (0..32).filter(|k| (mask >> k) & 1 != 0).map(|k| format!("{prefix}{k}")).collect()
}

#[test]
fn guest_exit_hands_the_host_no_guest_value() {
    let l = exit_leaks(STUB);
    assert!(l.x == 0 && l.q == 0 && l.bad.is_empty(), "registers {:?} {:?}, writes {:?}", names(l.x, 'x'), names(l.q, 'q'), l.bad);
}

/// Each puts one leak back into the exit; the reading must see every one.
const MUTANTS: [(&str, &str, &str); 5] = [
    ("    mov     \\reg, xzr", "    mov     \\reg, \\reg", "the general registers kept"),
    ("    mov     x1, xzr\n", "", "x1 kept at the guest's x9"),
    (".Lazos_bhb_done:\n    mov     x0, xzr", ".Lazos_bhb_done:\n    mov     x0, x0", "x0 kept at ESR_EL2"),
    ("    add     x3, x2, #{host_fp}\n    azos_fp_load x3", "    add     x3, x2, #{fp}\n    azos_fp_load x3", "the guest's SIMD registers loaded"),
    ("    ldr     x4, [x2, #{host_hcr}]\n    msr     HCR_EL2, x4", "    ldr     x4, [x2, #{hcr}]\n    msr     HCR_EL2, x4", "a guest word into HCR_EL2"),
];

#[test]
fn guest_exit_reading_sees_each_leak() {
    for (from, to, what) in MUTANTS {
        assert_eq!(STUB.matches(from).count(), 1, "{what}: the stub changed");
        let l = exit_leaks(&STUB.replacen(from, to, 1));
        assert!(l.x != 0 || l.q != 0 || !l.bad.is_empty(), "{what}: not seen");
    }
}
