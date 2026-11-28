// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Every `iretq`/`sysretq` of `trap_entry.S` that can reach ring 3 runs
//! `VERW_ON_EXIT` last in its block (only `swapgs` may follow it).

const ASM: &str = include_str!("../../../../kernel/src/entry/x86_64/asm/trap_entry.S");
const RING0_ONLY: &[&str] = &["ret_kernel"];

struct Exit {
    label: String,
    line: usize,
    tail: Vec<String>,
}

fn exits() -> Vec<Exit> {
    let mut out = Vec::new();
    let mut label = String::new();
    let mut block: Vec<String> = Vec::new();
    for (i, raw) in ASM.lines().enumerate() {
        let code = raw.split("//").next().unwrap_or("").trim();
        let first = code.split_whitespace().next().unwrap_or("");
        let mut rest = code;
        if let Some(name) = first.strip_suffix(':') {
            if name.chars().all(|c| c.is_ascii_digit()) {
                block.clear();
            } else {
                label = name.to_string();
            }
            rest = code[first.len()..].trim();
        }
        if rest.is_empty() || rest.starts_with('.') {
            continue;
        }
        let op = rest.split_whitespace().next().unwrap_or("");
        if op == "iretq" || op == "sysretq" {
            out.push(Exit { label: label.clone(), line: i + 1, tail: block.clone() });
            block.clear();
        } else if op == "jmp" {
            block.clear();
        } else {
            block.push(op.to_string());
        }
    }
    out
}

#[test]
fn every_return_to_ring3_clears_cpu_buffers_last() {
    let all = exits();
    let checked: Vec<&Exit> = all.iter().filter(|e| !RING0_ONLY.contains(&e.label.as_str())).collect();
    let ist = checked.iter().find(|e| e.label == "ist_common").expect("ist_common exit not found");
    assert!(
        !ist.tail.iter().any(|op| op.starts_with("test") || op.starts_with("cmp")),
        "ist_common must clear unconditionally: a kernel-interrupted NMI can return to ring 3 after the clear: {:?}",
        ist.tail
    );
    assert_eq!(all.len(), checked.len() + RING0_ONLY.len(), "one ring-0 exit per exempt label");
    assert!(checked.len() >= 4, "found only {} ring-3 exits", checked.len());
    for e in checked {
        let at = e.tail.iter().rposition(|op| op == "VERW_ON_EXIT");
        let after = at.map(|p| &e.tail[p + 1..]);
        assert!(
            after.is_some_and(|ops| ops.iter().all(|op| op == "swapgs")),
            "trap_entry.S:{} ({}): exit without VERW_ON_EXIT last: {:?}",
            e.line,
            e.label,
            e.tail
        );
    }
}
