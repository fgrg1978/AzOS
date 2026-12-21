// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's reclaim sources cannot be built on the host, so the source is read: every one asks the one pin predicate
//! (`boot::swap::pins_memory`, a locked row or a task in a real-time class), none the locked row alone.
//! Canary: a source turned back to `domain::mem_locked(key)`.

const RECLAIM: &str = include_str!("../../../../kernel/src/tasks/reclaim.rs");
const SWAP: &str = include_str!("../../../../kernel/src/boot/swap.rs");

fn code(src: &str) -> String {
    src.lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n")
}

fn body<'a>(src: &'a str, head: &str) -> &'a str {
    let rest = src.split(head).nth(1).unwrap_or_else(|| panic!("no `{head}`"));
    let open = rest.find('{').expect("a body");
    let mut depth = 0;
    for (i, c) in rest[open..].char_indices() {
        depth += match c {
            '{' => 1,
            '}' => -1,
            _ => 0,
        };
        if depth == 0 {
            return &rest[open..open + i + 1];
        }
    }
    panic!("`{head}` never closes");
}

#[test]
fn sources_ask_the_pin_predicate() {
    let r = code(RECLAIM);
    assert!(!r.contains("mem_locked("), "a source asks the locked row alone");
    for (what, head) in [("compress", "fn storm("), ("age", "fn age_all("), ("purge", "fn purge(")] {
        assert!(body(&r, head).contains("pins_memory"), "{what} does not ask the pin predicate");
    }
    let swap = body(&r, "fn swap(&mut self)");
    assert!(swap.contains("note_pinned_domains()"), "swap is not told which Domains are pinned before it picks");
    assert!(body(&r, "fn note_pinned_domains(").contains("note_pins"), "the swap answer is never refreshed");
}

#[test]
fn pin_covers_rt_and_swap() {
    let s = code(SWAP);
    let p = body(&s, "fn pins_memory(");
    assert!(p.contains("mem_locked(") && p.contains("domain_pinning_task("), "{p}");
    assert!(body(&s, "fn pinned(").contains("slot_pinned("), "swap reads only the locked row");
    assert!(body(&s, "fn slot_pinned(").contains("RT_PINNED"), "the slot answer ignores the refreshed table");
}
