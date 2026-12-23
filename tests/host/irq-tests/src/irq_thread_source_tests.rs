// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The binds of the kernel's irq threads (`kernel/src/irq_thread.rs`), read from the source: the kernel crate builds for no host.

fn code() -> String {
    include_str!("../../../../kernel/src/irq_thread.rs").lines().map(|l| l.split("//").next().unwrap()).collect::<Vec<_>>().join("\n")
}

fn body<'a>(code: &'a str, name: &str) -> &'a str {
    let at = code.find(name).unwrap_or_else(|| panic!("{name} is gone"));
    let end = code[at..].find("\n}").unwrap_or_else(|| panic!("{name} does not end"));
    &code[at..at + end]
}

/// A line is bound once, whether its driver's late registration or the scan of the thread that starts finds it first: a second bind starts
/// a new era, and an edge the first one had pending is never raised again. The claim goes back with the line and with a refused bind.
///
/// Mutants `irq-thread-binds-twice`, `irq-thread-claim-kept`.
#[test]
fn kernel_line_is_bound_once() {
    let code = code();
    let bind = body(&code, "fn bind(");
    let claim = bind.find("if !claim(line) {").expect("a bind without a claim");
    assert!(claim < bind.find("Host::bind(").expect("no bind"), "the claim comes after the bind");
    assert!(bind[bind.find("Err(e) =>").expect("no refusal")..].contains("unclaim(line);"), "a refused bind keeps the claim");
    let gone = body(&code, "fn unregister(");
    let unbound = gone.find("Host::unbind(").expect("no unbind");
    assert!(gone[unbound..].contains("unclaim(line);"), "the claim is not given back after the unbind");
    assert_eq!(code.matches("Host::bind(").count(), 1, "a bind that asks no claim");
    assert!(body(&code, "fn claim(").contains("fetch_or("), "two CPUs can both hold the claim");
}
