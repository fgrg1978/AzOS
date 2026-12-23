// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The calls a package declares for a program: signed beside the program's digest, never past the ceiling.

use azos_abi::invoke::{LOG_CONSOLE_WRITE, NET_CONNECT};
use azos_abi::syscall_nr::{SYS_INVOKE, SYS_SPAWN_EX, SYS_YIELD};
use azos_pkg::{MetaError, Meta, Package, Refusal};

use super::*;

fn dev() -> Device0 {
    Device0::with_signers(&signer_text("acme", &author(), CEILING))
}

/// `Spec::acme` with `lines` in its image's section, in a metadata of minor `minor`.
fn declaring(minor: u32, lines: &str) -> Vec<u8> {
    let s = Spec::acme();
    let meta = s.meta().replacen("format = 1\n", &format!("format = \"1.{minor}\"\n"), 1).replacen("[image.ACME.ELF]\n", &format!("[image.ACME.ELF]\n{lines}"), 1);
    let images: Vec<u8> = s.images.iter().flat_map(|(_, d)| d.clone()).collect();
    let sig = author().sign(&azos_pkg::message(1, meta.as_bytes(), s.rows.as_bytes())).to_bytes();
    assemble(1, author().verifying_key().as_bytes(), &sig, meta.as_bytes(), s.rows.as_bytes(), &images)
}

/// What a package declares is read as written, and a list with a repeated, unordered or malformed number is refused, as is the key
/// in a file older than it.
#[test]
fn declared_calls_are_read() {
    let of = |minor, lines: &str| {
        let b = declaring(minor, lines);
        let p = Package::parse(&b).unwrap();
        Meta::parse(p.meta).map(|m| (m.images()[0].syscalls.map(|c| c.iter().collect::<Vec<_>>()), m.images()[0].ops.map(|c| c.iter().collect::<Vec<_>>())))
    };
    assert_eq!(of(5, ""), Ok((None, None)));
    assert_eq!(of(5, "syscalls = [2, 8,20]\nops = []\n"), Ok((Some(vec![2, 8, 20]), Some(vec![]))));
    assert_eq!(of(4, "ops = [1]\n"), Err(MetaError::Unknown), "an older file");
    assert_eq!(of(5, "ops = [1]\nops = [1]\n"), Err(MetaError::Repeated));
    for bad in ["8", "[8", "[8,8]", "[9, 8]", "[8,]", "[,]", "[08]", "[-1]", "[65536]", "[\"8\"]"] {
        assert_eq!(of(5, &format!("syscalls = {bad}\n")), Err(MetaError::Value), "{bad}");
    }
}

/// A package that asks for a call past the ceiling is refused by name, before its rows are read; one that gives calls up is admitted.
/// Mutant `package-profile-past-ceiling`.
#[test]
fn call_past_ceiling_refused() {
    let d = dev();
    let ok = format!("syscalls = [{SYS_YIELD}, {SYS_INVOKE}]\nops = [{LOG_CONSOLE_WRITE}]\n");
    let ok = if SYS_YIELD < SYS_INVOKE { ok } else { format!("syscalls = [{SYS_INVOKE}, {SYS_YIELD}]\nops = [{LOG_CONSOLE_WRITE}]\n") };
    assert!(install(&declaring(5, &ok), &d).is_ok());
    assert_eq!(install(&declaring(5, &format!("syscalls = [{SYS_SPAWN_EX}]\n")), &d), Err(Refusal::Profile(0)));
    assert_eq!(install(&declaring(5, &format!("ops = [{NET_CONNECT}]\n")), &d), Err(Refusal::Profile(0)));
    assert_eq!(Refusal::Profile(3).code(), 29 << 24 | 3);
}

/// The declaration is bound to the program: it is signed in the section that states the digest, so neither goes with another.
#[test]
fn declaration_bound_to_its_digest() {
    let d = dev();
    let good = declaring(5, "ops = []\n");
    let p = Package::parse(&good).unwrap();
    let text = core::str::from_utf8(p.meta).unwrap();
    let digest = text.split("sha256 = \"").nth(2).and_then(|t| t.split('"').next()).expect("the image's digest");
    let other = text.replacen(digest, &"ab".repeat(32), 1);
    let sig: [u8; 64] = author().sign(&azos_pkg::message(1, text.as_bytes(), p.rows)).to_bytes();
    let forged = assemble(1, author().verifying_key().as_bytes(), &sig, other.as_bytes(), p.rows, p.images);
    assert_eq!(install(&forged, &d), Err(Refusal::Signature), "another digest under the old signature");
    let sig = author().sign(&azos_pkg::message(1, other.as_bytes(), p.rows)).to_bytes();
    let resigned = assemble(1, author().verifying_key().as_bytes(), &sig, other.as_bytes(), p.rows, p.images);
    assert_eq!(install(&resigned, &d), Err(Refusal::Images(0)), "a digest the program does not have");
}
