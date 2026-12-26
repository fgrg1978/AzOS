// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The refusals of `expand`, one exact message each, each with an accepting
//! twin that differs only in the offending item (so a refusal is the rule's,
//! not an accident of the fixture).

use super::expand;
use proc_macro2::TokenStream;
use std::str::FromStr;

const ATTR: &str = "id = 7, level = 1";

fn ts(s: &str) -> TokenStream {
    TokenStream::from_str(s).unwrap()
}

/// The expansion's error text, or panic if it expanded.
fn refused(attr: &str, item: &str) -> String {
    match expand(ts(attr), ts(item)) {
        Ok(_) => panic!("expected a refusal, but it expanded: {item}"),
        Err(e) => e.into_iter().map(|e| e.to_string()).collect::<Vec<_>>().join(" | "),
    }
}

fn accepted(attr: &str, item: &str) -> String {
    match expand(ts(attr), ts(item)) {
        Ok(t) => t.to_string(),
        Err(e) => panic!("expected it to expand, got: {e}"),
    }
}

fn rejects(item: &str, needle: &str) {
    let e = refused(ATTR, item);
    assert!(e.contains(needle), "wanted `{needle}` in `{e}`");
}

fn accepts(item: &str) -> String {
    accepted(ATTR, item)
}

#[test]
fn raw_integer_fd_parameter_is_refused() {
    rejects("trait T { fn read(&mut self, fd: i32) -> u32; }", "raw integer fd");
    rejects("trait T { fn read(&mut self, src_fd: u64) -> u32; }", "raw integer fd");
    rejects("trait T { fn read(&mut self, fd_in: u8) -> u32; }", "raw integer fd");
    rejects("trait T { fn read(&mut self, fds: [i32; 2]) -> u32; }", "raw integer fd");
    // twin: a typed handle named fd, and an integer that is not an fd
    accepts("trait T { fn read(&mut self, fd: Cap<File>) -> u32; }");
    accepts("trait T { fn read(&mut self, offset: i32) -> u32; }");
    accepts("trait T { fn read(&mut self, fdx: i32) -> u32; }");
}

#[test]
fn fd_types_and_fd_returning_methods_are_refused() {
    rejects("trait T { fn read(&mut self, h: RawFd) -> u32; }", "raw fd");
    rejects("trait T { fn open_fd(&mut self) -> i32; }", "returns a raw integer fd");
    accepts("trait T { fn open_file(&mut self) -> Cap<File>; }");
}

#[test]
fn errno_is_refused() {
    rejects("trait T { fn errno(&mut self) -> i32; }", "errno accessor");
    rejects("trait T { fn last_errno(&mut self) -> i32; }", "errno accessor");
    rejects("trait T { fn f(&mut self, errno: i32); }", "is an errno");
    rejects("trait T { fn f(&mut self) -> Errno; }", "`Errno`");
    rejects("trait T { fn f(&mut self) -> Result<u32, i32>; }", "`Result`");
    accepts("trait T { fn status(&mut self) -> i32; }");
}

#[test]
fn text_and_path_as_authority_is_refused() {
    rejects("trait T { fn open(&mut self, name: &str) -> u32; }", "`&str`");
    rejects("trait T { fn open(&mut self, name: String) -> u32; }", "`String`");
    rejects("trait T { fn open(&mut self, p: PathBuf) -> u32; }", "`PathBuf`");
    rejects("trait T { fn open(&mut self, p: &Path) -> u32; }", "reference");
    rejects("trait T { fn open(&mut self, p: Box<str>) -> u32; }", "`str`");
    rejects("trait T { fn open(&mut self, p: Option<String>) -> u32; }", "`String`");
    rejects("trait T { fn open(&mut self, p: *const u8) -> u32; }", "raw pointer");
    rejects("trait T { fn open(&mut self, path: u64) -> u32; }", "path used as authority");
    rejects("trait T { fn open(&mut self, dir_path: [u8; 16]) -> u32; }", "path used as authority");
    rejects("trait T { fn name(&mut self) -> &str; }", "return type contains");
    // twin: a warrant; and a numeric path that is geometry, not a name
    accepts("trait T { fn open(&mut self, dir: Cap<Dir>) -> u32; }");
    accepts("trait T { fn follow(&mut self, path: [f32; 4]) -> u32; }");
}

#[test]
fn an_address_as_an_integer_is_refused() {
    // an address-named 64-bit integer, alone or in an array
    rejects("trait T { fn map(&mut self, addr: u64) -> u32; }", "address as an integer");
    rejects("trait T { fn map(&mut self, buf_ptr: u64) -> u32; }", "address as an integer");
    rejects("trait T { fn map(&mut self, vaddr: i64) -> u32; }", "address as an integer");
    rejects("trait T { fn map(&mut self, ptr: u64, len: u64) -> u32; }", "address as an integer");
    rejects("trait T { fn map(&mut self, pa: [u64; 2]) -> u32; }", "address as an integer");
    // a method that hands an address back
    rejects("trait T { fn buffer_addr(&mut self) -> u64; }", "returns an address as an integer");
    rejects("trait T { fn ptr(&mut self) -> i64; }", "returns an address as an integer");
    // the machine's address width, anywhere in a type
    rejects("trait T { fn f(&mut self, n: usize) -> u32; }", "address width");
    rejects("trait T { fn f(&mut self, n: isize) -> u32; }", "address width");
    rejects("trait T { fn f(&mut self, n: [usize; 2]) -> u32; }", "address width");
    rejects("trait T { fn f(&mut self) -> usize; }", "the return type uses `usize`");
    rejects("trait T { fn f(&mut self, n: uintptr_t) -> u32; }", "address width");
    // pointers in disguise
    rejects("trait T { fn f(&mut self, p: NonNull<u8>) -> u32; }", "`NonNull`");
    rejects("trait T { fn f(&mut self, cb: fn(u32) -> u32) -> u32; }", "function pointer");
    // twin: the memory is a warrant plus an explicit extent, and narrower
    // integers (a bus address) and extent names (`base`, `len`) pass
    accepts("trait T { fn map(&mut self, mem: Cap<Mem>, offset: u64, len: u64, perms: u16) -> u32; }");
    accepts("trait T { fn window(&mut self, space: u32, base: u64, len: u64, device: u32) -> u32; }");
    accepts("trait T { fn read(&mut self, addr: u8) -> u32; }");
    accepts("trait T { fn read(&mut self, addr: u32) -> u32; }");
    accepts("trait T { fn buffer(&mut self) -> Cap<Mem>; }");
    accepts("trait T { fn address_count(&mut self) -> u32; }");
    accepts("trait T { fn f(&mut self, paddress_hint: u32) -> u32; }");
}

#[test]
fn ioctl_is_refused() {
    rejects("trait T { fn ioctl(&mut self, cmd: u32) -> u32; }", "an ioctl");
    rejects("trait T { fn fcntl(&mut self, cmd: u32) -> u32; }", "an ioctl");
    accepts("trait T { fn control(&mut self, cmd: u32) -> u32; }");
}

#[test]
fn every_refusal_is_reported_not_only_the_first() {
    let e = refused(ATTR, "trait T { fn f(&mut self, fd: i32, name: &str) -> u32; }");
    assert!(e.contains("raw integer fd") && e.contains("`&str`"), "{e}");
}

fn flags_of(src: &str) -> Vec<u8> {
    // The op-table rows carry `flags : N`.
    let mut v = Vec::new();
    let mut it = src.split("flags :");
    it.next();
    for part in it {
        let n: String = part.trim_start().chars().take_while(|c| c.is_ascii_digit()).collect();
        v.push(n.parse().unwrap());
    }
    v
}

#[test]
fn flags_are_carried_in_the_op_table_in_method_order() {
    let src = accepts(
        "trait T { fn a(&mut self); #[idempotent] fn b(&mut self); #[at_most_once] fn c(&mut self); #[once_only] #[on_failure(escalate)] fn d(&mut self); }",
    );
    assert_eq!(flags_of(&src), vec![0, 1, 2, 4]);
}

#[test]
fn flag_attributes_are_stripped_from_the_emitted_trait() {
    let src = accepts("trait T { #[idempotent] fn a(&mut self); }");
    assert!(!src.contains("# [idempotent]"), "{src}");
}

#[test]
fn flags_are_mutually_exclusive() {
    rejects("trait T { #[idempotent] #[once_only] fn a(&mut self); }", "mutually exclusive");
    rejects("trait T { #[at_most_once] #[idempotent] fn a(&mut self); }", "mutually exclusive");
    rejects("trait T { #[idempotent(3)] fn a(&mut self); }", "takes no arguments");
}

/// The value that follows `key :` in each op-table row, in method order (the
/// client stub's own `deadline_ns` field follows the rows: take the first
/// `n_ops` entries).
fn field_of(src: &str, key: &str) -> Vec<String> {
    let pat = format!("{key} :");
    let mut it = src.split(pat.as_str());
    it.next();
    it.map(|part| part.trim_start().chars().take_while(|c| !matches!(c, ',' | '}')).collect::<String>().trim().to_string()).collect()
}

#[test]
fn the_failure_contract_reaches_the_op_table() {
    let src = accepts(
        "trait T {
            fn a(&mut self);
            #[on_failure(degrade)] fn b(&mut self);
            #[on_failure(safe_state)] #[deadline_ns = 2_000_000] fn c(&mut self);
            #[budget_us = 150] #[on_failure(restart)] fn d(&mut self);
            #[idempotent] #[on_failure(escalate)] #[deadline_ns = 5] #[budget_us = 7] fn e(&self);
        }",
    );
    assert_eq!(
        field_of(&src, "on_failure"),
        [
            ":: core :: option :: Option :: None",
            ":: core :: option :: Option :: Some (:: azos_idl :: OnFailure :: Degrade)",
            ":: core :: option :: Option :: Some (:: azos_idl :: OnFailure :: SafeState)",
            ":: core :: option :: Option :: Some (:: azos_idl :: OnFailure :: Restart)",
            ":: core :: option :: Option :: Some (:: azos_idl :: OnFailure :: Escalate)",
        ]
    );
    assert_eq!(field_of(&src, "deadline_ns")[..5], ["0u64", "0u64", "2000000u64", "0u64", "5u64"]);
    assert_eq!(field_of(&src, "budget_us"), ["0u32", "0u32", "0u32", "150u32", "7u32"]);
    // The delivery flags are independent of the contract.
    assert_eq!(flags_of(&src), vec![0, 0, 0, 0, 1]);
}

#[test]
fn contract_attributes_are_stripped_from_the_emitted_trait() {
    let src = accepts("trait T { #[on_failure(degrade)] #[deadline_ns = 9] #[budget_us = 9] fn a(&mut self); }");
    assert!(!src.contains("# [deadline_ns") && !src.contains("# [budget_us") && !src.contains("# [on_failure"), "{src}");
}

#[test]
fn contract_attributes_are_checked() {
    rejects("trait T { #[on_failure(panic)] fn a(&mut self); }", "takes one of `degrade`");
    rejects("trait T { #[on_failure] fn a(&mut self); }", "takes one of `degrade`");
    rejects("trait T { #[on_failure(degrade, restart)] fn a(&mut self); }", "takes one of `degrade`");
    rejects("trait T { #[on_failure = degrade] fn a(&mut self); }", "takes one of `degrade`");
    rejects("trait T { #[on_failure(degrade)] #[on_failure(restart)] fn a(&mut self); }", "`#[on_failure]` twice");
    rejects("trait T { #[deadline_ns = 1] #[deadline_ns = 2] fn a(&mut self); }", "`#[deadline_ns]` twice");
    rejects("trait T { #[budget_us = 1] #[budget_us = 2] fn a(&mut self); }", "`#[budget_us]` twice");
    rejects("trait T { #[deadline_ns = 0] fn a(&mut self); }", "`deadline_ns = 0` declares nothing");
    rejects("trait T { #[budget_us = 0] fn a(&mut self); }", "`budget_us = 0` declares nothing");
    rejects("trait T { #[deadline_ns] fn a(&mut self); }", "takes an integer literal");
    rejects("trait T { #[deadline_ns(5)] fn a(&mut self); }", "takes an integer literal");
    rejects("trait T { #[budget_us = \"x\"] fn a(&mut self); }", "integer literal");
    // A budget is 32 bits: one more than u32::MAX does not parse.
    rejects("trait T { #[budget_us = 4294967296] fn a(&mut self); }", "number too large");
    accepts("trait T { #[budget_us = 4294967295] fn a(&mut self); }");
    accepts("trait T { #[deadline_ns = 18446744073709551615] fn a(&mut self); }");
}

#[test]
fn an_irreversible_op_must_declare_on_failure() {
    rejects("trait T { #[once_only] fn a(&mut self); }", "declares no #[on_failure");
    // The deadline and the budget do not stand in for it.
    rejects("trait T { #[once_only] #[deadline_ns = 5] #[budget_us = 5] fn a(&mut self); }", "failure-contract lint");
    // Only the offending method is named, and it is reported with the others.
    let e = refused(ATTR, "trait T { #[once_only] fn bad(&mut self); #[once_only] #[on_failure(escalate)] fn ok(&mut self); #[once_only] fn bad2(&mut self); }");
    assert!(e.contains("`bad`") && e.contains("`bad2`") && !e.contains("`ok`"), "{e}");
    // twins: with it, any of the four; and the other delivery classes do not need it
    for v in ["degrade", "safe_state", "restart", "escalate"] {
        accepts(&format!("trait T {{ #[once_only] #[on_failure({v})] fn a(&mut self); }}"));
    }
    accepts("trait T { #[idempotent] fn a(&mut self); #[at_most_once] fn b(&mut self); fn c(&mut self); }");
}

#[test]
fn op_numbers_follow_method_order_from_one() {
    let src = accepts("trait T { fn first(&mut self); fn second(&mut self); fn third(&mut self); }");
    assert!(src.contains("OP_FIRST : u16 = 1u16"), "{src}");
    assert!(src.contains("OP_SECOND : u16 = 2u16"), "{src}");
    assert!(src.contains("OP_THIRD : u16 = 3u16"), "{src}");
}

#[test]
fn the_size_check_is_emitted_for_request_and_reply() {
    let src = accepts("trait T { fn f(&mut self, a: u64) -> u64; }");
    assert!(src.contains("assert ! (TIdl :: REQ_WORDS_F <= TIdl :: WORDS"), "{src}");
    assert!(src.contains("assert ! (TIdl :: REP_WORDS_F <= TIdl :: WORDS"), "{src}");
    assert!(src.contains("TIdl :: REQ_CAPS_F <= :: azos_idl :: CAPS_MAX"), "{src}");
}

#[test]
fn attribute_arguments_are_checked() {
    let item = "trait T { fn f(&mut self); }";
    assert!(refused("level = 1", item).contains("missing `id"));
    assert!(refused("id = 1", item).contains("missing `level"));
    assert!(refused("id = 0, level = 1", item).contains("`id` 0 is reserved"));
    assert!(refused("id = 1, level = 0", item).contains("`level` 0 is reserved"));
    assert!(refused("id = 1, level = 1, bogus = 2", item).contains("unknown argument `bogus`"));
    assert!(refused("id = 1, id = 2, level = 1", item).contains("given twice"));
    assert!(refused("id = 1, level = 1, words = 9", item).contains("outside 1..=8"));
    assert!(refused("id = 1, level = 1, words = 0", item).contains("outside 1..=8"));
    assert!(refused("id = x, level = 1", item).contains("integer literal"));
    accepted("id = 1, level = 1, words = 8", item);
    accepted("id = 0x4543_4801, level = 3", item);
}

#[test]
fn the_trait_shape_is_checked() {
    rejects("trait T { fn f(self); }", "`&self` or `&mut self`");
    rejects("trait T { fn f(); }", "`&self` or `&mut self`");
    rejects("trait T { fn f(&mut self) { } }", "no body");
    rejects("trait T { fn f<X>(&mut self, x: X); }", "no generics");
    rejects("trait T { async fn f(&mut self); }", "plain `fn`");
    rejects("trait T { type X; fn f(&mut self); }", "methods only");
    rejects("trait T<X> { fn f(&mut self); }", "no generics");
    rejects("trait T: Send { fn f(&mut self); }", "no supertraits");
    rejects("trait T { }", "at least one method");
    rejects("trait T { fn f(&mut self, (a, b): (u32, u32)); }", "plain name");
    assert!(expand(ts(ATTR), ts("struct S;")).is_err());
}

/// An interface that shares its op numbers with another table names each one;
/// a method that takes its position beside them, a repeated `#[op]` or a
/// literal-free form is refused. The attribute leaves the emitted trait.
#[test]
fn explicit_op_numbers_are_all_or_nothing() {
    let src = accepts("trait T { #[op = 0x6011] fn a(&mut self); #[op = K::B] fn b(&self); }");
    assert!(src.contains("pub const OP_A : u16 = 0x6011"), "{src}");
    assert!(src.contains("pub const OP_B : u16 = K :: B"), "{src}");
    assert!(!src.contains("# [op"), "the attribute is left on the trait: {src}");
    let pos = accepts("trait T { fn a(&mut self); fn b(&self); }");
    assert!(pos.contains("pub const OP_B : u16 = 2u16"), "{pos}");
    rejects("trait T { #[op = 3] fn a(&mut self); fn b(&self); }", "either every method declares `#[op = N]` or none does");
    rejects("trait T { #[op = 3] #[op = 4] fn a(&mut self); }", "`#[op]` twice");
    rejects("trait T { #[op(3)] fn a(&mut self); }", "`#[op = N]` takes a `u16` constant expression");
}

#[test]
fn every_interface_gets_a_ring_stub_and_a_reply_name_may_not_collide() {
    let t = accepts("trait Probe { fn ping(&self, v: u32) -> u32; }");
    assert!(t.contains("struct ProbeRing"), "{t}");
    assert!(t.contains("fn ping_reply"), "{t}");
    rejects("trait Probe { fn ping(&self) -> u32; fn ping_reply(&self) -> u32; }", "collides with the ring stub");
}

/// Bits 3-4 carry the class plus one, bit 5 `physical`, beside the delivery
/// flag; the attribute leaves the emitted trait.
#[test]
fn effect_word_layout() {
    let src = accepts(
        "trait T {
            fn a(&mut self);
            #[effect(safe)] fn b(&mut self);
            #[idempotent] #[effect(reversible)] fn c(&mut self);
            #[effect(irreversible, physical)] fn d(&mut self);
            #[effect(physical, safe)] fn e(&mut self);
        }",
    );
    assert_eq!(flags_of(&src), vec![0, 1 << 3, 1 | 2 << 3, 3 << 3 | 1 << 5, 1 << 3 | 1 << 5]);
    assert!(!src.contains("# [effect"), "{src}");
}

/// **Canary.** `effect-two-classes-canary` takes the last class: red.
#[test]
fn two_effect_classes_are_refused() {
    rejects("trait T { #[effect(safe, irreversible)] fn a(&mut self); }", "names one class");
    accepts("trait T { #[effect(irreversible)] fn a(&mut self); }");
}

/// Mutant: `idl-dry-passed-on`.
#[test]
fn the_rehearsal_attribute_is_refused() {
    rejects("trait T { #[dry(hold)] fn a(&mut self); }", "is reserved for what a method does in a rehearsal");
}

/// **Canary.** `param-attr-ignored-canary` lets the attribute through: red.
#[test]
fn a_parameter_attribute_is_refused() {
    rejects("trait T { fn a(&mut self, #[label(secret)] x: u32); }", "reserved for the per-parameter label policy");
    rejects("trait T { fn a(&mut self, #[deprecated] x: u32); }", "takes no attribute");
    accepts("trait T { fn a(&mut self, x: u32); }");
}

#[test]
fn effect_attributes_are_checked() {
    rejects("trait T { #[effect(physical)] fn a(&mut self); }", "`physical` alone declares none");
    rejects("trait T { #[effect(safe, physical, physical)] fn a(&mut self); }", "`physical` given twice");
    rejects("trait T { #[effect(read)] fn a(&mut self); }", "takes one class");
    rejects("trait T { #[effect] fn a(&mut self); }", "takes one class");
    rejects("trait T { #[effect = safe] fn a(&mut self); }", "takes one class");
    rejects("trait T { #[effect(safe)] #[effect(safe)] fn a(&mut self); }", "`#[effect]` twice");
}

/// An unstable op is marked in its row, and its dispatch arm and its direct
/// stub answer `Unsupported` unless `SERVE_UNSTABLE`; a stable op's do not.
#[test]
fn an_unstable_op_is_gated() {
    let src = accepts("trait T { fn a(&mut self); #[unstable] fn b(&mut self); }");
    assert_eq!(field_of(&src, "unstable"), ["false", "true"]);
    let gate = "if ! :: azos_idl :: SERVE_UNSTABLE { return :: azos_idl :: __private :: Err (:: azos_idl :: IdlError :: Unsupported) ; }";
    assert_eq!(src.matches(gate).count(), 2, "{src}");
    assert!(src.contains(&format!("x if x == Self :: OP_B => {{ {gate}")), "{src}");
    assert!(!src.contains("# [unstable"), "{src}");
    rejects("trait T { #[unstable(soon)] fn a(&mut self); }", "takes no arguments");
    rejects("trait T { #[unstable] #[unstable] fn a(&mut self); }", "`#[unstable]` twice");
}

/// An interface with neither attribute expands as before: no gate, no
/// effect bits.
#[test]
fn plain_interfaces_expand_unchanged() {
    let src = accepts("trait T { #[idempotent] fn a(&mut self); #[at_most_once] fn b(&mut self); }");
    assert!(!src.contains("SERVE_UNSTABLE"), "{src}");
    assert_eq!(field_of(&src, "unstable"), ["false", "false"]);
    assert_eq!(flags_of(&src), vec![1, 2]);
}

/// By position, stable ops count from 1 among the stable ones and unstable
/// ops from `UNSTABLE_OP_BASE` among the unstable ones, wherever they sit; an
/// explicit number is checked against its side of the base.
#[test]
fn unstable_ops_numbered_from_base() {
    let src = accepts("trait T { fn a(&mut self); #[unstable] fn b(&mut self); fn c(&mut self); #[unstable] fn d(&mut self); }");
    assert!(src.contains("OP_A : u16 = 1u16"), "{src}");
    assert!(src.contains("OP_C : u16 = 2u16"), "{src}");
    assert!(src.contains("OP_B : u16 = :: azos_idl :: UNSTABLE_OP_BASE + 0u16"), "{src}");
    assert!(src.contains("OP_D : u16 = :: azos_idl :: UNSTABLE_OP_BASE + 1u16"), "{src}");
    let explicit = accepts("trait T { #[unstable] #[op = 0x8002] fn a(&mut self); #[op = 1] fn b(&mut self); }");
    assert!(explicit.contains("(TIdl :: OP_A >= :: azos_idl :: UNSTABLE_OP_BASE) == true"), "{explicit}");
    assert!(explicit.contains("(TIdl :: OP_B >= :: azos_idl :: UNSTABLE_OP_BASE) == false"), "{explicit}");
}

/// Every `#[azos_interface(..)]` trait of `items`, in a module or a function too, as `(name, attribute, item)`.
fn interfaces(items: Vec<syn::Item>, out: &mut Vec<(String, TokenStream, TokenStream)>) {
    for item in items {
        match item {
            syn::Item::Mod(m) => interfaces(m.content.map(|(_, items)| items).unwrap_or_default(), out),
            syn::Item::Fn(f) => {
                let inner = f.block.stmts.into_iter().filter_map(|s| if let syn::Stmt::Item(i) = s { Some(i) } else { None });
                interfaces(inner.collect(), out);
            }
            syn::Item::Trait(mut t) => {
                let ours = |a: &syn::Attribute| a.path().segments.last().is_some_and(|s| s.ident == "azos_interface");
                let Some(at) = t.attrs.iter().position(ours) else { continue };
                let attr = t.attrs.remove(at).meta.require_list().unwrap().tokens.clone();
                out.push((t.ident.to_string(), attr, quote::ToTokens::into_token_stream(t)));
            }
            _ => {}
        }
    }
}

fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n != "target") {
                rust_files(&p, out);
            }
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// **Every op of every interface in the tree checks the shape of its request, with its own counts, before it reads an
/// argument.** `Reader::expect` is where a surplus word is refused, so an arm without it would serve one.
/// Mutant `idl-arm-skips-expect`.
#[test]
fn every_interface_checks_its_requests() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let mut files = Vec::new();
    for dir in ["crates", "kernel", "userspace", "tests"] {
        rust_files(&root.join(dir), &mut files);
    }
    let mut seen = 0;
    for f in files {
        let src = std::fs::read_to_string(&f).unwrap();
        let declared = src.lines().filter(|l| l.trim_start().starts_with("#[") && l.contains("azos_interface(")).count();
        if declared == 0 {
            continue;
        }
        let mut found = Vec::new();
        interfaces(syn::parse_file(&src).unwrap_or_else(|e| panic!("{}: {e}", f.display())).items, &mut found);
        assert_eq!(found.len(), declared, "{}: an interface was not read", f.display());
        for (name, attr, item) in found {
            let code: String = expand(attr, item).unwrap_or_else(|e| panic!("{name}: {e}")).to_string().split_whitespace().collect();
            let handle = &code[code.find("fnhandle<").expect("a dispatcher")..];
            let handle = &handle[..handle.find("IdlError::BadOp").expect("the arm of an unknown op")];
            let arms: Vec<&str> = handle.split("xifx==Self::OP_").skip(1).collect();
            assert!(!arms.is_empty(), "{name} has no op");
            for arm in arms {
                let op = &arm[..arm.find("=>").unwrap()];
                let check = arm.find(&format!("r.expect(Self::REQ_WORDS_{op},Self::REQ_CAPS_{op})?;"));
                let read = arm.find("::get(&mutr)").unwrap_or(arm.len()).min(arm.find("r.finish()?").unwrap_or(0));
                assert!(check.is_some_and(|c| c < read), "{name}.{op} reads a request it did not check: {arm}");
            }
        }
        seen += declared;
    }
    assert!(seen >= 50, "only {seen} interfaces read");
}

/// The fenced examples of a module's documentation: the words after the fence, and the code.
fn examples(src: &str) -> Vec<(String, String)> {
    let text: String = src.lines().filter_map(|l| l.strip_prefix("//!")).map(|l| format!("{}\n", l.strip_prefix(' ').unwrap_or(l))).collect();
    text.split("```").skip(1).step_by(2).filter_map(|b| b.split_once('\n')).map(|(kind, code)| (kind.into(), code.into())).collect()
}

/// rustdoc takes any error for a refusal without a code, a mistyped path included. So each one says its text, and imports
/// what an example that builds does.
/// Mutant `idl-example-other-error`.
#[test]
fn documented_refusals_name_their_error() {
    let examples = examples(include_str!("../../idl/src/lint.rs"));
    let imports = |code: &str| code.lines().filter(|l| l.starts_with("use ")).map(str::to_owned).collect::<Vec<_>>();
    let built: Vec<_> = examples.iter().filter(|(kind, _)| kind.is_empty()).map(|(_, code)| imports(code)).collect();
    let refusals: Vec<_> = examples.iter().filter(|(kind, _)| kind == "compile_fail").map(|(_, code)| code).collect();
    assert_eq!(refusals.len(), 9);
    for code in refusals {
        assert!(built.contains(&imports(code)), "no example that builds imports this:\n{code}");
        let (_, rest) = code.split_once("#[azos_interface(").expect(code);
        let (attr, item) = rest.split_once(")]\n").expect(code);
        let why = item.lines().find_map(|l| l.strip_prefix("// error: ")).expect(code);
        let e = refused(attr, item);
        assert!(e.contains(why), "wanted `{why}` in `{e}`");
    }
}
