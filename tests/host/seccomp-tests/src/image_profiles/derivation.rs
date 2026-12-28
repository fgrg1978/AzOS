// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

// ── The tests ───────────────────────────────────────────────────────

/// The std port's calls into the libsys modules it compiles are followed into their bodies, and one the scan cannot
/// follow is refused: a trap moved into a helper never drops out of a std image's row.
///
/// **Canary.** `stdrt-calls-unfollowed-canary`: only the names the std files spell count, and the console's handle
/// lookup and its pipe are lost.
#[test]
fn std_port_calls_are_followed_into_libsys() {
    let fns = libsys_fns();
    let inline = stdrt_calls(&fns, "use crate::native::{caps, pipe};\nfn f() { let _ = caps::lookup_kind(1, 0); }\n");
    assert!(inline.contains("SYS_CAP_INFO"), "{inline:?}");
    let console = stdrt_calls(&fns, include_str!("../../../../../crates/core/stdrt/src/console.rs"));
    assert!(console.contains("SYS_CAP_INFO") && console.contains("SYS_FUTEX_WAKE"), "{console:?}");
    let start = stdrt_calls(&fns, include_str!("../../../../../crates/core/stdrt/src/start.rs"));
    assert!(start.contains("MEMOBJ_ACQUIRE"), "a pipe end handed over by name is not followed: {start:?}");
    let other = stdrt_calls(&fns, "use core::mem;\nfn f() { mem::forget(0); core::mem::drop(1); }\n");
    assert!(other.is_empty(), "another crate's module is no libsys one: {other:?}");
    let by_name = std::panic::catch_unwind(|| stdrt_calls(&libsys_fns(), "use crate::native::caps::lookup_kind;\n"));
    assert!(by_name.is_err(), "an import by name passed unseen");
}

/// `DEV_KEYS` lists every interface of the registry, once, and no other.
///
/// **Canary.** Add an interface to `azos_devif::IFACES` without a row
/// here: red.
#[test]
fn the_dev_keys_table_covers_the_registry() {
    let mut want: Vec<u16> = azos_devif::IFACES.iter().map(|i| i.key).collect();
    // The keys of the interfaces a ring-3 task serves, which a profile
    // may list too, are in no registry row.
    want.push(azos_devif::key::INFER);
    let mut have: Vec<u16> = DEV_KEYS.iter().map(|k| k.1).collect();
    want.sort();
    have.sort();
    assert_eq!(have, want);
    assert!(azos_devif::IFACES.len() < crate::filter::FILTER_IFACE_KEYS as usize,
        "a filter's interface word holds {} keys", crate::filter::FILTER_IFACE_KEYS);
}

/// **A profile lists exactly the kernel-hosted interfaces its binary
/// calls.** An interface it lists and never calls is authority a
/// compromised binary gets for free; one it calls and does not list kills
/// the task at the first call (and is withheld from its row's grants).
///
/// **Canaries.** Add `azos_devif::key::OTA` to `SH.ELF`'s row: red, naming
/// it. Drop `key::ENTROPY` from `COMPCLI.ELF`'s: red.
#[test]
fn every_image_profile_lists_exactly_the_interfaces_its_binary_calls() {
    for p in IMAGE_PROFILES {
        let want = derive_ifaces(p.image);
        let have: BTreeSet<u16> = p.ifaces.iter().copied().collect();
        assert_eq!(have, want, "{}: the profile's interfaces (left) vs what the source calls (right)", p.image);
    }
}

#[test]
fn gateway_handshake_interfaces() {
    let needed = BTreeSet::from([azos_devif::key::ENTROPY, azos_devif::key::LINK_KEY]);
    for image in ["MCPD.ELF", "ZENOHD.ELF"] {
        assert_eq!(derive_ifaces(image), needed);
        assert_eq!(row(image).ifaces.iter().copied().collect::<BTreeSet<_>>(), needed);
    }
}

#[test]
fn zenoh_derive_uses_invoke() {
    use azos_abi::invoke::{op_class, op_kind, ENDPOINT_DERIVE};
    use azos_abi::syscall_nr::{SYS_CAP_DERIVE, SYS_INVOKE};
    let filter = image_filter(row("ZENOHD.ELF"));
    assert_eq!(filter.verdict(SYS_INVOKE as u16), FilterVerdict::Allow);
    assert_eq!(filter.verdict(SYS_CAP_DERIVE as u16), FilterVerdict::Deny);
    assert_eq!(filter.op_verdict(op_kind(ENDPOINT_DERIVE), op_class(ENDPOINT_DERIVE)), FilterVerdict::Allow);
}

#[test]
fn abichild_rekey_filter() {
    use azos_abi::syscall_nr::{SYS_CAP_INFO, SYS_IPC_CALL};
    let row = row("ABICHILD.ELF");
    let filter = image_filter(row);
    assert!(filter.enabled && !filter.audit);
    assert_eq!(filter.verdict(SYS_CAP_INFO as u16), FilterVerdict::Allow);
    assert_eq!(filter.verdict(SYS_IPC_CALL as u16), FilterVerdict::Allow);
    assert_eq!(filter.iface_verdict(azos_devif::key::ENTROPY), FilterVerdict::Allow);
    assert_eq!(row.ifaces, &[azos_devif::key::ENTROPY]);
}

#[test]
fn process_rekey_syscalls() {
    let adapter = src!("crates/core/libsys/src/rand.rs");
    let (rekey, ops) = derive_files("adapter", Lang::Rust, &[adapter]);
    let n = numbers();
    assert_eq!(rekey, BTreeSet::from([n["SYS_CAP_INFO"], n["SYS_IPC_CALL"]]));
    assert!(ops.is_empty());
    for src in ["sys::rand::fill_any(out)", "azos_libsys :: rand :: fill(out)", "sys::r#rand::r#fill(out)"] {
        assert_eq!(derive_files("draw", Lang::Rust, &[("draw.rs", src)]), (rekey.clone(), BTreeSet::new()));
    }
    assert!(rekey.is_subset(&derive("ABICHILD.ELF")));
    assert!(derive_files("init", Lang::Rust, &[("init.rs", "sys::rand::init(slot)")]).0.is_empty());
}

#[test]
#[should_panic(expected = "unknown libsys module `nuevo_modulo`")]
fn unknown_module_panics() {
    derive_files("T", Lang::Rust, &[("t.rs", "sys::nuevo_modulo::f()")]);
}

#[test]
fn unknown_crate_module_panics() {
    let panic = std::panic::catch_unwind(|| {
        derive_files("T", Lang::Rust, &[("t.rs", "azos_libsys :: nuevo_modulo :: f()")])
    }).expect_err("the scanner skipped nuevo_modulo");
    assert!(panic.downcast_ref::<String>().unwrap().contains("unknown libsys module `nuevo_modulo`"));
}

#[test]
fn libsys_modules_classified() {
    let classified = |module: &str| {
        assert_ne!(TYPED_MODULES.contains(&module), NON_ISSUING_MODULES.contains(&module),
            "classify libsys module `{module}` in exactly one list");
    };
    let root = lex(LIBSYS[0], false);
    for pair in idents(&root).windows(2) {
        if pair[0].1 == "mod" {
            classified(pair[1].1);
        }
    }
    for entry in std::fs::read_dir(repo_root().join("crates/core/libsys/src")).unwrap() {
        let path = entry.unwrap().path();
        let module = if path.is_dir() {
            path.file_name().unwrap().to_str().unwrap()
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            path.file_stem().unwrap().to_str().unwrap()
        } else {
            continue;
        };
        if module != "lib" {
            classified(module);
        }
    }
}

/// `DEV_REACH` describes every public function of `libsys::dev`, and
/// nothing else (a new client function must say what it issues).
///
/// **Canary.** Add `pub fn foo()` to `dev.rs`: red.
#[test]
fn the_dev_clients_table_names_every_public_function() {
    let code = lex(DEV_SRC, false);
    let ids = idents(&code);
    let mut public: Vec<&str> = Vec::new();
    for w in ids.windows(3) {
        if w[0].1 == "pub" && w[1].1 == "fn" {
            public.push(w[2].1);
        }
    }
    public.sort();
    let mut table: Vec<&str> = DEV_REACH.iter().map(|r| r.0).collect();
    table.sort();
    assert_eq!(public, table, "libsys/src/dev.rs public functions vs DEV_REACH");
}

/// The derivation of the pipeline stages finds the shell's tools (and
/// not the shell, whose pipes are made, not received).
///
/// **Canary.** Rename `SH_CAPS` in the topology builder: red.
#[test]
fn the_pipe_stages_are_the_images_the_shell_can_start() {
    let stages = pipe_stages();
    for tool in ["TOOLBOX.ELF", "COREUTIL.ELF", "POWER.ELF", "FLIGHT.ELF", "BEHAVIOR.ELF", "CONFIG.ELF", "OTA.ELF", "TRACECTL.ELF", "WHY.ELF", "INSTALL.ELF", "AZPKG.ELF"] {
        assert!(stages.iter().any(|s| s == tool), "{tool} is started by the shell and is not a pipe stage: {stages:?}");
    }
    assert!(!stages.iter().any(|s| s == "SH.ELF"), "the shell is no stage of its own pipelines");
}

/// `PIPE_REACH` describes every public function of `libsys/src/pipe.rs`,
/// and only those.
///
/// **Canary.** Add `pub fn foo()` to `pipe.rs`: red.
#[test]
fn the_pipe_table_names_every_public_function() {
    let code = lex(PIPE_SRC, false);
    let ids = idents(&code);
    let mut public: Vec<&str> = Vec::new();
    for w in ids.windows(3) {
        if w[0].1 == "pub" && w[1].1 == "fn" {
            public.push(w[2].1);
        }
    }
    public.sort();
    let mut table: Vec<&str> = PIPE_REACH.iter().map(|r| r.0).collect();
    table.sort();
    assert_eq!(public, table, "libsys/src/pipe.rs public functions vs PIPE_REACH");
}

/// The scanner reproduces the sets verified by hand. Pinned with the ABI
/// constants, not the scanner's own name table, so a regression in either
/// half shows here instead of shrinking every profile in step with it.
#[test]
fn the_scanner_reproduces_the_hand_verified_sets() {
    use azos_abi::syscall_nr as nr;
    let set = |v: &[u64]| v.iter().map(|&n| n as u16).collect::<BTreeSet<u16>>();
    // The console is a handle looked up once and written through
    // `SYS_INVOKE`: the lookup is a call of its own.
    assert_eq!(derive("HELLO.ELF"), set(&[nr::SYS_EXIT, nr::SYS_INVOKE, nr::SYS_CAP_INFO]));
    assert_eq!(
        derive("SYSTEST.ELF"),
        set(&[nr::SYS_EXIT, nr::SYS_GETPID, nr::SYS_INVOKE, nr::SYS_CAP_INFO, nr::SYS_MO_MAP]),
    );
    // println = the console write; exit; the panic handler exits; the fast
    // IPC call is the refusal probe.
    assert_eq!(
        derive("UHELLO.ELF"),
        set(&[nr::SYS_EXIT, nr::SYS_IPC_CALL, nr::SYS_INVOKE, nr::SYS_CAP_INFO]),
    );
    // The two raw probes resolve through a fn parameter and a literal.
    assert!(derive("CAPTEST.ELF").contains(&116));
    assert!(derive("ABITEST.ELF").contains(&999));
}

/// A socket returned as a word is consumed. Leaving the success arm by any other path can drop it.
#[test]
fn datagram_handle_returned_as_word() {
    use azos_abi::syscall_nr::{SYS_CAP_CLOSE, SYS_CAP_INFO, SYS_INVOKE};
    for (arm, closes) in [("return socket.into_raw();", false), ("if keep { return socket.into_raw(); }", true)] {
        let src = format!("fn open() {{ if let Ok(socket) = sys::net::datagram(at) {{ {arm} }} }}");
        let (calls, _) = derive_files("TYPED.ELF", Lang::Rust, &[("typed.rs", &src)]);
        let mut expected = BTreeSet::from([SYS_CAP_INFO as u16, SYS_INVOKE as u16]);
        if closes {
            expected.insert(SYS_CAP_CLOSE as u16);
        }
        assert_eq!(calls, expected, "{src}");
    }
}

/// **A typed call is followed through its module's body.** A
/// `sys::MODULE::NAME(..)` call issues what that function names, not
/// nothing (the scanner once matched only `sys::NAME`); a call that hands
/// back a handle also issues the close its drop makes.
#[test]
fn a_typed_call_is_followed_through_its_module() {
    use azos_abi::syscall_nr as nr;
    let set = |v: &[u64]| v.iter().map(|&n| n as u16).collect::<BTreeSet<u16>>();
    let src = "fn f() { let _ = sys::time::sleep_until(5); let _ = sys::domain::pledge(3); }";
    let (calls, ops) = derive_files("TYPED.ELF", Lang::Rust, &[("typed.rs", src)]);
    assert_eq!(calls, set(&[nr::SYS_SLEEP_UNTIL, nr::SYS_INVOKE]));
    assert_eq!(ops, [azos_abi::invoke::DOMAIN_PLEDGE].into_iter().collect());
    // The drop of what a call hands back, through a function of its module. Mutant `drop-helper-unfollowed`.
    assert!(closure(&libsys_fns(), "mem::Pages::drop").contains("SYS_MO_UNMAP"));
    let src = "fn g() { let _ = sys::domain::spawn(b\"X\\0\", None); }";
    let (calls, _) = derive_files("TYPED.ELF", Lang::Rust, &[("typed.rs", src)]);
    assert_eq!(calls, set(&[nr::SYS_SPAWN_EX, nr::SYS_CAP_CLOSE]));
    let src = "fn h(c: &mut sys::Cap<sys::targets::Endpoint>) { let _ = sys::caps::revoke(c); }";
    let (calls, _) = derive_files("TYPED.ELF", Lang::Rust, &[("typed.rs", src)]);
    assert_eq!(calls, set(&[nr::SYS_CAP_REVOKE, nr::SYS_CAP_CLOSE]));
    // The root directory is looked up through `caps::lookup`; the file the
    // open mints is closed on drop.
    let src = "fn r() { let f = sys::fs::open_root(b\"/fat/A\\0\", sys::OpenFlags::READ); }";
    let (calls, ops) = derive_files("TYPED.ELF", Lang::Rust, &[("typed.rs", src)]);
    assert_eq!(calls, set(&[nr::SYS_CAP_INFO, nr::SYS_INVOKE, nr::SYS_CAP_CLOSE]));
    assert_eq!(ops, [azos_abi::invoke::NODE_OPENAT].into_iter().collect());
}

/// **A foreign-ABI call is followed into `azos_lx_sys`.** The calls left libsys
/// for their own crate; a program that makes them still gets their numbers.
///
/// **Canary.** Drop `azos_lx_sys::` from the scanner's qualifiers: red.
#[test]
fn lx_sys_calls_are_followed() {
    use azos_abi::syscall_nr as nr;
    let set = |v: &[u64]| v.iter().map(|&n| n as u16).collect::<BTreeSet<u16>>();
    let src = "fn f() { let _ = azos_lx_sys::foreign_fork(); let _ = azos_lx_sys::foreign_entry(0); }";
    let (calls, _) = derive_files("FOREIGN.ELF", Lang::Rust, &[("foreign.rs", src)]);
    assert_eq!(calls, set(&[nr::SYS_FOREIGN_FORK, nr::SYS_FOREIGN_ENTRY]));
    let src = "fn f(fr: *const azos_lx_sys::foreign_abi::ForeignFrame) { unsafe { azos_lx_sys::foreign_resume(fr) }; }";
    let (calls, _) = derive_files("FOREIGN.ELF", Lang::Rust, &[("foreign.rs", src)]);
    assert_eq!(calls, set(&[nr::SYS_FOREIGN_RESUME]));
    let src = "fn f() { let _ = azos_lx_sys::futex_pi_name(1); }";
    let (calls, _) = derive_files("FOREIGN.ELF", Lang::Rust, &[("foreign.rs", src)]);
    assert_eq!(calls, set(&[nr::SYS_FUTEX_WAKE]));
    let src = "fn f() { let _ = azos_lx_sys::domain_child_cap(1); }";
    let (calls, ops) = derive_files("FOREIGN.ELF", Lang::Rust, &[("foreign.rs", src)]);
    assert_eq!(calls, set(&[nr::SYS_INVOKE]));
    assert!(ops.contains(&azos_abi::invoke::DOMAIN_CHILD_CAP));
}

/// **A POSIX-layer call is followed into `azos_posix_compat`.** The handle
/// calls are not in libsys: the Linux runtime names them qualified, and
/// their ops are what its images' profiles allow.
///
/// **Canary.** Drop the `azos_posix_compat::` branch of the scanner: red.
#[test]
fn compat_calls_are_followed() {
    use azos_abi::{invoke as op, syscall_nr as nr};
    let src = "fn f(h: usize, b: &mut [u8]) { azos_posix_compat::file_read_typed(h, b); }";
    let (calls, ops) = derive_files("COMPAT.ELF", Lang::Rust, &[("fs.rs", src)]);
    assert!(calls.contains(&(nr::SYS_INVOKE as u16)));
    assert!(ops.contains(&op::NODE_READ));
    let src = "fn f(d: usize) { let _ = azos_posix_compat::mkdir_at(d, b\"x\"); }";
    let (calls, ops) = derive_files("COMPAT.ELF", Lang::Rust, &[("fs.rs", src)]);
    assert!(calls.contains(&(nr::SYS_INVOKE as u16)));
    assert!(ops.contains(&op::NODE_MKDIRAT), "mkdir_at issues NODE_MKDIRAT through libsys fs");
}

/// **Every shape of a held handle and of a typed call is seen:** a
/// turbofish call (`sys::caps::lookup::<T>(..)`, generics nested) issues
/// what the function issues and, as it hands back a handle, the close of
/// its drop; `Cap` named through `azos_abi::cap::`, `azos_abi::prelude`
/// (by name, renamed or by glob) or a `use` list is held. A word that only
/// contains the letters (`capacity`, `Capture`) is not.
///
/// **Canary.** `scan-shapes-narrow-canary` restores the scanner that saw
/// only `sys::Cap` and `(` right after the name: red.
#[test]
fn every_shape_of_a_held_cap_and_a_typed_call_is_seen() {
    use azos_abi::syscall_nr as nr;
    let set = |v: &[u64]| v.iter().map(|&n| n as u16).collect::<BTreeSet<u16>>();
    let lookup_and_close = set(&[nr::SYS_CAP_INFO, nr::SYS_CAP_CLOSE]);
    for src in [
        "fn f() { let e = sys::caps::lookup::<sys::targets::Endpoint>(3); }",
        "fn f() { let e = sys::caps::lookup :: < azos_abi::cap::targets::Endpoint > (3); }",
        "fn f() { let e = azos_libsys::caps::lookup::<Wrap<Cap<Endpoint>>>(3); }",
    ] {
        let (calls, _) = derive_files("TYPED.ELF", Lang::Rust, &[("typed.rs", src)]);
        assert_eq!(calls, lookup_and_close, "{src}");
    }
    let held = set(&[nr::SYS_CAP_CLOSE]);
    for src in [
        "fn f(c: azos_abi::cap::Cap<Endpoint>) {}",
        "fn f() { let c = azos_abi::cap::Cap::<Endpoint>::from_raw(h); }",
        "use azos_abi::cap::{targets, Cap};\nfn f(c: Cap<targets::Endpoint>) {}",
        "use azos_abi::prelude::{Cap, CapPerms};\nfn f(c: Cap<E>) {}",
        "use azos_abi::prelude::*;\nfn f(c: Handle) {}",
        "use azos_abi::cap::Cap as Handle;\nfn f(c: Handle<E>) {}",
        "use sys::{Cap, targets::Port};\nfn f(p: Cap<Port>) {}",
    ] {
        let (calls, _) = derive_files("TYPED.ELF", Lang::Rust, &[("typed.rs", src)]);
        assert_eq!(calls, held, "{src}");
    }
    for src in [
        "fn f() { let capacity = 3; struct Capture; let x = Caps::new(); }",
        "use azos_idl::Cap;\nfn f() { let m = Cap::<sys::dev::memctl::VolatileMem>::from_raw(3); }",
    ] {
        let (calls, _) = derive_files("TYPED.ELF", Lang::Rust, &[("typed.rs", src)]);
        assert!(calls.is_empty(), "{src}: {calls:?}");
    }
}

/// A call under a typed module's prefix that libsys does not define stops
/// the derivation instead of issuing nothing.
#[test]
#[should_panic(expected = "which libsys does not define")]
fn a_typed_call_libsys_does_not_define_is_refused() {
    let src = "fn f() { let _ = sys::ring::submit(0); }";
    let _ = derive_files("TYPED.ELF", Lang::Rust, &[("typed.rs", src)]);
}

/// Every ELF the disk image carries has a row, and every row is an ELF the
/// image carries. A binary added to the image without a row would run
/// refused at exec; a row for a binary no longer shipped is a grant
/// waiting for whatever next takes the name.
#[test]
fn every_image_the_disk_ships_has_a_profile_and_nothing_else_does() {
    let shipped = shipped_images();
    let rows: BTreeSet<String> = IMAGE_PROFILES.iter().map(|p| p.image.to_string()).collect();
    let scanned: BTreeSet<String> = SOURCES.iter().map(|s| s.0.to_string()).collect();
    assert_eq!(rows.len(), IMAGE_PROFILES.len(), "two rows name the same image");
    assert_eq!(rows, shipped, "IMAGE_PROFILES vs the Makefile's image recipe");
    assert_eq!(scanned, shipped, "this suite's SOURCES vs the Makefile's image recipe");
}

/// A third-party image's row (never in the base image, linked
/// with an external toolchain) lists only native numbers the
/// Linux personality's table can reach, names no base image, and is a
/// Linux row's: no number outside what translation reaches can be in it.
///
/// **Canary.** Add `SYS_SPAWN_EX` to `LXTHR.ELF`'s row: red.
#[test]
fn a_third_party_row_lists_only_what_the_personality_reaches() {
    let mut reach: BTreeSet<u16> = azos_linux_abi::TABLE.iter().flat_map(|e| e.native.iter().copied()).collect();
    // ... and the native calls the ring-3 runtime makes for itself.
    reach.extend(azos_linux_rt::RUNTIME_NATIVE.iter().copied());
    let base: BTreeSet<&str> = IMAGE_PROFILES.iter().map(|p| p.image).collect();
    assert!(!THIRDPARTY_PROFILES.is_empty());
    for p in THIRDPARTY_PROFILES {
        assert!(!base.contains(p.image), "{} is both a base and a third-party image", p.image);
        assert!(!p.audit, "{}: a third-party row is never in audit mode", p.image);
        for n in p.syscalls {
            assert!(reach.contains(n), "{}: native {} is not reachable through the personality", p.image, n);
        }
    }
}

/// A program that links `azos_ualloc` sleeps on a futex when its allocator lock is contended: its sources scan
/// `native.rs`, and its row lists both futex calls, so contention never kills it.
///
/// **Canary.** Drop `SYS_FUTEX_WAKE` from `MCPD.ELF`'s row: red, naming it.
#[test]
fn ualloc_users_list_futex() {
    use azos_abi::syscall_nr as nr;
    fn manifests(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() && p.file_name().is_some_and(|n| n != "target") {
                manifests(&p, out);
            } else if p.file_name().is_some_and(|n| n == "Cargo.toml") {
                out.push(p);
            }
        }
    }
    let root = normalize(repo_root());
    let mut all = vec![];
    manifests(&root.join("userspace"), &mut all);
    let users: Vec<_> = all
        .iter()
        .filter(|m| std::fs::read_to_string(m).unwrap().lines().any(|line| line.split_once('=').is_some_and(|(key, _)| key.trim() == "azos_ualloc")))
        .map(|m| m.parent().unwrap().strip_prefix(&root).unwrap().to_string_lossy().into_owned())
        .filter(|dir| dir != "userspace/lib/ualloc")
        .collect();
    assert!(users.len() >= 3, "{users:?}");
    for dir in users {
        let main = format!("{dir}/src/main.rs");
        let &(image, _, files) = SOURCES
            .iter()
            .find(|s| s.2.iter().any(|f| f.0 == main))
            .unwrap_or_else(|| panic!("{dir} links azos_ualloc and no image row scans {main}"));
        assert!(
            files.iter().any(|f| f.0 == "userspace/lib/ualloc/src/native.rs"),
            "{image}: links azos_ualloc but its sources omit native.rs"
        );
        let p = profile_named(image.as_bytes()).unwrap_or_else(|| panic!("{image} has no row"));
        for n in [nr::SYS_FUTEX_WAIT, nr::SYS_FUTEX_WAKE] {
            assert!(p.syscalls.contains(&(n as u16)), "{image}: its allocator lock sleeps on futex call {n}");
        }
    }
}

/// Resolve a `#[path = "..."]` attribute immediately preceding the
/// `mod` keyword at `mod_kw_at` in `code` (comments stripped, string
/// contents KEPT — `lex(src, true)`, so the attribute's literal is
/// readable). Returns `None` when the declaration uses default
/// resolution (no attribute, or something else sits before it).
///
/// Bounded and textual on purpose, like every other check in this
/// file: it looks at the exact bytes immediately before `mod`
/// (skipping whitespace and an optional `pub`), not a general
/// attribute parser.
fn path_attr_before(code: &str, mod_kw_at: usize) -> Option<String> {
    let before = code[..mod_kw_at].trim_end();
    let before = before.strip_suffix("pub").map(str::trim_end).unwrap_or(before);
    let before = before.trim_end();
    if !before.ends_with(']') {
        return None;
    }
    let start = before.rfind("#[path")?;
    let attr = &before[start..];
    let after_eq = &attr[attr.find('=')? + 1..];
    let after_q1 = &after_eq[after_eq.find('"')? + 1..];
    let end = after_q1.find('"')?;
    Some(after_q1[..end].to_string())
}

/// Repo root. `CARGO_MANIFEST_DIR` (a compile-time literal) is this
/// crate's own root, `tests/host/seccomp-tests` — two levels up, not
/// three: the `src!` macro's `"../../../"` is relative to
/// `tests/host/seccomp-tests/src/`, one directory deeper than
/// `CARGO_MANIFEST_DIR`.
fn repo_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

/// Collapse `.`/`..` components without touching the filesystem (the
/// path may not exist yet at the point this runs — it is what we are
/// about to check).
fn normalize(p: std::path::PathBuf) -> std::path::PathBuf {
    let mut out = std::path::PathBuf::new();
    for c in p.components() {
        match c {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

/// Recursively discover every file `entry_rel` (repo-root-relative)
/// pulls in via `mod X;` / `#[path = "P"] mod X;`, resolving
/// default-form declarations against the sibling file `X.rs` (this
/// tree never uses the `X/mod.rs` form) and `#[path]` ones against
/// `P` relative to the declaring file's own directory — exactly
/// `rustc`'s own module resolution. Returns repo-root-relative,
/// normalized paths, entry included; inline `mod x { .. }` blocks are
/// not files and are not followed (nothing to discover — their
/// content is already in the file that declares them).
///
/// Real filesystem reads (`std::fs::read_to_string`), deliberately
/// not `include_str!`: `include_str!` needs a path this function
/// only learns while running, so it cannot follow a `mod` tree it
/// has not been told about in advance — which was exactly the gap:
/// `every_module_a_binary_declares_is_scanned` used to check only
/// `mod` declarations WITHIN files `SOURCES` already hardcoded, one
/// level, never asking whether a newly added file — `COMPCLI.ELF`
/// gaining a `#[path] mod` — was in `SOURCES` at all.
fn discover_module_tree(entry_rel: &str) -> BTreeSet<String> {
    let mut visited = BTreeSet::new();
    let mut stack = vec![entry_rel.to_string()];
    while let Some(rel) = stack.pop() {
        if visited.contains(&rel) {
            continue;
        }
        let abs = repo_root().join(&rel);
        let src = match std::fs::read_to_string(&abs) {
            Ok(s) => s,
            Err(e) => panic!("{rel}: could not read {}: {e}", abs.display()),
        };
        visited.insert(rel.clone());
        let dir = std::path::Path::new(&rel)
            .parent()
            .unwrap_or(std::path::Path::new(""))
            .to_path_buf();
        let code = lex(&src, true);
        let ids = idents(&code);
        for w in ids.windows(2) {
            let ((at, kw), (nat, name)) = (w[0], w[1]);
            if kw != "mod" || next_non_ws(&code, nat + name.len()) != Some(b';') {
                continue;
            }
            let child = match path_attr_before(&code, at) {
                Some(p) => normalize(dir.join(p)),
                None => {
                    // The modules of `x.rs`, unless it is a crate root, are in `x/`.
                    let below = normalize(dir.join(std::path::Path::new(&rel).file_stem().unwrap()).join(format!("{name}.rs")));
                    if repo_root().join(&below).is_file() { below } else { normalize(dir.join(format!("{name}.rs"))) }
                }
            };
            let child_rel = child.to_string_lossy().into_owned();
            if !visited.contains(&child_rel) {
                stack.push(child_rel);
            }
        }
    }
    visited
}

/// A module a binary's `mod` tree pulls in — at any depth, `#[path]`
/// included — and this suite does not account for would hide its
/// calls from every other test here. Ground truth is a real,
/// recursive filesystem walk from the entry point (see
/// `discover_module_tree`), not a hardcoded per-image file list: a
/// list drifts the moment a binary gains a new module and nobody
/// remembers to add it here too, which is how a
/// `#[path]` module of `COMPCLI.ELF` once went unnoticed.
#[test]
fn every_module_a_binary_declares_is_scanned() {
    for &(image, lang, files) in SOURCES {
        if lang != Lang::Rust && lang != Lang::RustStd {
            continue;
        }
        let entry = files[0].0;
        let scanned: BTreeSet<&str> = files
            .iter()
            .map(|(p, _)| p.rsplit('/').next().unwrap().trim_end_matches(".rs"))
            .collect();
        for discovered in discover_module_tree(entry) {
            let base = discovered.rsplit('/').next().unwrap().trim_end_matches(".rs");
            let excluded = MODULES_NOT_IN_THE_IMAGE.iter().any(|e| e.0 == image && e.1 == base);
            assert!(
                excluded || scanned.contains(base),
                "{image}: `{discovered}` is reachable from its entry point's `mod` tree but \
                 is not in SOURCES (and not in MODULES_NOT_IN_THE_IMAGE) — add it, or the \
                 calls inside it are invisible to every other test in this file"
            );
        }
    }
}

/// **A libsys function named without a call is followed.** Handed to a
/// helper as `sys::yield_now`, it is issued wherever the helper calls it;
/// skipping it would drop that call from the derived set and the image's row.
///
/// **Canary.** Skip a qualified name that is not followed by `(` in
/// `derive_files` again: red.
#[test]
fn a_libsys_fn_handed_over_by_name_is_followed() {
    let src = "fn f() { wait_with(sys::yield_now, || ()); let _ = sys::cstr!(\"x\"); }";
    let (nrs, _) = derive_files("T", Lang::Rust, &[("t.rs", src)]);
    let n = numbers();
    assert!(nrs.contains(&n["SYS_YIELD"]), "{nrs:?}");
}

/// A program that names the lock of libsys, or its way to sleep, can sleep on a word, wake who sleeps there and rest once
/// asked to stop. Mutant `row-lock-cannot-sleep`: the row of a driver that shares one lists no futex wait.
#[test]
fn lock_users_can_sleep() {
    use azos_abi::syscall_nr as nr;
    let sleeps = BTreeSet::from([nr::SYS_FUTEX_WAIT, nr::SYS_FUTEX_WAKE, nr::SYS_SLEEP_UNTIL].map(|n| n as u16));
    for src in ["static L: sys::Lock<u8> = sys::Lock::new(0);", "struct Heap { lock: Word<azos_libsys::Parked> }"] {
        let (calls, _) = derive_files("LOCK.ELF", Lang::Rust, &[("lock.rs", src)]);
        assert_eq!(calls, sleeps, "{src}");
    }
    for &(image, lang, files) in SOURCES {
        if lang == Lang::Rust && files.iter().any(|(_, src)| lex(src, false).contains("sys::Lock")) {
            let p = profile_named(image.as_bytes()).unwrap_or_else(|| panic!("{image} has no row"));
            assert!(sleeps.iter().all(|n| p.syscalls.contains(n)), "{image}: a contended lock would end it");
        }
    }
}

/// **No native program lists the process id call** but the two benchmarks, which time its refusal, and the two images that
/// check it is refused. Mutant `native-row-asks-for-its-id`.
#[test]
fn process_id_is_foreign_only() {
    let id = azos_abi::syscall_nr::SYS_GETPID as u16;
    let native: Vec<&str> = IMAGE_PROFILES.iter()
        .filter(|p| p.syscalls.contains(&id) && !p.syscalls.contains(&(azos_abi::syscall_nr::SYS_FOREIGN_RESUME as u16)))
        .map(|p| p.image).collect();
    assert_eq!(native, ["SYSTEST.ELF", "LATBENCH.ELF", "ABITEST.ELF", "VSBENCH.ELF"]);
}

/// **Complete.** Each row allows every call its binary issues.
#[test]
fn every_image_profile_allows_every_call_its_binary_issues() {
    for p in IMAGE_PROFILES {
        let f = image_filter(p);
        for n in expected(p.image) {
            assert!(
                f.is_allowed(n),
                "{} issues syscall {n} and its profile does not allow it: the binary \
                 would be refused at that call. Add it to its row in \
                 crates/core/caps/src/seccomp.rs.",
                p.image,
            );
        }
    }
}

/// **The x86_64 runtime's own thread calls are listed.** Its
/// `arch_prctl(ARCH_SET_FS)` successor thread is a `SYS_THREAD_CREATE`
/// then a `SYS_SLEEP_UNTIL` loop, whatever the program calls: a row
/// derived from the program's Linux calls plus `RUNTIME_NATIVE` must
/// carry both. Runs where the host is x86_64 (the list is per target).
///
/// **Canary.** Remove either from `RUNTIME_NATIVE`: red.
#[cfg(target_arch = "x86_64")]
#[test]
fn the_x86_64_runtime_lists_its_thread_calls() {
    use azos_abi::syscall_nr::{SYS_SLEEP_UNTIL, SYS_THREAD_CREATE};
    for nr in [SYS_THREAD_CREATE, SYS_SLEEP_UNTIL] {
        assert!(azos_linux_rt::RUNTIME_NATIVE.contains(&(nr as u16)), "{nr}");
    }
}

/// **A program that writes only through its roles reaches what a lent
/// role leads to.** `roles::write_all` writes the console, a file or a
/// pipe: the derivation follows it into `roles.rs`, so an image whose
/// only output is a role keeps the console's lookup and write and a
/// file's write, and `wc < f` keeps the file read. A tool whose `Out` the
/// shell lent as a file is otherwise refused its first write at boot.
///
/// **Canary.** Drop `"roles"` from `LIBSYS_MODULES`: the role calls are
/// unknown and the derivation panics.
#[test]
fn a_role_write_reaches_the_console_and_a_file() {
    let o = op_names();
    let (nrs, ops) = derive_both("FLIGHT.ELF");
    assert!(nrs.contains(&(azos_abi::syscall_nr::SYS_CAP_INFO as u16)), "the console's lookup");
    for op in ["LOG_CONSOLE_WRITE", "NODE_WRITE"] {
        assert!(ops.contains(&o[op]), "FLIGHT.ELF writes only through roles and misses {op}");
    }
    let (_, ops) = derive_both("TOOLBOX.ELF");
    assert!(ops.contains(&o["NODE_READ"]), "a tool reading In misses NODE_READ");
}

/// **The runtime's own calls are listed.** A Linux image hosted by the
/// ring-3 runtime issues, in the program's address space, whatever the
/// runtime's `Native` implementation (`userspace/services/lxrt`) issues:
/// every `SYS_INVOKE` op it names must be in `RUNTIME_OPS`, and every
/// syscall number in `RUNTIME_NATIVE` or among those the personality's
/// table reaches. One missing is a hosted task killed at that call
/// (`SYS_CAP_INFO`, the console capability's lookup, was).
///
/// **Canary.** Remove `SYS_CAP_INFO` from `RUNTIME_NATIVE`, or
/// `LOG_CONSOLE_WRITE` from `RUNTIME_OPS`: red.
#[test]
fn the_runtime_lists_what_its_image_issues() {
    let files: &[(&str, &str)] = &[src!("userspace/services/lxrt/src/main.rs")];
    let (nrs, ops) = derive_files("LXRT", Lang::Rust, files);
    let mut allowed: BTreeSet<u16> = azos_linux_rt::RUNTIME_NATIVE.iter().copied().collect();
    for e in azos_linux_abi::TABLE {
        allowed.extend(e.native.iter().copied());
    }
    let n = numbers();
    let name = |x: u16| n.iter().find(|(_, v)| **v == x).map(|(k, _)| k.clone()).unwrap_or(format!("{x}"));
    let missing: Vec<String> = nrs.difference(&allowed).map(|&x| name(x)).collect();
    assert!(missing.is_empty(), "the runtime issues syscalls RUNTIME_NATIVE and the table do not list: {missing:?}");
    let listed: BTreeSet<u16> = azos_linux_rt::RUNTIME_OPS.iter().copied().collect();
    let o = op_names();
    let missing: Vec<String> = ops
        .difference(&listed)
        .map(|&x| o.iter().find(|(_, v)| **v == x).map(|(k, _)| k.to_string()).unwrap_or(format!("{x:#x}")))
        .collect();
    assert!(missing.is_empty(), "the runtime issues ops RUNTIME_OPS does not list: {missing:?}");
}

/// **Ops, complete and exact.** Each row lists, for `SYS_INVOKE`, exactly
/// the (kind, class) pairs the ops its binary's wrappers use belong to: an
/// op class nothing needs is authority a compromised binary gets for free,
/// and one it needs and lacks kills it at that call.
///
/// **Canary.** Add `LOG_CONSOLE_WAIT` to `TOOLBOX.ELF`'s `ops`: red, naming
/// the row.
#[test]
fn each_image_profile_lists_exactly_the_op_classes_its_binary_uses() {
    let mut bad = Vec::new();
    for p in IMAGE_PROFILES {
        let audited: BTreeSet<(u8, u8)> = AUDITED_OPS
            .iter()
            .filter(|a| a.0 == p.image)
            .map(|a| (azos_abi::invoke::op_kind(a.1), azos_abi::invoke::op_class(a.1)))
            .collect();
        let want: BTreeSet<(u8, u8)> = derive_ops(p.image).difference(&audited).copied().collect();
        let f = image_filter(p);
        let mut got = BTreeSet::new();
        for k in 0..azos_abi::invoke::OP_KINDS as u8 {
            for c in 0..azos_abi::invoke::CLASSES {
                if f.op_listed(k, c) {
                    got.insert((k, c));
                }
            }
        }
        if got != want {
            bad.push(format!(
                "{}: the ops its profile lists and the ops its source uses differ \
                 (profile {got:?}, derived {want:?})",
                p.image,
            ));
        }
        // The number the ops travel on is listed exactly when any op is used.
        // A Linux image has no native op of its own: the personality performs
        // the console's, and its translation table lists the number.
        let linux = sources_of(p.image).0 == Lang::LinuxC;
        if !linux && f.is_allowed(azos_abi::syscall_nr::SYS_INVOKE as u16) != !want.is_empty() {
            bad.push(format!("{}: SYS_INVOKE is listed iff the binary invokes an op", p.image));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// **Only the toolbox swaps.** `NODE_SWAP_ON` and `NODE_SWAP_OFF` sit in the admin class of `Node`; no other image lists it, and the toolbox lists it because `swapon` and `swapoff` use it.
///
/// **Canary.** Add `NODE_SWAP_ON` to another image's `ops`: red, naming it.
#[test]
fn only_toolbox_lists_swap_ops() {
    use azos_abi::invoke::{op_class, op_kind, NODE_SWAP_OFF, NODE_SWAP_ON};
    assert_eq!((op_kind(NODE_SWAP_ON), op_class(NODE_SWAP_ON)), (op_kind(NODE_SWAP_OFF), op_class(NODE_SWAP_OFF)));
    let (k, c) = (op_kind(NODE_SWAP_ON), op_class(NODE_SWAP_ON));
    let lists: Vec<&str> = IMAGE_PROFILES.iter().filter(|p| image_filter(p).op_listed(k, c)).map(|p| p.image).collect();
    assert_eq!(lists, ["TOOLBOX.ELF"]);
}

/// **Exact.** Each row allows nothing its binary does not issue.
#[test]
fn no_image_profile_allows_a_call_its_binary_does_not_issue() {
    for p in IMAGE_PROFILES {
        let want = expected(p.image);
        let f = image_filter(p);
        let got: BTreeSet<u16> = f.allowed[..f.count as usize].iter().copied().collect();
        assert_eq!(
            got, want,
            "{}: the profile and what the source issues differ (left: profile, \
             right: derived). A grant nothing needs is authority a compromised \
             binary gets for free.",
            p.image,
        );
    }
}

/// **Refused, or recorded; never silently allowed.** Every number outside a
/// row is refused by a row in enforcing mode, and let through and recorded
/// by a row in audit mode. That includes the never-issued calls and the
/// probes, which the source names. Every number inside is allowed.
#[test]
fn a_call_outside_an_image_profile_is_refused_or_recorded() {
    let mut outside_checked = 0usize;
    for p in IMAGE_PROFILES {
        let want = expected(p.image);
        let f = image_filter(p);
        assert!(f.enabled, "{}: an image profile must have the filter ON", p.image);
        let outside = if p.audit { FilterVerdict::Audit } else { FilterVerdict::Deny };
        for n in (0..1000u16).chain([u16::MAX]) {
            if want.contains(&n) {
                assert_eq!(f.verdict(n), FilterVerdict::Allow, "{} syscall {n}, in its profile", p.image);
            } else {
                assert_eq!(f.verdict(n), outside, "{} syscall {n}, outside its profile", p.image);
                outside_checked += 1;
            }
        }
    }
    assert!(outside_checked > 10_000, "only {outside_checked} outside calls checked");
}

/// Audit mode is for the two binaries that probe the kernel with calls it
/// must refuse on its own, and nothing else: every other shipped binary is
/// refused outside its row.
#[test]
fn only_the_two_probing_test_binaries_run_in_audit_mode() {
    let audit: BTreeSet<&str> = IMAGE_PROFILES.iter().filter(|p| p.audit).map(|p| p.image).collect();
    assert_eq!(audit, BTreeSet::from(["ABITEST.ELF", "CAPTEST.ELF"]));
}

/// The rows that differ from their derivation say why, and each claim is a
/// real one: the call is named in the source and is outside the row. The
/// refusal probes are refused by the FILTER, whatever the row's mode: uhello
/// checks `getpid() == E_PERM_DISPATCH`, which a call let through would
/// answer with a positive tid.
#[test]
fn every_departure_from_the_derivation_is_named_in_source_and_outside_the_row() {
    let nrs = numbers();
    for &(image, name, why) in NEVER_ISSUED.iter().chain(REFUSAL_PROBES) {
        let n = nrs[name];
        assert!(derive(image).contains(&n), "{image}: {name} is listed ({why}) but not in its source");
        assert!(!image_filter(row(image)).is_allowed(n), "{image} lists {name}, listed as {why}");
    }
    for &(image, name, why) in REFUSAL_PROBES {
        assert_eq!(image_filter(row(image)).verdict(nrs[name]), FilterVerdict::Deny, "{image}: {name} ({why})");
    }
}

/// The audited probes: issued raw by their binary, outside its row, let
/// through to the dispatcher and recorded. Only numbers that name no syscall
/// ride that way: if 116 or 999 is ever assigned, the probe would reach that
/// call's arm instead of a refusal.
#[test]
fn the_audit_rows_let_their_raw_probes_through_and_record_them() {
    let nrs = numbers();
    for &(image, probe, why) in AUDITED_PROBES {
        let p = row(image);
        assert!(p.audit, "{image} carries an audited probe ({why}) and is not in audit mode");
        assert!(derive(image).contains(&probe), "{image}: {probe} ({why}) is not in its source");
        assert!(!p.syscalls.contains(&probe), "{image} lists {probe}: it would go through unrecorded");
        assert_eq!(image_filter(p).verdict(probe), FilterVerdict::Audit, "{image}: {probe}");
        let names: Vec<&String> = nrs.iter().filter(|(_, v)| **v == probe).map(|(k, _)| k).collect();
        assert!(names.is_empty(), "{image}: probe {probe} is now {names:?}");
    }
    let with_probes: BTreeSet<&str> = AUDITED_PROBES.iter().map(|a| a.0).collect();
    assert_eq!(with_probes, BTreeSet::from(["ABITEST.ELF", "CAPTEST.ELF"]));
}

/// The live calls an audit row probes: issued by the binary,
/// outside its row, let through and recorded, and each a real syscall.
#[test]
fn the_audit_rows_probe_live_calls_outside_their_row() {
    let nrs = numbers();
    for &(image, n, why) in AUDITED_LIVE_CALLS {
        let p = row(image);
        assert!(p.audit, "{image} probes {n} ({why}) and is not in audit mode");
        assert!(derive(image).contains(&n), "{image}: {n} ({why}) is not in its source");
        assert!(!p.syscalls.contains(&n), "{image} lists {n}: it would go through unrecorded");
        assert_eq!(image_filter(p).verdict(n), FilterVerdict::Audit, "{image}: {n}");
        assert!(nrs.values().any(|v| *v == n), "{image}: {n} ({why}) names no syscall");
    }
}
