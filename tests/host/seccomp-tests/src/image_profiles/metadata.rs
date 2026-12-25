// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

/// **Bytes that depend on source and toolchain only.** Every userspace cargo
/// recipe goes through `$(USPACE_BUILD)`, which runs rustc under
/// `userspace/rustc_stable_metadata.py`, and that wrapper derives `-C metadata`
/// from nothing that names a directory.
///
/// Why it has to: each userspace crate is its own workspace with
/// `crates/core/libsys` as a path dependency outside it, so cargo hashes libsys's
/// absolute path into `-C metadata`; rustc turns that into the crate
/// disambiguator, and items are ordered by names that carry it. The same
/// companion_client sources built in two directories differed in `.strtab`, and
/// stripped, in 2975 bytes of `.text` (gate 40 refused one rebuilt in its
/// snapshot). Through the wrapper the two directories give identical ELFs. A
/// two-directory build belongs in `tools/gate/repro_check.sh`; this is the check
/// that costs nothing.
///
/// **Canary.** Drop `RUSTC_WRAPPER=...` from `USPACE_BUILD`: the definition
/// check fails. Put `os.getcwd()` into the wrapper's key: the key check fails.
#[test]
fn every_userspace_elf_is_built_with_path_independent_metadata() {
    const WRAPPER: &str = include_str!("../../../../../userspace/rustc_stable_metadata.py");
    let def = MAKEFILE
        .lines()
        .find(|l| l.starts_with("USPACE_BUILD :=") || l.starts_with("USPACE_BUILD ="))
        .expect("the Makefile defines no USPACE_BUILD");
    assert!(
        def.contains("RUSTC_WRAPPER='$(CURDIR)/userspace/rustc_stable_metadata.py' $(BUILDQ_BIN) $(CARGO) +$(RUST_CHANNEL) build --release"),
        "{def}",
    );
    // The channel is the dated one of rust-toolchain.toml, read by one script.
    let channel = MAKEFILE
        .lines()
        .find(|l| l.starts_with("RUST_CHANNEL :="))
        .expect("the Makefile defines no RUST_CHANNEL");
    assert!(channel.contains("tools/lib/rust_channel.sh"), "{channel}");
    assert!(include_str!("../../../../../tools/lib/rust_channel.sh").contains("rust-toolchain.toml"));
    assert!(
        include_str!("../../../../../rust-toolchain.toml")
            .lines()
            .any(|l| l.starts_with("channel") && l.contains("nightly-20")),
        "rust-toolchain.toml pins no dated nightly",
    );
    // Cargo does not rebuild when only RUSTC_WRAPPER changes, so the flags
    // carry a digest of the wrapper: a changed wrapper changes the fingerprint.
    // A recipe names its ISA's target and rustflags after $(USPACE_BUILD)
    // (one of these), and each starts its rustflags with the digest
    // (followed by the Kconfig's codegen flags, when any).
    const ISA_FLAGS: [&str; 9] = [
        "RV_UFLAGS",
        "AARCH64_UFLAGS",
        "X86_64_UFLAGS",
        "LXRT_UFLAGS_RISCV64",
        "LXRT_UFLAGS_AARCH64",
        "LXRT_UFLAGS_X86_64",
        "LXVDSO_UFLAGS_RISCV64",
        "LXVDSO_UFLAGS_AARCH64",
        "LXVDSO_UFLAGS_X86_64",
    ];
    let lines: Vec<&str> = MAKEFILE.lines().collect();
    let (riscv_vdso, riscv_vdso_rustflags) = ("LXVDSO_UFLAGS_RISCV64", "LXVDSO_RUSTFLAGS_RISCV64");
    for var in ISA_FLAGS {
        let (var, tail) = if var == riscv_vdso {
            (riscv_vdso_rustflags, "= --cfg=azos_stable_metadata_$(USPACE_METADATA_TAG) ")
        } else {
            (var, r#".rustflags=["--cfg=azos_stable_metadata_$(USPACE_METADATA_TAG)""#)
        };
        let at = lines
            .iter()
            .position(|l| l.starts_with(&format!("{var} ")) && l.contains('='))
            .unwrap_or_else(|| panic!("the Makefile defines no {var}"));
        let mut def = String::new();
        for l in &lines[at..] {
            def.push_str(l.trim_end_matches('\\'));
            if !l.ends_with('\\') {
                break;
            }
        }
        assert!(def.contains(tail), "{def}");
    }
    let tag = MAKEFILE
        .lines()
        .find(|l| l.starts_with("USPACE_METADATA_TAG :="))
        .expect("the Makefile defines no USPACE_METADATA_TAG");
    assert!(tag.contains(r#"open("userspace/rustc_stable_metadata.py", "rb")"#), "{tag}");
    // The two ML-service wrappers (BOARDIMG) only set the key
    // environment around $(USPACE_BUILD): they must end in it.
    const WRAPPED: [&str; 2] = ["&& $(MLSRV_QEMU_BUILD)", "&& $(MLSRV_BOARD_BUILD)"];
    for var in ["MLSRV_QEMU_BUILD", "MLSRV_BOARD_BUILD"] {
        let def = MAKEFILE
            .lines()
            .find(|l| l.starts_with(&format!("{var} =")))
            .unwrap_or_else(|| panic!("the Makefile defines no {var}"));
        assert!(def.ends_with(" $(USPACE_BUILD)"), "{def}");
    }
    for line in MAKEFILE.lines().filter(|l| l.trim_start().starts_with("cd $(")) {
        assert!(
            line.contains("&& $(USPACE_BUILD)") || WRAPPED.iter().any(|w| line.contains(w)),
            "a userspace recipe bypasses $(USPACE_BUILD): {line}",
        );
        let n = ISA_FLAGS.iter().filter(|v| line.contains(&format!("$({v})"))).count();
        assert_eq!(n, 1, "a userspace recipe names {n} ISA flag sets (one of {ISA_FLAGS:?}): {line}");
    }
    let recipes = MAKEFILE
        .lines()
        .filter(|l| l.contains("&& $(USPACE_BUILD)") || WRAPPED.iter().any(|w| l.contains(w)))
        .count();
    // The std programs (`Lang::RustStd`, the SDK) are built by
    // tools/build/sdk_cargo.py, which sets the same wrapper and the same
    // metadata tag itself (held below): their recipes are `$(SDK_BUILD_<isa>)`.
    let sdk_recipes = MAKEFILE.lines().filter(|l| l.starts_with('\t') && l.contains("$(SDK_BUILD_")).count();
    let rust_images = SOURCES.iter().filter(|s| s.1 == Lang::Rust).count();
    // One riscv64 recipe per Rust image (SOURCES' Lang::Rust count),
    // plus one aarch64 recipe per program — all 14, not 12: hello.S and
    // test.S are hand-assembled (SOURCES' Lang::Asm), but no aarch64 GNU
    // cross-assembler is available on this host, so their aarch64
    // counterparts (`userspace/tests/hello`, `userspace/tests/syscall_test`) are Rust
    // crates too and go through the same $(USPACE_BUILD). Phase 6 prep,
    // aarch64 parity — no aarch64 kernel exec path exists yet, so none of
    // this is in `SOURCES`/`IMAGE_ELFS`, which stay riscv64-only.
    // 15: the ring-3 buzzer and INA219 drivers.
    // 18 with the user shell and its tool image.
    // 19 with the power tool.
    // 20 with the Linux driver server skeleton.
    // 24 with the flight, behavior, config and OTA tools.
    // 25 with the kernel tracer's reader.
    // +1 riscv64: the board volume's own ML service
    // (the same crate, the named key), `$(MLSRV_ELF_BOARD)`.
    // +19 x86_64: `IMAGE_ELFS_X86_64`, one recipe per image.
    // +1 x86_64: vsbench's own x86_64 recipe.
    // +1 x86_64: vssrv, vsbench's ipc-roundtrip peer.
    // +1 on each of aarch64 and x86_64 with the terminal server (TERMD.ELF).
    // +1 on each of aarch64 and x86_64 with the name server (NAMESD.ELF).
    // +2 on each of riscv64, aarch64 and x86_64 with the decision server
    // and its tool (DECISD.ELF, WHY.ELF).
    // +2 on each of riscv64, aarch64 and x86_64 with the package installer
    // and its tool (PKGD.ELF, AZPKG.ELF), and +1 board recipe: the installer
    // verifies the signed topology, so the board volume has its own
    // (`$(PKGD_ELF_BOARD)`, like the ML service).
    // +1 on each of riscv64, aarch64 and x86_64 with the RPC server (RPCSRV.ELF).
    // +1 on each of riscv64, aarch64 and x86_64 with the Zenoh gateway (ZENOHD.ELF).
    // +1 on each of riscv64, aarch64 and x86_64 with the PTP daemon (PTPD.ELF).
    // +1 on each of riscv64, aarch64 and x86_64 with the NTP daemon (NTPD.ELF).
    // +1 on each of riscv64, aarch64 and x86_64 with the audio server (AUDIOD.ELF).
    // +0: the relay of the QUIC link (RPCQUIC.ELF) is a std program on the vendored
    // tree, built by tools/build/sdk_cargo.py like the TLS probe, not by `$(USPACE_BUILD)`.
    // +1 on each of riscv64, aarch64 and x86_64 with the MCP bridge (MCPD.ELF).
    // +1 on each of riscv64, aarch64 and x86_64 with the SSH server (SSHD.ELF).
    // +1 on each of riscv64, aarch64 and x86_64 with the login service (LOGIND.ELF).
    // +1 on each of riscv64, aarch64 and x86_64 with the virtual-machine monitor (VMMD.ELF).
    // +1 on each of riscv64, aarch64 and x86_64 with the input server (INPUTD.ELF).
    // +1 on each of riscv64, aarch64 and x86_64 with the compositor (COMPSRV.ELF).
    // +1 on each of aarch64 and x86_64 with abitest's children (ABICHILD.ELF).
    // +1 on each of riscv64, aarch64 and x86_64 with the component manager
    // (COMPMGR.ELF).
    // -1 on each of riscv64, aarch64 and x86_64 when WHY.ELF moved to `std`
    // (the SDK): its three recipes are `$(SDK_BUILD_<isa>)` now.
    // -1 on each of riscv64, aarch64 and x86_64 and on the board volume when PKGD.ELF
    // moved to `std` (it fetches over TLS): built by tools/build/sdk_cargo.py like
    // RPCQUIC.ELF, on the vendored tree.
    // +1 on each of aarch64 and x86_64 with the kernel log's sink (LOGD.ELF;
    // riscv64's is in `rust_images`).
    // +3 with the Linux runtime (`userspace/services/lxrt`), one per ISA
    // that hosts the personality: it is embedded in the kernel, not on a
    // disk, so it is in no `SOURCES`/`IMAGE_ELFS`.
    // +3 with the Linux vDSO (`crates/core/linux-vdso/object`), one per ISA: the kernel
    // embeds it, so it is in no `SOURCES`/`IMAGE_ELFS`.
    // +4 on x86_64 with SYSTEST.ELF, CAPTEST.ELF, LATBENCH.ELF and LXSRV.ELF.
    // +1 on each of aarch64 and x86_64 with the ring-3 virtio-rng driver
    // (RNGDRV.ELF; riscv64's is in `rust_images`).
    // +1 on each of riscv64 (in `rust_images`) and aarch64 with the ring-3 RTC
    // driver (RTCDRV.ELF; not on x86_64, whose CMOS clock stays the kernel's),
    // and +1 on each of aarch64 and x86_64 with the ring-3 USB HID driver
    // (HIDDRV.ELF; riscv64's is in `rust_images`).
    // +1 on each of riscv64 (in `rust_images`), aarch64 and x86_64 with the
    // basic utilities' image (COREUTIL.ELF), and again with the ring-3 ext4
    // server (EXT4D.ELF), again with the reference auditor (AUDREF.ELF), and again
    // with the pressure service (PRESSD.ELF).
    // +1 on each of riscv64 (in `rust_images`), aarch64 and x86_64 with the
    // accelerator example (ACCEL.ELF), again with the ACPI service (ACPID.ELF), with the installer (INSTALL.ELF) with STRESS.ELF and with NTEST.ELF.
    assert_eq!(
        recipes,
        rust_images + 56 + 1 + 55 + 3 + 3,
        "expected {rust_images} riscv64 + 56 aarch64 + 1 board + 55 x86_64 + 3 runtime + 3 vDSO $(USPACE_BUILD) recipes",
    );
    // The SDK's recipes, each on three ISAs: WHY.ELF, the SDK's own test (sdktest) and mallocbench.
    assert_eq!(sdk_recipes, 3 + 3 + 3, "expected 3 WHY.ELF, 3 sdktest and 3 mallocbench $(SDK_BUILD_<isa>) recipes");
    const SDK_CARGO: &str = include_str!("../../../../../tools/build/sdk_cargo.py");
    assert!(
        SDK_CARGO.contains(r#"env["RUSTC_WRAPPER"] = WRAPPER"#)
            && SDK_CARGO.contains(r#"WRAPPER = os.path.join(ROOT, "userspace", "rustc_stable_metadata.py")"#)
            && SDK_CARGO.contains(r#"flags = ["--cfg=azos_stable_metadata_" + wrapper_tag()]"#)
            && SDK_CARGO.contains("file_digest(WRAPPER)[:12]"),
        "tools/build/sdk_cargo.py no longer builds through the metadata wrapper with its digest as the cfg",
    );

    let key = WRAPPER
        .lines()
        .find(|l| l.trim_start().starts_with("key = "))
        .expect("the wrapper builds no metadata key");
    assert_eq!(
        key.trim(),
        r#"key = "\n".join([name, version, ctype, target] + sorted(cfgs))"#,
        "the wrapper's metadata key changed: it must name the unit, never a directory",
    );
    assert!(WRAPPER.contains(r#"out += ["-C", "metadata=" + value]"#), "the wrapper no longer replaces -C metadata");
    for names_a_directory in ["getcwd", "abspath", "realpath", "CARGO_MANIFEST_DIR", "CARGO_TARGET_DIR", "OUT_DIR"] {
        assert!(!WRAPPER.contains(names_a_directory), "the wrapper reads {names_a_directory}");
    }
}

/// **aarch64 parity.** The RISC-V scanner above requires every `"ecall"`
/// in a Rust userspace source to be paired with an `in("a7")` that sets
/// its number (`derive`'s `assert_eq!(with_strings.matches("\"ecall\""),
/// sites.len())`). This is the same invariant for the aarch64 twin —
/// `"svc #0"` / `in("x8")`, the register-convention analogue documented
/// in `crates/core/abi/src/syscall_nr.rs` — over every Lang::Rust image's
/// sources, plus `libsys` itself (the syscall layer these raw probes sit
/// outside of; `LIBSYS` is not a `SOURCES` entry, so it needs its own
/// pass).
///
/// **Phase 6 prep, not a profile check.** No aarch64 kernel dispatch
/// exists yet, so this does NOT feed `derive()`/`expected()` — the
/// `IMAGE_PROFILES` rows stay riscv64-only, bound to the seccomp
/// SHA-256 table `crates/core/caps/src/seccomp.rs` reads. What this test
/// catches is the aarch64 analogue of the bug the ecall/a7 check
/// catches: a raw `svc #0` whose `x8` the scanner (and, eventually, a
/// human auditing the seccomp surface) cannot see because it was not
/// spelled `in("x8")`.
#[test]
fn every_aarch64_svc_in_the_userspace_sources_has_a_declared_x8() {
    fn assert_paired(where_: &str, src: &str) {
        let with_strings = lex(src, true);
        let svc = trap_sites(&with_strings, ARM_TRAPS);
        let x8 = with_strings.matches("in(\"x8\")").count();
        assert_eq!(
            svc, x8,
            "{where_}: {svc} `svc #0` sites but {x8} `in(\"x8\")` sites — an aarch64 \
             trap whose number the scanner cannot see",
        );
    }
    for &(image, lang, files) in SOURCES {
        if lang != Lang::Rust && lang != Lang::RustStd {
            continue;
        }
        for &(path, src) in files {
            assert_paired(&format!("{image} ({path})"), src);
        }
    }
    for (i, src) in LIBSYS.iter().enumerate() {
        assert_paired(&format!("libsys[{i}]"), src);
    }
    // The std port layer's traps, which the std images' rows derive from
    // by name (`STDRT`), are paired on both ISAs the same way.
    for (i, src) in STDRT.iter().enumerate() {
        assert_paired(&format!("stdrt[{i}]"), src);
        let with_strings = lex(src, true);
        assert_eq!(
            trap_sites(&with_strings, RV_TRAPS),
            with_strings.matches("in(\"a7\")").count(),
            "stdrt[{i}]: an `ecall` whose number the scanner cannot see",
        );
    }
}
