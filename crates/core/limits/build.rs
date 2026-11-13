// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! build.rs for `azos_limits`
//!
//! Reads the workspace `.config` file, emits `generated.rs` into OUT_DIR,
//! and runs a set of compile-time validation invariants that reject nonsense
//! configuration combinations before any code is compiled.
//!
//! **Validation failures are hard errors** — the build aborts with a clear
//! message naming the option pair that violated the invariant.
//!
//! To change a value: `make menuconfig` or `make defconfig-<profile>`.

use azos_config::{parse_config, ConfigMap};
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    // -----------------------------------------------------------------------
    // Locate .config relative to the workspace root.
    //
    // CARGO_MANIFEST_DIR is `crates/core/limits/`, so go up three levels.
    // A Makefile wrapper can override with KCONFIG_CONFIG env var.
    // Read at run time, not with `env!`: cargo keeps a build-script binary
    // that another checkout compiled into a shared target dir (its fingerprint
    // names sources relative to the package), and a path baked in at compile
    // time would read that checkout's Kconfig tree.
    // -----------------------------------------------------------------------
    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR")
        .expect("cargo sets CARGO_MANIFEST_DIR for a build script"));
    let workspace_root = manifest_dir
        .parent()  // crates/core/
        .and_then(|p| p.parent())  // crates/
        .and_then(|p| p.parent())  // workspace root
        .expect("could not determine workspace root from CARGO_MANIFEST_DIR");

    let config_path_env = env::var("KCONFIG_CONFIG")
        .unwrap_or_else(|_| workspace_root.join(".config").to_string_lossy().to_string());

    let config_path = PathBuf::from(&config_path_env);

    // Emit rerun directive regardless of whether .config exists so changes
    // to the file trigger a rebuild.
    println!("cargo:rerun-if-changed={}", config_path.display());
    println!("cargo:rerun-if-env-changed=KCONFIG_CONFIG");

    // -----------------------------------------------------------------------
    // If .config is missing, skip generation (do not block `cargo check`).
    // The Makefile rule `$(KCONFIG_CONFIG):` creates it automatically.
    // -----------------------------------------------------------------------
    if !config_path.exists() {
        eprintln!(
            "cargo:warning=azos_limits: .config not found at {} — \
             run `make defconfig-generic-sbc-riscv64-dev` to generate it.  \
             Emitting empty generated.rs.",
            config_path.display()
        );
        let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
        let dest = out_dir.join("generated.rs");
        fs::write(
            &dest,
            "// GENERATED — .config was absent at build time.  Run `make defconfig-generic-sbc-riscv64-dev`.\n",
        )
        .expect("could not write empty generated.rs");
        return;
    }

    // -----------------------------------------------------------------------
    // Compute SHA-256 of .config for the header comment.
    // -----------------------------------------------------------------------
    let config_bytes = fs::read(&config_path)
        .unwrap_or_else(|e| panic!("could not read {}: {e}", config_path.display()));
    let digest = Sha256::digest(&config_bytes);
    let sha_hex = format!("{digest:x}");
    let sha12 = &sha_hex[..12];

    // -----------------------------------------------------------------------
    // Parse .config.
    // -----------------------------------------------------------------------
    let mut cfg = parse_config(config_path.to_str().unwrap())
        .unwrap_or_else(|e| panic!("azos-config: parse error in {}: {e}", config_path.display()));

    // -----------------------------------------------------------------------
    // Bools a valid .config leaves out. kconfiglib writes nothing
    // for a bool that is n and hidden: a `visible if` menu (the Robot menu
    // outside USE_ROBOT), an `if` block, a `depends on`. The value is n
    // all the same, and code that is compiled into every image may still read
    // one, so each one the Kconfig tree declares as hideable is filled in as n.
    // A bool that is always written is not filled: a .config without one
    // predates the Kconfig tree, and its consumer fails to compile instead
    // of reading a silent `false` (regenerate with `make olddefconfig`).
    // -----------------------------------------------------------------------
    // `config/Kconfig.userspace` is generated (not committed) from the
    // directories under userspace/; kconfiglib regenerates it at every parse
    // (the root Kconfig's `$(shell,...)` line, which this reader does not
    // evaluate), so run the generator here too before the tree is read. No
    // `rerun-if-changed` on userspace/: a userspace build would rebuild the
    // kernel, and nothing compiled reads a program's own symbol; the
    // `.config` (regenerated by every make entry point) carries the rest.
    let gen = workspace_root.join("tools/build/gen_userspace_kconfig.py");
    println!("cargo:rerun-if-changed={}", gen.display());
    let st = std::process::Command::new("python3")
        .arg(&gen).arg("--root").arg(workspace_root)
        .status()
        .unwrap_or_else(|e| panic!("azos_limits: cannot run python3 {}: {e}", gen.display()));
    if !st.success() {
        panic!("azos_limits: {} failed (see the line above)", gen.display());
    }
    let (kconfig_syms, kconfig_files) =
        azos_config::read_kconfig_tree(workspace_root, "Kconfig")
            .unwrap_or_else(|e| panic!("azos-config: cannot read the Kconfig tree under {}: {e}",
                                       workspace_root.display()));
    for f in &kconfig_files {
        println!("cargo:rerun-if-changed={}", f.display());
    }
    for name in azos_config::hidden_bools(&kconfig_syms) {
        cfg.entry(name).or_insert_with(|| "n".to_string());
    }
    // An int, hex or string that something hid keeps its literal default: a
    // crate that is compiled either way still reads its const.
    for (name, default) in azos_config::hidden_value_defaults(&kconfig_syms) {
        cfg.entry(name).or_insert(default);
    }

    // -----------------------------------------------------------------------
    // Run validation invariants BEFORE emitting Rust source.
    // A failed invariant panics the build with a clear error message.
    // -----------------------------------------------------------------------
    run_validations(&cfg);
    check_target_features(workspace_root, &config_path);

    // -----------------------------------------------------------------------
    // Emit generated.rs into OUT_DIR.
    // -----------------------------------------------------------------------
    let mut out = String::new();
    azos_config::emit_rust(&cfg, &mut out, sha12);
    emit_kheap_slab_classes(&cfg, &mut out);
    emit_preset_prompt(&cfg, &mut out);

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let dest = out_dir.join("generated.rs");
    fs::write(&dest, &out)
        .unwrap_or_else(|e| panic!("could not write {}: {e}", dest.display()));

    // (informational — only shown with `cargo build -vv`)
    let const_count = out.lines().filter(|l| l.starts_with("pub const ")).count();
    eprintln!("azos_limits: emitted {const_count} consts from .config [{sha12}]");
}

// ---------------------------------------------------------------------------
// Helper: read a u64 value from ConfigMap (decimal or hex string).
// Panics if the key is absent or the value cannot be parsed.
// ---------------------------------------------------------------------------
fn get_u64(cfg: &ConfigMap, key: &str) -> Option<u64> {
    let val = cfg.get(key)?;
    if val == "y" || val == "n" {
        return None; // bool, not integer
    }
    if val.starts_with("0x") || val.starts_with("0X") {
        return u64::from_str_radix(&val[2..], 16).ok();
    }
    val.parse::<u64>().ok()
}

fn get_u64_required(cfg: &ConfigMap, key: &str) -> u64 {
    get_u64(cfg, key)
        .unwrap_or_else(|| panic!("validation: required integer key {key} is missing or non-numeric in .config"))
}

fn get_bool(cfg: &ConfigMap, key: &str) -> bool {
    cfg.get(key).map(|v| v == "y").unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Validation invariants.
// Every check panics with a descriptive message on failure.
// ---------------------------------------------------------------------------
/// The ISA baseline level and the extension choices it contains
/// (config/arch/Kconfig.isa, "Hardware support model"): an extension that is
/// part of the level is in the compiled code, so `n` or `probe` for it
/// would be a promise the binary cannot keep.
fn validate_isa_levels(cfg: &ConfigMap) {
    let on = |k: &str| get_bool(cfg, k);
    let mut bad: Vec<String> = Vec::new();
    if on("ARCH_AARCH64") {
        let minor = [("AARCH64_LEVEL_8_5", 5), ("AARCH64_LEVEL_8_4", 4), ("AARCH64_LEVEL_8_3", 3),
                     ("AARCH64_LEVEL_8_2", 2), ("AARCH64_LEVEL_8_1", 1)]
            .iter().find(|(k, _)| on(k)).map(|&(_, m)| m).unwrap_or(0);
        for (ext, from) in [("A64_LSE", 1), ("A64_CRC32", 1), ("A64_PAN", 1), ("A64_PAUTH", 3), ("A64_BTI", 5)] {
            if minor >= from && !on(&format!("{ext}_REQUIRE")) {
                bad.push(format!("{ext} must be `require` at Armv8.{minor} (Armv8.{from} includes it)"));
            }
        }
        if on("FP_SVE") && on("A64_SVE_NEVER") {
            bad.push("FP_SVE saves SVE state but A64_SVE is n".to_string());
        }
    }
    if on("ARCH_X86_64") {
        // config/arch/Kconfig.isa hides these choices' contradicting members;
        // a hand-edited .config is refused here.
        let level = [("X86_64_LEVEL_V4", 4), ("X86_64_LEVEL_V3", 3), ("X86_64_LEVEL_V1", 1)]
            .iter().find(|(k, _)| on(k)).map(|&(_, l)| l).unwrap_or(2);
        for (ext, from) in [("X86_SSE4_2", 2), ("X86_POPCNT", 2), ("X86_XSAVE", 3), ("X86_AVX", 3),
                            ("X86_AVX2", 3), ("X86_BMI1", 3), ("X86_BMI2", 3), ("X86_FMA", 3),
                            ("X86_MOVBE", 3), ("X86_AVX512F", 4), ("X86_AVX512BW", 4),
                            ("X86_AVX512CD", 4), ("X86_AVX512DQ", 4), ("X86_AVX512VL", 4)] {
            if level >= from && !on(&format!("{ext}_REQUIRE")) {
                bad.push(format!("{ext} must be `require` at x86-64-v{level} (x86-64-v{from} includes it)"));
            }
        }
        // An extension whose prerequisite is `n` can never be used.
        for (ext, needs) in [("X86_AVX", "X86_XSAVE"), ("X86_AVX2", "X86_AVX"), ("X86_FMA", "X86_AVX"),
                             ("X86_AVX512F", "X86_AVX2"), ("X86_AVX512BW", "X86_AVX512F"),
                             ("X86_AVX512CD", "X86_AVX512F"), ("X86_AVX512DQ", "X86_AVX512F"),
                             ("X86_AVX512VL", "X86_AVX512F"), ("X86_PKU", "X86_XSAVE"),
                             ("X86_XSAVEOPT", "X86_XSAVE"), ("X86_XSAVES", "X86_XSAVE"),
                             ("X86_CET_IBT", "X86_XSAVES"), ("X86_CET_SHSTK", "X86_XSAVES")] {
            if !on(&format!("{ext}_NEVER")) && on(&format!("{needs}_NEVER")) {
                bad.push(format!("{ext} is not n but {needs}, which it needs, is n"));
            }
        }
    }
    if on("ARCH_RISCV64") && on("RISCV64_LEVEL_RV64GCV") && on("RV_V_PROBE") {
        bad.push("RV_V is probe but the level rv64gcv says every hart has V: use require (or n)".to_string());
    }
    if !bad.is_empty() {
        panic!("validation FAIL: ISA level and extension choices disagree:\n  {}\n\
                Fix: change the extension in make config, or lower the level.",
               bad.join("\n  "));
    }
}

/// The kernel's target features against the Kconfig's (bare-metal builds
/// only): every feature the level and the `require` extensions put in the
/// baseline must be enabled, and a codegen-changing feature the Kconfig
/// does not ask for must not be (a K1 flag in a VF2 build, `+lse` in an
/// Armv8.0 one: a binary for another board). The lists come from the one
/// emitter, tools/build/kconfig_to_cargo.py `--target-features`; the flags reach
/// cargo through `--rustflags` (every Makefile kernel rule).
fn check_target_features(workspace_root: &std::path::Path, config_path: &std::path::Path) {
    // Kernel builds only. A user image links this crate too (mlsrv), for
    // the target triple of the user images: hard-float `aarch64-unknown-none`
    // (the kernel is `-softfloat`), and on riscv64 the kernel's own triple
    // but with the userspace build's `--cfg azos_stable_metadata_*` marker
    // (Makefile USPACE_BUILD). Its flags come from `--user-rustflags`. A
    // build for another ISA than the config's is not checked either.
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let cfg_arch = std::fs::read_to_string(config_path).unwrap_or_default();
    let cfg_is = |a: &str| cfg_arch.lines().any(|l| l == format!("CONFIG_ARCH_{a}=y"));
    let flags = env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    let kernel = env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none")
        && !flags.contains("azos_stable_metadata_")
        && match arch.as_str() {
            "riscv64" => cfg_is("RISCV64") || !(cfg_is("AARCH64") || cfg_is("X86_64")),
            "aarch64" => cfg_is("AARCH64")
                && env::var("CARGO_CFG_TARGET_ABI").as_deref() == Ok("softfloat"),
            "x86_64" => cfg_is("X86_64"),
            _ => false,
        };
    if !kernel {
        return;
    }
    let script = workspace_root.join("tools/build/kconfig_to_cargo.py");
    println!("cargo:rerun-if-changed={}", script.display());
    println!("cargo:rerun-if-env-changed=CARGO_ENCODED_RUSTFLAGS");
    let out = std::process::Command::new("python3")
        .arg(&script).arg("--target-features").arg(config_path)
        .output()
        .unwrap_or_else(|e| panic!("azos_limits: cannot run python3 {}: {e}", script.display()));
    if !out.status.success() {
        panic!("azos_limits: {} --target-features failed: {}", script.display(),
               String::from_utf8_lossy(&out.stderr));
    }
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let list = |key: &str| -> Vec<String> {
        text.lines().find_map(|l| l.strip_prefix(key))
            .map(|v| v.split(',').filter(|s| !s.is_empty()).map(str::to_string).collect())
            .unwrap_or_default()
    };
    let (require, control) = (list("require="), list("control="));
    let have_s = env::var("CARGO_CFG_TARGET_FEATURE").unwrap_or_default();
    let have: Vec<&str> = have_s.split(',').collect();
    let missing: Vec<&String> = require.iter().filter(|f| !have.contains(&f.as_str())).collect();
    let extra: Vec<&String> = control.iter()
        .filter(|f| have.contains(&f.as_str()) && !require.contains(f)).collect();
    if !missing.is_empty() || !extra.is_empty() {
        panic!(
            "ISA baseline mismatch: {} asks for target features {:?}, the build has {:?} \
             (missing {:?}, not asked for {:?}). Build through make, or pass \
             RUSTFLAGS=\"$(python3 tools/build/kconfig_to_cargo.py --rustflags {})\" with the \
             linker script.",
            config_path.display(), require, have, missing, extra, config_path.display()
        );
    }
}

fn run_validations(cfg: &ConfigMap) {
    // A split image or a confidential posture without a resident monitor
    // would run as hosted while claiming otherwise. Kconfig refuses the
    // request, and a .config written by hand that still carries it stops here.
    if (get_bool(cfg, "VIRT_SPLIT") || get_bool(cfg, "SECURITY_CONFIDENTIAL"))
        && !get_bool(cfg, "ARCH_HAS_HYP_MONITOR")
    {
        panic!("validation FAIL: VIRT_SPLIT / SECURITY_CONFIDENTIAL without ARCH_HAS_HYP_MONITOR: \
                this ISA has no resident monitor, so the image would run its guests hosted and \
                call it split. Fix: choose VIRT_HOSTED (or another SECURITY posture).");
    }
    // The console login starts the native shell after a login: with another
    // console program (or none) the login row would exist and nothing would
    // ask for a credential.
    if get_bool(cfg, "CONSOLE_LOGIN") && !get_bool(cfg, "CONSOLE_PROGRAM_SH") {
        let path = cfg.get("CONSOLE_PATH").map(String::as_str).unwrap_or("");
        panic!("validation FAIL: CONSOLE_LOGIN=y needs the native shell as the console program \
                (CONSOLE_PROGRAM_SH), and CONSOLE_PATH is {path:?}: nothing would ask for the \
                login. Fix: choose the native shell in `make config` (Userspace programs), or \
                turn CONSOLE_LOGIN off.");
    }
    // -----------------------------------------------------------------------
    // L0/L0b landed the module loader and the empty server only.
    // `LINUX_DRIVERS` alone would be a menu with nothing behind it, so it
    // builds only together with the dev option that says what it builds: the
    // server skeleton (`LX_SERVER_SKELETON`, no Linux object). A driver class
    // adds its own option in the change that lands it.
    // -----------------------------------------------------------------------
    if get_bool(cfg, "LINUX_DRIVERS") && !get_bool(cfg, "LX_SERVER_SKELETON") {
        panic!(
            "validation FAIL: CONFIG_LINUX_DRIVERS=y without CONFIG_LX_SERVER_SKELETON=y: only \
             the empty server skeleton exists; the first Linux module is stage L1.\n\
             Fix: turn it off or enable the skeleton (`make menuconfig`, \"Linux compatibility\"). \
             An image with a Linux module will also ship as GPL-2.0-only."
        );
    }

    // -----------------------------------------------------------------------
    // Ring-3 port I/O: one bitmap bit per port, and only x86_64 has ports.
    // Absent (an old .config): skipped, the Rust side fails on the const.
    // -----------------------------------------------------------------------
    if let Some(ports) = get_u64(cfg, "X86_IOPORT_BITMAP_PORTS") {
        if ports % 8 != 0 || ports > 65536 {
            panic!(
                "validation FAIL: X86_IOPORT_BITMAP_PORTS ({ports}) is not a multiple of 8 \
                 in 0..=65536: the TSS I/O bitmap holds one bit per port, whole bytes. \
                 Fix: pick a multiple of 8 in .config."
            );
        }
        if ports != 0 && !get_bool(cfg, "ARCH_X86_64") {
            panic!(
                "validation FAIL: X86_IOPORT_BITMAP_PORTS ({ports}) is not 0 on an ISA \
                 with no port space. Fix: set it to 0 (only ARCH_X86_64 has I/O ports)."
            );
        }
    }

    // -----------------------------------------------------------------------
    // Network socket capacity
    //
    // The original design note said +16; config/limits/Kconfig.limits help text says +4.
    // We use +4 to match the Kconfig documentation and to allow the only
    // existing defconfig (edge: MAX_SOCKETS=16, TCP_MAX_CONNS=8) to pass.
    // (Kconfig says "+4 reserved UDP slots" and is the normative per-file
    //  specification.)
    // -----------------------------------------------------------------------
    const MIN_UDP_RESERVE: u64 = 4;
    let max_sockets     = get_u64_required(cfg, "MAX_SOCKETS");
    let tcp_max_conns   = get_u64_required(cfg, "TCP_MAX_CONNS");
    if max_sockets < tcp_max_conns + MIN_UDP_RESERVE {
        panic!(
            "validation FAIL: MAX_SOCKETS ({max_sockets}) < TCP_MAX_CONNS ({tcp_max_conns}) + \
             {MIN_UDP_RESERVE} (UDP reserve). \
             Fix: increase MAX_SOCKETS or decrease TCP_MAX_CONNS in .config."
        );
    }

    // -----------------------------------------------------------------------
    // File descriptor capacity
    // MAX_FDS_TOTAL >= MAX_TASKS / 4 * MAX_FDS_PER_PROC
    // (rough: if every 4th task uses its max FD budget, we can serve them all)
    // -----------------------------------------------------------------------
    let max_fds_total   = get_u64_required(cfg, "MAX_FDS_TOTAL");
    let max_tasks       = get_u64_required(cfg, "MAX_TASKS");
    let max_fds_per_proc = get_u64_required(cfg, "MAX_FDS_PER_PROC");
    // Average-case sizing: assume each task uses ~4 FDs on average
    // (stdin/stdout/stderr + one TCP socket).  MAX_FDS_PER_PROC is the
    // per-task CEILING — well-behaved tasks rarely use more than 4.  The
    // previous formula `(MAX_TASKS/4) × MAX_FDS_PER_PROC` was a
    // worst-case-on-25%-of-tasks heuristic that scaled super-linearly with
    // the per-proc cap and rejected reasonable fleet configs.
    const AVG_FDS_PER_TASK: u64 = 4;
    let fds_required = max_tasks * AVG_FDS_PER_TASK;
    if max_fds_total < fds_required {
        panic!(
            "validation FAIL: MAX_FDS_TOTAL ({max_fds_total}) < \
             MAX_TASKS * {AVG_FDS_PER_TASK} = {fds_required} (average FDs/task budget). \
             Fix: increase MAX_FDS_TOTAL in .config, or reduce MAX_TASKS."
        );
    }
    // Also reject the (unusual) case where per-proc cap exceeds the global
    // pool — a single task could starve everyone else.
    if max_fds_per_proc > max_fds_total {
        panic!(
            "validation FAIL: MAX_FDS_PER_PROC ({max_fds_per_proc}) > MAX_FDS_TOTAL ({max_fds_total}). \
             One task could exhaust the entire FD pool."
        );
    }

    // -----------------------------------------------------------------------
    // Capability pool capacity
    // MAX_CAPS_TOTAL >= MAX_TASKS * 8
    // -----------------------------------------------------------------------
    let max_caps_total  = get_u64_required(cfg, "MAX_CAPS_TOTAL");
    let caps_required   = max_tasks * 8;
    if max_caps_total < caps_required {
        panic!(
            "validation FAIL: MAX_CAPS_TOTAL ({max_caps_total}) < MAX_TASKS*8 = {caps_required}. \
             Fix: increase MAX_CAPS_TOTAL in .config."
        );
    }

    // -----------------------------------------------------------------------
    // Kernel heap size
    // Must cover the static-table footprints.  Note that kernel stacks live
    // in a DEDICATED arena (sized via KERNEL_STACK_SIZE_KB × MAX_TASKS but
    // allocated from the linker's `.bss`, not the runtime heap), so we do
    // NOT include them in the heap floor.
    //
    // Formula (bytes), sized from the largest few in-heap structures:
    //   MAX_TASKS    * 384   — TCB metadata (state, ptr, accounting)
    //   MAX_CAPS_TOTAL * 64  — capability table entries
    //   + 64 KiB             — slop / IPC / FS overhead
    //
    // The previous formula included a 1 MiB hard floor that rejected the
    // embedded profile (512 KiB heap), and double-counted kernel stacks
    // that don't actually live on the heap.
    // -----------------------------------------------------------------------
    let heap_size_kib = get_u64_required(cfg, "KERNEL_HEAP_SIZE");
    let heap_size_bytes = heap_size_kib * 1024;

    const TCB_BYTES:    u64 = 384;
    const CAP_BYTES:    u64 = 64;
    const SLOP_BYTES:   u64 = 64 * 1024;

    let min_heap = max_tasks       * TCB_BYTES
        + max_caps_total  * CAP_BYTES
        + SLOP_BYTES;

    if heap_size_bytes < min_heap {
        panic!(
            "validation FAIL: KERNEL_HEAP_SIZE ({heap_size_kib} KiB = {heap_size_bytes} bytes) < \
             estimated minimum {min_heap} bytes \
             (MAX_TASKS*{TCB_BYTES} + MAX_CAPS_TOTAL*{CAP_BYTES} + {SLOP_BYTES}). \
             Fix: increase KERNEL_HEAP_SIZE in .config, or reduce MAX_TASKS."
        );
    }

    // -----------------------------------------------------------------------
    // Kernel heap ceiling against RAM_SIZE
    //
    // KERNEL_HEAP_SIZE is a ceiling on the pages the heap takes from the page
    // allocator on demand (crates/core/mm/src/kheap.rs), not a reservation.
    // RAM_SIZE is the RAM the board is expected to have. A ceiling above it
    // bounds nothing, so it is refused as a misconfiguration.
    // -----------------------------------------------------------------------
    if let Some(ram_mib) = get_u64(cfg, "RAM_SIZE") {
        let ram_bytes = ram_mib * 1024 * 1024;
        if heap_size_bytes > ram_bytes {
            panic!(
                "validation FAIL: KERNEL_HEAP_SIZE ({heap_size_kib} KiB) > RAM_SIZE ({ram_mib} MiB): \
                 a heap ceiling above the RAM bounds nothing. \
                 Fix: lower KERNEL_HEAP_SIZE or raise RAM_SIZE in .config."
            );
        }
    }

    // -----------------------------------------------------------------------
    // The per-task kernel stacks against RAM_SIZE
    //
    // Each task's stack is mapped from page frames when the task is made, so
    // MAX_TASKS live tasks need MAX_TASKS x KERNEL_STACK_SIZE_KB of RAM before
    // anything else: a configuration whose stacks alone reach RAM_SIZE cannot
    // reach its own task limit, and the message says which limits to lower.
    // -----------------------------------------------------------------------
    if let (Some(ram_mib), Some(stack_kib)) = (get_u64(cfg, "RAM_SIZE"), get_u64(cfg, "KERNEL_STACK_SIZE_KB")) {
        let stacks_mib = (max_tasks * stack_kib).div_ceil(1024);
        if stacks_mib >= ram_mib {
            panic!(
                "validation FAIL: MAX_TASKS {max_tasks} x KERNEL_STACK_SIZE_KB {stack_kib} KiB = {stacks_mib} MiB \
                 of kernel stacks, before the other tables, but RAM_SIZE gives {ram_mib} MiB. \
                 Fix: raise RAM_SIZE, or lower MAX_TASKS or KERNEL_STACK_SIZE_KB in .config."
            );
        }
    }

    // -----------------------------------------------------------------------
    // Board → arch consistency
    // -----------------------------------------------------------------------
    let board_vf2      = get_bool(cfg, "BOARD_VF2");
    let board_k1       = get_bool(cfg, "BOARD_K1");
    let arch_riscv64   = get_bool(cfg, "ARCH_RISCV64");
    let arch_aarch64   = get_bool(cfg, "ARCH_AARCH64");

    if board_vf2 && !arch_riscv64 {
        panic!(
            "validation FAIL: BOARD_VF2=y requires ARCH_RISCV64=y (JH7110 is a RISC-V SoC). \
             Fix: set ARCH_RISCV64=y in .config."
        );
    }
    if board_k1 && !arch_riscv64 {
        panic!(
            "validation FAIL: BOARD_K1=y requires ARCH_RISCV64=y (SpacemiT K1 is a RISC-V SoC). \
             Fix: set ARCH_RISCV64=y in .config."
        );
    }

    // -----------------------------------------------------------------------
    // FP extension consistency
    // FP_NEON requires ARCH_AARCH64; FP_RVV requires HAS_RVV
    // -----------------------------------------------------------------------
    let fp_neon = get_bool(cfg, "FP_NEON");
    let fp_rvv  = get_bool(cfg, "FP_RVV");
    let has_rvv = get_bool(cfg, "HAS_RVV");

    if fp_neon && !arch_aarch64 {
        panic!(
            "validation FAIL: FP_NEON=y requires ARCH_AARCH64=y (NEON is an Aarch64 feature). \
             Fix: select ARCH_AARCH64 or choose a different FP context."
        );
    }
    if fp_rvv && !has_rvv {
        panic!(
            "validation FAIL: FP_RVV=y but HAS_RVV=n — the target SoC does not have RVV hardware. \
             Fix: set RV_V to probe or require, or choose FP_HARDFLOAT_D as the FP context."
        );
    }

    validate_isa_levels(cfg);

    // -----------------------------------------------------------------------
    // Secure boot → OTA signature mandatory
    // -----------------------------------------------------------------------
    let secure_boot = get_bool(cfg, "SECURE_BOOT_ENFORCED");
    let ota_sig_man = get_bool(cfg, "OTA_SIG_MANDATORY");
    if secure_boot && !ota_sig_man {
        panic!(
            "validation FAIL: SECURE_BOOT_ENFORCED=y but OTA_SIG_MANDATORY=n. \
             Secure boot requires all OTA images to be signed to prevent \
             downgrade attacks. Fix: set OTA_SIG_MANDATORY=y in .config."
        );
    }

    // -----------------------------------------------------------------------
    // PMP regions reserved ≤ 12
    // (hardware cap is 16; we need at least 4 slots for user-process isolation)
    // -----------------------------------------------------------------------
    const PMP_MAX_RESERVED: u64 = 12;
    let pmp_reserved = get_u64_required(cfg, "PMP_REGIONS_RESERVED");
    if pmp_reserved > PMP_MAX_RESERVED {
        panic!(
            "validation FAIL: PMP_REGIONS_RESERVED={pmp_reserved} exceeds maximum {PMP_MAX_RESERVED}. \
             RISC-V M-mode hardware has 16 PMP regions; reserving more than {PMP_MAX_RESERVED} \
             leaves fewer than 4 slots for user-process isolation. \
             Fix: reduce PMP_REGIONS_RESERVED in .config."
        );
    }

    // -----------------------------------------------------------------------
    // Per-task capability ceiling vs global pool
    // MAX_CAPS_PER_TASK <= MAX_CAPS_TOTAL — a single task cannot be allowed
    // to request more capability slots than the entire pool holds.  Mirrors
    // the MAX_FDS_PER_PROC <= MAX_FDS_TOTAL invariant above; the FD check
    // existed but the cap-table parallel was missing.
    // -----------------------------------------------------------------------
    let max_caps_per_task = get_u64_required(cfg, "MAX_CAPS_PER_TASK");
    if max_caps_per_task > max_caps_total {
        panic!(
            "validation FAIL: MAX_CAPS_PER_TASK ({max_caps_per_task}) > MAX_CAPS_TOTAL ({max_caps_total}). \
             One task could exhaust the entire capability pool. \
             Fix: reduce MAX_CAPS_PER_TASK or increase MAX_CAPS_TOTAL in .config."
        );
    }

    // -----------------------------------------------------------------------
    // WCET measurement point capacity
    // WCET_MAX_POINTS must accommodate the 9 hardcoded fixed kernel points
    // (IDs 0-8: pid_loop, sensor_read, ctx_switch, timer_isr, actuator_write,
    // net_send, cnn_infer, lidar_scan, path_plan) before any
    // `#[wcet(...)]`-generated point is added.  Setting it below 9 would
    // index out of the static WCET table on the first timer ISR.
    //
    // This is a structural invariant — independent of Kconfig range, which
    // already enforces >= 16, but the panic message documents the constraint
    // for anyone editing config/limits/Kconfig.limits later.
    // -----------------------------------------------------------------------
    const WCET_FIXED_POINTS: u64 = 9;
    let wcet_max_points = get_u64_required(cfg, "WCET_MAX_POINTS");
    if wcet_max_points < WCET_FIXED_POINTS {
        panic!(
            "validation FAIL: WCET_MAX_POINTS ({wcet_max_points}) < {WCET_FIXED_POINTS} \
             (the kernel's hardcoded fixed WCET points pid_loop..path_plan, IDs 0-8). \
             Fix: set WCET_MAX_POINTS >= {WCET_FIXED_POINTS} in .config; the embedded \
             profile default of 32 is a safe minimum."
        );
    }

    // -----------------------------------------------------------------------
    // PAGE_SHIFT (config/arch/Kconfig.isa): the base page. riscv64 has exactly
    // one (Sv39, 4 KiB); aarch64 takes 12, 14 or 16 from the AARCH64_PAGE_*
    // choice. The kernel additionally asserts that azos_arch_api's
    // feature-selected PAGE_SIZE equals 1 << this, so `.config` and the
    // cargo features cannot silently disagree.
    // -----------------------------------------------------------------------
    let page_shift = get_u64_required(cfg, "PAGE_SHIFT");
    if get_bool(cfg, "ARCH_RISCV64") && page_shift != 12 {
        panic!(
            "validation FAIL: PAGE_SHIFT ({page_shift}) on ARCH_RISCV64 — Sv39's only \
             base page is 4 KiB (PAGE_SHIFT = 12). Large mappings on riscv64 are \
             LOCKED_HUGE_LEAVES, not a different base page."
        );
    }
    if !matches!(page_shift, 12 | 14 | 16) {
        panic!(
            "validation FAIL: PAGE_SHIFT ({page_shift}) is not a VMSAv8-64 granule \
             (12 / 14 / 16). Fix: pick AARCH64_PAGE_4K / _16K / _64K."
        );
    }
    let page_bytes: u64 = 1 << page_shift;

    // -----------------------------------------------------------------------
    // KERNEL_STACK_SIZE_KB must be more than one page (the deepest chain is
    // well above it) and a whole number of pages: each stack is mapped page
    // by page in the stack window (crates/core/mm/src/kstack.rs), below a
    // guard of its own outside its size.
    // -----------------------------------------------------------------------
    let stack_guard_page_bytes: u64 = page_bytes;
    let kernel_stack_kb = get_u64_required(cfg, "KERNEL_STACK_SIZE_KB");
    let kernel_stack_bytes = kernel_stack_kb * 1024;
    if kernel_stack_bytes <= stack_guard_page_bytes {
        panic!(
            "validation FAIL: KERNEL_STACK_SIZE_KB ({kernel_stack_kb} KiB = \
             {kernel_stack_bytes} bytes) leaves no usable stack after the \
             {stack_guard_page_bytes}-byte guard page. Fix: increase \
             KERNEL_STACK_SIZE_KB in .config (minimum useful value is well \
             above one page)."
        );
    }
    if kernel_stack_bytes % page_bytes != 0 {
        panic!(
            "validation FAIL: KERNEL_STACK_SIZE_KB ({kernel_stack_kb}) is not a whole \
             number of {page_bytes}-byte pages. Fix: a multiple of {} KiB.",
            page_bytes / 1024
        );
    }
    let user_stack_kb = get_u64_required(cfg, "USER_STACK_SIZE_KB");
    if (user_stack_kb * 1024) % page_bytes != 0 {
        panic!(
            "validation FAIL: USER_STACK_SIZE_KB ({user_stack_kb}) is not a whole \
             number of {page_bytes}-byte pages (the stack is mapped page by page). \
             Fix: a multiple of {} KiB.",
            page_bytes / 1024
        );
    }
    let user_stack_max_kb = get_u64_required(cfg, "USER_STACK_MAX_KB");
    if (user_stack_max_kb * 1024) % page_bytes != 0 {
        panic!(
            "validation FAIL: USER_STACK_MAX_KB ({user_stack_max_kb}) is not a whole \
             number of {page_bytes}-byte pages (the stack is mapped page by page). \
             Fix: a multiple of {} KiB.",
            page_bytes / 1024
        );
    }
    if user_stack_max_kb < user_stack_kb {
        panic!(
            "validation FAIL: USER_STACK_MAX_KB ({user_stack_max_kb}) is below \
             USER_STACK_SIZE_KB ({user_stack_kb}): the default stack of every \
             task would be over the ceiling an image may ask for. \
             Fix: raise USER_STACK_MAX_KB."
        );
    }

    // -----------------------------------------------------------------------
    // TCP_BUF_SIZE is used as a ring-buffer bitmask (TCP_BUF_SIZE - 1) in
    // crates/net/stack/src/tcp.rs — it must be a power of two or the mask silently
    // produces wrong wrap-around behavior. The Kconfig `range 4096 1048576`
    // doesn't enforce this on its own.
    // -----------------------------------------------------------------------
    let tcp_buf_size = get_u64_required(cfg, "TCP_BUF_SIZE");
    if tcp_buf_size == 0 || (tcp_buf_size & (tcp_buf_size - 1)) != 0 {
        panic!(
            "validation FAIL: TCP_BUF_SIZE ({tcp_buf_size}) is not a power of \
             two. It's used as a ring-buffer mask (TCP_BUF_SIZE - 1) in \
             crates/net/stack/src/tcp.rs and must stay a power of two. \
             Fix: pick a power-of-two value in .config (e.g. 65536, 131072, \
             262144)."
        );
    }

    // -----------------------------------------------------------------------
    // virtio-net rings: split-ring sizes are powers of two
    // (virtio 1.x 2.7: Queue Size), and a TX batch must fit in the frames
    // the TX ring holds (2 descriptors per frame), or a batch fills the ring
    // before its doorbell announces any of it. Absent keys (an old .config)
    // are skipped: the Rust side then fails to compile on the missing const.
    // -----------------------------------------------------------------------
    for key in ["NET_VIRTIO_RXQ_SIZE", "NET_VIRTIO_TXQ_SIZE"] {
        if let Some(q) = get_u64(cfg, key) {
            if q < 2 || q > 256 || (q & (q - 1)) != 0 {
                panic!(
                    "validation FAIL: {key} ({q}) is not a power of two in 2..=256. \
                     A split virtqueue's size is a power of two and one page holds \
                     256 descriptors. Fix: pick 16, 32, 64, 128 or 256 in .config."
                );
            }
        }
    }
    // A batch is announced when the ring fills, so a bound past the smallest
    // TX ring among the NICs this build has only wastes the batch: frames in
    // flight are half the virtio-net queue, one fewer than the descriptors of
    // the Intel and DesignWare rings. A USB function is not counted: NCM packs
    // a batch into one buffer and ECM announces a full pool on its own.
    if let Some(batch) = get_u64(cfg, "NET_TX_BATCH_MAX") {
        let mut smallest: Option<(u64, &str)> = None;
        let mut consider = |frames: Option<u64>, who: &'static str| {
            if let Some(f) = frames {
                if smallest.map_or(true, |(m, _)| f < m) {
                    smallest = Some((f, who));
                }
            }
        };
        consider(get_u64(cfg, "NET_VIRTIO_TXQ_SIZE").map(|q| q / 2), "NET_VIRTIO_TXQ_SIZE/2");
        if get_bool(cfg, "DRV_E1000E") {
            consider(get_u64(cfg, "E1000E_TX_DESCS").map(|d| d - 1), "E1000E_TX_DESCS-1");
        }
        if get_bool(cfg, "DRV_IGC") {
            consider(get_u64(cfg, "IGC_TX_DESCS").map(|d| d - 1), "IGC_TX_DESCS-1");
        }
        if get_bool(cfg, "BOARD_VF2") {
            consider(get_u64(cfg, "DWMAC_TX_DESCS").map(|d| d - 1), "DWMAC_TX_DESCS-1");
        }
        if let Some((frames, who)) = smallest {
            if batch == 0 || batch > frames {
                panic!(
                    "validation FAIL: NET_TX_BATCH_MAX ({batch}) must be in 1..={who} ({frames}): \
                     it is the smallest TX ring of the NICs in this build, and a batch larger \
                     than that fills it before ringing the doorbell. Fix: lower \
                     NET_TX_BATCH_MAX or raise {who}'s option in .config."
                );
            }
        }
    }

    if let (Some(rxq), Some(batch)) =
        (get_u64(cfg, "NET_VIRTIO_RXQ_SIZE"), get_u64(cfg, "NET_RX_BATCH_MAX"))
    {
        if batch == 0 || batch > rxq / 2 {
            panic!(
                "validation FAIL: NET_RX_BATCH_MAX ({batch}) must be in 1..=NET_VIRTIO_RXQ_SIZE/2 \
                 ({}): a batch's buffers are off the RX ring until the stack has handled them, \
                 and the device needs the rest to keep receiving. Fix: lower NET_RX_BATCH_MAX \
                 or raise NET_VIRTIO_RXQ_SIZE in .config.",
                rxq / 2
            );
        }
    }

    // -----------------------------------------------------------------------
    // TCP_BUF_SIZE lower bound: the send ring (the same size) must hold
    // DUP_ACK_THRESHOLD + 1 full-size segments, or no loss can be repaired by
    // fast retransmit or SACK recovery and every one waits for the
    // retransmission timer. crates/net/stack/src/tcp.rs asserts the same at compile
    // time from its own constants; TCP_MSS (1460) and DUP_ACK_THRESHOLD (3)
    // are hard-coded there and not read from .config, so they are restated
    // here. The Kconfig `range` enforces this only through kconfiglib, not
    // on a hand-edited .config.
    // -----------------------------------------------------------------------
    const TCP_MSS_BYTES: u64 = 1460;
    const DUP_ACK_THRESHOLD: u64 = 3;
    let tcp_buf_min = (DUP_ACK_THRESHOLD + 1) * TCP_MSS_BYTES;
    if tcp_buf_size < tcp_buf_min {
        panic!(
            "validation FAIL: TCP_BUF_SIZE ({tcp_buf_size}) < {tcp_buf_min} \
             ((DUP_ACK_THRESHOLD {DUP_ACK_THRESHOLD} + 1) x TCP_MSS {TCP_MSS_BYTES}). \
             The send ring could not hold the flight that duplicate ACKs come \
             from, so every loss would wait for the retransmission timer. \
             Fix: set TCP_BUF_SIZE to 8192 or more in .config."
        );
    }

    // -----------------------------------------------------------------------
    // SCHED_HZ_FLOOR must not exceed SCHED_HZ .
    // SCHED_HZ_FLOOR is the floor CONFIG.INI is allowed to
    // request at boot (crates/core/config's `resolve_sched_hz`); SCHED_HZ is the
    // compile-time ceiling for this board/profile. Kconfig cannot express
    // "SCHED_HZ_FLOOR <= SCHED_HZ" as a `range` (a symbol's range can only
    // reference literals), so SCHED_HZ_FLOOR is a second literal (10) that
    // has to independently track SCHED_HZ's own `range 10 1000` lower
    // bound. This is that check, made a hard build error instead of a
    // comment someone has to remember to re-read.
    //
    // SCHED_HZ_FLOOR is a brand-new key (added the same day as this check):
    // an existing `.config` on disk was generated before config/kernel/Kconfig.sched knew
    // about it and will not contain it until the next `make
    // defconfig-<profile>` / `olddefconfig` regenerates it. Unlike the
    // required keys above (which have always been in every `.config` this
    // crate has ever read), this one uses the optional accessor and no-ops
    // when absent, so a plain `cargo build` against a not-yet-regenerated
    // `.config` still succeeds — the check activates automatically the next
    // time the `.config` is regenerated, same as every other new option.
    // -----------------------------------------------------------------------
    // -----------------------------------------------------------------------
    // Tunables whose constraint a Kconfig `range` cannot state, or
    // that a hand-edited .config could break (kconfiglib enforces `range`
    // only when it writes the file).
    //   UDP_RX_SLOTS: the receive ring index is a mask (crates/net/stack/src/
    //     udp.rs asserts the same at compile time).
    //   SUP_RESTART_BURST: crates/core/sched/src/supervisor.rs keeps at most
    //     SUP_BURST_MAX = 16 restart times and clamps a larger burst silently.
    //   CONSOLE_TX_RING_BYTES: console_defer.rs defers every kernel line that
    //     finds less than LINE_RESERVE (256) bytes of room.
    //   MAX_IO_RINGS: a Cap<IoRing> packs the ring index in 8 bits.
    // Absent keys (an older .config) are not checked.
    // -----------------------------------------------------------------------
    if let Some(slots) = get_u64(cfg, "UDP_RX_SLOTS") {
        if !slots.is_power_of_two() {
            panic!("validation FAIL: UDP_RX_SLOTS ({slots}) is not a power of two. \
                    Fix: set it to 2, 4, 8, 16, 32 or 64.");
        }
    }
    if let Some(burst) = get_u64(cfg, "SUP_RESTART_BURST") {
        if !(1..=16).contains(&burst) {
            panic!("validation FAIL: SUP_RESTART_BURST ({burst}) outside 1..=16 \
                    (SUP_BURST_MAX in crates/core/sched/src/supervisor.rs).");
        }
    }
    if let Some(ring) = get_u64(cfg, "CONSOLE_TX_RING_BYTES") {
        if ring < 1024 {
            panic!("validation FAIL: CONSOLE_TX_RING_BYTES ({ring}) < 1024: every kernel \
                    console line would be deferred (LINE_RESERVE is 256).");
        }
    }
    //   ROBOT_TYPE_ID: safety.rs narrows it to u8 before its own assert.
    if let Some(id) = get_u64(cfg, "ROBOT_TYPE_ID") {
        if id > 3 {
            panic!("validation FAIL: ROBOT_TYPE_ID ({id}) names no robot type \
                    (0 wheeled, 1 drone, 2 humanoid, 3 ackermann).");
        }
    }
    // A switch that shares a
    // channel with a stick, or the kill switch on the mode switch, turns an
    // ordinary stick movement into a stop or a hand-over. Refused, not
    // guessed at. Channel 0 is "none".
    if get_bool(cfg, "RC_INPUT") {
        let ch = |k: &str| get_u64(cfg, k).unwrap_or(0);
        let (mode, kill) = (ch("RC_MODE_CHANNEL"), ch("RC_KILL_CHANNEL"));
        let (drive, steer) = (ch("RC_DRIVE_CHANNEL"), ch("RC_STEER_CHANNEL"));
        if drive == steer {
            panic!("validation FAIL: RC_DRIVE_CHANNEL and RC_STEER_CHANNEL are both {drive}.");
        }
        for (name, sw) in [("RC_MODE_CHANNEL", mode), ("RC_KILL_CHANNEL", kill)] {
            if sw != 0 && (sw == drive || sw == steer) {
                panic!("validation FAIL: {name} ({sw}) is a stick channel \
                        (RC_DRIVE_CHANNEL {drive}, RC_STEER_CHANNEL {steer}).");
            }
        }
        if mode != 0 && mode == kill {
            panic!("validation FAIL: RC_MODE_CHANNEL and RC_KILL_CHANNEL are both {mode}.");
        }
    }
    if let Some(rings) = get_u64(cfg, "MAX_IO_RINGS") {
        if !(2..=256).contains(&rings) {
            panic!("validation FAIL: MAX_IO_RINGS ({rings}) outside 2..=256 \
                    (one task may hold half; the index is packed in 8 bits).");
        }
    }

    if let Some(objs) = get_u64(cfg, "MAX_MEMOBJS") {
        if !(4..=256).contains(&objs) {
            panic!("validation FAIL: MAX_MEMOBJS ({objs}) outside 4..=256 \
                    (one task may own half; a Cap<Shm> packs the index in 8 bits).");
        }
    }

    // The RPC link over QUIC (config/subsys/Kconfig.rpc): three UDP sockets share the
    // stack's address (the server's, the relay's local one, the QUIC endpoint), and
    // the stack gives a port to one socket; and the relay has a peer to carry
    // frames to.
    if get_bool(cfg, "RPC_QUIC") {
        let (udp, relay, quic) = (get_u64_required(cfg, "RPC_UDP_PORT"), get_u64_required(cfg, "RPC_QUIC_RELAY_PORT"), get_u64_required(cfg, "RPC_QUIC_PORT"));
        if udp == relay || udp == quic || relay == quic {
            panic!("validation FAIL: RPC_UDP_PORT ({udp}), RPC_QUIC_RELAY_PORT ({relay}) and RPC_QUIC_PORT ({quic}) \
                    must differ: the stack binds one socket per UDP port.");
        }
        if get_u64(cfg, "RPC_PEER_NODE").unwrap_or(0) == 0 {
            panic!("validation FAIL: RPC_QUIC is on and RPC_PEER_NODE is 0: the relay has no peer to carry frames to.");
        }
    }

    // -----------------------------------------------------------------------
    // LOG_LEVEL (config/kernel/Kconfig.trace): the kernel's log macros
    // (crates/drivers/sys/src/uart.rs) compare it against Linux's numbers,
    // so any other value would silently compile a level in or out. It must
    // also be the one the LOG_LEVEL_* choice selected: a hand-edited
    // CONFIG_LOG_LEVEL that disagrees with the choice is refused rather
    // than letting the number win.
    // -----------------------------------------------------------------------
    let log_level = get_u64_required(cfg, "LOG_LEVEL");
    let chosen: Vec<(&str, u64)> = [("LOG_LEVEL_ERR", 3), ("LOG_LEVEL_WARN", 4),
                                    ("LOG_LEVEL_INFO", 6), ("LOG_LEVEL_DEBUG", 7)]
        .into_iter()
        .filter(|(k, _)| get_bool(cfg, k))
        .collect();
    if ![3, 4, 6, 7].contains(&log_level) {
        panic!("validation FAIL: LOG_LEVEL ({log_level}) is not a kernel log level: \
                3 (err), 4 (warn), 6 (info) or 7 (debug). Fix: pick one of the \
                LOG_LEVEL_* choices (`make menuconfig`, \"Development & Debug\").");
    }
    if chosen.len() != 1 || chosen[0].1 != log_level {
        panic!("validation FAIL: LOG_LEVEL ({log_level}) does not match the LOG_LEVEL_* \
                choice ({chosen:?}). Fix: set exactly one LOG_LEVEL_* and run \
                `python3 -m olddefconfig`.");
    }

    if let (Some(sched_hz), Some(sched_hz_floor)) =
        (get_u64(cfg, "SCHED_HZ"), get_u64(cfg, "SCHED_HZ_FLOOR"))
    {
        if sched_hz_floor > sched_hz {
            panic!(
                "validation FAIL: SCHED_HZ_FLOOR ({sched_hz_floor}) > SCHED_HZ ({sched_hz}). \
                 CONFIG.INI's sched_hz floor cannot exceed this board/profile's compile-time \
                 ceiling, or every CONFIG.INI request would be rejected as garbage. \
                 Fix: lower SCHED_HZ_FLOOR in config/kernel/Kconfig.sched or raise SCHED_HZ in .config."
            );
        }
    }

    // -----------------------------------------------------------------------
    // FAT32 block cache geometry: 512 B lines in sets of 8, the set
    // count a power of two. A size that is not 0 or a power of two from 4 KiB
    // would leave lines past the last whole power-of-two set count unused, so
    // it is refused rather than silently rounded down.
    // -----------------------------------------------------------------------
    for key in ["FS_BLOCK_CACHE_KB", "USB_VOLUME_CACHE_KB"] {
        if let Some(kb) = get_u64(cfg, key) {
            if kb != 0 && (kb < 4 || !kb.is_power_of_two()) {
                panic!(
                    "validation FAIL: {key} ({kb}) must be 0 or a power of two \
                     from 4 (crates/fs/src/bcache.rs: 8-way sets, a power-of-two set count). \
                     Fix: set {key} to 0, 4, 8, 16, ... in .config."
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// KHEAP_SLAB_CLASSES is a string ("16 32 64 ..."); the kernel
// heap's size-class cache (crates/core/mm/src/slab.rs) needs it as a slice,
// trimmed to KHEAP_SLAB_MAX_CLASS. Checked here because a Kconfig `string`
// has no range: every size a multiple of 8 from 8 to 4096, strictly
// ascending, 1 to 16 of them after the trim; KHEAP_SLAB_BYTES a power of two.
// Absent keys (an older .config) emit nothing, and the kernel
// then fails to compile rather than run on silent defaults.
// ---------------------------------------------------------------------------
fn emit_kheap_slab_classes(cfg: &ConfigMap, out: &mut String) {
    let Some(raw) = cfg.get("KHEAP_SLAB_CLASSES") else { return };
    let raw = raw.trim_matches('"');
    let max = get_u64(cfg, "KHEAP_SLAB_MAX_CLASS").unwrap_or(4096);
    let mut list: Vec<u64> = Vec::new();
    for tok in raw.split(|c: char| c == ' ' || c == ',').filter(|t| !t.is_empty()) {
        let v: u64 = tok.parse().unwrap_or_else(|_| {
            panic!("validation FAIL: KHEAP_SLAB_CLASSES: '{tok}' is not a number (\"{raw}\").")
        });
        if v < 8 || v > 4096 || v % 8 != 0 {
            panic!("validation FAIL: KHEAP_SLAB_CLASSES: {v} is not a multiple of 8 in 8..=4096.");
        }
        if list.last().is_some_and(|&p| v <= p) {
            panic!("validation FAIL: KHEAP_SLAB_CLASSES must ascend strictly (\"{raw}\").");
        }
        list.push(v);
    }
    list.retain(|&v| v <= max);
    if list.is_empty() || list.len() > 16 {
        panic!("validation FAIL: KHEAP_SLAB_CLASSES (\"{raw}\") leaves {} classes at or under \
                KHEAP_SLAB_MAX_CLASS ({max}); 1 to 16 are allowed.", list.len());
    }
    if let Some(sb) = get_u64(cfg, "KHEAP_SLAB_BYTES") {
        if !sb.is_power_of_two() {
            panic!("validation FAIL: KHEAP_SLAB_BYTES ({sb}) is not a power of two.");
        }
    }
    let items: Vec<String> = list.iter().map(|v| v.to_string()).collect();
    out.push_str(&format!(
        "/// KHEAP_SLAB_CLASSES at or under KHEAP_SLAB_MAX_CLASS (limits build.rs).\n\
         pub const KHEAP_SLAB_CLASS_LIST: &[usize] = &[{}];\n",
        items.join(", ")
    ));
}

// The PRESET choice (config/axes/Kconfig.preset) as the name its fragment has
// (config/fragments/presets/<name>.frag), then a `> `: the recovery console's prompt.
fn emit_preset_prompt(cfg: &ConfigMap, out: &mut String) {
    let on: Vec<String> = cfg
        .iter()
        .filter(|(k, v)| k.starts_with("PRESET_") && v.as_str() == "y")
        .map(|(k, _)| k["PRESET_".len()..].to_lowercase())
        .collect();
    let [name] = on.as_slice() else {
        panic!("validation FAIL: exactly one PRESET_* must be y, found {on:?}. \
                Fix: `python3 -m olddefconfig`.");
    };
    out.push_str(&format!(
        "/// The recovery console's prompt: the PRESET choice in lower case, then `> ` (limits build.rs).\n\
         pub const PRESET_PROMPT: &str = \"{name}> \";\n"
    ));
}
