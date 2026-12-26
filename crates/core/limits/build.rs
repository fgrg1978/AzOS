// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Resolve the configuration (`tools/build/limits_split.py`), emit
//! `generated.rs`, and reject combinations that violate an invariant.
//! Group crates build one group each; this crate also fails when the
//! per-group files beside the configuration are stale.
//!
//! A failure aborts the build and names the option pair. Change a value with
//! `make menuconfig` or `make defconfig-<profile>`.

use azos_config::ConfigMap;
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR")
        .expect("cargo sets CARGO_MANIFEST_DIR for a build script"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .expect("could not determine workspace root from CARGO_MANIFEST_DIR");

    let config_path = azos_config::limits::config_path(workspace_root);

    // A missing configuration does not block `cargo check`; the Makefile creates it.
    if !config_path.exists() {
        println!("cargo:rerun-if-changed={}", config_path.display());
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

    let config_bytes = fs::read(&config_path)
        .unwrap_or_else(|e| panic!("could not read {}: {e}", config_path.display()));
    let digest = Sha256::digest(&config_bytes);
    let sha_hex = format!("{digest:x}");
    let sha12 = &sha_hex[..12];

    let cfg = azos_config::limits::resolve(workspace_root, &config_path);

    run_validations(&cfg);
    check_target_features(workspace_root, &config_path);
    azos_config::limits::check_split(workspace_root, &config_path);

    let mut out = String::new();
    azos_config::emit_rust(&cfg, &mut out, sha12);
    azos_config::limits::emit_kheap_slab_classes(&cfg, &mut out);
    azos_config::limits::emit_preset_prompt(&cfg, &mut out);

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let dest = out_dir.join("generated.rs");
    fs::write(&dest, &out)
        .unwrap_or_else(|e| panic!("could not write {}: {e}", dest.display()));

    // Shown only with `cargo build -vv`.
    let const_count = out.lines().filter(|l| l.starts_with("pub const ")).count();
    eprintln!("azos_limits: emitted {const_count} consts from .config [{sha12}]");
}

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

/// An extension that belongs to the ISA level is already in the compiled
/// code, so `n` or `probe` would promise something the binary cannot keep
/// (config/arch/Kconfig.isa).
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
        // Kconfig hides the contradicting members; a hand-edited .config is refused here.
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
    if on("ARCH_RISCV64") {
        let (v, rva22, rva23) = (on("RISCV64_LEVEL_RV64GCV"), on("RISCV64_LEVEL_RVA22S64"), on("RISCV64_LEVEL_RVA23S64"));
        let has = |yes: bool, exts: &'static [&'static str]| if yes { exts } else { &[] };
        for ext in has(v || rva23, &["V"]).iter()
            .chain(has(rva22 || rva23, &["ZBA", "ZBB", "ZBS", "ZICBOM", "ZICBOZ", "ZIHINTPAUSE", "SVPBMT", "SVINVAL"]))
            .chain(has(rva23, &["ZAWRS", "SVNAPOT", "SSTC", "SSCOFPMF"])) {
            if on(&format!("RV_{ext}_PROBE")) {
                bad.push(format!("RV_{ext} is probe but the level says every hart has it: use require (or n)"));
            }
        }
    }
    if !bad.is_empty() {
        panic!("validation FAIL: ISA level and extension choices disagree:\n  {}\n\
                Fix: change the extension in make config, or lower the level.",
               bad.join("\n  "));
    }
}

/// Bare-metal kernel target features against Kconfig: every feature the
/// level and the `require` extensions put in the baseline must be on, and a
/// codegen-changing feature Kconfig does not ask for must not be (a K1 flag
/// in a VF2 build, `+lse` on Armv8.0). Lists come from
/// `tools/build/kconfig_to_cargo.py --target-features`.
fn check_target_features(workspace_root: &std::path::Path, config_path: &std::path::Path) {
    // Kernel builds only. A user image links this crate too (mlsrv): hard-float
    // `aarch64-unknown-none` (the kernel is `-softfloat`), and on riscv64 the
    // kernel triple plus `--cfg azos_stable_metadata_*`. Another ISA than the
    // config's is not checked.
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
    // A hand-edited .config can bypass the Kconfig ranges.
    for (name, min, max) in [
        ("EXEC_BOUNCE_KB", 8, 1024),
        ("EXEC_BOUNCE_SLOTS", 1, 64),
        ("EXEC_STREAM_MAX_MB", 1, 256),
        ("EXEC_DIGEST_SLOTS", 2, 256),
        ("EXEC_FRAME_SLOTS", 2, 64),
    ] {
        let value = get_u64_required(cfg, name);
        assert!((min..=max).contains(&value), "{name} ({value}) outside {min}..={max}");
    }
    if (get_bool(cfg, "VIRT_SPLIT") || get_bool(cfg, "SECURITY_CONFIDENTIAL"))
        && !get_bool(cfg, "ARCH_HAS_HYP_MONITOR")
    {
        panic!("validation FAIL: VIRT_SPLIT / SECURITY_CONFIDENTIAL without ARCH_HAS_HYP_MONITOR: \
                this ISA has no resident monitor, so the image would run its guests hosted and \
                call it split. Fix: choose VIRT_HOSTED (or another SECURITY posture).");
    }
    if get_bool(cfg, "CONSOLE_LOGIN") && !get_bool(cfg, "CONSOLE_PROGRAM_SH") {
        let path = cfg.get("CONSOLE_PATH").map(String::as_str).unwrap_or("");
        panic!("validation FAIL: CONSOLE_LOGIN=y needs the native shell as the console program \
                (CONSOLE_PROGRAM_SH), and CONSOLE_PATH is {path:?}: nothing would ask for the \
                login. Fix: choose the native shell in `make config` (Userspace programs), or \
                turn CONSOLE_LOGIN off.");
    }
    // Absent in an old .config: skipped; the Rust side fails on the const.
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

    // Kconfig reserves 4 UDP slots; that is the floor.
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

    let max_tasks       = get_u64_required(cfg, "MAX_TASKS");
    let max_caps_total  = get_u64_required(cfg, "MAX_CAPS_TOTAL");
    let caps_required   = max_tasks * 8;
    if max_caps_total < caps_required {
        panic!(
            "validation FAIL: MAX_CAPS_TOTAL ({max_caps_total}) < MAX_TASKS*8 = {caps_required}. \
             Fix: increase MAX_CAPS_TOTAL in .config."
        );
    }

    // Floor is the static tables only. Kernel stacks live in a dedicated
    // arena (`.bss`, not this heap): MAX_TASKS * 384 (TCB), MAX_CAPS_TOTAL * 64
    // (capability entries), plus 64 KiB of slop.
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

    // tmpfs file data lives in this heap: every instance together, plus the
    // transient second copy of the one file being grown. A quarter stays for
    // the kernel's caches.
    let tmpfs_total_kib = get_u64_required(cfg, "TMPFS_TOTAL_KB");
    let tmpfs_max_kib   = get_u64_required(cfg, "TMPFS_MAX_KB");
    if (tmpfs_total_kib + tmpfs_max_kib) * 4 > heap_size_kib * 3 {
        panic!(
            "validation FAIL: TMPFS_TOTAL_KB ({tmpfs_total_kib} KiB) + TMPFS_MAX_KB ({tmpfs_max_kib} KiB) \
             pass 3/4 of KERNEL_HEAP_SIZE ({heap_size_kib} KiB): tmpfs could take the kernel's own caches. \
             Fix: lower TMPFS_TOTAL_KB or TMPFS_MAX_KB, or raise KERNEL_HEAP_SIZE in .config."
        );
    }

    // KERNEL_HEAP_SIZE caps pages taken from the page allocator on demand.
    // A ceiling above RAM_SIZE bounds nothing.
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

    let secure_boot = get_bool(cfg, "SECURE_BOOT_ENFORCED");
    let ota_sig_man = get_bool(cfg, "OTA_SIG_MANDATORY");
    if secure_boot && !ota_sig_man {
        panic!(
            "validation FAIL: SECURE_BOOT_ENFORCED=y but OTA_SIG_MANDATORY=n. \
             Secure boot requires all OTA images to be signed to prevent \
             downgrade attacks. Fix: set OTA_SIG_MANDATORY=y in .config."
        );
    }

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

    let max_caps_per_task = get_u64_required(cfg, "MAX_CAPS_PER_TASK");
    if max_caps_per_task > max_caps_total {
        panic!(
            "validation FAIL: MAX_CAPS_PER_TASK ({max_caps_per_task}) > MAX_CAPS_TOTAL ({max_caps_total}). \
             One task could exhaust the entire capability pool. \
             Fix: reduce MAX_CAPS_PER_TASK or increase MAX_CAPS_TOTAL in .config."
        );
    }

    // Below the 9 fixed points (IDs 0-8) the first timer ISR indexes off the table.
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

    // riscv64's only base page is Sv39 4 KiB; aarch64 takes 12, 14 or 16.
    // The kernel asserts azos_arch_api's PAGE_SIZE equals 1 << this, so
    // `.config` and the cargo features cannot disagree.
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

    // More than one page, and a whole number of pages: each stack is mapped
    // page by page, under a guard that sits outside its size.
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

    // Ring-buffer mask. The Kconfig `range` does not force a power of two.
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

    // Split virtqueue sizes are powers of two (virtio 1.x §2.7 Queue Size).
    // A TX batch must fit the frames the ring holds (2 descriptors per frame)
    // or it fills the ring before the doorbell. Absent keys (an old .config)
    // are skipped; the Rust side then fails on the missing const.
    for key in ["NET_VIRTIO_RXQ_SIZE", "NET_VIRTIO_TXQ_SIZE", "VIRTIO_QUEUE_SIZE"] {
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
    // Announced when the ring fills, so the bound is the smallest TX ring:
    // half the virtio-net queue, one fewer than the Intel and DesignWare
    // descriptors. A USB function is not counted: NCM packs a batch into one
    // buffer and ECM announces a full pool on its own.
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

    // The send ring must hold DUP_ACK_THRESHOLD + 1 full segments, or every
    // loss waits for the retransmission timer. TCP_MSS (1460) and
    // DUP_ACK_THRESHOLD (3) are hard-coded in crates/net/stack/src/tcp.rs
    // (which asserts the same) and restated here: a hand-edited .config
    // bypasses the Kconfig `range`.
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

    // A Kconfig `range` cannot state these, and a hand-edited .config
    // bypasses kconfiglib. Absent keys are not checked.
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
    // It depends on the airframe: a drone has no default for it, and a value the Kconfig range lets through as "not set" must not build.
    if let Some(v) = get_u64(cfg, "ESTOP_STALL_FLIGHT_MS") {
        if !(10..=1_000).contains(&v) {
            if get_bool(cfg, "ROBOT_DRONE") && v == 0 {
                panic!("validation FAIL: a drone must set ESTOP_STALL_FLIGHT_MS (10..=1000): how long its flight loop may stand \
                        still depends on the airframe and has no default. Fix: set CONFIG_ESTOP_STALL_FLIGHT_MS in the preset.");
            }
            panic!("validation FAIL: ESTOP_STALL_FLIGHT_MS ({v}) outside 10..=1000.");
        }
    }
    if let Some(why) = azos_config::limits::drone_board_refusal(cfg).or_else(|| azos_config::limits::drone_stop_refusal(cfg)) {
        panic!("validation FAIL: {why}");
    }
    // safety.rs narrows ROBOT_TYPE_ID to u8 before its own assert.
    if let Some(id) = get_u64(cfg, "ROBOT_TYPE_ID") {
        if id > 3 {
            panic!("validation FAIL: ROBOT_TYPE_ID ({id}) names no robot type \
                    (0 wheeled, 1 drone, 2 humanoid, 3 ackermann).");
        }
    }
    // A switch sharing a stick channel, or kill on the mode switch, turns a
    // stick movement into a stop or a hand-over. Channel 0 is "none".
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

    for (table, kept) in [("MAX_PORTS", "PORT_RESERVED_SLOTS"), ("MAX_IO_RINGS", "IORING_RESERVED_SLOTS")] {
        if let Some(places) = get_u64(cfg, table) {
            let n = get_u64(cfg, kept).unwrap_or(1);
            if n < 1 || 2 * n > places {
                panic!("validation FAIL: {kept} ({n}) must be 1 or more and at most half of {table} ({places}).");
            }
        }
    }

    if let Some(objs) = get_u64(cfg, "MAX_MEMOBJS") {
        if !(4..=4096).contains(&objs) {
            panic!("validation FAIL: MAX_MEMOBJS ({objs}) outside 4..=4096 \
                    (one task may own half; a Cap<Shm> packs the index in 12 bits).");
        }
        let kept = get_u64(cfg, "MEMOBJ_RESERVED_SLOTS").unwrap_or(1);
        if kept < 1 || 2 * kept >= objs {
            panic!("validation FAIL: MEMOBJ_RESERVED_SLOTS ({kept}) must be 1 or more and under half of MAX_MEMOBJS ({objs}): \
                    the rest of the table is what programs share.");
        }
    }

    if let (Some(groups), Some(mine)) = (get_u64(cfg, "FILE_LEASE_GROUPS"), get_u64(cfg, "FILE_LEASE_DOMAIN_GROUPS")) {
        let kept = groups * get_u64_required(cfg, "FILE_LEASE_RESERVE_PCT") / 100;
        if mine > max_caps_per_task || mine > groups - kept {
            panic!("validation FAIL: FILE_LEASE_DOMAIN_GROUPS ({mine}) must be at most MAX_CAPS_PER_TASK ({max_caps_per_task}) \
                    and at most the groups outside the reserve ({} of {groups}).", groups - kept);
        }
    }

    let sizing = get_bool(cfg, "TCP_SIZING");
    let sizing_key = |k: &str| if sizing { Some(get_u64_required(cfg, k)) } else { get_u64(cfg, k) };
    if let Some(per) = sizing_key("TCP_SIZING_PER_ISQRT") {
        if per < 1 {
            panic!("validation FAIL: TCP_SIZING_PER_ISQRT ({per}) < 1: the budget would be the floor at any RAM.");
        }
    }
    if let Some(share) = sizing_key("TCP_SIZING_RAM_SHARE") {
        if share < 8 {
            panic!("validation FAIL: TCP_SIZING_RAM_SHARE ({share}) < 8: TCP objects could take over 1/8 of RAM.");
        }
    }

    // Three UDP sockets share the stack's address; the relay needs a peer.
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

    // Macros compare this with Linux's level numbers, so any other value
    // silently compiles a level in or out. It must match the LOG_LEVEL_* choice.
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

    // SCHED_HZ_FLOOR is the floor CONFIG.INI may request; SCHED_HZ is this
    // board's compile-time ceiling. Kconfig cannot express the comparison as
    // a `range`. The key may be absent in an old .config.
    if let (Some(sched_hz), Some(sched_hz_floor)) =
        (get_u64(cfg, "SCHED_HZ"), get_u64(cfg, "SCHED_HZ_FLOOR"))
    {
        if sched_hz_floor > sched_hz {
            panic!(
                "validation FAIL: SCHED_HZ_FLOOR ({sched_hz_floor}) > SCHED_HZ ({sched_hz}). \
                 CONFIG.INI's sched_hz floor cannot exceed this board/profile's compile-time \
                 ceiling, or every CONFIG.INI request would be rejected as garbage. \
                 Fix: lower SCHED_HZ_FLOOR in crates/core/sched/Kconfig.sched or raise SCHED_HZ in .config."
            );
        }
    }

    // 512 B lines in 8-way sets. Anything but 0 or a power of two from 4 KiB
    // leaves a partial set unused, so it is refused rather than rounded down.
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
