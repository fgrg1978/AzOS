// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

fn resolver(script: &str) {
    let status = std::process::Command::new("python3")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../.."))
        .args(["-c", script])
        .status()
        .expect("run the Kconfig resolver");
    assert!(status.success());
}

#[test]
fn entropy_policy_defaults() {
    resolver(r#"
import kconfiglib

k = kconfiglib.Kconfig()
for arch in ("riscv64", "aarch64", "x86_64"):
    for preset in k.syms["PRESET_ROBOT"].choice.syms:
        k.load_config("config/fragments/arch/" + arch + ".frag")
        name = preset.name.removeprefix("PRESET_").lower()
        k.load_config(f"config/fragments/presets/{name}.frag", replace=False)
        assert preset.str_value == "y", (arch, name)
        expected = "y" if name in ("robot", "industrial", "automotive") else "n"
        actual = k.syms["ENTROPY_UNSEEDED_FAIL_CLOSED"].str_value
        assert actual == expected, (arch, name, actual, expected)
"#);
}

/// Sets `k` up for one level; no ISA has the monitor Confidential needs, so it is forced. `assume` adds to the level.
const LEVELS: &str = r#"
import kconfiglib, os, tempfile

k = kconfiglib.Kconfig()
k.syms["ARCH_HAS_HYP_MONITOR"].defaults = [(k.y, k.y)]
OUTSIDE = ("ENTROPY_SEED_SOURCE_CREDIT", "ENTROPY_DT_SEED_CREDIT", "ENTROPY_EFI_SEED_CREDIT", "ENTROPY_TPM_SOURCE_CREDIT",
           "ENTROPY_RING3_FEED_CREDIT")

def load(arch, level, *assume):
    with tempfile.NamedTemporaryFile("w", suffix=".config", delete=False) as f:
        f.write("".join(f"CONFIG_{a}=y\n" for a in (f"ARCH_{arch}", f"SECURITY_{level}", *assume)))
    k.load_config(f.name)
    os.unlink(f.name)
    assert k.syms[f"SECURITY_{level}"].str_value == "y", (arch, level)

def on(name):
    return k.syms[name].str_value == "y"

ARCHES = ("RISCV64", "AARCH64", "X86_64")
LEVELS = ("GENERAL", "HARDENED", "SEPARATION_STATIC", "CONFIDENTIAL")
"#;

/// A machine with a CPU source and nothing else seeds at every level, and what comes from outside counts below
/// Confidential only, asked for by hand or not.
/// **Mutants** `entropy-outside-every-level`, `entropy-outside-tree-by-hand`, `entropy-cpu-uncredited`: red.
// covers: CONFIG_ENTROPY_OUTSIDE_CREDIT test
#[test]
fn credit_follows_the_level() {
    resolver(&(LEVELS.to_owned() + r#"
for arch in ARCHES:
    for level in LEVELS:
        load(arch, level)
        assert on("ENTROPY_CPU_SOURCE_CREDIT") and on("ENTROPY_CREDITED"), (arch, level)
        outside = level != "CONFIDENTIAL"
        assert on("ENTROPY_OUTSIDE_CREDIT") == outside, (arch, level)
        assert on("ENTROPY_SEED_SOURCE_CREDIT") == on("ENTROPY_TPM_SOURCE_CREDIT") == outside, (arch, level)
    for name in OUTSIDE:
        load(arch, "CONFIDENTIAL", name)
        assert not on(name), (arch, name)
"#));
}

/// `ENTROPY_CREDITED` is off only where no source counts.
/// **Mutant** `entropy-credited-always`: the hidden symbol is on whatever the sources are, red.
#[test]
fn no_credited_source_is_seen() {
    resolver(&(LEVELS.to_owned() + r#"
for arch in ARCHES:
    load(arch, "CONFIDENTIAL", "ENTROPY_CPU_SOURCE_MIX")
    assert on("ENTROPY_UNSEEDED_FAIL_CLOSED") and not on("ENTROPY_CREDITED"), arch
    load(arch, "GENERAL", "ENTROPY_CPU_SOURCE_MIX")
    assert on("ENTROPY_CREDITED"), arch
"#));
}

const ENTROPY: &str = include_str!("../../../../kernel/src/boot/entropy.rs");

/// A Hardened build with no credited source keeps its network and still refuses its images without a seed: the kernel does not
/// compile, whichever of the two options makes it wait.
/// **Mutant** `sysimage-place-any-level`: red.
// covers: CONFIG_SYSIMAGE_PLACE_REQUIRE test
#[test]
fn waiting_build_needs_a_source() {
    resolver(&(LEVELS.to_owned() + r#"
for arch in ARCHES:
    load(arch, "HARDENED", "ENTROPY_CPU_SOURCE_MIX", "SHARED_SYSIMAGE")
    k.syms["ENTROPY_OUTSIDE_CREDIT"].set_value(0)
    assert not on("ENTROPY_CREDITED_AT_BOOT") and not on("ENTROPY_UNSEEDED_FAIL_CLOSED"), arch
    assert on("SYSIMAGE_PLACE_REQUIRE"), arch
"#));
    assert!(ENTROPY.contains("assert!(\n    azos_limits::ENTROPY_CREDITED_AT_BOOT || !WAITS,\n"));
    assert!(ENTROPY.contains("boot_waits(azos_limits::ENTROPY_UNSEEDED_FAIL_CLOSED, azos_limits::SYSIMAGE_PLACE_REQUIRE)"));
}

/// A source counts when it can seed the pool before the first program: not a ring-3 driver's feed, and not an instruction the
/// build never uses. Every preset has one at the Separation level, where a start ends without its floor.
/// **Mutants** `entropy-late-feed-counts`, `entropy-forbidden-cpu-counts`: red.
#[test]
fn halt_counts_boot_sources_only() {
    resolver(&(LEVELS.to_owned() + r#"
NEVER = {"RISCV64": "RV_ZKR_NEVER", "AARCH64": "A64_RNG_NEVER", "X86_64": "X86_RDSEED_NEVER"}
FLOOR = ("TPM", "OTA_FLOOR_TPM_NV", "OTA_FLOOR_UNREADABLE_HALT")
FEED = ("DMA_RING3_WITHOUT_IOMMU", "DRV_VIRTIO_RNG_PLACEMENT_RING3", "ENTROPY_RING3_FEED_CREDIT", "ENTROPY_CPU_SOURCE_MIX",
        "ENTROPY_SEED_SOURCE_MIX", "ENTROPY_DT_SEED_MIX", "ENTROPY_TPM_SOURCE_MIX")
for arch in ARCHES:
    load(arch, "GENERAL", *FLOOR, *FEED)
    assert on("OTA_FLOOR_UNREADABLE_HALT") and on("DRV_VIRTIO_RNG_PLACEMENT_RING3"), arch
    assert on("ENTROPY_CREDITED") and not on("ENTROPY_CREDITED_AT_BOOT"), arch
    for never in ((), (NEVER[arch],)):
        load(arch, "SEPARATION_STATIC", *FLOOR[:2], *never)
        for off in ("ENTROPY_OUTSIDE_CREDIT", "ENTROPY_UNSEEDED_FAIL_CLOSED"):
            k.syms[off].set_value(0)
        assert on("OTA_FLOOR_UNREADABLE_HALT") and not on("ENTROPY_UNSEEDED_FAIL_CLOSED"), arch
        assert on("ENTROPY_CREDITED") and on("ENTROPY_CREDITED_AT_BOOT") == (never == ()), (arch, never)
    for preset in k.syms["PRESET_ROBOT"].choice.syms:
        load(arch, "SEPARATION_STATIC", preset.name, *FLOOR[:2])
        assert preset.str_value == "y" and on("OTA_FLOOR_UNREADABLE_HALT") and on("ENTROPY_CREDITED_AT_BOOT"), (arch, preset.name)
"#));
}

/// The kernel's own checks, compiled for a planted configuration: refused, with a text that names what to enable.
/// **Mutant** `entropy-halt-needs-no-source`: red.
#[test]
fn halt_without_source_refused() {
    let checks = ENTROPY.split("// A boot that waits for a seed").nth(1).expect("the checks are gone");
    let checks = checks.split_once('\n').unwrap().1.split("\nconst CREDIT_JITTER").next().unwrap();
    let compile = |credited: bool, halt: bool| {
        let source = format!(
            "mod azos_limits {{ pub const ENTROPY_CREDITED_AT_BOOT: bool = {credited}; pub const OTA_FLOOR_UNREADABLE_HALT: bool = {halt}; }}\n\
             const WAITS: bool = false;\n{checks}\nfn main() {{}}\n");
        let dir = std::env::temp_dir().join(format!("azos-seed-check-{}-{credited}-{halt}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("check.rs"), source).unwrap();
        let out = std::process::Command::new("rustc")
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(["--edition=2021", "--emit=metadata", "--out-dir"])
            .args([&dir, &dir.join("check.rs")])
            .output()
            .expect("run rustc");
        std::fs::remove_dir_all(&dir).unwrap();
        (out.status.success(), String::from_utf8(out.stderr).unwrap())
    };
    let (compiled, said) = compile(false, true);
    assert!(!compiled && said.contains("Enable one: ENTROPY_CPU_SOURCE_CREDIT"), "{said}");
    for (credited, halt) in [(true, true), (false, false)] {
        let (compiled, said) = compile(credited, halt);
        assert!(compiled, "{credited} {halt}: {said}");
    }
}

/// The two strict levels hold a start without a seed. Whoever compiles may set it otherwise, there and below, and a start that
/// goes on at a strict level is named at boot. A build that holds has a source, or it does not compile (`WAITS`).
/// **Mutants** `seed-hold-no-level`, `seed-hold-off-unnamed`, `seed-hold-off-untold`: red.
#[test]
fn hold_follows_the_level() {
    resolver(&(LEVELS.to_owned() + r#"
for arch in ARCHES:
    for level in LEVELS:
        strict = level in ("SEPARATION_STATIC", "CONFIDENTIAL")
        load(arch, level)
        assert on("ENTROPY_UNSEEDED_HOLD") == strict and not on("SECURITY_WEAKER_ENTROPY_UNSEEDED_HOLD"), (arch, level)
        assert not strict or on("ENTROPY_UNSEEDED_FAIL_CLOSED"), (arch, level)
        load(arch, level, "ENTROPY_UNSEEDED_FAIL_CLOSED", "ENTROPY_UNSEEDED_HOLD")
        assert on("ENTROPY_UNSEEDED_HOLD"), (arch, level)
        k.syms["ENTROPY_UNSEEDED_HOLD"].set_value(0)
        assert not on("ENTROPY_UNSEEDED_HOLD") and on("SECURITY_WEAKER_ENTROPY_UNSEEDED_HOLD") == strict, (arch, level)
"#));
    let named = include_str!("../../../../kernel/src/boot/weaker.rs");
    assert!(named.contains("(azos_limits::SECURITY_WEAKER_ENTROPY_UNSEEDED_HOLD, \"ENTROPY_UNSEEDED_HOLD\"),"));
}

/// Where a start is held, whoever opens it gets the console unless the build says names and logs only, whatever the lockdown says.
/// **Mutant** `held-console-default-off`: red.
#[test]
fn held_console_is_a_choice() {
    resolver(&(LEVELS.to_owned() + r#"
for arch in ARCHES:
    for level in LEVELS:
        load(arch, level)
        assert on("ENTROPY_HOLD_CONSOLE") == on("ENTROPY_UNSEEDED_HOLD") == (level in ("SEPARATION_STATIC", "CONFIDENTIAL")), (arch, level)
        load(arch, level, "ENTROPY_UNSEEDED_FAIL_CLOSED", "ENTROPY_UNSEEDED_HOLD")
        for lockdown in (0, 2):
            k.syms["CONSOLE_LOCKDOWN"].set_value(lockdown)
            for chosen in (0, 2):
                k.syms["ENTROPY_HOLD_CONSOLE"].set_value(chosen)
                assert on("ENTROPY_HOLD_CONSOLE") == (chosen == 2) and on("ENTROPY_UNSEEDED_HOLD"), (arch, level, lockdown)
"#));
}

/// The console of a held start takes input before any program could, forgets what was typed before the yes, hears no line but
/// the keyboards, and is the only one: the usual console ends in a start that a person opened. **Mutants**
/// `held-console-before-yes`, `held-console-keeps-typed`, `held-console-wired-heard`, `held-console-polled-heard`,
/// `held-console-two-readers`, `held-console-all-orders`, `held-console-lockdown-rights`, `held-console-under-notice`,
/// `held-console-media-untold`, `held-console-usb-line-heard`, `held-console-dbc-heard`, `held-console-polled-deaf`: red.
#[test]
fn held_console_waits_for_yes() {
    let body = |src: &'static str, name: &str| src.split(name).nth(1).and_then(|b| b.split("\n}\n").next()).unwrap_or_else(|| panic!("no {name}"));
    let in_order = |src: &str, steps: &[&str]| {
        let mut from = 0;
        for step in steps {
            from += src[from..].find(step).unwrap_or_else(|| panic!("no {step} there")) + step.len();
        }
    };
    let hold = include_str!("../../../../kernel/src/boot/seed_hold.rs");
    in_order(body(hold, "fn console_task("), &["if !gives_console() || !crate::console_mode::take_for_held_start() {\n        return;",
        "    wait();\n    if !opened() {\n        return;", "forget_typed();", "recovery_run_held()"]);
    in_order(body(hold, "fn create_task("), &["if held() {", "if azos_limits::ENTROPY_HOLD_CONSOLE {", "console_task"]);
    assert_eq!(hold.matches("recovery_run_held()").count(), 1);
    let task = body(hold, "fn hold_task(");
    in_order(task, &["if !opens() {\n        azos_records::kerr!(", "start it from recovery media", "while held() {", "if !(console && trusted_screen::text_console()) {\n        trusted_screen::notice(",
        "while console {\n        install_target::turn();"]);
    assert!(body(hold, "fn waits_with(").contains("(false, false) => HELD_ALONE,") && hold.contains("If this stays, start it from recovery"));

    let mode = include_str!("../../../../kernel/src/console_mode.rs");
    in_order(body(mode, "fn take_for_held_start("), &["    azos_console::uart::rx_line_off();", "CONSOLE_RX.claim(RX_OWNER_KERNEL)"]);
    assert!(body(mode, "fn forget_typed(").contains("while azos_console::uart::can_read() {\n        azos_console::uart::getc();"));
    in_order(body(include_str!("../../../../kernel/src/tasks/system.rs"), "fn recovery_task("),
        &["if crate::boot::seed_hold::opened() {\n        return;", "wait_for_recovery();"]);
    assert!(include_str!("../../../../kernel/src/boot/trusted_screen.rs").contains("    !wired() && azos_console::uart::trusted_ready()\n"));

    let uart = include_str!("../../../../crates/drivers/console/src/uart.rs");
    assert!(body(uart, "pub fn rx_push_line(").contains("!LINE_OFF.load(Ordering::Acquire) && rx_push(c)"));
    assert!(body(uart, "pub fn rx_line_off(").contains("IRQ_MODE.store(true, Ordering::Release);"), "deaf to the keyboards where the UART is polled");
    for usb in [include_str!("../../../../kernel/src/boot/usb/dbc.rs"), include_str!("../../../../kernel/src/boot/usb/console.rs")] {
        assert_eq!((usb.matches("uart::rx_push_line(b)").count(), usb.matches("uart::rx_push(").count()), (1, 0), "another machine types on USB");
    }
    let hw = include_str!("../../../../crates/drivers/console/src/uart_hw.rs");
    assert_eq!((hw.matches("super::rx_line(c);").count(), hw.matches("RX.push(").count()), (4, 0), "a UART that is heard anyway");
    assert!(body(include_str!("../../../../crates/drivers/console/src/uart.rs"), "fn rx_line(").contains("if !LINE_OFF.load(Ordering::Acquire) {\n        RX.push(c);"));
    assert!(include_str!("../../../../crates/drivers/console/src/uart_console.rs").contains("!LINE_OFF.load(Ordering::Acquire) && hw::can_read_hw()"));

    let console = include_str!("../../../../crates/core/recovery/src/lib.rs");
    in_order(console, &["pub fn recovery_run_held() -> ! {\n    run(true)", "authority::seed_console_authority(held);",
        "if held && !held_orders::allows(&args[..argc]) {", "else if let Some(why) = unbuilt::answer(cmd)"]);
    assert!(include_str!("../../../../crates/core/recovery/src/authority.rs").contains("if held { policy::HELD_SEED_IFACES } else { policy::console_seed_ifaces(LOCKDOWN) }"));
}

/// With a framebuffer the console of a held start is on the screen unless the build says otherwise, and the console of every boot
/// stays off. The code that opens it is on that screen, whatever the keyboard. **Mutants** `held-screen-default-off`,
/// `held-screen-everywhere`, `held-screen-code-elsewhere`: red.
// covers: CONFIG_ENTROPY_HOLD_SCREEN test
#[test]
fn held_screen_is_a_choice() {
    resolver(&(LEVELS.to_owned() + r#"
for arch in ARCHES:
    for level in LEVELS:
        strict = level in ("SEPARATION_STATIC", "CONFIDENTIAL")
        load(arch, level)
        assert not on("ENTROPY_HOLD_SCREEN") and not on("FB_CONSOLE"), (arch, level)
        load(arch, level, "FB_GENERIC")
        assert on("FB_GENERIC") and on("ENTROPY_HOLD_SCREEN") == strict and not on("FB_CONSOLE"), (arch, level)
        assert on("HMI_TRUSTED_PLANE") or not strict, (arch, level)
        k.syms["ENTROPY_HOLD_SCREEN"].set_value(0)
        assert not on("ENTROPY_HOLD_SCREEN") and on("ENTROPY_HOLD_CONSOLE") == strict, (arch, level)
        load(arch, level, "FB_GENERIC", "FB_CONSOLE")
        assert on("FB_CONSOLE") and not on("ENTROPY_HOLD_SCREEN"), (arch, level)
    load(arch, "SEPARATION_STATIC", "FB_GENERIC")
    # Without USB keyboards the held start is the plane's only user.
    k.syms["USB_HID"].set_value(0)
    k.syms["USB_HID_CONFIRM"].set_value(0)
    assert not on("USB_HID") and not on("USB_HID_CONFIRM") and on("HMI_TRUSTED_PLANE"), arch
    k.syms["ENTROPY_HOLD_CONSOLE"].set_value(0)
    assert not on("ENTROPY_HOLD_SCREEN"), arch
"#));
}

/// A boot that is not held registers no mirror, the screen is kept from every program before the yes, and the text starts after it.
/// **Mutants** `held-screen-in-every-boot`, `held-screen-given-away`, `held-screen-never-starts`, `held-screen-unseen`: red.
#[test]
fn held_screen_starts_at_yes() {
    let fb = include_str!("../../../../kernel/src/boot/fb.rs");
    assert!(fb.contains("#[cfg(all(feature = \"fb-console-held\", not(feature = \"fb-console\")))]\n    if super::seed_hold::held() {\n        azos_console::uart::set_console_mirror("));
    assert_eq!(fb.matches("console::init()").count(), 1, "the console of every boot alone");
    let hold = include_str!("../../../../kernel/src/boot/seed_hold.rs");
    let task = hold.split("fn console_task(").nth(1).and_then(|b| b.split("\n}\n").next()).expect("no console task");
    let mut from = 0;
    for step in ["trusted_screen::keep_for_console();", "    wait();", "if !opened() {\n        return;", "forget_typed();", "trusted_screen::start_text_console();", "recovery_run_held()"] {
        from += task[from..].find(step).unwrap_or_else(|| panic!("no {step} there")) + step.len();
    }
    let screen = include_str!("../../../../kernel/src/boot/trusted_screen.rs");
    assert!(screen.contains("#[cfg(any(feature = \"fb-console\", feature = \"fb-console-held\"))]\n    return azos_fb::info().is_some();"));
    assert!(screen.contains("#[cfg(any(feature = \"fb-console\", feature = \"fb-console-held\"))]\n    azos_fb::console::keep_screen();"));
    assert!(screen.contains("if text_console() && azos_fb::console::init().is_none() {"));
}

/// While a start is held nothing runs in it and the network is off; it opens only by a yes on the trusted screen, which ends
/// what sources count for; and a start that finds a seed is made again. **Mutants** `seed-hold-uncalled`, `seed-hold-task-uncalled`,
/// `seed-hold-launcher-goes-on`, `seed-hold-console-goes-on`, `seed-hold-rows-admitted`, `seed-hold-row-names-admitted`,
/// `seed-hold-weak-code-always`, `seed-hold-no-opens`, `seed-hold-opened-still-seeds`, `seed-hold-counts-as-crash`,
/// `seed-hold-trial-forgiven`, `seed-hold-seed-ignored`, `seed-hold-floor-starts`, `seed-hold-new-keyboard-unasked`,
/// `seed-late-loops`, `seed-late-unconfirmed-kept`, `seed-late-uncredited-kept`, `seed-late-never-opens`, `seed-late-voided-trial`,
/// `seed-hold-code-unstirred`: red.
#[test]
fn held_start_runs_nothing() {
    let hold = include_str!("../../../../kernel/src/boot/seed_hold.rs");
    let body = |src: &'static str, name: &str| src.split(name).nth(1).and_then(|b| b.split("\n}\n").next()).unwrap_or_else(|| panic!("no {name}"));
    let in_order = |src: &str, steps: &[&str]| {
        let mut from = 0;
        for step in steps {
            from += src[from..].find(step).unwrap_or_else(|| panic!("no {step} there")) + step.len();
        }
    };
    let main = include_str!("../../../../kernel/src/main.rs");
    in_order(main, &["    boot::recover_persistent_state();", "    boot::seed_hold::begin();", "boot::network_allowed() && install_net();",
        "    boot::init_scheduler(", "    tasks::create_first_tasks("]);
    in_order(body(hold, "fn begin("), &["Start::at_boot(azos_limits::ENTROPY_UNSEEDED_HOLD, !super::boot_unseeded()) != Start::Held", "return false;",
        "*START.lock() = Start::Held;", "super::safe_set::enter();", "if !azos_ota::ota_on_trial() && azos_ota::ota_void_unconfirmed_boot() == ",
        "record(Verdict::Refuse)"]);
    assert!(include_str!("../../../../kernel/src/tasks/create.rs").contains("    crate::boot::seed_hold::create_task();\n"));
    assert!(body(include_str!("../../../../kernel/src/boot/launch.rs"), "fn boot_launch_task(").starts_with("_: usize) {\n    super::seed_hold::wait();\n"));
    in_order(body(include_str!("../../../../kernel/src/tasks/system.rs"), "fn recovery_task("), &["seed_hold::wait();", "wait_for_recovery();", "recovery_run()"]);
    let safe = include_str!("../../../../kernel/src/boot/safe_set.rs");
    assert!(body(safe, "fn admits(").contains("!super::seed_hold::held() && current().admits(row)"));
    assert!(body(safe, "fn admits_row(").contains("(!super::seed_hold::held() && azos_topology::get()"));

    assert!(body(hold, "fn code_bytes(").ends_with("    let seeded = rng::fill_any(out);\n    seeded || held()"), "a guessable code outside a held start");
    let task = body(hold, "fn hold_task(");
    in_order(task, &["while held() {", "if !is_late() && super::entropy::wait_for_seed(SOURCES_MS) {", "super::entropy::start_again_with_seed();", "LATE.store(true, ", "now >= ask_at && opens() {"]);
    let yes = body(hold, "fn answered(");
    in_order(yes, &["if !yes || !held() {\n        return;", "Start::Held.opened(rng::stay_unseeded() || is_late());", "if start == Start::Held {\n        return;",
        "record(Verdict::Admit)", "*START.lock() = start;"]);
    assert_eq!(hold.matches("*START.lock() = ").count(), 2, "another way to open a held start");
    let question = include_str!("../../../../kernel/src/boot/install_target.rs");
    assert_eq!(question.matches("super::seed_hold::answered(yes)").count(), 1);
    let again = body(ENTROPY, "fn start_again_with_seed(");
    in_order(again, &["entropy_seed_refresh_at_power_off() && azos_limits::ENTROPY_SEED_SOURCE_CREDIT;", "if !azos_crypto::seed_policy::restart_helps(kept, trial_counted()) {",
        "        return;\n    }", "Boot::reboot("]);
    assert!(body(ENTROPY, "fn trial_counted(").contains("azos_ota::ota_on_trial() && azos_ota::ota_boot_unconfirmed();"), "a mark taken back never makes it give way");
    let refresh = body(ENTROPY, "fn entropy_seed_refresh_at_power_off(");
    assert!(refresh.contains("        return false;") && refresh.contains("            stored == Ok(true)\n"), "a seed nobody confirmed is taken for kept");
    in_order(body(hold, "fn code_bytes("), &["if held() && !rng::seeded() {\n        super::entropy::stir_timing();", "rng::fill_any(out)"]);

    let floor = body(include_str!("../../../../kernel/src/boot/floor_loss.rs"), "fn stop_without_floor(");
    in_order(floor, &["if leaves(no_seed) {", "ota_void_unconfirmed_boot()", "    if no_seed && seed_hold::begin() {\n        return;", "        restart_with_seed();"]);
    assert!(include_str!("../../../../kernel/src/boot/usb/gate.rs").contains("(azos_crypto::rng::seeded() || seed_hold::held()) && trusted_screen::works()"),
        "a machine whose only keyboard is new cannot answer");
}
