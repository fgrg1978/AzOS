// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per deployment profile: what an unseeded pool blocks and what it leaves open. The posture of each preset is read
//! from the Kconfig resolver, not restated here.

use azos_crypto::seed_policy::{boot_waits, cpu_late_waits, held_console, restart_helps, verdict, wait_in_steps, HeldWaits, FLOOR_SEED_WAIT_MS, Posture, Start, Use, Verdict};

const KEYS_ONLY: [(Use, Verdict); 5] = [
    (Use::Key, Verdict::NotYet),
    (Use::Transport, Verdict::NotYet),
    (Use::BootNetwork, Verdict::Allowed),
    (Use::ForeignStart, Verdict::Allowed),
    (Use::Plain, Verdict::Allowed),
];

const CLOSED: [(Use, Verdict); 5] = [
    (Use::Key, Verdict::NotYet),
    (Use::Transport, Verdict::NotYet),
    (Use::BootNetwork, Verdict::Off),
    (Use::ForeignStart, Verdict::NotYet),
    (Use::Plain, Verdict::Allowed),
];

/// Per preset: ENTROPY_UNSEEDED_FAIL_CLOSED and SYSIMAGE_PLACE_REQUIRE.
fn presets() -> Vec<(String, bool, bool)> {
    let out = std::process::Command::new("python3")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../.."))
        .args(["-c", r#"
import kconfiglib

k = kconfiglib.Kconfig()
seen = {}
for arch in ("riscv64", "aarch64", "x86_64"):
    for preset in k.syms["PRESET_ROBOT"].choice.syms:
        k.load_config("config/fragments/arch/" + arch + ".frag")
        name = preset.name.removeprefix("PRESET_").lower()
        k.load_config(f"config/fragments/presets/{name}.frag", replace=False)
        value = " ".join(k.syms[s].str_value for s in ("ENTROPY_UNSEEDED_FAIL_CLOSED", "SYSIMAGE_PLACE_REQUIRE"))
        assert seen.setdefault(name, value) == value, (name, arch)
for name, value in sorted(seen.items()):
    print(name, value)
"#])
        .output()
        .expect("run the Kconfig resolver");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout)
        .expect("utf-8")
        .lines()
        .map(|l| {
            let [name, closed, place] = l.split(' ').collect::<Vec<_>>()[..] else { panic!("name and two values: {l}") };
            (name.to_string(), closed == "y", place == "y")
        })
        .collect()
}

fn postures() -> Vec<(String, Posture)> {
    presets().into_iter().map(|(name, closed, _)| (name, Posture::from_fail_closed(closed))).collect()
}

fn posture_of(name: &str) -> Posture {
    postures().into_iter().find(|(n, _)| n == name).unwrap_or_else(|| panic!("no preset {name}")).1
}

fn table(posture: Posture, seeded: bool) -> Vec<(Use, Verdict)> {
    Use::ALL.iter().map(|&u| (u, verdict(posture, seeded, u))).collect()
}

fn blocks_only(name: &str, expected: &[(Use, Verdict); 5]) {
    let posture = posture_of(name);
    assert_eq!(table(posture, false), expected, "{name} unseeded");
    assert!(table(posture, true).iter().all(|&(_, v)| v == Verdict::Allowed), "{name} seeded");
}

#[test]
fn server_blocks_keys_only() {
    assert_eq!(posture_of("server"), Posture::KeysOnly);
    blocks_only("server", &KEYS_ONLY);
}

#[test]
fn desktop_blocks_keys_only() {
    assert_eq!(posture_of("desktop"), Posture::KeysOnly);
    blocks_only("desktop", &KEYS_ONLY);
}

#[test]
fn generic_blocks_keys_only() {
    blocks_only("generic", &KEYS_ONLY);
}

#[test]
fn robot_fails_closed() {
    assert_eq!(posture_of("robot"), Posture::Closed);
    blocks_only("robot", &CLOSED);
}

#[test]
fn industrial_fails_closed() {
    blocks_only("industrial", &CLOSED);
}

#[test]
fn automotive_fails_closed() {
    blocks_only("automotive", &CLOSED);
}

#[test]
fn other_presets_block_keys_only() {
    for (name, posture) in postures() {
        if !["robot", "industrial", "automotive"].contains(&name.as_str()) {
            blocks_only(&name, &KEYS_ONLY);
            assert_eq!(posture, Posture::KeysOnly, "{name}");
        }
    }
}

#[test]
fn required_place_waits_for_seed() {
    let of = |name: &str| presets().into_iter().find(|(n, ..)| n == name).unwrap_or_else(|| panic!("no preset {name}"));
    for name in ["desktop", "server"] {
        let (_, closed, place) = of(name);
        assert_eq!((closed, place), (false, true), "{name}");
        assert!(boot_waits(closed, place), "{name} refuses its images without a seed");
    }
    let (_, closed, place) = of("robot");
    assert!(boot_waits(closed, place), "robot keeps its network off without a seed");
    assert!(!boot_waits(false, false), "nothing is refused for the boot");
}

/// A start that would end for a floor which only the seed reads waits longer for it. Another start does not, nor one whose floor
/// reads as it is, nor a seeded one.
/// One that is held without a seed waits as long. **Mutants** `floor-seed-wait-short`, `floor-seed-wait-for-all`,
/// `floor-seed-wait-unasked`, `seed-hold-at-once`: red.
// covers: CONFIG_ENTROPY_UNSEEDED_HOLD test
#[test]
fn unread_floor_waits_longer() {
    let wait = |holds, ends, needs, seeded_at: usize| {
        let mut waited = Vec::new();
        let seeded = wait_in_steps(50, holds, ends, || needs, |ms| {
            waited.push(ms);
            waited.len() == seeded_at
        });
        (seeded, waited)
    };
    let run = |ends, needs, seeded_at| wait(false, ends, needs, seeded_at);
    assert_eq!(wait(true, false, false, 2), (true, vec![50, FLOOR_SEED_WAIT_MS]), "the start is held though its seed was near");
    assert_eq!(run(true, true, 1), (true, vec![50]));
    assert_eq!(run(true, true, 2), (true, vec![50, FLOOR_SEED_WAIT_MS]), "the seed came late, and the floor is read");
    assert_eq!(run(true, true, 0), (false, vec![50, FLOOR_SEED_WAIT_MS]), "the wait has an end");
    assert_eq!(run(true, false, 0), (false, vec![50]), "the floor reads without a seed");
    assert_eq!(run(false, true, 0), (false, vec![50]), "the start does not end for it");
}

/// A source held for one wait seeds the pool in the floor's minute, one held for two not before the start ends.
/// **Mutants** `held-waits-never`, `held-waits-one-short`: red.
/// **Mutants** `cpu-late-always`, `cpu-late-floor-too-long`: red.
// covers: CONFIG_ENTROPY_CPU_TEST_LATE_NO test
// covers: CONFIG_ENTROPY_CPU_TEST_LATE_FLOOR test
// covers: CONFIG_ENTROPY_CPU_TEST_LATE_AFTER test
#[test]
fn held_source_seeds_in_the_floor_minute() {
    let run = |held: u32| {
        let source = HeldWaits::new(held);
        let mut waited = Vec::new();
        let seeded = wait_in_steps(50, false, true, || true, |ms| {
            waited.push(ms);
            !source.sits_out()
        });
        (seeded, waited, source.sits_out())
    };
    let late = |after, floor| run(cpu_late_waits(after, floor));
    assert_eq!(late(false, false), (true, vec![50], false), "no test build waits for its CPU");
    assert_eq!(late(false, true), (true, vec![50, FLOOR_SEED_WAIT_MS], false), "the seed came in the floor's minute");
    assert_eq!(late(true, false), (false, vec![50, FLOOR_SEED_WAIT_MS], false), "the seed came after the floor's minute");
    let three = HeldWaits::new(3);
    assert_eq!([three.sits_out(), three.sits_out(), three.sits_out(), three.sits_out()], [true, true, true, false]);
}

/// A start without a seed is held where the build says so, and only a person's yes that no seed overtook opens it.
/// **Mutants** `seed-hold-never`, `seed-hold-seeded-too`, `seed-hold-opens-seeded`: red.
#[test]
fn held_start_needs_a_yes() {
    for (holds, seeded, start) in [(true, false, Start::Held), (true, true, Start::Free), (false, false, Start::Free), (false, true, Start::Free)] {
        assert_eq!(Start::at_boot(holds, seeded), start, "{holds} {seeded}");
    }
    assert_eq!(Start::Held.opened(true), Start::Opened);
    assert_eq!(Start::Held.opened(false), Start::Held, "it has a seed, and starts again with it");
    assert_eq!(Start::Free.opened(true), Start::Free);
}

/// Whoever opens a held start gets the console where the build says so and a person reads it: on a screen, or on a serial line of a
/// machine whose safe mode runs something. **Mutants** `held-console-unchosen`, `held-console-screen-unseen`,
/// `held-console-line-alone`, `held-console-line-unseen`: red.
// covers: CONFIG_ENTROPY_HOLD_CONSOLE test
#[test]
fn held_console_needs_a_reader() {
    for screen in [false, true] {
        for line in [false, true] {
            for services in [false, true] {
                assert!(!held_console(false, screen, line, services), "{screen} {line} {services}: names and logs only");
                assert_eq!(held_console(true, screen, line, services), screen || (line && services), "{screen} {line} {services}");
            }
        }
    }
}

/// A start whose seed came late is made again only where the next one finds a seed on the disk, or an update on trial gives way. Else
/// it stays held. **Mutants** `seed-late-restarts-anyway`, `seed-late-trial-stays`: red.
#[test]
fn late_seed_makes_no_loop() {
    for (kept, gives_way, helps) in [(false, false, false), (true, false, true), (false, true, true), (true, true, true)] {
        assert_eq!(restart_helps(kept, gives_way), helps, "{kept} {gives_way}");
    }
}

#[test]
fn unseeded_keygen_stays_refused() {
    for posture in [Posture::Closed, Posture::KeysOnly] {
        assert_eq!(verdict(posture, false, Use::Key), Verdict::NotYet, "{posture:?}");
        assert_eq!(verdict(posture, false, Use::Transport), Verdict::NotYet, "{posture:?}");
    }
}
