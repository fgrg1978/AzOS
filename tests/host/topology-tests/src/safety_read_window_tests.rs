// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::neverallow::{self, Env, RULES};
use azos_topology::placement::{safety_read, safety_read_device, SAFETY_READ_IDS};
use azos_topology::{parse_caps, AdmissionError, Topology};

fn parsed(text: &str) -> Box<Topology<'static>> {
    let text: &'static [u8] = Box::leak(text.as_bytes().to_vec().into_boxed_slice());
    let mut t = Box::new(Topology::empty());
    parse_caps(text, &mut t).unwrap();
    t
}

/// One row named `row` holding one device grant on `target`.
fn one(row: &str, target: &str) -> Box<Topology<'static>> {
    parsed(&format!(
        "[task.OTHER.ELF]\ncaps = []\n[task.{row}]\ncaps = [ {{ kind = \"device\", target = \"{target}\", perm = \"rw\" }} ]\n"
    ))
}

/// **A ring-3 row may not hold the registers or the line of a device
/// whose driver a safety decision reads**, by every rule and by the
/// always-on ones alone (the rule is `always`): the watchdog, the console UART, the virtio disk, the
/// interrupt controller, the board I2C and the SD controller by their
/// hardware-bus ids. The virtio-rng and the PL061 windows the built-in
/// topology hands to ring 3 are admitted, and so is a safety device's
/// window in a kernel task's row, a line named by number, and every
/// shipped row.
///
/// **Canary.** `safety-read-neverallow-canary`: the rule finds nothing.
#[test]
fn a_ring3_row_holds_no_window_of_a_safety_read_device() {
    let env = Env { desktop: false, certifiable: false };
    let id = RULES.iter().position(|r| r.id == "safety-read-device-not-ring3").expect("the rule") as u8;
    assert!(RULES[id as usize].always && RULES[id as usize].exceptions.is_empty());
    assert!(SAFETY_READ_IDS.iter().all(|&(sel, d)| safety_read(d) && azos_hwbus::Pattern::parse(sel).is_some()));
    for (target, driver) in [
        ("mmio.dt:starfive,jh7110-wdt", "WDT"),
        ("mmio.pci:1022:790b", "WDT"),
        ("irqs.pci:1022:790b", "WDT"),
        ("mmio.dt:ns16550a", "UART"),
        ("irq.dt:arm,pl011", "UART"),
        ("mmio.virtio:2", "VIRTIO_BLK"),
        ("irq.virtio:2", "VIRTIO_BLK"),
        ("mmio.dt:riscv,plic0", "CLINT"),
        ("mmio.dt:snps,designware-i2c", "I2C"),
        ("mmio.dt:starfive,jh7110-mmc", "MMC"),
        ("mmio.dt:starfive,jh7110-sys-pinctrl", "GPIO"),
    ] {
        assert_eq!(safety_read_device(target.split_once('.').unwrap().1), Some(driver), "{target}");
        let t = one("STRAY.ELF", target);
        for all in [true, false] {
            match t.neverallow_admission(&env, all) {
                Err(AdmissionError::Neverallow(r)) => assert_eq!((r.rule, r.row, r.grant), (id, 1, 0), "{target} all={all}"),
                other => panic!("{target} all={all}: {other:?}"),
            }
        }
    }
    for (row, target) in [
        ("RNGDRV.ELF", "mmio.virtio:4"),
        ("RNGDRV.ELF", "irq.virtio:4"),
        ("STRAY.ELF", "mmio.dt:arm,pl061"),
        ("STRAY.ELF", "irq.11"),
        ("crashlog", "mmio.virtio:2"),
    ] {
        let t = one(row, target);
        assert_eq!(t.neverallow_admission(&env, true), Ok(()), "{row} {target}");
        assert_eq!(t.neverallow_admission(&env, false), Ok(()), "{row} {target}");
    }
    assert_eq!(neverallow::check(&azos_topology::default_minimal(), &Env::BUILD), Ok(()));
}
