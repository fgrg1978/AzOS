// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use crate::support::*;
use azos_soc::keys::{gpio_keys, power_key};

/// Controllers 1 and 2; keys on both, one in a disabled node.
fn tree(key: impl Fn(&mut Builder)) -> Vec<u8> {
    let mut b = Builder::new();
    for ph in [1, 2] {
        b.begin(if ph == 1 { "gpio@1000" } else { "gpio@2000" }).cells("phandle", &[ph]).cells("#gpio-cells", &[2]).end();
    }
    b.begin("keys").str("compatible", "gpio-keys");
    key(&mut b);
    b.end();
    b.finish()
}

fn power(blob: &[u8], ctrl: u32) -> Option<(u32, bool)> {
    let fdt = azos_dtb::check(blob).unwrap().fdt();
    power_key(&fdt, fdt.by_phandle(ctrl).unwrap())
}

/// The tree QEMU gives `virt`: the PL061's pin 3, active high.
#[test]
fn virt_power_key_found() {
    let blob = include_bytes!("../../dtb-tests/fixtures/qemu-aarch64-virt.dtb");
    let fdt = azos_dtb::check(blob).unwrap().fdt();
    assert_eq!(power_key(&fdt, fdt.find_compatible("arm,pl061").unwrap()), Some((3, false)));
    assert_eq!(power_key(&fdt, fdt.find_compatible("arm,pl011").unwrap()), None);
}

/// Canary `power-key-any-code`: the volume key turns the machine off.
#[test]
fn only_the_power_code_counts() {
    let blob = tree(|b| {
        b.begin("volume").cells("gpios", &[1, 4, 0]).cells("linux,code", &[115]).end();
        b.begin("off").cells("gpios", &[1, 5, 1]).cells("linux,code", &[116]).end();
        b.begin("other").cells("gpios", &[2, 6, 0]).cells("linux,code", &[116]).end();
    });
    assert_eq!((power(&blob, 1), power(&blob, 2)), (Some((5, true)), Some((6, false))));
    let fdt = azos_dtb::check(&blob).unwrap().fdt();
    let mut seen = vec![];
    gpio_keys(&fdt, fdt.by_phandle(1).unwrap(), &mut |key, cells| seen.push((fdt.name(key).unwrap().to_string(), cells.to_vec())));
    assert_eq!(seen, [("volume".to_string(), vec![4, 0]), ("off".to_string(), vec![5, 1])]);
}

#[test]
fn broken_keys_are_none() {
    let key = |gpios: &'static [u32], status: &'static str| power(&tree(|b| {
        b.begin("off").cells("gpios", gpios).cells("linux,code", &[116]).str("status", status).end();
    }), 1);
    assert_eq!(key(&[1, 5, 0], "okay"), Some((5, false)));
    assert_eq!(key(&[1, 5, 0], "disabled"), None);
    assert_eq!((key(&[1, 5], "okay"), key(&[9, 5, 0], "okay"), key(&[], "okay")), (None, None, None));
}
