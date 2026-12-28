// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use crate::support::*;
use azos_soc::consumer::{self, Sel};
use azos_soc::Error;

#[test]
fn entries_are_split_by_each_providers_cells() {
    let mut b = Builder::new();
    b.begin("osc").cells("#clock-cells", &[0]).ph(1).end();
    b.begin("ctl").cells("#clock-cells", &[1]).ph(2).end();
    b.begin("big").cells("#clock-cells", &[2]).ph(3).end();
    // The zero phandle is a placeholder and still occupies a position in the parallel names list.
    b.begin("dev")
        .cells("clocks", &[1, 2, 12, 0, 3, 7, 8, 2, 99])
        .strs("clock-names", &["a", "b", "", "d", "e"])
        .end();
    let blob = b.finish();
    let fdt = azos_dtb::check(&blob).unwrap().fdt();
    let dev = by_path(&fdt, "/dev").unwrap();
    let get = |i| consumer::entry(&fdt, dev, "clocks", "#clock-cells", i);
    let e0 = get(0).unwrap();
    assert_eq!(e0.provider, fdt.by_phandle(1).unwrap());
    assert_eq!(e0.id(), Ok(0));
    assert_eq!(get(1).unwrap().id(), Ok(12));
    assert_eq!(get(2).unwrap_err(), Error::NotFound); // the <0> placeholder keeps its index
    let e3 = get(3).unwrap();
    assert_eq!(e3.spec.len(), 8);
    assert_eq!(e3.id(), Err(Error::BadSpec)); // a two-cell specifier has no single id
    assert_eq!(get(4).unwrap().id(), Ok(99));
    assert_eq!(get(5).unwrap_err(), Error::NotFound);
}

#[test]
fn names_select_entries() {
    let blob = board();
    let fdt = azos_dtb::check(&blob).unwrap().fdt();
    let u = uart(&fdt);
    let by = |n| consumer::lookup(&fdt, u, "clocks", "clock-names", "#clock-cells", Sel::Name(n));
    assert_eq!(by("baudclk").unwrap().id(), Ok(146));
    assert_eq!(by("apb_pclk").unwrap().id(), Ok(145));
    assert_eq!(by("nope").unwrap_err(), Error::NotFound);
    let r = consumer::lookup(&fdt, u, "resets", "reset-names", "#reset-cells", Sel::Name("core")).unwrap();
    assert_eq!(r.id(), Ok(75));
    assert_eq!(consumer::lookup(&fdt, u, "clocks", "clock-names", "#clock-cells", Sel::Index(1)).unwrap().id(), Ok(145));
}

#[test]
fn a_provider_without_its_cells_property_is_a_bad_spec() {
    let mut b = Builder::new();
    b.begin("ctl").ph(2).end();
    b.begin("dev").cells("clocks", &[2, 1]).end();
    let blob = b.finish();
    let fdt = azos_dtb::check(&blob).unwrap().fdt();
    let dev = by_path(&fdt, "/dev").unwrap();
    assert_eq!(consumer::entry(&fdt, dev, "clocks", "#clock-cells", 0).unwrap_err(), Error::BadSpec);
    let mut b = Builder::new();
    b.begin("dev").cells("clocks", &[42]).end();
    let blob = b.finish();
    let fdt = azos_dtb::check(&blob).unwrap().fdt();
    let dev = by_path(&fdt, "/dev").unwrap();
    assert_eq!(consumer::entry(&fdt, dev, "clocks", "#clock-cells", 0).unwrap_err(), Error::NotFound);
    let mut b = Builder::new();
    b.begin("ctl").cells("#clock-cells", &[2]).ph(2).end();
    b.begin("dev").cells("clocks", &[2, 1]).end();
    let blob = b.finish();
    let fdt = azos_dtb::check(&blob).unwrap().fdt();
    let dev = by_path(&fdt, "/dev").unwrap();
    assert_eq!(consumer::entry(&fdt, dev, "clocks", "#clock-cells", 0).unwrap_err(), Error::BadSpec);
}

#[test]
fn single_phandles_and_lists() {
    let blob = board();
    let fdt = azos_dtb::check(&blob).unwrap().fdt();
    let u = uart(&fdt);
    assert_eq!(consumer::phandle(&fdt, u, "vdd-supply").unwrap(), fdt.by_phandle(VDD).unwrap());
    assert_eq!(consumer::phandle(&fdt, u, "vio-supply").unwrap_err(), Error::NotFound);
    let l: Vec<_> = consumer::phandles(&fdt, u, "pinctrl-0").collect();
    assert_eq!(l, [Ok(fdt.by_phandle(UART0_PINS).unwrap())]);
    assert_eq!(consumer::phandles(&fdt, u, "pinctrl-1").count(), 0);
}

/// What a node needs, by every property that says so, with the device above a rail or a pin state. **Mutation.** Leave a
/// provider's cells unread (its argument is then a phandle), or the nodes above out.
#[test]
fn suppliers_follow_every_named_node() {
    let mut b = Builder::new();
    b.begin("clk").cells("#clock-cells", &[1]).ph(1).end();
    b.begin("rst").cells("#reset-cells", &[1]).ph(2).end();
    b.begin("pmic").begin("rails").begin("buck").ph(3).end().end().end();
    b.begin("pins").begin("state").ph(4).end().end();
    b.begin("gpio").cells("#gpio-cells", &[2]).ph(5).end();
    b.begin("odd").ph(6).end();
    b.begin("i2c").begin("dev")
        .cells("clocks", &[1, 2, 0, 1, 5])
        .cells("resets", &[2, 6])
        .cells("vdd-supply", &[3])
        .cells("pinctrl-0", &[4])
        .cells("reset-gpios", &[5, 6, 1])
        .cells("dmas", &[6, 5])
        .cells("clock-frequency", &[2])
        .end().end();
    let blob = b.finish();
    let fdt = azos_dtb::check(&blob).unwrap().fdt();
    let mut got = Vec::new();
    consumer::suppliers(&fdt, by_path(&fdt, "/i2c/dev").unwrap(), |n| got.push(n));
    got.sort_by_key(|n| n.0);
    got.dedup();
    let mut want: Vec<_> = ["/clk", "/rst", "/pmic", "/pmic/rails", "/pmic/rails/buck", "/pins", "/pins/state", "/gpio", "/odd", "/i2c"]
        .iter().map(|p| by_path(&fdt, p).unwrap()).collect();
    want.sort_by_key(|n| n.0);
    assert_eq!(got, want, "the root names nobody, and a number is no phandle");
}
