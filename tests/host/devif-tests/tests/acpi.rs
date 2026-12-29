// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use azos_devif::acpi_tables::{self, Config, Events, Offer, Tables, CONFIGS_MAX};

#[test]
fn acpi_tables_come_back() {
    let tables: [&[u8]; 3] = [b"DSDT-thirteen", b"unread", b"SSDT"];
    let sizes = tables.map(<[u8]>::len);
    let mut out = vec![0u8; acpi_tables::bytes(sizes.into_iter())];
    let events = Events { first: 0x620, half: 8, line: 255 };
    let windows = [(0x7F00_0000, 0x3000), (0x1_0000_0000, 0x1000)];
    let fill = |i: usize, to: &mut [u8]| {
        to.copy_from_slice(tables[i]);
        i != 1
    };
    let configs = [Config { handle: 9, devfn: 0xf8 }, Config { handle: u32::MAX, devfn: 0xff }];
    let offer = Offer { events, nvs: (7, &windows), configs: &configs };
    acpi_tables::write(&mut out, offer, &sizes, 2, fill).expect("it is its own size");
    let t = Tables::open(&out).unwrap();
    assert_eq!(t.tables().collect::<Vec<_>>(), [tables[0], tables[2]], "one that could not be read is left out");
    assert_eq!((t.windows().collect::<Vec<_>>(), t.events(), t.nvs_handle(), t.missing()), (windows.to_vec(), events, 7, 3));
    assert_eq!(t.configs().collect::<Vec<_>>(), configs);
    let many = [Config::default(); CONFIGS_MAX + 1];
    assert!(acpi_tables::write(&mut out, Offer { configs: &many, ..offer }, &sizes, 0, |_, _| true).is_none());
    out.pop();
    assert!(acpi_tables::write(&mut out, offer, &sizes, 0, |_, _| true).is_none());
    assert!(Tables::open(&vec![0u8; 4096]).is_none() && Tables::open(&out[..64]).is_none());
}
