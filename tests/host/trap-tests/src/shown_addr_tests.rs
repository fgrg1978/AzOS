// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a fault line says of an address, with and without leave to print where the image lies.

#[path = "../../../../kernel/src/trap/shown_addr.rs"]
mod shown_addr;
use shown_addr::Shown;

const IMAGE: (u64, u64) = (0xffff_ffff_8123_4000, 0xffff_ffff_8223_4000);

fn hidden(addr: u64) -> String {
    Shown::new(addr, IMAGE, false).to_string()
}

#[test]
fn kernel_address_is_hidden() {
    assert_eq!(hidden(IMAGE.0), "image+0x0");
    assert_eq!(hidden(IMAGE.0 + 0x1234), "image+0x1234");
    assert_eq!(hidden(IMAGE.1 - 1), "image+0xffffff");
    for addr in [IMAGE.1, IMAGE.0 - 1, 0xffff_8000_0012_3000, 1 << 63] {
        assert_eq!(hidden(addr), "(kernel address)", "{addr:#x}");
    }
}

#[test]
fn low_image_address_is_hidden() {
    assert_eq!(Shown::new(0x8020_1000, (0x8020_0000, 0x8120_0000), false).to_string(), "image+0x1000");
}

#[test]
fn program_address_is_shown_whole() {
    assert_eq!(hidden(0x40_1000), "0x401000");
    assert_eq!(hidden((1 << 63) - 1), "0x7fffffffffffffff");
    assert_eq!(Shown::new(IMAGE.0 + 0x10, IMAGE, true).to_string(), "0xffffffff81234010");
}
