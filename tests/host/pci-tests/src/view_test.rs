// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a ring-3 driver reads of its function's configuration space.

use super::*;

const AT: Bdf = Bdf::new(0, 3, 0);
const MESSAGE: [u32; 3] = [0xfee0_0000, 0x1, 0x4041];

/// A function with an MSI capability at 0x50, `wide` or not, a vendor one at 0x70 and `last` as that one's next pointer.
fn function(wide: bool, last: u8) -> FakeBus {
    let mut f = FakeFunction::new();
    f.set_header(0x1af4, 0x1044);
    f.set_cap_list(0x50);
    f.write_u32(OFF_BAR0, 0x4000_0000);
    f.write_u32(0x50, (0x0001 | (wide as u32) << 7) << 16 | 0x70 << 8 | CAP_ID_MSI as u32);
    f.write_u32(0x54, MESSAGE[0]);
    f.write_u32(0x58, if wide { MESSAGE[1] } else { MESSAGE[2] });
    f.write_u32(0x5c, if wide { MESSAGE[2] } else { 0xabcd });
    f.write_u32(0x70, 0x0110 << 16 | (last as u32) << 8 | CAP_ID_VENDOR as u32);
    f.write_u32(0x100, 0x1234);
    let mut bus = FakeBus::new();
    bus.put(3, f);
    bus
}

/// The header and the capabilities are there; the address and data the function interrupts with are not, in either form of the
/// capability, and nothing past them is lost.
/// Canary: `config-view-message-canary`.
#[test]
fn config_view_hides_the_message() {
    for wide in [false, true] {
        let bus = function(wide, 0);
        let view = config_view(&bus, AT).expect("the list ends");
        for (i, &shown) in view.iter().enumerate() {
            let hidden = (0x54..=if wide { 0x5c } else { 0x58 }).contains(&(4 * i));
            let is = bus.read32(AT, 4 * i as u16);
            assert_eq!(shown, if hidden { 0 } else { is }, "wide={wide} offset {:#x}", 4 * i);
        }
        assert!(!view.contains(&MESSAGE[2]), "wide={wide}");
    }
}

/// The page of a chipset's own bridge is shown as it is; one that could show a message, or is no such bridge, is not.
/// Canary: `config-live-message-canary`.
#[test]
fn live_page_is_chipset() {
    const ISA: u32 = 0x06_01_00;
    let plain = |header: u32| {
        let mut f = FakeFunction::new();
        f.set_header(0x8086, 0x2918);
        f.write_u32(0x0c, header << 16);
        let mut bus = FakeBus::new();
        bus.put(3, f);
        bus
    };
    assert!(live_page_ok(&plain(0), AT, ISA));
    assert!(live_page_ok(&plain(0x80), AT, ISA), "a function of several");
    assert!(!live_page_ok(&plain(1), AT, 0x06_04_00), "a bridge with a bus behind it");
    assert!(!live_page_ok(&plain(0), AT, 0x02_00_00));
    assert!(!live_page_ok(&plain(0), Bdf::new(1, 3, 0), ISA), "any card can say what it is behind a bridge");
    assert!(!live_page_ok(&function(false, 0), AT, ISA), "it interrupts with a message");
    assert!(!live_page_ok(&function(false, 0x50), AT, ISA), "a list with no end");
}

/// A list that turns on itself could hide a message past the cut: nothing is shown.
#[test]
fn endless_list_shows_nothing() {
    assert_eq!(config_view(&function(true, 0x50), AT), None);
}
