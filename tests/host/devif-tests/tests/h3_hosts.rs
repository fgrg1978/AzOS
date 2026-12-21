// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Topology spelling of `Spi`, `Can`, `Uart` and `Adc`: the badge the kernel server reads back.

use azos_devif::{adc, by_key, by_name, can, key, parse_target, spi, uart, IFACES};

fn badge(target: &str) -> Option<(u16, u32)> {
    parse_target(target).map(|(i, b)| (i.key, b))
}

/// **Canary.** Drop a row, or move one of the keys: red.
#[test]
fn the_four_interfaces_are_registered_after_clock() {
    assert_eq!((key::SPI, key::CAN, key::UART, key::ADC), (16, 17, 18, 19));
    assert_eq!((key::BLOCK, key::CLOCK), (14, 15), "the existing keys did not move");
    // Vm and Vcpu (hv) 20 and 21, then Net 22, Display 23, MemCtl 24, Keys 25, Sound 26, PowerAssert 27, Volume 28, Frame 29, Authority 30.
    assert_eq!(IFACES.len(), 30);
    for (name, k, id) in [("spi", key::SPI, spi::SPI_ID), ("can", key::CAN, can::CAN_ID), ("uart", key::UART, uart::UART_ID), ("adc", key::ADC, adc::ADC_ID)] {
        let i = by_name(name).unwrap_or_else(|| panic!("no row {name}"));
        assert_eq!((i.key, i.id), (k, id), "{name}");
        assert_eq!(by_key(k).map(|x| x.name), Some(name));
    }
}

/// `spi.<bus>.<cs>` is `bus << 8 | cs`. Both parts are required and below 256.
#[test]
fn an_spi_target_names_a_bus_and_a_chip_select() {
    assert_eq!(badge("spi.0.1"), Some((key::SPI, spi::badge(0, 1))));
    assert_eq!(badge("spi.2.0x1f"), Some((key::SPI, spi::badge(2, 0x1f))));
    assert_eq!(badge("spi.255.255"), Some((key::SPI, spi::badge(255, 255))));
    for bad in ["spi", "spi.0", "spi.256.0", "spi.0.256", "spi.0.1.2", "spi.a.b", "spi.-1.0"] {
        assert!(parse_target(bad).is_none(), "{bad}");
    }
}

/// One index, below the interface bound. A bare interface name names nothing.
#[test]
fn a_controller_port_or_channel_is_one_index_below_its_bound() {
    for (name, k, limit) in [("can", key::CAN, can::CONTROLLERS), ("uart", key::UART, uart::PORTS), ("adc", key::ADC, adc::CHANNELS)] {
        assert_eq!(badge(&format!("{name}.0")), Some((k, 0)));
        assert_eq!(badge(&format!("{name}.{}", limit - 1)), Some((k, limit - 1)));
        assert!(parse_target(&format!("{name}.{limit}")).is_none(), "{name}.{limit}");
        assert!(parse_target(name).is_none(), "{name} without a resource");
        assert!(parse_target(&format!("{name}.0.0")).is_none());
    }
    assert_eq!(badge("adc.0x3"), Some((key::ADC, 3)));
}
