// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The MCP2515 at boot (Kconfig `CAN_MCP2515`): find it in the device tree,
//! probe it on its chip select and hand it to the CAN controller
//! (`azos_drv_bus::can`), which serves the `Can` interface with it.
//!
//! The node is the Linux binding's (`microchip,mcp2515`): `reg` is the chip
//! select on spi.`CAN_MCP2515_SPI_BUS`, `clocks` (a `fixed-clock`) or the
//! node's own `clock-frequency` the oscillator, `spi-max-frequency` the SPI
//! clock (at most the part's 10 MHz), `interrupt-parent` + `interrupts` (or
//! `interrupts-extended`) the INT line. The line is used when its parent is
//! the board's GPIO controller (the one the hardware bus bound the `gpio`
//! driver to): the `can-svc` task then reads its level before it spends a
//! SPI transfer. Otherwise the chip is polled.
//!
//! Every refusal leaves the chip off the bus and says why: no oscillator
//! rate (a guessed one puts error frames on a live bus), a board with no SPI
//! controller driver, nothing that answers as an MCP2515 out of reset, a
//! bitrate the oscillator cannot make.

use azos_devif::Spi as _;
use azos_drv_bus::can::{self, LinePin, Timebase};
use azos_drv_bus::mcp2515::{Binding, IntSpec, Mcp2515, COMPATIBLES};
use azos_soc::{Fdt, NodeId};

use crate::kprintln;

/// Bytes of a device tree the probe reads at most (the dtb crate's bound).
const MAX_DTB: usize = 4 * 1024 * 1024;

fn with_tree<T>(dtb_ptr: usize, f: impl FnOnce(&Fdt<'_>) -> T) -> Option<T> {
    if dtb_ptr == 0 {
        return None;
    }
    let base = azos_mm::addr::phys_to_virt(dtb_ptr) as *const u8;
    // SAFETY: the firmware handed the kernel this pointer and `early_main`
    // parsed the header; the size field bounds the slice below.
    let total = unsafe { core::slice::from_raw_parts(base.add(4), 4) };
    let total = u32::from_be_bytes([total[0], total[1], total[2], total[3]]) as usize;
    if !(40..=MAX_DTB).contains(&total) {
        return None;
    }
    // SAFETY: `total` bytes from the header's own size field.
    let blob = unsafe { core::slice::from_raw_parts(base, total) };
    Fdt::parse(blob).map(|fdt| f(&fdt))
}

/// The first enabled MCP2515 node, enabled up to the root.
fn find(fdt: &Fdt<'_>) -> Option<NodeId> {
    let n = COMPATIBLES.iter().find_map(|c| fdt.find_compatible(c))?;
    fdt.ancestors(n)?.as_slice().iter().all(|&a| fdt.is_available(a)).then_some(n)
}

/// The board GPIO pin the INT line is, when its parent is the controller the
/// `gpio` driver is bound to.
fn int_pin(fdt: &Fdt<'_>, spec: IntSpec) -> Option<u32> {
    let parent = fdt.by_phandle(spec.parent)?;
    if !fdt.has_prop(parent, "gpio-controller") {
        return None;
    }
    let ncells = fdt.u32_prop(parent, "#interrupt-cells").map_or(spec.n, |n| n as usize);
    if ncells == 0 || ncells > spec.n {
        return None;
    }
    let bound = azos_drv_bus::hwbus::with(|b| {
        b.iter().any(|(_, s)| {
            s.dev.dt_node == Some(parent.0)
                && matches!(&s.binding, azos_drv_bus::hwbus::Binding::Native(n) if n.as_str() == "gpio")
        })
    });
    if !bound {
        return None;
    }
    azos_drv_gpio::gpio::gpio_specifier(&spec.cells[..ncells]).map(|(pin, _)| pin)
}

/// Find, probe and attach the MCP2515; a no-op without one.
pub(crate) fn probe_mcp2515(dtb_ptr: usize) {
    let Some(Some((b, pin))) = with_tree(dtb_ptr, |fdt| {
        let node = find(fdt)?;
        let rate = |ph: u32| {
            let n = fdt.by_phandle(ph)?;
            fdt.is_compatible(n, "fixed-clock").then(|| fdt.u32_prop(n, "clock-frequency")).flatten()
        };
        let b = Binding::decode(|p| fdt.prop(node, p), rate)?;
        Some((b, b.int.and_then(|s| int_pin(fdt, s))))
    }) else {
        return;
    };
    let (bus, cs) = (azos_limits::CAN_MCP2515_SPI_BUS as u8, b.cs);
    if b.osc_hz == 0 {
        kprintln!("[CAN] MCP2515 node (cs {}) gives no oscillator rate (clocks / clock-frequency): not started", cs);
        return;
    }
    if !azos_drv_bus::spi::SPI_CONTROLLER_DRIVEN {
        kprintln!("[CAN] MCP2515 on spi.{}.{}: this board's SPI controller has no driver: not started", bus, cs);
        return;
    }
    if cs > u32::from(u8::MAX) || !azos_drv_bus::spi::spi_detect(bus, cs as u8) {
        kprintln!("[CAN] MCP2515 node (cs {}) but nothing answers spi.{}.{}: not started", cs, bus, cs);
        return;
    }
    let mut port = azos_drv_bus::spi::SpiPort::new(bus, cs as u8);
    if !port.set_mode(0).is_ok() {
        azos_drv_sys::kwarn!("[CAN] spi.{}.{}: the controller refused mode 0: MCP2515 not started", bus, cs);
        return;
    }
    // A controller that cannot take the part's clock keeps the one it has.
    let _ = port.set_speed(b.spi_hz.clamp(azos_devif::spi::SPEED_MIN_HZ, azos_devif::spi::SPEED_MAX_HZ));
    let bitrate = azos_limits::CAN_MCP2515_BITRATE as u32;
    match Mcp2515::probe(azos_devif::spi::SpiDirect(port), Timebase, b.osc_hz, bitrate) {
        Ok(chip) => {
            if let Some(p) = pin {
                let _ = azos_drv_gpio::gpio::gpio_set_direction(p, azos_drv_gpio::gpio::GpioDir::Input);
            }
            can::can_attach_mcp2515(chip, pin.map(|p| LinePin { pin: p, read: azos_drv_gpio::gpio::gpio_read }));
            match pin {
                Some(p) => kprintln!("[CAN] MCP2515 on spi.{}.{}, INT on GPIO {}", bus, cs, p),
                None => kprintln!("[CAN] MCP2515 on spi.{}.{}, polled (no INT line on the board's GPIO)", bus, cs),
            }
        }
        Err(e) => kprintln!("[CAN] MCP2515 on spi.{}.{}: {:?}: not started", bus, cs, e),
    }
}

/// The `can-svc` task: one service step of the chip every
/// `CAN_MCP2515_POLL_US`.
pub(crate) fn can_service_task(_: usize) {
    use azos_drv_sys::timebase::{freq, now};
    loop {
        let period = if can::can_service() {
            freq() * azos_limits::CAN_MCP2515_POLL_US as u64 / 1_000_000
        } else {
            freq()
        };
        azos_sched::task_block(azos_sched::WaitReason::Timer(now() + period.max(1)));
    }
}
