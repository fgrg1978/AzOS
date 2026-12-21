// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Probe the MCP2515 (`microchip,mcp2515`) and hand it to the CAN controller.
//! `reg` selects the chip on `CAN_MCP2515_SPI_BUS`. The probe requires the
//! oscillator rate from a fixed clock or `clock-frequency` to set the CAN bit
//! timing. [`Binding`] caps the requested SPI clock at the chip's limit.
//! The service task checks INT before polling if the board GPIO supplies it.
//! The chip starts listen-only at `CAN_MCP2515_BITRATE` and joins on a clean
//! frame, an explicit bitrate setting, or a recovery request.

use azos_devif::Spi as _;
use azos_drv_bus::can::{self, LinePin, Timebase};
use azos_drv_bus::mcp2515::{Binding, IntSpec, Mcp2515, COMPATIBLES};
use azos_soc::{Fdt, NodeId};

use crate::kprintln;

/// The first enabled MCP2515 node, enabled up to the root.
fn find(fdt: &Fdt<'_>) -> Option<NodeId> {
    let n = COMPATIBLES.iter().find_map(|c| fdt.find_compatible(c))?;
    fdt.ancestors(n)?.as_slice().iter().all(|&a| fdt.is_available(a)).then_some(n)
}

/// The board GPIO pin of the INT line, when its parent is the controller the `gpio` driver is bound to.
fn int_pin(fdt: &Fdt<'_>, spec: IntSpec) -> Option<u32> {
    let parent = fdt.by_phandle(spec.parent)?;
    if !fdt.has_prop(parent, "gpio-controller") {
        return None;
    }
    let ncells = fdt.u32_prop(parent, "#interrupt-cells").map_or(spec.n, |n| n as usize);
    if ncells == 0 || ncells > spec.n {
        return None;
    }
    if !super::hwbus::board_gpio_bound(parent.0) {
        return None;
    }
    azos_drv_gpio::gpio::gpio_specifier(&spec.cells[..ncells]).map(|(pin, _)| pin)
}

/// Find, probe and attach the MCP2515; a no-op without one.
pub(crate) fn probe_mcp2515(dtb_ptr: usize) {
    let Some(Some((b, pin))) = super::dt_tree::with_tree(dtb_ptr, |fdt| {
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
    // Chip select must stay asserted across the opcode and the entire MCP2515 buffer.
    let need = 1 + azos_drv_bus::mcp2515::map::BUF_BYTES;
    if let Some(n) = azos_drv_bus::spi::spi_frame_max(bus, cs as u8).filter(|&n| n < need) {
        kprintln!("[CAN] MCP2515 on spi.{}.{}: the chip select frames {} bytes, a buffer takes {} \
                   (a cs-gpios line frames any length): not started", bus, cs, n, need);
        return;
    }
    let mut port = azos_drv_bus::spi::SpiPort::new(bus, cs as u8);
    if !port.set_mode(0).is_ok() {
        azos_records::kwarn!("[CAN] spi.{}.{}: the controller refused mode 0: MCP2515 not started", bus, cs);
        return;
    }
    // A controller that cannot take this clock keeps its own. Below the SPI
    // floor (`SPI_MIN_SCLK_HZ`) the refusal is final: the part may not accept that default.
    let speed = port.set_speed(b.spi_hz.clamp(azos_devif::spi::SPEED_MIN_HZ, azos_devif::spi::SPEED_MAX_HZ));
    if azos_drv_bus::spi::clock_refusal_is_final(speed.code) {
        azos_records::kwarn!("[CAN] spi.{}.{}: {} Hz is below the SPI clock floor: MCP2515 not started", bus, cs, b.spi_hz);
        return;
    }
    let bitrate = azos_limits::CAN_MCP2515_BITRATE as u32;
    match Mcp2515::probe(azos_devif::spi::SpiDirect(port), Timebase, b.osc_hz, bitrate) {
        Ok(chip) => {
            if let Some(p) = pin {
                let _ = azos_drv_gpio::gpio::gpio_set_direction(p, azos_drv_gpio::gpio::GpioDir::Input);
            }
            can::can_attach_mcp2515(chip, pin.map(|p| LinePin { pin: p, read: azos_drv_gpio::gpio::gpio_read }));
            match pin {
                Some(p) => kprintln!("[CAN] MCP2515 on spi.{}.{}, INT on GPIO {}, listening at {} bps", bus, cs, p, bitrate),
                None => kprintln!("[CAN] MCP2515 on spi.{}.{}, polled (no INT line on the board's GPIO), listening at {} bps",
                                  bus, cs, bitrate),
            }
        }
        Err(e) => kprintln!("[CAN] MCP2515 on spi.{}.{}: {:?}: not started", bus, cs, e),
    }
}

/// Run one service step of the chip every `CAN_MCP2515_POLL_US`.
pub(crate) fn can_service_task(_: usize) {
    use azos_time::{freq, now};
    loop {
        let period = if can::can_service() {
            freq() * azos_limits::CAN_MCP2515_POLL_US as u64 / 1_000_000
        } else {
            freq()
        };
        azos_sched::task_block(azos_sched::WaitReason::Timer(now() + period.max(1)));
    }
}
