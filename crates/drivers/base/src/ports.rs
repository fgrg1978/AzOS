// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

/// The PC's I/O ports, as a driver takes them.
#[derive(Clone, Copy)]
pub struct PcPorts;

impl azos_drvkit::PortIo for PcPorts {
    fn inb(&self, port: u16) -> u8 {
        azos_arch::cpu::inb(port)
    }
    fn outb(&self, port: u16, v: u8) {
        azos_arch::cpu::outb(port, v)
    }
}
