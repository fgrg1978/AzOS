// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Each board's device tree supplies the facts `azos_board` publishes.

#[cfg(test)]
mod tests {
    use azos_board::{Board, BoardError, BoardSource, Console, ConsoleKind, Dtb};

    fn probe(blob: &[u8]) -> Board {
        // Aligned copy: the parser may read the blob in place.
        let mut buf = vec![0u64; blob.len().div_ceil(8)];
        let bytes = unsafe { core::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, blob.len()) };
        bytes.copy_from_slice(blob);
        // SAFETY: `buf` holds the whole tree for the probe.
        unsafe { Dtb::new(buf.as_ptr() as *const u8) }.probe().expect("the fixture parses")
    }

    const QEMU_RV: &[u8] = include_bytes!("../../dtb-tests/fixtures/qemu-riscv64-virt.dtb");
    const VF2: &[u8] = include_bytes!("../fixtures/vf2-jh7110.dtb");
    const K1: &[u8] = include_bytes!("../fixtures/k1-bpi-f3.dtb");
    const RPI5: &[u8] = include_bytes!("../../dtb-tests/fixtures/rpi5-bcm2712.dtb");

    #[test]
    fn the_qemu_riscv64_board_is_the_virt_machine() {
        let b = probe(QEMU_RV);
        assert_eq!(b.name(), "riscv-virtio,qemu");
        assert_eq!(b.timebase_hz, 10_000_000);
        assert_eq!(b.memory.base, 0x8000_0000);
        assert_eq!(b.console, Some(Console { base: 0x1000_0000, irq: 10, reg_shift: 0, io_width: 1, kind: ConsoleKind::Ns16550 }));
        let p = b.plic.expect("a PLIC");
        assert_eq!((p.base, p.ndev, p.harts), (0x0C00_0000, 95, 4));
        for h in 0..4 {
            assert_eq!(p.context_of(h), Some(2 * h as u16 + 1), "hart {h}");
        }
        assert_eq!(p.context_of(4), None);
    }

    /// Canary `console-address-guessed`: a machine that describes itself and names no console is written to at another's address.
    #[test]
    fn unnamed_console_is_silent() {
        use azos_board::{choose, Choice};
        let c = probe(QEMU_RV).console;
        for (described, configured) in [(true, true), (true, false), (false, true), (false, false)] {
            assert_eq!(choose(c, described, configured), Choice::Found(c.unwrap()));
        }
        assert_eq!(choose(None::<Console>, false, true), Choice::Configured);
        for (described, configured) in [(true, true), (true, false), (false, false)] {
            assert_eq!(choose(None::<Console>, described, configured), Choice::Absent);
        }
    }

    const QEMU_RV_AIA: &[u8] = include_bytes!("../../dtb-tests/fixtures/qemu-riscv64-virt-aia.dtb");

    #[test]
    fn the_qemu_aia_board_has_its_console_and_no_plic() {
        let b = probe(QEMU_RV_AIA);
        let c = b.console.expect("stdout-path names the UART");
        assert_eq!((c.base, c.reg_shift, c.io_width, c.kind), (0x1000_0000, 0, 1, ConsoleKind::Ns16550));
        // The APLIC's two-cell specifier: source 10 is the console line.
        assert_eq!(c.irq, 10);
        assert!(b.plic.is_none(), "an APLIC/IMSIC machine has no PLIC");
    }

    #[test]
    fn the_vf2_console_takes_its_stride_from_the_node() {
        let c = probe(VF2).console.expect("stdout-path names the UART");
        assert_eq!(c, Console { base: 0x1000_0000, irq: 32, reg_shift: 2, io_width: 4, kind: ConsoleKind::DwApb });
    }

    #[test]
    fn the_vf2_plic_skips_the_monitor_core() {
        let b = probe(VF2);
        assert_eq!(b.name(), "StarFive VisionFive 2 v1.3B");
        assert_eq!((b.timebase_hz, b.memory.base), (4_000_000, 0x4000_0000));
        let p = b.plic.expect("a PLIC");
        assert_eq!((p.base, p.ndev), (0x0C00_0000, 136));
        assert_eq!(p.context_of(0), None, "the S7 has no S-mode context");
        for h in 1..=4 {
            assert_eq!(p.context_of(h), Some(2 * h as u16), "hart {h}");
        }
    }

    #[test]
    fn the_k1_board_has_its_own_windows() {
        let b = probe(K1);
        assert_eq!(b.name(), "Banana Pi BPI-F3");
        assert_eq!((b.timebase_hz, b.memory.base), (24_000_000, 0));
        assert_eq!(b.console, Some(Console { base: 0xD401_7000, irq: 42, reg_shift: 2, io_width: 4, kind: ConsoleKind::Ns16550 }));
        let p = b.plic.expect("a PLIC");
        assert_eq!((p.base, p.ndev, p.harts), (0xE000_0000, 159, 8));
        for h in 0..8 {
            assert_eq!(p.context_of(h), Some(2 * h as u16 + 1), "hart {h}");
        }
    }

    #[test]
    fn the_pi5_board_has_a_pl011_console_and_no_plic() {
        let b = probe(RPI5);
        assert_eq!(b.name(), "Raspberry Pi 5 Model B Rev 1.0");
        let c = b.console.expect("stdout-path names the debug UART");
        assert_eq!((c.kind, c.reg_shift, c.io_width), (ConsoleKind::Pl011, 0, 1));
        assert_eq!(c.base, 0x10_7D00_1000);
        assert!(b.plic.is_none());
    }

    const VF2_VENDOR_UART: &[u8] = include_bytes!("../fixtures/vf2-vendor-uart.dtb");
    const K1_VENDOR_UART: &[u8] = include_bytes!("../fixtures/k1-vendor-uart.dtb");

    #[test]
    fn a_console_named_by_its_vendor_compatible_is_the_same_uart() {
        assert_eq!(probe(VF2_VENDOR_UART).console, probe(VF2).console);
        assert_eq!(probe(K1_VENDOR_UART).console, probe(K1).console);
    }

    #[test]
    fn no_tree_is_no_board() {
        // SAFETY: a null pointer is the "no firmware table" case.
        assert_eq!(unsafe { Dtb::new(core::ptr::null()) }.probe(), Err(BoardError::Absent));
        let junk = [0u8; 64];
        // SAFETY: 64 readable bytes, a header the parser refuses.
        assert_eq!(unsafe { Dtb::new(junk.as_ptr()) }.probe(), Err(BoardError::Malformed));
    }

    #[test]
    fn the_board_is_published_once() {
        assert_eq!(azos_board::board(), &Board::NONE);
        let first = probe(VF2);
        assert!(azos_board::publish(first).is_ok());
        assert_eq!(azos_board::board(), &first);
        assert!(azos_board::publish(probe(K1)).is_err());
        assert_eq!(azos_board::board(), &first);
    }
}
