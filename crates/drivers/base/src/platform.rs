// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// Constants early boot needs before firmware description is read, plus devices QEMU pins at fixed addresses.
///
/// Board facts stay out of this file. The device tree supplies them at boot
/// (`azos_board::Board`, the hardware bus). Anything the tree omits is a
/// Kconfig symbol from the board defconfig (RISCV_DRAM_BASE, TIMER_FREQ, ...).

// Not gated on `target_arch = "riscv64"` alone. Host shims `#[path]`-include
// this file (`tests/host/*-tests/shims/drivers`), and the host toolchain is
// `aarch64-apple-darwin`, so a bare `target_arch = "aarch64"` match would
// also fire under `cargo test` there. The table stays for every other target,
// including host builds. Bare-metal aarch64 and x86_64 (`target_os = "none"`)
// take the `pub mod hw` blocks below.
#[cfg(not(any(
    all(target_arch = "aarch64", target_os = "none"),
    all(target_arch = "x86_64", target_os = "none"),
)))]
pub mod hw {
    /// Name the boot prints when the firmware gives none.
    pub const PLATFORM_NAME: &str = "QEMU virt";

    /// NS16550A UART0.
    pub const UART_BASE:   usize = 0x1000_0000;
    /// Platform-level interrupt controller.
    pub const PLIC_BASE:   usize = 0x0C00_0000;
    /// UART compatible QEMU `virt` puts in the DTB (`hw/riscv/virt.c` wires `ns16550a`).
    pub const UART_COMPATIBLE: &str = "ns16550a";
    pub const PLIC_COMPATIBLE: &str = "sifive,plic-1.0.0";
    /// `mtime` frequency the hardware reports, in Hz.
    pub const TIMER_FREQ:  u64   = azos_limits::TIMER_FREQ as u64;   // Kconfig TIMER_FREQ: 10 MHz default under BOARD_QEMU
    /// Maximum usable CPU cores.
    pub const NUM_CPUS:    usize = azos_limits::NR_CPUS;
    /// Physical RAM base, below OpenSBI. Kconfig RISCV_DRAM_BASE, the address the image is linked at.
    pub const RAM_BASE:    usize = azos_limits::RISCV_DRAM_BASE;
    /// Kernel load address, past OpenSBI's 2 MiB reservation.
    pub const KERNEL_LOAD: usize = RAM_BASE + 0x20_0000;
    /// PLIC source of virtio-mmio slot 0 (`hw/riscv/virt.c` `VIRTIO_IRQ`). Slot `n` is `VIRTIO_IRQ_BASE + n`.
    /// `boot_hooks::virtio_mmio_line` (Kconfig `NET_RX_IRQ`) and `boot::blk_irq` read this.
    pub const VIRTIO_IRQ_BASE: u32 = 1;

    // GPIO, PWM, and I2C are simulated in QEMU, so they have no MMIO addresses here.

    /// QEMU `fw_cfg` MMIO-DMA on RISC-V `virt` (`hw/riscv/virt.c` `virt_memmap[VIRT_FW_CFG]`, `{ 0x10100000, 0x18 }`).
    /// QEMU's emulated device, not JH7110 silicon. Only `crates/drivers/display`'s `ramfb` uses it, behind `--features qemu`.
    /// The DC8200/HDMI TX driver is a different path. QEMU cannot model that part.
    pub const FW_CFG_BASE: usize = 0x1010_0000;

    /// QEMU `virt` `sifive_test` finisher (`virt_memmap[VIRT_TEST]`, `{ 0x100000, 0x1000 }`).
    /// A 32-bit write of `0x3333 | code << 16` makes QEMU exit with status `code`.
    /// The in-kernel test runner (Kconfig KTEST) writes that form to fail the run.
    /// OpenSBI's reset path writes 16 bits, so the status that reaches the host is 0.
    pub const TEST_FINISHER_BASE: usize = 0x0010_0000;

    // `VDSO_USER_BASE` (`crates/core/abi/src/vdso.rs`) must not share a 2 MiB
    // (VPN[1]) slot with a point device this board's kernel identity-maps, and
    // it must sit entirely below RAM. RAM size is not visible here
    // (`vdso_is_below_ram`). The asserts cover every constant in this module
    // and every literal length in `kernel/src/entry/riscv64/board_map.rs`.
    // CLINT (`0x0200_0000`) and the virtio-mmio window (`0x1000_1000`) are
    // literals there. Copied, not imported: the kernel depends on this crate.
    const _: () = {
        use azos_abi::vdso::{vdso_is_below_ram, vdso_shares_a_2mib_slot_with as collides};
        const CLINT_BASE: usize = 0x0200_0000; // kernel/src/entry/riscv64/board_map.rs literal
        const CLINT_SIZE: usize = 0x1_0000;
        const VIRTIO_MMIO_BASE: usize = 0x1000_1000; // kernel/src/entry/riscv64/board_map.rs literal
        const VIRTIO_MMIO_SIZE: usize = 0x8000;
        // RAM at 0 (the K1) is the layout where no `VDSO_USER_BASE` fits below
        // RAM: identity-map megapages own the whole VPN[2] = 0 slot
        // (`crates/core/sched/src/process.rs`, `USER_STACK_TOP`).
        assert!(RAM_BASE == 0 || vdso_is_below_ram(RAM_BASE), "vDSO is not below riscv64 RAM");
        assert!(!collides(UART_BASE, 0x1000), "vDSO shares QEMU riscv64 UART's 2 MiB slot");
        assert!(!collides(PLIC_BASE, 0x40_0000), "vDSO shares QEMU riscv64 PLIC's 2 MiB slot");
        assert!(!collides(FW_CFG_BASE, 0x1000), "vDSO shares QEMU riscv64 fw_cfg's 2 MiB slot");
        assert!(!collides(CLINT_BASE, CLINT_SIZE), "vDSO shares QEMU riscv64 CLINT's 2 MiB slot");
        assert!(!collides(VIRTIO_MMIO_BASE, VIRTIO_MMIO_SIZE), "vDSO shares QEMU riscv64 virtio-mmio's 2 MiB slot");
    };
}

// `target_os = "none"` sits next to the arch check, same shape as `arch/facade`.
// The host toolchain is `aarch64-apple-darwin`, so `target_arch = "aarch64"`
// is also true for `cargo test` on that host. The host shims include this
// file, so without the OS guard the block would compile there, and
// `timer_freq_hw` is a real `CNTFRQ_EL0` read.
// arch-only: one platform table per ISA; the QEMU-virt riscv64 `hw` above
// is the default, x86_64's skeleton table is below.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub mod hw {
    pub const PLATFORM_NAME: &str = "QEMU virt (aarch64)";

    /// PL011 UART0 on QEMU `virt` (`hw/arm/virt.c` `VIRT_UART0`).
    /// Register layout is in `crates/drivers/console/src/uart_hw.rs`.
    pub const UART_BASE:   usize = 0x0900_0000;
    pub const UART_COMPATIBLE: &str = "arm,pl011";
    // The UART line is not a constant here. `azos_console::uart::console_irq` owns it
    // (riscv64 defaults to 10; on this board SPI 1 is INTID 33).
    /// Generic-timer frequency (`CNTFRQ_EL0`), in Hz.
    /// On reset QEMU writes `GTIMER_DEFAULT_HZ` (1 GHz) for a machine type >= 9.0 (`target/arm/cpu.c`).
    /// ARMv8.6+ requires that rate. QEMU uses it unless a pre-9.0 machine sets `GTIMER_BACKCOMPAT_HZ` (62.5 MHz).
    /// The gate boots `-M virt` with no version pin, so that back-compat rate stays off.
    /// Compile-time stand-in for the register, and only for `-M virt -cpu cortex-a72`.
    /// Another CPU or machine version can report a different `CNTFRQ_EL0`.
    /// [`timer_freq_hw`] reads the live register so boot can compare the two.
    /// RISC-V does the same check in `kernel/src/entry/riscv64/boot_hooks.rs` (`timer_probe` against the DTB).
    pub const TIMER_FREQ:  u64   = azos_limits::TIMER_FREQ as u64;
    /// Maximum usable CPU cores. Fixed at the RISC-V QEMU figure until this ISA reads the count from firmware.
    pub const NUM_CPUS:    usize = 4;
    /// Physical RAM base (`hw/arm/virt.c` `VIRT_MEM`).
    pub const RAM_BASE:    usize = 0x4000_0000;
    /// Kernel load address. `arch/aarch64/boot/linker-aarch64.ld` places the image here, 512 KiB above RAM.
    /// QEMU's `-kernel` loader for `virt` uses the gap below for its own setup before entry.
    pub const KERNEL_LOAD: usize = 0x4008_0000;

    /// Live `CNTFRQ_EL0`, so boot can compare it with [`TIMER_FREQ`].
    /// Same idea as `timer_probe` in `kernel/src/entry/riscv64/boot_hooks.rs`, which checks the DTB against `TIMER_FREQ`.
    pub fn timer_freq_hw() -> u64 {
        azos_arch::cpu::timer_freq_hw()
    }

    // Layout from the DTB QEMU emits for `-M virt,gic-version=3`. A plain
    // `-M virt` is GICv2, and that tree is the wrong one to copy. Thirty-two
    // `virtio_mmio` nodes from `0xa000000`, stride `0x200`, SPI 16 through 47
    // (`interrupts = <0 N 1>`).
    /// First VirtIO-MMIO slot (`hw/arm/virt.c` `VIRT_MMIO`).
    /// RISC-V `virt` uses `0x1000_1000` (`azos_drv_virtio::virtio`). Different base, same 32 slots, each probed for a device.
    pub const VIRTIO_MMIO_BASE:  usize = 0x0A00_0000;
    /// Bytes from one slot's `reg` to the next.
    pub const VIRTIO_MMIO_STRIDE: usize = 0x200;
    /// Slots QEMU wires up.
    pub const VIRTIO_MMIO_COUNT: usize = 32;
    /// GIC INTID of slot 0. SPI 16 is INTID 32 + 16. Slot `n` is `VIRTIO_IRQ_BASE + n`.
    /// The PL011 line uses the same encoding (`azos_console::uart::console_irq`, SPI 1 → INTID 33).
    /// Edge triggered (`hw/arm/virt.c` `create_virtio_devices`).
    /// `boot_hooks::virtio_mmio_line` reads this (Kconfig `NET_RX_IRQ`).
    pub const VIRTIO_IRQ_BASE: u32 = 48;

    /// PL031 (`hw/arm/virt.c` `VIRT_RTC`, `pl031@9010000`).
    /// The vDSO check below needs the address. The driver follows the `arm,pl031` node, not this constant.
    pub const RTC_BASE: usize = 0x0901_0000;
    /// PL031 interrupt `<0 2 4>`: SPI 2, INTID 34.
    pub const RTC_IRQ: u32 = 34;

    // Not copied here. `arch/aarch64/src/irq/gic.rs` owns `GICD_BASE`
    // (0x0800_0000) and `GICR_BASE` (0x080A_0000). GICv3 `intc@8000000`
    // `reg` is `<0x8000000 0x10000  0x80a0000 0xf60000>`: distributor, then
    // the redistributor region. A second copy would fork numbers this crate
    // does not own. Callers use `azos_arch::irq::gic`.

    // Same vDSO rule as the RISC-V block: no shared 2 MiB slot with an
    // identity-mapped device, and the base sits below RAM. `RAM_BASE`
    // (0x4000_0000) is VPN[2] = 1, the same slot VF2 uses, so a vDSO in
    // that window collides with the RAM identity map.
    // GICD and GICR come from `azos_arch::irq::gic` (re-exported from
    // `azos_arch_aarch64` under this module's `target_os = "none"` cfg).
    const _: () = {
        use azos_abi::vdso::{vdso_is_below_ram, vdso_shares_a_2mib_slot_with as collides};
        // Redistributor window the kernel maps: `gic::GICR_STRIDE * MAX_HARTS`
        // (`arch/aarch64/src/ext/board_map.rs`). The kernel depends on
        // this crate, so that name cannot be imported. `NR_CPUS` is the same cap.
        const MAX_HARTS_MIRROR: usize = azos_limits::NR_CPUS;
        assert!(vdso_is_below_ram(RAM_BASE), "vDSO is not below aarch64 QEMU virt RAM");
        assert!(!collides(UART_BASE, 0x1000), "vDSO shares aarch64 QEMU virt UART's 2 MiB slot");
        assert!(
            !collides(VIRTIO_MMIO_BASE, VIRTIO_MMIO_STRIDE * VIRTIO_MMIO_COUNT),
            "vDSO shares aarch64 QEMU virt VirtIO-MMIO's 2 MiB slot",
        );
        assert!(!collides(RTC_BASE, 0x1000), "vDSO shares aarch64 QEMU virt RTC's 2 MiB slot");
        assert!(
            !collides(azos_arch::irq::gic::GICD_BASE, 0x1_0000),
            "vDSO shares aarch64 QEMU virt GICD's 2 MiB slot",
        );
        assert!(
            !collides(azos_arch::irq::gic::GICR_BASE, azos_arch::irq::gic::GICR_STRIDE * MAX_HARTS_MIRROR),
            "vDSO shares aarch64 QEMU virt GICR's 2 MiB slot",
        );
    };
}

/// x86_64 skeleton. Several values are only stand-ins. Boot fills the rest from ACPI (MADT, MCFG, HPET).
/// Kept apart so an x86_64 build does not inherit the QEMU-virt RISC-V addresses above.
// arch-only: one platform table per ISA (see aarch64's above).
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod hw {
    pub const PLATFORM_NAME: &str = "PC / QEMU microvm (x86_64)";
    /// COM1 I/O port 0x3F8, not an MMIO address. The UART driver's x86 back end uses port I/O.
    pub const UART_BASE:   usize = 0x3F8;
    pub const UART_COMPATIBLE: &str = "ns16550a";
    pub const TIMER_FREQ:  u64   = azos_limits::TIMER_FREQ as u64;
    /// Static upper bound. The MADT supplies the real count at boot.
    pub const NUM_CPUS:    usize = azos_limits::NR_CPUS;
    /// RAM starts at 0 on a PC. The kernel loads at 1 MiB (`linker-x86_64.ld`).
    pub const RAM_BASE:    usize = 0;
    pub const KERNEL_LOAD: usize = 0x10_0000;
    /// TSC rate from CPUID.15H, or from `azos_arch::timer::calibrate` against the HPET or PIT. 0 until that runs.
    /// `now_ticks` stays on TIMER_FREQ.
    pub fn timer_freq_hw() -> u64 {
        azos_arch::timer::tsc_hz()
    }
    // ECAM, HPET, and the IOAPIC come from ACPI. PCI shows up through the hardware bus (`crates/drivers/hwbus`).
    /// QEMU microvm virtio-mmio window (Kconfig `X86_VIRTIO_MMIO_*`). Drivers probe each slot's magic. A PC uses PCI virtio instead.
    pub const VIRTIO_MMIO_BASE:  usize = azos_limits::X86_VIRTIO_MMIO_BASE;
    pub const VIRTIO_MMIO_STRIDE: usize = azos_limits::X86_VIRTIO_MMIO_STRIDE;
    pub const VIRTIO_MMIO_COUNT: usize = azos_limits::X86_VIRTIO_MMIO_MAX;
    /// GSI of microvm transport 0 on the second IOAPIC (24).
    /// Per-transport lines come from boot (`azos_arch::firmware::platform::platform().virtio_gsi`), not from this constant.
    pub const VIRTIO_IRQ_BASE: u32 = 24;
    /// CMOS RTC, I/O ports 0x70/0x71, IRQ 8.
    pub const RTC_BASE: usize = 0x70;
    pub const RTC_IRQ: u32 = 8;
}
