// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// Platform constants: what each ISA's early boot needs before the firmware's
/// description is read, and QEMU's machines' fixed devices.
///
/// The boards' own facts are not here: the device tree gives them at boot
/// (`azos_board::Board`, the hardware bus), and what it does not give is a
/// Kconfig symbol of the board's defconfig (RISCV_DRAM_BASE, TIMER_FREQ, ...).

// ── QEMU virt (RISC-V) ───────────────────────────────────────────────────────
//
// Deliberately NOT `target_arch = "riscv64"` alone: this is also the `hw`
// module every HOST-side shim/test crate gets when it `#[path]`-pulls this
// file (see `crates/*-tests/shims/drivers`) — none of them set `vf2`/`k1`,
// and until this port none of them checked the host's own arch either,
// because the host toolchain here is `aarch64-apple-darwin`. Excluding it
// only on a REAL aarch64 bare-metal build (`target_os = "none"`, where the
// new aarch64 block below takes over) keeps every host build — including
// this Mac — getting these QEMU-virt constants exactly as before, and
// avoids two `pub mod hw` definitions colliding on the actual
// `aarch64-unknown-none` target.
#[cfg(not(any(
    all(target_arch = "aarch64", target_os = "none"),
    all(target_arch = "x86_64", target_os = "none"),
)))]
pub mod hw {
    /// The name the boot prints when the firmware gives none.
    pub const PLATFORM_NAME: &str = "QEMU virt";

    /// NS16550A UART0 base address.
    pub const UART_BASE:   usize = 0x1000_0000;
    /// Platform-Level Interrupt Controller base.
    pub const PLIC_BASE:   usize = 0x0C00_0000;
    /// QEMU `virt`'s own UART node compatible string (`hw/riscv/virt.c` wires
    /// a `ns16550a`). Named so a DTB-provenance check (`dtb_provenance`
    /// module) has something to print beside the address — QEMU's device
    /// tree is synthetic but still worth cross-checking at boot.
    pub const UART_COMPATIBLE: &str = "ns16550a";
    pub const PLIC_COMPATIBLE: &str = "sifive,plic-1.0.0";
    /// `mtime` timer frequency reported by the hardware (Hz).
    pub const TIMER_FREQ:  u64   = azos_limits::TIMER_FREQ as u64;   // Kconfig TIMER_FREQ (V2.6): 10 MHz default under BOARD_QEMU
    /// Maximum usable CPU cores.
    pub const NUM_CPUS:    usize = azos_limits::NR_CPUS;
    /// Physical RAM base (below OpenSBI): Kconfig RISCV_DRAM_BASE, the
    /// address the image is linked for.
    pub const RAM_BASE:    usize = azos_limits::RISCV_DRAM_BASE;
    /// Kernel load address (above OpenSBI 2 MiB reservation).
    pub const KERNEL_LOAD: usize = RAM_BASE + 0x20_0000;
    /// PLIC source of virtio-mmio slot 0 (`hw/riscv/virt.c` `VIRTIO_IRQ`);
    /// slot `n` is source `VIRTIO_IRQ_BASE + n`. Read by the kernel's
    /// `boot_hooks::virtio_mmio_line` (Kconfig `NET_RX_IRQ`) and
    /// `boot::blk_irq` (the virtio-blk line).
    pub const VIRTIO_IRQ_BASE: u32 = 1;

    // GPIO/PWM/I2C are simulated in QEMU; no MMIO addresses needed.

    /// QEMU `fw_cfg` MMIO-DMA interface, RISC-V `virt` machine. Confirmed
    /// against QEMU mainline `hw/riscv/virt.c`'s `virt_memmap[VIRT_FW_CFG]`
    /// (`{ 0x10100000, 0x18 }`) — QEMU's own emulated device, not JH7110
    /// hardware; used only by the `crates/drivers/display` `ramfb` module (behind
    /// `--features qemu` there) to test the general "can this kernel drive
    /// *a* framebuffer" question in QEMU, entirely separate from the real
    /// DC8200/HDMI TX driver, which QEMU cannot simulate at all.
    pub const FW_CFG_BASE: usize = 0x1010_0000;

    /// QEMU `virt`'s `sifive_test` finisher (`virt_memmap[VIRT_TEST]`,
    /// `{ 0x100000, 0x1000 }`): a 32-bit write of `0x3333 | code << 16`
    /// makes QEMU exit with status `code`. Only the in-kernel test runner
    /// (Kconfig KTEST) writes it, to fail the run; OpenSBI's own reset path
    /// writes 16 bits, so its failure reason reaches the host as status 0.
    pub const TEST_FINISHER_BASE: usize = 0x0010_0000;

    // vDSO placement: `VDSO_USER_BASE`
    // (`crates/core/abi/src/vdso.rs`) must not share a 2 MiB (VPN[1]) slot with
    // any POINT device this board's kernel identity-maps, and must sit
    // entirely below RAM (a size this crate cannot see at compile time —
    // see `vdso_is_below_ram`'s doc). Checked against every constant and
    // every literal size `kernel/src/main.rs` actually calls
    // `map_mmio_region` with for this board — CLINT and the QEMU
    // virtio-mmio window are literals there (`0x0200_0000`/`0x1000_1000`,
    // not named constants), mirrored here rather than promoted, to avoid
    // touching that file's RISC-V codegen for an unrelated fix.
    const _: () = {
        use azos_abi::vdso::{vdso_is_below_ram, vdso_shares_a_2mib_slot_with as collides};
        const CLINT_BASE: usize = 0x0200_0000; // kernel/src/main.rs literal
        const CLINT_SIZE: usize = 0x1_0000;
        const VIRTIO_MMIO_BASE: usize = 0x1000_1000; // kernel/src/main.rs literal
        const VIRTIO_MMIO_SIZE: usize = 0x8000;
        // RAM at 0 (the K1) is the one layout no `VDSO_USER_BASE` fits below:
        // the identity map's megapages own the whole VPN[2] = 0 slot
        // (`crates/core/sched/src/process.rs`'s `USER_STACK_TOP` note).
        assert!(RAM_BASE == 0 || vdso_is_below_ram(RAM_BASE), "vDSO is not below riscv64 RAM");
        assert!(!collides(UART_BASE, 0x1000), "vDSO shares QEMU riscv64 UART's 2 MiB slot");
        assert!(!collides(PLIC_BASE, 0x40_0000), "vDSO shares QEMU riscv64 PLIC's 2 MiB slot");
        assert!(!collides(FW_CFG_BASE, 0x1000), "vDSO shares QEMU riscv64 fw_cfg's 2 MiB slot");
        assert!(!collides(CLINT_BASE, CLINT_SIZE), "vDSO shares QEMU riscv64 CLINT's 2 MiB slot");
        assert!(!collides(VIRTIO_MMIO_BASE, VIRTIO_MMIO_SIZE), "vDSO shares QEMU riscv64 virtio-mmio's 2 MiB slot");
    };
}

// ── QEMU virt (aarch64) ──────────────────────────────────────────────────────
//
// `target_os = "none"` in addition to the arch check, matching the guard
// `arch/facade`'s facade uses: the host toolchain is `aarch64-apple-darwin`,
// so `target_arch = "aarch64"` alone is also true for `cargo test`/`cargo
// build` run directly on this Mac, not just for the bare-metal target. Every
// host-side crate that reaches a driver crate goes through a `#[path]`
// shim of its own drivers module (see `crates/*-tests/shims/drivers`) rather
// than this one, so this block never needs to build for the host — but
// without the `target_os` guard it would try to, and its MMIO reads would be
// real ARM system-register asm compiled for the wrong purpose.
// arch-only: one platform table per ISA; the QEMU-virt riscv64 `hw` above
// is the default, x86_64's skeleton table is below.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub mod hw {
    pub const PLATFORM_NAME: &str = "QEMU virt (aarch64)";

    /// PL011 UART0 base — QEMU `virt` machine (`hw/arm/virt.c`'s
    /// `VIRT_UART0` MemMapEntry). See `crates/drivers/console/src/uart.rs`'s `pl011` module
    /// for the register layout.
    pub const UART_BASE:   usize = 0x0900_0000;
    pub const UART_COMPATIBLE: &str = "arm,pl011";
    // UART IRQ number lives in `azos_console::uart::UART_IRQ`, not here — matching
    // the convention the RISC-V blocks above already use (10/32 are defined
    // in `uart.rs`, per-feature, not in `platform::hw`).
    /// ARMv8 generic-timer counter frequency (`CNTFRQ_EL0`), as QEMU's
    /// `target/arm/cpu.c` sets it on CPU reset for a current (>= 9.0)
    /// machine type: `GTIMER_DEFAULT_HZ` = 1 GHz, architecturally mandated
    /// for ARMv8.6+ and QEMU's unconditional default otherwise unless the
    /// old `GTIMER_BACKCOMPAT_HZ` (62.5 MHz) compat property is set for a
    /// pre-9.0 versioned machine type — which the gate's `-M virt` (no
    /// version pin) is not. Confirmed against a fetch of QEMU
    /// `target/arm/cpu.c` (`master`). Still a **compile-time
    /// constant standing in for a runtime register** — see `WDT_CLK_HZ` on
    /// the K1 block above for the same honesty caveat: this is the value
    /// for the specific `-M virt -cpu cortex-a72` config, not a promise CNTFRQ_EL0
    /// cannot differ under a different CPU/machine-version combination.
    /// [`timer_freq_hw`] reads the live register so a boot path can assert
    /// the two agree, the same shape `kernel/src/main.rs` already uses to
    /// cross-check the RISC-V `TIMER_FREQ` constant against the DTB.
    pub const TIMER_FREQ:  u64   = azos_limits::TIMER_FREQ as u64;
    /// Maximum usable CPU cores. Matches the RISC-V QEMU value pending a
    /// real per-board discovery path on this ISA.
    pub const NUM_CPUS:    usize = 4;
    /// Physical RAM base — `hw/arm/virt.c`'s `VIRT_MEM` MemMapEntry.
    pub const RAM_BASE:    usize = 0x4000_0000;
    /// Kernel load address: `arch/aarch64/boot/linker-aarch64.ld` loads the image at
    /// this address, matching QEMU's `-kernel` mini-loader
    /// convention for `virt` (32 KiB reserved below it for the FDT/boot
    /// data QEMU places there before jumping in).
    pub const KERNEL_LOAD: usize = 0x4008_0000;

    /// Read the generic timer's counter frequency straight from
    /// `CNTFRQ_EL0`, instead of trusting [`TIMER_FREQ`]'s compile-time
    /// value — the RISC-V-side analogue of `kernel/src/main.rs`'s DTB vs
    /// `platform::hw::TIMER_FREQ` mismatch check, offered here so an
    /// aarch64 boot path can run the same cross-check.
    pub fn timer_freq_hw() -> u64 {
        azos_arch::cpu::timer_freq_hw()
    }

    // ── VirtIO-MMIO transport window ─────────────────────────────────────────
    //
    // Confirmed by decoding the device tree QEMU itself generates
    // (`qemu-system-aarch64 -M virt,gic-version=3 -cpu cortex-a72 -smp 2
    // -dumpdtb=... ` then `dtc -I dtb -O dts`, the exact `-M`/`-cpu`/`-smp`
    // the aarch64 gate rows boot with — not a default `-M virt` invocation, which picks GICv2 and would be the
    // wrong config to read this from). The DTB lists 32
    // `virtio_mmio@a000000`..`virtio_mmio@a003e00` nodes, `reg` stepping by
    // `0x200`, each with its own `interrupts = <0 N 1>` (SPI N, N = 16..47,
    // one more than the previous node every time).
    /// First VirtIO-MMIO transport slot (`hw/arm/virt.c`'s `VIRT_MMIO`
    /// MemMapEntry). Mirrors `VIRTIO_MMIO_BASE` in `azos_drv_virtio::virtio` for the
    /// RISC-V `virt` board (0x1000_1000) — a different base, same "32 fixed
    /// MMIO slots, probe each for a device" transport `azos_drv_virtio::virtio::mod`
    /// already implements ISA-generically.
    pub const VIRTIO_MMIO_BASE:  usize = 0x0A00_0000;
    /// Bytes between one slot's `reg` and the next.
    pub const VIRTIO_MMIO_STRIDE: usize = 0x200;
    /// Number of slots QEMU wires up.
    pub const VIRTIO_MMIO_COUNT: usize = 32;
    /// GIC INTID of slot 0 (SPI 16 → INTID 32 + 16). Slot `n`'s INTID is
    /// `VIRTIO_IRQ_BASE + n` — same "SPI = 32 + n" convention `uart.rs`'s
    /// `UART_IRQ` already uses for this board (SPI 1 → INTID 33), edge
    /// triggered (`hw/arm/virt.c` `create_virtio_devices`). Read by the
    /// kernel's `boot_hooks::virtio_mmio_line` (Kconfig `NET_RX_IRQ`).
    pub const VIRTIO_IRQ_BASE: u32 = 48;

    // ── RTC (PL031) ───────────────────────────────────────────────────────────
    /// `hw/arm/virt.c`'s `VIRT_RTC` MemMapEntry — same DTB fetch as above
    /// (`pl031@9010000`). No driver reads this yet; recorded for whichever
    /// one lands first, same reasoning as `VIRTIO_IRQ_BASE`.
    pub const RTC_BASE: usize = 0x0901_0000;
    /// `pl031@9010000`'s `interrupts = <0 2 4>` → SPI 2 → INTID 34.
    pub const RTC_IRQ: u32 = 34;

    // ── GIC ───────────────────────────────────────────────────────────────────
    // Deliberately NOT re-declared here: `arch/aarch64/src/gic.rs`
    // already defines `GICD_BASE` (0x0800_0000) and `GICR_BASE`
    // (0x080A_0000) — that crate's own DTB-confirmed constants (same
    // `gic-version=3` fetch as this module's — its GICv3 `intc@8000000`
    // node: `reg = <0x8000000 0x10000  0x80a0000 0xf60000>`, distributor
    // then the whole redistributor region). Re-stating the same two
    // addresses here would be a second copy of a number this crate does not
    // own; a future `crates/drivers/irqchip` GIC/IRQ-dispatch consumer reaches them
    // via `azos_arch_aarch64::irq::gic::{GICD_BASE, GICR_BASE}`, not a new
    // `platform::hw` constant.

    // vDSO placement — see the QEMU riscv64 block's comment at the top of
    // this file for the mechanism. `RAM_BASE` (0x4000_0000) is exactly the
    // collision this task fixed: same VPN[2]=1 slot as VF2's, so the old
    // `VDSO_USER_BASE = 0x5000_0000` collided here too, not just on VF2.
    // GICD/GICR read through `azos_arch::irq::gic` (re-exported from
    // `azos_arch_aarch64` under the same `target_os = "none"` cfg this
    // whole module is gated on) rather than restated, per the comment above.
    const _: () = {
        use azos_abi::vdso::{vdso_is_below_ram, vdso_shares_a_2mib_slot_with as collides};
        // Mirrors `kernel/src/main.rs`'s `const MAX_HARTS: usize = 8` — the
        // literal `map_mmio_region(gic::GICR_BASE, gic::GICR_STRIDE *
        // MAX_HARTS)` call actually maps with. Not imported: the kernel
        // crate depends on this one, not the other way around, so there is
        // no reverse path to the real constant; margin here is ~63 MiB
        // (see the module doc), so even a stale copy cannot silently pass
        // a real collision.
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

/// x86_64 port SKELETON: the PC platform's constants, every value a
/// placeholder the port replaces (most come from ACPI at boot, not from
/// constants: the MADT, the MCFG, the HPET table). Before this block an
/// x86_64 build silently took the QEMU-virt RISC-V addresses above.
// arch-only: one platform table per ISA (see aarch64's above).
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod hw {
    pub const PLATFORM_NAME: &str = "PC / QEMU microvm (x86_64)";
    /// COM1 is an I/O PORT (0x3F8), not an MMIO address; the uart driver's
    /// x86 back end uses port I/O.
    pub const UART_BASE:   usize = 0x3F8;
    pub const UART_COMPATIBLE: &str = "ns16550a";
    pub const TIMER_FREQ:  u64   = azos_limits::TIMER_FREQ as u64;
    /// From the ACPI MADT at boot; this is only the static upper bound.
    pub const NUM_CPUS:    usize = azos_limits::NR_CPUS;
    /// RAM starts at 0 on a PC; the kernel loads at 1 MiB (linker-x86_64.ld).
    pub const RAM_BASE:    usize = 0;
    pub const KERNEL_LOAD: usize = 0x10_0000;
    /// The TSC rate (CPUID.15H, or calibrated against the HPET/PIT by
    /// `azos_arch::timer::calibrate`; 0 before it). `now_ticks` itself runs
    /// at TIMER_FREQ.
    pub fn timer_freq_hw() -> u64 {
        azos_arch::timer::tsc_hz()
    }
    // Device windows come from ACPI (MCFG ECAM, HPET, IOAPIC) and the PCI
    // bus, which the hardware bus enumerates (crates/drivers/hwbus).
    /// QEMU microvm's virtio-mmio window (Kconfig `X86_VIRTIO_MMIO_*`; the
    /// drivers probe each slot's magic). On a PC virtio is PCI instead.
    pub const VIRTIO_MMIO_BASE:  usize = azos_limits::X86_VIRTIO_MMIO_BASE;
    pub const VIRTIO_MMIO_STRIDE: usize = azos_limits::X86_VIRTIO_MMIO_STRIDE;
    pub const VIRTIO_MMIO_COUNT: usize = azos_limits::X86_VIRTIO_MMIO_MAX;
    /// microvm's GSI of transport 0 with its second IOAPIC (24); the line of
    /// each transport is the boot's discovery, not this constant
    /// (`azos_arch::firmware::platform::platform().virtio_gsi`).
    pub const VIRTIO_IRQ_BASE: u32 = 24;
    /// CMOS RTC at I/O ports 0x70/0x71, IRQ 8.
    pub const RTC_BASE: usize = 0x70;
    pub const RTC_IRQ: u32 = 8;
}
