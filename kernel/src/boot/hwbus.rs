// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Boot binds drivers in stages so their dependencies are ready. The GPIO carrying
//! the e-stop and the watchdog bind before tasks start. The disk binds before
//! its volume can supply the signed topology. [`reconcile`] then applies the
//! installed rows to devices admitted under the built-in topology.
//!
//! Kernel-driven devices have pinned boot bindings so ring 3 cannot acquire
//! register windows already in use.

use azos_drv_bus::hwbus::{
    self, Access, Binding, Choice, Device, Event, Pattern, Policy, Records, Row, Rules, Sink, State,
    Verdict, NATIVE,
};
use core::fmt::Write as _;

use super::driver_records::{KernelEnv, RECORDS};
use crate::kprintln;

/// On VisionFive 2, pinctrl owns the clocks, reset and pin state of the shared GPIO node.
/// K1 has a separate GPIO node. Its unmodelled APBC resources stay under firmware control.
#[cfg(feature = "soc")]
const NO_RESOURCES: [&str; 1] = ["gpio"];

#[cfg(feature = "soc")]
pub(super) fn wants_resources(driver: &str) -> bool {
    !super::driver_records::pinned(driver) && !(cfg!(feature = "starfive") && NO_RESOURCES.contains(&driver))
}

/// Firmware can supply windows absent from the board's build-time checks.
/// Reject any that share the vDSO's 2 MiB slot.
// arch-only: the Raspberry Pi mailbox and PM block (aarch64) are the only callers that are neither a vf2 nor a K1.
#[cfg(any(
    feature = "starfive",
    feature = "spacemit",
    feature = "wdt-sbsa",
    feature = "i2c-dw",
    feature = "spi-pl022",
    feature = "spi-dw",
    feature = "gpio-pl061",
    all(feature = "soc-k1", feature = "thermal"),
    all(feature = "rpi-firmware", target_arch = "aarch64"),
    all(feature = "wdt-bcm2835-pm", target_arch = "aarch64"),
    feature = "gpio-power-key"
))]
pub(super) fn map_window(dev: &Device) -> Result<usize, hwbus::ProbeError> {
    map_reg(dev, dev.base, dev.size)
}

// arch-only: as `map_window`.
#[cfg(any(
    feature = "starfive",
    feature = "spacemit",
    feature = "wdt-sbsa",
    feature = "i2c-dw",
    feature = "spi-pl022",
    feature = "spi-dw",
    feature = "gpio-pl061",
    all(feature = "soc-k1", feature = "thermal"),
    all(feature = "rpi-firmware", target_arch = "aarch64"),
    all(feature = "wdt-bcm2835-pm", target_arch = "aarch64"),
    feature = "gpio-power-key"
))]
fn map_reg(dev: &Device, base: u64, size: u64) -> Result<usize, hwbus::ProbeError> {
    let (base, size) = (base as usize, size as usize);
    if base == 0 || size == 0 {
        return Err(hwbus::ProbeError::Failed);
    }
    if azos_abi::vdso::vdso_shares_a_2mib_slot_with(base, size) {
        azos_records::kwarn!("[HWBUS] {} window {:#x} (+{:#x}) shares the vDSO page's 2 MiB slot: not mapped",
            dev.name.as_str(), base, size);
        return Err(hwbus::ProbeError::Failed);
    }
    if !super::map_mmio_region(base, size) {
        return Err(hwbus::ProbeError::Failed);
    }
    Ok(base)
}

/// Fall back to the firmware tree when the bus filled up or refused the node's window.
#[cfg(any(feature = "starfive", feature = "spacemit"))]
pub(crate) fn dt_device(pattern: &str, nth: usize) -> Option<Device> {
    let p = Pattern::parse(pattern)?;
    let Pattern::Dt(want) = p else { return None };
    let held = hwbus::with(|b| {
        let all = b.iter().filter(|(_, s)| s.dev.kind == hwbus::BusKind::Dt && s.dev.compatible().any(|c| c == want)).count();
        (b.find(&p, nth).and_then(|h| b.get(h)).map(|s| s.dev), all)
    });
    if let (Some(dev), _) = held {
        return Some(dev);
    }
    let dtb = FW_DTB.load(core::sync::atomic::Ordering::Relaxed);
    if dtb == 0 {
        return None;
    }
    let (mut seen, mut found) = (0usize, None);
    // SAFETY: the firmware's tree `enumerate_firmware` walked; every read is
    // bounded by its header.
    unsafe {
        azos_dtb::dtb_devices(azos_mm::addr::phys_to_virt(dtb) as *const u8, &mut |d: &azos_dtb::DtDevice<'_>| {
            if found.is_none() && d.compatible.split(|&b| b == 0).any(|c| c == want.as_bytes()) {
                if seen == nth {
                    let name = core::str::from_utf8(d.name).unwrap_or("?");
                    found = Some(Device::dt(name, d.compatible, d.base, d.size, d.irq).with_reg2(d.reg2).with_dt_node(d.dt_node));
                }
                seen += 1;
            }
        });
    }
    if found.is_some() {
        azos_records::kwarn!("[HWBUS] {} #{} is not on the bus ({} held): taken from the tree", want, nth, held.1);
    }
    found
}

/// The firmware's tree (a physical address; 0: none), for [`dt_device`].
#[cfg(any(feature = "starfive", feature = "spacemit", feature = "gpio-power-key"))]
static FW_DTB: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// `f` on the firmware's tree. `None` when there is none or it cannot be read.
#[cfg(feature = "gpio-power-key")]
pub(crate) fn with_fw_tree<T>(f: impl FnOnce(&azos_soc::Fdt<'_>) -> T) -> Option<T> {
    super::dt_tree::with_tree(FW_DTB.load(core::sync::atomic::Ordering::Relaxed), f)
}

/// The UART the companion's bridge is wired to (Kconfig `UART_BRIDGE_BASE`:
/// the tree does not say which UART that is), if the tree has an enabled
/// UART there: its window mapped, handed to the bridge driver.
#[cfg(feature = "starfive")]
pub(crate) fn attach_uart_bridge() {
    let want = azos_limits::UART_BRIDGE_BASE as u64;
    if want == 0 {
        return;
    }
    let mut n = 0;
    while let Some(dev) = dt_device("dt:snps,dw-apb-uart", n) {
        if dev.base == want {
            if let Ok(base) = map_window(&dev) {
                azos_drv_bus::uart_bridge::bridge_attach(base);
            }
            return;
        }
        n += 1;
    }
    azos_records::kwarn!("[BRIDGE] no DesignWare UART at {:#x} (Kconfig UART_BRIDGE_BASE) in the device tree", want);
}

/// The K1's SD hosts (`spacemit,k1-sdhci`): the first node of the tree is the
/// eMMC slot, the second the microSD one, each window mapped, its first
/// interrupt the line its completions arrive on.
#[cfg(feature = "spacemit")]
pub(crate) fn attach_k1_sdhci() {
    use azos_drv_block::mmc::{mmc_bind_slot, MmcSlot};
    for (n, slot) in [MmcSlot::Emmc, MmcSlot::Sd].into_iter().enumerate() {
        let Some(dev) = dt_device("dt:spacemit,k1-sdhci", n) else { return };
        if let Ok(base) = map_window(&dev) {
            mmc_bind_slot(slot, base, if dev.irq != 0 { dev.irq } else { u32::MAX });
        }
    }
}

/// The JH7110 display: the DC8200's node (`starfive,jh7110-dc8200`, its main
/// block the second `reg` entry) and the HDMI transmitter's
/// (`starfive,jh7110-inno-hdmi`), their windows mapped, to the driver.
#[cfg(feature = "hdmi")]
pub(crate) fn attach_display() {
    let (Some(dc), Some(tx)) = (dt_device("dt:starfive,jh7110-dc8200", 0), dt_device("dt:starfive,jh7110-inno-hdmi", 0)) else {
        azos_records::kwarn!("[DISPLAY] no DC8200 and HDMI transmitter nodes in the device tree: not driven");
        return;
    };
    let Some((main, main_size)) = dc.reg2 else { return };
    let (Ok(main), Ok(tx)) = (map_reg(&dc, main, main_size), map_window(&tx)) else { return };
    azos_display::display_init(main, tx);
}

/// The K1 I2C controllers by the window they were bound at, in the order they
/// attached (`i2c_attach` numbers them): what turns the master a device-tree
/// node names (`reg` of the controller) into the bus number the I2C driver
/// answers to. 0: not attached.
#[cfg(all(feature = "spacemit", feature = "soc"))]
static I2C_WINDOWS: [core::sync::atomic::AtomicUsize; azos_drv_bus::i2c::I2C_BUS_COUNT] =
    [const { core::sync::atomic::AtomicUsize::new(0) }; azos_drv_bus::i2c::I2C_BUS_COUNT];

/// The rate in Hz the tree states for the clock `sel` of node `n`, for a
/// provider the SoC frameworks do not model: the `assigned-clock-rates` cell
/// of the `assigned-clocks` entry that is the same clock, on the consumer's
/// node or on the provider's (the RP1's clock block assigns its own `clk_sys`),
/// else the `clock-frequency` of a `fixed-clock` provider. What the SoC bind
/// would have set had the provider modelled the clock.
#[cfg(all(any(feature = "starfive", feature = "i2c-dw", feature = "spi-pl022", feature = "spi-dw"), feature = "soc"))]
fn tree_clock_rate(fdt: &azos_soc::Fdt<'_>, n: azos_soc::NodeId, sel: azos_soc::consumer::Sel<'_>) -> Option<u64> {
    use azos_soc::consumer;
    let want = consumer::lookup(fdt, n, "clocks", "clock-names", "#clock-cells", sel).ok()?;
    let assigned = |at: azos_soc::NodeId| -> Option<u64> {
        let rates = fdt.prop(at, "assigned-clock-rates")?;
        (0..consumer::count(fdt, at, "assigned-clocks", "#clock-cells").ok()?).find_map(|i| {
            let e = consumer::slot(fdt, at, "assigned-clocks", "#clock-cells", i).ok()??;
            (e.provider == want.provider && e.spec == want.spec)
                .then(|| azos_soc::fdt::cell(rates, i))
                .flatten()
                .filter(|&hz| hz != 0)
                .map(u64::from)
        })
    };
    let fixed = || {
        fdt.is_compatible(want.provider, "fixed-clock")
            .then(|| fdt.prop(want.provider, "clock-frequency").and_then(|v| azos_soc::fdt::cell(v, 0)))
            .flatten()
            .filter(|&hz| hz != 0)
            .map(u64::from)
    };
    assigned(n).or_else(|| assigned(want.provider)).or_else(fixed)
}

/// What the tree says of a DesignWare I2C node's timing: its clock's rate
/// (the clock framework's when it models the clock, as the JH7110's
/// `JH7110_SYSCLK_I2Cn_APB` from its PLLs, `soc/src/jh7110/`; else
/// [`tree_clock_rate`]: the RP1's has no provider at all), `clock-frequency`
/// (the bus rate) and the I2C binding's fall and hold times. A rate of 0 (a
/// stopped divider or PLL) is no rate. A node outside the tree, or no SoC
/// frameworks: nothing but the defaults, and the controller's own counts are
/// kept (`i2c_dw::Counts::Kept`).
#[cfg(feature = "i2c-dw")]
fn dw_i2c_timing(dev: &Device) -> azos_drv_bus::i2c_dw::Timing {
    use azos_drv_bus::i2c_dw::Timing;
    #[cfg(feature = "soc")]
    if let Some(node) = dev.dt_node {
        let facts = super::soc::with(|fdt, soc, _| {
            use azos_drv_bus::i2c_dw::DEFAULT_BUS_HZ;
            use azos_soc::consumer::Sel;
            let n = azos_soc::NodeId(node);
            let cell = |name: &str| fdt.prop(n, name).and_then(|v| azos_soc::fdt::cell(v, 0));
            let live = soc.clocks.get(fdt, n, Sel::Index(0)).ok().and_then(|c| soc.clocks.rate(c).ok()).filter(|&hz| hz != 0);
            Timing {
                ic_clk_hz: live.or_else(|| tree_clock_rate(fdt, n, Sel::Index(0))),
                bus_hz: cell("clock-frequency").unwrap_or(DEFAULT_BUS_HZ),
                scl_fall_ns: cell("i2c-scl-falling-time-ns"),
                sda_fall_ns: cell("i2c-sda-falling-time-ns"),
                sda_hold_ns: cell("i2c-sda-hold-time-ns"),
            }
        });
        if let Some(t) = facts {
            return t;
        }
    }
    let _ = dev;
    Timing::with_clock(None)
}

/// An I2C controller node of the tree, its window mapped at `base`: a
/// DesignWare one with its node's timing facts (`dw_i2c_timing`), a K1 one
/// recorded by window for the PMIC's bus (`I2C_WINDOWS`).
#[cfg(any(feature = "i2c-dw", feature = "spacemit"))]
pub(super) fn attach_i2c_node(dev: &Device, base: usize) -> Result<(), hwbus::ProbeError> {
    #[cfg(feature = "i2c-dw")]
    let cfg = dw_i2c_timing(dev);
    #[cfg(feature = "spacemit")]
    let cfg = azos_drv_bus::i2c::BusConfig;
    let _bus = attach_i2c(dev.name.as_str(), dev.base, base, &cfg)?;
    #[cfg(all(feature = "spacemit", feature = "soc"))]
    if let Some(w) = I2C_WINDOWS.get(_bus as usize) {
        w.store(dev.base as usize, core::sync::atomic::Ordering::Release);
    }
    Ok(())
}

/// An I2C controller, its window mapped at `base`, to the driver with what
/// the binding knows of it (`timing`; the K1 takes nothing), and the boot
/// line that says which bus it became.
#[cfg(any(feature = "i2c-dw", feature = "spacemit"))]
fn attach_i2c(name: &str, phys: u64, base: usize, cfg: &azos_drv_bus::i2c::BusConfig) -> Result<u8, hwbus::ProbeError> {
    use azos_drv_bus::i2c::AttachError;
    match azos_drv_bus::i2c::i2c_attach(base, cfg) {
        Ok((bus, found)) => {
            #[cfg(feature = "i2c-dw")]
            {
                use azos_drv_bus::i2c_dw::{Counts, Mode};
                let khz = match found.mode { Mode::Standard => 100, Mode::Fast => 400, Mode::FastPlus => 1000 };
                let fifo = if found.depth_from_ip { "" } else { " (Kconfig: the IP reports none)" };
                match (found.counts, cfg.ic_clk_hz) {
                    (Counts::Computed, Some(hz)) => kprintln!(
                        "[I2C] bus {} on {} ({:#x}): DesignWare {:#x}, {} kHz, ic_clk {} kHz, SCL counts {}/{}, RX FIFO {}{}",
                        bus, name, phys, found.version, khz, hz / 1000, found.hcnt, found.lcnt, found.rx_depth, fifo),
                    _ => kprintln!(
                        "[I2C] bus {} on {} ({:#x}): DesignWare {:#x}, {} kHz, ic_clk unknown: SCL counts {}/{} kept, RX FIFO {}{}",
                        bus, name, phys, found.version, khz, found.hcnt, found.lcnt, found.rx_depth, fifo),
                }
            }
            #[cfg(feature = "spacemit")]
            {
                let () = found;
                kprintln!("[I2C] bus {} on {} ({:#x})", bus, name, phys);
            }
            Ok(bus)
        }
        Err(AttachError::Taken) => Err(hwbus::ProbeError::Busy),
        Err(AttachError::Refused(e)) => {
            azos_records::kerr!("[I2C] {} ({:#x}) not driven: {:?}", name, phys, e);
            Err(hwbus::ProbeError::Failed)
        }
    }
}

/// Whether the device-tree node `node` is the controller the hardware bus
/// bound the `gpio` driver to: the only GPIO controller whose pin numbers
/// `azos_drv_gpio::gpio` speaks.
#[cfg(any(feature = "can-mcp2515", feature = "spi-pl022", feature = "spi-dw"))]
pub(crate) fn board_gpio_bound(node: u32) -> bool {
    hwbus::with(|b| {
        b.iter().any(|(_, s)| s.dev.dt_node == Some(node) && matches!(&s.binding, Binding::Native(n) if n.as_str() == "gpio"))
    })
}

/// What a SPI master node says beyond its window: its input clock (`clock`,
/// the frameworks' rate when they model it, else [`tree_clock_rate`]), the
/// identity a PL022 node overrides, `num-cs`, `reg-io-width`, and its
/// `cs-gpios` with each entry's controller node.
#[cfg(all(any(feature = "spi-pl022", feature = "spi-dw"), feature = "soc"))]
struct SpiFacts {
    clk_hz: u32,
    #[cfg(feature = "spi-pl022")]
    periph_id: Option<u32>,
    #[cfg(feature = "spi-dw")]
    num_cs: Option<u32>,
    #[cfg(feature = "spi-dw")]
    io_width: u32,
    cs: [Option<CsFact>; azos_drv_bus::spi_ctl::MAX_CS],
    cs_parses: bool,
}

/// One `cs-gpios` index: no GPIO, or a GPIO and its controller's node when
/// that node is a `gpio-controller`.
#[cfg(all(any(feature = "spi-pl022", feature = "spi-dw"), feature = "soc"))]
#[derive(Clone, Copy)]
enum CsFact {
    Native,
    Gpio(Option<u32>, azos_drv_bus::spi_ctl::CsGpioSpec),
}

#[cfg(all(any(feature = "spi-pl022", feature = "spi-dw"), feature = "soc"))]
fn spi_facts(dev: &Device, clock: azos_soc::consumer::Sel<'_>) -> Option<SpiFacts> {
    use azos_drv_bus::spi_ctl::{decode_cs_gpios, MAX_CS};
    let node = dev.dt_node?;
    super::soc::with(|fdt, soc, _| {
        let n = azos_soc::NodeId(node);
        let live = soc.clocks.get(fdt, n, clock).ok().and_then(|c| soc.clocks.rate(c).ok()).filter(|&hz| hz != 0);
        let clk_hz = live.or_else(|| tree_clock_rate(fdt, n, clock)).map_or(0, |hz| u32::try_from(hz).unwrap_or(0));
        let mut cs = [None; MAX_CS];
        let decoded = fdt.prop(n, "cs-gpios").map(|v| {
            decode_cs_gpios(v, |ph| fdt.by_phandle(ph).and_then(|p| fdt.u32_prop(p, "#gpio-cells")).map(|c| c as usize))
        });
        let cs_parses = !matches!(decoded, Some(None));
        if let Some(Some((specs, count))) = decoded {
            for (slot, spec) in cs.iter_mut().zip(specs.iter()).take(count) {
                *slot = Some(match spec {
                    None => CsFact::Native,
                    Some(sp) => CsFact::Gpio(
                        fdt.by_phandle(sp.parent).filter(|&p| fdt.has_prop(p, "gpio-controller")).map(|p| p.0),
                        *sp,
                    ),
                });
            }
        }
        SpiFacts {
            clk_hz,
            #[cfg(feature = "spi-pl022")]
            periph_id: fdt.u32_prop(n, "arm,primecell-periphid"),
            #[cfg(feature = "spi-dw")]
            num_cs: fdt.u32_prop(n, "num-cs"),
            #[cfg(feature = "spi-dw")]
            io_width: fdt.u32_prop(n, "reg-io-width").unwrap_or(4),
            cs,
            cs_parses,
        }
    })
}

#[cfg(any(feature = "spi-pl022", feature = "spi-dw"))]
fn spi_cs_drive(pin: u32, high: bool) -> bool {
    azos_drv_gpio::gpio::gpio_write(pin, u32::from(high)) >= 0
}

/// The `cs-gpios` of a node as the drivers take them: an entry on the
/// board's GPIO controller becomes its pin, set up as an output released
/// (high); an entry on another controller, or one whose pin cannot be
/// driven, makes that chip select unusable.
#[cfg(all(any(feature = "spi-pl022", feature = "spi-dw"), feature = "soc"))]
fn spi_cs_gpios(f: &SpiFacts) -> azos_drv_bus::spi_ctl::CsGpios {
    use azos_drv_bus::spi_ctl::{CsEntry, CsGpios};
    use azos_drv_gpio::gpio::{gpio_set_direction, gpio_specifier, GpioDir};
    let mut g = CsGpios { drive: Some(spi_cs_drive), ..CsGpios::default() };
    for (e, slot) in g.entries.iter_mut().zip(f.cs.iter()) {
        *e = slot.map(|fact| match fact {
            CsFact::Native => CsEntry::Native,
            CsFact::Gpio(parent, sp) => parent
                .filter(|&p| board_gpio_bound(p))
                .and_then(|_| gpio_specifier(&sp.cells[..sp.n]))
                .map(|(pin, _)| pin)
                .filter(|&pin| spi_cs_drive(pin, true) && gpio_set_direction(pin, GpioDir::Output) >= 0)
                .map_or(CsEntry::Unusable, CsEntry::Gpio),
        });
    }
    g
}

/// A SPI master node of the tree, its window mapped at `base`: a PL022 or a
/// DesignWare SSI, whichever its `compatible` names, attached as the next
/// bus with what the tree says of it, and the boot line that says which bus
/// it became. A node without its clock's rate, or whose `cs-gpios` does not
/// parse, is not driven.
#[cfg(any(feature = "spi-pl022", feature = "spi-dw"))]
pub(super) fn attach_spi_node(dev: &Device, base: usize) -> Result<(), hwbus::ProbeError> {
    use azos_drv_bus::spi::{self, AttachError};
    let name = dev.name.as_str();
    #[cfg(feature = "soc")]
    {
        use azos_soc::consumer::Sel;
        #[cfg(feature = "spi-pl022")]
        if dev.compatible().any(|c| azos_drv_bus::spi_pl022::COMPATIBLES.contains(&c)) {
            let Some(f) = spi_facts(dev, Sel::Name("sspclk")) else { return Err(hwbus::ProbeError::Failed) };
            if !f.cs_parses {
                azos_records::kerr!("[SPI] {} ({:#x}) not driven: its cs-gpios does not parse", name, dev.base);
                return Err(hwbus::ProbeError::Failed);
            }
            let cfg = azos_drv_bus::spi_pl022::Config { clk_hz: f.clk_hz, periph_id: f.periph_id, cs: spi_cs_gpios(&f) };
            return match spi::spi_attach_pl022(base, &cfg) {
                Ok(bus) => {
                    kprintln!("[SPI] bus {} on {} ({:#x}): PL022, sspclk {} kHz, unverified on silicon",
                        bus, name, dev.base, cfg.clk_hz / 1000);
                    Ok(())
                }
                Err(AttachError::Taken) => Err(hwbus::ProbeError::Busy),
                Err(e) => {
                    azos_records::kerr!("[SPI] {} ({:#x}) not driven: {:?}", name, dev.base, e);
                    Err(hwbus::ProbeError::Failed)
                }
            };
        }
        #[cfg(feature = "spi-dw")]
        if dev.compatible().any(|c| azos_drv_bus::spi_dw::COMPATIBLES.contains(&c)) {
            let Some(f) = spi_facts(dev, Sel::Index(0)) else { return Err(hwbus::ProbeError::Failed) };
            if !f.cs_parses {
                azos_records::kerr!("[SPI] {} ({:#x}) not driven: its cs-gpios does not parse", name, dev.base);
                return Err(hwbus::ProbeError::Failed);
            }
            let cfg = azos_drv_bus::spi_dw::Config {
                clk_hz: f.clk_hz, num_cs: f.num_cs, io_width: f.io_width, cs: spi_cs_gpios(&f),
            };
            return match spi::spi_attach_dw(base, &cfg) {
                Ok((bus, found)) => {
                    kprintln!("[SPI] bus {} on {} ({:#x}): DesignWare SSI {:#x}, ssi_clk {} kHz, FIFO {}, {} native cs, \
                               unverified on silicon", bus, name, dev.base, found.version, cfg.clk_hz / 1000,
                               found.fifo, found.native_cs);
                    Ok(())
                }
                Err(AttachError::Taken) => Err(hwbus::ProbeError::Busy),
                Err(e) => {
                    azos_records::kerr!("[SPI] {} ({:#x}) not driven: {:?}", name, dev.base, e);
                    Err(hwbus::ProbeError::Failed)
                }
            };
        }
    }
    let _ = base;
    azos_records::kerr!("[SPI] {} ({:#x}) not driven: no SoC frameworks to read its clock", name, dev.base);
    Err(hwbus::ProbeError::Failed)
}

/// A device-tree watchdog: the VF2's WDT-L or an SBSA Generic Watchdog,
/// whichever the node's `compatible` names (the id table bound only the ones
/// this image compiles).
#[cfg(any(feature = "starfive", feature = "wdt-sbsa", feature = "wdt-sp5100", feature = "wdt-i6300esb", feature = "wdt-itco"))]
pub(super) fn attach_wdt(dev: &Device) -> Result<(), hwbus::ProbeError> {
    #[cfg(feature = "starfive")]
    if dev.compatible().any(|c| c == "starfive,jh7110-wdt") {
        return azos_wdt::wdt_attach(map_window(dev)?).map_err(|_| hwbus::ProbeError::Busy);
    }
    #[cfg(feature = "wdt-sbsa")]
    if dev.compatible().any(|c| c == "arm,sbsa-gwdt") {
        use azos_wdt::wdt_sbsa::SBSA_FRAME_MIN_BYTES;
        let Some((rbase, rsize)) = dev.reg2 else {
            azos_records::kerr!("[WDT] {}: arm,sbsa-gwdt without a refresh frame (second reg)", dev.name.as_str());
            return Err(hwbus::ProbeError::Failed);
        };
        if dev.size < SBSA_FRAME_MIN_BYTES || rsize < SBSA_FRAME_MIN_BYTES {
            return Err(hwbus::ProbeError::Failed);
        }
        let (ctrl, refresh) = (map_window(dev)?, map_reg(dev, rbase, rsize)?);
        let v = azos_wdt::sbsa_attach(ctrl, refresh).map_err(|_| hwbus::ProbeError::Busy)?;
        kprintln!("[WDT] SBSA generic watchdog: control {:#x}, refresh {:#x}, architecture version {}",
                  dev.base, rbase, v);
        return Ok(());
    }
    let _ = dev;
    Err(hwbus::ProbeError::NoSuchDriver)
}

/// The AMD FCH watchdog behind the SMBus function `vendor:device` at
/// `revision` (the PCI bring-up's `wdt` probe): a layout this driver knows,
/// the PM window mapped and the watchdog's decode turned on, then its window
/// mapped and handed over (`azos_wdt::wdt_sp5100`).
#[cfg(feature = "wdt-sp5100")]
pub(crate) fn attach_sp5100(vendor: u16, device: u16, revision: u8) -> Result<(), hwbus::ProbeError> {
    use azos_wdt::wdt_sp5100 as t;
    if !t::is_efch_mmio(vendor, device, revision) {
        kprintln!("[WDT] FCH {:04x}:{:04x} rev {:#04x}: not the Zen layout, watchdog not driven",
                  vendor, device, revision);
        return Err(hwbus::ProbeError::NoSuchDriver);
    }
    let map = |phys: u64, len: u64| {
        if super::map_mmio_region(phys as usize, len as usize) { Ok(phys as usize) } else { Err(hwbus::ProbeError::Failed) }
    };
    let pm = map(t::PM_PHYS, t::PM_BYTES)?;
    if let Err(e) = azos_wdt::sp5100_decode(pm) {
        azos_records::kerr!("[WDT] FCH watchdog: {:?}", e);
        return Err(hwbus::ProbeError::Failed);
    }
    let wdt = map(t::WDT_PHYS, t::WDT_BYTES)?;
    match azos_wdt::sp5100_attach(pm, wdt) {
        Ok(fired) => {
            kprintln!("[WDT] AMD FCH watchdog at {:#x}{}", t::WDT_PHYS,
                      if fired { "; the last reset was the watchdog's" } else { "" });
            Ok(())
        }
        Err(t::Refused::Busy) => Err(hwbus::ProbeError::Busy),
        Err(e) => {
            azos_records::kerr!("[WDT] FCH watchdog: {:?}", e);
            Err(hwbus::ProbeError::Failed)
        }
    }
}

/// The Intel 6300ESB function: BAR 0 mapped, and its configuration-space page
/// (the enable bit is written there), handed to `azos_wdt::wdt_i6300esb`.
/// Without ECAM the page cannot be written at the width the device wants.
#[cfg(all(feature = "wdt-i6300esb", feature = "pci"))]
pub(crate) fn attach_i6300esb(
    dev: &Device,
    cfg: &mut super::pci::KernelConfigSpace,
    f: &azos_pci::FunctionInfo,
    window: &mut azos_pci::BarWindow,
) -> Result<(), hwbus::ProbeError> {
    use azos_wdt::wdt_i6300esb as t;
    let Some(page) = cfg.ecam_function(f.bdf) else {
        azos_records::kerr!("[WDT] 6300ESB {}: configuration space is not ECAM, watchdog not driven", f.bdf);
        return Err(hwbus::ProbeError::Failed);
    };
    let bars = azos_drv_virtio::virtio::pci::msix_selftest::map_bars(cfg, f, window).map_err(|e| {
        azos_records::kerr!("[WDT] 6300ESB {}: BAR 0 not mapped: {:?}", f.bdf, e);
        hwbus::ProbeError::Failed
    })?;
    let bar0 = bars[0];
    let sized = f.bars[..f.bar_count].iter().flatten().any(|b| b.index == 0 && b.size >= t::BAR0_BYTES);
    if bar0 == 0 || !sized {
        azos_records::kerr!("[WDT] 6300ESB {}: BAR 0 is not a memory BAR of {} bytes", f.bdf, t::BAR0_BYTES);
        return Err(hwbus::ProbeError::Failed);
    }
    match azos_wdt::i6300esb_attach(page, bar0) {
        Ok(fired) => {
            kprintln!("[WDT] Intel 6300ESB watchdog {} at {:#x}{}", dev.name.as_str(), bar0,
                      if fired { "; the last reset was the watchdog's" } else { "" });
            Ok(())
        }
        Err(t::Refused::Busy) => Err(hwbus::ProbeError::Busy),
        Err(e) => {
            azos_records::kerr!("[WDT] 6300ESB {}: {:?}", f.bdf, e);
            Err(hwbus::ProbeError::Failed)
        }
    }
}

/// The TCO block's registers over the I/O ports from this one on. Only an x86_64 kernel has the feature.
#[cfg(all(feature = "wdt-itco", feature = "pci"))]
struct TcoPorts(core::sync::atomic::AtomicU16);

#[cfg(all(feature = "wdt-itco", feature = "pci"))]
static TCO: TcoPorts = TcoPorts(core::sync::atomic::AtomicU16::new(0));

#[cfg(all(feature = "wdt-itco", feature = "pci"))]
impl azos_drvkit::Mmio for TcoPorts {
    fn load(&self, off: usize, w: azos_drvkit::Width) -> u64 {
        use azos_drvkit::Width;
        let port = (self.base() + off) as u16;
        match w {
            Width::W8 => azos_arch::cpu::inb(port) as u64,
            Width::W16 => azos_arch::cpu::inw(port) as u64,
            Width::W32 => azos_arch::cpu::inl(port) as u64,
            Width::W64 => u64::MAX,
        }
    }
    fn store(&self, off: usize, w: azos_drvkit::Width, v: u64) {
        use azos_drvkit::Width;
        let port = (self.base() + off) as u16;
        match w {
            Width::W8 => azos_arch::cpu::outb(port, v as u8),
            Width::W16 => azos_arch::cpu::outw(port, v as u16),
            Width::W32 => azos_arch::cpu::outl(port, v as u32),
            Width::W64 => {}
        }
    }
    fn base(&self) -> usize {
        self.0.load(core::sync::atomic::Ordering::Acquire) as usize
    }
}

/// The ICH9 LPC bridge's TCO block: the ACPI base and the root-complex base the firmware
/// programmed give the I/O ports and the GCS dword, which is mapped and handed to
/// `azos_wdt::wdt_itco`.
#[cfg(all(feature = "wdt-itco", feature = "pci"))]
pub(crate) fn attach_itco(
    dev: &Device,
    cfg: &super::pci::KernelConfigSpace,
    f: &azos_pci::FunctionInfo,
) -> Result<(), hwbus::ProbeError> {
    use azos_pci::ConfigSpace;
    use azos_wdt::wdt_itco as t;
    let pm = ConfigSpace::read32(cfg, f.bdf, t::CFG_PMBASE);
    let rcba = ConfigSpace::read32(cfg, f.bdf, t::CFG_RCBA);
    let (Some(port), Some(gcs)) = (t::pm_base(pm).and_then(t::tco_port), t::gcs_phys(rcba)) else {
        azos_records::kerr!("[WDT] iTCO {}: ACPI base {:#x} or root-complex base {:#x} not programmed, watchdog not driven",
                            f.bdf, pm, rcba);
        return Err(hwbus::ProbeError::Failed);
    };
    if !super::map_mmio_region((gcs & !0xfff) as usize, 0x1000) {
        return Err(hwbus::ProbeError::Failed);
    }
    use core::sync::atomic::Ordering;
    if TCO.0.compare_exchange(0, port, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return Err(hwbus::ProbeError::Busy);
    }
    match azos_wdt::itco_attach(&TCO, gcs as usize) {
        Ok(fired) => {
            kprintln!("[WDT] Intel iTCO watchdog {} at port {:#x}{}", dev.name.as_str(), port,
                      if fired { "; the last reset was the watchdog's" } else { "" });
            Ok(())
        }
        Err(t::Refused::Busy) => Err(hwbus::ProbeError::Busy),
        Err(e) => {
            azos_records::kerr!("[WDT] iTCO {}: {:?}", f.bdf, e);
            Err(hwbus::ProbeError::Failed)
        }
    }
}

/// The SD driver lacks the eMMC initialization sequence, so refuse non-removable nodes.
/// The card clock is divided from ciu. If the clock framework lacks a rate, use the
/// rate the firmware assigned at boot. An unknown rate must fail the bind.
#[cfg(feature = "starfive")]
pub(super) fn attach_dwmshc(dev: &Device) -> Result<(), hwbus::ProbeError> {
    use azos_drv_block::dwmshc;
    let Some(node) = dev.dt_node else { return Err(hwbus::ProbeError::NoSuchDriver) };
    #[cfg(feature = "soc")]
    let facts = super::soc::with(|fdt, soc, _| {
        let n = azos_soc::NodeId(node);
        let cell = |name: &str| fdt.prop(n, name).and_then(|v| azos_soc::fdt::cell(v, 0));
        let live = soc.clocks.get(fdt, n, azos_soc::consumer::Sel::Name("ciu")).ok().and_then(|c| soc.clocks.rate(c).ok());
        (fdt.prop(n, "non-removable").is_some(), cell("fifo-depth"), live.or_else(|| tree_clock_rate(fdt, n, azos_soc::consumer::Sel::Name("ciu"))))
    });
    #[cfg(not(feature = "soc"))]
    let _ = node;
    #[cfg(not(feature = "soc"))]
    let facts: Option<(bool, Option<u32>, Option<u64>)> = None;
    let Some((non_removable, fifo_depth, ciu_hz)) = facts else {
        azos_records::kerr!("[SDMMC] {}: no SoC frameworks or no tree: the node's facts are unknown", dev.name.as_str());
        return Err(hwbus::ProbeError::Failed);
    };
    if non_removable {
        kprintln!("[SDMMC] {}: non-removable (eMMC): not driven", dev.name.as_str());
        return Err(hwbus::ProbeError::NoSuchDriver);
    }
    let (Some(fifo_depth), Some(ciu_hz)) = (fifo_depth, ciu_hz.and_then(|hz| u32::try_from(hz).ok())) else {
        azos_records::kerr!("[SDMMC] {}: no fifo-depth or no ciu clock rate in the tree", dev.name.as_str());
        return Err(hwbus::ProbeError::Failed);
    };
    let base = map_window(dev)?;
    dwmshc::attach(dwmshc::Node { base, line: dev.irq, ciu_hz, fifo_depth }).map_err(|e| match e {
        dwmshc::AttachError::Busy => hwbus::ProbeError::Busy,
        dwmshc::AttachError::Invalid => hwbus::ProbeError::Failed,
    })
}

/// The GPIO controller: its window and interrupt line to the driver, then
/// what the tree says about its input pins (`describe_gpio_keys`).
#[cfg(any(feature = "starfive", feature = "spacemit"))]
pub(super) fn attach_gpio(dev: &Device) -> Result<(), hwbus::ProbeError> {
    #[cfg(all(feature = "starfive", feature = "spacemit"))]
    let attach = if dev.compatible().any(|c| c == "spacemit,k1-gpio") {
        azos_drv_gpio::gpio::spacemit_k1::gpio_attach
    } else {
        azos_drv_gpio::gpio::jh7110::gpio_attach
    };
    #[cfg(not(all(feature = "starfive", feature = "spacemit")))]
    let attach = azos_drv_gpio::gpio::gpio_attach;
    attach(map_window(dev)?, dev.irq).map_err(|_| hwbus::ProbeError::Busy)?;
    #[cfg(feature = "fan")]
    super::fan::note_gpio(dev.base);
    #[cfg(feature = "soc")]
    if let Some(node) = dev.dt_node {
        describe_gpio_keys(node);
    }
    Ok(())
}

/// Every `gpio-keys` child (the Linux binding: `gpios`, `debounce-interval`)
/// whose `gpios` names the controller at `node`, recorded with the driver
/// (`gpio_describe_key`): the kill switch takes its line's polarity and
/// debounce window from there. The specifier's length is the controller's
/// `#gpio-cells` and the driver decodes it (`gpio_specifier`), so no board's
/// layout is assumed here. Without the SoC frameworks there is no tree to
/// read, and no pin is described.
#[cfg(all(feature = "soc", any(feature = "starfive", feature = "spacemit")))]
fn describe_gpio_keys(node: u32) {
    use azos_drv_gpio::gpio::{self, KeyLine};
    let mut described = 0u32;
    super::soc::with(|fdt, _, _| {
        azos_soc::keys::gpio_keys(fdt, azos_soc::NodeId(node), &mut |child, cells| {
            let Some((pin, flags)) = gpio::gpio_specifier(cells) else { return };
            let key = KeyLine {
                active_low: flags & gpio::GPIO_ACTIVE_LOW != 0,
                debounce_ms: fdt.u32_prop(child, "debounce-interval").unwrap_or(gpio::GPIO_KEYS_DEBOUNCE_MS_DEFAULT),
            };
            if gpio::gpio_describe_key(pin, key) {
                described += 1;
            }
        });
    });
    if described > 0 {
        kprintln!("[GPIO] {} input line(s) described by the tree (gpio-keys)", described);
    }
}

#[cfg(all(feature = "spacemit", feature = "soc"))]
fn i2c_bus_at(base: u64) -> Option<u8> {
    if base == 0 {
        return None;
    }
    I2C_WINDOWS.iter().position(|w| w.load(core::sync::atomic::Ordering::Acquire) as u64 == base).map(|i| i as u8)
}

/// The K1's PMIC bus for the SoC frameworks: the P1's registers are one byte
/// at one byte, reached through the I2C driver's synchronous transfer. It
/// steps its own transaction and sleeps between steps where the context may,
/// so the caller must hold no spin lock across it (`boot::thermal` drives the
/// rail with none; the frameworks' build calls it only to ask `present`). The
/// controller is named by its window, as the device tree names it.
///
/// The driver answers failure as -1 for a NACK and for a timeout alike, so
/// both are a refused call (`azos_soc::Error::Hardware` in the provider); a
/// controller that is not attached has no device (`Unsupported`, and
/// `present` says so before a rail is tried).
#[cfg(all(feature = "spacemit", feature = "soc"))]
pub(crate) struct PmicI2c(Option<azos_devif::i2c::I2cDirect<azos_drv_bus::i2c_port::I2cPort>>);

#[cfg(all(feature = "spacemit", feature = "soc"))]
impl PmicI2c {
    pub(crate) const fn new() -> Self {
        PmicI2c(None)
    }
}

#[cfg(all(feature = "spacemit", feature = "soc"))]
impl azos_soc::I2cMasters for PmicI2c {
    fn present(&self, ctrl: u64) -> bool {
        i2c_bus_at(ctrl).is_some()
    }
    fn device(&mut self, ctrl: u64, addr: u8) -> Option<&mut dyn azos_devif::I2cCall> {
        let bus = i2c_bus_at(ctrl)?;
        let dev = self.0.insert(azos_devif::i2c::I2cDirect(azos_drv_bus::i2c_port::I2cPort::new(bus, addr)));
        Some(dev)
    }
}

/// The input clock of an Intel LPSS I2C function, by the driver name its PCI
/// id carries in `hwbus.ids` (the Linux `intel-lpss-pci.c` platform info the
/// id names): Sunrise Point's 120 MHz, Cannon Lake's (and Comet Lake's)
/// 216 MHz.
#[cfg(all(feature = "i2c-dw", feature = "pci"))]
fn lpss_ic_clk_hz(driver: &str) -> Option<u64> {
    match driver {
        "i2c-lpss-spt" => Some(120_000_000),
        "i2c-lpss-cnl" => Some(216_000_000),
        _ => None,
    }
}

/// An Intel LPSS I2C function: its BAR 0 mapped (`map_bars`, as the other PCI
/// drivers), the LPSS private registers checked to name an I2C and the
/// function released from reset (`i2c_dw::lpss_release`), then the DesignWare
/// controller at the BAR's start attached as the next bus, at the clock the
/// id names and the I2C binding's defaults (100 kHz): an ACPI companion's
/// timing (`SSCN`/`FMCN`) and its devices' rates need the DSDT, which the
/// kernel does not read. Polled by the `i2c-svc` task; the function's
/// interrupt is not routed.
#[cfg(all(feature = "i2c-dw", feature = "pci"))]
pub(crate) fn attach_lpss_i2c<C: azos_pci::ConfigSpace>(
    driver: &str,
    dev: &Device,
    cfg: &mut C,
    f: &azos_pci::FunctionInfo,
    window: &mut azos_pci::BarWindow,
) -> Result<(), hwbus::ProbeError> {
    use azos_drv_bus::i2c_dw::Timing;
    let Some(clk) = lpss_ic_clk_hz(driver) else { return Err(hwbus::ProbeError::NoSuchDriver) };
    let bars = azos_drv_virtio::virtio::pci::msix_selftest::map_bars(cfg, f, window).map_err(|e| {
        azos_records::kerr!("[I2C] LPSS {} not driven: {:?}", f.bdf, e);
        hwbus::ProbeError::Failed
    })?;
    let base = bars[0];
    if base == 0 {
        azos_records::kerr!("[I2C] LPSS {} not driven: BAR 0 is not a memory BAR", f.bdf);
        return Err(hwbus::ProbeError::Failed);
    }
    if let Err(ty) = azos_drv_bus::i2c::i2c_lpss_release(base) {
        azos_records::kerr!("[I2C] LPSS {} not driven: its CAPS name type {}, not an I2C", f.bdf, ty);
        return Err(hwbus::ProbeError::Failed);
    }
    attach_i2c(dev.name.as_str(), base as u64, base, &Timing::with_clock(Some(clk))).map(|_| ())
}

/// The SMBus of an Intel chipset at the ports the firmware assigned, if it left the controller on; then the memory modules it reaches.
#[cfg(feature = "smbus-i801")]
pub(crate) fn attach_smbus(cfg: &mut super::pci::KernelConfigSpace, f: &azos_pci::FunctionInfo) -> Result<(), hwbus::ProbeError> {
    use azos_drv_bus::{smbus, smbus_i801 as i801};
    use azos_pci::ConfigSpace;
    let bar = ConfigSpace::read32(&*cfg, f.bdf, i801::CFG_BASE);
    let Some(port) = i801::io_base(bar) else {
        azos_records::kerr!("[SMBUS] {}: I/O base {:#x} not programmed: not driven", f.bdf, bar);
        return Err(hwbus::ProbeError::Failed);
    };
    let hostc = ConfigSpace::read32(&*cfg, f.bdf, i801::CFG_HOSTC);
    if hostc & i801::HOSTC_ENABLE == 0 {
        // Off on purpose where a management controller owns the bus.
        kprintln!("[SMBUS] {}: the firmware left the controller off: not driven", f.bdf);
        return Err(hwbus::ProbeError::Failed);
    }
    azos_pci::set_command_bits(cfg, f.bdf, azos_pci::CMD_IO_SPACE);
    if !smbus::attach(port) {
        azos_records::kerr!("[SMBUS] {} at port {:#x}: another one is in use, its owner is at work, or nothing answers", f.bdf, port);
        return Err(hwbus::ProbeError::Failed);
    }
    kprintln!("[SMBUS] Intel controller {} at port {:#x} is I2C bus {}", f.bdf, port, smbus::BUS);
    let mut n = 0;
    smbus::modules(|addr, kind| {
        n += 1;
        kprintln!("[SMBUS] memory module at {:#04x}: {} (type {:#04x})", addr, i801::kind_name(kind), kind);
    });
    kprintln!("[SMBUS] {} memory module(s) answer", n);
    Ok(())
}

/// What a PCI driver's probe needs besides the device: the configuration
/// space, the BAR window, the function. The PCI bring-up in `kernel_main` owns
/// them and lends them for the stage that binds PCI drivers.
#[cfg(feature = "pci")]
pub(crate) trait PciProbe {
    /// The function `dev` is, `None` for one the bring-up did not enumerate.
    fn function(&mut self, dev: &Device) -> Option<PciFn<'_>>;
}

/// One PCI function, lent with the bring-up's configuration space and BAR
/// window.
#[cfg(feature = "pci")]
pub(crate) struct PciFn<'a> {
    pub(crate) cfg: &'a mut super::pci::KernelConfigSpace,
    pub(crate) f: &'a azos_pci::FunctionInfo,
    pub(crate) window: &'a mut azos_pci::BarWindow,
    /// CPUs the machine will run: bounds the NVMe I/O queue pairs and the igc receive queues.
    #[cfg(any(feature = "nvme", feature = "igc"))]
    pub(crate) cpus: usize,
}

/// The identity a line and a record print: `pci:1af4:1041`, `dt:ns16550a`,
/// `virtio:2`.
struct Ident<'a>(&'a Device);

impl core::fmt::Display for Ident<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let d = self.0;
        match d.kind {
            hwbus::BusKind::Pci => write!(f, "pci:{:04x}:{:04x}", d.pci.vendor, d.pci.device_id),
            hwbus::BusKind::Dt => write!(f, "dt:{}", d.compatible().next().unwrap_or("?")),
            hwbus::BusKind::VirtioMmio => write!(f, "virtio:{}", d.virtio_id),
            hwbus::BusKind::Acpi => write!(f, "acpi:{}", d.name.as_str()),
        }
    }
}

/// The number a `device-admission` record carries as the device's identity:
/// PCI `vendor << 16 | device`, the virtio id, the FNV-1a hash of the first
/// `compatible` or of the ACPI name.
fn ident_key(d: &Device) -> u64 {
    match d.kind {
        hwbus::BusKind::Pci => (d.pci.vendor as u64) << 16 | d.pci.device_id as u64,
        hwbus::BusKind::VirtioMmio => d.virtio_id as u64,
        hwbus::BusKind::Acpi => fnv1a(d.name.as_str()),
        hwbus::BusKind::Dt => d.compatible().next().map_or(0, fnv1a),
    }
}

fn fnv1a(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x0100_0000_01b3))
}

fn bus_code(d: &Device) -> u64 {
    use azos_decision::numbers::DeviceBus;
    match d.kind {
        hwbus::BusKind::Pci => DeviceBus::Pci,
        hwbus::BusKind::Dt => DeviceBus::DeviceTree,
        hwbus::BusKind::VirtioMmio => DeviceBus::VirtioMmio,
        hwbus::BusKind::Acpi => DeviceBus::AcpiFirmware,
    }
    .code()
}

struct Console;

impl Sink for Console {
    fn event(&mut self, ev: &Event<'_>) {
        match ev {
            Event::Added { .. } => {}
            Event::Bound { dev, choice, .. } => match choice {
                Choice::Native(n) => kprintln!(
                    "[HWBUS] {} {} base={:#x} irq={} bound {}", dev.name.as_str(), Ident(dev), dev.base, dev.irq, n),
                #[cfg(feature = "lx-server")]
                Choice::Foreign { class, module } => kprintln!(
                    "[HWBUS] {} {} base={:#x} irq={} bound linux/{} ({})",
                    dev.name.as_str(), Ident(dev), dev.base, dev.irq, class, module),
            },
            Event::ProbeFailed { dev, driver, err, .. } => azos_records::kwarn!(
                "[HWBUS] {} {} probe of {} failed: {:?}", dev.name.as_str(), Ident(dev), driver, err),
            Event::NotAdmitted { h, dev, natural, why } => {
                let (what, who) = match natural {
                    Some(Choice::Native(n)) => ("native", *n),
                    #[cfg(feature = "lx-server")]
                    Some(Choice::Foreign { class, .. }) => ("linux", *class),
                    None => ("-", "-"),
                };
                kprintln!(
                    "[HWBUS] {} {} detected, not admitted ({} {}): {}",
                    dev.name.as_str(), Ident(dev), what, who, why.text());
                azos_decision::record(
                    azos_decision::Rule::DeviceAdmission,
                    azos_decision::Verdict::Refuse,
                    h.0,
                    [bus_code(dev), ident_key(dev), why.code()],
                );
            }
            Event::Unmatched { dev, .. } => kprintln!(
                "[HWBUS] {} {} base={:#x} irq={} unmatched (no driver names it)",
                dev.name.as_str(), Ident(dev), dev.base, dev.irq),
            Event::Unbound { dev, was, .. } => kprintln!(
                "[HWBUS] {} {} unbound ({})", dev.name.as_str(), Ident(dev), BindingName(was)),
            Event::UnbindRefused { dev, driver, .. } => kprintln!(
                "[HWBUS] {} {} stays bound: {} cannot release it", dev.name.as_str(), Ident(dev), driver),
            Event::UnbindLeaked { dev, driver, held, .. } => azos_records::kerr!(
                "[HWBUS] {} {} stays bound: {} let go and still holds {:?}", dev.name.as_str(), Ident(dev), driver, held),
            Event::SuspendRefused { dev, driver, err, .. } => kprintln!(
                "[HWBUS] {} {} not taken down: {} {:?}", dev.name.as_str(), Ident(dev), driver, err),
            Event::ResumeFailed { dev, driver, err, .. } => azos_records::kerr!(
                "[HWBUS] {} {} did not come back: {} {:?}", dev.name.as_str(), Ident(dev), driver, err),
            Event::Removed { dev, held, .. } => azos_records::kwarn!(
                "[HWBUS] {} {} left the bus{}", dev.name.as_str(), Ident(dev),
                if *held { ": its slot waits for the program that has it" } else { "" }),
        }
    }
}

/// The text of a binding: the native driver, or `linux/<class>/<module>`.
struct BindingName<'a>(&'a Binding);

impl core::fmt::Display for BindingName<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Binding::None => f.write_str("-"),
            Binding::Native(n) => f.write_str(n.as_str()),
            #[cfg(feature = "lx-server")]
            Binding::Foreign { class, module } => write!(f, "linux/{}/{}", class.as_str(), module.as_str()),
        }
    }
}

const MAX_ROWS: usize = azos_topology::MAX_DEVICE_ROWS;

/// The rows in force, padded: the installed topology's, or the built-in
/// topology's before one is installed. Rows whose selector does not read are
/// dropped (the topology parser refused them already; the built-in ones are
/// checked by a host row).
fn current_rows() -> ([Row<'static>; MAX_ROWS], usize) {
    let mut out = [Row { select: Pattern::Virtio(0), admit: true, driver: None }; MAX_ROWS];
    let mut n = 0;
    match azos_topology::peek() {
        Some(t) => {
            for d in t.devices() {
                let Some(select) = Pattern::parse(d.select.as_str()) else { continue };
                out[n] = Row {
                    select,
                    admit: d.admit,
                    driver: if d.driver.is_empty() { None } else { Some(d.driver.as_str()) },
                };
                n += 1;
            }
        }
        None => {
            for (_, sel) in azos_topology::builder::BUILTIN_DEVICE_ROWS {
                let Some(select) = core::str::from_utf8(sel).ok().and_then(Pattern::parse) else { continue };
                out[n] = Row { select, admit: true, driver: None };
                n += 1;
            }
        }
    }
    (out, n)
}

fn with_rules<R>(f: impl FnOnce(&Rules<'_>) -> R) -> R {
    let (rows, n) = current_rows();
    let rules = Rules::new(NATIVE, &rows[..n], Policy::BUILD);
    // The Linux table exists only in an image that carries Linux drivers at
    // all (Kconfig FOREIGN_DRIVERS_LX: never on a small board).
    #[cfg(feature = "lx-server")]
    let rules = rules.with_foreign(azos_lx_ids::LINUX, cfg!(feature = "lx-server-per-device"));
    f(&rules)
}

/// The one way onto the bus. Ports and lines are granted by number too, so a device that comes while programs run takes back what
/// they hold of its own, before a driver is asked: a row whose program starts again is granted what the bus then says ring 3 may have.
pub(crate) fn add(dev: Device) {
    match hwbus::Locked.add(dev, &mut Console) {
        Ok(_) => {
            if azos_ipc::mmio_cap::take_back(&dev, true) != 0 {
                azos_records::kwarn!("[HWBUS] {}: programs held its ports or its line: taken back", dev.name.as_str());
            }
            if dev.irq != 0 {
                azos_ipc::irq_bind::irq_line_gone(&azos_irq::CHIP, dev.irq, azos_abi::error::Status::Revoked, |_| true);
            }
        }
        Err(hwbus::AddError::Held) => {
            azos_records::kwarn!("[HWBUS] {}: refused: a program maps the page its registers are in", dev.name.as_str());
        }
        Err(hwbus::AddError::Full) => {}
    }
}

/// Record the virtio-mmio transports of the machine: the device tree's `virtio,mmio` nodes, or the list of x86_64's boot. QEMU's
/// layout only in a QEMU build given no tree. Once, before the late windows are mapped.
#[cfg(not(any(feature = "starfive", feature = "spacemit")))]
pub(crate) fn note_firmware_virtio(dtb_ptr: usize) {
    use azos_drv_virtio::virtio::slots::{Window, MAX, SLOTS};
    let mut found = [Window::default(); MAX];
    let mut n = 0;
    crate::boot_hooks::firmware_virtio(dtb_ptr, &mut |w| {
        if let Some(slot) = found.get_mut(n) {
            *slot = w;
        }
        n += 1;
    });
    let kept = SLOTS.publish(&mut found[..n.min(MAX)]);
    if kept != n {
        azos_records::kwarn!("[VIRTIO] {} of the {} virtio-mmio transport(s) the firmware lists are used", kept, n);
    }
}

/// The transports of a device-tree machine.
// arch-only: x86_64 lists its own.
#[cfg(all(any(target_arch = "riscv64", target_arch = "aarch64"), not(any(feature = "starfive", feature = "spacemit"))))]
pub(crate) fn tree_virtio(dtb_ptr: usize, sink: &mut dyn FnMut(azos_drv_virtio::virtio::slots::Window)) {
    use azos_board::{choose, Choice};
    use azos_drv_virtio::virtio::{slots::Window, VIRTIO_MMIO_BASE, VIRTIO_MMIO_COUNT, VIRTIO_MMIO_STRIDE};
    if let Choice::Configured = choose(None::<()>, dtb_ptr != 0, azos_drv_base::ON_QEMU) {
        for i in 0..VIRTIO_MMIO_COUNT {
            let line = azos_drv_base::platform::hw::VIRTIO_IRQ_BASE + i as u32;
            sink(Window { base: VIRTIO_MMIO_BASE + i * VIRTIO_MMIO_STRIDE, size: VIRTIO_MMIO_STRIDE, line, coherent: false });
        }
    }
    if dtb_ptr == 0 {
        return;
    }
    let blob = azos_mm::addr::phys_to_virt(dtb_ptr) as *const u8;
    // SAFETY: the firmware's tree, which `early_main` parsed; every read is bounded by its header.
    unsafe {
        azos_dtb::dtb_devices(blob, &mut |d: &azos_dtb::DtDevice<'_>| {
            if d.compatible.split(|&b| b == 0).any(|c| c == b"virtio,mmio") {
                sink(Window { base: d.base as usize, size: d.size as usize, line: d.irq, coherent: d.dma_coherent });
            }
        })
    };
}

/// Map the transports' registers. A run of pages that does not map is no transport: a probe there would fault.
// arch-only: x86_64 maps them with the kernel tables.
#[cfg(all(any(target_arch = "riscv64", target_arch = "aarch64"), not(any(feature = "starfive", feature = "spacemit"))))]
pub(crate) fn map_virtio_windows() {
    azos_drv_virtio::virtio::slots::SLOTS.for_each_run(azos_arch::PAGE_SIZE, |start, bytes| {
        let mapped = crate::boot::map_mmio_region(start, bytes);
        if !mapped {
            azos_records::kwarn!("[MM] virtio-mmio {:#x} (+{:#x}) not mapped: not used", start, bytes);
        }
        mapped
    });
}

/// Every range of memory the device tree names, the kernel's or not. `false`: the list is not whole.
fn dt_memory(dtb_ptr: usize, f: &mut dyn FnMut(u64, u64)) -> bool {
    if dtb_ptr == 0 {
        return false;
    }
    // SAFETY: the firmware's pointer, which `early_main` already parsed; the walk bounds every read by the blob's own header.
    unsafe { azos_dtb::dtb_memory(azos_mm::addr::phys_to_virt(dtb_ptr) as *const u8, f).is_some() }
}

/// Mark all memory, the kernel image and the platform's own registers as ranges no device window may overlap, and how ring 3
/// maps windows. The device tree names them, or the tables `FIRMWARE_WINDOWS` reads. What cannot be listed or recorded costs
/// ring 3 every window.
fn protect_memory_windows(dtb_ptr: usize) {
    use azos_drv_bus::hwbus::WindowRefusal;
    // SAFETY: linker symbols; only their addresses are taken.
    let (start, end) = unsafe {
        (azos_mm::addr::virt_to_phys(&crate::_text_start as *const u8 as usize),
         azos_mm::addr::virt_to_phys(&crate::_kernel_end as *const u8 as usize))
    };
    let ok = hwbus::with(|b| {
        b.set_user_pages(azos_arch::PAGE_SIZE as u64, super::dma::ring3_unconfined());
        b.set_confinement(super::dma::device_confinable);
        b.set_group_peers(super::dma::same_group);
        let mut ok = b.protect(start as u64, end.saturating_sub(start) as u64, WindowRefusal::KernelImage);
        let listed = match crate::boot_hooks::FIRMWARE_WINDOWS {
            Some(list) => list(&mut |why, base, size| match why {
                WindowRefusal::Ram | WindowRefusal::OtherDevice => ok &= b.protect(base, size, why),
                _ => b.protect_block(b"", Some(why), &[(base, size)], true),
            }),
            None => dt_memory(dtb_ptr, &mut |base, size| ok &= b.protect(base, size, WindowRefusal::Ram)),
        };
        ok &= listed;
        if !ok {
            b.refuse_every_window();
        }
        ok
    });
    if !ok {
        azos_records::kerr!("[HWBUS] the machine's memory is not all known (HWBUS_PROTECTED_RANGES {}): every device window is refused to ring 3",
                            hwbus::PROTECTED_RANGES);
    }
    if crate::boot_hooks::FIRMWARE_WINDOWS.is_none() && dtb_ptr != 0 {
        protect_core_blocks(azos_mm::addr::phys_to_virt(dtb_ptr) as *const u8);
    }
}

/// Mark every frame of every interrupt controller and IOMMU of the tree, a disabled one too, as one no device window may show. A
/// tree that cannot be read to its end may hold one that is not marked, so ring 3 gets no window.
fn protect_core_blocks(blob: *const u8) {
    use azos_drv_bus::hwbus::WindowRefusal;
    // SAFETY: as `enumerate_firmware`'s own walk: the firmware's pointer, which `early_main` already parsed.
    let read = unsafe {
        azos_dtb::dtb_frames(blob, &mut |compatible, regs, marks| {
            let marked = marks.core().map(|c| match c {
                azos_dtb::CoreBlock::Interrupts => WindowRefusal::InterruptController,
                azos_dtb::CoreBlock::Iommu => WindowRefusal::Iommu,
            });
            hwbus::with(|b| b.protect_block(compatible, marked, &regs.entries, regs.whole));
        })
    };
    if read != Some(true) {
        hwbus::with(|b| b.refuse_every_window());
        azos_records::kerr!("[HWBUS] the device tree is damaged or nests too deep: every device window is refused to ring 3");
    }
}

/// Link each device a kernel driver matches to the ones it needs, by the tree: the boot binds and the suspend stops them in that
/// order. A supplier no kernel driver matches (a fixed clock, the root bus) orders nothing.
#[cfg(feature = "soc")]
fn link_devices(dtb_ptr: usize) {
    let mut nodes = [None; hwbus::MAX_DEVICES];
    let mut n = 0;
    let native = |s: &hwbus::Slot| matches!(hwbus::natural(&s.dev, &Rules::new(NATIVE, &[], Policy::BUILD)), Some(Choice::Native(_)));
    hwbus::with(|b| {
        for (h, s) in b.iter().filter(|(_, s)| native(s)) {
            if let Some(node) = s.dev.dt_node {
                nodes[n] = Some((h, node));
                n += 1;
            }
        }
    });
    let lost = super::dt_tree::with_tree(dtb_ptr, |fdt| {
        let mut lost = 0;
        for &(h, node) in nodes[..n].iter().flatten() {
            azos_soc::consumer::suppliers(fdt, azos_soc::NodeId(node), |on| {
                if let Some(&(s, _)) = nodes[..n].iter().flatten().find(|x| x.1 == on.0) {
                    lost += u32::from(!hwbus::with(|b| b.link(h, s)));
                }
            });
        }
        lost
    });
    if lost.is_some_and(|n| n != 0) {
        azos_records::kwarn!("[HWBUS] {} link(s) between devices not kept (HWBUS_LINKS {}): their order is the tree's", lost.unwrap_or(0), hwbus::LINKS);
    }
}

/// The device `h` was pulled out. Nobody can use it from here on: the capabilities that name it, its ports or its line go first, in every
/// table, so none is left when its slot is another device's; a line another device raises too stays. Then it leaves
/// the bus, and whoever waits for its interrupt is told, the driver that shares its line with others too.
#[cfg(feature = "pci")]
pub(super) fn device_gone(h: hwbus::Handle) {
    let Some((dev, shared)) = hwbus::with(|b| b.get(h).map(|s| (s.dev, b.line_shared(h)))) else { return };
    // Asked before the device goes, and what programs have of it with it.
    let binder = azos_ipc::irq_bind::irq_line_owner(dev.irq)
        .filter(|&tid| hwbus::with(|b| b.line_ends_with(h, azos_sched::group::proc_tid(tid))));
    azos_caps::cap_store::revoke_index_in_every_table(azos_abi::cap::ty::MMIO, h.index() as u32);
    azos_ipc::mmio_cap::take_back(&dev, !shared);
    let mut env = KernelEnv::plain();
    if let Err(why) = hwbus::Locked.remove(h, &mut Records { records: &RECORDS, env: &mut env }, &mut Console) {
        azos_records::kerr!("[HWBUS] {} {} left the bus and its driver keeps it: {:?}", dev.name.as_str(), Ident(&dev), why);
        return;
    }
    if dev.kind == hwbus::BusKind::Pci {
        let rid = azos_pci::Bdf::new(dev.pci.bus, dev.pci.device, dev.pci.function).requester_id();
        azos_ipc::msi_bind::function_gone(&azos_irq::CHIP, rid as u16);
        azos_ipc::irq_shared::function_gone(&azos_irq::CHIP, rid);
    }
    if dev.irq != 0 {
        azos_ipc::irq_bind::irq_line_gone(&azos_irq::CHIP, dev.irq, azos_abi::error::Status::NoDevice, |tid| !shared || binder == Some(tid));
    }
}

/// Say which windows ring 3 does not get, or gets only in part. The PCI stage says its own.
fn report_refused_windows(pci: bool) {
    let mut n = 0;
    while let Some((name, base, size, clear, why)) = hwbus::with(|b| {
        b.iter()
            .filter(|(_, s)| (s.dev.kind == hwbus::BusKind::Pci) == pci)
            .map(|(h, s)| (s.dev.name, s.dev.base, s.dev.size, b.clear_window(&s.dev), b.window_refusal(h)))
            .filter(|&(_, _, size, clear, why)| why.is_some() || clear != size)
            .nth(n)
    }) {
        match why {
            Some(why) => azos_records::kwarn!(
                "[HWBUS] {} window {:#x}+{:#x} is refused to ring 3: it is or overlaps {:?}", name.as_str(), base, size, why),
            None => kprintln!(
                "[HWBUS] {} window {:#x}+{:#x} ends at +{:#x} for ring 3: interrupt messages follow", name.as_str(), base, size, clear),
        }
        n += 1;
    }
}

const _: () = assert!(azos_dtb::DT_REGS <= hwbus::WINDOWS, "the bus keeps every reg entry the tree walk reports");

/// Enumerate what the firmware describes: the device tree's nodes (riscv64,
/// aarch64) and the populated virtio-mmio windows, then bind the kernel's own
/// hardware among them. Call after the late MMIO windows are mapped.
pub(crate) fn enumerate_firmware(dtb_ptr: usize) {
    #[cfg(any(feature = "starfive", feature = "spacemit", feature = "gpio-power-key"))]
    FW_DTB.store(dtb_ptr, core::sync::atomic::Ordering::Relaxed);
    // The USB probes read `dr_mode` of a DWC3 or DWC2 node from the tree.
    #[cfg(feature = "usb-hc")]
    super::usb::note_dtb(dtb_ptr);
    protect_memory_windows(dtb_ptr);
    #[cfg(feature = "fw-device-tree")]
    if dtb_ptr != 0 {
        let blob = azos_mm::addr::phys_to_virt(dtb_ptr) as *const u8;
        // SAFETY: the pointer is the one the firmware handed the kernel and
        // `early_main` already parsed; `dtb_devices` bounds every read by the
        // blob's own header.
        let n = unsafe {
            azos_dtb::dtb_devices(blob, &mut |d: &azos_dtb::DtDevice<'_>| {
                // The virtio-mmio windows are the next enumerator's: it
                // reads the device each one holds.
                if d.compatible.split(|&b| b == 0).any(|c| c == b"virtio,mmio") {
                    return;
                }
                let name = core::str::from_utf8(d.name).unwrap_or("?");
                if !d.regs.whole {
                    azos_records::kwarn!("[HWBUS] {} has more than {} register windows: refused to ring 3",
                                         name, azos_dtb::DT_REGS);
                }
                add(Device::dt(name, d.compatible, d.base, d.size, d.irq)
                    .with_reg2(d.reg2)
                    .with_regs(&d.regs.entries, d.regs.whole)
                    .with_dma_mask(d.dma_mask)
                    .with_dma_offset(d.dma_offset)
                    .with_dma_coherence(d.dma_coherent, d.dma_coherent_own)
                    .with_dma_declared(d.dma_noncoherent, d.has_iommu)
                    .with_dt_node(d.dt_node));
            })
        };
        if n.is_none() {
            azos_records::kwarn!("[HWBUS] the device tree is malformed: its nodes up to the damage are listed");
        }
        #[cfg(feature = "soc")]
        link_devices(dtb_ptr);
    }
    #[cfg(not(feature = "fw-device-tree"))]
    let _ = dtb_ptr;

    #[cfg(not(any(feature = "starfive", feature = "spacemit")))]
    {
        use azos_drv_virtio::virtio::{probe, slots::SLOTS, VirtioDev};
        for (_, w) in SLOTS.iter() {
            let mut v = VirtioDev::zeroed();
            // SAFETY: the window is mapped (`map_late_mmio`) and reading the
            // magic, version and device id of a slot is what the transport's
            // probe has always done here.
            if unsafe { probe(w.base, &mut v) }.is_ok() {
                add(Device::virtio_mmio(w.base as u64, w.size as u64, w.line, v.device_id).with_dma_coherent(w.coherent));
            }
        }
    }

    // The development kernel's soft GPIO expander: a device no firmware
    // describes, added after every one the firmware does, so that their
    // handles are the same with it or without it.
    #[cfg(feature = "gpio-soft-expander")]
    add(Device::dt("gpio-soft", b"azos,soft-gpio", 0, 0, 0));

    // The skeleton server's test leaves (`crates/drivers/lx/FIXTURE_IDS`): one
    // node per leaf, which the bus matches to the leaf's module and class. A
    // server's module list is what the bus admitted, so without the second node
    // (gate canary `lx-skel-xz-absent`) the base and its decompression test are
    // neither handed to the server nor verified for it.
    #[cfg(feature = "lx-server")]
    {
        add(Device::dt("lx-test", b"azos,lx-test", 0, 0, 0));
        if !canary!("lx-skel-xz-absent") {
            add(Device::dt("lx-xz", b"azos,lx-xz", 0, 0, 0));
        }
    }

    report_refused_windows(false);
    run_stage(&super::driver_records::pinned, KernelEnv::plain());
}

/// Add the PCI/PCIe functions the bring-up enumerated. The first assigned
/// memory BAR of a function is the register window ring 3 may be granted
/// when no kernel driver binds it. `dma_mask` is how high the host bridge's
/// `dma-ranges` let any function behind it DMA (`u64::MAX`: no limit, the
/// 64-bit default).
#[cfg(feature = "pci")]
pub(crate) fn add_pci(funcs: &[Option<azos_pci::FunctionInfo>], window: &azos_pci::BarWindow, dma_mask: u64) {
    for f in funcs.iter().flatten() {
        let d = pci_device(f, window, dma_mask);
        if f.msix_unplaced {
            azos_records::kwarn!("[HWBUS] {}: its MSI-X table is not where it can be told: no BAR of it is ring 3's", d.name.as_str());
        }
        add(d);
    }
}

/// What the bus knows of function `f` with its BARs as they are.
#[cfg(feature = "pci")]
fn pci_device(f: &azos_pci::FunctionInfo, window: &azos_pci::BarWindow, dma_mask: u64) -> Device {
    let mut d = Device::pci(hwbus::PciId {
        bus: f.bdf.bus,
        device: f.bdf.device,
        function: f.bdf.function,
        vendor: f.vendor,
        device_id: f.device,
        class: f.class,
    });
    // The CPU address the host bridge translates a bus address to; one
    // nothing forwards is granted nowhere.
    let cpu = |(at, len)| window.bar_cpu_addr(at, len).map(|cpu| (cpu, len));
    d = d
        .with_messages(f.message_ranges().into_iter().flatten().filter_map(cpu))
        .with_bars(
            f.memory_bars().filter_map(|b| Some((b.index as usize, cpu((b.address, b.size))?))),
            azos_arch::PAGE_SIZE as u64,
        );
    for bar in f.bars[..f.bar_count].iter().flatten().filter(|b| matches!(b.kind, azos_pci::BarKind::Io)) {
        d = d.with_io_bar(bar.address, bar.size);
    }
    d.with_dma_mask(dma_mask)
}

/// The function at `bdf` on the bus, and whether no kernel driver is for it.
#[cfg(feature = "pci")]
fn function_at(bdf: azos_pci::Bdf) -> Option<(hwbus::Handle, bool)> {
    let at = (bdf.bus, bdf.device, bdf.function);
    hwbus::with(|b| {
        b.iter()
            .find(|(_, s)| s.dev.kind == hwbus::BusKind::Pci && (s.dev.pci.bus, s.dev.pci.device, s.dev.pci.function) == at)
            .map(|(h, s)| {
                let native = matches!(hwbus::natural(&s.dev, &Rules::new(NATIVE, &[], Policy::BUILD)), Some(Choice::Native(_)));
                (h, s.state == State::Detected && !native)
            })
    })
}

/// Once every kernel driver had its turn: give each function none of them has what a ring-3 driver needs, since ring 3 writes no
/// configuration space. BARs nothing placed get an address and a page shows its configuration space; its registers answer from the first map
/// (`pci::decode_on`), so a function no row grants stays as the firmware left it.
///
/// A function says where its own BARs are, so what ring 3 may have is checked against the bridges above it, and against every
/// other function: the bus learns first where the kernel's drivers left theirs.
#[cfg(feature = "pci")]
pub(crate) fn open_pci_to_ring3<C: azos_pci::ConfigSpace>(
    cfg: &mut C, funcs: &[Option<azos_pci::FunctionInfo>], window: &mut azos_pci::BarWindow, dma_mask: u64,
) {
    use azos_pci::{BarKind, CMD_MEM_SPACE};
    for f in funcs.iter().flatten() {
        let endpoint = cfg.read8(f.bdf, azos_pci::OFF_HEADER_TYPE) & azos_pci::HEADER_TYPE_MASK == 0;
        let Some((h, free)) = function_at(f.bdf) else { continue };
        if !free || !endpoint {
            hwbus::with(|b| b.refresh(h, pci_device(&azos_pci::placed_now(cfg, f), window, dma_mask)));
            continue;
        }
        let mut f = *f;
        let unplaced = |b: &azos_pci::Bar| b.kind != BarKind::Io && b.address == 0;
        if f.bars.iter().flatten().any(unplaced) {
            azos_pci::clear_command_bits(cfg, f.bdf, CMD_MEM_SPACE);
            for bar in f.bars.iter_mut().flatten().filter(|b| unplaced(b)) {
                let placed = window.alloc_bar(f.bdf, bar).and_then(|at| azos_pci::assign_bar(cfg, f.bdf, bar, at));
                match placed {
                    Some(b) => *bar = b,
                    None => azos_records::kwarn!("[HWBUS] {}: no room for BAR {}: ring 3 cannot have it", f.bdf, bar.index),
                }
            }
        }
        // Only a device tree names the host bridge's windows. Without one the firmware's tables say what a BAR may not name.
        let known = crate::boot_hooks::FIRMWARE_WINDOWS.is_none();
        for bar in f.bars.iter_mut().flatten().filter(|b| b.kind != BarKind::Io && b.address != 0) {
            let reached = azos_pci::bridge_forwards(cfg, funcs, f.bdf, bar) && (!known || window.forwards(bar.address, bar.size));
            if !reached {
                azos_records::kwarn!("[HWBUS] {}: BAR {} at {:#x} is outside the bridge above it: refused to ring 3",
                                     f.bdf, bar.index, bar.address);
                bar.address = 0;
            }
        }
        if f.memory_bars().next().is_none() {
            hwbus::with(|b| b.refresh(h, pci_device(&f, window, dma_mask)));
            continue;
        }
        let dev = pci_device(&f, window, dma_mask).with_config(config_page(cfg, f.bdf));
        hwbus::with(|b| b.refresh(h, dev));
    }
    for f in funcs.iter().flatten() {
        if let (Some((h, true)), Some(msix)) = (function_at(f.bdf), f.msix) {
            super::pci_msi::note(h, f.bdf, msix);
        }
    }
    super::pci_msi::install();
    report_refused_windows(true);
}

#[cfg(feature = "pci")]
const _: () = assert!(azos_pci::CONFIG_VIEW_BYTES as u64 == azos_abi::invoke::DEVICE_CONFIG_BYTES);

/// A page of the kernel's that holds the view of `bdf`'s configuration space, for the life of the kernel.
#[cfg(feature = "pci")]
fn config_page<C: azos_pci::ConfigSpace>(cfg: &C, bdf: azos_pci::Bdf) -> Option<u64> {
    let Some(view) = azos_pci::config_view(cfg, bdf) else {
        azos_records::kwarn!("[HWBUS] {}: its capability list does not end: ring 3 gets no configuration space", bdf);
        return None;
    };
    let page = azos_mm::pmm::alloc_page().ok()?.as_usize();
    let at = azos_mm::addr::phys_to_virt(page) as *mut u32;
    for i in 0..azos_arch::PAGE_SIZE / 4 {
        // SAFETY: the page was just allocated, is mapped in the kernel's window, and nobody else has it.
        unsafe { at.add(i).write_volatile(view.get(i).copied().unwrap_or(0)) };
    }
    Some(page as u64)
}

/// The driver the native table gives PCI function `f`, if any: the one place
/// PCI ids are written is `crates/drivers/*/hwbus.ids`, so the diagnostics
/// and the IOMMU setup that need "the NIC" or "a function with no driver"
/// ask the table rather than repeat `0x1af4:0x1041`.
#[cfg(all(
    feature = "pci",
    any(feature = "boot-selftests", feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi")
))]
pub(crate) fn driver_of(f: &azos_pci::FunctionInfo) -> Option<&'static str> {
    let d = Device::pci(hwbus::PciId {
        bus: f.bdf.bus,
        device: f.bdf.device,
        function: f.bdf.function,
        vendor: f.vendor,
        device_id: f.device,
        class: f.class,
    });
    match hwbus::natural(&d, &Rules::new(NATIVE, &[], Policy::BUILD)) {
        Some(Choice::Native(n)) => Some(n),
        _ => None,
    }
}

/// `None` when no native driver matches `f`, else whether its driver declared (`dma` in `hwbus.ids`) that it maps all its DMA.
#[cfg(any(feature = "iommu-riscv", feature = "iommu-smmuv3", feature = "iommu-vtd", feature = "iommu-amdvi"))]
pub(crate) fn dma_of(f: &azos_pci::FunctionInfo) -> Option<bool> {
    let name = driver_of(f)?;
    hwbus::DRIVERS.iter().find(|d| d.name == name).map(|d| d.dma)
}

#[cfg(feature = "pci")]
pub(crate) fn pci_bound(f: &azos_pci::FunctionInfo) -> bool {
    hwbus::with(|b| {
        b.iter().any(|(_, s)| {
            s.state == State::Bound
                && s.dev.kind == hwbus::BusKind::Pci
                && (s.dev.pci.bus, s.dev.pci.device, s.dev.pci.function) == (f.bdf.bus, f.bdf.device, f.bdf.function)
        })
    })
}

/// The first function of `funcs` the native table gives to `driver`: for the
/// boot self-tests' NIC and the RISC-V IOMMU's probe, its only callers.
#[cfg(all(feature = "pci", any(feature = "boot-selftests", feature = "iommu-riscv", feature = "iommu-virtio")))]
pub(crate) fn function_for<'a>(
    driver: &str,
    funcs: &'a [Option<azos_pci::FunctionInfo>],
) -> Option<&'a azos_pci::FunctionInfo> {
    funcs.iter().flatten().find(|f| driver_of(f) == Some(driver))
}

/// The register window (base, size) of the first device-tree device the
/// native table gives to `driver`: hardware a boot step drives outside the
/// bus (the SMMU) is found through its id line, not a second `compatible`.
#[cfg(feature = "iommu-smmuv3")]
pub(crate) fn window_for(driver: &str) -> Option<(u64, u64)> {
    hwbus::with(|bus| {
        bus.iter()
            .find(|(_, s)| matches!(hwbus::natural(&s.dev, &Rules::new(NATIVE, &[], Policy::BUILD)), Some(Choice::Native(n)) if n == driver))
            .map(|(_, s)| (s.dev.base, s.dev.size))
    })
}

fn run_stage(accept: &dyn Fn(&str) -> bool, mut env: KernelEnv<'_>) {
    let mut kd = Records { records: &RECORDS, env: &mut env };
    with_rules(|rules| {
        hwbus::Locked.bind_where(rules, &mut kd, &mut Console, &|_, v| {
            matches!(v, Verdict::Bind(Choice::Native(n)) if accept(n))
        })
    });
}

/// Bind the detected devices the table gives to one of `drivers`.
pub(crate) fn bind(drivers: &[&str]) {
    run_stage(&|n| drivers.contains(&n), KernelEnv::plain());
}

/// Report missing e-stop GPIO or watchdog hardware. Bench boards may boot without them.
pub(crate) fn bind_safety() {
    bind(&["gpio", "wdt", "pm-wdt"]);
    #[cfg(any(feature = "starfive", feature = "spacemit"))]
    {
        if !azos_drv_gpio::gpio::gpio_has_hardware() {
            azos_records::kerr!("[SAFETY] no GPIO controller bound: the e-stop line is NOT driven \
                (gpio_write_panic answers -1, nothing is set on a panic)");
        }
        if !azos_wdt::wdt_has_hardware() {
            azos_records::kerr!("[SAFETY] no hardware watchdog bound: only the software watchdog guards this boot");
        }
    }
}

/// As [`bind`], lending the PCI drivers the bring-up's configuration space.
#[cfg(feature = "pci")]
pub(crate) fn bind_pci(drivers: &[&str], pci: &mut dyn PciProbe) {
    run_stage(&|n| drivers.contains(&n), KernelEnv { pci: Some(pci) });
}

/// Close the stages that have run: every device still detected is decided now
/// (bound to a driver no earlier stage named, reported unmatched, or reported
/// "detected, not admitted"), except those `later` names, which keep waiting
/// for the stage that brings their driver up (the input devices wait for the
/// interrupt wiring). The call that names none prints the one-line summary.
pub(crate) fn settle(later: &[&str]) {
    let mut env = KernelEnv::plain();
    let mut kd = Records { records: &RECORDS, env: &mut env };
    with_rules(|rules| {
        hwbus::Locked.bind_where(rules, &mut kd, &mut Console, &|_, v| {
            !matches!(v, Verdict::Bind(Choice::Native(n)) if later.contains(n))
        })
    });
    if !later.is_empty() {
        return;
    }
    let (mut bound, mut waiting, mut other, mut not_admitted) = (0, 0, 0, 0);
    let refused = hwbus::with(|b| {
        for (_, s) in b.iter() {
            match s.state {
                State::Bound => bound += 1,
                State::Detected => waiting += 1,
                State::NotAdmitted => not_admitted += 1,
                _ => other += 1,
            }
        }
        b.refused()
    });
    kprintln!(
        "[HWBUS] {} device(s): {} bound, {} detected not admitted, {} unmatched or failed, {} waiting for their driver's stage; policy {}{}",
        bound + waiting + other + not_admitted, bound, not_admitted, other, waiting,
        match Policy::BUILD { Policy::Auto => "auto", Policy::TopologyOnly => "topology-only" },
        if refused != 0 { " (the table was full: some devices are not listed)" } else { "" });
}

/// The kernel refused the module list of the Linux class `class` whole
/// (`azos_syscall::module_ops::class_list`): its devices are taken back from
/// the class and each refusal is said and recorded (`DeviceAdmission` why 5).
#[cfg(feature = "lx-server")]
pub(crate) fn refuse_linux_class(class: &str) {
    with_rules(|rules| hwbus::Locked.refuse_foreign_class(class, rules, &mut Console));
}

/// The server of row `row` starts because the bus bound a device of its Linux
/// class `class`: the placement record of that binding, as a native driver's
/// move has one (`placement::record_bound`), naming the device. `false` when
/// no device of the class is bound (the row does not start).
#[cfg(feature = "lx-server")]
pub(crate) fn place_linux_class(row: u32, class: &str) -> bool {
    let bound = azos_drv_bus::hwbus::with(|b| b.foreign_class_bound(class).and_then(|h| Some((h, b.get(h)?.dev))));
    let Some((h, dev)) = bound else { return false };
    let id = azos_topology::placement::record_bound(row, h.0, ident_key(&dev));
    kprintln!("[HWBUS] {} {} placed: linux/{} serves it from row {} (decision {})", dev.name.as_str(), Ident(&dev), class, row, id);
    true
}

/// The topology is installed: run the decision again under its rows. A
/// signed topology that admits fewer devices than the built-in one asked for
/// takes effect on the drivers that can let go; a disk with a mounted volume
/// stays bound and says so.
pub(crate) fn reconcile() {
    let mut env = KernelEnv::plain();
    let mut kd = Records { records: &RECORDS, env: &mut env };
    with_rules(|rules| hwbus::Locked.reconcile(rules, &mut kd, &mut Console));
}

/// Make every mounted volume durable before a sleep, within
/// `POWER_OFF_STEP_TIMEOUT_MS`. A volume that would not sync keeps its dirty
/// data in its cache.
#[cfg(any(feature = "system-suspend", feature = "ktest"))]
pub(crate) fn sync_volumes() {
    use azos_time::{now, TIMER_FREQ};
    let step = azos_limits::POWER_OFF_STEP_TIMEOUT_MS as u64 * TIMER_FREQ / 1000;
    let deadline = now().saturating_add(step);
    let look = || {
        let until = now().saturating_add((TIMER_FREQ / 1000).max(1)).min(deadline);
        azos_sched::task_block(azos_sched::WaitReason::Timer(until));
    };
    let r = azos_fs::vfs_sync_all(&|| now() >= deadline, &look);
    if r.failed != 0 || r.timed_out != 0 {
        azos_records::kwarn!("[PM] suspend: {} of {} volume(s) did not sync ({} timed out): their dirty data waits in the cache",
            r.failed + r.timed_out, r.volumes, r.timed_out);
    }
}

/// The device step of a system suspend. The mounted volumes are made durable
/// first (FAT32's flush runs on `fs-wb`, so before it is held), then FAT32's
/// write-back and swap are held so nothing is written while the disk is down, then every
/// kernel device goes down through its record, newest bind first, all or
/// nothing (`Access::quiesce`: what each was given finishes first; `Err(n)`
/// with the ones already down back up). A volume that would not sync keeps its
/// dirty data in its cache, written after the resume.
#[cfg(any(feature = "system-suspend", feature = "ktest"))]
pub(crate) fn quiesce() -> Result<(), u32> {
    sync_volumes();
    if !super::fs_wb_hold(true) {
        azos_records::kwarn!("[PM] suspend: the write-back pass did not end in time: its writes wait for the disk");
    }
    if !super::swap::hold_for_suspend() {
        azos_records::kwarn!("[PM] suspend: a swap step did not end in time: it waits for the disk");
    }
    let mut env = KernelEnv::plain();
    let downed = hwbus::Locked.quiesce(&mut Records { records: &RECORDS, env: &mut env }, &mut Console);
    if downed.is_err() {
        super::swap::release_after_suspend();
        super::fs_wb_hold(false);
    }
    downed
}

/// Undo [`quiesce`]: the devices back, oldest bind first, then the
/// write-back let go. How many devices did not come back.
#[cfg(any(feature = "system-suspend", feature = "ktest"))]
pub(crate) fn unquiesce() -> u32 {
    let mut env = KernelEnv::plain();
    let failed = hwbus::Locked.unquiesce(&mut Records { records: &RECORDS, env: &mut env }, &mut Console);
    super::swap::release_after_suspend();
    super::fs_wb_hold(false);
    failed
}


/// Unbind the device `h`, then bind it to `driver` again, through the records.
#[cfg(feature = "ktest")]
pub(crate) fn unbind_rebind(h: hwbus::Handle, driver: &str) -> Result<(), hwbus::UnbindError> {
    let mut env = KernelEnv::plain();
    let mut kd = Records { records: &RECORDS, env: &mut env };
    hwbus::Locked.unbind(h, &mut kd, &mut Console)?;
    if hwbus::Locked.rebind(h, driver, &mut kd, &mut Console) { Ok(()) } else { Err(hwbus::UnbindError::NotBound) }
}

// The controller number in a GPIO badge distinguishes the expander's pins from the board's.
//
// Canary: the kernel feature `gpio-badge-canary` (a badge is stamped without
// its controller): the expander's capability lands on the board's pin.
#[cfg(all(feature = "ktest", feature = "gpio-soft-expander"))]
azos_ktest::ktest_late! {
    fn gpio_two_controllers_serve_one_interface() {
        use azos_devif::{gpio, outcome, Gpio, Out};
        use azos_drv_gpio::chips::chip;
        use azos_syscall::devices::GpioServer;
        const PIN: u32 = 9;
        // After every controller the firmware describes: 1, or 2 beside QEMU aarch64's PL061.
        let Some(n) = (1..azos_limits::GPIO_CONTROLLERS as u32).rev().find(|&n| chip(n).is_some()) else {
            return Err("the soft expander is no controller");
        };
        let server = |target: &str| {
            azos_devif::parse_target(target).map(|(_, badge)| {
                GpioServer(azos_syscall::khost::Caller { tid: 0, badge, rights: azos_abi::cap::CapPerms::RW, ep: 0 })
            })
        };
        let (Some(mut x), Some(board)) = (server(&alloc::format!("gpio.{n}.{PIN}")), server("gpio.9")) else {
            return Err("a gpio spelling names nothing");
        };
        let Some(h) = hwbus::with(|b| b.iter().find(|(_, s)| s.dev.name.as_str() == "gpio-soft").map(|(h, _)| h)) else {
            return Err("the soft expander is not on the bus");
        };
        let before = azos_drv_gpio::gpio::gpio_read(PIN);
        if x.set_dir(gpio::DIR_OUTPUT) != Out::ok(()) || x.write(1) != Out::ok(()) || x.read() != Out::ok(1) {
            return Err("the expander's pin was not driven through its capability");
        }
        if chip(n).map(|c| c.read(PIN)) != Some(Ok(1)) {
            return Err("the expander's own register does not hold what its capability drove");
        }
        if azos_drv_gpio::gpio::gpio_read(PIN) != before {
            return Err("a capability on the expander changed controller 0's pin");
        }
        let Some(mut four) = server(&alloc::format!("gpio.{n}.8-11")) else { return Err("a range of lines names nothing") };
        if four.set_dir(gpio::DIR_OUTPUT) != Out::ok(()) || four.write(0b0110) != Out::ok(()) || four.read() != Out::ok(0b0110) {
            return Err("four lines were not driven through one capability");
        }
        if four.write(0x10) != Out::err(outcome::BAD_ARGUMENT) || x.read() != Out::ok(1) {
            return Err("a range took a level for a line it does not name");
        }
        let board_reads = match u32::try_from(before) {
            Ok(v) => Out::ok(v),
            Err(_) => Out::err(outcome::FAULT),
        };
        if board.read() != board_reads {
            return Err("controller 0's capability does not answer for controller 0's pin");
        }
        let mut env = KernelEnv::plain();
        let mut kd = Records { records: &RECORDS, env: &mut env };
        if hwbus::Locked.unbind(h, &mut kd, &mut Console).is_err() {
            return Err("the soft expander did not unbind through its record");
        }
        let gone = x.write(0);
        let back = hwbus::Locked.rebind(h, "gpio-soft", &mut kd, &mut Console);
        if gone != Out::err(outcome::NO_RESOURCE) {
            return Err("the unbound expander's capability did not answer NO_RESOURCE");
        }
        if !back || chip(n).map(|c| c.read(PIN)) != Some(Ok(0)) {
            return Err("the expander did not come back under its number with its state reset");
        }
        if x.set_dir(gpio::DIR_OUTPUT) != Out::ok(()) || x.write(0) != Out::ok(()) {
            return Err("the expander is not driven after its rebind");
        }
        crate::kprintln!("[KTEST] gpio: two controllers, one interface; controller {}'s capability left controller 0 alone", n);
        Ok(())
    }
}

#[cfg(feature = "inspect")]
fn state_name(s: State) -> &'static str {
    match s {
        State::Free => "free",
        State::Detected => "detected",
        State::Probing => "probing",
        State::Bound => "bound",
        State::ProbeFailed => "probe-failed",
        State::Unbound => "unbound",
        State::NotAdmitted => "not-admitted",
        State::Unmatched => "unmatched",
        State::Leaving => "leaving",
    }
}

/// A device the tree lists, and its nodes that change.
#[cfg(feature = "inspect")]
#[derive(Clone, Copy)]
struct Listed {
    h: u32,
    state: azos_inspect::NodeId,
    driver: azos_inspect::NodeId,
    windows: azos_inspect::NodeId,
}

#[cfg(feature = "inspect")]
static TREE: azos_sync::SpinLock<[Option<Listed>; hwbus::MAX_DEVICES]> =
    azos_sync::SpinLock::new([None; hwbus::MAX_DEVICES]);

/// Text of up to `N` bytes, made in place.
#[cfg(feature = "inspect")]
struct Short<const N: usize = 48> {
    b: [u8; N],
    n: usize,
}

#[cfg(feature = "inspect")]
impl<const N: usize> core::fmt::Write for Short<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let s = s.as_bytes();
        if self.n + s.len() > self.b.len() {
            return Err(core::fmt::Error);
        }
        self.b[self.n..self.n + s.len()].copy_from_slice(s);
        self.n += s.len();
        Ok(())
    }
}

#[cfg(feature = "inspect")]
impl Short {
    fn of(v: impl core::fmt::Display) -> Short {
        let mut s = Short { b: [0; 48], n: 0 };
        let _ = write!(s, "{}", v);
        s
    }
}

/// Room for a number and a length of up to 13 digits for each of the six BARs a function can have.
#[cfg(feature = "inspect")]
const WINDOWS_TEXT: usize = 96;

/// `<number>:<bytes>` of each window ring 3 may map now, separated by spaces.
#[cfg(feature = "inspect")]
fn windows_text(bus: &hwbus::Bus, h: hwbus::Handle) -> Short<WINDOWS_TEXT> {
    let mut all = Short { b: [0; WINDOWS_TEXT], n: 0 };
    for (n, bytes) in bus.user_windows(h) {
        let sep = if all.n == 0 { "" } else { " " };
        // Whole or not at all: a cut length would be another length.
        if all.write_str(Short::of(format_args!("{sep}{n}:{bytes}")).as_str()).is_err() {
            break;
        }
    }
    all
}

#[cfg(feature = "inspect")]
impl<const N: usize> Short<N> {
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.b[..self.n]).unwrap_or("?")
    }
}

/// `devices/<handle>/{name, identity, state, driver, base, windows, irq}`, one
/// directory per device the bus holds when the tree is built: the handle is
/// the device's bus handle (its slot and generation), the identity says what the device is
/// (`pci:1af4:1041`, `dt:ns16550a`, `virtio:2`). `state`, `driver` and `windows`
/// ([`windows_text`]) are rewritten at each refresh.
#[cfg(feature = "inspect")]
pub(crate) fn inspect_build(
    b: &mut azos_inspect::Builder<'_, '_>,
    root: azos_inspect::NodeId,
) -> Result<(), azos_inspect::Error> {
    struct Dev {
        name: Short,
        ident: Short,
        base: u64,
        irq: u32,
    }
    // Copy one device per lock acquisition to keep a full bus table off the kernel stack.
    TREE.lock_irqsave().fill(None);
    let dir = b.dir(root, "devices")?;
    let mut n = 0;
    for i in 0..hwbus::MAX_DEVICES {
        let Some((h, d)) = hwbus::with(|bus| {
            let h = bus.at(i)?;
            bus.get(h).map(|s| (h.0, Dev {
                name: Short::of(s.dev.name.as_str()),
                ident: Short::of(Ident(&s.dev)),
                base: s.dev.base,
                irq: s.dev.irq,
            }))
        }) else {
            continue;
        };
        let node = b.dir(dir, Short::of(h).as_str())?;
        b.string(node, "name", d.name.n.max(1), d.name.as_str())?;
        b.string(node, "identity", d.ident.n.max(1), d.ident.as_str())?;
        let state = b.string(node, "state", 12, "")?;
        let driver = b.string(node, "driver", 40, "")?;
        b.u64(node, "base", d.base)?;
        let windows = b.string(node, "windows", WINDOWS_TEXT, "")?;
        b.u64(node, "irq", d.irq as u64)?;
        TREE.lock_irqsave()[n] = Some(Listed { h, state, driver, windows });
        n += 1;
    }
    Ok(())
}

/// Rewrite each listed device's `state` and `driver`; the values that were
/// not published.
#[cfg(feature = "inspect")]
pub(crate) fn inspect_refresh(w: &azos_inspect::Writer<'_>) -> u32 {
    // One device at a time, as the tree was built: the listed ones are a
    // prefix of the table, and each lock is held for one entry.
    let mut bad = 0;
    for i in 0..hwbus::MAX_DEVICES {
        let Some(at) = TREE.lock_irqsave()[i] else { break };
        let h = hwbus::Handle(at.h);
        let Some((st, drv, wins)) = hwbus::with(|bus| {
            bus.get(h).map(|s| (state_name(s.state), Short::of(BindingName(&s.binding)), windows_text(bus, h)))
        }) else {
            bad += w.set_str(at.state, "removed").is_err() as u32;
            bad += w.set_str(at.driver, "-").is_err() as u32;
            bad += w.set_str(at.windows, "").is_err() as u32;
            continue;
        };
        bad += w.set_str(at.state, st).is_err() as u32;
        bad += w.set_str(at.driver, drv.as_str()).is_err() as u32;
        bad += w.set_str(at.windows, wins.as_str()).is_err() as u32;
    }
    bad
}
