// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests of `azos_hwbus`: patterns, the match tables, the bind policy and
//! the bus lifecycle (add, bind, unbind, rebind, reconcile).
//!
//! Canary discipline: the policy rows below FAIL when the crate is built with
//! `--features policy-canary` (topology-only then admits like auto); the
//! duplicate-id rows build the conflict `build.rs` refuses and assert the
//! check finds it, so the check is shown to bite. The driver-record rows
//! (`records.rs`) fail with `--features leak-canary` (a record whose unbind
//! leaves the interrupt line bound) and `--features unbind-canary` (the bus
//! takes an unbind on the driver's word). The per-class module-set row fails
//! with `--features module-set-canary` (the set is the whole bus's), and the
//! bus-master rows with `--features linux-dma-master-canary` (a Linux driver
//! is handed a DMA master), and the one-device-per-class row with
//! `--features linux-class-served-canary`.

#![cfg(test)]

use azos_hwbus::pattern::first_overlap;
use azos_hwbus::*;
use azos_lx_ids::LINUX;

mod claims;
mod ids;
mod records;

// ── Fixtures ────────────────────────────────────────────────────────────

pub(crate) const NATIVE_FIX: &[NativeEntry] = &[
    NativeEntry { pattern: Pattern::Virtio(2), driver: "virtio-blk", boot: false },
    NativeEntry { pattern: Pattern::Virtio(1), driver: "virtio-net", boot: false },
    NativeEntry { pattern: Pattern::pci(0x1af4, 0x1041), driver: "virtio-net-pci", boot: false },
    NativeEntry { pattern: Pattern::pci_class(0x010802, 0xffffff), driver: "nvme", boot: false },
    NativeEntry { pattern: Pattern::Dt("ns16550a"), driver: "uart", boot: true },
];

/// The PCI ids are bus masters, which no Linux driver is given; the two
/// device-tree ids are `compatible`s the masters table lists as peripherals,
/// which a Linux driver may take; `vendor,sensor-x` is one nobody classified,
/// so a master.
pub(crate) const LINUX_FIX: &[ForeignEntry] = &[
    ForeignEntry { pattern: Pattern::pci(0x8086, 0x1234), class: "net", module: "e1000x" },
    ForeignEntry { pattern: Pattern::pci_class(0x0c0330, 0xffffff), class: "usb", module: "xhci-pci" },
    ForeignEntry { pattern: Pattern::Dt("azos,lx-test"), class: "iio", module: "sensor-a" },
    ForeignEntry { pattern: Pattern::Dt("azos,lx-xz"), class: "iio", module: "sensor-b" },
    ForeignEntry { pattern: Pattern::Dt("vendor,sensor-x"), class: "iio", module: "sensor-x" },
    ForeignEntry { pattern: Pattern::Dt("sony,imx219"), class: "media", module: "imx219" },
];

fn pci(vendor: u16, device: u16, class: u32, slot: u8) -> Device {
    Device::pci(PciId { bus: 0, device: slot, function: 0, vendor, device_id: device, class })
}

pub(crate) fn virtio(id: u32, base: u64) -> Device {
    Device::virtio_mmio(base, 0x1000, 0, id)
}

fn dt(compat: &[u8], name: &str) -> Device {
    Device::dt(name, compat, 0x1000_0000, 0x1000, 10)
}

#[derive(Default)]
pub(crate) struct Recorder {
    pub(crate) lines: Vec<String>,
}

impl Sink for Recorder {
    fn event(&mut self, ev: &Event<'_>) {
        self.lines.push(match ev {
            Event::Added { dev, .. } => format!("added {}", dev.name.as_str()),
            Event::Bound { dev, choice, .. } => match choice {
                Choice::Native(n) => format!("bound {} native {}", dev.name.as_str(), n),
                Choice::Foreign { class, .. } => format!("bound {} linux {}", dev.name.as_str(), class),
            },
            Event::ProbeFailed { dev, driver, err, .. } => {
                format!("probe-failed {} {} {:?}", dev.name.as_str(), driver, err)
            }
            Event::NotAdmitted { dev, natural, why, .. } => format!(
                "not-admitted {} natural={} why={:?}",
                dev.name.as_str(),
                match natural {
                    Some(Choice::Native(n)) => n.to_string(),
                    Some(Choice::Foreign { class, .. }) => format!("linux:{class}"),
                    None => "none".into(),
                },
                why
            ),
            Event::Unmatched { dev, .. } => format!("unmatched {}", dev.name.as_str()),
            Event::Unbound { dev, was, .. } => format!("unbound {} {:?}", dev.name.as_str(), was),
            Event::UnbindRefused { dev, driver, .. } => format!("unbind-refused {} {}", dev.name.as_str(), driver),
            Event::UnbindLeaked { dev, driver, held, .. } => {
                format!("unbind-leaked {} {} {:?}", dev.name.as_str(), driver, held)
            }
            Event::SuspendRefused { dev, driver, err, .. } => {
                format!("suspend-refused {} {} {:?}", dev.name.as_str(), driver, err)
            }
            Event::ResumeFailed { dev, driver, err, .. } => {
                format!("resume-failed {} {} {:?}", dev.name.as_str(), driver, err)
            }
            Event::Removed { dev, held, .. } => format!("removed {} held={held}", dev.name.as_str()),
        });
    }
}

/// Scripted drivers: probe succeeds unless the driver is listed in `fail`,
/// `busy` drivers serve one device, unknown names are refused.
#[derive(Default)]
struct Fake {
    known: Vec<&'static str>,
    fail: Vec<&'static str>,
    busy_after_one: Vec<&'static str>,
    /// Drivers that refuse to let go of a device.
    stuck: Vec<&'static str>,
    probed: Vec<(String, u32)>,
    removed: Vec<(String, u32)>,
}

impl Fake {
    fn with(known: &[&'static str]) -> Self {
        Fake { known: known.to_vec(), ..Default::default() }
    }
}

impl Drivers for Fake {
    fn probe(&mut self, driver: &str, h: Handle, _dev: &Device) -> Result<(), ProbeError> {
        if !self.known.contains(&driver) {
            return Err(ProbeError::NoSuchDriver);
        }
        if self.fail.contains(&driver) {
            return Err(ProbeError::Failed);
        }
        if self.busy_after_one.contains(&driver) && self.probed.iter().any(|(d, _)| d == driver) {
            return Err(ProbeError::Busy);
        }
        self.probed.push((driver.to_string(), h.0));
        Ok(())
    }
    fn remove(&mut self, driver: &str, h: Handle, _dev: &Device) -> Result<(), ProbeError> {
        self.removed.push((driver.to_string(), h.0));
        if self.stuck.contains(&driver) { Err(ProbeError::Busy) } else { Ok(()) }
    }
}

pub(crate) fn rules<'a>(rows: &'a [Row<'a>], policy: Policy) -> Rules<'a> {
    Rules::new(NATIVE_FIX, rows, policy).with_foreign(LINUX_FIX, false)
}

const ALL: &[&str] = &["virtio-blk", "virtio-net", "virtio-net-pci", "nvme", "uart", "other-net"];

// ── Patterns ────────────────────────────────────────────────────────────

#[test]
fn selectors_parse() {
    assert_eq!(Pattern::parse("pci:1af4:1041"), Some(Pattern::pci(0x1af4, 0x1041)));
    assert_eq!(Pattern::parse("pci:1af4:*"), Some(Pattern::pci(0x1af4, ANY)));
    assert_eq!(Pattern::parse("pciclass:010802:ffffff"), Some(Pattern::pci_class(0x010802, 0xffffff)));
    assert_eq!(Pattern::parse("dt:sifive,plic-1.0.0"), Some(Pattern::Dt("sifive,plic-1.0.0")));
    assert_eq!(Pattern::parse("virtio:18"), Some(Pattern::Virtio(18)));
    assert_eq!(Pattern::parse("acpi:gpe0"), Some(Pattern::Acpi("gpe0")));
    for bad in ["acpi:", "acpi:\\_SB", "acpi:a b", "", "pci", "pci:1af4", "pci:zzzz:1", "pci:10000:1", "pciclass:1000000:1", "dt:", "dt:a b",
                "virtio:", "virtio:x", "virtio:99999999999", "usb:1:2", "pci:1af4:1041:7"] {
        assert_eq!(Pattern::parse(bad), None, "{bad:?} must not parse");
    }
}

/// A claim covers a device pattern only when no device of it falls outside the claim; overlapping is not enough.
#[test]
fn covers_is_narrower_than_overlaps() {
    let p = Pattern::pci;
    assert!(p(0x1af4, ANY).covers(&p(0x1af4, 0x1044)));
    assert!(p(0x1af4, ANY).overlaps(&p(0x1af4, 0x1044)) && !p(0x1af4, 0x1044).covers(&p(0x1af4, ANY)));
    assert!(!p(0x1af4, ANY).covers(&p(0x8086, 0x1044)));
    let nvme = Pattern::pci_class(0x010802, 0xffffff);
    let storage = Pattern::pci_class(0x010000, 0xff0000);
    assert!(storage.covers(&nvme) && !nvme.covers(&storage));
    assert!(!nvme.covers(&p(0x8086, 0x1234)), "an id says nothing of its class");
    assert!(Pattern::Virtio(4).covers(&Pattern::Virtio(4)) && !Pattern::Virtio(4).covers(&Pattern::Virtio(2)));
    assert!(Pattern::Dt("a,b").covers(&Pattern::Dt("a,b")) && !Pattern::Dt("a,b").covers(&Pattern::Dt("a,c")));
    assert!(!Pattern::Dt("a,b").covers(&Pattern::Virtio(4)));
}

#[test]
fn overlap_is_per_field_and_per_kind() {
    let p = Pattern::pci;
    assert!(p(0x8086, 0x1234).overlaps(&p(0x8086, 0x1234)));
    assert!(!p(0x8086, 0x1234).overlaps(&p(0x8086, 0x1235)));
    assert!(p(0x8086, ANY).overlaps(&p(0x8086, 0x1235)), "a wildcard device overlaps any device of the vendor");
    assert!(!p(0x8086, ANY).overlaps(&p(0x1af4, 0x1041)));
    // Class patterns overlap when no bit both of them test differs.
    assert!(Pattern::pci_class(0x010802, 0xffffff).overlaps(&Pattern::pci_class(0x010800, 0xffff00)));
    assert!(!Pattern::pci_class(0x010802, 0xffffff).overlaps(&Pattern::pci_class(0x0c0330, 0xffffff)));
    assert!(Pattern::Dt("a,b").overlaps(&Pattern::Dt("a,b")));
    // An id and a class are different claims, however a device could satisfy both.
    assert!(!p(0x1af4, 0x1041).overlaps(&Pattern::pci_class(0x0c0330, 0xffffff)));
    assert!(!Pattern::Dt("a,b").overlaps(&Pattern::Dt("a,c")));
    assert!(!Pattern::Dt("a,b").overlaps(&Pattern::Virtio(1)));
    assert!(!Pattern::Virtio(1).overlaps(&Pattern::pci(0x1af4, 0x1041)));
}

#[test]
fn a_device_matches_only_patterns_of_its_own_kind() {
    let nic = pci(0x1af4, 0x1041, 0x020000, 3);
    assert!(nic.matches(&Pattern::pci(0x1af4, 0x1041)));
    assert!(nic.matches(&Pattern::pci(0x1af4, ANY)));
    assert!(!nic.matches(&Pattern::pci(0x1af4, 0x1042)));
    assert!(!nic.matches(&Pattern::Virtio(1)), "virtio-mmio ids do not name a PCI function");
    let nvme = pci(0x8086, 0x5845, 0x010802, 4);
    assert!(nvme.matches(&Pattern::pci_class(0x010802, 0xffffff)));
    assert!(!nic.matches(&Pattern::pci_class(0x010802, 0xffffff)));
    let uart = dt(b"ns16550a\0", "uart@10000000");
    assert!(uart.matches(&Pattern::Dt("ns16550a")));
    assert!(!uart.matches(&Pattern::Dt("ns16550")), "a prefix is not a match");
    let v = virtio(2, 0x1000_2000);
    assert!(v.matches(&Pattern::Virtio(2)) && !v.matches(&Pattern::Virtio(1)));
    assert!(!v.matches(&Pattern::Dt("virtio,mmio")));
}

#[test]
fn device_compatible_keeps_order_and_drops_what_does_not_fit() {
    let d = dt(b"vendor,exact\0vendor,family\0generic\0", "n@0");
    assert_eq!(d.compatible().collect::<Vec<_>>(), ["vendor,exact", "vendor,family", "generic"]);
    // A list longer than COMPAT_LEN keeps the strings that fit whole.
    let mut long = Vec::new();
    for i in 0..30 {
        long.extend_from_slice(format!("vendor,chip-number-{i}\0").as_bytes());
    }
    let d = dt(&long, "n@0");
    let kept: Vec<_> = d.compatible().collect();
    assert!(!kept.is_empty() && kept.len() < 30);
    assert_eq!(kept[0], "vendor,chip-number-0");
    assert!(kept.iter().map(|s| s.len() + 1).sum::<usize>() <= COMPAT_LEN);
}

#[test]
fn names_are_cut_on_a_character_boundary() {
    let long = "é".repeat(NAME_LEN);
    let n = Name::new(&long);
    assert!(n.as_str().len() <= NAME_LEN && n.as_str().chars().all(|c| c == 'é'));
    assert_eq!(pci(1, 2, 0, 0x1f).name.as_str(), "00:1f.0");
    assert_eq!(virtio(1, 0x1000_1000).name.as_str(), "virtio@10001000");
}

#[test]
fn a_device_reaches_all_of_memory_until_a_mask_narrows_it() {
    for d in [pci(1, 2, 0, 3), virtio(1, 0x1000_1000), dt(b"vendor,a\0", "a@1"), Device::EMPTY] {
        assert_eq!(d.dma_mask, u64::MAX, "no mask recorded: no limit");
        let n = d.with_dma_mask(0xffff_ffff);
        assert_eq!(n.dma_mask, 0xffff_ffff);
        assert_eq!((n.base, n.size, n.irq), (d.base, d.size, d.irq), "only the mask changes");
    }
}

#[test]
fn a_device_declares_nothing_about_coherence_until_the_firmware_does() {
    for d in [pci(1, 2, 0, 3), virtio(1, 0x1000_1000), dt(b"vendor,a\0", "a@1"), Device::EMPTY] {
        assert!(!d.dma_coherent, "nothing declared: the platform default applies");
        let c = d.with_dma_coherent(true);
        assert!(c.dma_coherent);
        assert_eq!((c.base, c.size, c.irq, c.dma_mask), (d.base, d.size, d.irq, d.dma_mask), "only the flag changes");
        assert!(!c.with_dma_coherent(false).dma_coherent);
    }
}

/// **A device-tree node is a bus master by its DMA properties, or by what its
/// `compatible` names; only a listed peripheral is not, and a node nobody
/// classified is one.** The K1's USB host and the JH7110's controllers carry
/// no DMA property on their non-coherent SoCs.
///
/// **Canary.** `dt-unknown-peripheral-canary`: an unknown node reads as a
/// peripheral.
#[test]
fn a_dt_node_masters_the_bus_unless_it_is_a_known_peripheral() {
    let masters: [&[u8]; 12] = [
        b"spacemit,k1-dwc3\0snps,dwc3\0",
        b"starfive,jh7110-dwmac\0snps,dwmac-5.20\0",
        b"starfive,jh7110-mmc\0",
        b"snps,axi-dma-1.01a\0",
        b"starfive,jh7110-pcie\0",
        b"cdns,usb3\0",
        b"vivante,gc\0",
        b"qcom,sm8250-venus\0",
        b"qcom,geni-uart\0",
        b"qcom,geni-i2c\0",
        b"qcom,msm-uartdm-v1.4\0",
        b"vendor,never-heard-of-it\0",
    ];
    for c in masters {
        assert!(dt(c, "m@1").may_master_bus(), "{:?}", String::from_utf8_lossy(c));
    }
    let peripherals: [&[u8]; 6] =
        [b"arm,pl011\0arm,primecell\0", b"google,goldfish-rtc\0", b"arm,pl031\0", b"arm,pl061\0", b"snps,designware-i2c\0", b"sifive,test1\0sifive,test0\0syscon\0"];
    for c in peripherals {
        assert!(!dt(c, "p@1").may_master_bus(), "{:?}", String::from_utf8_lossy(c));
    }
    // A controller named anywhere in the list wins over a peripheral name.
    assert!(dt(b"vendor,uart-dma\0", "x@1").may_master_bus());
    assert_eq!(dt_role(["snps,dwc3"].into_iter()), DtRole::Master);
    assert_eq!(dt_role(["vendor,never-heard-of-it"].into_iter()), DtRole::Unknown);
}

/// **A peripheral is known by its whole `compatible`, not by a bare token:**
/// a vendor's `i2c`, `uart` or `serial` block may carry a DMA engine of its own
/// (Qualcomm GENI), so a name the table does not list masters the bus, and the
/// listed ones do not.
///
/// **Canary.** `dt-bare-token-canary`: `i2c` or `uart` in a name makes a
/// peripheral of it.
#[test]
fn a_bare_peripheral_token_in_a_compatible_does_not_make_a_peripheral() {
    for c in [&b"vendor,fast-i2c\0"[..], b"acme,uart\0", b"vendor,serial-engine\0", b"vendor,rtc-v2\0", b"vendor,gpio-wide\0"] {
        assert!(dt(c, "m@1").may_master_bus(), "{:?}", String::from_utf8_lossy(c));
        assert_eq!(dt_role([std::str::from_utf8(&c[..c.len() - 1]).unwrap()].into_iter()), DtRole::Unknown);
    }
    for c in [&b"snps,designware-i2c\0"[..], b"arm,pl011\0arm,primecell\0", b"ns16550a\0", b"spacemit,k1-i2c\0"] {
        assert!(!dt(c, "p@1").may_master_bus(), "{:?}", String::from_utf8_lossy(c));
    }
    // A listed name next to a controller token is still a master.
    assert_eq!(dt_role(["snps,designware-i2c", "qcom,geni-i2c"].into_iter()), DtRole::Master);
}

/// **A node is what its first, most specific, compatible says; a listed
/// generic fallback after an unknown specific name makes no peripheral.**
/// `"acme,uart-engine", "ns16550a"` is register-compatible with a 16550, which
/// says nothing about a DMA engine of its own.
///
/// **Canary.** `dt-fallback-canary`: a listed fallback anywhere decides.
#[test]
fn a_generic_fallback_after_an_unknown_specific_compatible_is_not_decisive() {
    assert!(dt(b"acme,uart-engine\0ns16550a\0", "m@1").may_master_bus());
    assert_eq!(dt_role(["acme,uart-engine", "ns16550a"].into_iter()), DtRole::Unknown);
    assert!(dt(b"acme,block\0sifive,test0\0syscon\0", "m@2").may_master_bus());
    assert!(!dt(b"ns16550a\0", "p@1").may_master_bus(), "alone, it is the node's own name");
    assert!(!dt(b"sifive,test1\0sifive,test0\0syscon\0", "p@2").may_master_bus(), "listed first");
    assert!(!dt(b"arm,pl011\0arm,primecell\0", "p@3").may_master_bus());
    assert_eq!(dt_role(["ns16550a", "qcom,geni-uart"].into_iter()), DtRole::Master, "a controller anywhere");
}

/// **A `compatible` that is cut or not UTF-8 classifies as unknown (a master):**
/// the string that was lost may be the controller token.
///
/// **Canary.** `dt-lossy-compatible-canary`: the kept strings alone decide.
#[test]
fn a_truncated_or_non_utf8_compatible_is_never_a_listed_peripheral() {
    let mut cut = b"ns16550a\0".to_vec();
    cut.extend_from_slice(&[b'a'; 90]);
    cut.extend_from_slice(b"\0snps,dwc3\0");
    assert!(dt(&cut, "m@1").may_master_bus(), "cut list");
    assert!(dt(b"ns16550a\0xhci\xff\0", "m@2").may_master_bus(), "non-UTF-8 string");
    assert!(dt(b"\xff\0ns16550a\0", "m@3").may_master_bus(), "non-UTF-8 first string");
    assert!(!dt(b"ns16550a\0", "p@1").may_master_bus(), "an intact listed node stays a peripheral");
}

/// **A peripheral that the firmware gave a DMA property is a master:** the
/// properties are the firmware's statement and outrank the table.
#[test]
fn a_peripheral_with_a_dma_property_is_a_master() {
    let uart = || dt(b"arm,pl011\0", "uart@1");
    assert!(!uart().may_master_bus());
    assert!(uart().with_dma_coherent(true).may_master_bus());
    assert!(uart().with_dma_declared(true, false).may_master_bus(), "dma-noncoherent");
    assert!(uart().with_dma_declared(false, true).may_master_bus(), "iommus");
    assert!(uart().with_dma_offset(0xc000_0000).may_master_bus(), "dma-ranges that moves it");
    assert!(uart().with_dma_mask(0xffff_ffff).may_master_bus(), "dma-ranges that limits it");
}

/// **A `dma-coherent` only a bus above the node carries makes no master; the
/// node's own does.** QEMU virt's root has `dma-coherent`: its pl031 RTC
/// stays a peripheral, an unknown device stays a master, and a node with the
/// property itself is a master.
///
/// **Canary.** `dt-inherited-coherent-canary`: the inherited flag makes a
/// master of the pl031.
#[test]
fn a_dma_coherent_inherited_from_a_bus_makes_no_master() {
    assert!(!dt(b"arm,pl031\0arm,primecell\0", "pl031@9010000").with_dma_coherence(true, false).may_master_bus());
    assert!(dt(b"arm,pl031\0arm,primecell\0", "pl031@9010000").with_dma_coherence(true, true).may_master_bus());
    assert!(dt(b"vendor,never-heard-of-it\0", "x@1").with_dma_coherence(true, false).may_master_bus());
    assert!(dt(b"vendor,never-heard-of-it\0", "x@1").with_dma_coherent(true).may_master_bus());
}

// ── Tables ──────────────────────────────────────────────────────────────

#[test]
fn the_generated_tables_have_no_id_in_both() {
    assert_eq!(first_conflict(NATIVE, LINUX), None, "the lx table's build refuses this build; so does this row");
    for e in NATIVE {
        assert!(!e.driver.is_empty());
    }
    for e in LINUX {
        assert!(!e.class.is_empty() && !e.module.is_empty());
    }
}

#[test]
fn the_conflict_check_finds_an_id_in_both_tables() {
    // Canary: the fixture the build check must refuse.
    let native = [NativeEntry { pattern: Pattern::pci(0x1af4, 0x1041), driver: "virtio-net-pci", boot: false }];
    let linux = [
        ForeignEntry { pattern: Pattern::pci(0x8086, 0x1234), class: "net", module: "a" },
        ForeignEntry { pattern: Pattern::pci(0x1af4, ANY), class: "net", module: "b" },
    ];
    assert_eq!(first_conflict(&native, &linux), Some((0, 1)));
    // Two class claims over the same class conflict too.
    let nvme_native = [NativeEntry { pattern: Pattern::pci_class(0x010802, 0xffffff), driver: "nvme", boot: false }];
    let nvme_linux = [ForeignEntry { pattern: Pattern::pci_class(0x010800, 0xffff00), class: "block", module: "nvme" }];
    assert_eq!(first_conflict(&nvme_native, &nvme_linux), Some((0, 0)));
    // And the same check over parsed text, as build.rs runs it.
    let a = ["dt:vendor,x", "virtio:3"];
    let b = ["virtio:4", "virtio:3"];
    let hit = first_overlap(&a, &b, |s| Pattern::parse(s).unwrap(), |s| Pattern::parse(s).unwrap());
    assert_eq!(hit, Some((1, 1)));
    assert_eq!(first_conflict(NATIVE_FIX, LINUX_FIX), None);
}

// ── Decision ────────────────────────────────────────────────────────────

#[test]
fn native_beats_linux_and_linux_covers_the_rest() {
    let native = [NativeEntry { pattern: Pattern::pci_class(0x0c0330, 0xffff00), driver: "xhci-native", boot: false }];
    let d = pci(0x1b36, 0x000d, 0x0c0330, 5);
    assert_eq!(natural(&d, &Rules::new(&native, &[], Policy::Auto).with_foreign(LINUX_FIX, false)), Some(Choice::Native("xhci-native")));
    assert_eq!(
        natural(&d, &Rules::new(&[], &[], Policy::Auto).with_foreign(LINUX_FIX, false)),
        Some(Choice::Foreign { class: "usb", module: "xhci-pci" })
    );
    assert_eq!(natural(&pci(0x10ec, 0x8168, 0x020000, 6), &Rules::new(NATIVE_FIX, &[], Policy::Auto).with_foreign(LINUX_FIX, false)), None);
}

#[test]
fn auto_binds_what_the_tables_match() {
    let d = virtio(2, 0x1000_2000);
    assert_eq!(
        decide(&d, &Rules::new(NATIVE_FIX, &[], Policy::Auto).with_foreign(LINUX_FIX, false)),
        Verdict::Bind(Choice::Native("virtio-blk"))
    );
    assert_eq!(decide(&virtio(99, 0x1000_3000), &Rules::new(NATIVE_FIX, &[], Policy::Auto).with_foreign(LINUX_FIX, false)), Verdict::Unmatched);
}

#[test]
fn topology_only_detects_everything_and_binds_nothing_unlisted() {
    // Canary: with `--features policy-canary` the policy admits, and this fails.
    let d = virtio(2, 0x1000_2000);
    assert_eq!(
        decide(&d, &Rules::new(NATIVE_FIX, &[], Policy::TopologyOnly).with_foreign(LINUX_FIX, false)),
        Verdict::NotAdmitted { natural: Some(Choice::Native("virtio-blk")), why: Refusal::NoRow }
    );
    // A device nothing names is just unmatched, in either policy.
    assert_eq!(
        decide(&virtio(99, 0x1000_3000), &Rules::new(NATIVE_FIX, &[], Policy::TopologyOnly).with_foreign(LINUX_FIX, false)),
        Verdict::Unmatched
    );
}

#[test]
fn what_the_kernel_booted_on_is_bound_whatever_the_policy_or_a_row_says() {
    let uart = dt(b"ns16550a\0", "uart@10000000");
    let refuse = [Row { select: Pattern::Dt("ns16550a"), admit: false, driver: None }];
    for rows in [&[][..], &refuse[..]] {
        for policy in [Policy::Auto, Policy::TopologyOnly] {
            assert_eq!(
                decide(&uart, &Rules::new(NATIVE_FIX, rows, policy).with_foreign(LINUX_FIX, false)),
                Verdict::Bind(Choice::Native("uart")),
                "{policy:?}, {} rows", rows.len()
            );
        }
    }
    // And through the bus: the UART is bound, hence not mappable by ring 3.
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    let h = bus.add(uart, &mut rec).unwrap();
    bus.bind_all(&rules(&refuse, Policy::TopologyOnly), &mut Fake::with(ALL), &mut rec);
    assert_eq!(bus.get(h).unwrap().state, State::Bound);
    assert_eq!(bus.user_window(h), None);
}

#[test]
fn a_row_admits_in_topology_only_mode() {
    let rows = [Row { select: Pattern::Virtio(2), admit: true, driver: None }];
    let blk = virtio(2, 0x1000_2000);
    let net = virtio(1, 0x1000_3000);
    assert_eq!(
        decide(&blk, &Rules::new(NATIVE_FIX, &rows, Policy::TopologyOnly).with_foreign(LINUX_FIX, false)),
        Verdict::Bind(Choice::Native("virtio-blk"))
    );
    assert_eq!(
        decide(&net, &Rules::new(NATIVE_FIX, &rows, Policy::TopologyOnly).with_foreign(LINUX_FIX, false)),
        Verdict::NotAdmitted { natural: Some(Choice::Native("virtio-net")), why: Refusal::NoRow },
        "a row admits what it selects and nothing else"
    );
}

#[test]
fn a_row_can_refuse_or_redirect_in_auto_mode() {
    let rows = [
        Row { select: Pattern::pci(0x1af4, 0x1041), admit: false, driver: None },
        Row { select: Pattern::Virtio(1), admit: true, driver: Some("other-net") },
    ];
    assert_eq!(
        decide(&pci(0x1af4, 0x1041, 0x020000, 3), &Rules::new(NATIVE_FIX, &rows, Policy::Auto).with_foreign(LINUX_FIX, false)),
        Verdict::NotAdmitted { natural: Some(Choice::Native("virtio-net-pci")), why: Refusal::Row }
    );
    assert_eq!(
        decide(&virtio(1, 0x1000_3000), &Rules::new(NATIVE_FIX, &rows, Policy::Auto).with_foreign(LINUX_FIX, false)),
        Verdict::Bind(Choice::Native("other-net"))
    );
    // A row that admits a device no table names, with no driver, has nothing to bind.
    let rows = [Row { select: Pattern::Virtio(99), admit: true, driver: None }];
    assert_eq!(decide(&virtio(99, 0x1000_3000), &Rules::new(NATIVE_FIX, &rows, Policy::Auto).with_foreign(LINUX_FIX, false)), Verdict::Unmatched);
}

#[test]
fn the_first_matching_row_wins() {
    let rows = [
        Row { select: Pattern::Virtio(1), admit: false, driver: None },
        Row { select: Pattern::Virtio(1), admit: true, driver: None },
    ];
    assert!(matches!(
        decide(&virtio(1, 0x1000_3000), &Rules::new(NATIVE_FIX, &rows, Policy::Auto).with_foreign(LINUX_FIX, false)),
        Verdict::NotAdmitted { why: Refusal::Row, .. }
    ));
}

/// A Linux driver is never given a device that may master the bus, whatever
/// the policy or a row says: a PCI function, a virtio transport, a device-tree
/// node with DMA properties or one nobody classified. The refusal says why.
/// A listed peripheral is bound to its Linux driver.
///
/// Canary `linux-dma-master-canary`: the masters are bound, and this fails.
#[test]
fn a_linux_driver_is_never_given_a_bus_master() {
    const VIRTIO_LINUX: &[ForeignEntry] = &[ForeignEntry { pattern: Pattern::Virtio(5), class: "vio", module: "vio-x" }];
    let master = |d: &Device, select: Pattern<'static>, linux: &'static [ForeignEntry], c: Choice<'static>| {
        let admit = [Row { select, admit: true, driver: None }];
        for (rows, policy) in [(&[][..], Policy::Auto), (&admit[..], Policy::Auto), (&admit[..], Policy::TopologyOnly)] {
            assert_eq!(
                decide(d, &Rules::new(NATIVE_FIX, rows, policy).with_foreign(linux, false)),
                Verdict::NotAdmitted { natural: Some(c), why: Refusal::ForeignBusMaster },
                "{:?} under {policy:?} with {} rows", d.name, rows.len()
            );
        }
    };
    let e1000 = Choice::Foreign { class: "net", module: "e1000x" };
    master(&pci(0x8086, 0x1234, 0x020000, 4), Pattern::pci(0x8086, 0x1234), LINUX_FIX, e1000);
    let xhci = Choice::Foreign { class: "usb", module: "xhci-pci" };
    master(&pci(0x1b36, 0x000d, 0x0c0330, 5), Pattern::pci(0x1b36, 0x000d), LINUX_FIX, xhci);
    master(&virtio(5, 0x1000_4000), Pattern::Virtio(5), VIRTIO_LINUX, Choice::Foreign { class: "vio", module: "vio-x" });
    let unknown = Choice::Foreign { class: "iio", module: "sensor-x" };
    master(&dt(b"vendor,sensor-x\0", "sx@1"), Pattern::Dt("vendor,sensor-x"), LINUX_FIX, unknown);
    let dma = dt(b"azos,lx-test\0", "sa@2").with_dma_declared(true, false);
    master(&dma, Pattern::Dt("azos,lx-test"), LINUX_FIX, Choice::Foreign { class: "iio", module: "sensor-a" });
    assert_eq!(
        decide(&dt(b"azos,lx-test\0", "sa@1"), &Rules::new(NATIVE_FIX, &[], Policy::Auto).with_foreign(LINUX_FIX, false)),
        Verdict::Bind(Choice::Foreign { class: "iio", module: "sensor-a" }),
        "a listed peripheral is a Linux driver's"
    );
    // A native driver for a bus master is not this rule's business.
    assert_eq!(decide(&virtio(1, 0x1000_3000), &Rules::new(NATIVE_FIX, &[], Policy::Auto).with_foreign(LINUX_FIX, false)), Verdict::Bind(Choice::Native("virtio-net")));
}

// ── The bus ─────────────────────────────────────────────────────────────

fn populated() -> (Bus, Recorder, Vec<Handle>) {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    let hs = vec![
        bus.add(dt(b"ns16550a\0", "uart@10000000"), &mut rec).unwrap(),
        bus.add(virtio(2, 0x1000_2000), &mut rec).unwrap(),
        bus.add(virtio(1, 0x1000_3000), &mut rec).unwrap(),
        bus.add(pci(0x8086, 0x1234, 0x020000, 4), &mut rec).unwrap(),
        bus.add(pci(0x1b36, 0x000d, 0x0c0330, 5), &mut rec).unwrap(),
        bus.add(Device::dt("rtc@101000", b"vendor,rtc\0", 0x10_1000, 0x1000, 11), &mut rec).unwrap(),
    ];
    (bus, rec, hs)
}

#[test]
fn bind_all_in_auto_mode_binds_native_then_linux_and_reports_the_rest() {
    let (mut bus, mut rec, hs) = populated();
    let sensor = bus.add(dt(b"azos,lx-test\0", "sensor@1"), &mut rec).unwrap();
    let mut drv = Fake::with(ALL);
    bus.bind_all(&rules(&[], Policy::Auto), &mut drv, &mut rec);
    assert_eq!(bus.get(hs[0]).unwrap().state, State::Bound);
    assert_eq!(bus.get(hs[1]).unwrap().binding, Binding::Native(Name::new("virtio-blk")));
    assert!(matches!(bus.get(sensor).unwrap().binding, Binding::Foreign { class, .. } if class.as_str() == "iio"));
    // The PCI functions a Linux table names master the bus: refused, and said so.
    for (i, class) in [(3, "net"), (4, "usb")] {
        assert_eq!(bus.get(hs[i]).unwrap().state, State::NotAdmitted, "device {i}");
        let name = bus.get(hs[i]).unwrap().dev.name;
        let line = format!("not-admitted {} natural=linux:{class} why=ForeignBusMaster", name.as_str());
        assert!(rec.lines.contains(&line), "{line} not in {:?}", rec.lines);
    }
    assert_eq!(bus.get(hs[5]).unwrap().state, State::Unmatched);
    // Only the native drivers were probed, once each.
    assert_eq!(drv.probed.len(), 3);
    assert!(bus.foreign_class_bound("iio").is_some());
    assert!(!bus.foreign_class_bound("usb").is_some() && !bus.foreign_class_bound("net").is_some(), "a refused bus master launches no server");
    assert!(rec.lines.iter().any(|l| l == "unmatched rtc@101000"));
}

fn wanted(bus: &Bus, class: &str) -> Vec<String> {
    let mut out = [Name::EMPTY; 8];
    let n = bus.foreign_modules_wanted(class, &mut out);
    out[..n].iter().map(|m| m.as_str().to_string()).collect()
}

#[test]
fn a_class_wants_the_leaves_of_its_admitted_devices_once_each() {
    let (mut bus, mut rec, _) = populated();
    let a = bus.add(dt(b"azos,lx-test\0", "sensor@1"), &mut rec).unwrap();
    let b = bus.add(dt(b"azos,lx-xz\0", "sensor@2"), &mut rec).unwrap();
    let again = bus.add(dt(b"azos,lx-test\0", "sensor@3"), &mut rec).unwrap();
    let master = bus.add(dt(b"vendor,sensor-x\0", "sensor@4"), &mut rec).unwrap();
    bus.add(dt(b"sony,imx219\0", "camera@10"), &mut rec).unwrap();
    let mut drv = Fake::with(ALL);
    bus.bind_all(&rules(&[], Policy::Auto), &mut drv, &mut rec);
    assert_eq!(wanted(&bus, "iio"), ["sensor-a", "sensor-b"], "two devices of one leaf want it once; a bus master or another class adds none");
    assert_eq!(wanted(&bus, "media"), ["imx219"]);
    assert!(wanted(&bus, "net").is_empty(), "the PCI NIC masters the bus: no Linux leaf is justified by it");
    assert!(wanted(&bus, "usb").is_empty());
    assert!(wanted(&bus, "snd").is_empty(), "no id of the class matched");
    assert!(matches!(bus.get(a).unwrap().binding, Binding::Foreign { module, .. } if module.as_str() == "sensor-a"));
    assert!(matches!(bus.get(b).unwrap().binding, Binding::Foreign { module, .. } if module.as_str() == "sensor-b"));
    assert!(matches!(bus.get(again).unwrap().binding, Binding::Foreign { module, .. } if module.as_str() == "sensor-a"));
    assert_eq!(bus.get(master).unwrap().state, State::NotAdmitted);
}

/// With one Linux server per device (Kconfig `LX_SERVER_PER_DEVICE`) a class
/// has one server serving one device: the first device of the class binds,
/// a second is refused and recorded (`ClassServed`), not bound to a server
/// that will never drive it, and it is bound once the first lets go. Another
/// class is not affected. Without the option both bind.
///
/// Canary `linux-class-served-canary`: the second device is bound, and this fails.
#[test]
fn with_one_server_per_device_a_second_device_of_a_class_is_refused_and_recorded() {
    let per_device = |rows| Rules { foreign_per_device: true, ..rules(rows, Policy::Auto) };
    let (mut bus, mut rec, _) = populated();
    let a = bus.add(dt(b"azos,lx-test\0", "sensor@1"), &mut rec).unwrap();
    let b = bus.add(dt(b"azos,lx-xz\0", "sensor@2"), &mut rec).unwrap();
    let cam = bus.add(dt(b"sony,imx219\0", "camera@10"), &mut rec).unwrap();
    let mut drv = Fake::with(ALL);
    bus.bind_all(&per_device(&[]), &mut drv, &mut rec);
    assert_eq!(bus.get(a).unwrap().state, State::Bound);
    assert_eq!(bus.get(b).unwrap().state, State::NotAdmitted, "a second device of the class was bound to nothing");
    assert!(rec.lines.contains(&"not-admitted sensor@2 natural=linux:iio why=ClassServed".to_string()), "{:?}", rec.lines);
    assert_eq!(bus.get(cam).unwrap().state, State::Bound, "another class has its own server");
    assert_eq!(wanted(&bus, "iio"), ["sensor-a"]);
    // The same rules again change nothing and say nothing.
    let said = rec.lines.len();
    bus.reconcile(&per_device(&[]), &mut drv, &mut rec);
    assert_eq!((bus.get(a).unwrap().state, bus.get(b).unwrap().state, rec.lines.len()), (State::Bound, State::NotAdmitted, said));
    // A row that refuses the first device frees the class for the second.
    let refuse_a = [Row { select: Pattern::Dt("azos,lx-test"), admit: false, driver: None }];
    bus.reconcile(&per_device(&refuse_a), &mut drv, &mut rec);
    assert_eq!((bus.get(a).unwrap().state, bus.get(b).unwrap().state), (State::NotAdmitted, State::Bound));
    assert_eq!(wanted(&bus, "iio"), ["sensor-b"]);
    // Without the option both devices of the class bind.
    let (mut bus, mut rec, _) = populated();
    let a = bus.add(dt(b"azos,lx-test\0", "sensor@1"), &mut rec).unwrap();
    let b = bus.add(dt(b"azos,lx-xz\0", "sensor@2"), &mut rec).unwrap();
    bus.bind_all(&rules(&[], Policy::Auto), &mut drv, &mut rec);
    assert_eq!((bus.get(a).unwrap().state, bus.get(b).unwrap().state), (State::Bound, State::Bound));
}

/// When the kernel refuses a Linux class's module list whole (longer than
/// one server is handed), the class's devices are taken back: not shown
/// bound, each reported as not admitted for that reason (the kernel records
/// it), and no leaf of the class is wanted any more. Another class keeps its
/// devices. The next decision binds them again.
///
/// Canary `module-list-refusal-canary`: the devices stay shown bound with
/// nothing said, and this fails.
#[test]
fn a_class_whose_module_list_is_refused_has_its_devices_taken_back_and_recorded() {
    let (mut bus, mut rec, _) = populated();
    let a = bus.add(dt(b"azos,lx-test\0", "sensor@1"), &mut rec).unwrap();
    let b = bus.add(dt(b"azos,lx-xz\0", "sensor@2"), &mut rec).unwrap();
    let cam = bus.add(dt(b"sony,imx219\0", "camera@10"), &mut rec).unwrap();
    let mut drv = Fake::with(ALL);
    let r = rules(&[], Policy::Auto);
    bus.bind_all(&r, &mut drv, &mut rec);
    assert_eq!(bus.refuse_foreign_class("iio", &r, &mut rec), 2);
    for (h, name) in [(a, "sensor@1"), (b, "sensor@2")] {
        assert_eq!(bus.get(h).unwrap().state, State::NotAdmitted, "{name} is still shown bound");
        let line = format!("not-admitted {name} natural=linux:iio why=ModuleList");
        assert!(rec.lines.contains(&line), "{line} not in {:?}", rec.lines);
    }
    assert!(wanted(&bus, "iio").is_empty() && !bus.foreign_class_bound("iio").is_some());
    assert_eq!(bus.get(cam).unwrap().state, State::Bound, "another class lost its device");
    assert_eq!(Refusal::ModuleList.code(), 5);
    bus.reconcile(&r, &mut drv, &mut rec);
    assert_eq!((bus.get(a).unwrap().state, bus.get(b).unwrap().state), (State::Bound, State::Bound));
}

#[test]
fn a_device_the_rows_do_not_admit_adds_no_leaf() {
    let (mut bus, mut rec, _) = populated();
    bus.add(dt(b"azos,lx-test\0", "sensor@1"), &mut rec).unwrap();
    bus.add(dt(b"azos,lx-xz\0", "sensor@2"), &mut rec).unwrap();
    let mut drv = Fake::with(ALL);
    let rows = [Row { select: Pattern::Dt("azos,lx-test"), admit: true, driver: None }];
    bus.bind_all(&rules(&rows, Policy::TopologyOnly), &mut drv, &mut rec);
    assert_eq!(wanted(&bus, "iio"), ["sensor-a"], "the refused leaf is not wanted");
    assert!(wanted(&bus, "usb").is_empty());
}

#[test]
fn a_leaf_that_changes_inside_one_class_is_rebound_by_reconcile() {
    let (mut bus, mut rec, _) = populated();
    let s = bus.add(dt(b"azos,lx-test\0", "sensor@1"), &mut rec).unwrap();
    let mut drv = Fake::with(ALL);
    bus.bind_all(&rules(&[], Policy::Auto), &mut drv, &mut rec);
    assert_eq!(wanted(&bus, "iio"), ["sensor-a"]);
    const OTHER: &[ForeignEntry] = &[ForeignEntry { pattern: Pattern::Dt("azos,lx-test"), class: "iio", module: "sensor-c" }];
    let r = Rules::new(NATIVE_FIX, &[], Policy::Auto).with_foreign(OTHER, false);
    bus.reconcile(&r, &mut drv, &mut rec);
    assert_eq!(wanted(&bus, "iio"), ["sensor-c"], "same class, new leaf: the binding follows the table");
    assert!(matches!(bus.get(s).unwrap().state, State::Bound));
}

#[test]
fn bind_all_in_topology_only_mode_binds_only_the_rows_and_says_the_rest() {
    let (mut bus, mut rec, hs) = populated();
    let mut drv = Fake::with(ALL);
    let rows = [Row { select: Pattern::Virtio(2), admit: true, driver: None }];
    bus.bind_all(&rules(&rows, Policy::TopologyOnly), &mut drv, &mut rec);
    assert_eq!(bus.get(hs[1]).unwrap().state, State::Bound);
    assert_eq!(bus.get(hs[0]).unwrap().state, State::Bound, "the UART is the kernel's, a boot entry");
    for i in [2, 3, 4] {
        assert_eq!(bus.get(hs[i]).unwrap().state, State::NotAdmitted, "device {i}");
    }
    assert_eq!(bus.get(hs[5]).unwrap().state, State::Unmatched);
    assert_eq!(drv.probed.len(), 2, "the UART and the admitted disk; unadmitted drivers start nothing");
    assert!(!bus.foreign_class_bound("usb").is_some(), "a Linux id that matched but was not admitted launches no server");
    assert!(rec.lines.contains(&"not-admitted 00:05.0 natural=linux:usb why=NoRow".to_string()));
}

#[test]
fn an_unknown_or_failing_driver_is_a_probe_failure_not_a_bind() {
    let (mut bus, mut rec, hs) = populated();
    let mut drv = Fake::with(&["virtio-blk"]);
    drv.fail.push("virtio-blk");
    bus.bind_all(&rules(&[], Policy::Auto), &mut drv, &mut rec);
    assert_eq!(bus.get(hs[1]).unwrap().state, State::ProbeFailed);
    assert_eq!(bus.get(hs[2]).unwrap().state, State::ProbeFailed, "virtio-net is not linked into this fake");
    assert_eq!(bus.get(hs[1]).unwrap().binding, Binding::None);
    assert!(rec.lines.contains(&"probe-failed virtio@10002000 virtio-blk Failed".to_string()));
    assert!(rec.lines.contains(&"probe-failed virtio@10003000 virtio-net NoSuchDriver".to_string()));
}

#[test]
fn a_single_device_driver_bound_twice_leaves_the_second_device_unbound() {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    let a = bus.add(virtio(2, 0x1000_2000), &mut rec).unwrap();
    let b = bus.add(virtio(2, 0x1000_4000), &mut rec).unwrap();
    let mut drv = Fake::with(ALL);
    drv.busy_after_one.push("virtio-blk");
    bus.bind_all(&rules(&[], Policy::Auto), &mut drv, &mut rec);
    assert_eq!(bus.get(a).unwrap().state, State::Bound);
    assert_eq!(bus.get(b).unwrap().state, State::ProbeFailed);
}

#[test]
fn unbind_releases_the_driver_and_keeps_the_device() {
    let (mut bus, mut rec, hs) = populated();
    let mut drv = Fake::with(ALL);
    bus.bind_all(&rules(&[], Policy::Auto), &mut drv, &mut rec);
    assert_eq!(bus.unbind(hs[1], &mut drv, &mut rec), Ok(()));
    assert_eq!(drv.removed, [("virtio-blk".to_string(), hs[1].0)]);
    assert_eq!(bus.get(hs[1]).unwrap().state, State::Unbound);
    assert_eq!(bus.unbind(hs[1], &mut drv, &mut rec), Err(UnbindError::NotBound), "a second unbind has nothing to release");
    assert_eq!(bus.unbind(hs[5], &mut drv, &mut rec), Err(UnbindError::NotBound), "an unmatched device was never bound");
}

#[test]
fn a_driver_that_will_not_let_go_keeps_its_device() {
    let (mut bus, mut rec, hs) = populated();
    let mut drv = Fake::with(ALL);
    drv.stuck.push("virtio-blk");
    bus.bind_all(&rules(&[], Policy::Auto), &mut drv, &mut rec);
    assert_eq!(bus.unbind(hs[1], &mut drv, &mut rec), Err(UnbindError::Refused));
    assert_eq!(bus.get(hs[1]).unwrap().state, State::Bound);
    assert_eq!(bus.get(hs[1]).unwrap().binding, Binding::Native(Name::new("virtio-blk")));
    assert!(rec.lines.contains(&"unbind-refused virtio@10002000 virtio-blk".to_string()));
    assert_eq!(bus.user_window(hs[1]), None, "still the kernel's");
    // A rebind through a stuck driver does not happen either, and a topology
    // that no longer admits the disk leaves it bound.
    assert!(!bus.rebind(hs[1], "other-net", &mut drv, &mut rec));
    assert_eq!(bus.get(hs[1]).unwrap().binding, Binding::Native(Name::new("virtio-blk")));
    let rows = [Row { select: Pattern::Virtio(2), admit: false, driver: None }];
    bus.reconcile(&rules(&rows, Policy::Auto), &mut drv, &mut rec);
    assert_eq!(bus.get(hs[1]).unwrap().state, State::Bound);
}

#[test]
fn bind_where_binds_in_stages() {
    let (mut bus, mut rec, hs) = populated();
    let mut drv = Fake::with(ALL);
    let r = rules(&[], Policy::Auto);
    // First stage: only the disk.
    bus.bind_where(&r, &mut drv, &mut rec, &|_, v| matches!(v, Verdict::Bind(Choice::Native("virtio-blk"))));
    assert_eq!(bus.get(hs[1]).unwrap().state, State::Bound);
    assert_eq!(bus.get(hs[0]).unwrap().state, State::Detected, "the rest wait for their stage");
    assert_eq!(bus.get(hs[5]).unwrap().state, State::Detected, "an unmatched device is settled by the last stage only");
    assert_eq!(drv.probed.len(), 1);
    // The last stage takes everything still detected.
    bus.bind_all(&r, &mut drv, &mut rec);
    assert!(bus.iter().all(|(_, s)| s.state != State::Detected));
    assert_eq!(drv.probed.len(), 3, "the disk is not probed twice");
}

#[test]
fn rebind_swaps_the_driver() {
    let (mut bus, mut rec, hs) = populated();
    let mut drv = Fake::with(ALL);
    bus.bind_all(&rules(&[], Policy::Auto), &mut drv, &mut rec);
    assert!(bus.rebind(hs[2], "other-net", &mut drv, &mut rec));
    assert_eq!(bus.get(hs[2]).unwrap().binding, Binding::Native(Name::new("other-net")));
    assert_eq!(drv.removed.last().unwrap().0, "virtio-net");
    // A driver that is not linked leaves the device unbound, not half-bound.
    assert!(!bus.rebind(hs[2], "nonexistent", &mut drv, &mut rec));
    assert_eq!(bus.get(hs[2]).unwrap().state, State::ProbeFailed);
    assert_eq!(bus.get(hs[2]).unwrap().binding, Binding::None);
}

#[test]
fn reconcile_applies_a_later_topology_to_devices_the_first_one_bound() {
    // The built-in topology (no rows, auto) binds; the signed one arrives and
    // refuses the NIC, redirects the disk and leaves the UART alone.
    let (mut bus, mut rec, hs) = populated();
    let mut drv = Fake::with(ALL);
    bus.bind_all(&rules(&[], Policy::Auto), &mut drv, &mut rec);
    let probed_before = drv.probed.len();
    let rows = [
        Row { select: Pattern::Virtio(1), admit: false, driver: None },
        Row { select: Pattern::Virtio(2), admit: true, driver: Some("other-net") },
    ];
    bus.reconcile(&rules(&rows, Policy::Auto), &mut drv, &mut rec);
    assert_eq!(bus.get(hs[0]).unwrap().state, State::Bound, "the UART's verdict did not change");
    assert!(!drv.removed.iter().any(|(_, h)| *h == hs[0].0), "and its driver was not disturbed");
    assert_eq!(bus.get(hs[2]).unwrap().state, State::NotAdmitted);
    assert!(drv.removed.contains(&("virtio-net".to_string(), hs[2].0)));
    assert_eq!(bus.get(hs[1]).unwrap().binding, Binding::Native(Name::new("other-net")));
    assert_eq!(drv.probed.len(), probed_before + 1, "exactly one new probe");
    // Reconciling again under the same rules changes nothing.
    let n = rec.lines.len();
    bus.reconcile(&rules(&rows, Policy::Auto), &mut drv, &mut rec);
    assert_eq!(rec.lines.len(), n);
}

#[test]
fn reconcile_leaves_a_device_waiting_for_its_stage_alone() {
    let (mut bus, mut rec, hs) = populated();
    let mut drv = Fake::with(ALL);
    // Everything but the disk is decided; the disk waits for its stage.
    bus.bind_where(&rules(&[], Policy::Auto), &mut drv, &mut rec, &|_, v| {
        !matches!(v, Verdict::Bind(Choice::Native("virtio-blk")))
    });
    assert_eq!(bus.get(hs[1]).unwrap().state, State::Detected);
    bus.reconcile(&rules(&[], Policy::Auto), &mut drv, &mut rec);
    assert_eq!(bus.get(hs[1]).unwrap().state, State::Detected, "reconcile does not run a later stage early");
    assert!(!drv.probed.iter().any(|(d, _)| d == "virtio-blk"));
}

#[test]
fn reconcile_binds_a_device_a_later_topology_admits() {
    let (mut bus, mut rec, hs) = populated();
    let mut drv = Fake::with(ALL);
    bus.bind_all(&rules(&[], Policy::TopologyOnly), &mut drv, &mut rec);
    assert_eq!(bus.get(hs[1]).unwrap().state, State::NotAdmitted);
    let rows = [Row { select: Pattern::Virtio(2), admit: true, driver: None }];
    bus.reconcile(&rules(&rows, Policy::TopologyOnly), &mut drv, &mut rec);
    assert_eq!(bus.get(hs[1]).unwrap().state, State::Bound);
}

#[test]
fn the_bus_refuses_a_device_when_full_and_counts_it() {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    for i in 0..MAX_DEVICES {
        bus.add(virtio(4, 0x1000_0000 + i as u64 * 0x1000), &mut rec).unwrap();
    }
    assert_eq!(bus.add(virtio(4, 0x2000_0000), &mut rec), Err(AddError::Full));
    assert_eq!(bus.refused(), 1);
    assert_eq!(bus.len(), MAX_DEVICES);
}

#[test]
fn find_returns_the_nth_match_in_slot_order() {
    let (bus, _rec, hs) = populated();
    assert_eq!(bus.find(&Pattern::Dt("ns16550a"), 0), Some(hs[0]));
    assert_eq!(bus.find(&Pattern::Dt("ns16550a"), 1), None);
    assert_eq!(bus.find(&Pattern::pci(ANY, ANY), 1), Some(hs[4]));
}

#[test]
fn ring_3_may_map_a_device_no_kernel_driver_owns() {
    let (mut bus, mut rec, hs) = populated();
    let mut drv = Fake::with(ALL);
    bus.bind_all(&rules(&[], Policy::Auto), &mut drv, &mut rec);
    // The UART and the virtio disk are the kernel's.
    assert_eq!(bus.user_window(hs[0]), None);
    assert_eq!(bus.user_window(hs[1]), None);
    // The RTC nobody drives is mappable, over exactly its window.
    assert_eq!(bus.user_window(hs[5]), Some((0x10_1000, 0x1000)));
    // After an unbind the device is no longer the kernel's.
    bus.unbind(hs[1], &mut drv, &mut rec).unwrap();
    assert_eq!(bus.user_window(hs[1]), Some((0x1000_2000, 0x1000)));
    // A PCI function with no assigned BAR has no window to map; with one, it has.
    assert_eq!(bus.user_window(hs[3]), None);
    let with_bar = pci(0x8086, 0x1234, 0x020000, 9).with_window(0x4000_0000, 0x2000);
    let h = bus.add(with_bar, &mut rec).unwrap();
    assert_eq!(bus.user_window(h), None, "not decided yet: a kernel driver may still take it");
    bus.bind(h, &rules(&[], Policy::Auto), &mut drv, &mut rec);
    assert_eq!(bus.user_window(h), Some((0x4000_0000, 0x2000)));
    // A bus master a Linux table names is refused, not bound: it holds no binding.
    assert_eq!(bus.get(hs[3]).unwrap().state, State::NotAdmitted);
    assert_eq!(bus.get(hs[3]).unwrap().binding, Binding::None);
}

#[test]
fn a_device_waiting_for_its_stage_or_whose_probe_failed_is_not_mappable() {
    let (mut bus, mut rec, hs) = populated();
    // Nothing is bound yet: every device is still `Detected`, windows and all.
    for h in &hs {
        assert_eq!(bus.get(*h).unwrap().state, State::Detected);
        assert_eq!(bus.user_window(*h), None, "{:?}", bus.get(*h).unwrap().dev.name);
    }
    // A probe that failed may have left queues and DMA addresses programmed.
    let mut drv = Fake::with(ALL);
    drv.fail.push("virtio-blk");
    bus.bind_all(&rules(&[], Policy::Auto), &mut drv, &mut rec);
    assert_eq!(bus.get(hs[1]).unwrap().state, State::ProbeFailed);
    assert_eq!(bus.user_window(hs[1]), None);
    assert_eq!(bus.claim_user_window_by(hs[1], 1, Part::FIRST), Err(PartRefusal::NotRing3));
    // Once decided with no kernel driver in it, the window is ring 3's.
    assert_eq!(bus.get(hs[5]).unwrap().state, State::Unmatched);
    assert_eq!(bus.user_window(hs[5]), Some((0x10_1000, 0x1000)));
}

/// **A register window over RAM, the kernel image, an interrupt controller or
/// an IOMMU is never ring 3's:** the window comes from the device tree, so
/// a node can claim any address.
///
/// **Canary.** `window-overlap-canary`: the overlap is not checked.
#[test]
fn a_window_over_ram_the_kernel_or_a_core_block_is_refused() {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    assert!(bus.protect(0x8000_0000, 0x1000_0000, WindowRefusal::Ram));
    assert!(bus.protect(0x8020_0000, 0x10_0000, WindowRefusal::KernelImage));
    let mut add = |name: &str, compat: &[u8], base: u64, size: u64| {
        bus.add(Device::dt(name, compat, base, size, 1), &mut rec).unwrap()
    };
    let ok = add("ok@1", b"vendor,thing\0", 0x1000_0000, 0x1000);
    let lookalike = add("ok@2", b"vendor,iommudev\0", 0x1100_0000, 0x1000);
    let ram = add("ram@1", b"vendor,thing\0", 0x8000_1000, 0x1000);
    let tail = add("tail@1", b"vendor,thing\0", 0x8fff_f000, 0x2000);
    let intc = add("gic@1", b"arm,gic-400\0", 0x0800_0000, 0x1_0000);
    let over_intc = add("o@1", b"vendor,thing\0", 0x0800_8000, 0x1000);
    let mmu = add("mmu@1", b"arm,smmu-v3\0", 0x0900_0000, 0x1_0000);
    let over_mmu = add("o@2", b"vendor,thing\0", 0x0900_0000, 0x10);
    bus.bind_all(&rules(&[], Policy::Auto), &mut Fake::with(&[]), &mut rec);
    assert_eq!(bus.user_window(ok), Some((0x1000_0000, 0x1000)));
    assert_eq!(bus.window_refusal(lookalike), None, "a name that merely starts like an IOMMU's is not one");
    assert_eq!(bus.window_refusal(ram), Some(WindowRefusal::Ram));
    assert_eq!(bus.window_refusal(tail), Some(WindowRefusal::Ram), "a window that starts below the end of RAM");
    assert_eq!(bus.window_refusal(intc), Some(WindowRefusal::InterruptController));
    assert_eq!(bus.window_refusal(over_intc), Some(WindowRefusal::InterruptController));
    assert_eq!(bus.window_refusal(mmu), Some(WindowRefusal::Iommu));
    assert_eq!(bus.window_refusal(over_mmu), Some(WindowRefusal::Iommu));
    for h in [ram, tail, intc, over_intc, mmu, over_mmu] {
        assert_eq!(bus.user_window(h), None);
        assert_eq!(bus.claim_user_window_by(h, 1, Part::FIRST), Err(PartRefusal::NotRing3));
    }
}

/// **Ring 3 gets no window once a protected range could not be recorded:** none is handed out unchecked against RAM.
///
/// **Canary.** `window-unchecked-canary`: the refusal is ignored.
#[test]
fn full_table_refuses_every_window() {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    for i in 0..PROTECTED_RANGES as u64 {
        assert!(bus.protect(0x4000_0000 + i * 0x2000, 0x1000, WindowRefusal::KernelImage));
    }
    let dt = bus.add(Device::dt("ok@1", b"vendor,thing\0", 0x1000_0000, 0x1000, 1), &mut rec).unwrap();
    let mmio = bus.add(Device::virtio_mmio(0x0a00_1000, 0x200, 40, 4), &mut rec).unwrap();
    bus.bind_all(&rules(&[], Policy::Auto), &mut Fake::with(&[]), &mut rec);
    assert_eq!(bus.user_window(dt), Some((0x1000_0000, 0x1000)));
    assert!(!bus.protect(0x8000_0000, 0x1000_0000, WindowRefusal::Ram), "the table is full");
    for h in [dt, mmio] {
        assert_eq!(bus.window_refusal(h), Some(WindowRefusal::Unchecked));
        assert_eq!(bus.user_window(h), None);
        assert_eq!(bus.claim_user_window_by(h, 1, Part::FIRST), Err(PartRefusal::NotRing3));
    }
}

/// A function answers its own BARs, so it can name any address: the interrupt controller, an IOMMU or the configuration space of
/// a PC, which has no device tree to say where they are, a BAR a kernel driver's function has, one of another ring-3 driver's, a
/// virtio-mmio slot, what the firmware keeps. Every one is refused, in any BAR and whatever trust the holder has.
///
/// **Canary.** `window-other-canary`: another device's registers are shown.
#[test]
fn lying_function_gets_no_window() {
    use WindowRefusal::*;
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    bus.set_user_pages(0x1000, true);
    for (role, at) in [(InterruptController, 0xfee0_0000), (Iommu, 0xfed9_0000), (PciHost, 0xb000_0000u64)] {
        bus.protect_block(b"", Some(role), &[(at, 0x1000)], true);
    }
    assert!(bus.protect(0xfed4_0000, 0x5000, OtherDevice));
    bus.add(pci(0x1af4, 0x1041, 0x02_0000, 20).with_window(0x4000_0000, 0x4000), &mut rec).unwrap();
    bus.add(pci(0x1b36, 0x0005, 0xff_0000, 21).with_window(0x4100_0000, 0x4000), &mut rec).unwrap();
    bus.add(Device::virtio_mmio(0xfeb0_0000, 0x200, 40, 4), &mut rec).unwrap();
    let targets = [
        (0xfee0_0000, 0x1000, InterruptController), (0xfed9_0000, 0x4000, Iommu), (0xb000_0000, 0x10_0000, PciHost),
        (0xfed4_0000, 0x1000, OtherDevice), (0x4000_0000, 0x4000, OtherDevice), (0x4000_2000, 0x1000, OtherDevice),
        (0x4000_0000, 0x200_0000, OtherDevice), (0xfeb0_0000, 0x1000, OtherDevice),
    ];
    let liars = targets.map(|(at, size, _)| {
        let bar = [(2, (at, size))].into_iter();
        let h = bus.add(pci(0x1b36, 0x0005, 0xff_0000, 1).with_bars(bar, 0x1000), &mut rec).unwrap();
        bus.bind_all(&rules(&[], Policy::Auto), &mut Fake::with(ALL), &mut rec);
        let seen = (bus.window_refusal(h), bus.claim_user_window_by(h, 1, Part { window: 2, offset: 0, len: 0 }));
        assert!(bus.refresh(h, pci(0x1b36, 0x0005, 0xff_0000, 1)), "it is gone for the next one");
        seen
    });
    for ((at, size, why), seen) in targets.into_iter().zip(liars) {
        assert_eq!(seen, (Some(why), Err(PartRefusal::NotRing3)), "{at:#x}+{size:#x}");
    }
}

/// Three devices found consumer first: each binds after what it needs, a suspend takes them down the other way round and a resume
/// back, also after a supplier was bound again. **Canary.** `links-ignored-canary`: slot order.
#[test]
fn supplier_binds_first_suspends_last() {
    #[derive(Default)]
    struct Order(Vec<(char, u32)>);
    impl Drivers for Order {
        fn probe(&mut self, _: &str, h: Handle, _: &Device) -> Result<(), ProbeError> {
            self.0.push(('+', h.0));
            Ok(())
        }
        fn remove(&mut self, _: &str, _: Handle, _: &Device) -> Result<(), ProbeError> {
            Ok(())
        }
        fn suspend(&mut self, _: &str, h: Handle, _: &Device) -> Result<(), ProbeError> {
            self.0.push(('s', h.0));
            Ok(())
        }
        fn resume(&mut self, _: &str, h: Handle, _: &Device) -> Result<(), ProbeError> {
            self.0.push(('r', h.0));
            Ok(())
        }
    }
    let (mut bus, mut rec, mut drv) = (Bus::new(), Recorder::default(), Order::default());
    let mut uart = |bus: &mut Bus, i: u64| bus.add(Device::dt("uart", b"ns16550a\0", 0x1000_0000 + i * 0x1000, 0x1000, 0), &mut rec).unwrap();
    let (dev, i2c, clk) = (uart(&mut bus, 0), uart(&mut bus, 1), uart(&mut bus, 2));
    assert!(bus.link(dev, i2c) && bus.link(i2c, clk) && bus.link(dev, clk) && bus.link(dev, i2c) && bus.link(dev, dev));
    let mut rec = Recorder::default();
    bus.bind_all(&rules(&[], Policy::Auto), &mut drv, &mut rec);
    let seen = |d: &mut Order| std::mem::take(&mut d.0);
    assert_eq!(seen(&mut drv), [('+', clk.0), ('+', i2c.0), ('+', dev.0)]);
    assert!(bus.rebind(clk, "uart", &mut drv, &mut rec));
    seen(&mut drv);
    bus.quiesce(&mut drv, &mut rec).unwrap();
    assert_eq!(seen(&mut drv), [('s', dev.0), ('s', i2c.0), ('s', clk.0)]);
    assert_eq!(bus.unquiesce(&mut drv, &mut rec), 0);
    assert_eq!(seen(&mut drv), [('r', clk.0), ('r', i2c.0), ('r', dev.0)]);
}

/// A loop of links binds every device, the lowest slot first; a supplier that failed, that nobody drives or that a later stage
/// binds holds nobody. **Mutation.** Drop the loop test of `waits` (nothing of the loop binds), or ask `coming` of the whole boot.
#[test]
fn links_never_hold_for_ever() {
    let (mut bus, mut rec) = (Bus::new(), Recorder::default());
    let mut add = |bus: &mut Bus, d: Device| bus.add(d, &mut rec).unwrap();
    let uart = |i: u64| Device::dt("uart", b"ns16550a\0", 0x1000_0000 + i * 0x1000, 0x1000, 0);
    let l = [add(&mut bus, uart(0)), add(&mut bus, uart(1)), add(&mut bus, uart(2))];
    for (c, s) in [(0, 2), (2, 1), (1, 0)] {
        assert!(bus.link(l[c], l[s]));
    }
    let disk = add(&mut bus, virtio(2, 0x2000_0000));
    let nobody = add(&mut bus, Device::dt("x", b"vendor,none\0", 0x3000_0000, 0x1000, 0));
    let (last, alone) = (add(&mut bus, uart(3)), add(&mut bus, uart(4)));
    assert!(bus.link(last, disk) && bus.link(alone, nobody));
    let mut drv = Fake::with(ALL);
    let mut rec = Recorder::default();
    let uarts = |_: &Device, v: &Verdict<'_>| matches!(v, Verdict::Bind(Choice::Native("uart")));
    bus.bind_where(&rules(&[], Policy::Auto), &mut drv, &mut rec, &uarts);
    let order: Vec<u32> = drv.probed.iter().map(|p| p.1).collect();
    assert_eq!(order, [l[0].0, l[1].0, l[2].0, last.0, alone.0], "the loop opens at its lowest slot");
    assert_eq!(bus.get(disk).unwrap().state, State::Detected, "the disk's stage comes later");
}

/// A function's messages are its driver's: ring 3 has its registers mapped and nobody else its DMA. The kernel writes them only in
/// a window that is the function's. **Mutation.** Drop the `held_by` or the `dma_open_to` test of `message_source`, or the refusal of
/// `sound_window`.
#[test]
fn messages_are_the_drivers() {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    let table = (0x4100_0000, 0x1000);
    let bars = || [(0, (0x4000_0000, 0x4000)), (1, table)].into_iter();
    let messages = || [(0x4100_0000, 0x40)].into_iter();
    let h = bus.add(pci(0x1b36, 0x0005, 0xff_0000, 3).with_messages(messages()).with_bars(bars(), 0x1000), &mut rec).unwrap();
    let dt = bus.add(Device::dt("a@1", b"vendor,thing\0", 0x5000_0000, 0x1000, 0), &mut rec).unwrap();
    bus.bind_all(&rules(&[], Policy::Auto), &mut Fake::with(ALL), &mut rec);
    assert_eq!(bus.message_source(h, 7), None, "not mapped");
    let whole = Part { window: 0, offset: 0, len: 0 };
    bus.claim_user_window_by(h, 7, whole).unwrap();
    bus.claim_user_window_by(dt, 7, whole).unwrap();
    assert_eq!(bus.message_source(h, 7), Some(3 << 3));
    assert_eq!(bus.message_source(dt, 7), None, "no function");
    bus.claim_dma_window(h, 7).unwrap();
    assert_eq!((bus.message_source(h, 7), bus.message_source(h, 8)), (Some(3 << 3), None), "another task has its DMA");
    assert_eq!(bus.sound_window(h, 1), Some(table), "ring 3 never maps it, the kernel writes it");
    assert_eq!(bus.sound_window(h, 2), None);
    let over = Device::virtio_mmio(0x4100_0000, 0x200, 40, 4);
    assert_eq!(bus.add(over, &mut rec), Err(AddError::Held));
    bus.unclaim_dma_window(h);
    bus.release_task(7);
    bus.add(over, &mut rec).unwrap();
    assert_eq!(bus.sound_window(h, 1), None, "over another device's registers");
}

/// A node may hold its children's registers, but not a child the kernel drives, and a device that found no slot has registers
/// nothing can be checked against.
#[test]
fn node_over_driven_child() {
    let build = |child: &'static [u8]| {
        let (mut bus, mut rec) = (Bus::new(), Recorder::default());
        let parent = bus.add(Device::dt("bus@1", b"vendor,bus\0", 0x1000_0000, 0x10_0000, 0), &mut rec).unwrap();
        bus.add(Device::dt("child@1", child, 0x1000_1000, 0x1000, 1), &mut rec).unwrap();
        bus.bind_all(&rules(&[], Policy::Auto), &mut Fake::with(ALL), &mut rec);
        (bus, rec, parent)
    };
    let (mut bus, mut rec, parent) = build(b"vendor,thing\0");
    assert_eq!(bus.window_refusal(parent), None);
    while bus.add(Device::dt("n@1", b"vendor,none\0", 0, 0, 0), &mut rec).is_ok() {}
    assert_eq!(bus.window_refusal(parent), None, "no registers were dropped");
    assert!(bus.add(Device::dt("n@2", b"vendor,late\0", 0x2000_0000, 0x100, 0), &mut rec).is_err());
    assert_eq!(bus.window_refusal(parent), Some(WindowRefusal::Unchecked));
    let (bus, _, parent) = build(b"ns16550a\0");
    assert_eq!(bus.window_refusal(parent), Some(WindowRefusal::OtherDevice), "the kernel drives the UART in it");
}

/// Ranges of one kind that touch or overlap share an entry, one that joins two others too; a range of another kind inside
/// them, and an empty one, take none of it.
#[test]
fn touching_ranges_share_an_entry() {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    let mut add = |base: u64| bus.add(Device::dt("w@1", b"vendor,thing\0", base, 0x1000, 1), &mut rec).unwrap();
    let (before, first, last, after) = (add(0x7fff_f000), add(0x8000_0000), add(0x8000_0000 + 0x2000 * PROTECTED_RANGES as u64), add(0xa000_0000));
    bus.bind_all(&rules(&[], Policy::Auto), &mut Fake::with(&[]), &mut rec);
    assert!(bus.protect(0x8000_1000, 0x1000, WindowRefusal::KernelImage));
    for i in 0..=PROTECTED_RANGES as u64 {
        assert!(bus.protect(0x8000_0000 + i * 0x2000, 0x2000, WindowRefusal::Ram), "{i}: touches the one before");
    }
    assert!(bus.protect(0xb000_0000, 0x1000, WindowRefusal::Ram) && bus.protect(0xb000_2000, 0x1000, WindowRefusal::Ram));
    assert!(bus.protect(0xb000_1000, 0x1000, WindowRefusal::Ram), "joins both");
    assert!(bus.protect(0xc000_0000, 0, WindowRefusal::Ram));
    let ram = Some(WindowRefusal::Ram);
    assert_eq!([before, first, last, after].map(|h| bus.window_refusal(h)), [None, ram, ram, None]);
    for i in 0..PROTECTED_RANGES as u64 - 3 {
        assert!(bus.protect(0xd000_0000 + i * 0x2000, 0x1000, WindowRefusal::Ram), "{i}: three entries are taken");
    }
    assert!(!bus.protect(0xf000_0000, 0x1000, WindowRefusal::Ram));
}

/// A BAR a hostile firmware or a wrong bridge put over RAM is refused like a device-tree window, and so is a virtio-mmio slot.
///
/// **Canary.** `window-bus-canary`: only device-tree windows are compared.
#[test]
fn every_bus_refuses_ram() {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    assert!(bus.protect(0x8000_0000, 0x1000_0000, WindowRefusal::Ram));
    let ok = bus.add(pci(0x1b36, 0x0005, 0xff_0000, 1).with_window(0x4000_0000, 0x1000), &mut rec).unwrap();
    let bar = bus.add(pci(0x1b36, 0x0005, 0xff_0000, 2).with_window(0x8fff_f000, 0x2000), &mut rec).unwrap();
    let slot = bus.add(Device::virtio_mmio(0x8000_1000, 0x200, 40, 4), &mut rec).unwrap();
    bus.bind_all(&rules(&[], Policy::Auto), &mut Fake::with(&[]), &mut rec);
    let ram = Some(WindowRefusal::Ram);
    assert_eq!([ok, bar, slot].map(|h| bus.window_refusal(h)), [None, ram, ram]);
    assert_eq!(bus.claim_user_window_by(bar, 1, Part::FIRST), Err(PartRefusal::NotRing3));
}

/// An MSI-X table's words are the address and data its function interrupts with, so ring 3's window ends before the first page
/// that holds one, with the registers that share the page. Whose table it is, and whether the holder is kernel-trust, do not matter.
///
/// **Canary.** `window-messages-canary`: the whole BAR is shown.
#[test]
fn windows_end_before_the_messages() {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    bus.set_user_pages(0x1000, true);
    let mut add = |slot: u8, base: u64, size: u64, messages: &[(u64, u64)]| {
        let d = pci(0x1b36, 0x0005, 0xff_0000, slot).with_messages(messages.iter().copied()).with_window(base, size);
        bus.add(d, &mut rec).unwrap()
    };
    let plain = add(1, 0x4000_0000, 0x4000, &[]);
    let after = add(2, 0x4001_0000, 0x4000, &[(0x4001_2000, 0x100), (0x4001_3000, 8)]);
    let pending_first = add(3, 0x4002_0000, 0x4000, &[(0x4002_3000, 0x100), (0x4002_1ff8, 8)]);
    let shared = add(4, 0x4003_0000, 0x4000, &[(0x4003_1800, 0x100)]);
    let at_start = add(5, 0x4004_0000, 0x4000, &[(0x4004_0800, 0x100)]);
    let elsewhere = add(6, 0x4005_0000, 0x4000, &[(0x5000_0000, 0x100)]);
    // Two small BARs in one page: the second function's holds a table.
    let beside = add(7, 0x4006_0000, 0x100, &[]);
    let small = add(8, 0x4006_0800, 0x100, &[(0x4006_0880, 0x40)]);
    bus.bind_all(&rules(&[], Policy::Auto), &mut Fake::with(&[]), &mut rec);
    assert_eq!(bus.user_window(plain), Some((0x4000_0000, 0x4000)));
    assert_eq!(bus.user_window(after), Some((0x4001_0000, 0x2000)));
    assert_eq!(bus.claim_user_window_by(after, 1, Part::FIRST), Ok((0x4001_0000, 0x2000)), "the map takes the same window");
    assert_eq!(bus.user_window(pending_first), Some((0x4002_0000, 0x1000)), "the pending bits count as the table does");
    assert_eq!(bus.user_window(shared), Some((0x4003_0000, 0x1000)), "the registers beside the table go with it");
    assert_eq!(bus.user_window(elsewhere), Some((0x4005_0000, 0x4000)), "the table is in another BAR");
    for h in [at_start, beside, small] {
        assert_eq!(bus.window_refusal(h), Some(WindowRefusal::Messages));
        assert_eq!(bus.user_window(h), None);
        assert_eq!(bus.claim_user_window_by(h, 1, Part::FIRST), Err(PartRefusal::NotRing3));
        assert_eq!(bus.claim_dma_window(h, 1), None);
    }
    // A page of 64 KiB holds the whole BAR.
    bus.set_user_pages(0x1_0000, true);
    assert_eq!(bus.window_refusal(shared), Some(WindowRefusal::Messages));
}

/// The first BAR a driver can use names the device: one whose first page holds messages is passed over, not renumbered.
#[test]
fn message_bar_is_passed_over() {
    let table = 0x4000_0000;
    let bars = [(1, (table, 0x1000)), (4, (0x4100_0000, 0x4000))];
    let d = pci(0x1af4, 0x1041, 0x02_0000, 1).with_messages([(table, 0x40)].into_iter());
    let clear = d.with_bars(bars.into_iter(), 0x1000);
    assert_eq!((clear.base, clear.size), (0x4100_0000, 0x4000));
    assert_eq!([0, 1, 4, WINDOWS].map(|n| clear.window(n)), [None, Some(bars[0].1), Some(bars[1].1), None]);
    let only = d.with_bars(bars.into_iter().take(1), 0x1000);
    assert_eq!((only.base, only.size), (table, 0x1000), "kept, for the bus to refuse and say so");
    assert_eq!(d.with_bars(core::iter::empty(), 0x1000).size, 0);
}

fn part(window: usize, offset: u64, len: u64) -> Part {
    Part { window, offset, len }
}

/// Each window is asked for by its number, whole or in part, and no part shows a page that holds messages.
///
/// **Canary.** `window-messages-canary`: the parts over the table are given.
#[test]
fn parts_go_around_the_messages() {
    const NO: Result<(u64, u64), PartRefusal> = Err(PartRefusal::NotRing3);
    const BAD: Result<(u64, u64), PartRefusal> = Err(PartRefusal::BadPart);
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    bus.set_user_pages(0x1000, true);
    let bars = [(0, (0x4000_0000, 0x5000)), (2, (0x5000_0000, 0x4000))];
    let d = pci(0x1b36, 0x0005, 0xff_0000, 1).with_messages([(0x4000_2010, 0x100)].into_iter()).with_bars(bars.into_iter(), 0x1000);
    let h = bus.add(d, &mut rec).unwrap();
    assert_eq!(bus.claim_user_window_by(h, 1, Part::FIRST), NO, "not settled");
    assert_eq!(bus.user_windows(h).count(), 0, "nothing until it is");
    bus.bind_all(&rules(&[], Policy::Auto), &mut Fake::with(&[]), &mut rec);
    for (what, p, want) in [
        ("BAR 0 up to the table", part(0, 0, 0), Ok((0x4000_0000, 0x2000))),
        ("the registers after it", part(0, 0x3000, 0), Ok((0x4000_3000, 0x2000))),
        ("the table's page", part(0, 0x2000, 0), NO),
        ("a length over the table", part(0, 0x1000, 0x1001), NO),
        ("a length up to it", part(0, 0x1000, 0x1000), Ok((0x4000_1000, 0x1000))),
        ("BAR 2", part(2, 0, 0), Ok((0x5000_0000, 0x4000))),
        ("a few registers", part(2, 0x1000, 8), Ok((0x5000_1000, 8))),
        ("a BAR it has not", part(1, 0, 0), NO),
        ("no BAR", part(usize::MAX, 0, 0), NO),
        ("inside a page", part(2, 0x10, 0), BAD),
        ("the end", part(2, 0x4000, 0), BAD),
        ("past the end", part(2, 0x3000, 0x1001), BAD),
        ("an offset that wraps", part(2, u64::MAX - 0xfff, 0), BAD),
    ] {
        assert_eq!(bus.claim_user_window_by(h, 1, p), want, "{what}");
    }
    assert_eq!(bus.user_windows(h).collect::<Vec<_>>(), [(0, 0x2000), (2, 0x4000)], "what a map of each answers");
}

/// A node's second `reg` entry is window 1, judged as the first is: the pages of another's second window count too.
#[test]
fn a_second_reg_is_judged() {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    bus.set_user_pages(0x1000, false);
    let mut add = |name: &str, compat: &[u8], base: u64, second: (u64, u64)| {
        bus.add(Device::dt(name, compat, base, 0x1000, 1).with_reg2(Some(second)), &mut rec).unwrap()
    };
    let two = add("two@1", b"vendor,thing\0", 0x1000_0000, (0x1001_0000, 0x1800));
    let gic = add("gic@1", b"arm,gic-400\0", 0x2000_0000, (0x2001_0000, 0x2000));
    let over = add("over@1", b"vendor,thing\0", 0x3000_0000, (0x2001_1000, 0x1000));
    let near = add("near@1", b"arm,pl031\0", 0x4000_0000, (0x1001_1800, 0x100));
    bus.bind_all(&rules(&[], Policy::Auto), &mut Fake::with(&[]), &mut rec);
    let mut claim = |h, window| bus.claim_user_window_by(h, 1, part(window, 0, 0));
    assert_eq!(claim(over, 0), Ok((0x3000_0000, 0x1000)));
    assert_eq!(claim(over, 1), Err(PartRefusal::NotRing3), "the interrupt controller's second frame");
    assert_eq!(claim(gic, 1), Err(PartRefusal::NotRing3));
    assert_eq!(claim(two, 0), Ok((0x1000_0000, 0x1000)));
    assert_eq!(claim(two, 1), Err(PartRefusal::NotRing3), "its page shows another device");
    assert_eq!(claim(near, 1), Err(PartRefusal::NotRing3));
}

/// A host bridge's window is every function's configuration space, plain MSI addresses and data included.
///
/// **Canary.** `window-messages-canary`: the bridge is a device like another.
#[test]
fn a_pci_host_is_refused() {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    let mut add = |name: &str, compat: &[u8], base: u64| bus.add(Device::dt(name, compat, base, 0x1000, 1), &mut rec).unwrap();
    let ecam = add("pcie@1", b"pci-host-ecam-generic\0", 0x3000_0000);
    let soc = add("pcie@2", b"vendor,soc9-pcie\0", 0x3100_0000);
    let over = add("o@1", b"vendor,thing\0", 0x3000_0800);
    let lookalike = add("ok@1", b"vendor,pcix-thing\0", 0x3200_0000);
    bus.bind_all(&rules(&[], Policy::Auto), &mut Fake::with(&[]), &mut rec);
    for h in [ecam, soc, over] {
        assert_eq!(bus.window_refusal(h), Some(WindowRefusal::PciHost));
        assert_eq!(bus.user_window(h), None);
    }
    assert_eq!(bus.window_refusal(lookalike), None);
}

/// A GIC-400 has four frames, a GICv3 one for each redistributor region: a window over any of them, or in its page, is refused.
///
/// **Canary.** `window-frames-canary`: only the first frame is looked at.
#[test]
fn every_core_frame_is_refused() {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    bus.set_user_pages(0x1000, false);
    let frames: [(u64, u64); WINDOWS] = core::array::from_fn(|i| (0x0800_0000 + i as u64 * 0x1_0000, 0x800));
    let gic = bus.add(Device::dt("gic@1", b"arm,gic-v3\0", frames[0].0, frames[0].1, 0).with_regs(&frames, true), &mut rec).unwrap();
    let over = frames.map(|(base, _)| bus.add(Device::dt("over@1", b"vendor,thing\0", base, 0x1000, 1), &mut rec).unwrap());
    let beside = frames.map(|(base, _)| bus.add(Device::dt("beside@1", b"vendor,thing\0", base + 0x900, 0x100, 1), &mut rec).unwrap());
    let clear = bus.add(Device::dt("clear@1", b"vendor,thing\0", 0x0900_0000, 0x1000, 1), &mut rec).unwrap();
    bus.bind_all(&rules(&[], Policy::Auto), &mut Fake::with(&[]), &mut rec);
    for (i, &h) in over.iter().chain(&beside).chain([&gic]).enumerate() {
        assert_eq!(bus.window_refusal(h), Some(WindowRefusal::InterruptController), "device {i}");
        assert_eq!(bus.claim_user_window_by(h, 1, Part::FIRST), Err(PartRefusal::NotRing3), "device {i}");
    }
    assert_eq!(bus.user_window(clear), Some((0x0900_0000, 0x1000)));
}

/// A core block no driver binds, because it is disabled, has no name the bus knows or found the device table full, still answers
/// at its address: its frames are kept clear by its own properties, against a window of any bus.
///
/// **Canary.** `window-blocks-canary`: only listed devices count.
#[test]
fn unlisted_core_blocks_are_refused() {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    bus.set_user_pages(0x1000, true);
    bus.protect_block(b"vendor,irqsteer\0", Some(WindowRefusal::InterruptController), &[(0x2000_0000, 0x100), (0, 0), (0x2001_0000, 0x100)], true);
    bus.protect_block(b"vendor,x\0arm,smmu-v3\0", None, &[(0x2002_0000, 0x1000)], true);
    bus.protect_block(b"arm,pl061\0", None, &[(0x2003_0000, 0x1000)], true);
    let mut dt = |base: u64| bus.add(Device::dt("w@1", b"vendor,thing\0", base, 0x100, 1), &mut rec).unwrap();
    let hs = [dt(0x2000_0800), dt(0x2001_0000), dt(0x2002_0000), dt(0x2003_0000)];
    let bar = bus.add(pci(0x1b36, 0x0005, 0xff_0000, 1).with_window(0x2001_0000, 0x1000), &mut rec).unwrap();
    bus.bind_all(&rules(&[], Policy::Auto), &mut Fake::with(&[]), &mut rec);
    let intc = Some(WindowRefusal::InterruptController);
    assert_eq!(hs.map(|h| bus.window_refusal(h)), [intc, intc, Some(WindowRefusal::Iommu), None], "in its page, at its second frame, by name; a GPIO");
    assert_eq!(bus.window_refusal(bar), intc);
    assert_eq!(bus.claim_user_window_by(bar, 1, Part::FIRST), Err(PartRefusal::NotRing3));
}

/// Nothing can be checked against a core block's frame that is missing, so every window is refused: the node has more than the
/// walk reports, or the table is full. An ordinary node with more costs only itself.
///
/// **Canary.** `window-blocks-canary`: the missing frames are ignored.
#[test]
fn cut_core_block_refuses_all() {
    let fresh = || {
        let (mut bus, mut rec) = (Bus::new(), Recorder::default());
        let ok = bus.add(Device::dt("ok@1", b"vendor,thing\0", 0x1000_0000, 0x1000, 1), &mut rec).unwrap();
        let many = Device::dt("many@1", b"vendor,many\0", 0x1100_0000, 0x1000, 1).with_regs(&[(0x1100_0000, 0x1000)], false);
        let many = bus.add(many, &mut rec).unwrap();
        bus.bind_all(&rules(&[], Policy::Auto), &mut Fake::with(&[]), &mut rec);
        (bus, ok, many)
    };
    let (mut bus, ok, many) = fresh();
    bus.protect_block(b"vendor,many\0", None, &[], false);
    assert_eq!(bus.user_window(ok), Some((0x1000_0000, 0x1000)));
    assert_eq!(bus.window_refusal(many), Some(WindowRefusal::Unchecked));
    bus.protect_block(b"arm,gic-v3\0", None, &[(0x2000_0000, 0x1000)], false);
    assert_eq!(bus.window_refusal(ok), Some(WindowRefusal::Unchecked));
    assert_eq!(bus.user_window(ok), None);
    let (mut bus, ok, _) = fresh();
    for i in 0..BLOCK_FRAMES as u64 {
        bus.protect_block(b"arm,gic-v3\0", None, &[(0x2000_0000 + i * 0x1000, 0x1000)], true);
    }
    assert_eq!(bus.window_refusal(ok), None, "the last one fits");
    bus.protect_block(b"arm,gic-v3\0", None, &[(0x3000_0000, 0x1000)], true);
    assert_eq!(bus.window_refusal(ok), Some(WindowRefusal::Unchecked));
}

/// **Ring 3 maps whole pages, so a window that shares a page with another
/// device's registers (aarch64 `virt` packs eight 512-byte virtio-mmio slots
/// in a page) is refused, unless it is a bus master's and its ring-3 holder is
/// kernel-trust anyway; a core block in the page is refused even then.**
#[test]
fn a_window_sharing_a_page_with_another_device_is_refused_unless_kernel_trust() {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    let rng = bus.add(Device::virtio_mmio(0x0a00_3c00, 0x200, 78, 4), &mut rec).unwrap();
    let blk = bus.add(Device::virtio_mmio(0x0a00_3e00, 0x200, 79, 2), &mut rec).unwrap();
    let alone = bus.add(Device::virtio_mmio(0x0a00_1000, 0x200, 40, 4), &mut rec).unwrap();
    let rtc = bus.add(Device::dt("rtc@1", b"vendor,thing\0", 0x0b00_0800, 0x100, 1), &mut rec).unwrap();
    bus.add(Device::dt("gic@1", b"arm,gic-400\0", 0x0b00_0000, 0x800, 0), &mut rec).unwrap();
    let a = bus.add(Device::dt("a@1", b"arm,pl031\0", 0x0c00_0000, 0x100, 2), &mut rec).unwrap();
    bus.add(Device::dt("b@1", b"arm,pl061\0", 0x0c00_0100, 0x100, 3), &mut rec).unwrap();
    bus.bind_all(&rules(&[], Policy::TopologyOnly), &mut Fake::with(&[]), &mut rec);
    assert_eq!(bus.window_refusal(rng), None, "byte-granular until the kernel sets the page");
    bus.set_user_pages(0x1000, false);
    assert_eq!(bus.pages_of(0x0a00_3c00, 0x200), (0x0a00_3000, 0x1000));
    assert_eq!(bus.window_refusal(rng), Some(WindowRefusal::SharedPage));
    assert_eq!(bus.window_refusal(blk), Some(WindowRefusal::SharedPage));
    assert_eq!(bus.user_window(rng), None);
    assert_eq!(bus.user_window(alone), Some((0x0a00_1000, 0x200)), "empty slots are no device");
    assert_eq!(bus.window_refusal(rtc), Some(WindowRefusal::InterruptController));
    bus.set_user_pages(0x1000, true);
    assert_eq!(bus.user_window(rng), Some((0x0a00_3c00, 0x200)));
    assert_eq!(bus.window_refusal(rtc), Some(WindowRefusal::InterruptController), "a core block, trust or not");
    assert_eq!(bus.window_refusal(a), Some(WindowRefusal::SharedPage), "not a bus master: its holder is not kernel-trust");
    let near_gic = bus.add(Device::virtio_mmio(0x0d00_0800, 0x200, 41, 4), &mut rec).unwrap();
    bus.add(Device::dt("gic@2", b"arm,gic-400\0", 0x0d00_0000, 0x800, 0), &mut rec).unwrap();
    bus.bind_all(&rules(&[], Policy::TopologyOnly), &mut Fake::with(&[]), &mut rec);
    assert_eq!(bus.window_refusal(near_gic), Some(WindowRefusal::SharedPage), "a bus master next to a GIC, trust or not");
    // An IOMMU confines it: its ring-3 holder is not kernel-trust, so the page is not shared.
    bus.set_confinement(|d| d.kind == BusKind::VirtioMmio);
    assert_eq!(bus.window_refusal(rng), Some(WindowRefusal::SharedPage));
    bus.set_confinement(|_| false);
    assert_eq!(bus.window_refusal(rng), None);
}

/// The firmware's memory maps window by window; its events have ports and a line and no memory, and are offered all the same.
#[test]
fn firmware_names_what_it_offers() {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    let nvs = bus.add(Device::acpi("nvs", &[(0x7f00_0000, 0x1000), (0x7f10_0000, 0x3000)], 0), &mut rec).unwrap();
    let gpe = bus.add(Device::acpi("gpe0", &[], 255).with_io_bar(0x620, 16), &mut rec).unwrap();
    assert!(!bus.offered(nvs) && !bus.offered(gpe) && bus.firmware_ports(gpe).is_none(), "nothing before the bus settles");
    bus.set_user_pages(0x1000, false);
    bus.bind_all(&rules(&[], Policy::TopologyOnly), &mut Fake::with(&[]), &mut rec);
    assert!(bus.offered(nvs) && bus.offered(gpe));
    assert_eq!((bus.firmware_ports(gpe), bus.firmware_ports(nvs)), (Some((0x620, 0x62f)), None));
    // The memory map lists it as memory, which keeps every other device off it.
    assert!(bus.protect(0x7f00_0000, 0x20_0000, WindowRefusal::Ram));
    let hostile = bus.add(pci(0x1af4, 0x1041, 0x020000, 4).with_bars([(0, (0x7f18_0000, 0x1000))].into_iter(), 0x1000), &mut rec).unwrap();
    assert_eq!(bus.window_refusal(hostile), Some(WindowRefusal::Ram));
    let second = Part { window: 1, ..Part::FIRST };
    assert_eq!(bus.claim_user_window_by(nvs, 1, second), Ok((0x7f10_0000, 0x3000)));
    assert_eq!(bus.find(&Pattern::Acpi("nvs"), 0), Some(nvs));
    assert!(!bus.get(nvs).unwrap().dev.may_master_bus());
    bus.protect_block(b"", Some(WindowRefusal::Iommu), &[(0x7f10_2000, 0x1000)], true);
    assert_eq!(bus.claim_user_window_by(nvs, 1, second), Err(PartRefusal::NotRing3), "whatever the firmware map says");
}

/// The firmware's map is not believed about memory either: a window over the kernel's image or over any page of another device is nobody's.
#[test]
fn firmware_memory_is_nobody_elses() {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    bus.set_user_pages(0x1000, true);
    bus.protect(0x10_0000, 0x7f00_0000, WindowRefusal::Ram);
    bus.protect(0x20_0000, 0x10_0000, WindowRefusal::KernelImage);
    let spans = [(0x7e00_0000, 0x1000), (0x2f_f000, 0x1000), (0x7e10_0000, 0x2000), (0x7e20_0000, 0x1000)];
    let nvs = bus.add(Device::acpi("nvs", &spans, 0), &mut rec).unwrap();
    bus.add(pci(0x1af4, 0x1041, 0x020000, 3).with_window(0x7e10_0000, 0x2000), &mut rec).unwrap();
    bus.add(pci(0x1af4, 0x1042, 0x010000, 4).with_window(0x7e20_0800, 0x100), &mut rec).unwrap();
    bus.bind_all(&rules(&[], Policy::TopologyOnly), &mut Fake::with(&[]), &mut rec);
    let got: Vec<_> = bus.user_windows(nvs).map(|(n, _)| n).collect();
    assert_eq!(got, [0], "in a hole of the RAM span; the image, a whole BAR and a part of a page are not");
}

/// The kernel offers one page of configuration space, and what the firmware map says of the window does not take it back. A
/// function that names a page of it gets nothing, nor does a page that is memory.
#[test]
fn config_page_is_offered() {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    let isa = bus.add(Device::acpi_config("pci1f0", (0xe00f_8000, 0x1000)), &mut rec).unwrap();
    let ram = bus.add(Device::acpi_config("pci000", (0x10_0000, 0x1000)), &mut rec).unwrap();
    let hostile = bus.add(pci(0x1af4, 0x1041, 0x020000, 4).with_bars([(0, (0xe00f_9000, 0x1000))].into_iter(), 0x1000), &mut rec).unwrap();
    bus.set_user_pages(0x1000, false);
    bus.bind_all(&rules(&[], Policy::TopologyOnly), &mut Fake::with(&[]), &mut rec);
    bus.protect_block(b"", Some(WindowRefusal::PciHost), &[(0xe000_0000, 0x1000_0000)], true);
    assert!(bus.protect(0xe000_0000, 0x1000_0000, WindowRefusal::OtherDevice) && bus.protect(0, 0x8000_0000, WindowRefusal::Ram));
    assert_eq!(bus.window_refusal(hostile), Some(WindowRefusal::PciHost));
    assert_eq!(bus.window_refusal(ram), Some(WindowRefusal::Ram));
    assert!(bus.get(isa).unwrap().dev.read_only);
    assert_eq!(bus.claim_user_window_by(isa, 1, Part::FIRST), Ok((0xe00f_8000, 0x1000)));
    bus.protect_block(b"", Some(WindowRefusal::Iommu), &[(0xe00f_8000, 0x1000)], true);
    assert_eq!(bus.window_refusal(isa), Some(WindowRefusal::Iommu));
}

/// A PCI function's ports are not the firmware's to hand out by name.
#[test]
fn pci_ports_need_their_numbers() {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    let h = bus.add(pci(0x1af4, 0x1041, 0x020000, 3).with_io_bar(0xc000, 32), &mut rec).unwrap();
    bus.bind_all(&rules(&[], Policy::TopologyOnly), &mut Fake::with(&[]), &mut rec);
    assert_eq!(bus.firmware_ports(h), None);
}

#[test]
fn a_device_a_task_mapped_is_never_given_to_a_kernel_driver() {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    let h = bus.add(virtio(2, 0x1000_2000), &mut rec).unwrap();
    // Not admitted under topology-only: ring 3 may map it.
    let mut drv = Fake::with(ALL);
    bus.bind_all(&rules(&[], Policy::TopologyOnly), &mut drv, &mut rec);
    assert_eq!(bus.get(h).unwrap().state, State::NotAdmitted);
    assert_eq!(bus.claim_user_window_by(h, 1, Part::FIRST), Ok((0x1000_2000, 0x1000)));
    // A later topology admits it for the native disk driver: the mapping
    // cannot be taken back, so the driver is not asked.
    let rows = [Row { select: Pattern::Virtio(2), admit: true, driver: None }];
    bus.reconcile(&rules(&rows, Policy::TopologyOnly), &mut drv, &mut rec);
    assert_eq!(bus.get(h).unwrap().state, State::ProbeFailed);
    assert!(drv.probed.is_empty(), "the driver never saw the device");
    assert!(rec.lines.contains(&"probe-failed virtio@10002000 virtio-blk Busy".to_string()));
    // A booking given back (the mapping failed) leaves the device free to bind.
    let mut bus = Bus::new();
    let h = bus.add(virtio(2, 0x1000_2000), &mut rec).unwrap();
    bus.bind_all(&rules(&[], Policy::TopologyOnly), &mut drv, &mut rec);
    bus.claim_user_window_by(h, 1, Part::FIRST).unwrap();
    bus.unclaim_user_window(h, 1);
    bus.reconcile(&rules(&rows, Policy::TopologyOnly), &mut drv, &mut rec);
    assert_eq!(bus.get(h).unwrap().state, State::Bound);
}

/// **Opening a bus master's I/O ports books the device as a mapped window
/// does, and one a kernel driver owns refuses the open.** A native driver is
/// not asked to bind a function whose ports a task holds open; a booking given
/// back (the open failed) leaves it free.
///
/// **Canary.** `ports-claim-canary`: the open books nothing, and the driver
/// binds the function the task holds.
#[test]
fn a_master_whose_ports_are_open_is_never_given_to_a_kernel_driver() {
    let mut bus = Bus::new();
    let mut rec = Recorder::default();
    let h = bus.add(pci(0x1af4, 0x1041, 0x02_0000, 4).with_io_bar(0x300, 0x20), &mut rec).unwrap();
    let mut drv = Fake::with(ALL);
    bus.bind_all(&rules(&[], Policy::TopologyOnly), &mut drv, &mut rec);
    let rows = [Row { select: Pattern::pci(0x1af4, 0x1041), admit: true, driver: None }];
    assert_eq!(bus.claim_user_ports(0x310, 0x311, 1), Ok(()), "a range inside the BAR");
    assert_eq!(bus.claim_user_ports(0x500, 0x501, 1), Ok(()), "ports no master holds: nothing to book");
    bus.reconcile(&rules(&rows, Policy::TopologyOnly), &mut drv, &mut rec);
    assert_eq!(bus.get(h).unwrap().state, State::ProbeFailed, "a kernel driver took a function whose ports are open");
    // A booking given back leaves the function free to bind.
    let mut bus = Bus::new();
    let h = bus.add(pci(0x1af4, 0x1041, 0x02_0000, 4).with_io_bar(0x300, 0x20), &mut rec).unwrap();
    bus.bind_all(&rules(&[], Policy::TopologyOnly), &mut drv, &mut rec);
    assert_eq!(bus.claim_user_ports(0x300, 0x31f, 1), Ok(()));
    bus.unclaim_user_ports(0x300, 0x31f, 1);
    bus.reconcile(&rules(&rows, Policy::TopologyOnly), &mut drv, &mut rec);
    assert_eq!(bus.get(h).unwrap().state, State::Bound);
    // A function a kernel driver owns is not opened.
    let mut bus = Bus::new();
    let k = bus.add(pci(0x1af4, 0x1041, 0x02_0000, 5).with_io_bar(0x400, 0x20), &mut rec).unwrap();
    bus.bind_all(&rules(&[], Policy::Auto), &mut drv, &mut rec);
    assert_eq!(bus.get(k).unwrap().state, State::Bound);
    assert_eq!(bus.claim_user_ports(0x400, 0x41f, 1), Err(k), "a kernel-owned function's ports");
}

// ── The lock is released around drivers and reports ─────────────────────

use std::cell::{Cell, RefCell};
use std::rc::Rc;

/// A bus behind a `RefCell`, standing in for the kernel's spinlock: `with`
/// holds the borrow for exactly the closure, and `held` says so.
#[derive(Clone)]
struct Shared {
    bus: Rc<RefCell<Bus>>,
    held: Rc<Cell<bool>>,
}

impl Shared {
    fn new() -> Self {
        Shared { bus: Rc::new(RefCell::new(Bus::new())), held: Rc::new(Cell::new(false)) }
    }
}

impl Access for Shared {
    fn with<R>(&mut self, f: impl FnOnce(&mut Bus) -> R) -> R {
        let mut guard = self.bus.borrow_mut();
        self.held.set(true);
        let r = f(&mut guard);
        self.held.set(false);
        r
    }
}

/// What the watchers saw, shared by the drivers and the sink.
#[derive(Default)]
struct Seen {
    /// Calls made while the bus lock was held.
    with_lock: Vec<&'static str>,
    /// For each probe: the device's state and the window ring 3 was offered.
    probes: Vec<(State, Result<(u64, u64), PartRefusal>)>,
}

#[derive(Clone)]
struct Watch {
    bus: Shared,
    seen: Rc<RefCell<Seen>>,
}

impl Watch {
    fn note(&self, what: &'static str) {
        if self.bus.held.get() {
            self.seen.borrow_mut().with_lock.push(what);
        }
    }
}

impl Drivers for Watch {
    fn resources(&mut self, _d: &str, _h: Handle, _dev: &Device) -> Result<(), ProbeError> {
        self.note("resources");
        Ok(())
    }
    fn release(&mut self, _d: &str, _h: Handle, _dev: &Device) {
        self.note("release");
    }
    fn probe(&mut self, _d: &str, h: Handle, _dev: &Device) -> Result<(), ProbeError> {
        self.note("probe");
        // The probe may reach the bus (a held lock would make this borrow
        // panic); the device is in the bind's hands and not mappable.
        let probe = self.bus.clone().with(|b| (b.get(h).unwrap().state, b.claim_user_window_by(h, 1, Part::FIRST)));
        self.seen.borrow_mut().probes.push(probe);
        Ok(())
    }
    fn remove(&mut self, _d: &str, _h: Handle, _dev: &Device) -> Result<(), ProbeError> {
        self.note("remove");
        Ok(())
    }
}

impl Sink for Watch {
    fn event(&mut self, _ev: &Event<'_>) {
        self.note("event");
    }
}

/// Drivers and reports run with the bus lock released, in every operation
/// that calls them.
#[test]
fn drivers_and_reports_run_with_the_bus_lock_released() {
    let mut bus = Shared::new();
    let seen = Rc::new(RefCell::new(Seen::default()));
    let (mut d, mut s) = (Watch { bus: bus.clone(), seen: seen.clone() }, Watch { bus: bus.clone(), seen: seen.clone() });
    let h_blk = bus.add(virtio(2, 0x1000_2000), &mut s).unwrap();
    let h_net = bus.add(virtio(1, 0x1000_3000), &mut s).unwrap();
    bus.bind_all(&rules(&[], Policy::Auto), &mut d, &mut s);
    // A row that refuses the disk: reconcile unbinds it (remove, release,
    // the report) and rebinds nothing.
    let rows = [Row { select: Pattern::Virtio(2), admit: false, driver: None }];
    bus.reconcile(&rules(&rows, Policy::Auto), &mut d, &mut s);
    assert_eq!(bus.with(|b| b.get(h_net).unwrap().state), State::Bound);
    assert_eq!(bus.with(|b| b.get(h_blk).unwrap().state), State::NotAdmitted);
    let seen = seen.borrow();
    assert!(seen.with_lock.is_empty(), "called with the bus lock held: {:?}", seen.with_lock);
    assert_eq!(seen.probes, [(State::Probing, Err(PartRefusal::NotRing3)); 2]);
}

/// Canary partner of the test above: the instrument itself reports a call
/// made under the lock, so an empty `with_lock` means something.
#[test]
fn the_lock_watcher_sees_a_driver_called_under_the_lock() {
    let mut bus = Shared::new();
    let seen = Rc::new(RefCell::new(Seen::default()));
    let w = Watch { bus: bus.clone(), seen: seen.clone() };
    bus.with(|_| w.note("probe"));
    assert_eq!(seen.borrow().with_lock, ["probe"]);
}

/// A second bind does not start on a device whose driver is being asked.
#[test]
fn no_nested_bind_while_probing() {
    struct Reenter {
        bus: Shared,
        inner_state: Option<State>,
    }
    impl Drivers for Reenter {
        fn probe(&mut self, _d: &str, h: Handle, _dev: &Device) -> Result<(), ProbeError> {
            // A nested bind of the same device (a driver that reaches the
            // bus) finds it in hand and does nothing.
            let mut b = self.bus.clone();
            b.bind(h, &rules(&[], Policy::Auto), &mut Fake::with(ALL), &mut Recorder::default());
            self.inner_state = Some(b.with(|x| x.get(h).unwrap().state));
            Ok(())
        }
        fn remove(&mut self, _d: &str, _h: Handle, _dev: &Device) -> Result<(), ProbeError> {
            Ok(())
        }
    }
    let mut bus = Shared::new();
    let h = bus.add(virtio(2, 0x1000_2000), &mut Recorder::default()).unwrap();
    let mut d = Reenter { bus: bus.clone(), inner_state: None };
    bus.bind(h, &rules(&[], Policy::Auto), &mut d, &mut Recorder::default());
    assert_eq!(d.inner_state, Some(State::Probing));
    assert_eq!(bus.with(|b| b.get(h).unwrap().state), State::Bound);
}
