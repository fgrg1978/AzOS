// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A driver's identity: a PCI id or class, a device-tree `compatible`, a virtio device id, or what the kernel offers of the ACPI firmware.
//!
//! The native and Linux driver table build scripts reuse this module to check claims
//! with [`Pattern::overlaps`] before emitting their tables.
//!
//! One spelling serves driver id files, topology `[device.*]` rows, and `mmio.<selector>` grants:
//!
//! ```text
//! pci:1af4:1041            vendor:device, hex; `*` for any
//! pciclass:010802:ffffff   class code (base, sub, prog-if) and the mask that counts
//! dt:ns16550a              a device-tree compatible string
//! virtio:2                 a virtio device id, decimal
//! acpi:nvs                 the firmware's own memory, or `gpe0`, its event registers
//! ```

/// "Any" in a PCI vendor, device or class field.
pub const ANY: u32 = u32::MAX;

/// Selector kinds of buses the kernel enumerates and does not yet name to a driver: no pattern reads one.
pub const RESERVED_KINDS: [&str; 2] = ["usb", "usbclass"];

/// A device identity, or the identity a driver answers to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Pattern<'a> {
    /// `vendor`/`device` of the function, [`ANY`] for either; `class` is the
    /// 24-bit class code compared under `class_mask` (0 compares nothing).
    Pci { vendor: u32, device: u32, class: u32, class_mask: u32 },
    /// One device-tree `compatible` string.
    Dt(&'a str),
    /// A virtio device id (`VIRTIO_ID_*`), on whichever transport.
    Virtio(u32),
    /// What the kernel offers of the ACPI firmware, by name.
    Acpi(&'a str),
}

const fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

const fn field_overlaps(a: u32, b: u32) -> bool {
    a == ANY || b == ANY || a == b
}

impl<'a> Pattern<'a> {
    /// A PCI id with no class condition.
    pub const fn pci(vendor: u32, device: u32) -> Self {
        Pattern::Pci { vendor, device, class: 0, class_mask: 0 }
    }

    /// Every function of a class code (`mask` 0xffffff for the exact class).
    pub const fn pci_class(class: u32, mask: u32) -> Self {
        Pattern::Pci { vendor: ANY, device: ANY, class, class_mask: mask }
    }

    /// Compares claims within a selector kind. DT strings and virtio IDs match by equality.
    /// PCI compares the specified fields, treating a class-only mask as a separate kind of claim.
    /// Binding policy chooses the driver when a device matches more than one claim.
    pub const fn overlaps(&self, other: &Pattern<'_>) -> bool {
        match (self, other) {
            (
                Pattern::Pci { vendor: v1, device: d1, class: c1, class_mask: m1 },
                Pattern::Pci { vendor: v2, device: d2, class: c2, class_mask: m2 },
            ) => {
                let class_only_1 = *v1 == ANY && *d1 == ANY && *m1 != 0;
                let class_only_2 = *v2 == ANY && *d2 == ANY && *m2 != 0;
                class_only_1 == class_only_2
                    && field_overlaps(*v1, *v2)
                    && field_overlaps(*d1, *d2)
                    && (*c1 ^ *c2) & *m1 & *m2 == 0
            }
            (Pattern::Dt(a), Pattern::Dt(b)) => bytes_eq(a.as_bytes(), b.as_bytes()),
            (Pattern::Virtio(a), Pattern::Virtio(b)) => *a == *b,
            (Pattern::Acpi(a), Pattern::Acpi(b)) => bytes_eq(a.as_bytes(), b.as_bytes()),
            _ => false,
        }
    }

    /// Does every device `other` names answer to `self`? [`Pattern::overlaps`] asks if any does.
    pub fn covers(&self, other: &Pattern<'_>) -> bool {
        match (self, other) {
            (
                Pattern::Pci { vendor: v1, device: d1, class: c1, class_mask: m1 },
                Pattern::Pci { vendor: v2, device: d2, class: c2, class_mask: m2 },
            ) => {
                (*v1 == ANY || v1 == v2) && (*d1 == ANY || d1 == d2) && m1 & !m2 == 0 && (c1 ^ c2) & m1 == 0
            }
            (Pattern::Dt(a), Pattern::Dt(b)) => a == b,
            (Pattern::Virtio(a), Pattern::Virtio(b)) => a == b,
            _ => false,
        }
    }

    /// Parse the selector text (module doc). `None` for anything else.
    pub fn parse(s: &'a str) -> Option<Pattern<'a>> {
        let (kind, rest) = s.split_once(':')?;
        match kind {
            "pci" => {
                let (v, d) = rest.split_once(':')?;
                Some(Pattern::pci(hex_or_any(v, 0xffff)?, hex_or_any(d, 0xffff)?))
            }
            "pciclass" => {
                let (c, m) = rest.split_once(':')?;
                let class = hex(c, 0x00ff_ffff)?;
                let mask = hex(m, 0x00ff_ffff)?;
                Some(Pattern::pci_class(class, mask))
            }
            "dt" if !rest.is_empty() && !rest.contains(char::is_whitespace) => Some(Pattern::Dt(rest)),
            "virtio" => Some(Pattern::Virtio(dec(rest)?)),
            "acpi" if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) => Some(Pattern::Acpi(rest)),
            _ => None,
        }
    }
}

fn hex(s: &str, max: u32) -> Option<u32> {
    if s.is_empty() || s.len() > 8 {
        return None;
    }
    let mut v = 0u32;
    for b in s.bytes() {
        let d = (b as char).to_digit(16)?;
        v = v.checked_mul(16)?.checked_add(d)?;
    }
    (v <= max).then_some(v)
}

fn hex_or_any(s: &str, max: u32) -> Option<u32> {
    if s == "*" { Some(ANY) } else { hex(s, max) }
}

fn dec(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 9 {
        return None;
    }
    let mut v = 0u32;
    for b in s.bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (b - b'0') as u32;
    }
    Some(v)
}

/// The first pair `(i, j)` whose patterns overlap: the check that an id has one owner.
pub fn first_overlap<A, B, PA, PB>(a: &[A], b: &[B], pa: PA, pb: PB) -> Option<(usize, usize)>
where
    PA: for<'x> Fn(&'x A) -> Pattern<'x>,
    PB: for<'x> Fn(&'x B) -> Pattern<'x>,
{
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            if pa(x).overlaps(&pb(y)) {
                return Some((i, j));
            }
        }
    }
    None
}
