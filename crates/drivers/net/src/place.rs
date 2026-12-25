// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where a NIC sits, as a topology row spells it: `pci@` and the device and function of each step from bus 0 (`pci@02.0/00.0`).
//! No bus number and no order of probing, so another card, or a NIC that failed, leaves it as it is.

/// Steps a [`Place`] holds: the bridges, then the NIC.
pub const STEPS_MAX: usize = 7;

/// One byte a step (device 7:3, function 2:0) from the low end, how many in the top byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place(u64);

impl Place {
    /// `None` for no step, one no PCI function has, or more than [`STEPS_MAX`].
    pub fn new(steps: &[(u8, u8)]) -> Option<Place> {
        if steps.is_empty() || steps.len() > STEPS_MAX || steps.iter().any(|&(d, f)| d > 31 || f > 7) {
            return None;
        }
        let way = steps.iter().rev().fold(0, |w, &(d, f)| w << 8 | (d << 3 | f) as u64);
        Some(Place(way | (steps.len() as u64) << 56))
    }

    /// The one spelling [`Display`](core::fmt::Display) writes, and no other.
    pub fn parse(name: &str) -> Option<Place> {
        let mut steps = [(0, 0); STEPS_MAX];
        let mut n = 0;
        for step in name.strip_prefix("pci@")?.split('/') {
            let &[high, low, b'.', function] = step.as_bytes() else { return None };
            *steps.get_mut(n)? = (hex(high)? << 4 | hex(low)?, hex(function)?);
            n += 1;
        }
        Place::new(&steps[..n])
    }

    /// 0 is no place.
    pub const fn to_bits(self) -> u64 {
        self.0
    }

    pub const fn from_bits(bits: u64) -> Option<Place> {
        if bits == 0 { None } else { Some(Place(bits)) }
    }
}

/// A digit of the canonical spelling: lower case.
fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

impl core::fmt::Display for Place {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("pci@")?;
        (0..self.0 >> 56).try_for_each(|i| {
            let step = (self.0 >> (8 * i)) as u8;
            write!(f, "{}{:02x}.{:x}", if i == 0 { "" } else { "/" }, step >> 3, step & 7)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_place_has_one_spelling() {
        for name in ["pci@02.0", "pci@1f.7/00.0", "pci@00.0/01.1/02.2/03.3/04.4/05.5/06.6"] {
            assert_eq!(Place::parse(name).expect(name).to_string(), name);
        }
        for bad in ["", "pci@", "02.0", "pci@2.0", "pci@02.0/", "pci@1F.0", "pci@20.0", "pci@02.8", "pci@02.00", "pci@+2.0", "usb@1",
            "pci@00.0/00.0/00.0/00.0/00.0/00.0/00.0/00.0"]
        {
            assert_eq!(Place::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn places_differ_by_their_steps() {
        let root = Place::new(&[(0, 0)]).unwrap();
        assert_ne!(Some(root), Place::new(&[(0, 0), (0, 0)]), "how deep it is counts");
        assert_ne!(Place::new(&[(1, 0), (2, 0)]), Place::new(&[(2, 0), (1, 0)]));
        assert_eq!(Place::from_bits(root.to_bits()), Some(root), "bus 0, device 0 is a place too");
        assert_eq!(Place::from_bits(0), None);
    }
}
