// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Native id lines this image keeps (`<driver> <selector> [boot] [dma[=A|B]] [if=A|B]`), the per-driver records they
//! make, and a selector's Rust literal. A line whose `if=` symbols are all off is left out. `dma`: the driver maps every
//! page its device reaches through its DMA domain (`DmaDomain::map` before the device starts, `DmaDomain::enable` before
//! it runs); `dma=A|B` declares it only when one of the symbols is on. A foreign environment refuses an id this table holds.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use super::pattern::{Pattern, ANY};

/// Host canaries of tests/host/hwbus-tests (src/ids.rs); a build script never has them.
struct Canary {
    ignored: bool,
    unconditional: bool,
    disagree: bool,
}

#[cfg(test)]
const CANARY: Canary = Canary {
    ignored: cfg!(feature = "ids-dma-ignored-canary"),
    unconditional: cfg!(feature = "ids-dma-unconditional-canary"),
    disagree: cfg!(feature = "ids-dma-disagree-canary"),
};
#[cfg(not(test))]
const CANARY: Canary = Canary { ignored: false, unconditional: false, disagree: false };

/// The `.config` values of the symbols the lines name. With no `.config` every symbol reads as on.
pub type Config = BTreeMap<String, String>;

pub struct Native {
    pub pattern: String,
    pub driver: String,
    pub boot: bool,
    /// The `dma` option as written: every line of a driver carries the same one.
    pub dma: Option<String>,
    /// What `dma` declares under this config.
    pub maps_dma: bool,
    pub origin: String,
}

pub fn lit(p: &Pattern<'_>) -> String {
    let f = |v: u32| if v == ANY { "crate::pattern::ANY".to_string() } else { format!("{v:#x}") };
    match p {
        Pattern::Pci { vendor, device, class, class_mask } => format!(
            "Pattern::Pci {{ vendor: {}, device: {}, class: {:#x}, class_mask: {:#x} }}",
            f(*vendor), f(*device), class, class_mask
        ),
        Pattern::Dt(s) => format!("Pattern::Dt({s:?})"),
        Pattern::Virtio(id) => format!("Pattern::Virtio({id})"),
        Pattern::Acpi(s) => format!("Pattern::Acpi({s:?})"),
    }
}

fn on(syms: &str, cfg: Option<&Config>) -> bool {
    cfg.is_none_or(|c| syms.split('|').any(|s| c.get(s).is_some_and(|v| v == "y")))
}

/// The symbols `if=` and `dma=` name in `text`: only they decide the table, so a change to any other option leaves it fresh.
pub fn symbols(text: &str) -> Vec<&str> {
    text.lines()
        .flat_map(|l| l.split('#').next().unwrap().split_whitespace())
        .filter_map(|t| t.strip_prefix("if=").or_else(|| t.strip_prefix("dma=")))
        .flat_map(|s| s.split('|'))
        .collect()
}

/// One line of a `hwbus.ids` file: `None` for a blank or comment line, or one whose `if=` is off.
pub fn parse_line(line: &str, origin: &str, cfg: Option<&Config>) -> Result<Option<Native>, String> {
    let line = line.split('#').next().unwrap().trim();
    if line.is_empty() {
        return Ok(None);
    }
    let mut it = line.split_whitespace();
    let (Some(driver), Some(selector)) = (it.next(), it.next()) else {
        return Err(format!("{origin}: want `<driver> <selector> [boot] [dma[=SYMBOL]] [if=SYMBOL]`"));
    };
    let (mut keep, mut boot, mut dma) = (true, false, None);
    for opt in it {
        if opt == "boot" {
            boot = true;
        } else if let Some(syms) = opt.strip_prefix("if=") {
            keep &= on(syms, cfg);
        } else if opt == "dma" || opt.strip_prefix("dma=").is_some_and(|s| !s.is_empty()) {
            if dma.replace(opt).is_some() {
                return Err(format!("{origin}: `dma` given twice"));
            }
        } else {
            return Err(format!("{origin}: unknown option {opt:?} (boot, dma, dma=SYMBOL, if=SYMBOL)"));
        }
    }
    if Pattern::parse(selector).is_none() {
        return Err(format!("{origin}: {selector:?} is not a selector (pci:V:D, pciclass:C:M, dt:S, virtio:N)"));
    }
    let maps_dma =
        !CANARY.ignored && dma.is_some_and(|d| CANARY.unconditional || d.strip_prefix("dma=").is_none_or(|s| on(s, cfg)));
    Ok(keep.then(|| Native {
        pattern: selector.to_string(),
        driver: driver.to_string(),
        boot,
        dma: dma.map(str::to_string),
        maps_dma,
        origin: origin.to_string(),
    }))
}

/// One record per driver name, in first-appearance order. Every line of a driver must agree on `boot` and `dma`.
pub fn drivers(native: &[Native]) -> Result<Vec<(&str, Vec<&Native>)>, String> {
    let mut drivers: Vec<(&str, Vec<&Native>)> = Vec::new();
    for n in native {
        match drivers.iter_mut().find(|(d, _)| *d == n.driver) {
            Some((_, v)) => v.push(n),
            None => drivers.push((&n.driver, vec![n])),
        }
    }
    for (name, lines) in &drivers {
        if let Some(odd) = lines.iter().find(|l| l.boot != lines[0].boot) {
            return Err(format!("driver {name:?}: {} and {} disagree on `boot`", lines[0].origin, odd.origin));
        }
        if let Some(odd) = lines.iter().find(|l| l.dma != lines[0].dma && !CANARY.disagree) {
            return Err(format!("driver {name:?}: {} and {} disagree on `dma`", lines[0].origin, odd.origin));
        }
    }
    Ok(drivers)
}

/// Every kept line of the listed `hwbus.ids` files, under the `.config` of `root`.
pub fn read(root: &Path) -> Vec<Native> {
    let files = super::id_files::id_files(root).unwrap_or_else(|e| panic!("azos_hwbus: {e}"));
    let texts: Vec<(String, String)> =
        files.iter().map(|f| (f.strip_prefix(root).unwrap().display().to_string(), fs::read_to_string(f).unwrap())).collect();
    let mut names: Vec<&str> = texts.iter().flat_map(|(_, t)| symbols(t)).collect();
    names.sort();
    names.dedup();
    let cfg: Option<Config> = azos_config::limits::lookup(root, &names).map(|m| m.into_iter().collect());
    let mut native = Vec::new();
    for (path, text) in &texts {
        for (n, line) in text.lines().enumerate() {
            native.extend(parse_line(line, &format!("{path}:{}", n + 1), cfg.as_ref()).unwrap_or_else(|e| panic!("azos_hwbus: {e}")));
        }
    }
    native
}
