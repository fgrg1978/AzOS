// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Package metadata: a strict TOML subset, parsed only after the signature verifies.
//! Each key once, in order, no default. `[task.NAME]` rows are topology syntax, admitted like a signed topology.
//!
//! ```toml
//! format = "1.0"
//! name = "acme-vision"
//! version = "1.2.0"
//! abi = 1
//! sec_epoch = 3
//! hardware = ["sbc", "desktop"]
//! sbom_sha256 = "<64 hex>"
//! [api]
//! Names = 1
//! [image.VISION.ELF]
//! size = 183264
//! sha256 = "<64 hex>"
//! [image.HELPER.ELF]
//! size = 4096
//! sha256 = "<64 hex>"
//! row = "VISION.ELF"
//! syscalls = [2, 8, 20]
//! ops = [33025]
//! [driver]                      # format 1.3, only for a package that drives devices
//! place = "ring3"
//! match = ["virtio:4"]
//! ```
//!
//! An image name is 8.3 up to minor 3; from minor 4 its stem may be as long as a row name allows (`LONG_IMAGE_STEM_MAX`).
//!
//! `revokes` is reserved for a later revocation list and is refused until it has a meaning. An image runs under the row of its own name. From minor 1, `row` names the row of another image of the
//! package instead (that image has no `row` itself), so one row covers a set of images. From minor 5,
//! `syscalls` and `ops` name the calls the image makes, by number: its profile is what `azos_abi::package` allows of them. Without a
//! key the image keeps the whole ceiling.

use azos_limits::{PKG_MAX_API, PKG_MAX_IMAGES};

use crate::driver::{self, Driver};

/// The only metadata format.
pub const META_FORMAT: u32 = 1;
/// Minor of the canonical metadata form.
pub const META_FORMAT_MINOR: u32 = 5;
/// The minor that introduced the image key `row`; a file of an older minor that carries it is refused.
pub const IMAGE_ROW_META_MINOR: u32 = 1;
/// The minor that opened `[driver]`; a file of an older minor that carries it is refused.
pub const DRIVER_META_MINOR: u32 = 3;
/// The minor from which an image name may be longer than 8.3 (see [`image_name_ok_at`]); a file of an older minor
/// that carries one is refused.
pub const LONG_IMAGE_NAME_META_MINOR: u32 = 4;
/// Longest stem of a long image name: the longest row name (Kconfig `TOPOLOGY_NAME_MAX`) less `.ELF`, and not under
/// the 8 an 8.3 name has.
pub const LONG_IMAGE_STEM_MAX: usize = if azos_limits::TOPOLOGY_NAME_MAX > 12 { azos_limits::TOPOLOGY_NAME_MAX - 4 } else { 8 };
/// The minor that introduced the image keys `syscalls` and `ops`; a file of an older minor that carries one is refused.
pub const IMAGE_CALLS_META_MINOR: u32 = 5;
/// Interfaces one package may require (Kconfig `PKG_MAX_API`).
pub const MAX_API: usize = PKG_MAX_API as usize;
/// Images one package may carry (Kconfig `PKG_MAX_IMAGES`).
pub const MAX_IMAGES: usize = PKG_MAX_IMAGES as usize;

/// One bit of [`Meta::hardware`]. The device's class is Kconfig `HWCLASS`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum HwClass {
    /// Small boards (`HWCLASS_EMBEDDED`).
    Embedded = 1,
    /// Single-board computers (`HWCLASS_SBC`).
    Sbc = 2,
    /// Desktops and workstations (`HWCLASS_DESKTOP`).
    Desktop = 4,
    /// Servers and gateways (`HWCLASS_SERVER`).
    Server = 8,
}

impl HwClass {
    /// The class Kconfig `HWCLASS` selected.
    pub const THIS: HwClass = if azos_limits::HWCLASS_EMBEDDED {
        HwClass::Embedded
    } else if azos_limits::HWCLASS_DESKTOP {
        HwClass::Desktop
    } else if azos_limits::HWCLASS_SERVER {
        HwClass::Server
    } else {
        HwClass::Sbc
    };

    /// The class a metadata word names.
    pub fn from_word(w: &[u8]) -> Option<Self> {
        Some(match w {
            b"embedded" => HwClass::Embedded,
            b"sbc" => HwClass::Sbc,
            b"desktop" => HwClass::Desktop,
            b"server" => HwClass::Server,
            _ => return None,
        })
    }
}

/// One image of the package.
#[derive(Clone, Copy, Debug)]
pub struct Image<'a> {
    /// The program's file name, 8.3, upper case, `.ELF`: also its row's name unless `row` gives another.
    pub name: &'a str,
    /// Its length in bytes.
    pub size: u32,
    /// Its SHA-256.
    pub sha256: [u8; 32],
    /// The name of the image whose row this image runs under; empty: the row of its own name.
    pub row: &'a str,
    /// The syscalls it declares; `None`: it declares nothing.
    pub syscalls: Option<Calls<'a>>,
    /// The invoke ops it declares.
    pub ops: Option<Calls<'a>>,
}

/// A list of call numbers as the metadata spells it, checked: `[1, 2]`, each once, in order.
#[derive(Clone, Copy, Debug)]
pub struct Calls<'a>(&'a [u8]);

/// The numbers, not the spelling.
impl PartialEq for Calls<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl<'a> Calls<'a> {
    fn parse(v: &'a [u8]) -> Result<Self, MetaError> {
        let calls = Calls(trim(v.strip_prefix(b"[").and_then(|v| v.strip_suffix(b"]")).ok_or(MetaError::Value)?));
        let mut last = None;
        for item in calls.items() {
            let n = uint(item).and_then(|n| u16::try_from(n).ok()).ok_or(MetaError::Value)?;
            if last.is_some_and(|l| l >= n) {
                return Err(MetaError::Value);
            }
            last = Some(n);
        }
        Ok(calls)
    }

    fn items(self) -> impl Iterator<Item = &'a [u8]> {
        self.0.split(|&b| b == b',').map(trim).filter(move |_| !self.0.is_empty())
    }

    /// The numbers.
    pub fn iter(self) -> impl Iterator<Item = u16> + 'a {
        self.items().filter_map(|i| u16::try_from(uint(i)?).ok())
    }
}

impl<'a> Image<'a> {
    /// The name of the row this image runs under.
    pub fn row_name(&self) -> &'a str {
        if self.row.is_empty() { self.name } else { self.row }
    }

    /// Does `other` run under the same row with the same calls declared?
    pub fn runs_as(&self, other: &Self) -> bool {
        self.row_name() == other.row_name() && self.syscalls == other.syscalls && self.ops == other.ops
    }
}

/// The metadata, borrowed from its text.
#[derive(Clone, Copy, Debug)]
pub struct Meta<'a> {
    /// The package's name.
    pub name: &'a str,
    /// Its version, opaque text.
    pub version: &'a str,
    /// `azos_abi::ABI_VERSION` (major.minor word) it was built for.
    pub abi: u32,
    /// Security epoch the package was signed against. Below the device's
    /// anti-rollback floor it is refused, so a pre-fix package cannot return.
    pub sec_epoch: u32,
    /// The classes it runs on (`HwClass` bits).
    pub hardware: u8,
    /// SHA-256 of the SPDX document that travels beside the package.
    pub sbom_sha256: [u8; 32],
    api: [(&'a str, u32); MAX_API],
    api_len: usize,
    images: [Image<'a>; MAX_IMAGES],
    images_len: usize,
    driver: Option<Driver<'a>>,
}

impl<'a> Meta<'a> {
    /// The devices its driver is for. `None`: it drives none.
    pub fn driver(&self) -> Option<&Driver<'a>> {
        self.driver.as_ref()
    }

    /// Lowest level required of each interface, in the order written.
    pub fn api(&self) -> &[(&'a str, u32)] {
        &self.api[..self.api_len]
    }

    /// Its images, in the order they follow one another in the container.
    pub fn images(&self) -> &[Image<'a>] {
        &self.images[..self.images_len]
    }

    /// May it run on `class`?
    pub fn runs_on(&self, class: HwClass) -> bool {
        self.hardware & class as u8 != 0
    }

    /// The total bytes of the images.
    pub fn images_total(&self) -> u64 {
        self.images().iter().map(|i| i.size as u64).sum()
    }
}

/// Why the metadata is refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MetaError {
    /// Not UTF-8 text.
    Text,
    /// A line that is not `key = value`, a section header, a comment or blank.
    Syntax,
    /// A key or section this format does not have, or one out of its place.
    Unknown,
    /// A key or section given twice.
    Repeated,
    /// A value outside the alphabet, length or range its key has.
    Value,
    /// A required key is missing, or the package has no image.
    Missing,
    /// More images or interface levels than `PKG_MAX_IMAGES` / `PKG_MAX_API`.
    TooMany,
    /// `format` is not [`META_FORMAT`].
    Format,
    /// A valid reserved declaration with no consumer yet.
    Reserved,
    /// `format = 1.0` written as a number: a TOML reader reads it as a float, and 1.10 as 1.1.
    /// Write the string `format = "1.0"`.
    FormatWriteAsString,
}

const K_FORMAT: u8 = 1;
const K_NAME: u8 = 2;
const K_VERSION: u8 = 4;
const K_ABI: u8 = 8;
const K_HARDWARE: u8 = 16;
const K_SBOM: u8 = 32;
const K_EPOCH: u8 = 64;
const K_ALL: u8 = 127;

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-'
}

/// A package name: 1..=32 of `[A-Za-z0-9._-]`.
pub(crate) fn name_ok(s: &[u8]) -> bool {
    !s.is_empty() && s.len() <= 32 && s.iter().all(|&b| is_word(b))
}

/// A version: 1..=24 of `[A-Za-z0-9._+-]`.
fn version_ok(s: &[u8]) -> bool {
    !s.is_empty() && s.len() <= 24 && s.iter().all(|&b| is_word(b) || b == b'+')
}

/// An interface name: a letter, then up to 23 letters and digits.
fn iface_ok(s: &[u8]) -> bool {
    !s.is_empty() && s.len() <= 24 && s[0].is_ascii_alphabetic() && s.iter().all(|b| b.is_ascii_alphanumeric())
}

/// An image name: FAT 8.3, upper case, extension `ELF`.
pub fn image_name_ok(s: &[u8]) -> bool {
    let Some(dot) = s.iter().position(|&b| b == b'.') else { return false };
    let (stem, ext) = (&s[..dot], &s[dot + 1..]);
    let up = |b: &u8| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_';
    (1..=8).contains(&stem.len()) && stem.iter().all(up) && ext == b"ELF"
}

/// An image name in a file of format minor `minor`: 8.3 below [`LONG_IMAGE_NAME_META_MINOR`]; from it a stem of up to
/// [`LONG_IMAGE_STEM_MAX`] of the same alphabet, so the name is still the one of its row.
///
/// **Canary:** `pkg-long-name-any-minor-canary` reads the long form at every minor.
pub fn image_name_ok_at(minor: u32, s: &[u8]) -> bool {
    if minor < LONG_IMAGE_NAME_META_MINOR && !cfg!(feature = "pkg-long-name-any-minor-canary") {
        return image_name_ok(s);
    }
    let up = |b: &u8| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_';
    s.strip_suffix(b".ELF").is_some_and(|stem| (1..=LONG_IMAGE_STEM_MAX).contains(&stem.len()) && stem.iter().all(up))
}

pub(crate) fn trim(s: &[u8]) -> &[u8] {
    let a = s.iter().position(|&b| b != b' ' && b != b'\t').unwrap_or(s.len());
    let b = s.iter().rposition(|&b| b != b' ' && b != b'\t').map_or(a, |p| p + 1);
    &s[a..b]
}

pub(crate) fn hex32(s: &[u8]) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let nib = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = nib(s[2 * i])? << 4 | nib(s[2 * i + 1])?;
    }
    Some(out)
}

pub(crate) fn uint(s: &[u8]) -> Option<u32> {
    if s.is_empty() || s.len() > 10 || (s.len() > 1 && s[0] == b'0') {
        return None;
    }
    let mut n: u64 = 0;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        n = n * 10 + (b - b'0') as u64;
    }
    u32::try_from(n).ok()
}

/// `"text"` with nothing after it, no escapes: the text.
pub(crate) fn quoted(v: &[u8]) -> Option<&[u8]> {
    let inner = v.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    (!inner.contains(&b'"') && !inner.contains(&b'\\')).then_some(inner)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sect {
    Top,
    Api,
    Image,
    Object,
    Driver,
}

impl<'a> Meta<'a> {
    /// Metadata in `text`, or the first defect.
    pub fn parse(text: &'a [u8]) -> Result<Self, MetaError> {
        core::str::from_utf8(text).map_err(|_| MetaError::Text)?;
        let empty = Image { name: "", size: 0, sha256: [0; 32], row: "", syscalls: None, ops: None };
        let mut m = Meta {
            name: "",
            version: "",
            abi: 0,
            sec_epoch: 0,
            hardware: 0,
            sbom_sha256: [0; 32],
            api: [("", 0); MAX_API],
            api_len: 0,
            images: [empty; MAX_IMAGES],
            images_len: 0,
            driver: None,
        };
        let (mut minor, mut place_set) = (0u32, false);
        let (mut seen, mut sect, mut api_seen) = (0u8, Sect::Top, false);
        let (mut size_set, mut hash_set) = (false, false);
        let mut object_kind = false;
        let mut has_object = false;
        for raw in text.split(|&b| b == b'\n') {
            let line = trim(raw.strip_suffix(b"\r").unwrap_or(raw));
            if line.is_empty() || line[0] == b'#' {
                continue;
            }
            if line[0] == b'[' {
                let inner = &line.strip_suffix(b"]").ok_or(MetaError::Syntax)?[1..];
                if seen != K_ALL {
                    // Every top-level key comes before the first section.
                    return Err(MetaError::Missing);
                }
                if sect == Sect::Image && !(size_set && hash_set) {
                    return Err(MetaError::Missing);
                }
                if sect == Sect::Object && !object_kind {
                    return Err(MetaError::Missing);
                }
                if sect == Sect::Driver {
                    // It is the last section.
                    return Err(if inner == b"driver" { MetaError::Repeated } else { MetaError::Unknown });
                }
                if inner == b"driver" {
                    if minor < DRIVER_META_MINOR {
                        return Err(MetaError::Reserved);
                    }
                    if m.images_len == 0 {
                        return Err(MetaError::Missing);
                    }
                    sect = Sect::Driver;
                    continue;
                }
                if let Some(name) = inner.strip_prefix(b"object.") {
                    if !name_ok(name) || matches!(name, b"." | b"..") {
                        return Err(MetaError::Value);
                    }
                    sect = Sect::Object;
                    object_kind = false;
                    has_object = true;
                } else if inner == b"api" {
                    if api_seen || m.images_len != 0 {
                        return Err(if api_seen { MetaError::Repeated } else { MetaError::Unknown });
                    }
                    api_seen = true;
                    sect = Sect::Api;
                } else if let Some(name) = inner.strip_prefix(b"image.") {
                    if !image_name_ok_at(minor, name) {
                        return Err(MetaError::Value);
                    }
                    if m.images_len == MAX_IMAGES {
                        return Err(MetaError::TooMany);
                    }
                    // image_name_ok accepts only ASCII, so this check is defensive.
                    let name = core::str::from_utf8(name).map_err(|_| MetaError::Text)?;
                    if m.images().iter().any(|i| i.name == name) {
                        return Err(MetaError::Repeated);
                    }
                    m.images[m.images_len] = Image { name, ..empty };
                    m.images_len += 1;
                    (size_set, hash_set) = (false, false);
                    sect = Sect::Image;
                } else {
                    return Err(MetaError::Unknown);
                }
                continue;
            }
            let eq = line.iter().position(|&b| b == b'=').ok_or(MetaError::Syntax)?;
            let (key, val) = (trim(&line[..eq]), trim(&line[eq + 1..]));
            match sect {
                Sect::Top => {
                    let bit = match key {
                        b"format" => K_FORMAT,
                        b"name" => K_NAME,
                        b"version" => K_VERSION,
                        b"abi" => K_ABI,
                        b"sec_epoch" => K_EPOCH,
                        b"hardware" => K_HARDWARE,
                        b"sbom_sha256" => K_SBOM,
                        b"revokes" => return Err(MetaError::Reserved),
                        _ => return Err(MetaError::Unknown),
                    };
                    if seen & bit != 0 {
                        return Err(MetaError::Repeated);
                    }
                    // `format` is first. An unknown format stops the rest of the parse.
                    if seen == 0 && bit != K_FORMAT {
                        return Err(MetaError::Format);
                    }
                    seen |= bit;
                    match bit {
                        K_FORMAT => minor = format_version(val)?,
                        K_NAME => {
                            let v = quoted(val).filter(|v| name_ok(v)).ok_or(MetaError::Value)?;
                            m.name = core::str::from_utf8(v).map_err(|_| MetaError::Text)?;
                        }
                        K_VERSION => {
                            let v = quoted(val).filter(|v| version_ok(v)).ok_or(MetaError::Value)?;
                            m.version = core::str::from_utf8(v).map_err(|_| MetaError::Text)?;
                        }
                        K_ABI => m.abi = uint(val).ok_or(MetaError::Value)?,
                        K_EPOCH => m.sec_epoch = uint(val).ok_or(MetaError::Value)?,
                        K_HARDWARE => m.hardware = hardware(val)?,
                        _ => m.sbom_sha256 = quoted(val).and_then(hex32).ok_or(MetaError::Value)?,
                    }
                }
                Sect::Api => {
                    if !iface_ok(key) || m.api().iter().any(|(n, _)| n.as_bytes() == key) {
                        return Err(if iface_ok(key) { MetaError::Repeated } else { MetaError::Value });
                    }
                    let level = uint(val).filter(|&l| l != 0 && l <= u16::MAX as u32).ok_or(MetaError::Value)?;
                    if m.api_len == MAX_API {
                        return Err(MetaError::TooMany);
                    }
                    m.api[m.api_len] = (core::str::from_utf8(key).map_err(|_| MetaError::Text)?, level);
                    m.api_len += 1;
                }
                Sect::Object => match key {
                    b"kind" if !object_kind => {
                        match quoted(val).unwrap_or(val) {
                            b"driver" | b"firmware" | b"module" => object_kind = true,
                            _ => return Err(MetaError::Value),
                        }
                    }
                    b"kind" => return Err(MetaError::Repeated),
                    _ => return Err(MetaError::Unknown),
                },
                Sect::Driver => match key {
                    b"place" if !place_set => {
                        driver::place(quoted(val).ok_or(MetaError::Value)?)?;
                        place_set = true;
                    }
                    b"match" if m.driver.is_none() => m.driver = Some(Driver::parse(val)?),
                    b"place" | b"match" => return Err(MetaError::Repeated),
                    _ => return Err(MetaError::Unknown),
                },
                Sect::Image => {
                    let img = &mut m.images[m.images_len - 1];
                    match key {
                        b"size" if !size_set => {
                            img.size = uint(val).filter(|&n| n != 0).ok_or(MetaError::Value)?;
                            size_set = true;
                        }
                        b"sha256" if !hash_set => {
                            img.sha256 = quoted(val).and_then(hex32).ok_or(MetaError::Value)?;
                            hash_set = true;
                        }
                        b"size" | b"sha256" => return Err(MetaError::Repeated),
                        b"row" if minor >= IMAGE_ROW_META_MINOR && img.row.is_empty() => {
                            let r = quoted(val).filter(|r| image_name_ok_at(minor, r)).ok_or(MetaError::Value)?;
                            img.row = core::str::from_utf8(r).map_err(|_| MetaError::Text)?;
                        }
                        b"row" if minor >= IMAGE_ROW_META_MINOR => return Err(MetaError::Repeated),
                        b"syscalls" | b"ops" if minor >= IMAGE_CALLS_META_MINOR => {
                            let calls = if key == b"ops" { &mut img.ops } else { &mut img.syscalls };
                            if calls.is_some() {
                                return Err(MetaError::Repeated);
                            }
                            *calls = Some(Calls::parse(val)?);
                        }
                        b"personality" => return Err(MetaError::Reserved),
                        _ => return Err(MetaError::Unknown),
                    }
                }
            }
        }
        if sect == Sect::Object && !object_kind {
            return Err(MetaError::Missing);
        }
        if sect == Sect::Driver && !(place_set && m.driver.is_some()) {
            return Err(MetaError::Missing);
        }
        if has_object {
            return Err(MetaError::Reserved);
        }
        if seen != K_ALL || m.images_len == 0 || (sect == Sect::Image && !(size_set && hash_set)) {
            return Err(MetaError::Missing);
        }
        // A row is named after an image that runs under its own row: no chain, no row of its own name written twice.
        let leads = |name: &str| m.images().iter().any(|l| l.name == name && l.row.is_empty());
        if !cfg!(feature = "pkg-row-any-image-canary")
            && m.images().iter().any(|i| !i.row.is_empty() && (i.row == i.name || !leads(i.row)))
        {
            return Err(MetaError::Value);
        }
        Ok(m)
    }
}

/// The minor of `"1.N"`, up to [`META_FORMAT_MINOR`], or 0 for the bare major `1`; an unquoted `1.0` is a float to a TOML reader.
fn format_version(v: &[u8]) -> Result<u32, MetaError> {
    let dotted = |s: &[u8]| s.iter().position(|&b| b == b'.').map(|dot| (uint(&s[..dot]), uint(&s[dot + 1..])));
    match quoted(v) {
        Some(text) => match dotted(text) {
            Some((Some(META_FORMAT), Some(minor))) if minor <= META_FORMAT_MINOR => Ok(minor),
            _ => Err(MetaError::Format),
        },
        None if dotted(v).is_some_and(|(major, _)| major.is_some()) => Err(MetaError::FormatWriteAsString),
        None if uint(v) == Some(META_FORMAT) => Ok(0),
        _ => Err(MetaError::Format),
    }
}

/// `["sbc", "desktop"]`: one or more known classes, none twice.
fn hardware(v: &[u8]) -> Result<u8, MetaError> {
    let inner = v.strip_prefix(b"[").and_then(|v| v.strip_suffix(b"]")).ok_or(MetaError::Value)?;
    let mut mask = 0u8;
    for item in inner.split(|&b| b == b',') {
        let item = trim(item);
        let class = quoted(item).and_then(HwClass::from_word).ok_or(MetaError::Value)? as u8;
        if mask & class != 0 {
            return Err(MetaError::Value);
        }
        mask |= class;
    }
    Ok(mask)
}
