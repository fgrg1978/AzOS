// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Entry of `tests/fuzz/pkg-fuzz` (`azpkg`) and its replay in this suite: the
//! `.azpkg` container parser (`Package::parse`, `parse_head`), its manifest
//! parser (`Meta::parse`) and the name and version grammars of the install
//! index, over bytes a stranger chose. Signature verification is not reached
//! (an input that is not signed by a key the device admits is refused before
//! the manifest is trusted); the parsers are what runs before it. This file is
//! `#[path]`-included by the fuzz crate.

use azos_pkg::index::{file_name_ok, slot_name_ok, Version};
use azos_pkg::meta::{image_name_ok, image_name_ok_at, META_FORMAT_MINOR};
use azos_pkg::{Meta, Package, MAX_API, MAX_IMAGES};

pub fn azpkg(data: &[u8]) {
    let full = Package::parse(data);
    let head = Package::parse_head(data);
    if let Ok(f) = &full {
        let h = head.as_ref().expect("a whole package has a head");
        assert_eq!((f.alg_id, f.key, f.sig, f.meta, f.rows), (h.alg_id, h.key, h.sig, h.meta, h.rows));
        assert_eq!(f.images.len(), f.images_len);
    }
    if let Ok(p) = &head {
        let _ = (p.alg(), p.key_id(), p.message(), p.id());
        assert!(p.images.len() <= data.len());
        check_meta(p.meta);
    }
    // The manifest is parsed after its signature in production; here as text on its own.
    check_meta(data);
    let _ = (file_name_ok(data), slot_name_ok(data), image_name_ok(data));
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = Version::parse(s);
    }
}

fn check_meta(text: &[u8]) {
    let Ok(m) = Meta::parse(text) else { return };
    assert!(m.api().len() <= MAX_API && m.images().len() <= MAX_IMAGES);
    assert!(!m.images().is_empty(), "a package with no image");
    for (i, img) in m.images().iter().enumerate() {
        assert!(image_name_ok_at(META_FORMAT_MINOR, img.name.as_bytes()), "image name {:?}", img.name);
        assert!(m.images()[..i].iter().all(|o| o.name != img.name), "a repeated image name");
    }
    let _ = (m.images_total(), m.runs_on(azos_pkg::HwClass::THIS));
    assert!(Meta::parse(text).is_ok(), "the parse is not repeatable");
}

#[cfg(test)]
mod replay {
    use super::*;

    const DIR: &str = env!("CARGO_MANIFEST_DIR");

    #[test]
    fn the_checked_in_packages_replay_clean() {
        let n = azos_fuzz_replay::replay(DIR, "pkg", "azpkg", azpkg);
        assert!(n >= 3, "{n} inputs");
    }

    /// What each seed is, by what the parsers say of it: the valid ones parse
    /// whole with a manifest, the damaged ones are refused where they are damaged.
    #[test]
    fn seeds_match_their_names() {
        use azos_pkg::{MetaError, ParseError};
        let seeds = azos_fuzz_replay::inputs(DIR, "pkg", "azpkg");
        let get = |n: &str| &seeds.iter().find(|(p, _)| p.ends_with(n)).unwrap_or_else(|| panic!("no seed {n}")).1;
        for ok in ["acme", "two_images"] {
            let p = Package::parse(get(ok)).unwrap_or_else(|e| panic!("{ok}: {e:?}"));
            assert!(Meta::parse(p.meta).is_ok(), "{ok}");
        }
        assert!(matches!(Package::parse(get("bad_magic")), Err(ParseError::Magic)));
        assert!(matches!(Package::parse(get("short_header")), Err(ParseError::Short)));
        assert!(matches!(Package::parse(get("truncated_head")), Err(ParseError::Short)));
        assert!(matches!(Package::parse(get("lying_lengths")), Err(ParseError::Length)));
        assert!(matches!(Package::parse(get("truncated_images")), Err(ParseError::Short)));
        let p = Package::parse(get("meta_repeated_key")).expect("the container is whole");
        assert_eq!(Meta::parse(p.meta).err(), Some(MetaError::Repeated));
        let p = Package::parse(get("meta_unknown_section")).expect("the container is whole");
        assert_eq!(Meta::parse(p.meta).err(), Some(MetaError::Unknown));
    }
}

/// Writes `tests/fuzz/pkg-fuzz/corpus/azpkg`. Run by hand to regenerate:
/// `cargo test --release write_fuzz_seeds -- --ignored`.
#[cfg(test)]
#[test]
#[ignore = "writes the checked-in fuzz seeds"]
fn write_fuzz_seeds() {
    use crate::{assemble, author, build, Spec};
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/pkg-fuzz/corpus/azpkg");
    std::fs::create_dir_all(&dir).unwrap();
    let put = |name: &str, v: &[u8]| std::fs::write(dir.join(name), v).unwrap();

    let acme = build(&Spec::acme(), &author());
    put("acme", &acme);

    let mut two = Spec::acme();
    two.images.push(("TOOL.ELF".into(), vec![0x7f; 64]));
    let rows = format!("{}{}", two.rows, crate::row("TOOL.ELF", "best_effort", 10, "{ kind = \"endpoint\", target = \"endpoint.tool\", perm = \"r\" }"));
    two.rows = rows;
    put("two_images", &build(&two, &author()));

    let mut bad = acme.clone();
    bad[0] ^= 0xff;
    put("bad_magic", &bad);
    put("short_header", &acme[..20]);
    put("truncated_head", &acme[..azos_pkg::container::HEADER_LEN + 40]);

    let mut lying = acme.clone();
    lying[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
    put("lying_lengths", &lying);

    put("truncated_images", &acme[..acme.len() - 100]);

    let spec = Spec::acme();
    let meta = spec.meta();
    let key = author().verifying_key();
    let pack = |m: &str| assemble(1, key.as_bytes(), &[0u8; 64], m.as_bytes(), spec.rows.as_bytes(), &[]);
    put("meta_repeated_key", &pack(&meta.replace("abi = ", "name = \"x\"\nabi = ")));
    put("meta_unknown_section", &pack(&format!("{meta}\n[extra]\n")));
}
