// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The lookup a fast repeat of a gate row changes (feature `image-digest-skip-canary`), and nothing else does.

use crate::image_by_name::bound_digest;
use azos_caps::seccomp::{digest_named, image_digest, image_for_digest};

/// **Canary.** The feature (gate row `exec: fast repeat lookup canary`): the bytes take the row of their name.
#[test]
fn changed_bytes_are_bound_to_no_row() {
    let changed = image_digest(b"\x7fELF bytes no table knows");
    assert_eq!(bound_digest(b"/fat/UHELLO.ELF", changed), changed);
    assert!(image_for_digest(&changed).is_none());
}

#[cfg(feature = "image-digest-skip-canary")]
#[test]
fn a_fast_repeat_gives_changed_bytes_the_row_of_their_name() {
    let looked_up = bound_digest(b"/fat/UHELLO.ELF", image_digest(b"\x7fELF bytes no table knows"));
    assert_eq!(image_for_digest(&looked_up).expect("a shipped row").image, "UHELLO.ELF");
}

#[test]
fn known_bytes_keep_their_own_row_and_strangers_have_none_in_every_build() {
    let uhello = digest_named(b"UHELLO.ELF").expect("a shipped image");
    assert_eq!(bound_digest(b"/fat/ABITEST.ELF", uhello), uhello, "bytes copied over another name keep their row");
    let changed = image_digest(b"\x7fELF bytes no table knows");
    for path in [&b"/pkg/APPS/UHELLO.ELF"[..], b"/fat/NOTSHIP.ELF", b"/fat/D/UHELLO.ELF", b"UHELLO.ELF", b""] {
        assert_eq!(bound_digest(path, changed), changed, "{}", String::from_utf8_lossy(path));
    }
}
