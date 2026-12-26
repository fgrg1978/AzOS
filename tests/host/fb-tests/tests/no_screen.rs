// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A machine with no framebuffer: this binary registers none.

use azos_fb::{console, trusted};

/// The caller learns it at once, and shows the code elsewhere. **Mutant** `no-screen-fits`: red.
#[test]
fn no_screen_answers_at_once() {
    assert!(azos_fb::info().is_none());
    assert!(!trusted::fits());
    assert!(trusted::show(&[b"1 2 3 4 5 6"]).is_none());
    assert!(trusted::cut().hole.is_none());
    trusted::clear(0, None, |_| panic!("nothing was shown"));
    assert!(console::init().is_none());
}

/// The boot says it at the level a product build prints, and goes on. **Mutant** `no-screen-untold`: red.
#[test]
fn no_screen_is_told() {
    let boot = include_str!("../../../../kernel/src/boot/fb.rs");
    assert!(boot.contains("discover(dtb_ptr) else {\n        kwarn!(\"[FB] no framebuffer: this start has no screen\");\n        return;\n    };"));
}
