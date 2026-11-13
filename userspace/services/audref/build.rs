// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The stack this image asks for: 20 KiB, as `logd`'s: the deepest static
//! chain is the files' recovery (`Store::recover`, `scan`), a few KiB of lines.
//!
//! lld writes it as the `p_memsz` of the image's `PT_GNU_STACK` header, which
//! the loader reads (crates/core/sched/src/process.rs, `elf_bounds::stack_bytes`).
//! tools/lint/user_stacks.py checks the figure against the image's deepest
//! static call chain.

fn main() {
    println!("cargo:rustc-link-arg-bins=-zstack-size={}", 20 * 1024);
}
