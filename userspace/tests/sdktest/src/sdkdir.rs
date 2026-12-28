// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The std child of the SDK's lent-directory test.
#![forbid(unsafe_code)]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use azos_libsys as azos;

fn main() -> std::process::ExitCode {
    std::process::ExitCode::from(if lent_dir_child() { 0 } else { 1 })
}

fn lent_dir_child() -> bool {
    let Some(dir) = azos::fs::startup_dir() else { return false };
    if azos::arg(1) != Some(&b"lent-dir"[..]) || azos::fs::root().ok().map(|d| d.raw()) != Some(dir.raw()) {
        return false;
    }
    let Ok(native) = azos::fs::open_root(b"/CONFIG.INI\0", azos::OpenFlags::READ) else { return false };
    let mut native_bytes = [0; 16];
    let Ok(n) = azos::fs::read_at(native.as_ref(), 0, &mut native_bytes) else { return false };
    use std::io::Read;
    let mut std_bytes = [0; 16];
    let Ok(mut file) = std::fs::File::open("/CONFIG.INI") else { return false };
    if n == 0 || n > std_bytes.len() || file.read_exact(&mut std_bytes[..n]).is_err() || native_bytes[..n] != std_bytes[..n] {
        return false;
    }
    if std::env::args().nth(2).as_deref() == Some("pipe") {
        use std::io::Write;
        let mut out = std::io::stdout();
        if out.write_all(b"std ").is_err() || out.flush().is_err() { return false; }
        if azos::roles::write_all(azos::Role::Out, b"native").is_err() { return false; }
    }
    true
}
