// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Rust std’s process-local variable store, initially empty.

pub use super::common::Env;
use crate::ffi::{OsStr, OsString};
use crate::io;
use crate::sync::Mutex;

static ENV: Mutex<Option<Vec<(OsString, OsString)>>> = Mutex::new(None);

fn with<R>(f: impl FnOnce(&mut Vec<(OsString, OsString)>) -> R) -> R {
    let mut g = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let v = g.get_or_insert_with(Vec::new);
    f(v)
}

pub fn env() -> Env {
    Env::new(with(|v| v.clone()))
}

pub fn getenv(key: &OsStr) -> Option<OsString> {
    with(|v| v.iter().find(|(k, _)| k == key).map(|(_, val)| val.clone()))
}

pub unsafe fn setenv(key: &OsStr, val: &OsStr) -> io::Result<()> {
    with(|v| match v.iter_mut().find(|(k, _)| k == key) {
        Some(e) => e.1 = val.to_os_string(),
        None => v.push((key.to_os_string(), val.to_os_string())),
    });
    Ok(())
}

pub unsafe fn unsetenv(key: &OsStr) -> io::Result<()> {
    with(|v| v.retain(|(k, _)| k != key));
    Ok(())
}
