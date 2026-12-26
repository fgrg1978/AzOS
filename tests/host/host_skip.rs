// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `host_needs!(on, "CONFIG_X=y[+CONFIG_Y=n]")`: a host test that reads Kconfig options returns at once when `on`
//! is false, and prints `HOST SKIP <test>: needs <lines>` straight to stderr, which libtest does not capture.
//! The gate counts those lines, fails an option row that prints one, and `gate_rows.py --check-skips`
//! requires a row of the suite that sets every line and names the test.

macro_rules! host_needs {
    ($on:expr, $lines:literal) => {
        if !$on {
            fn here() {}
            let name = ::std::any::type_name_of_val(&here);
            let line = ::std::format!("HOST SKIP {}: needs {}\n", name.strip_suffix("::here").unwrap_or(name), $lines);
            let _ = ::std::io::Write::write_all(&mut ::std::io::stderr(), line.as_bytes());
            return;
        }
    };
}
