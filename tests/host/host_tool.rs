// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `host_lacks_tool!("swtpm")`: a host test that needs a program of the host which is not there returns at once and
//! prints `HOST SKIP <test>: lacks tool <tool>` straight to stderr, which libtest does not capture. The gate counts
//! those lines, names the tools in its summary, and never takes the test for one that ran. A second argument is
//! the value a helper returns instead (`host_lacks_tool!("swtpm", None)`). The test's name is its thread's: libtest
//! runs each test on a thread of that name.

macro_rules! host_lacks_tool {
    ($tool:literal $(, $ret:expr)?) => {{
        fn here() {}
        let at = ::std::any::type_name_of_val(&here);
        let thread = ::std::thread::current();
        let name = thread.name().filter(|n| *n != "main").unwrap_or(at.strip_suffix("::here").unwrap_or(at));
        let line = ::std::format!("HOST SKIP {}: lacks tool {}\n", name, $tool);
        let _ = ::std::io::Write::write_all(&mut ::std::io::stderr(), line.as_bytes());
        return $($ret)?;
    }};
}
