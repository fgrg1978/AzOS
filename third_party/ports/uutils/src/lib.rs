// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The commands, each with the texts it shows. A program is one of them, or all of them by name.

use std::io::{stdout, ErrorKind, Write as _};

/// `code`, once everything written has gone out. A reader that closed its end is no error.
fn ended(code: i32) -> i32 {
    match stdout().flush() {
        Err(e) if e.kind() != ErrorKind::BrokenPipe => {
            uucore::show_error!("{}", uucore::error::strip_errno(&e));
            1
        }
        _ => code,
    }
}

macro_rules! commands {
    ($($name:ident: $text:literal, $krate:ident, $texts:literal;)+) => {
        $(
            pub fn $name() -> i32 {
                uucore::locale::set_texts(include_str!($texts));
                ended($krate::uumain(uucore::args_os()))
            }
        )+

        /// The names [`run`] knows.
        pub const NAMES: &[&str] = &[$($text),+];

        /// Run the command called `name`.
        pub fn run(name: &str) -> Option<i32> {
            match name {
                $($text => Some($name()),)+
                _ => None,
            }
        }
    };
}

commands! {
    basename: "basename", uu_basename, "../../../vendor/uu_basename/locales/en-US.ftl";
    cat: "cat", uu_cat, "../../../patches/uu_cat/locales/en-US.ftl";
    dirname: "dirname", uu_dirname, "../../../patches/uu_dirname/locales/en-US.ftl";
    r#false: "false", uu_false, "../../../vendor/uu_false/locales/en-US.ftl";
    pwd: "pwd", uu_pwd, "../../../vendor/uu_pwd/locales/en-US.ftl";
    r#true: "true", uu_true, "../../../vendor/uu_true/locales/en-US.ftl";
}
