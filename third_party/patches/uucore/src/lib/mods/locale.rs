// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The texts a command shows, in English. The program hands over its own `en-US.ftl`; the shared ones are here.
//! It stands where upstream has Fluent and its language data, so neither is linked.

use std::sync::OnceLock;

use super::messages::lookup;

const COMMON: &str = include_str!("../../../locales/en-US.ftl");

static OWN: OnceLock<&str> = OnceLock::new();

/// Give the command its texts, once, before it runs.
pub fn set_texts(own: &'static str) {
    let _ = OWN.set(own);
}

/// The text of `id`, or `id` itself when no file has it.
pub fn get_message(id: &str) -> String {
    get_message_with_args(id, &[])
}

/// [`get_message`] with each `{ $name }` place filled.
pub fn get_message_with_args(id: &str, args: &[(&str, String)]) -> String {
    [OWN.get().copied().unwrap_or_default(), COMMON]
        .iter()
        .find_map(|source| lookup(source, id, args))
        .unwrap_or_else(|| id.to_owned())
}

/// The text of a message, with `"name" => value` for each of its places.
#[macro_export]
macro_rules! translate {
    ($id:expr) => {
        $crate::locale::get_message($id)
    };
    ($id:expr, $($key:expr => $value:expr),+ $(,)?) => {
        $crate::locale::get_message_with_args($id, &[$(($key, $value.to_string())),+])
    };
}

/// [`translate!`]: no value is written in a locale's own way here.
#[macro_export]
macro_rules! translate_text {
    ($($part:tt)+) => {
        $crate::translate!($($part)+)
    };
}

pub use translate;
pub use translate_text;
