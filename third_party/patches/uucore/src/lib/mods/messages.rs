// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Reads one text out of an `en-US.ftl` file: `id = text`, lines indented below it, and `{ $name }` places.

/// The text of `id` in `source`, with each place filled from `args`. `None` when the file has no such text.
pub fn lookup(source: &str, id: &str, args: &[(&str, String)]) -> Option<String> {
    let mut lines = source.lines().skip_while(|line| value_of(line, id).is_none());
    let mut text = value_of(lines.next()?, id)?.to_owned();
    let more: Vec<&str> = lines.take_while(|line| line.trim().is_empty() || line.starts_with(' ')).collect();
    let indent = more.iter().filter(|line| !line.trim().is_empty()).map(|line| line.len() - line.trim_start().len()).min();
    for line in more {
        text.push('\n');
        text.push_str(line.get(indent.unwrap_or(0)..).unwrap_or_default());
    }
    Some(fill(text.trim_end(), args))
}

fn value_of<'a>(line: &'a str, id: &str) -> Option<&'a str> {
    line.strip_prefix(id)?.trim_start().strip_prefix('=').map(str::trim)
}

/// One pass: a brace inside an argument stays what the person typed.
fn fill(text: &str, args: &[(&str, String)]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('{') {
        out.push_str(before);
        let place = after.split_once('}').and_then(|(name, tail)| {
            let name = name.trim().strip_prefix('$')?;
            args.iter().find(|arg| arg.0 == name).map(|arg| (&arg.1, tail))
        });
        rest = if let Some((value, tail)) = place {
            out.push_str(value);
            tail
        } else {
            out.push('{');
            after
        };
    }
    out.push_str(rest);
    out
}
