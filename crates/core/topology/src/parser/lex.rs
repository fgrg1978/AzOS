// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Lexer helpers of the topology parser: scalars and lines over byte slices.

use super::ParseError;

#[inline]
pub(super) fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

#[inline]
pub(super) fn is_eol(b: u8) -> bool {
    matches!(b, b'\n' | b'\r')
}

#[inline]
pub(super) fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

#[inline]
pub(super) fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// Skip leading spaces and tabs (not newlines).
pub(super) fn skip_inline_ws(input: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < input.len() && is_ws(input[i]) {
        i += 1;
    }
    &input[i..]
}

/// Read one logical line (until first `\n`), returning (line, rest).
/// The newline is consumed in `rest`. Strips trailing `\r`.
pub(super) fn take_line(input: &[u8]) -> (&[u8], &[u8]) {
    let mut i = 0;
    while i < input.len() && input[i] != b'\n' {
        i += 1;
    }
    let mut line = &input[..i];
    if let Some((&last, rest)) = line.split_last() {
        if last == b'\r' {
            line = rest;
        }
    }
    let next = if i < input.len() { &input[i + 1..] } else { &input[i..] };
    (line, next)
}

/// Parse a quoted string. Returns `(content, after)`. No escape
/// processing for the supported subset (topology fields are simple
/// ASCII). Rejects strings longer than `max_len`.
pub(super) fn parse_quoted_string<'a>(input: &'a [u8], max_len: usize) -> Result<(&'a [u8], &'a [u8]), ParseError> {
    if input.is_empty() || input[0] != b'"' {
        return Err(ParseError::BadValue);
    }
    let body = &input[1..];
    let mut i = 0;
    while i < body.len() && body[i] != b'"' {
        if body[i] == b'\\' || is_eol(body[i]) {
            return Err(ParseError::Unsupported);
        }
        i += 1;
    }
    if i >= body.len() {
        return Err(ParseError::UnterminatedString);
    }
    if i > max_len {
        return Err(ParseError::NameTooLong);
    }
    Ok((&body[..i], &body[i + 1..]))
}

/// Parse a non-negative decimal integer. Returns `(value, after)`.
/// Negative numbers not supported (not needed in our subset).
pub(super) fn parse_unsigned_int(input: &[u8]) -> Result<(u64, &[u8]), ParseError> {
    let mut i = 0;
    let mut acc: u64 = 0;
    let mut any = false;
    while i < input.len() && input[i].is_ascii_digit() {
        any = true;
        let d = (input[i] - b'0') as u64;
        acc = acc.checked_mul(10).and_then(|v| v.checked_add(d)).ok_or(ParseError::BadValue)?;
        i += 1;
    }
    // `010` is ten to one reader and eight to another: TOML has no such number.
    if !any || (i > 1 && input[0] == b'0') {
        return Err(ParseError::BadValue);
    }
    Ok((acc, &input[i..]))
}

/// Parse `true` / `false`. Returns `(value, after)`.
pub(super) fn parse_bool(input: &[u8]) -> Result<(bool, &[u8]), ParseError> {
    if input.starts_with(b"true") {
        Ok((true, &input[4..]))
    } else if input.starts_with(b"false") {
        Ok((false, &input[5..]))
    } else {
        Err(ParseError::BadValue)
    }
}

/// Nothing but blanks after a value: `0x4000`, `2_000` and `5 junk` are no numbers, never 0, 2 and 5.
pub(super) fn end_of_value(tail: &[u8]) -> Result<(), ParseError> {
    if skip_inline_ws(tail).is_empty() {
        return Ok(());
    }
    Err(ParseError::BadValue)
}

/// A quoted string with nothing after it, at most `max_len` bytes.
pub(super) fn quoted_only<'a>(value: &'a [u8], max_len: usize) -> Result<&'a [u8], ParseError> {
    let (v, tail) = parse_quoted_string(value, max_len)?;
    end_of_value(tail)?;
    Ok(v)
}

/// `true` or `false` with nothing after it.
pub(super) fn bool_only(value: &[u8]) -> Result<bool, ParseError> {
    let (b, tail) = parse_bool(value)?;
    end_of_value(tail)?;
    Ok(b)
}

/// A decimal integer with nothing after it, at most `max`: a value that does
/// not fit is refused, never truncated (a budget that wrapped is a different
/// budget).
pub(super) fn uint_only(value: &[u8], max: u64) -> Result<u64, ParseError> {
    let (n, tail) = parse_unsigned_int(value)?;
    end_of_value(tail)?;
    if n > max {
        return Err(ParseError::BadValue);
    }
    Ok(n)
}

/// `[lo, hi]` (used for `priority_range`) with nothing after it.
pub(super) fn range_only(input: &[u8]) -> Result<(u8, u8), ParseError> {
    let r = skip_inline_ws(input);
    if !r.starts_with(b"[") {
        return Err(ParseError::BadValue);
    }
    let r = skip_inline_ws(&r[1..]);
    let (lo, r) = parse_unsigned_int(r)?;
    let r = skip_inline_ws(r);
    if !r.starts_with(b",") {
        return Err(ParseError::BadValue);
    }
    let r = skip_inline_ws(&r[1..]);
    let (hi, r) = parse_unsigned_int(r)?;
    let r = skip_inline_ws(r);
    if !r.starts_with(b"]") {
        return Err(ParseError::BadValue);
    }
    if lo > 255 || hi > 255 {
        return Err(ParseError::BadValue);
    }
    end_of_value(&r[1..])?;
    Ok((lo as u8, hi as u8))
}

/// Take an identifier from the head of input.
pub(super) fn take_ident(input: &[u8]) -> Result<(&[u8], &[u8]), ParseError> {
    if input.is_empty() || !is_ident_start(input[0]) {
        return Err(ParseError::BadValue);
    }
    let mut i = 1;
    while i < input.len() && is_ident_continue(input[i]) {
        i += 1;
    }
    Ok((&input[..i], &input[i..]))
}
