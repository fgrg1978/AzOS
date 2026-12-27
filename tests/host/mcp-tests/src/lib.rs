// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! JSON-RPC cases are the JSON-RPC 2.0 examples (section 7). MCP cases are the 2025-06-18 revision (lifecycle and tools pages).
pub mod fuzz_entry;

#[cfg(test)]
mod json;
#[cfg(test)]
mod jsonrpc;
#[cfg(test)]
mod mcp;

#[cfg(test)]
use azos_mcp::json::Value;

#[cfg(test)]
pub fn j(text: &str) -> Value {
    Value::parse(text).unwrap_or_else(|e| panic!("{e:?}: {text}"))
}

#[cfg(test)]
pub fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter().all(|(k, v)| y.iter().any(|(k2, v2)| k == k2 && same(v, v2)))
        }
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(a, b)| same(a, b))
        }
        _ => a == b,
    }
}

#[cfg(test)]
pub fn assert_json(
got: &str, want: &str) {
    let (g, w) = (j(got), j(want));
    assert!(same(&g, &w), "\n got: {got}\nwant: {want}");
}
