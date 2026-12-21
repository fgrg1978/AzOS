// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Read a Kconfig `.config` at build time and emit Rust consts.
//!
//! # Usage
//!
//! In `crates/core/limits/build.rs`:
//!
//! ```ignore
//! use azos_config::{parse_config, emit_rust};
//! use std::collections::HashMap;
//!
//! fn main() {
//!     let cfg = parse_config(".config").expect("no .config — run `make defconfig-generic-sbc-riscv64-dev`");
//!     let mut out = String::new();
//!     emit_rust(&cfg, &mut out, "abcdef012345");  // 12-char SHA-256 prefix
//!     std::fs::write(&format!("{}/generated.rs", std::env::var("OUT_DIR").unwrap()), out).unwrap();
//! }
//! ```
#![forbid(unsafe_code)]

use std::collections::HashMap;

pub mod limits;

/// `CONFIG_*` entries from a `.config`. The `CONFIG_` prefix is not part of the key.
/// Values are unquoted: `"y"`, `"512"`, `"edge"`, `"10.0.2.2"`.
pub type ConfigMap = HashMap<String, String>;

/// Reading the file failed, or a line was not a config assignment.
#[derive(Debug)]
pub enum ConfigError {
    /// The `.config` file could not be opened or read.
    Io(std::io::Error),
    /// A line was not `CONFIG_KEY=value`.
    ParseError { line: usize, text: String },
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::Io(e) => write!(f, "IO error reading .config: {e}"),
            ConfigError::ParseError { line, text } => {
                write!(f, ".config parse error at line {line}: {text:?}")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

impl From<std::io::Error> for ConfigError {
    fn from(e: std::io::Error) -> Self {
        ConfigError::Io(e)
    }
}

/// Parse a kconfiglib `.config` into a [`ConfigMap`].
///
/// A set option is `CONFIG_FOO=value`. An unset bool is written
/// `# CONFIG_FOO is not set` and stored as `"n"`. Keys drop the `CONFIG_`
/// prefix. Quotes around strings come off. `y` stays `"y"`.
///
/// # Errors
///
/// [`ConfigError::Io`] when the file cannot be read.
/// [`ConfigError::ParseError`] when a line is neither form above.
pub fn parse_config(path: &str) -> Result<ConfigMap, ConfigError> {
    parse_config_text(&std::fs::read_to_string(path)?)
}

/// Same rules as [`parse_config`], on text you already have.
pub fn parse_config_text(text: &str) -> Result<ConfigMap, ConfigError> {
    let mut cfg = ConfigMap::new();

    for (idx, line) in text.lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = line.trim();

        if trimmed.is_empty() {
            continue;
        }

        // kconfig writes an unset bool as "# CONFIG_FOO is not set". Store "n".
        if let Some(rest) = trimmed.strip_prefix("# CONFIG_") {
            if let Some(key) = rest.strip_suffix(" is not set") {
                cfg.insert(key.to_string(), "n".to_string());
            }
            // Any other `# CONFIG_...` line is a comment, not a hard error.
            continue;
        }

        if trimmed.starts_with('#') {
            continue;
        }

        if !trimmed.starts_with("CONFIG_") {
            return Err(ConfigError::ParseError {
                line: line_num,
                text: line.to_string(),
            });
        }

        let body = &trimmed["CONFIG_".len()..];
        let eq_pos = body.find('=').ok_or_else(|| ConfigError::ParseError {
            line: line_num,
            text: line.to_string(),
        })?;

        let key = &body[..eq_pos];
        let raw_val = &body[eq_pos + 1..];

        // kconfiglib wraps string values in double quotes.
        let value = if raw_val.starts_with('"') && raw_val.ends_with('"') && raw_val.len() >= 2 {
            raw_val[1..raw_val.len() - 1].to_string()
        } else {
            raw_val.to_string()
        };

        cfg.insert(key.to_string(), value);
    }

    Ok(cfg)
}


// `_TICKS` is `u64` because a hardware timer can pass `u32`.
// `_KB` and `_MB` stay in those units. Byte expansion is a second const.
fn infer_int_type(key: &str) -> &'static str {
    // `NR_CPUS` sizes per-CPU tables. It must stay `usize`, not the `_CPUS` `u32`.
    if key == "NR_CPUS" {
        return "usize";
    }
    // Longest suffix wins. `_CPUS` also ends in `_US`.
    let suffixes: &[(&str, &str)] = &[
        ("_ATTEMPTS", "u32"),
        ("_PROBES", "u32"),
        ("_MULT", "u32"),
        ("_TICKS", "u64"),
        ("_BYTES", "usize"),
        ("_SIZE", "usize"),
        ("_COUNT", "usize"),
        ("_FREQ", "u32"),
        ("_CPUS", "u32"),
        ("_HZ", "u32"),
        ("_MS", "u64"),
        ("_US", "u64"),
        ("_KB", "usize"),
        ("_MB", "usize"),
        ("_MM", "u32"),
    ];
    for (suffix, ty) in suffixes {
        if key.ends_with(suffix) {
            return ty;
        }
    }
    "usize"
}

fn byte_expanded_key(key: &str) -> Option<(&'static str, u64)> {
    match key {
        // config/limits/Kconfig.limits stores this in KiB. The key name has no unit.
        "KERNEL_HEAP_SIZE"    => Some(("KERNEL_HEAP_SIZE_BYTES",    1024)),
        "USER_STACK_SIZE_KB"        => Some(("USER_STACK_SIZE_BYTES",        1024)),
        "USER_STACK_MAX_KB"         => Some(("USER_STACK_MAX_BYTES",         1024)),
        "KERNEL_STACK_SIZE_KB"      => Some(("KERNEL_STACK_SIZE_BYTES",      1024)),
        "INTERRUPT_STACK_SIZE_KB"   => Some(("INTERRUPT_STACK_SIZE_BYTES",   1024)),
        "SECONDARY_STACK_SIZE_KB"   => Some(("SECONDARY_STACK_SIZE_BYTES",   1024)),
        "OTA_MAX_IMAGE_SIZE_MB"     => Some(("OTA_MAX_IMAGE_SIZE_BYTES", 1024 * 1024)),
        _ => None,
    }
}

/// Write one `pub const` per option in `cfg`.
/// Keys that scale to bytes (heap, stacks, OTA image) also get a `_BYTES` const
/// next to the raw value.
///
/// `config_sha12` is the first 12 hex digits of the `.config` SHA-256. It goes
/// in the header so an audit log can match a binary to that snapshot.
pub fn emit_rust(cfg: &ConfigMap, out: &mut String, config_sha12: &str) {
    out.push_str("// GENERATED by crates/core/azos-config from .config — DO NOT EDIT.\n");
    out.push_str(&format!(
        "// Config SHA-256 prefix: {config_sha12} — use `sha256sum .config` to verify.\n"
    ));
    out.push_str("//\n");
    out.push_str("// Each Kconfig integer/bool/string option becomes a `pub const`.\n");
    out.push_str("// Change values via `make menuconfig` or `make defconfig-<profile>`.\n");
    out.push('\n');
    // `#![...]` is invalid inside `include!()`. Suppress `dead_code` at the use site or in lib.rs.


    emit_consts(cfg, out);
}

/// The `pub const` lines [`emit_rust`] would write, sorted by key.
pub fn emit_consts(cfg: &ConfigMap, out: &mut String) {
    let mut keys: Vec<&String> = cfg.keys().collect();
    keys.sort();
    for key in keys {
        emit_single_const(key, &cfg[key], out);
    }
}

fn emit_single_const(key: &str, val: &str, out: &mut String) {
    if val.starts_with("0x") || val.starts_with("0X") {
        // Parse as `u64` so a wide address does not overflow a smaller integer.
        // The emitted literal stays in hex, typed as `usize` (addresses and bases).
        match u64::from_str_radix(&val[2..], 16) {
            Ok(_n) => {
                out.push_str(&format!("pub const {key}: usize = {val};\n"));
            }
            Err(_) => {
                out.push_str(&format!("// WARN: could not parse hex value for {key}: {val}\n"));
            }
        }
        return;
    }

    if val == "y" || val == "n" {
        let bool_val = val == "y";
        out.push_str(&format!("pub const {key}: bool = {bool_val};\n"));
        return;
    }

    if let Ok(n) = val.parse::<u64>() {
        let rust_type = infer_int_type(key);
        out.push_str(&format!("pub const {key}: {rust_type} = {n};\n"));

        if let Some((expanded_name, scale)) = byte_expanded_key(key) {
            let expanded_val = n.saturating_mul(scale);
            out.push_str(&format!("pub const {expanded_name}: usize = {expanded_val};\n"));
        }
        return;
    }

    let escaped = val.replace('\\', "\\\\").replace('"', "\\\"");
    out.push_str(&format!("pub const {key}: &str = \"{escaped}\";\n"));
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn parse_str(content: &str) -> ConfigMap {
        use std::time::{SystemTime, UNIX_EPOCH};
        let dir = std::env::temp_dir();
        // One file per call. Parallel tests would race on a shared path.
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        // Nanoseconds can collide. The thread id breaks the tie.
        let tid = std::thread::current().id();
        let path = dir.join(format!("azos_config_test_{ts}_{tid:?}.config"));
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(content.as_bytes()).unwrap();
        drop(f);
        let result = parse_config(path.to_str().unwrap()).unwrap();
        let _ = std::fs::remove_file(&path);
        result
    }

    #[test]
    fn test_parse_simple_int() {
        let cfg = parse_str("CONFIG_MAX_TASKS=64\n");
        assert_eq!(cfg["MAX_TASKS"], "64");
    }

    #[test]
    fn test_parse_bool_y() {
        let cfg = parse_str("CONFIG_ARCH_RISCV64=y\n");
        assert_eq!(cfg["ARCH_RISCV64"], "y");
    }

    #[test]
    fn test_parse_bool_not_set() {
        let cfg = parse_str("# CONFIG_ARCH_AARCH64 is not set\n");
        assert_eq!(cfg["ARCH_AARCH64"], "n");
    }

    #[test]
    fn test_parse_string_unquoted() {
        let cfg = parse_str("CONFIG_COMPANION_SERVER_IP_DEFAULT=\"10.0.2.2\"\n");
        assert_eq!(cfg["COMPANION_SERVER_IP_DEFAULT"], "10.0.2.2");
    }

    #[test]
    fn test_parse_blank_and_comment_lines() {
        let content = "\n# Architecture\nCONFIG_ARCH_RISCV64=y\n\n# end of Architecture\n";
        let cfg = parse_str(content);
        assert_eq!(cfg["ARCH_RISCV64"], "y");
        assert!(!cfg.contains_key("Architecture"));
    }

    #[test]
    fn test_emit_int() {
        let mut cfg = ConfigMap::new();
        cfg.insert("MAX_TASKS".to_string(), "64".to_string());
        let mut out = String::new();
        emit_rust(&cfg, &mut out, "000000000000");
        assert!(out.contains("pub const MAX_TASKS: usize = 64;"));
    }

    #[test]
    fn test_emit_bool_true() {
        let mut cfg = ConfigMap::new();
        cfg.insert("ARCH_RISCV64".to_string(), "y".to_string());
        let mut out = String::new();
        emit_rust(&cfg, &mut out, "000000000000");
        assert!(out.contains("pub const ARCH_RISCV64: bool = true;"));
    }

    #[test]
    fn test_emit_bool_false() {
        let mut cfg = ConfigMap::new();
        cfg.insert("ARCH_AARCH64".to_string(), "n".to_string());
        let mut out = String::new();
        emit_rust(&cfg, &mut out, "000000000000");
        assert!(out.contains("pub const ARCH_AARCH64: bool = false;"));
    }

    #[test]
    fn test_emit_string() {
        let mut cfg = ConfigMap::new();
        cfg.insert("COMPANION_SERVER_IP_DEFAULT".to_string(), "10.0.2.2".to_string());
        let mut out = String::new();
        emit_rust(&cfg, &mut out, "000000000000");
        assert!(out.contains(r#"pub const COMPANION_SERVER_IP_DEFAULT: &str = "10.0.2.2";"#));
    }

    #[test]
    fn test_emit_hex() {
        let mut cfg = ConfigMap::new();
        cfg.insert("UART_BASE".to_string(), "0x10000000".to_string());
        let mut out = String::new();
        emit_rust(&cfg, &mut out, "000000000000");
        assert!(out.contains("pub const UART_BASE: usize = 0x10000000;"));
    }

    #[test]
    fn test_emit_kernel_heap_size_expanded() {
        let mut cfg = ConfigMap::new();
        cfg.insert("KERNEL_HEAP_SIZE".to_string(), "32768".to_string()); // 32768 KiB = 32 MiB
        let mut out = String::new();
        emit_rust(&cfg, &mut out, "000000000000");
        assert!(out.contains("pub const KERNEL_HEAP_SIZE: usize = 32768;"));
        assert!(out.contains(&format!(
            "pub const KERNEL_HEAP_SIZE_BYTES: usize = {};",
            32768_u64 * 1024
        )));
    }

    #[test]
    fn test_emit_user_stack_size_expanded() {
        let mut cfg = ConfigMap::new();
        cfg.insert("USER_STACK_SIZE_KB".to_string(), "16".to_string());
        let mut out = String::new();
        emit_rust(&cfg, &mut out, "000000000000");
        assert!(out.contains("pub const USER_STACK_SIZE_BYTES: usize = 16384;"));
    }

    #[test]
    fn test_emit_user_stack_max_expanded() {
        let mut cfg = ConfigMap::new();
        cfg.insert("USER_STACK_MAX_KB".to_string(), "256".to_string());
        let mut out = String::new();
        emit_rust(&cfg, &mut out, "000000000000");
        assert!(out.contains("pub const USER_STACK_MAX_BYTES: usize = 262144;"));
    }

    #[test]
    fn test_emit_ota_max_image_size_expanded() {
        let mut cfg = ConfigMap::new();
        cfg.insert("OTA_MAX_IMAGE_SIZE_MB".to_string(), "8".to_string());
        let mut out = String::new();
        emit_rust(&cfg, &mut out, "000000000000");
        assert!(out.contains(&format!(
            "pub const OTA_MAX_IMAGE_SIZE_BYTES: usize = {};",
            8_u64 * 1024 * 1024
        )));
    }

    #[test]
    fn test_infer_int_type() {
        assert_eq!(infer_int_type("SCHED_HZ"), "u32");
        assert_eq!(infer_int_type("RTO_INITIAL_MS"), "u64");
        assert_eq!(infer_int_type("WCET_BOUND_PID_US"), "u64");
        assert_eq!(infer_int_type("KEEPALIVE_INTERVAL_TICKS"), "u64");
        assert_eq!(infer_int_type("TCP_BUF_SIZE"), "usize");
        assert_eq!(infer_int_type("KERNEL_HEAP_SIZE"), "usize");
        assert_eq!(infer_int_type("OTA_SLOT_COUNT"), "usize");
        assert_eq!(infer_int_type("MAX_TASKS"), "usize");
    }

    #[test]
    fn test_emit_domain_robot_both_ways() {
        // The kernel's build guard reads `azos_limits::USE_ROBOT`: it
        // must be emitted as a bool whichever way the .config sets it.
        for (line, want) in [("CONFIG_USE_ROBOT=y", "pub const USE_ROBOT: bool = true;"),
                             ("# CONFIG_USE_ROBOT is not set", "pub const USE_ROBOT: bool = false;")] {
            let cfg = parse_str(line);
            let mut out = String::new();
            emit_rust(&cfg, &mut out, "test");
            assert!(out.contains(want), "{line}: {out}");
        }
    }

}
