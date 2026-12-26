// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The keys of a file that nothing reads. No test here touches the table, so none takes its lock.

use azos_config::{cfg_unknown_key, cfg_unknown_keys, UnknownKey};

fn unknown(data: &str) -> Vec<UnknownKey<'_>> {
    let mut all = Vec::new();
    cfg_unknown_keys(data.as_bytes(), |k| all.push(k));
    all
}

fn said(line: usize, name: &'static str, closest: Option<&'static str>) -> UnknownKey<'static> {
    UnknownKey { line, name: Some(name), closest }
}

/// Mutants `unknown-key-unsaid`, `unknown-key-far-guess`, `unknown-key-cut`.
#[test]
fn unknown_key_names_closest() {
    let file = "# notes=1\nmotor_max_sped=50\n\nwatchdog_ms=500 # x\r\ndhpc = 1\nnetip=10.0.0.9\nlog_level=1\nno value here\nautorun=\n";
    assert_eq!(unknown(file), [
        said(2, "motor_max_sped", Some("motor_max_speed")),
        said(5, "dhpc", Some("dhcp")),
        said(6, "netip", Some("net_ip")),
        said(7, "log_level", None),
    ]);
    assert!(unknown("companion_client_rekey_secs=10\n").is_empty(), "longer than the table keeps, and read all the same");
    assert_eq!(unknown("companion_client_rekey_sec=10"), [said(1, "companion_client_rekey_sec", Some("companion_client_rekey_secs"))]);
    assert!(unknown("estop_gpio_pin 5 # a=b\n").is_empty(), "refused as a protection, not as a stranger");
}

/// Mutant `unknown-key-shows-secret`.
#[test]
fn doubtful_name_is_not_shown() {
    for line in ["password: hunter2=x", "c2VjcmV0U2VjcmV0=", "wifi pass=x", "\u{1b}[2J=1", "clave_\u{f1}=1"] {
        assert_eq!(unknown(line), [UnknownKey { line: 1, name: None, closest: None }], "{line}");
    }
    let long = "a".repeat(33) + "=1";
    assert_eq!(unknown(&long), [UnknownKey { line: 1, name: None, closest: None }]);
    assert_eq!(unknown("Motor-Max-Speed=9"), [UnknownKey { line: 1, name: None, closest: Some("motor_max_speed") }]);
}

/// A key somebody reads and the list lacks would be called a mistake at each boot. Mutant `read-key-unlisted`.
#[test]
fn every_read_key_is_known() {
    let config = include_str!("../../../../crates/core/config/src/lib.rs");
    let apply = config.split("pub fn cfg_apply_from(").nth(1).unwrap().split("\n}\n").next().unwrap();
    let defaults = config.split("const DEFAULTS:").nth(1).unwrap().split("];").next().unwrap();
    let client = include_str!("../../../../userspace/services/companion_client/src/main.rs");
    let autorun = include_str!("../../../../kernel/src/tasks/create.rs");
    let mut keys: Vec<&str> = Vec::new();
    keys.extend(apply.split(", b\"").skip(1).filter_map(|s| s.split('"').next()));
    keys.extend(defaults.split("(\"").skip(1).filter_map(|s| s.split('"').next()));
    keys.extend(client.split("find_value(").skip(1).filter_map(|s| s.split_once("b\"").filter(|(before, _)| before.len() < 16)?.1.split('"').next()));
    keys.extend(autorun.split("cfg_get(b\"").skip(1).filter_map(|s| s.split('"').next()));
    assert!(keys.len() > 35 && keys.contains(&"autorun") && keys.contains(&"companion_client_rekey_secs"), "{keys:?}");
    for key in keys {
        assert!(unknown(&format!("{key}=1")).is_empty(), "{key}");
    }
}

/// The files we ship have none, so a clean boot says nothing.
#[test]
fn shipped_files_have_no_stranger() {
    let vars = include_str!("../../../../mk/vars.mk");
    let files: Vec<String> = vars.lines().filter(|l| l.starts_with("DISK_INI_")).map(|l| l.split_once(":= ").unwrap().1.replace("\\n", "\n").replace("\\#", "#")).collect();
    assert_eq!(files.len(), 3);
    for file in &files {
        assert!(file.contains("net_ip=10.0.2.15\n"));
        assert!(unknown(file).is_empty(), "{file}");
    }
}

/// Mutant `boot-hides-unknown-keys`. The boot tells them of a file it accepted, and has no value to show.
#[test]
fn boot_says_unknown_keys() {
    let code: String = include_str!("../../../../kernel/src/boot/config_auth.rs").chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(code.matches("say_unknown_keys(ini);").count(), 1);
    let accepted = code.split("ConfigTrust::Verified=>{").nth(1).unwrap().split("ConfigTrust::Rejected").next().unwrap();
    assert!(accepted.contains("say_unknown_keys(ini);"));
    let said = code.split("fnsay_unknown_keys(").nth(1).unwrap().split("}///").next().unwrap();
    assert_eq!(said.matches("kwarn!(\"[CFG]WARNING:").count(), 2);
}

/// One key, as `config set` has it. Mutant `known-key-called-unknown`.
#[test]
fn bare_key_is_judged_alike() {
    assert_eq!(cfg_unknown_key(b"motor_max_sped"), Some(said(1, "motor_max_sped", Some("motor_max_speed"))));
    assert_eq!(cfg_unknown_key(b"log_level"), Some(said(1, "log_level", None)));
    assert_eq!((cfg_unknown_key(b"dhcp"), cfg_unknown_key(b"pid_kp")), (None, None));
    let hidden = cfg_unknown_key(b"hunter2!").expect("nothing reads it");
    assert!(hidden.name.is_none() && !hidden.shown().contains("hunter2"));
}

/// Mutant `config-set-hides-unknown-key`. It warns once the key is stored, and has no value to show.
#[test]
fn config_set_warns_and_saves() {
    let code: String = include_str!("../../../../crates/core/recovery/src/families.rs").chars().filter(|c| !c.is_whitespace()).collect();
    let set = code.split("pubfnconfig_set(").nth(1).unwrap().split("fnsay_unknown_key(").next().unwrap();
    assert!(set.contains("cfg_set(key,val)){azos_config::cfg_apply();crate::apply_config_to_subsystems();say_unknown_key(key);0}"));
    let said = code.split("fnsay_unknown_key(key:&[u8]){").nth(1).expect("it is given the key alone").split("}}").next().unwrap();
    assert_eq!(said.matches("kwarn!(\"[CFG]WARNING:").count(), 2);
}

/// The signing tool says of a file what the boot will say, and signs it.
/// Mutants `signer-hides-unknown-keys`, `signer-far-guess`, `signer-shows-secret`, `signer-protection-stranger`.
#[test]
fn signing_tool_agrees_with_boot() {
    let file = "\u{feff}netip=10.0.0.9\r\n# notes=1\n  motor_max_sped = 50\n\nwatchdog_ms=500 # x\ndhpc=1\nlog_level=1\nno value here\n=5\n\
                estop_gpio_pin 5 # a=b\nautorun=\ncompanion_client_rekey_secs=10\npassword: hunter2=hunter3\nclave_\u{f1}=hunter3\n\
                Motor-Max-Speed=9\nx=1\naaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=hunter3\nimu_offset_a=3";
    let dir = std::env::temp_dir().join(format!("azos-config-keys-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (ini, seed, kconfig, sig) = (dir.join("CONFIG.INI"), dir.join("seed"), dir.join("image.config"), dir.join("CONFIG.SIG"));
    std::fs::write(&ini, file).unwrap();
    std::fs::write(&seed, [0x42u8; 32]).unwrap();
    std::fs::write(&kconfig, "CONFIG_BOARD_QEMU=y\nCONFIG_BOOT_INI_MAX_KB=4\n").unwrap();
    let out = std::process::Command::new("python3")
        .args(["-B", "../../../tools/sign/gen_config_sig.py", "--config-sidecar", "--counter", "1", "--device-id", &"11".repeat(16)])
        .arg("--priv").arg(&seed).arg("--kconfig").arg(&kconfig).arg("--out").arg(&sig).arg(&ini)
        .output()
        .expect("python3");
    let (signed, stderr) = (sig.is_file(), String::from_utf8(out.stderr).unwrap());
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(out.status.success() && signed, "{stderr}");
    let boot: Vec<String> = unknown(file).iter().map(|k| {
        let closest = k.closest.map_or(String::new(), |c| format!("; the closest one is {c}"));
        format!("warning: {}: line {}: nothing reads the key {}{closest}", ini.display(), k.line, k.shown())
    }).collect();
    assert_eq!(boot.len(), 10, "{boot:?}");
    assert_eq!(stderr.lines().collect::<Vec<_>>(), boot);
    assert!(!stderr.contains("hunter"));
}
