// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One key per use of the board seed, for the seed 01..20.

use azos_crypto::board_seed::{derive, Use};

const SEED: [u8; 32] = {
    let mut s = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        s[i] = i as u8 + 1;
        i += 1;
    }
    s
};

fn hex(k: [u8; 32]) -> String {
    k.iter().map(|b| format!("{b:02x}")).collect()
}

/// **Canary.** Return the seed for any use, or one label for two uses: red.
#[test]
fn uses_have_distinct_keys() {
    let keys = Use::ALL.map(|u| derive(&SEED, u).unwrap());
    for (i, k) in keys.iter().enumerate() {
        assert_ne!(*k, SEED, "{:?} is the raw seed", Use::ALL[i]);
        assert!(keys[..i].iter().all(|o| o != k), "{:?} shares a key", Use::ALL[i]);
    }
    assert_ne!(derive(&[0x43; 32], Use::RobotStatic), derive(&SEED, Use::RobotStatic), "another board");
}

/// Pinned: `login_enroll`, `tools/gate/estop_inject.py` (`keystore`) and the provisioning tool
/// (`robot static`) restate these derivations, and a changed label locks out what was enrolled.
#[test]
fn labels_keep_known_answers() {
    let want = [
        (Use::RobotStatic, "5e74ace6525926ef00da4a5a617ea5449c33c4580d4277ee138201dc67cd0607"),
        (Use::Dice, "4ee2b8591ba816428f0333b33ed34981f6e0a0cb42b3e883fb03cdefb3cd76f4"),
        (Use::Keystore, "b22ed4b485827dce54e415a0acc469124a6434d5c82e156937718d4e892be6f2"),
        (Use::Azvol, "99d779532d8629a8f6043f00c416ffd6c0328cd7a686e1c617477b81dd96b110"),
        (Use::NicMac, "f1e3eb4eb63d4bcc7078a76e8cf1d178f67d1c4f3218a4c69d79910bb91cd8c5"),
    ];
    for (u, h) in want {
        assert_eq!(hex(derive(&SEED, u).unwrap()), h, "{u:?}");
    }
}

#[test]
fn no_seed_derives_nothing() {
    for u in Use::ALL {
        assert_eq!(derive(&[0; 32], u), None);
    }
}

/// The tool that provisions an image shows only the robot's static key pin, and derives it as the kernel does.
/// **Canary.** Change the tool's salt or label, or have it derive another use: red.
#[test]
fn tool_derives_the_robot_static() {
    let tools = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../tools/sign");
    let script = "import sys; sys.path.insert(0, sys.argv[1]); import companion_pin_provision as p; \
                  print(p.derive(bytes(range(1, 33)), p.ROBOT_STATIC_LABEL).hex(), hasattr(p, 'companion_key'))";
    let out = std::process::Command::new("python3").args(["-c", script, tools]).output().expect("python3");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), format!("{} False", hex(derive(&SEED, Use::RobotStatic).unwrap())));
}
