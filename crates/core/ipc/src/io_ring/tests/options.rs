// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

/// **An opcode whose Kconfig option is off is an unknown opcode**: `Unsupported`, nothing asked and
/// nothing started, pinned or permitted. With the option on it is decided by its own rules.
///
/// **Canary** `ioring-options-ignored-canary`: both are admitted in a kernel built without them.
#[test]
fn opcodes_off_are_unknown() {
    let (_g, id, phys, r) = setup_sqpoll();
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
    let run = |e| unsafe { done(submit_one_cqe(id, phys, e)) };
    let off = (IO_ERR_INVALID_OP, CQE_F_REFUSED);

    assert_eq!(io_ring_permit_sqpoll(OWNER, 20), azos_limits::IORING_SQPOLL);
    let _ = io_ring_permit_sqpoll(OWNER, 0);
    // SAFETY: as above.
    let start = unsafe {
        let ring = phys as *mut IoRing;
        queue(phys, sqe(OP_SQPOLL_START, 0, 0, 0, 0, 0));
        assert_eq!(io_ring_submit_ref(OWNER, r), Ok(1));
        let c = (*ring).cq_entries[0];
        (*ring).cq_head.store(1, Ordering::Release);
        done(c)
    };
    assert_eq!(start, if azos_limits::IORING_SQPOLL { (IO_ERR_SQPOLL_DENIED, CQE_F_REFUSED) } else { off });
    assert!(SPAWNS.lock().unwrap().is_empty());

    let register = run(sqe(OP_BUF_REGISTER, 0x21, 0, 64, 0, 0));
    if azos_limits::IORING_REGBUFS {
        assert_ne!(register, off);
        return;
    }
    assert_eq!(register, off);
    assert_eq!(run(sqe(OP_BUF_UNREGISTER, 0, 0, 0, 0, 0)), off);
    assert!(pins().is_empty() && BUF_PIN_SEEN.lock().unwrap().is_empty());
    let fixed = run(SqEntry { flags: SQE_F_FIXED, ..sqe(OP_NET_RECV, 0x11, 0, 16, 0, 0) });
    assert_eq!(fixed, (IO_ERR_INVALID_PARAM, CQE_F_REFUSED), "no buffer to name");
    assert!(RECV_SEEN.lock().unwrap().is_empty());
}

#[test]
fn server_enables_registered_buffers() {
    // Ask Kconfig for the shipped cells, independently of this suite's build.
    let check = r#"import kconfiglib
for isa in ("riscv64", "aarch64", "x86_64"):
    k = kconfiglib.Kconfig(warn=False)
    k.load_config("config/defconfigs/server-server-" + isa + "-dev+qemu.config")
    assert k.syms["IORING_REGBUFS"].str_value == "y", isa
"#;
    let status = std::process::Command::new("python3").args(["-B", "-c", check])
        .env("PYTHONPATH", "third_party/kconfiglib")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../.."))
        .status().unwrap();
    assert!(status.success());
}
