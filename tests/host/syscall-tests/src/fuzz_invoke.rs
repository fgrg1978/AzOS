// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `SYS_INVOKE` on a ring-3 task. Input: handle kind, op kind, form, 8 bytes, 24 bytes, then `MsgDesc`. An op on the task's own domain would exit or narrow it, and the next input cannot undo that, so those ops run only on a handle the table does not hold.

use super::fuzz_invoke_support::*;

pub const HEADER: usize = 3 + 8 + 24;

/// What the entry answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    pub rc: i64,
    /// The descriptor was refused by the entry's own checks: a count, version or
    /// label out of range, a capability entry, a field no op reads (flags,
    /// badge, deadline, clock), or words past the first four in the registers
    /// of a descriptor call.
    pub refused: bool,
}

pub fn sys_invoke(data: &[u8]) -> Reply {
    let at = |i: usize| data.get(i).copied().unwrap_or(0);
    let word = |o: usize| u64::from_le_bytes(core::array::from_fn(|i| at(o + i)));
    let _g = serial();
    let (tid, page) = ring3();
    // The subreaper op, one of the ops drawn below, is served to the host of a foreign program.
    azos_sched::foreign::shim_set_entry(0x40_0000);
    let console_rw = console_cap(tid, CapPerms::READ.union(CapPerms::WRITE));
    let console_w = console_cap(tid, CapPerms::WRITE);
    let fuzzed = word(3);
    let handle = match at(0) % 4 {
        0 => SELF,
        1 => console_rw,
        2 => console_w,
        _ => fuzzed,
    };
    let own = handle == SELF;
    let opw = match at(1) % 5 {
        0 => DOMAIN_ADOPT_ORPHANS as u64,
        1 => azos_abi::invoke::RETIRED_OPS[1] as u64,
        2 => DOMAIN_UPTIME as u64,
        3 => LOG_CONSOLE_WRITE as u64,
        _ if !own => fuzzed.rotate_left(17),
        _ => DOMAIN_UPTIME as u64,
    };
    let regs = at(2) & 1 != 0;
    let (a3, a4, a5) = (word(11), word(19), word(27));
    let mut d = MsgDesc::default();
    // SAFETY: a `MsgDesc` is plain data; the bytes copied stay inside it.
    unsafe {
        let n = data.len().saturating_sub(HEADER).min(core::mem::size_of::<MsgDesc>());
        core::ptr::copy_nonoverlapping(data.as_ptr().add(HEADER.min(data.len())), &mut d as *mut MsgDesc as *mut u8, n);
    }
    let (opw, a2, a3, a4, a5) = if regs {
        (opw | INVOKE_REGS, d.words[0], a3, a4, a5)
    } else {
        put_desc(page, &d);
        let own = core::mem::size_of::<MsgDesc>();
        // SAFETY: inside the scratch page. A later minor's fields, left clear.
        unsafe { core::ptr::write_bytes(page.add(own), 0, azos_abi::ipc_msg::MSG_MAX_SIZE - own) };
        (opw & !INVOKE_REGS, SCRATCH as u64, a3 & u64::from(at(2) & 2 != 0), a4 & u64::from(at(2) & 4 != 0), a5 & u64::from(at(2) & 8 != 0))
    };
    syscall_test_drivers::shim_fwd::arm(syscall_test_drivers::shim_fwd::Fwd::default());
    let mut out = crate::dispatch::SyscallOut::new();
    let rc = crate::invoke::sys_invoke(handle, opw, a2, a3, a4, a5, &mut out);
    let _ = syscall_test_drivers::shim_fwd::disarm();
    let refused = !regs
        && (!d.well_formed()
            || d.n_caps != 0
            || (d.label != 0 && !azos_ipc::endpoint::label::ENABLED)
            || d.flags != 0
            || d.badge != 0
            || d.endpoint != 0
            || d.deadline != 0
            || d.clock_id != 0
            || d.request != 0
            || a3 | a4 | a5 != 0
            || d.words[..d.n_words as usize].iter().skip(azos_abi::invoke::op_words(opw as u16)).any(|&w| w != 0));
    if own && !regs && opw & 0xFFFF == DOMAIN_ADOPT_ORPHANS as u64 {
        let einval = Status::Invalid.to_syscall_ret();
        if refused {
            assert_eq!(rc, einval, "a descriptor the entry must refuse was served");
        } else if d.n_words == 0 || d.words[0] == ADOPT_ORPHANS_GET {
            assert_eq!(rc, 0, "a well-formed read of the subreaper mark failed");
        }
    }
    Reply { rc, refused }
}

#[cfg(test)]
mod replay {
    use super::*;

    const DIR: &str = env!("CARGO_MANIFEST_DIR");

    #[test]
    fn the_checked_in_invoke_descriptors_replay_clean() {
        let n = azos_fuzz_replay::replay(DIR, "syscall", "sys_invoke", |b| {
            sys_invoke(b);
        });
        assert!(n >= 3, "{n} inputs");
    }

    /// The seeds are what their names say: a descriptor the entry must refuse is
    /// refused, the well-formed one is served. Red under the canaries of
    /// `invoke_guards` that drop the entry's checks.
    #[test]
    fn the_seeds_split_refused_descriptors_from_served_ones() {
        let seeds = azos_fuzz_replay::inputs(DIR, "syscall", "sys_invoke");
        let run = |n: &str| sys_invoke(&seeds.iter().find(|(p, _)| p.ends_with(n)).unwrap_or_else(|| panic!("no seed {n}")).1);
        let einval = Status::Invalid.to_syscall_ret();
        let ok = run("desc_words_only");
        assert!(!ok.refused);
        assert_eq!(ok.rc, 0);
        for refused in [
            "desc_with_a_cap",
            "desc_unknown_version",
            "desc_too_many_words",
            "desc_reserved_label",
            "desc_stray_a3",
            "desc_unread_flags",
            "desc_unread_deadline",
        ] {
            let r = run(refused);
            assert!(r.refused, "{refused}");
            assert_eq!(r.rc, einval, "{refused}");
        }
    }
}
