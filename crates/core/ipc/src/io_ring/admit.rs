// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Admission: seccomp and pledge, once per entry, before any effect.

use super::*;

/// Is `opcode` in this build? The SQ poller and the registered buffers are Kconfig options, off by
/// default: without them their opcodes are unknown ones.
const fn built(opcode: u16) -> bool {
    match opcode {
        OP_SQPOLL_START => azos_limits::IORING_SQPOLL,
        OP_BUF_REGISTER | OP_BUF_UNREGISTER => azos_limits::IORING_REGBUFS,
        _ => true,
    }
}

/// The syscall number an opcode stands for, whose seccomp verdict decides
/// whether the entry may run; `None` for an opcode this kernel does not
/// execute (`OP_NOP` is answered before the question is asked).
///
/// Each is the typed call whose function the kernel's op-table entry calls:
/// `SYS_IPC_CALL` for [`OP_CALL`] (the interface is asked once the handle
/// names it), the ops of a handle for the socket, file and buffer entries.
pub const fn opcode_gate(opcode: u16) -> Option<OpGate> {
    if !built(opcode) && !cfg!(feature = "ioring-options-ignored-canary") {
        return None;
    }
    use azos_abi::invoke as inv;
    use azos_abi::syscall_nr as nr;
    use azos_devif::key;
    match opcode {
        OP_NET_SEND => Some(OpGate::Op(inv::NODE_SEND)),
        OP_NET_RECV => Some(OpGate::Op(inv::NODE_RECV)),
        // A pinned reference to an object the task holds: the op `MEMOBJ_ACQUIRE`.
        OP_BUF_REGISTER | OP_BUF_UNREGISTER => Some(OpGate::Op(inv::MEMOBJ_ACQUIRE)),
        OP_FILE_READ => Some(OpGate::Op(inv::NODE_READ)),
        OP_FILE_WRITE => Some(OpGate::Op(inv::NODE_WRITE)),
        // The trap's question for a call: the interface is asked after the
        // handle names it ([`IoRingOps::idl_call`]).
        OP_CALL => Some(OpGate::Syscall(nr::SYS_IPC_CALL)),
        OP_TIMER => Some(OpGate::Syscall(nr::SYS_SLEEP_UNTIL)),
        OP_SQPOLL_START => Some(OpGate::Syscall(nr::SYS_RING_ENTER)),
        OP_FSYNC => Some(OpGate::Op(inv::NODE_FSYNC)),
        OP_BLOCK_READ | OP_BLOCK_WRITE => Some(OpGate::Iface(key::BLOCK)),
        OP_NOTIFY_WAIT => Some(OpGate::Syscall(nr::SYS_FUTEX_WAIT)),
        OP_NET_CONNECT => Some(OpGate::Op(inv::NODE_CONNECT)),
        OP_NET_ACCEPT => Some(OpGate::Op(inv::NODE_ACCEPT)),
        OP_DOMAIN_WAIT => Some(OpGate::Op(inv::DOMAIN_WAIT)),
        _ => None,
    }
}

/// What the submitter's seccomp profile is asked about an opcode: the typed
/// syscall it stands for, or the kernel-hosted interface (host key) whose op
/// it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpGate {
    /// The syscall number the opcode stands for.
    Syscall(u64),
    /// The host key of the interface the opcode drives.
    Iface(u16),
    /// The `invoke` op the opcode stands for: the owner's profile must list
    /// its class on its kind.
    Op(u16),
}

impl OpGate {
    /// The call this gate stands for as the pledge mask judges it: the syscall
    /// number and its bit of the mask (`azos_abi::invoke::pledge_bit`). An op of
    /// a handle is a `SYS_INVOKE` judged by its class; an interface op is an
    /// IPC call (the audit record of [`IoRingOps::iface_allowed`] says the same),
    /// judged by its case; a syscall by its case.
    pub const fn pledge(self) -> (u64, u8) {
        use azos_abi::invoke::pledge_bit;
        use azos_abi::syscall_nr::{SYS_INVOKE, SYS_IPC_CALL};
        match self {
            OpGate::Syscall(nr) => (nr, pledge_bit(nr, 0, false)),
            OpGate::Iface(_) => (SYS_IPC_CALL, pledge_bit(SYS_IPC_CALL, 0, false)),
            OpGate::Op(op) => (SYS_INVOKE, pledge_bit(SYS_INVOKE, op as u64, false)),
        }
    }
}

/// Both filters of what a task may call, asked of one entry: the owner's
/// seccomp profile ([`IO_ERR_SECCOMP`]), then its Domain's pledge mask
/// ([`IO_ERR_PLEDGE`]). The refusal answers before anything else of the entry
/// is read.
fn admit(ops: &IoRingOps, owner_tid: u32, gate: OpGate) -> Result<(), i32> {
    let allowed = match gate {
        OpGate::Syscall(nr) => (ops.syscall_allowed)(owner_tid, nr),
        OpGate::Iface(key) => (ops.iface_allowed)(owner_tid, key),
        OpGate::Op(op) => (ops.op_allowed)(owner_tid, op),
    };
    if !allowed {
        return Err(IO_ERR_SECCOMP);
    }
    let (nr, bit) = gate.pledge();
    if !(ops.pledge_allowed)(owner_tid, nr, bit) {
        return Err(IO_ERR_PLEDGE);
    }
    Ok(())
}

/// The proof that [`admit_entry`] let the entry through its opcode's gate;
/// only that function makes one.
pub(super) struct Admitted(OpGate);

impl Admitted {
    pub(super) const fn gate(&self) -> OpGate {
        self.0
    }
}

/// The one admission of an entry: its opcode's [`opcode_gate`] row, then
/// [`admit`]. An opcode without a row is [`IO_ERR_INVALID_OP`] and asks
/// nothing.
#[inline(always)]
pub(super) fn admit_entry(ops: &IoRingOps, owner_tid: u32, opcode: u16) -> Result<Admitted, i32> {
    let gate = opcode_gate(opcode).ok_or(IO_ERR_INVALID_OP)?;
    if cfg!(feature = "ioring-admit-skipped-canary") && opcode >= OP_TIMER {
        return Ok(Admitted(gate));
    }
    admit(ops, owner_tid, gate)?;
    Ok(Admitted(gate))
}
