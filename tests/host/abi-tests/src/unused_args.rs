// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The registers each call names and the words each op names, written out here and not read from the tables they check.

use azos_abi::invoke::*;
use azos_abi::ipc_msg::MSG_WORDS_MAX;
use azos_abi::syscall_nr::*;

const H: u64 = 0x1400_0401;

/// `(number, a0, a1, the registers named)`: the two registers that pick a form, then one digit per register, `a0` first.
#[rustfmt::skip]
const NAMED: &[(u64, u64, u64, [u8; 6])] = &[
    (SYS_CAP_INFO, 0, CAP_INFO_LOOKUP,    [0, 1, 1, 1, 0, 0]),
    (SYS_CAP_INFO, H, CAP_INFO_QUERY,     [1, 1, 0, 0, 0, 0]),
    (SYS_CAP_INFO, H, CAP_INFO_ENDPOINT,  [1, 1, 1, 1, 0, 0]),
    (SYS_CAP_INFO, H, CAP_INFO_LAUNCH,    [1, 1, 1, 0, 0, 0]),
    (SYS_CAP_INFO, H, CAP_INFO_SWAP,      [1, 1, 1, 0, 0, 0]),
    (SYS_CAP_CLOSE, H, 0,                 [1, 0, 0, 0, 0, 0]),
    (SYS_CAP_DERIVE, H, 2,                [1, 1, 1, 1, 1, 0]),
    (SYS_CAP_REVOKE, H, 0,                [1, 0, 0, 0, 0, 0]),
    (SYS_SPAWN_EX, H, 0,                  [1, 1, 1, 0, 0, 0]),
    (SYS_THREAD_CREATE, H, 16,            [1, 1, 1, 1, 1, 0]),
    (SYS_STOP, H, 1,                      [1, 1, 1, 1, 1, 0]),
    (SYS_GETPID, 0, 0,                    [0, 0, 0, 0, 0, 0]),
    (SYS_YIELD, 0, 0,                     [0, 0, 0, 0, 0, 0]),
    (SYS_SLEEP_UNTIL, 5, 1,               [1, 1, 0, 0, 0, 0]),
    (SYS_SCHEDCTL, 0, SCHEDCTL_CLASS_DL,  [1, 1, 1, 1, 1, 1]),
    (SYS_SCHEDCTL, 0, SCHEDCTL_CLASS_RT,  [1, 1, 1, 1, 1, 1]),
    (SYS_SCHEDCTL, 0, SCHEDCTL_CLASS_FAIR,[1, 1, 1, 0, 0, 1]),
    (SYS_SCHEDCTL, 0, SCHEDCTL_HINT_QOS,  [1, 1, 1, 0, 0, 0]),
    (SYS_MO_CREATE, 1, 1,                 [1, 1, 1, 0, 0, 0]),
    (SYS_MO_MAP, 0, 0,                    [1, 1, 1, 1, 1, 0]),
    (SYS_MO_MAP, H, 0,                    [1, 1, 0, 0, 0, 0]),
    (SYS_MO_UNMAP, 0, 4096,               [1, 1, 1, 0, 0, 0]),
    (SYS_MO_UNMAP, H, 0,                  [1, 0, 0, 0, 0, 0]),
    (SYS_IPC_CALL, H, 0,                  [1, 1, 1, 1, 1, 1]),
    (SYS_IPC_CALL, H, 4096,               [1, 1, 0, 0, 0, 0]),
    (SYS_IPC_ACCEPT, 0, 0,                [1, 0, 0, 0, 0, 0]),
    (SYS_IPC_ACCEPT, 4096, 0,             [1, 1, 0, 0, 0, 0]),
    (SYS_IPC_REPLY, 7, 0,                 [1, 1, 1, 1, 1, 1]),
    (SYS_IPC_REPLY, 7, 4096,              [1, 1, 0, 0, 0, 0]),
    (SYS_IPC_REPLY_ACCEPT, 7, 0,          [1, 0, 1, 1, 1, 1]),
    (SYS_IPC_REPLY_DELEGATE, 7, H,        [1, 1, 0, 0, 0, 0]),
    (SYS_MO_MAP, H, SHM_MAP_LOAN,         [1, 1, 0, 0, 0, 0]),
    (SYS_RING_SETUP, 4096, 0,             [1, 1, 1, 0, 0, 0]),
    (SYS_RING_ENTER, H, 0,                [1, 1, 1, 0, 0, 0]),
    (SYS_PORT_WAIT, H, 4096,              [1, 1, 1, 1, 0, 0]),
    (SYS_FUTEX_WAIT, 4096, 5,             [1, 1, 1, 0, 0, 0]),
    (SYS_FUTEX_WAIT, 4096, FUTEX_OP_PI_LOCK << 32,         [1, 1, 1, 0, 0, 0]),
    (SYS_FUTEX_WAIT, 4096, FUTEX_OP_PI_TRYLOCK << 32,      [1, 1, 0, 0, 0, 0]),
    (SYS_FUTEX_WAIT, 4096, FUTEX_OP_PI_WAIT_REQUEUE << 32, [1, 1, 1, 1, 0, 0]),
    (SYS_FUTEX_WAKE, 4096, 5,             [1, 1, 0, 0, 0, 0]),
    (SYS_FUTEX_WAKE, 4096, FUTEX_OP_PI_UNLOCK << 32,       [1, 1, 0, 0, 0, 0]),
    (SYS_FUTEX_WAKE, 0, FUTEX_OP_PI_NAME << 32,            [1, 1, 0, 0, 0, 0]),
    (SYS_FUTEX_WAKE, 4096, FUTEX_OP_REQUEUE << 32,         [1, 1, 1, 1, 1, 0]),
    (SYS_FUTEX_WAKE, 4096, FUTEX_OP_PI_REQUEUE << 32,      [1, 1, 1, 1, 0, 0]),
    (SYS_FOREIGN_ENTRY, 4096, 0,          [1, 1, 0, 0, 0, 0]),
    (SYS_FOREIGN_RESUME, 4096, 0,         [1, 0, 0, 0, 0, 0]),
    (SYS_FOREIGN_FORK, 0, 0,              [0, 0, 0, 0, 0, 0]),
    (SYS_INVOKE, H, INVOKE_REGS,          [1, 1, 1, 1, 1, 1]),
    // An exit always ends its caller, whatever the registers hold.
    (SYS_EXIT, 0, 0,                      [1, 1, 1, 1, 1, 1]),
    (SYS_THREAD_EXIT, 0, 0,               [1, 1, 1, 1, 1, 1]),
];

/// Canary `unused-args-ignored-canary`: every register passes.
#[test]
fn unnamed_register_must_be_zero() {
    for &(nr, a0, a1, named) in NAMED {
        let base = [a0, a1, 0, 0, 0, 0];
        assert!(unused_args_zero(nr, &base, 64), "call {nr} ({a0:#x}, {a1:#x}) alone");
        for (i, n) in named.into_iter().enumerate().skip(if a0 == 0 { 0 } else { 1 }) {
            // `a0` and `a1` pick the form: changing one asks about another row.
            if n == 1 && i < 2 {
                continue;
            }
            for v in [1, 1 << 63] {
                let mut a = base;
                a[i] = v;
                assert_eq!(unused_args_zero(nr, &a, 64), n == 1, "call {nr} ({a0:#x}, {a1:#x}) with a{i} = {v:#x}");
            }
        }
    }
}

/// A call added to the table without its registers written here is caught.
#[test]
fn every_call_is_listed() {
    for nr in 1..SYS_NR_RESERVED_UPPER {
        assert!(NAMED.iter().any(|r| r.0 == nr), "call {nr}");
    }
}

/// A number no kernel serves is answered by its number, so its registers are not judged.
#[test]
fn unassigned_call_is_not_judged() {
    assert!(unused_args_zero(SYS_NR_RESERVED_UPPER, &[1; 6], 64));
    assert!(unused_args_zero(SYS_CAP_INFO, &[1, 99, 1, 1, 1, 1], 64), "an unknown query");
}

/// On a 32-bit register the deadline is a pair, so the flags are `a2`.
#[test]
fn rv32_sleep_takes_a_pair() {
    assert!(unused_args_zero(SYS_SLEEP_UNTIL, &[5, 1, 1, 0, 0, 0], 32));
    assert!(!unused_args_zero(SYS_SLEEP_UNTIL, &[5, 1, 1, 0, 0, 0], 64));
}

#[rustfmt::skip]
const OPS: &[(u16, usize)] = &[
    (LOG_CONSOLE_WRITE, 2), (LOG_CONSOLE_WAIT, 4), (LOG_TRACE_INFO, 0), (LOG_TRACE_GET_MASK, 0), (LOG_TRACE_REGION_BYTES, 0),
    (LOG_TRACE_MAP, 0), (LOG_TRACE_SET_MASK, 1), (DOMAIN_CREATE_PORT, 4), (DOMAIN_CREATE_ENDPOINT, 4),
    (DOMAIN_ADOPT_ORPHANS, 1), (DOMAIN_SET_FILTER, 1), (DOMAIN_PLEDGE, 1), (DOMAIN_TASKINFO, 3), (DOMAIN_NET_GETIP, 0),
    (DOMAIN_SOCKET, 3), (DOMAIN_UPTIME, 0), (DOMAIN_WAIT, 4), (DOMAIN_VDSO_MAP, 0), (DOMAIN_MODULE_VERIFY, 4), (DOMAIN_MODULE_MAP_X, 3), (DOMAIN_MODULE_STARTED, 1),
    (DOMAIN_SUP_GIVE_UP, 1), (DOMAIN_MPROTECT, 3), (DOMAIN_CLEAR_THREAD_ON_EXIT, 1), (DOMAIN_SET_THREAD_POINTER, 1), (DOMAIN_INFO, 0), (DOMAIN_LABEL, 0), (DOMAIN_MEMORY, 2), (DOMAIN_NARROW, 3),
    (DOMAIN_CHILD_CAP, 1), (PORT_POLL, 1), (PORT_BIND, 4), (PORT_DESTROY, 0), (MEMOBJ_ACQUIRE, 1), (MEMOBJ_END_DROP, 1), (MEMOBJ_RESTORE, 0), (MEMOBJ_DESCRIBE, 0),
    (NODE_READ, 3), (NODE_WRITE, 3), (NODE_FSYNC, 0), (NODE_BIND, 2), (NODE_CONNECT, 3), (NODE_SEND, 2), (NODE_RECV, 2), (NODE_SENDTO, 3),
    (NODE_RECVFROM, 3), (NODE_MCAST_JOIN, 1), (NODE_MCAST_LEAVE, 1), (NODE_LISTEN, 1), (NODE_ACCEPT, 0), (NODE_OPENAT, 2), (NODE_SUBDIR, 2),
    (NODE_MMAP, 4), (NODE_SEEK, 2), (NODE_STATAT, 2), (NODE_READDIR, 4), (NODE_STATFS, 3), (NODE_MKDIRAT, 1), (NODE_UNLINKAT, 2),
    (NODE_RENAMEAT, 3), (NODE_TRUNCATEAT, 2), (NODE_SETTIMESAT, 3), (NODE_STAT, 1), (NODE_TRUNCATE, 1), (NODE_SWAP_ON, 0), (NODE_SWAP_OFF, 0), (DEVICE_IRQ_ACK, 0),
    (DEVICE_DMA_MAP, 2), (DEVICE_DMA_UNMAP, 1), (DEVICE_IOPORT_ENABLE, 4), (DEVICE_MMIO_MAP, 4),
    (QUEUE_NICQ_ATTACH, 3), (QUEUE_NICQ_KICK, 0), (QUEUE_NICQ_DETACH, 0), (QUEUE_NICQ_FILTER, 2),
    (ENDPOINT_JOIN, 0), (ENDPOINT_LEAVE, 0),
    (NET_CONNECT, 3), (NET_LISTEN, 3), (NET_DGRAM, 2), (NET_GETIP, 0), (NET_ACCEPT, 0), (NET_SEND, 2), (NET_RECV, 2), (NET_SENDTO, 3),
    (NET_RECVFROM, 3), (NET_MCAST_JOIN, 1), (NET_MCAST_LEAVE, 1),
    // Judged by their own decoders, or by their number alone.
    (ENDPOINT_DERIVE, 8), (DOMAIN_HANDOVER, 8), (QUEUE_RING_RESTRICT, 8), (reserved_op::DEBUG_ATTACH, OP_UNLISTED), (0xFFFF, OP_UNLISTED),
];

/// Canary `unused-words-ignored-canary`: every word passes.
#[test]
fn unnamed_word_must_be_zero() {
    for &(op, n) in OPS {
        assert_eq!(op_words(op), n, "op {op:#x}");
        for i in 0..MSG_WORDS_MAX {
            let mut w = [0; MSG_WORDS_MAX];
            w[i] = 1 << 63;
            assert_eq!(unused_words_zero(op, &w), i < n, "op {op:#x} with w{i} set");
        }
    }
}

const INVOKE_RS: &str = include_str!("../../../../crates/core/abi/src/invoke.rs");

/// Every op constant of `invoke.rs` has its arm in `op_shape`, but the ones reserved: any call of them is `Unsupported`, whatever its words.
/// An op left out would be served with words it does not name, or not at all with one.
/// Mutant `abi-op-words-forgets-one`.
#[test]
fn every_op_has_its_words() {
    let table = INVOKE_RS.split_once("pub const fn op_shape(").expect("the table").1.split_once("\n}\n").expect("its end").0;
    let listed: Vec<&str> = table.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').collect();
    let mut left_out: Vec<&str> = INVOKE_RS
        .lines()
        .filter_map(|l| l.strip_prefix("pub const ")?.split_once(": u16 = op("))
        .map(|(name, _)| name)
        .filter(|name| !listed.contains(name))
        .collect();
    left_out.sort_unstable();
    assert_eq!(left_out, ["NODE_LINKAT", "NODE_READLINKAT", "NODE_SYMLINKAT"]);
}

/// The ops no safe call makes, whatever its arguments: they keep an address, change what it means or open memory to a device.
/// Mutant `invoke-values-take-mprotect`.
#[test]
fn only_raw_call_names_place() {
    let named: Vec<u16> = (0..=u16::MAX).filter(|op| op_shape(*op).is_some_and(|s| s.contains(&Word::Place))).collect();
    let mut raw = [
        DOMAIN_CLEAR_THREAD_ON_EXIT, DOMAIN_SET_THREAD_POINTER, DOMAIN_MPROTECT, DOMAIN_MODULE_MAP_X, DEVICE_DMA_MAP, QUEUE_NICQ_ATTACH,
    ];
    raw.sort_unstable();
    assert_eq!(named, raw);
}

/// How the doc of an op says that a word, here `_`, is the address of memory.
const SAYS_ADDRESS: &[&str] = &[
    "user address _", "buffer _", "_ the buffer", "_ a buffer", "_ a user buffer", "_ is the address", "_ the page-aligned address",
    "bytes at _", "SockAddr` at _", "into _", "name _", "named _", "_ the name,", "entry _", "file _", "directory _", "Dial _",
    "Bind _", "port at _",
];

/// The words the docs of `src` say are addresses, each with its op.
fn addresses_told(src: &str) -> Vec<(&str, usize)> {
    let (mut doc, mut told) = (String::new(), Vec::new());
    for line in src.lines() {
        if let Some(text) = line.strip_prefix("///") {
            doc.push_str(text.trim());
            doc.push(' ');
            continue;
        }
        if let Some((name, _)) = line.strip_prefix("pub const ").and_then(|l| l.split_once(": u16 = op(")) {
            let says = |n: &usize| SAYS_ADDRESS.iter().any(|s| doc.contains(&s.replace('_', &format!("`w{n}`"))));
            told.extend((0..INVOKE_REG_WORDS).filter(says).map(|n| (name, n)));
        }
        if !line.starts_with("#[") {
            doc.clear();
        }
    }
    told
}

macro_rules! by_name {
    ($($op:ident)*) => { [$((stringify!($op), $op)),*] };
}

/// What the doc of an op calls a buffer or a name is not a plain value in its shape, or a safe call would send any number there.
/// Mutant `op-shape-calls-buffer-value`.
#[test]
fn documented_address_is_no_value() {
    let ops = by_name![
        LOG_CONSOLE_WRITE LOG_CONSOLE_WAIT PORT_POLL MEMOBJ_ACQUIRE DOMAIN_TASKINFO DOMAIN_MODULE_VERIFY DOMAIN_MPROTECT DOMAIN_MEMORY
        NODE_READ NODE_WRITE NODE_BIND NODE_CONNECT NODE_SEND NODE_RECV NODE_SENDTO NODE_RECVFROM NODE_OPENAT NODE_SUBDIR NODE_STATAT
        NODE_READDIR NODE_STATFS NODE_MKDIRAT NODE_UNLINKAT NODE_RENAMEAT NODE_TRUNCATEAT NODE_SETTIMESAT NODE_STAT
        NET_CONNECT NET_LISTEN NET_DGRAM NET_SEND NET_RECV NET_SENDTO NET_RECVFROM QUEUE_RING_RESTRICT
    ];
    let mut others = Vec::new();
    for (name, n) in addresses_told(INVOKE_RS) {
        let Some((_, op)) = ops.iter().find(|o| o.0 == name) else {
            others.push(name);
            continue;
        };
        let word = op_shape(*op).and_then(|shape| shape.get(n)).copied();
        assert!(word.is_some_and(|w| !matches!(w, Word::Value | Word::Len)), "{name} w{n}: {word:?}");
    }
    others.dedup();
    assert_eq!(others, ["NODE_READLINKAT", "NODE_LINKAT"], "an op missing above, or one that is not served");
}

/// **Canary.** The reading of the docs sees an address and leaves a number alone.
#[test]
fn told_address_is_found() {
    assert_eq!(addresses_told("/// Reads into the\n/// buffer `w1` of `w2` bytes.\npub const A: u16 = op(X, Y, 1);"), [("A", 1)]);
    assert!(addresses_told("/// Into the buffer `w0`.\n\n/// `w0` the length.\npub const B: u16 = op(X, Y, 2);").is_empty());
}
