// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The allocation table of the capability numbers (`Documentation/abi.md`, "Allocation table"): the
//! fields of a handle word and the caveat kinds each have one home here, and the kernel, the micro
//! kernel and the rpc wire import them. `tools/lint/abi_snapshot.py` reads these constants as the
//! number spaces `handle word` and `caveat kind`.

/// Do the `(shift, width)` ranges cover the bits `0..total` once each?
pub const fn tiles(fields: &[(u32, u32)], total: u32) -> bool {
    let mut seen = 0u64;
    let mut i = 0;
    while i < fields.len() {
        let (shift, width) = fields[i];
        if width == 0 || shift + width > total {
            return false;
        }
        let bits = (if width == 64 { u64::MAX } else { (1u64 << width) - 1 }) << shift;
        if seen & bits != 0 {
            return false;
        }
        seen |= bits;
        i += 1;
    }
    seen == if total == 64 { u64::MAX } else { (1u64 << total) - 1 }
}

/// A 32-bit handle layout no kernel uses: type 26..31, generation 10..25, slot 0..9.
pub mod word32 {
    /// Bits of the word.
    pub const WIDTH: u32 = 32;
    /// Lowest bit of the type field.
    pub const TYPE_SHIFT: u32 = 26;
    /// Width of the type field.
    pub const TYPE_BITS: u32 = 6;
    /// Lowest bit of the generation field.
    pub const GEN_SHIFT: u32 = 10;
    /// Width of the generation field.
    pub const GEN_BITS: u32 = 16;
    /// Lowest bit of the slot field.
    pub const SLOT_SHIFT: u32 = 0;
    /// Width of the slot field.
    pub const SLOT_BITS: u32 = 10;
    const _: () = assert!(
        super::tiles(&[(TYPE_SHIFT, TYPE_BITS), (GEN_SHIFT, GEN_BITS), (SLOT_SHIFT, SLOT_BITS)], WIDTH),
        "the fields of the handle word tile it with no gap and no overlap"
    );
    const _: () = assert!(WIDTH <= 63, "handle_fields_leave_bit_63");
}

/// The handle word of a 64-bit kernel: bit 63 is 0, then type 57..62 (in the clear), check 40..56 and generation
/// 24..39 and slot 0..23 under the Domain's mask. The mask covers `0..MASKED_BITS`.
/// Promised are the width, bit 63 and the place of the type; the rest is the kernel's. The check is 0 under the mask, and so are
/// the 8 top bits of the slot.
pub mod word64 {
    /// Bits of the word.
    pub const WIDTH: u32 = 64;
    /// The bit that is always 0.
    pub const ZERO_SHIFT: u32 = 63;
    /// Width of that bit field.
    pub const ZERO_BITS: u32 = 1;
    /// Lowest bit of the type field.
    pub const TYPE_SHIFT: u32 = 57;
    /// Width of the type field.
    pub const TYPE_BITS: u32 = 6;
    /// Lowest bit of the check field.
    pub const CHECK_SHIFT: u32 = 40;
    /// Width of the check field.
    pub const CHECK_BITS: u32 = 17;
    /// Lowest bit of the generation field.
    pub const GEN_SHIFT: u32 = 24;
    /// Width of the generation field.
    pub const GEN_BITS: u32 = 16;
    /// Lowest bit of the slot field.
    pub const SLOT_SHIFT: u32 = 0;
    /// Width of the slot field.
    pub const SLOT_BITS: u32 = 24;
    /// Bits `0..MASKED_BITS` are under the Domain's mask.
    pub const MASKED_BITS: u32 = 57;
    const _: () = assert!(
        super::tiles(
            &[
                (ZERO_SHIFT, ZERO_BITS),
                (TYPE_SHIFT, TYPE_BITS),
                (CHECK_SHIFT, CHECK_BITS),
                (GEN_SHIFT, GEN_BITS),
                (SLOT_SHIFT, SLOT_BITS)
            ],
            WIDTH
        ),
        "the fields of the handle word tile it with no gap and no overlap"
    );
    const _: () = assert!(TYPE_SHIFT + TYPE_BITS <= ZERO_SHIFT, "handle_fields_leave_bit_63");
    const _: () = assert!(MASKED_BITS == CHECK_SHIFT + CHECK_BITS, "the mask covers every field below the type");
}

/// The handle word of the micro kernel (rv32, a 32-bit register): bit 31 is 0 so that no handle
/// reads as a negative result, then type 25..30, generation 9..24, slot 0..8. No mask, no check.
pub mod micro32 {
    /// Bits of the word.
    pub const WIDTH: u32 = 32;
    /// The bit that is always 0.
    pub const ZERO_SHIFT: u32 = 31;
    /// Width of that bit field.
    pub const ZERO_BITS: u32 = 1;
    /// Lowest bit of the type field.
    pub const TYPE_SHIFT: u32 = 25;
    /// Width of the type field.
    pub const TYPE_BITS: u32 = 6;
    /// Lowest bit of the generation field.
    pub const GEN_SHIFT: u32 = 9;
    /// Width of the generation field.
    pub const GEN_BITS: u32 = 16;
    /// Lowest bit of the slot field.
    pub const SLOT_SHIFT: u32 = 0;
    /// Width of the slot field.
    pub const SLOT_BITS: u32 = 9;
    const _: () = assert!(
        super::tiles(
            &[(ZERO_SHIFT, ZERO_BITS), (TYPE_SHIFT, TYPE_BITS), (GEN_SHIFT, GEN_BITS), (SLOT_SHIFT, SLOT_BITS)],
            WIDTH
        ),
        "the fields of the handle word tile it with no gap and no overlap"
    );
    const _: () = assert!(TYPE_SHIFT + TYPE_BITS <= ZERO_SHIFT, "handle_fields_leave_bit_31");
    const _: () = assert!(
        1 << SLOT_BITS == 512,
        "the slot field holds the largest table of a machine with this word"
    );
}

/// Caveat kinds (`u8`): the one table the kernel's `Caveat`, the rpc wire's `cav` and the endpoint
/// derive layout share. 0 is no caveat. A kind a kernel or the wire does not list in its `known` is
/// refused wherever a caveat is built or a token is read; one a kernel lists and does not evaluate
/// resolves nothing (fail closed). A number is added here and nowhere else.
pub mod caveat {
    /// `arg`: a monotonic deadline in nanoseconds; on the wire, the nanoseconds left when the frame is sent. Evaluated.
    pub const EXPIRY: u8 = 1;
    /// `arg`: uses left. Evaluated.
    pub const QUOTA: u8 = 2;
    /// `arg`: the node the capability is valid on. Known, refused.
    pub const NODE: u8 = 3;
    /// `arg`: a mask of op classes. Hosted endpoints still interpret it as an
    /// IDL op mask until `METHOD_MASK` is evaluated.
    pub const OP_MASK: u8 = 4;
    /// `arg`: a receipt the device must have left. Evaluated.
    pub const RECEIPT: u8 = 5;
    /// `arg`: the label bits a human lets ONE message shed, once. Evaluated, local: a token that carries one is refused.
    pub const DECLASSIFY: u8 = 6;
    /// Reserved, no evaluator. Known, refused.
    pub const CONFIRM: u8 = 7;
    /// Allocated for memory objects; refused until the `mm` evaluator exists.
    pub const RANGE: u8 = 8;
    /// Allocated, refused until its evaluator exists.
    pub const CEILING: u8 = 9;
    /// Allocated, refused until its evaluator exists.
    pub const PLAN: u8 = 10;
    /// `arg`: the TID whose real-time reservation the capability stands on, written by the kernel; a derive passes 0 and
    /// means its own. A use is refused while that reservation has used its budget up and passes again when it is
    /// replenished; it is refused for good once the task or its reservation is gone. Local to a kernel, never in a token.
    pub const WINDOW: u8 = 11;
    /// `arg`: the number of a network scope of the running topology in bits 0..32, the rest 0 ([`net_scope`]).
    /// The signed row says the protocols, the local ports and the peers. Two on one chain both hold, so a derive
    /// only narrows. The number means nothing on another node: a token that carries one is refused, and so
    /// is a derive that asks for one: only a grant of the topology mints it.
    pub const NET: u8 = 12;
    /// IDL method mask of a devif endpoint. Allocated, refused until evaluated.
    pub const METHOD_MASK: u8 = 13;

    /// The most caveats one capability carries along its chain.
    pub const CAVEATS_MAX: usize = 8;
    /// The most caveats one derive adds.
    pub const CAVEATS_PER_DERIVE_MAX: usize = 4;
    /// Bits of the count in the metadata word of a stored list.
    pub const COUNT_BITS: u32 = 4;
    /// Bits of each kind in that word.
    pub const KIND_BITS: u32 = 7;

    /// Whether this kind has an ABI assignment.
    pub const fn known(kind: u8) -> bool {
        matches!(kind, EXPIRY | QUOTA | NODE | OP_MASK | RECEIPT | DECLASSIFY | CONFIRM | RANGE | CEILING | PLAN | WINDOW | NET | METHOD_MASK)
    }

    /// Reserved kinds that a new endpoint derive must refuse until a kernel evaluates them.
    pub const fn reserved_for_derive(kind: u8) -> bool {
        matches!(kind, RANGE | CEILING | PLAN | NET | METHOD_MASK)
    }

    /// The scope a [`NET`] argument names; `None` (it holds for nothing) with a bit past the number.
    pub const fn net_scope(arg: u64) -> Option<u32> {
        if arg >> 32 == 0 { Some(arg as u32) } else { None }
    }

    /// Does an object a capability created keep this caveat of the capability? It keeps every
    /// condition on its use but the four that speak of the creating call: [`QUOTA`] counted
    /// it, [`OP_MASK`] and [`METHOD_MASK`] name ops of the creator's kind, and
    /// [`DECLASSIFY`] was one message's. A kind added later is kept unless it is named here.
    pub const fn inherited(kind: u8) -> bool {
        !matches!(kind, QUOTA | OP_MASK | METHOD_MASK | DECLASSIFY)
    }

    const _: () = assert!(CAVEATS_MAX < 1 << COUNT_BITS);
    const _: () = assert!(COUNT_BITS + KIND_BITS * CAVEATS_MAX as u32 <= 64, "the metadata word holds every kind of a list");
    const _: () = assert!(METHOD_MASK as u32 >> KIND_BITS == 0, "a kind number fits its field");
    const _: () = assert!(3 + CAVEATS_PER_DERIVE_MAX <= crate::ipc_msg::MSG_WORDS_MAX, "a derive request fits one message");
}

/// The op classes that belong to one kind. Classes 0..9 (`invoke::CLASS_READ..CLASS_DRIVER`) mean
/// the same on every kind; 10..14 mean what the kind's module says and nothing on another kind.
/// Class 15 is the escape to a wider op space on each kind that defines it. All of them
/// require an explicit `OP_MASK`. A class here names a number: reserved ops remain refused by dispatch.
/// A number is added here and nowhere else, one name per `(kind, class)`.
pub mod op_class {
    use crate::cap::CapKind;

    /// Bits of a class in an op word.
    pub const BITS: u32 = 4;

    /// `Device`.
    pub mod device {
        /// Power management of the device; its driver holds it.
        pub const PM: u8 = 10;
        /// Reset of the device.
        pub const RESET: u8 = 11;
        /// Wake: on the interrupt line, and on the register window of a PCI function (power
        /// management event).
        pub const WAKE: u8 = 12;
        /// The configuration space of a PCI function and its interrupt capability: taking the
        /// function's vectors and the read-only configuration window go through this class and
        /// not through `CLASS_DRIVER`, one door.
        pub const PCI_CFG: u8 = 13;
        /// I/O space. Reserved: only a grant of the topology.
        pub const IOSPACE: u8 = 14;
        /// Escape to a wider op space. Reserved.
        pub const ESCAPE: u8 = 15;
    }

    /// `Queue`.
    pub mod queue {
        /// Filter and steer the frames of the queue.
        pub const FILTER_STEER: u8 = 10;
        /// Promiscuous receive. Reserved.
        pub const PROMISC: u8 = 11;
        /// Escape to a wider op space. Reserved.
        pub const ESCAPE: u8 = 15;
    }

    /// `Endpoint`.
    pub mod endpoint {
        /// Urgent I/O of a block interface.
        pub const URGENT_IO: u8 = 10;
        /// Serve the endpoint with others (`invoke::CLASS_SERVE`).
        pub const SERVE: u8 = 11;
    }

    /// `Domain`.
    pub mod domain {
        /// The debug class `invoke::reserved_op` names; refused by every kernel.
        pub const DEBUG: u8 = 10;
    }

    /// `Node`. All reserved.
    pub mod node {
        /// Watch a file or a tree for changes.
        pub const WATCH: u8 = 10;
        /// Change several files as one step.
        pub const GROUP: u8 = 11;
        /// Act on the volume: snapshot, scrub, send in the clear.
        pub const VOLUME: u8 = 12;
        /// Send the volume's sealed blocks, for a copy its holder cannot read. Not `VOLUME`: it is lent without the rest.
        pub const SEND_SEALED: u8 = 13;
        /// Undo what one program did in the tree.
        pub const UNDO: u8 = 14;
    }

    /// `Net`: one class per constructor of the
    /// authority. Like every per-kind class, each needs an `OP_MASK` that names it.
    pub mod net {
        /// Create a stream by connecting.
        pub const CONNECT: u8 = 10;
        /// Create a listener.
        pub const LISTEN: u8 = 11;
        /// Create a datagram socket.
        pub const DGRAM: u8 = 12;
        /// Create a raw socket, which can forge a source and read other programs' packets.
        pub const RAW: u8 = 13;
        /// Attach as the task that serves the stack; only a grant of the topology.
        pub const SERVE: u8 = 14;
        /// Escape to a wider op space.
        pub const ESCAPE: u8 = 15;
    }

    /// Every named per-kind class as `(kind, class, name)`.
    pub const NAMED: &[(u8, u8, &str)] = &[
        (CapKind::Device as u8, device::PM, "PM"),
        (CapKind::Device as u8, device::RESET, "RESET"),
        (CapKind::Device as u8, device::WAKE, "WAKE"),
        (CapKind::Device as u8, device::PCI_CFG, "PCI_CFG"),
        (CapKind::Device as u8, device::IOSPACE, "IOSPACE"),
        (CapKind::Device as u8, device::ESCAPE, "ESCAPE"),
        (CapKind::Queue as u8, queue::FILTER_STEER, "FILTER_STEER"),
        (CapKind::Queue as u8, queue::PROMISC, "PROMISC"),
        (CapKind::Queue as u8, queue::ESCAPE, "ESCAPE"),
        (CapKind::Endpoint as u8, endpoint::URGENT_IO, "URGENT_IO"),
        (CapKind::Endpoint as u8, endpoint::SERVE, "SERVE"),
        (CapKind::Domain as u8, domain::DEBUG, "DEBUG"),
        (CapKind::Node as u8, node::WATCH, "WATCH"),
        (CapKind::Node as u8, node::GROUP, "GROUP"),
        (CapKind::Node as u8, node::VOLUME, "VOLUME"),
        (CapKind::Node as u8, node::SEND_SEALED, "SEND_SEALED"),
        (CapKind::Node as u8, node::UNDO, "UNDO"),
        (CapKind::Net as u8, net::CONNECT, "CONNECT"),
        (CapKind::Net as u8, net::LISTEN, "LISTEN"),
        (CapKind::Net as u8, net::DGRAM, "DGRAM"),
        (CapKind::Net as u8, net::RAW, "RAW"),
        (CapKind::Net as u8, net::SERVE, "SERVE"),
        (CapKind::Net as u8, net::ESCAPE, "ESCAPE"),
    ];

    /// The name of the class `class` of `kind`, if it has one.
    pub const fn name_of(kind: u8, class: u8) -> Option<&'static str> {
        let mut i = 0;
        while i < NAMED.len() {
            if NAMED[i].0 == kind && NAMED[i].1 == class {
                return Some(NAMED[i].2);
            }
            i += 1;
        }
        None
    }

    /// Classes no topology row grants: the escape of each kind and a class no op uses yet.
    pub fn grantable(kind: u8, class: u8) -> bool {
        class != crate::invoke::CLASS_ESCAPE && !(kind == CapKind::Queue as u8 && class == queue::PROMISC)
    }

    /// The classes every kind shares (`invoke::CLASS_READ..=CLASS_DRIVER`), by the name a topology row spells.
    pub const GLOBAL: &[(u8, &str)] = &[
        (crate::invoke::CLASS_READ, "READ"),
        (crate::invoke::CLASS_WRITE, "WRITE"),
        (crate::invoke::CLASS_WAIT, "WAIT"),
        (crate::invoke::CLASS_CTL, "CTL"),
        (crate::invoke::CLASS_ADMIN, "ADMIN"),
        (crate::invoke::CLASS_FS_OPEN, "FS_OPEN"),
        (crate::invoke::CLASS_FS_MUTATE, "FS_MUTATE"),
        (crate::invoke::CLASS_MODULE, "MODULE"),
        (crate::invoke::CLASS_NET, "NET"),
        (crate::invoke::CLASS_DRIVER, "DRIVER"),
    ];

    /// The class `name` is on a capability of `kind`: a global class, or the kind's own. A name of another kind's class is none.
    pub fn class_of(kind: u8, name: &[u8]) -> Option<u8> {
        GLOBAL
            .iter()
            .find(|(_, n)| n.as_bytes() == name)
            .map(|(c, _)| *c)
            .or_else(|| NAMED.iter().find(|(k, _, n)| *k == kind && n.as_bytes() == name).map(|(_, c, _)| *c))
    }

    /// The name of `class` on a capability of `kind`, global or own.
    pub fn class_name(kind: u8, class: u8) -> Option<&'static str> {
        GLOBAL.iter().find(|(c, _)| *c == class).map(|(_, n)| *n).or_else(|| name_of(kind, class))
    }

    const _: () = assert!(
        device::PM > 9 && device::ESCAPE >> BITS == 0 && queue::ESCAPE >> BITS == 0,
        "a per-kind class is past the global ones and fits the nibble of an op"
    );
}
