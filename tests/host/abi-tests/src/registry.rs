// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use azos_abi::cap::registry::{micro32, op_class, tiles, word32, word64};
use azos_abi::cap::{caveat, reserved_class, CapKind, CapType};
use azos_abi::invoke::{is_per_kind_class, reserved_op, CLASSES, CLASS_DRIVER, CLASS_PER_KIND, ENDPOINT_DERIVE_CAVEATS_MAX};

#[test]
fn null_has_no_class() {
    assert_eq!(CapType::from_raw(0), Some(CapType::NULL));
    for raw in [16u8, 32, 48] {
        assert_eq!(CapType::from_raw(raw), None, "raw {raw}");
    }
}

#[test]
fn sealed_stays_refused() {
    let sealed = CapType::new(CapKind::MemObj, reserved_class::SEALED);
    assert!(sealed.is_reserved());
    assert!(CapType::from_raw(sealed.raw()).is_some_and(CapType::is_reserved));
    for class in 0..CapType::CLASSES {
        assert_eq!(CapType::from_raw(10 | class << 4), None, "kind 10 class {class}");
    }
}

/// Every role has its class and every constructor its right. The three role objects name a socket, as the type they
/// replace does; the authority does not.
#[test]
fn net_roles_are_classes() {
    use azos_abi::cap::{net_class, ty};
    let roles = [net_class::AUTHORITY, net_class::LISTENER, net_class::STREAM, net_class::DATAGRAM];
    assert_eq!(roles, [0, 1, 2, 3], "the four classes of one kind");
    for (class, t) in roles.into_iter().zip([ty::NET, ty::NET_LISTENER, ty::NET_STREAM, ty::NET_DATAGRAM]) {
        assert_eq!(CapType::from_raw(CapKind::Net as u8 | class << 4), Some(t));
        assert_eq!(t.names_socket(), t != ty::NET, "{t:?}");
    }
    for raw in 0u8..64 {
        let named = CapType::from_raw(raw).is_some_and(CapType::names_socket);
        assert_eq!(named, ty::SOCKETS.iter().any(|t| t.raw() == raw), "raw {raw}");
    }
    for (class, name) in (CLASS_PER_KIND..).zip(["CONNECT", "LISTEN", "DGRAM", "RAW", "SERVE", "ESCAPE"]) {
        assert_eq!(op_class::name_of(CapKind::Net as u8, class), Some(name));
    }
}

/// Each op of the kind is served on one role, and no op of a role object is in a constructor's class: an object
/// cannot be told to become another. Mutant `net-op-other-role`.
#[test]
fn net_ops_keep_roles() {
    use azos_abi::cap::ty;
    use azos_abi::invoke::*;
    let table = [
        (NET_CONNECT, 0xBA01, ty::NET), (NET_LISTEN, 0xBB02, ty::NET), (NET_DGRAM, 0xBC03, ty::NET), (NET_GETIP, 0xB004, ty::NET),
        (NET_ACCEPT, 0xB805, ty::NET_LISTENER), (NET_SEND, 0xB806, ty::NET_STREAM), (NET_RECV, 0xB807, ty::NET_STREAM),
        (NET_SENDTO, 0xB808, ty::NET_DATAGRAM), (NET_RECVFROM, 0xB809, ty::NET_DATAGRAM),
        (NET_MCAST_JOIN, 0xB80A, ty::NET_DATAGRAM), (NET_MCAST_LEAVE, 0xB80B, ty::NET_DATAGRAM),
    ];
    for (op, number, on) in table {
        assert_eq!((op, net_op_type(op)), (number, Some(on)));
        assert_eq!(is_per_kind_class(op_class(op)), matches!(op, NET_CONNECT | NET_LISTEN | NET_DGRAM), "op {op:#x}");
    }
    let served = (0..=u16::MAX).filter(|&op| net_op_type(op).is_some()).count();
    assert_eq!(served, table.len(), "an op with no line here");
}

/// The serve class of an endpoint is a number no other class of it has. Joining and leaving are served;
/// every other op of the class is reserved like the debug ops.
#[test]
fn serve_class_spares_reserved() {
    use azos_abi::invoke::{op, op_class as class_of, op_kind, CLASS_SERVE, ENDPOINT_DERIVE, ENDPOINT_JOIN, ENDPOINT_LEAVE};
    let endpoint = CapKind::Endpoint as u8;
    assert_eq!((op_class::endpoint::URGENT_IO, op_class::endpoint::SERVE), (10, 11));
    assert_eq!(op_class::name_of(endpoint, CLASS_SERVE), Some("SERVE"));
    assert_eq!([ENDPOINT_JOIN, ENDPOINT_LEAVE, reserved_op::ENDPOINT_SERVE_INFO], [0x1B01, 0x1B02, 0x1B03]);
    for n in 0..=255 {
        let o = op(CapKind::Endpoint, CLASS_SERVE, n);
        assert_eq!((op_kind(o), class_of(o)), (endpoint, 11));
        assert_eq!(reserved_op::is_reserved(o), !matches!(n, 1 | 2), "op {o:#x}");
        assert!(!reserved_op::is_debug(o));
    }
    assert!(reserved_op::DEBUG_OPS.into_iter().all(reserved_op::is_reserved));
    assert!(!reserved_op::is_reserved(ENDPOINT_DERIVE));
}

/// The file classes are numbered, and no op of one is served. Mutant `abi-undo-class-unnamed`.
#[test]
fn node_classes_are_numbered() {
    let node = CapKind::Node as u8;
    for (class, name) in (CLASS_PER_KIND..CLASSES).zip([Some("WATCH"), Some("GROUP"), Some("VOLUME"), Some("SEND_SEALED"), Some("UNDO"), None]) {
        assert_eq!(op_class::name_of(node, class), name, "class {class}");
        for n in 0..=255 {
            let o = azos_abi::invoke::op(CapKind::Node, class, n);
            assert_eq!(azos_abi::invoke::op_words(o), azos_abi::invoke::OP_UNLISTED, "class {class} op {n}");
        }
    }
}

#[test]
fn tiles_refuses_gap_and_overlap() {
    assert!(tiles(&[(0, 8), (8, 8)], 16));
    assert!(!tiles(&[(0, 8), (9, 7)], 16), "a gap");
    assert!(!tiles(&[(0, 8), (4, 12)], 16), "an overlap");
    assert!(!tiles(&[(0, 8), (8, 9)], 16), "past the word");
    assert!(!tiles(&[(0, 8), (8, 0), (8, 8)], 16), "an empty field");
    assert!(tiles(&[(0, 64)], 64));
}

#[test]
fn handle_fields_leave_bit_63() {
    assert!(word32::WIDTH <= 63);
    assert_eq!(word64::TYPE_SHIFT + word64::TYPE_BITS, word64::ZERO_SHIFT);
    assert_eq!(word64::ZERO_SHIFT, 63);
    assert_eq!(micro32::TYPE_SHIFT + micro32::TYPE_BITS, micro32::ZERO_SHIFT);
    assert_eq!(word64::MASKED_BITS, 57, "the mask covers bits 0..56");
    assert_eq!(micro32::SLOT_BITS, 9, "512 slots");
}

#[test]
fn caveat_numbers_are_the_table() {
    let kinds = [
        caveat::EXPIRY, caveat::QUOTA, caveat::NODE, caveat::OP_MASK, caveat::RECEIPT, caveat::DECLASSIFY,
        caveat::CONFIRM, caveat::RANGE, caveat::CEILING, caveat::PLAN, caveat::WINDOW, caveat::NET, caveat::METHOD_MASK,
    ];
    assert_eq!(kinds.to_vec(), (1..=13).collect::<Vec<u8>>());
}

#[test]
fn caveat_limits_fit_their_words() {
    assert!(caveat::COUNT_BITS + caveat::KIND_BITS * caveat::CAVEATS_MAX as u32 <= 64);
    assert_eq!(ENDPOINT_DERIVE_CAVEATS_MAX, caveat::CAVEATS_PER_DERIVE_MAX);
    assert!(caveat::CAVEATS_PER_DERIVE_MAX <= caveat::CAVEATS_MAX);
}

#[test]
fn one_name_per_kind_class() {
    let named = op_class::NAMED;
    for (i, &(kind, class, name)) in named.iter().enumerate() {
        assert!(is_per_kind_class(class) && class < CLASSES, "{name}: class {class} is not a per-kind class");
        assert!(CapKind::from_raw(kind).is_some(), "{name}: kind {kind}");
        for &(k2, c2, n2) in &named[i + 1..] {
            assert!(!(kind == k2 && class == c2), "kind {kind} class {class} is named {name} and {n2}");
        }
        assert_eq!(op_class::name_of(kind, class), Some(name));
    }
    assert_eq!(1 << op_class::BITS, CLASSES);
    assert_eq!(CLASS_DRIVER + 1, CLASS_PER_KIND, "the global classes end where the per-kind ones begin");
    assert_eq!(named.iter().map(|n| n.1).min(), Some(CLASS_PER_KIND), "the first per-kind class is the boundary");
}

#[test]
fn device_13_is_pci_cfg() {
    let device = CapKind::Device as u8;
    assert_eq!(op_class::device::PCI_CFG, 13);
    assert_eq!(op_class::name_of(device, 13), Some("PCI_CFG"));
    assert_eq!(op_class::name_of(device, 14), Some("IOSPACE"));
    assert_eq!(op_class::name_of(device, CLASS_DRIVER), None, "CLASS_DRIVER is a global class");
}

#[test]
fn classes_stay_on_kind() {
    let queue = CapKind::Queue as u8;
    assert_eq!(op_class::name_of(queue, 13), None, "Device's PCI_CFG is not Queue's");
    assert_eq!(op_class::name_of(CapKind::Endpoint as u8, CLASS_PER_KIND), Some("URGENT_IO"));
    assert_eq!(op_class::name_of(CapKind::Device as u8, CLASS_PER_KIND), Some("PM"));
    assert_eq!(op_class::domain::DEBUG, reserved_op::CLASS_DEBUG);
}

#[test]
fn method_mask_is_reserved() {
    assert_eq!(caveat::METHOD_MASK, 13);
    assert!(caveat::known(caveat::METHOD_MASK));
    assert!(caveat::reserved_for_derive(caveat::METHOD_MASK));
}

/// A network caveat names one scope by number and nothing else.
#[test]
fn net_caveat_names_a_scope() {
    assert_eq!(caveat::net_scope(0), Some(0));
    assert_eq!(caveat::net_scope(u32::MAX.into()), Some(u32::MAX));
    for bit in 32..64 {
        assert_eq!(caveat::net_scope(1 << bit | 7), None, "bit {bit}");
    }
    assert!(caveat::known(caveat::NET) && caveat::reserved_for_derive(caveat::NET));
}

/// An object keeps the conditions of the capability that created it, except
/// the ones that spoke of the creating call. A kind nobody has added yet is kept.
#[test]
fn created_object_keeps_the_conditions() {
    let dropped: Vec<u8> = (1..=u8::MAX).filter(|&k| !caveat::inherited(k)).collect();
    assert_eq!(dropped, [caveat::QUOTA, caveat::OP_MASK, caveat::DECLASSIFY, caveat::METHOD_MASK]);
}

#[test]
fn irq_msi_line_is_retired() {
    use azos_abi::cap::retired_resource::IRQ_MSI_LINE;
    assert_eq!(IRQ_MSI_LINE, 1 << 31);
    let src = include_str!("../../../../crates/core/abi/src/cap.rs");
    assert!(!src.lines().any(|l| l.starts_with("pub const IRQ_MSI_LINE")), "retired encoding is live again");
}

#[test]
fn shm_usb_class_keeps_number() {
    assert_eq!(azos_abi::cap::SHM_USB_CLASS, 0x5354_0012);
}

#[test]
fn every_kind_shares_pledge_bits() {
    use azos_abi::invoke::{op, pledge_bit, pledge_class, CLASS_ESCAPE, PLEDGE_ALL};
    use azos_abi::syscall_nr::SYS_INVOKE;
    for class in CLASS_PER_KIND..=CLASS_ESCAPE {
        for kind in (1..=11).filter_map(CapKind::from_raw) {
            assert_eq!(1u32 << pledge_bit(SYS_INVOKE, u64::from(op(kind, class, 1)), false), pledge_class(class));
            assert_ne!(PLEDGE_ALL & pledge_class(class), 0);
        }
    }
}

/// A grant's limits are read whole: ports in order and not 0, a prefix with no bit past its length, IPv6 in brackets; and each reach
/// holds an address of its family, its prefix and its ports. Mutants `net-prefix-any`, `net-prefix-loose-bits`.
#[test]
fn net_reach_read_and_held() {
    use azos_abi::net::grant::{parse, Reach, Scope};
    use azos_abi::net::SockAddr;
    let of = |t: &str| parse(t.as_bytes()).unwrap_or_else(|| panic!("{t}")).1;
    let v6 = |first: u8, port| SockAddr::v6_scoped(core::array::from_fn(|i| if i == 0 { first } else { 1 }), port, 0);
    for bad in [
        "connect:80", "listen:0", "listen:022", "listen:80-79", "listen:80-", "listen:65536", "listen:+80", "connect>", "connect>*",
        "connect>10.0.0.0", "connect>10.0.0.1/8", "connect>10.0.0.0/33", "connect>10.0.0.0/08", "connect>10.0.0/8", "connect>*/8:80",
        "connect>fd00::/8", "connect>[fd00::/8", "connect>[fd00::1]/8", "connect>[fd00::]/129", "dgram>10.0.0.0/8:", "raw", "connect>x",
    ] {
        // A whole address with no prefix is one host, and 10.0.0.0 is a host like another.
        assert_eq!(parse(bad.as_bytes()).is_none(), bad != "connect>10.0.0.0", "{bad}");
    }
    let c = of("connect>10.128.0.0/9:443-444").connect;
    for (ip, port, held) in [
        ([10, 128, 0, 1], 443, true), ([10, 255, 1, 1], 444, true), ([10, 127, 0, 1], 443, false), ([11, 128, 0, 1], 443, false),
        ([10, 128, 0, 1], 442, false), ([10, 128, 0, 1], 445, false),
    ] {
        assert_eq!(c.reaches(&SockAddr::v4(ip, port)), held, "{ip:?}:{port}");
    }
    assert!(!c.reaches(&v6(10, 443)), "another family");
    let six = of("dgram>[fd00::]/8").dgram;
    assert!(six.reaches(&v6(0xfd, 9)) && !six.reaches(&v6(0xfc, 9)) && !six.reaches(&SockAddr::v4([0xfd, 0, 0, 1], 9)));
    let l = of("listen:5000-5010>192.168.1.7").listen;
    assert!(l.opens(5000) && l.opens(5010) && !l.opens(4999) && !l.opens(5011) && !l.opens(0));
    assert!(l.reaches(&SockAddr::v4([192, 168, 1, 7], 40000)) && !l.reaches(&SockAddr::v4([192, 168, 1, 8], 40000)));
    assert_eq!(of("connect+listen+dgram"), Scope::ANY);
    assert!(Reach::ANY.opens(0) && Reach::ANY.reaches(&v6(1, 0)));
    for r in [c, six, l, Reach::ANY, of("connect>*:53").connect, of("connect>0.0.0.0/0").connect] {
        assert_eq!(Reach::from_words(&r.to_words()), r, "a stored reach reads back");
    }
}
