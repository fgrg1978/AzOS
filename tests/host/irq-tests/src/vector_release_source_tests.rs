// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! How each ISA gives message vectors back, and a driver its wired line, read from the source: none of it builds for a host.

fn code(text: &str) -> String {
    text.lines().map(|l| l.split("//").next().unwrap()).collect::<Vec<_>>().join("\n")
}

/// The text of `name` up to the end of the item, which `close` is.
fn body<'a>(code: &'a str, name: &str, close: &str) -> &'a str {
    let at = code.find(name).unwrap_or_else(|| panic!("{name} is gone"));
    let end = code[at..].find(close).unwrap_or_else(|| panic!("{name} does not end"));
    &code[at..at + end]
}

/// Every pool asks the descriptor of a number before it hands the number out again: the LPI domain counts from the first LPI, the IMSIC's
/// from identity 0, and both x86_64 callers pass the question to the vector pool.
///
/// Mutants `lpi-pool-asks-line-zero`, `x86-route-skips-busy-check`, `x86-ring3-skips-busy-check`.
#[test]
fn pools_ask_the_descriptor() {
    let its = code(include_str!("../../../../kernel/src/entry/aarch64/ext/its_route.rs"));
    assert!(its.contains("PoolDomain::new(azos_irq::desc::LPI_INTID_FIRST, lpi_target, lpi_quiet)"));
    let imsic = code(include_str!("../../../../crates/core/irq/src/irqchip.rs"));
    assert!(imsic.contains("PoolDomain::new(0, msi_target_addr, imsic_quiet)"));
    for text in [
        include_str!("../../../../kernel/src/entry/x86_64/ext/apic_route.rs"),
        include_str!("../../../../kernel/src/entry/x86_64/boot_hooks.rs"),
    ] {
        let code = code(text);
        let at = code.find("apic::msi_alloc").expect("no vector is taken");
        assert!(code[at..].lines().next().unwrap().contains("|v| azos_irq::desc::settled(v.into())"), "a busy vector can be taken");
    }
}

/// On each ISA the driver is told each number, then the handlers go, then the numbers do.
///
/// Mutants `imsic-route-keeps-handler`, `its-route-keeps-handler`, `apic-route-keeps-handler`, `imsic-route-tells-nobody`,
/// `its-route-tells-nobody`, `apic-route-tells-nobody`.
#[test]
fn handler_leaves_before_its_number() {
    for (text, name, told, off, back) in [
        (include_str!("../../../../crates/drivers/virtio/src/virtio/pci.rs"), "impl MsiRoute for AiaRoute", "self.count).for_each(disarm);", "desc::retire(id,", "free_msi_ids("),
        (include_str!("../../../../kernel/src/entry/aarch64/ext/its_route.rs"), "fn give_back(", "disarm(self.first + i)", "line_handlers::unbind(", "LPI_DOMAIN.free("),
        (include_str!("../../../../kernel/src/entry/x86_64/ext/apic_route.rs"), "fn release_quiesced(", "disarm(u32::from(self.first + i))", "line_handlers::unbind(", "msi_free("),
    ] {
        let code = code(text);
        let route = &code[code.find(name).unwrap_or_else(|| panic!("{name} is gone"))..];
        let off = route.find(off).unwrap_or_else(|| panic!("{name}: the handler stays on"));
        assert!(route.find(told).unwrap_or_else(|| panic!("{name}: the driver is not told")) < off, "{name}: the driver is told late");
        assert!(off < route.find(back).unwrap_or_else(|| panic!("{name}: the number never goes back")), "{name}: the number goes first");
    }
}

/// The number a driver answers for on x86_64 is the vector, not the data of the message, which names no vector behind VT-d.
///
/// Mutant `apic-token-is-message-data`.
#[test]
fn x86_token_is_the_vector() {
    let route = code(include_str!("../../../../kernel/src/entry/x86_64/ext/apic_route.rs"));
    let token = body(&route, "fn isr_token(", "\n    }");
    assert!(token.contains("u32::from(self.first + vec as u8)"), "{token}");
}

/// A disk line the driver refused is never bound nor enabled: the boot stage returns on the refusal before either.
///
/// Mutant `blk-boot-enables-refused-line`.
#[test]
fn refused_disk_line_stays_off() {
    let stage = code(include_str!("../../../../kernel/src/boot/blk_irq.rs"));
    let wire = body(&stage, "fn wire_virtio_blk_irq(", "\n}");
    let asked = wire.find("set_irq_mode(").expect("the driver is never asked");
    let line = wire[..asked].rsplit('\n').next().unwrap().to_owned() + wire[asked..].lines().next().unwrap();
    assert_eq!(line.trim(), "if !azos_drv_virtio::virtio::blk::set_irq_mode(line, blk_block_until, blk_wake) {", "the refusal is not acted on");
    let out = asked + wire[asked..].find("return;").expect("a refused line goes on");
    assert!(out < wire.find("line_handlers::bind(").unwrap(), "a refused line is bound");
    assert!(out < wire.find("kernel_line_enable(").unwrap(), "a refused line is enabled");
}

/// An unbind that finds a call of the handler still running keeps the line, the memory and the window booked.
///
/// Mutants `disk-unbind-ignores-running-call`, `line-release-says-free`.
#[test]
fn running_call_keeps_disk_booked() {
    let records = code(include_str!("../../../../kernel/src/boot/driver_records.rs"));
    let unbind = body(&records, "fn virtio_blk_unbind(", "\n}");
    let refused = unbind.find("if !super::unwire_line(line, target) {").expect("the answer of the release is dropped");
    let out = refused + unbind[refused..].find("return Ok(());").expect("the unbind goes on");
    assert!(out < unbind.find("held.irq = None").unwrap() && out < unbind.find("blk::release(").unwrap());
    let lines = code(include_str!("../../../../kernel/src/boot/line_handlers.rs"));
    let release = body(&lines, "fn release(", "\n}");
    assert!(release.trim_end().ends_with("desc::settled(line)"), "the release does not say whether a call is inside");
}
