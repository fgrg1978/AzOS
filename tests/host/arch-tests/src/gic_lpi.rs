// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The LPI tables of a redistributor (`arch/aarch64/src/irq/gic_fmt.rs`).

#[path = "../../../../arch/aarch64/src/irq/gic_fmt.rs"]
pub mod gic_fmt;

/// A redistributor with LPIs already on is ours only if both of its tables are: whatever ran before the kernel may have left it on with its
/// own, and the hardware takes no other while they are on. The attributes read back as the hardware chose.
///
/// Mutants `lpi-tables-pending-unchecked`, `lpi-tables-whole-register`.
#[test]
fn foreign_lpi_tables_are_refused() {
    use gic_fmt::{pendbaser_value, propbaser_value, tables_are_ours, LPI_ID_BITS};
    const PROP: u64 = 0x4_8010_3000;
    const PEND: u64 = 0x4_8020_0000;
    let (prop, pend) = (propbaser_value(PROP, LPI_ID_BITS), pendbaser_value(PEND, true));
    assert!(tables_are_ours(prop, pend & !(1 << 62), PROP, PEND));
    assert!(tables_are_ours(prop & !(0b111 << 7), pend & !(0b11 << 10), PROP, PEND), "the attributes were compared");
    assert!(!tables_are_ours(prop, pend, PROP, PEND + 0x1_0000), "another pending table");
    assert!(!tables_are_ours(prop, pend, PROP + 0x1000, PEND), "another configuration table");
}
