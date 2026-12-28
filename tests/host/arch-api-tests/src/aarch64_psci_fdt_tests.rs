// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::aarch64_firmware::{conduit, select_psci_method, set_conduit, Conduit};

fn apply_tree(blob: &[u8]) -> bool {
    azos_dtb::check(blob).ok().and_then(azos_dtb::dtb_psci_method).is_some_and(select_psci_method)
}

/// `CONDUIT` is one process-wide atomic; `cargo test` runs tests on
/// multiple threads by default and every test here reads or writes it.
/// Serialized the same way `tests/host/mm-tests` serializes its PMM
/// singleton.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

const FDT_MAGIC: u32 = 0xd00d_feed;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_END: u32 = 9;
const HEADER_LEN: u32 = 40;

/// A blob in `u32` storage: the parser wants a 4-byte-aligned pointer and
/// a `Vec<u8>` does not promise one.
struct Blob(Vec<u32>, usize);

impl core::ops::Deref for Blob {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // SAFETY: `self.1` bytes lie inside the `u32` words.
        unsafe { core::slice::from_raw_parts(self.0.as_ptr().cast::<u8>(), self.1) }
    }
}

impl core::ops::DerefMut for Blob {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: as `deref`.
        unsafe { core::slice::from_raw_parts_mut(self.0.as_mut_ptr().cast::<u8>(), self.1) }
    }
}

impl From<Vec<u8>> for Blob {
    fn from(bytes: Vec<u8>) -> Self {
        let words = bytes.chunks(4).map(|c| u32::from_ne_bytes([c[0], c.get(1).copied().unwrap_or(0), c.get(2).copied().unwrap_or(0), c.get(3).copied().unwrap_or(0)])).collect();
        Blob(words, bytes.len())
    }
}

struct Fdt {
    struct_block: Vec<u8>,
    strings: Vec<u8>,
    open_nodes: u32,
}

impl Fdt {
    fn new() -> Self {
        Fdt { struct_block: Vec::new(), strings: Vec::new(), open_nodes: 0 }
    }

    fn push_padded_name(buf: &mut Vec<u8>, name: &[u8]) {
        buf.extend_from_slice(name);
        buf.push(0);
        while buf.len() % 4 != 0 { buf.push(0); }
    }

    fn begin_node(&mut self, name: &[u8]) -> &mut Self {
        self.struct_block.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
        Self::push_padded_name(&mut self.struct_block, name);
        self.open_nodes += 1;
        self
    }

    fn end_node(&mut self) -> &mut Self {
        self.struct_block.extend_from_slice(&FDT_END_NODE.to_be_bytes());
        // `wrapping_sub`, not `-=`: the unmatched-`END_NODE` test below
        // deliberately calls this with `open_nodes == 0` to build a
        // malformed fixture, and that bookkeeping is not what's under
        // test — the parser's own underflow guard is. A plain `-=`
        // would panic in the TEST HARNESS itself (this crate's dev/test
        // profile checks overflow too) before the fixture ever reaches
        // the tree validator.
        self.open_nodes = self.open_nodes.wrapping_sub(1);
        self
    }

    /// A property whose NAME lives at the natural next offset in the
    /// strings table. Returns that offset, in case a test wants it.
    fn prop(&mut self, name: &[u8], value: &[u8]) -> u32 {
        let nameoff = self.strings.len() as u32;
        self.strings.extend_from_slice(name);
        self.strings.push(0);
        self.prop_raw(nameoff, value);
        nameoff
    }

    /// A property with a HAND-PICKED `nameoff`, bypassing the strings
    /// table entirely — the adversarial knob the canary test below
    /// turns.
    fn prop_raw(&mut self, nameoff: u32, value: &[u8]) {
        self.struct_block.extend_from_slice(&FDT_PROP.to_be_bytes());
        self.struct_block.extend_from_slice(&(value.len() as u32).to_be_bytes());
        self.struct_block.extend_from_slice(&nameoff.to_be_bytes());
        self.struct_block.extend_from_slice(value);
        while self.struct_block.len() % 4 != 0 { self.struct_block.push(0); }
    }

    /// Assemble the full blob. `size_dt_strings_override` /
    /// `size_dt_struct_override`, when `Some`, replace the header's
    /// true block lengths — how the strings/struct-bound tests below
    /// declare a block SHORTER than what actually follows it.
    /// `trailer` is appended after the (real, full-length) strings
    /// block, standing in for whatever bytes a real DTB might place
    /// there next (more struct-block padding, another header field's
    /// target, ...) — content a correctly-bounded parser must never
    /// read as part of either block.
    fn finish(
        self,
        size_dt_strings_override: Option<u32>,
        size_dt_struct_override: Option<u32>,
        trailer: &[u8],
    ) -> Blob {
        let off_dt_struct = HEADER_LEN + 16;
        let true_size_dt_struct = self.struct_block.len() as u32;
        let off_dt_strings = off_dt_struct + true_size_dt_struct;
        let size_dt_strings = size_dt_strings_override.unwrap_or(self.strings.len() as u32);
        let size_dt_struct = size_dt_struct_override.unwrap_or(true_size_dt_struct);

        let mut blob = Vec::new();
        blob.extend_from_slice(&FDT_MAGIC.to_be_bytes());
        blob.extend_from_slice(&0u32.to_be_bytes()); // totalsize, patched below
        blob.extend_from_slice(&off_dt_struct.to_be_bytes());
        blob.extend_from_slice(&off_dt_strings.to_be_bytes());
        blob.extend_from_slice(&HEADER_LEN.to_be_bytes()); // off_mem_rsvmap
        blob.extend_from_slice(&17u32.to_be_bytes()); // version, unused
        blob.extend_from_slice(&16u32.to_be_bytes()); // last_comp_version, unused
        blob.extend_from_slice(&0u32.to_be_bytes()); // boot_cpuid_phys, unused
        blob.extend_from_slice(&size_dt_strings.to_be_bytes());
        blob.extend_from_slice(&size_dt_struct.to_be_bytes());
        assert_eq!(blob.len(), HEADER_LEN as usize, "header layout drifted");

        blob.extend_from_slice(&[0; 16]);
        blob.extend_from_slice(&self.struct_block);
        blob.extend_from_slice(&self.strings);
        blob.extend_from_slice(trailer);

        let total = blob.len() as u32;
        blob[4..8].copy_from_slice(&total.to_be_bytes());
        blob.into()
    }

    /// A complete, well-formed `root -> psci@0 { method = <value> }`
    /// blob, declared sizes matching what was actually built (the
    /// baseline every canary test below diverges from by exactly one
    /// knob).
    fn well_formed_psci(method: &[u8]) -> Blob {
        let mut f = Fdt::new();
        f.begin_node(b"");
        f.begin_node(b"psci@0");
        f.prop(b"method", method);
        f.end_node();
        f.end_node();
        f.struct_block.extend_from_slice(&FDT_END.to_be_bytes());
        assert_eq!(f.open_nodes, 0);
        f.finish(None, None, &[])
    }
}

/// Baseline: a legitimate `method = "hvc"` under `/psci@0` is found and
/// applied. Establishes that the builder above (and the parser) agree
/// on the wire format before any test bends it.
#[test]
fn detects_hvc_under_a_well_formed_psci_node() {
    let _g = serial();
    set_conduit(Conduit::Smc); // start from the opposite value
    let blob = Fdt::well_formed_psci(b"hvc\0");
    assert_eq!(blob.as_ptr() as usize % 4, 0, "test blob must be 4-byte aligned");
    let ok = apply_tree(&blob);
    assert!(ok, "a well-formed /psci@0 {{ method = \"hvc\" }} must be found");
    assert_eq!(conduit(), Conduit::Hvc);
}

/// A well-formed tree with no `/psci` node (a Raspberry Pi 3: spin table,
/// no EL3 monitor) selects no conduit, so no `smc`/`hvc` is ever issued;
/// a `/psci` node with a method it does not know still falls back.
/// Canary: treat the tree's end as "nothing found" (`false`) and the boot
/// picks SMC from the entry EL, and the first PSCI call hangs at EL3.
#[test]
fn missing_psci_disables_conduit() {
    let _g = serial();
    set_conduit(Conduit::Hvc);
    let mut f = Fdt::new();
    f.begin_node(b"");
    f.begin_node(b"cpus");
    f.prop(b"enable-method", b"brcm,bcm2836-smp\0");
    f.end_node();
    f.end_node();
    f.struct_block.extend_from_slice(&FDT_END.to_be_bytes());
    let blob = f.finish(None, None, &[]);
    assert!(apply_tree(&blob));
    assert_eq!(conduit(), Conduit::None);
    set_conduit(Conduit::Smc);
    let blob = Fdt::well_formed_psci(b"psci-jtag-fake\0");
    assert!(!apply_tree(&blob));
    assert_eq!(conduit(), Conduit::Smc, "unchanged: the entry-EL fallback decides");
}

#[test]
fn detects_smc_under_a_well_formed_psci_node() {
    let _g = serial();
    set_conduit(Conduit::Hvc); // start from the opposite value
    let blob = Fdt::well_formed_psci(b"smc\0");
    let ok = apply_tree(&blob);
    assert!(ok, "a well-formed /psci@0 {{ method = \"smc\" }} must be found");
    assert_eq!(conduit(), Conduit::Smc);
}

/// **The audit's fix, as a canary.** A `method` property whose `nameoff`
/// points exactly ONE byte past the strings table this FDT actually
/// declares (`size_dt_strings: Some(0)`, an honestly-empty strings
/// table) — with the literal bytes `"method\0"` sitting right there in
/// the blob anyway, as `trailer`, because that's what a real DTB's next
/// section might look like. A parser that trusts `off_dt_strings..` all
/// the way to `totalsize` (the pre-fix behaviour) finds that trailer,
/// decides this property IS named "method", and applies whatever
/// `prop_raw`'s value said — a false positive. A parser bounded to the
/// header's own `size_dt_strings` must instead fail closed.
#[test]
fn refuses_a_method_name_that_lives_outside_the_declared_strings_block() {
    let _g = serial();
    set_conduit(Conduit::Hvc);
    let mut f = Fdt::new();
    f.begin_node(b"");
    f.begin_node(b"psci@0");
    // nameoff == 0, but the declared strings table is zero bytes long —
    // so this offset resolves OUTSIDE it, into `trailer` below, in any
    // parser that does not enforce `size_dt_strings`.
    f.prop_raw(0, b"smc\0");
    f.end_node();
    f.end_node();
    f.struct_block.extend_from_slice(&FDT_END.to_be_bytes());
    let blob = f.finish(Some(0), None, b"method\0");

    let ok = apply_tree(&blob);
    assert!(
        !ok,
        "a nameoff outside the declared strings block must not resolve to \"method\" \
         just because bytes spelling it happen to sit further along the blob",
    );
    assert_eq!(
        conduit(), Conduit::Hvc,
        "a refused parse must not have called set_conduit at all",
    );
}

/// The struct-block counterpart of the test above: `size_dt_struct`
/// declared shorter than the struct content actually written, with a
/// legitimate `psci@0 { method = "smc" }` node sitting just past the
/// declared end. A parser that only checks reads against `totalsize`
/// would still walk into it; one bounded to `size_dt_struct` must stop
/// at the declared edge and never see it.
#[test]
fn refuses_a_psci_node_that_lives_outside_the_declared_struct_block() {
    let _g = serial();
    set_conduit(Conduit::Hvc);
    let mut f = Fdt::new();
    f.begin_node(b""); // root only — this is the part "inside bounds"
    let truncated_at = f.struct_block.len() as u32;
    // Everything below is REAL, well-formed FDT content — it would be
    // found by an unbounded walk — but it is declared to live past
    // `size_dt_struct`.
    f.begin_node(b"psci@0");
    f.prop(b"method", b"smc\0");
    f.end_node();
    f.end_node(); // close root
    f.struct_block.extend_from_slice(&FDT_END.to_be_bytes());
    let blob = f.finish(None, Some(truncated_at), &[]);

    let ok = apply_tree(&blob);
    assert!(!ok, "a psci node past the declared size_dt_struct must not be found");
    assert_eq!(conduit(), Conduit::Hvc);
}

/// Bad magic must refuse without touching `CONDUIT` at all — not even
/// a partial parse.
#[test]
fn a_bad_magic_is_refused_without_side_effects() {
    let _g = serial();
    set_conduit(Conduit::Smc);
    let mut blob = Fdt::well_formed_psci(b"hvc\0");
    blob[0] = 0; // corrupt the magic
    let ok = apply_tree(&blob);
    assert!(!ok);
    assert_eq!(conduit(), Conduit::Smc, "conduit must be untouched by a rejected blob");
}

/// An empty tree and a misaligned one are both refused before a byte is read.
#[test]
fn an_empty_or_misaligned_tree_is_refused() {
    let _g = serial();
    assert!(!apply_tree(&[]));
    let blob = Fdt::well_formed_psci(b"hvc\0");
    assert!(!apply_tree(&blob[1..]));
}

/// **Depth cap, exercised for real.** 30 nested `BEGIN_NODE`s — past
/// `MAX_DEPTH` (16) — with the deepest named `psci@0` and holding a
/// `method` property. A walker without the cap either indexes
/// `psci_depth` out of bounds (a panic on the real kernel: no unwinding,
/// `panic = "abort"`) or, if it tracked depth in something unbounded,
/// still finds and applies the buried property. This one must return
/// `false`, not panic and not apply anything.
#[test]
fn a_node_nested_past_the_depth_cap_is_refused_not_panicked_on() {
    let _g = serial();
    set_conduit(Conduit::Hvc);
    let mut f = Fdt::new();
    for i in 0..30 {
        let name: &[u8] = if i == 0 { b"" } else if i == 29 { b"psci@0" } else { b"wrapper" };
        f.begin_node(name);
    }
    f.prop(b"method", b"smc\0");
    for _ in 0..30 { f.end_node(); }
    f.struct_block.extend_from_slice(&FDT_END.to_be_bytes());
    let blob = f.finish(None, None, &[]);

    let ok = apply_tree(&blob);
    assert!(!ok, "30 levels of nesting exceeds MAX_DEPTH (16) and must be refused");
    assert_eq!(conduit(), Conduit::Hvc);
}

/// An `END_NODE` with no matching `BEGIN_NODE` (`depth` would underflow)
/// must refuse, not panic — `find_method`'s `depth.checked_sub(1)?` is
/// exactly this guard.
#[test]
fn an_unmatched_end_node_is_refused_not_panicked_on() {
    let _g = serial();
    set_conduit(Conduit::Hvc);
    let mut f = Fdt::new();
    f.end_node(); // no matching begin_node — open_nodes underflows to
                   // u32::MAX in the builder too, which is fine: this
                   // test never calls a method that reads `open_nodes`
                   // again before `finish` overwrites the struct block
                   // wholesale below.
    f.struct_block.extend_from_slice(&FDT_END.to_be_bytes());
    let blob = f.finish(None, None, &[]);

    let ok = apply_tree(&blob);
    assert!(!ok, "an END_NODE with no matching BEGIN_NODE must be refused");
    assert_eq!(conduit(), Conduit::Hvc);
}

/// A property `len` that claims more bytes than the blob has left must
/// refuse, not read past the end. Built by hand rather than through
/// `prop()`, which always writes a consistent `len`.
#[test]
fn a_property_length_running_past_the_end_is_refused_not_read() {
    let _g = serial();
    set_conduit(Conduit::Hvc);
    let mut f = Fdt::new();
    f.begin_node(b"");
    f.begin_node(b"psci@0");
    let nameoff = f.strings.len() as u32;
    f.strings.extend_from_slice(b"method\0");
    // FDT_PROP, len = 0xFFFF_FFF0 (absurd), nameoff, then NO value
    // bytes at all — the declared length runs far past the blob.
    f.struct_block.extend_from_slice(&FDT_PROP.to_be_bytes());
    f.struct_block.extend_from_slice(&0xFFFF_FFF0u32.to_be_bytes());
    f.struct_block.extend_from_slice(&nameoff.to_be_bytes());
    f.end_node();
    f.end_node();
    f.struct_block.extend_from_slice(&FDT_END.to_be_bytes());
    let blob = f.finish(None, None, &[]);

    let ok = apply_tree(&blob);
    assert!(!ok, "a property length past the end of the blob must be refused");
    assert_eq!(conduit(), Conduit::Hvc);
}

/// A `method` value naming a conduit this parser doesn't recognise must
/// refuse (fall through to the entry-EL heuristic) rather than guess.
#[test]
fn an_unrecognised_method_value_is_refused() {
    let _g = serial();
    set_conduit(Conduit::Hvc);
    let blob = Fdt::well_formed_psci(b"psci-jtag-fake\0");
    let ok = apply_tree(&blob);
    assert!(!ok);
    assert_eq!(conduit(), Conduit::Hvc);
}
