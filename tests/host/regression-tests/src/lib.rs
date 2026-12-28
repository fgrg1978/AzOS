// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#![cfg(test)]

mod property;
mod crypto_tests;
mod host_microbench;
mod crashdump;
mod held_orders;
mod unbuilt;
mod entry_asm;
mod static_buffers;

// `#[path]` pulls the shipped parser in without the driver crates.

#[path = "../../../../crates/drivers/dtb/src/lib.rs"]
#[expect(dead_code, unused_imports, clippy::all, reason = "The host exercises the FDT parser without the kernel's boot probes")]
mod dtb_src;

#[cfg(test)]
mod dtb {
    use super::dtb_src;

    /// Mirrored here. The `dtb_src` constants are private.
    const FDT_MAGIC:       u32 = 0xd00d_feed;
    const FDT_BEGIN_NODE:  u32 = 1;
    const FDT_END_NODE:    u32 = 2;
    const FDT_PROP:        u32 = 3;
    const FDT_END:         u32 = 9;

    fn align4(v: usize) -> usize { (v + 3) & !3 }

    struct FdtBuilder {
        structs:  Vec<u8>,
        strings:  Vec<u8>,
    }

    impl FdtBuilder {
        fn new() -> Self {
            Self { structs: Vec::new(), strings: Vec::new() }
        }

        fn put_be32(&mut self, v: u32) {
            self.structs.extend_from_slice(&v.to_be_bytes());
        }

        #[expect(dead_code, reason = "The fixture builder retains the 64-bit writer for DTB properties")]
        fn put_be64(&mut self, v: u64) {
            self.structs.extend_from_slice(&v.to_be_bytes());
        }

        fn put_str_offset(&mut self, name: &[u8]) -> u32 {
            let off = self.strings.len() as u32;
            self.strings.extend_from_slice(name);
            self.strings.push(0);
            off
        }

        fn begin_node(&mut self, name: &[u8]) {
            self.put_be32(FDT_BEGIN_NODE);
            self.structs.extend_from_slice(name);
            self.structs.push(0);
            while self.structs.len() % 4 != 0 { self.structs.push(0); }
        }

        fn end_node(&mut self) { self.put_be32(FDT_END_NODE); }

        fn prop_u32(&mut self, name: &[u8], val: u32) {
            let str_off = self.put_str_offset(name);
            self.put_be32(FDT_PROP);
            self.put_be32(4);
            self.put_be32(str_off);
            self.put_be32(val);
        }

        fn prop_bytes(&mut self, name: &[u8], data: &[u8]) {
            let str_off = self.put_str_offset(name);
            self.put_be32(FDT_PROP);
            self.put_be32(data.len() as u32);
            self.put_be32(str_off);
            self.structs.extend_from_slice(data);
            while self.structs.len() % 4 != 0 { self.structs.push(0); }
        }

        fn build(&mut self) -> Vec<u8> {
            self.put_be32(FDT_END);

            const HDR_SIZE: usize = 40;
            const RSV_SIZE: usize = 16;
            let off_dt_struct  = HDR_SIZE + RSV_SIZE;
            let off_dt_strings = off_dt_struct + align4(self.structs.len());
            let totalsize      = off_dt_strings + self.strings.len();

            let mut out = Vec::with_capacity(totalsize);
            out.extend_from_slice(&FDT_MAGIC.to_be_bytes());
            out.extend_from_slice(&(totalsize as u32).to_be_bytes());
            out.extend_from_slice(&(off_dt_struct as u32).to_be_bytes());
            out.extend_from_slice(&(off_dt_strings as u32).to_be_bytes());
            out.extend_from_slice(&(HDR_SIZE as u32).to_be_bytes());  // 16 mem_rsvmap
            out.extend_from_slice(&17u32.to_be_bytes());              // 20 version
            out.extend_from_slice(&16u32.to_be_bytes());              // 24 last_comp
            out.extend_from_slice(&0u32.to_be_bytes());               // 28 boot_cpuid
            out.extend_from_slice(&(self.strings.len() as u32).to_be_bytes());
            out.extend_from_slice(&(self.structs.len() as u32).to_be_bytes());
            out.extend_from_slice(&[0; RSV_SIZE]);

            out.extend_from_slice(&self.structs);
            while out.len() % 4 != 0 { out.push(0); }
            out.extend_from_slice(&self.strings);
            out
        }
    }

    fn build_qemu_virt_like_fdt(num_cpus: usize, mem_base: u64,
                                 mem_size: u64, timer_freq: u32) -> Vec<u8> {
        let mut b = FdtBuilder::new();
        b.begin_node(b"");                    // root
        b.prop_u32(b"#address-cells", 2);
        b.prop_u32(b"#size-cells",    2);
        b.prop_bytes(b"compatible", b"riscv-virtio\0");

        // /cpus has its own #address-cells and #size-cells. That override is the trap.
        b.begin_node(b"cpus");
        b.prop_u32(b"#address-cells", 1);
        b.prop_u32(b"#size-cells",    0);
        b.prop_u32(b"timebase-frequency", timer_freq);
        for i in 0..num_cpus {
            let mut name = b"cpu@".to_vec();
            name.extend_from_slice(format!("{i}").as_bytes());
            b.begin_node(&name);
            b.prop_u32(b"reg", i as u32);
            b.end_node();
        }
        b.end_node();

        // /memory uses the root's 2/2 cells, not /cpus' 1/0.
        b.begin_node(b"memory@80000000");
        let mut reg = Vec::new();
        reg.extend_from_slice(&mem_base.to_be_bytes());
        reg.extend_from_slice(&mem_size.to_be_bytes());
        b.prop_bytes(b"reg", &reg);
        b.end_node();

        b.end_node();
        b.build()
    }

    #[test]
    fn dtb_4_depth_bug_recognises_root_children() {
        let blob = build_qemu_virt_like_fdt(2, 0x8000_0000, 0x800_0000, 10_000_000);
        let info = dtb_src::dtb_parse(dtb_src::check(&blob).expect("a whole tree")).expect("FDT must parse");
        assert_eq!(info.num_cpus,   2,           "num_cpus must be detected");
        assert_eq!(info.mem_base,   0x8000_0000, "mem_base must come from DTB");
        assert_eq!(info.mem_size,   0x800_0000,  "mem_size must come from DTB");
        assert_eq!(info.timer_freq, 10_000_000,  "timer_freq must come from DTB");
    }

    #[test]
    fn dtb_4_cells_stack_does_not_leak_cpus_override_into_memory() {
        let blob = build_qemu_virt_like_fdt(1, 0x4000_0000, 0x4000_0000, 1_000_000);
        let info = dtb_src::dtb_parse(dtb_src::check(&blob).expect("a whole tree")).expect("FDT must parse");
        assert_eq!(info.mem_base, 0x4000_0000);
        assert_eq!(info.mem_size, 0x4000_0000);
    }

    #[test]
    fn dtb_4_no_cpus_node_returns_zero_count_not_garbage() {
        let mut b = FdtBuilder::new();
        b.begin_node(b"");
        b.prop_u32(b"#address-cells", 2);
        b.prop_u32(b"#size-cells",    2);
        b.begin_node(b"memory@80000000");
        let mut reg = Vec::new();
        reg.extend_from_slice(&0x8000_0000u64.to_be_bytes());
        reg.extend_from_slice(&0x100_0000u64.to_be_bytes());
        b.prop_bytes(b"reg", &reg);
        b.end_node();
        b.end_node();
        let blob = b.build();
        let info = dtb_src::dtb_parse(dtb_src::check(&blob).expect("a whole tree")).expect("FDT must parse");
        assert_eq!(info.num_cpus, 0);
        assert_eq!(info.mem_base, 0x8000_0000);
    }

    #[test]
    fn dtb_4_invalid_magic_returns_none() {
        let mut blob = build_qemu_virt_like_fdt(1, 0, 0, 0);
        blob[0] = 0xff;
        assert_eq!(dtb_src::check(&blob).err(), Some(dtb_src::Damage::Magic), "Bad magic must be rejected");
    }
}
