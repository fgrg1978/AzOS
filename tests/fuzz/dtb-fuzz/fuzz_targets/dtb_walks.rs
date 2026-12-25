// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Every other walk of the crate (`dtb_parse` has the first ones), and the by-node lookups. A walk reads only inside the blob and
//! what it reports is consistent. The harness clamps `totalsize` as `dtb_parse` does.
#![no_main]

use azos_dtb::fdt::{Fdt, NodeId};
use azos_dtb::*;
use libfuzzer_sys::fuzz_target;

const HDR: usize = 40;
/// A signed image's tree, for the input to be the firmware's beside it.
const IMAGE: &[u8] = include_bytes!("../corpus/dtb_walks/vf2-jh7110.dtb");

fn devices(blob: &[u8]) -> Vec<(Vec<u8>, u64, u32)> {
    let mut v = vec![];
    // SAFETY: the callers' blobs are as long as their headers say.
    let _ = unsafe { dtb_devices(blob.as_ptr(), &mut |d| v.push((d.name.to_vec(), d.base, d.irq))) };
    v
}

fuzz_target!(|data: &[u8]| {
    if data.len() < HDR {
        return;
    }
    // Heap copy of exactly the input, so ASan sees a read past it.
    let mut blob = data.to_vec();
    let claimed = u32::from_be_bytes([blob[4], blob[5], blob[6], blob[7]]) as usize;
    let size = claimed.min(blob.len()) as u32;
    blob[4..8].copy_from_slice(&size.to_be_bytes());
    let p = blob.as_ptr();
    // SAFETY: the blob is as long as its header now says.
    unsafe {
        let mut line = [0u8; 64];
        assert!(dtb_bootargs(p, &mut line).is_none_or(|n| n <= line.len()));
        let mut offered = 0;
        let counted = dtb_devices(p, &mut |d| {
            offered += 1;
            assert_eq!(d.regs.entries[0], (d.base, d.size));
            let _ = dtb_node_u32(p, d.dt_node, b"reg");
        });
        assert!(counted.is_none_or(|n| n == offered), "every device was offered");
        let _ = dtb_devices_with_regs(p, &mut |d, reg| {
            assert_eq!(reg(0), Some((d.base, d.size)), "entry 0 is the device's window");
            let _ = reg(DT_REGS);
        });
        let _ = dtb_frames(p, &mut |_, regs, marks| {
            let _ = (regs.whole, marks.core());
        });
        let _ = dtb_stdout_node(p);
        let _ = dtb_plic_contexts(p);
        let mut cpus = [SpinCpu::default(); 4];
        let _ = dtb_spin_table(p, &mut cpus);
        let _ = dtb_simple_framebuffer(p);
        let _ = dtb_memory(p, &mut |_, _| {});
        let mut windows = [(0, 0); 4];
        let _ = dtb_mem_windows(p, 0, u64::MAX, &mut windows);
        let _ = dtb_spi_slave(p, b"microchip,mcp2515");
        let _ = dtb_dma_hole(p);
        let _ = dtb_energy(p);
        let _ = dtb_thermal(p);
        let _ = dtb_cpu_topology(p);
        let _ = (dtb_cpu_line(p, CpuLine::Pmu, 3), dtb_cpu_line(p, CpuLine::VirtTimer, 2));
        if let Some(mut info) = dtb_parse(p) {
            let _ = dtb_drop_harts(p, &mut info, 0, |h| h.isa_v);
        }
    }
    if let Some(fdt) = Fdt::parse(&blob) {
        let mut seen = 0u32;
        fdt.walk(|n| {
            assert!(fdt.ancestors(n).is_some_and(|a| a.as_slice().iter().all(|p| p.0 < n.0)) || n == NodeId(0), "parents come first");
            let _ = (fdt.name(n), fdt.props(n).count(), fdt.reg(n), fdt.is_available(n));
            seen += 1;
        });
        assert!(seen as usize <= blob.len());
        let _ = fdt.by_phandle(1);
        let _ = fdt.find_compatible("arm,pl011");
    }
    let mut whole = 0;
    let _ = dt_image::identity(&blob, &mut |piece| whole += piece.len());
    let mut joined = vec![0; IMAGE.len() + dt_image::MERGE_ROOM];
    if let Ok(done) = dt_image::merge(IMAGE, &mut blob.clone(), 4096, &mut joined) {
        let (mut said, mut taken) = (BootMemMap::EMPTY, BootMemMap::EMPTY);
        // SAFETY: both blobs are as long as their headers say.
        unsafe {
            dtb_mem_map(blob.as_ptr(), 4096, &mut said).expect("merged, so it reads");
            dtb_mem_map(joined.as_ptr(), 4096, &mut taken).expect("a tree of ours");
        }
        assert_eq!((said.ram(), done.len <= joined.len()), (taken.ram(), true));
        assert!(said.reserved().iter().all(|r| taken.keeps(r.0, r.1)), "no kept memory is lost");
        assert_eq!(devices(&joined[..done.len]), devices(IMAGE), "the firmware adds no device and moves none");
    }
    let mut seed = [0u8; 32];
    let n = dtb_take_rng_seed(&mut blob, &mut seed);
    assert!(n <= seed.len() && dtb_take_rng_seed(&mut blob, &mut seed) == 0, "a seed is taken once");
});
