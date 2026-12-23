// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The shootdown scans of the three ports with a set three words wide, whatever the host's `NR_CPUS`: a hart past the first word left out keeps a stale translation and nothing faults.

#[cfg(test)]
mod tests {
    use crate::aarch64_tlb;
    use crate::tlb as rv;
    use crate::x86_paging::tlb as x86;
    use azos_percpu::CpuSet;

    type Wide = CpuSet<3, 192>;
    const HARTS: [usize; 5] = [0, 63, 64, 130, 191];
    const ROOT: usize = 0x8123_4000;

    fn ids(m: Wide) -> Vec<usize> {
        m.iter().collect()
    }

    fn rv_satp(root: usize, asid: usize) -> usize {
        (8 << 60) | (asid << 44) | (root >> 12)
    }

    #[test]
    fn rv_scan_reaches_every_word() {
        let published = |h: usize| if HARTS.contains(&h) { rv_satp(ROOT, 1) } else { rv_satp(0x8765_4000, 1) };
        let m: Wide = rv::remote_mask(published, 192, 63, ROOT);
        assert_eq!(ids(m), [0, 64, 130, 191], "self (63) excluded, every other word reached");
        let cut: Wide = rv::remote_mask(published, 131, usize::MAX, ROOT);
        assert_eq!(ids(cut), [0, 63, 64, 130], "the hart bound still stops the scan");
    }

    #[test]
    fn rv_split_reaches_every_word() {
        let published = |h: usize| match h {
            0 | 130 => rv_satp(ROOT, 5),
            64 | 191 => rv_satp(ROOT, 9),
            _ => 0,
        };
        let (scoped, full): (Wide, Wide) = rv::scoped_split(published, 192, usize::MAX, ROOT, 5);
        assert_eq!(ids(scoped), [0, 130]);
        assert_eq!(ids(full), [64, 191], "an older ASID gets the all-ASID form in any word");
    }

    #[test]
    fn a64_scan_reaches_every_word() {
        let published = |h: usize| if HARTS.contains(&h) { ROOT | (7 << 48) } else { 0x9000_0000 };
        let m: Wide = aarch64_tlb::mask_of(published, 192, ROOT);
        assert_eq!(ids(m), HARTS);
    }

    #[test]
    fn x86_scan_reaches_every_word() {
        let published = |c: usize| if HARTS.contains(&c) { ROOT | 3 } else { 0x6000 };
        let m: Wide = x86::remote_mask(published, 192, 0, ROOT);
        assert_eq!(ids(m), [63, 64, 130, 191]);
        let any: Wide = x86::remote_mask(published, 192, 0, usize::MAX);
        assert_eq!(any.weight(), 191, "every other CPU with a published root");
    }

    /// The free check must see a root published just before it: `publish` stores then fences, and so must `holders` before it scans.
    #[test]
    fn holders_fence_before_the_scan() {
        let ports = [
            (include_str!("../../../../arch/riscv/src/tlb.rs"), "remote_mask("),
            (include_str!("../../../../arch/aarch64/src/tlb.rs"), "mask_of("),
            (include_str!("../../../../arch/x86_64/src/tlb.rs"), "remote_mask("),
        ];
        for (src, scan) in ports {
            let from = &src[src.find("pub fn holders(").expect("holders")..];
            let body: String = from[..from.find("\n}\n").expect("its end")]
                .lines()
                .map(|l| l.split("//").next().unwrap_or(""))
                .collect::<Vec<_>>()
                .join("\n");
            let fence = body.find("fence(Ordering::SeqCst)").expect("a SeqCst fence in holders");
            let first_scan = body.find(scan).expect("the scan");
            assert!(fence < first_scan, "the fence comes before the scan");
        }
    }

    /// Informational, not a gate: the scan cost the shootdown and the free check pay per call.
    /// `cargo test --release -- --ignored --nocapture scan_cost`
    #[test]
    #[ignore]
    fn scan_cost_by_hart_count() {
        let table: Vec<usize> = (0..1024).map(|h| rv_satp(if h % 3 == 0 { ROOT } else { 0x8765_4000 }, 1)).collect();
        for harts in [64, 256, 1024] {
            let rounds = 20_000;
            let t = std::time::Instant::now();
            let mut seen = 0;
            for _ in 0..rounds {
                let m: CpuSet<16, 1024> = rv::remote_mask(|h| table[h], std::hint::black_box(harts), 0, ROOT);
                seen += m.weight();
            }
            let ns = t.elapsed().as_nanos() / rounds as u128;
            println!("scan_cost: {harts} harts: {ns} ns per scan ({} selected)", seen / rounds);
        }
    }
}
