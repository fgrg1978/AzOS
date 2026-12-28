// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[path = "../build.rs"]
mod kernel;
mod folders;

fn main() {
    use azos_topology::signed::SourcePolicy;
    kernel::main();
    println!("cargo:rerun-if-changed=build");
    println!("cargo:rerun-if-changed=../crates/core/caps/src/seeded_trees.rs");
    if SourcePolicy::KCONFIG == SourcePolicy::SignedRequired { return; }
    std::thread::Builder::new().stack_size(512 << 20).spawn(|| {
        let mut topo = Box::new(azos_topology::Topology::empty());
        azos_topology::fill_default_minimal(&mut topo);
        folders::check(&topo).unwrap_or_else(|why| panic!("{why}"));
    }).expect("start the topology check").join().expect("check the built-in topology");
}
