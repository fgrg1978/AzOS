// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::{parse_caps, Topology};

#[test]
fn documented_island_matches_schema() {
    let doc = include_str!("../../../../Documentation/energy.md");
    let example = doc
        .split("```toml\n")
        .skip(1)
        .filter_map(|block| block.split_once("\n```").map(|(body, _)| body))
        .find(|body| body.starts_with("[island."))
        .expect("energy.md must contain an island topology example");
    let caps = format!("format = {}\n{example}\n", azos_topology::emit::EMIT_FORMAT);
    let mut topology = Box::new(Topology::empty());
    parse_caps(caps.as_bytes(), &mut topology).expect("the documented island must parse");
    let [island] = topology.islands() else {
        panic!("the example must declare one island");
    };
    assert_eq!(island.name.as_str(), "sensor");
    assert_eq!(island.image.as_str(), "SENSOR.BIN");
    assert_eq!(island.sha256, [0xab; 32]);
    assert_eq!(island.mailbox.as_str(), "sensor-inbox");
    let [event] = island.wake() else {
        panic!("the example must declare one wake event");
    };
    assert_eq!(event.as_str(), "sample-threshold");
}

fn board_rows(doc: &str) -> Vec<Vec<&str>> {
    let section = doc
        .split("### Boards and confinement\n")
        .nth(1)
        .and_then(|rest| rest.split("\n###").next())
        .expect("energy.md must contain the board confinement section");
    section
        .lines()
        .filter(|l| l.starts_with("| ") && !l.starts_with("| Board"))
        .map(|l| l.trim_matches('|').split('|').map(str::trim).collect())
        .collect()
}

#[test]
fn named_boards_state_confinement() {
    let doc = include_str!("../../../../Documentation/energy.md");
    let rows = board_rows(doc);
    let names: Vec<&str> = rows.iter().map(|r| r[0]).collect();
    assert_eq!(names, ["ESP32-C3", "ESP32-C6", "i.MX 93 EVK"]);
    for row in &rows {
        assert_eq!(row.len(), 4, "{row:?}");
        assert!(row.iter().all(|c| !c.is_empty()), "{row:?}");
    }
    assert!(rows[1][2].contains("held in reset"), "the C6 LP core stays in reset");
    assert!(rows[2][3].contains("TRDC") && rows[2][3].contains("ELE"));
}
