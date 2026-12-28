// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Findings observed before the bounded decision journal reuses their slots.

pub(super) struct Findings {
    next: u64,
    pub count: u32,
    pub valid: bool,
}

impl Findings {
    pub fn after(head: u64) -> Self {
        Self { next: head + 1, count: 0, valid: true }
    }

    pub fn read(&mut self, head: u64, mut finding: impl FnMut(u64) -> Option<bool>) {
        for seq in self.next..=head {
            if let Some(valid) = finding(seq) {
                self.count += 1;
                self.valid &= valid;
            }
        }
        self.next = head + 1;
    }
}

#[cfg(test)]
mod tests {
    use super::Findings;

    #[test]
    fn overwritten_report_still_counts() {
        let mut findings = Findings::after(3);
        findings.read(5, |seq| (seq == 4).then_some(true));
        findings.read(9, |_| None);
        assert!(findings.valid && findings.count == 1);
        findings.read(11, |seq| (seq == 11).then_some(false));
        findings.read(11, |_| panic!("already observed"));
        assert!(!findings.valid && findings.count == 2);
    }
}
