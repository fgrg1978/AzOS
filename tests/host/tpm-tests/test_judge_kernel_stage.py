# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
import hashlib
import unittest

from judge_kernel_stage import judge

ID = "a1" * 32
BACK = hashlib.sha256(bytes(32) + bytes.fromhex(ID)).hexdigest()


def boot(slide="0xffffffff80400000", measured=ID, back=BACK, pcr=8):
    lines = []
    if slide:
        lines.append(f"[KASLR] image slid to {slide}, 12 bits")
    lines += [f"[TPM] PCR{pcr} <- kernel {measured}", f"[TPM] PCR{pcr} read-back {back}"]
    return "\r\n".join(lines) + "\r\n"


class Judge(unittest.TestCase):
    def test_two_slid_boots_of_one_image_pass(self):
        self.assertIsNone(judge(ID, [boot(), boot("0xffffffff80a00000")]))

    def test_measurement_must_equal_the_image_id(self):
        self.assertIn("image_id.py", judge(ID, [boot(measured="b2" * 32)]))

    def test_read_back_must_be_the_extended_id(self):
        self.assertIn("read-back", judge(ID, [boot(back=ID)]))
        self.assertIn("read-back", judge(ID, [boot(), boot("0xffffffff80a00000").replace("PCR8 read", "PCR9 read")]))

    def test_a_kernel_that_never_slides_proves_nothing(self):
        self.assertIn("no slide", judge(ID, [boot(slide=None)]))

    def test_equal_slides_prove_nothing(self):
        self.assertIn("same base", judge(ID, [boot(), boot()]))

    def test_self_judges_the_read_back_of_any_measurement(self):
        other = "c3" * 32
        self.assertIsNone(judge(None, [boot(slide=None, measured=other,
                                            back=hashlib.sha256(bytes(32) + bytes.fromhex(other)).hexdigest())]))
        self.assertIn("read-back", judge(None, [boot(slide=None, measured=other)]))
        self.assertIn("no kernel measurement", judge(None, ["[TPM] PCR8 read-back " + BACK + "\n"]))


if __name__ == "__main__":
    unittest.main()
