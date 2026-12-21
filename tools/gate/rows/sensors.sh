# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

# gate-slot: host_cfg_row 770
gate_rows_frame_reader_writes_canary() {
# The frame class (cam-ring-tests, the pool): a reader's view of a frame
# writes into it; back-pressure overwrites a frame a reader is owed; overwrite-
# oldest refuses while a reader lags; a dropped frame reference is never given
# back; a detached reader still holds the producer back. Each makes the row
# that guards it fail alone.
host_job mutant_row "frame: reader writes canary" cam-ring-reader-writes
host_job mutant_row "frame: backpressure drops canary" cam-ring-backpressure-drops
host_job mutant_row "frame: overwrite refuses canary" cam-ring-overwrite-refuses
host_job mutant_row "frame: reference leaks canary" cam-ring-reference-leaks
host_job mutant_row "frame: detach keeps canary" cam-ring-detach-keeps
} # gate rows

# gate-slot: host_cfg_row 820
gate_rows_frame_unowed_reader_holds_back_canary() {
host_job mutant_row "frame: unowed reader holds back canary" cam-ring-unowed-holds-back
host_job mutant_row "frame: reader recheck canary" cam-ring-reader-skips-recheck
host_job mutant_row "frame: producer recheck canary" cam-ring-producer-skips-recheck
} # gate rows

