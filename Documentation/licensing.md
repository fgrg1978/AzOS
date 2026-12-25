<!-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only -->
<!-- SPDX-FileCopyrightText: 2026 Fernando Rodriguez -->
# Licensing

## The project licence

Every file is `Apache-2.0 OR GPL-2.0-only` unless its own SPDX header, or
`REUSE.toml`, says otherwise. The texts are in `LICENSES/`; `NOTICE` lists the
third-party material and its licences. `tools/lint/spdx_headers.py` checks the
headers and writes the notice files of a volume (`NOTICE.TXT`, `THIRDPTY.TXT`). Rust
dependencies are checked by `deny.toml`. No source outside `third_party/`
includes a Linux kernel header, which would make it GPL-2.0-only
(`tools/lint/third_party_lint.py`).

## Model weights

Weights are third-party data with their own licences. They are never stored in
the repository: `third_party/models/MODELS.tsv` is the only record, one row
per model, and weights are fetched and pinned by that row.

| Column | Meaning |
|---|---|
| `id` | Unique name, lower case. |
| `file` | File name of the weights. |
| `sha256` | Hash of exactly that file. |
| `spdx` | SPDX identifier of the weights' licence (not of the code that runs them). |
| `source` | `https` URL of the upstream page or repository. |
| `revision` | Pinned tag or commit. |
| `notice` | Notice file, beside the table, that goes into the image notice. |
| `modified` | `yes` if AzOS converted or quantised the weights. |
| `sealed` | `yes` if the weights are stored encrypted or unreadable to the recipient. |

Admission rules, enforced by `tools/lint/model_licenses.py`:

- The licence is on an allow-list: Apache-2.0, MIT, BSD-2-Clause,
  BSD-3-Clause, ISC, 0BSD, Zlib, Unlicense, CC0-1.0, CC-BY-4.0. Anything else
  is refused, and the messages name the two classes that are never admitted:
  non-commercial terms (a signed image is a product) and the GPL-3 family
  (its installation-information clause conflicts with a signed image, and
  GPL-3 is not compatible with GPL-2.0-only).
- Source URL, revision and sha256 are present, and the notice file exists and
  names the licence and the source.
- CC-BY-4.0 weights are not sealed (section 2(a)(5)(B) forbids technological
  measures that restrict what the licence allows the recipient to do), and a
  converted or quantised copy says so in its notice (section 3(a)(1)(B)).
  CC-BY-4.0 grants no patent licence (section 2(b)(2)).
- Only `MODELS.tsv` and `notices/*.txt` are tracked under `third_party/models/`.

A licence on the model card, on the weights file and on the code repository
can differ. The row records the one that covers the weights file; where they
disagree, the row records the file.

An image that carries a model carries the notice of that row beside it, and
a model's licence is data about the model: it grants no authority and is not
part of the signed bundle header.

`python3 tools/lint/model_licenses.py --self-test` shows every rule refusing a
bad row; the gate rows `licence: model table` and `licence: model table canary`
run it.
