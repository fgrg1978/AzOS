# uu_cat 0.13.0

`cat` of uutils coreutils (https://github.com/uutils/coreutils/tree/main/src/uu/cat, MIT). Changes:

- `src/platform/mod.rs`: only the arm of a system that cannot tell whether input and output are one
  file.
- A stop request ends it with status 130. The published crate tries an interrupted read again, and a
  stop request answers every read after it.
- A closed pipe ends it with status 0 and no message.
- The read buffers are 8 KiB, not 64 and 31: a native read gives a page of a file, and a program's
  whole stack is mapped at its start.
- The manifest drops the program (`third_party/ports/uutils` has its own), the tests, the benchmark,
  Fluent and the `unix` and `windows` dependencies.
