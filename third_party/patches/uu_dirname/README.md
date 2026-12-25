# uu_dirname 0.13.0

`dirname` of uutils coreutils (https://github.com/uutils/coreutils/tree/main/src/uu/dirname, MIT).
Change: off `unix` the published crate prints `.` for a name that is not UTF-8. Here it prints the
bytes. The manifest drops the program (`third_party/ports/uutils` has its own) and Fluent.
