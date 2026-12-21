#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Shell lexing for tools/gate/ci_split.py: here-document extents and the words of a script that can name a command."""
import re

HEREDOC = re.compile(r"<<-?[ \t]*(['\"]?)([A-Za-z_]\w*)\1")


def heredoc_end(lines, i):
    """Index of the last line of the here-documents that line i opens (i itself when it opens none, or when a
    delimiter never comes). The marker counts outside quotes and comments only."""
    line = lines[i]
    if line.lstrip().startswith("#"):
        return i
    delims = []
    for m in HEREDOC.finditer(line):
        before = line[:m.start()]
        if line.startswith("<<<", m.start()) or before.count('"') % 2 or before.count("'") % 2 or re.search(r"(^|\s)#", before):
            continue
        delims.append(m[2])
    j = i
    for delim in delims:
        k = next((k for k in range(j + 1, len(lines)) if lines[k].strip() == delim), None)
        if k is None:
            return i
        j = k
    return j


def backtick(text, i):
    """The code and the end index of the command substitution whose opening backtick is at text[i]."""
    body, j = [], i + 1
    while j < len(text) and text[j] != "`":
        if text[j] == "\\" and text[j + 1:j + 2] in ("`", "\\", "$"):
            j += 1
        body.append(text[j])
        j += 1
    return "".join(body), j + 1


TEXT_CMDS = {"echo", "printf", "skip_row"}
KEEPS_POSITION = {"if", "then", "elif", "else", "do", "while", "until", "!", "builtin", "command", "time"}


def code_words(text):
    """The shell words of text that can name a command or be a callback: bare words, a quoted word that is a whole
    name, and the code inside `$( )`, backticks and a multi-line quoted script. Comments, here-document bodies, every
    other quoted text and the arguments of a message command (echo, printf) name nothing."""
    out, word, pending, i, n = [], [], [], 0, len(text)
    state = {"cmd": True, "msg": False}

    def emit(w):
        if not state["msg"]:
            out.append(w)

    def flush():
        if not word:
            return
        w = "".join(word)
        word.clear()
        if state["cmd"] and w in TEXT_CMDS:
            state["msg"] = True
        emit(w)
        if not (state["cmd"] and w in KEEPS_POSITION):
            state["cmd"] = False

    def command_ends():
        state["cmd"], state["msg"] = True, False
    while i < n:
        c = text[i]
        if c == "\n":
            flush()
            command_ends()
            i += 1
            while pending:
                delim = pending.pop(0)
                while i < n:
                    end = text.find("\n", i)
                    end = n if end < 0 else end
                    line, i = text[i:end], end + 1
                    if line.strip() == delim:
                        break
        elif c == "#" and (i == 0 or text[i - 1] in " \t\n;&|("):
            flush()
            end = text.find("\n", i)
            i = n if end < 0 else end
        elif c == "\\":
            i += 2
        elif c in "'\"":
            j, inner = i + 1, []
            while j < n and text[j] != c:
                if c == '"' and text[j] == "\\":
                    inner.append(text[j:j + 2])
                    j += 2
                    continue
                if c == '"' and text.startswith("$(", j):
                    depth, k = 1, j + 2
                    while k < n and depth:
                        depth += (text[k] == "(") - (text[k] == ")")
                        k += 1
                    out += code_words(text[j + 2:k - 1])
                    j = k
                    continue
                if c == '"' and text[j] == "`":
                    body, j = backtick(text, j)
                    out += code_words(body)
                    continue
                inner.append(text[j])
                j += 1
            inner, i = "".join(inner), j + 1
            if not word and re.fullmatch(r"[\w:.-]+", inner):
                if state["cmd"] and inner in TEXT_CMDS:
                    state["msg"] = True
                emit(inner)
                state["cmd"] = False
            elif "\n" in inner:
                if not state["msg"]:
                    out += code_words(inner)
                state["cmd"] = False
            else:
                state["cmd"] = False
        elif text.startswith("$(", i):
            flush()
            depth, k = 1, i + 2
            while k < n and depth:
                depth += (text[k] == "(") - (text[k] == ")")
                k += 1
            out += code_words(text[i + 2:k - 1])
            i = k
        elif c == "`":
            flush()
            body, i = backtick(text, i)
            out += code_words(body)
        elif text.startswith("<<", i) and not text.startswith("<<<", i) and HEREDOC.match(text, i):
            found = HEREDOC.match(text, i)
            pending.append(found[2])
            flush()
            i = found.end()
        elif c in ";&|":
            flush()
            command_ends()
            i += 1
        elif c in "({":
            flush()
            state["cmd"] = True
            i += 1
        elif c in " \t)}<>=!,":
            flush()
            if c == ")":
                command_ends()
            i += 1
        else:
            word.append(c)
            i += 1
    flush()
    return out
