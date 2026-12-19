#!/usr/bin/env python3
"""Extract QNX libc function prototypes into an ltrace configuration file.

The QNX compiler's GCC -aux-info output is used as a portable C declaration
parser: all public libc/QNX headers are included in one translation unit and
the compiler emits normalized prototypes for every function declared there.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
import shutil
from pathlib import Path

HEADERS = [
    "aio.h", "arpa/inet.h", "ctype.h", "dirent.h", "dlfcn.h", "errno.h",
    "fcntl.h", "fnmatch.h", "getopt.h", "glob.h", "grp.h", "iconv.h",
    "langinfo.h", "libgen.h", "libc.h", "locale.h", "malloc.h", "math.h",
    "mqueue.h", "net/if.h", "netdb.h", "netinet/in.h", "poll.h", "pthread.h",
    "pwd.h", "regex.h", "sched.h", "semaphore.h", "signal.h", "spawn.h",
    "stdio.h", "stdlib.h", "string.h", "strings.h", "syslog.h",
    "sys/slog.h", "sys/slog2.h",
    "sys/dispatch.h", "sys/ioctl.h", "sys/iofunc.h", "sys/ipc.h",
    "sys/mman.h", "sys/mount.h", "sys/neutrino.h", "sys/poll.h",
    "sys/procmgr.h", "sys/resource.h", "sys/select.h", "sys/sem.h",
    "sys/socket.h", "sys/stat.h", "sys/statvfs.h",
    "sys/time.h", "sys/times.h", "sys/types.h",
    "sys/uio.h", "sys/un.h", "sys/utsname.h", "sys/wait.h", "termios.h",
    "time.h", "ucontext.h", "unistd.h", "utime.h", "wchar.h", "wctype.h",
]

# QNX's GCC aux-info uses a few internal spelling aliases in prototypes.
TYPE_ALIASES = {
    "_Sizet": "size_t", "_Uint8t": "uint8_t", "_Int8t": "int8_t",
    "_Uint16t": "uint16_t", "_Uint32t": "uint32_t",
    "_Uint64t": "uint64_t", "_Int32t": "int32_t", "_Int64t": "int64_t",
    "_Longlong": "long long", "_ULonglong": "unsigned long long",
    "_Wchart": "wchar_t", "_Intptrt": "intptr_t", "_Uintptrt": "uintptr_t",
    "_Uintptr64t": "uint64_t", "_Intptr64t": "int64_t",
}

UNSIGNED_32 = {
    "unsigned int", "unsigned", "uint", "uint32_t", "u_int32_t", "uint8_t",
    "uint16_t", "u_int16_t", "u_int8_t", "unsigned char", "in_addr_t", "tcflag_t", "speed_t",
    "nfds_t", "useconds_t", "id_t", "nlink_t", "socklen_t", "rsize_t",
}
SIGNED_32 = {
    "int", "signed int", "signed", "int32_t", "int16_t", "int8_t",
    "signed char", "signed short", "short", "short int", "pid_t", "pid64_t",
    "uid_t", "gid_t", "mode_t", "clock_t", "clockid_t", "key_t",
    "errno_t", "iofunc_ability_e", "idtype_t", "errno_t", "_Bool", "bool",
    "wint_t", "mbstate_t",
}
UNSIGNED_64 = {
    "unsigned long", "unsigned long int", "long unsigned int", "ulong",
    "unsigned long long", "unsigned long long int", "long long unsigned int",
    "uint64_t", "uintmax_t", "size_t", "pthread_t", "intptr_t",
    "uintptr_t", "rlim_t", "fsblkcnt_t", "fsfilcnt_t",
}
SIGNED_64 = {
    "long", "long int", "long long", "long long int", "int64_t",
    "intmax_t", "off_t", "off64_t", "time_t", "suseconds_t", "blkcnt_t",
    "blksize_t", "ssize_t", "clock_t", "ptrdiff_t",
}
UNSIGNED_16 = {"unsigned short", "unsigned short int", "ushort", "uint16_t"}
SIGNED_16 = {"short", "short int", "int16_t"}
CHAR_TYPES = {"char"}
FLOAT_TYPES = {"float"}
DOUBLE_TYPES = {"double", "long double"}
VOID_TYPES = {"void"}
ADDR_ONLY = {"__NTO_va_list", "va_list", "fd_set"}

POINTER_TYPEDEFS = {
    "FILE", "DIR", "dispatch_t", "dispatch_context_t", "resmgr_context_t",
    "name_attach_t", "thread_pool_t", "Dl_info", "iofunc_attr_t",
    "iofunc_ocb_t", "iofunc_mount_t", "iofunc_connect_funcs_t",
    "iofunc_io_funcs_t", "resmgr_io_funcs_t", "resmgr_connect_funcs_t",
    "resmgr_iomsgs_t", "resmgr_attr_t", "dispatch_t", "sleepon_t",
    "dupfd_handle_t", "nto_job_t", "io_read_t", "io_write_t", "io_open_t",
    "slog2_buffer_t",
}

FORMAT_FUNCS = {
    "printf", "fprintf", "sprintf", "snprintf", "dprintf", "vprintf",
    "vfprintf", "vsprintf", "vsnprintf", "vdprintf", "asprintf",
    "vasprintf", "scanf", "fscanf", "sscanf", "vscanf", "vfscanf",
    "vsscanf", "syslog", "vsyslog", "warn", "warnx", "vwarn", "vwarnx",
    "err", "errx", "verr", "verrx", "error", "error_at_line",
    "slogf", "slog2f",
}

INTERNAL_NAMES = {"__builtin_va_start", "__builtin_va_arg", "__builtin_va_end",
                   "__builtin_va_copy"}


def strip_attributes(text: str) -> str:
    out = []
    i = 0
    while i < len(text):
        if text.startswith("__attribute__", i):
            j = i + len("__attribute__")
            while j < len(text) and text[j].isspace():
                j += 1
            if j < len(text) and text[j] == "(":
                depth = 0
                while j < len(text):
                    if text[j] == "(":
                        depth += 1
                    elif text[j] == ")":
                        depth -= 1
                        if depth == 0:
                            j += 1
                            break
                    j += 1
                i = j
                continue
        out.append(text[i])
        i += 1
    return "".join(out)


def clean_decl(text: str) -> str:
    text = strip_attributes(text)
    text = re.sub(r"\b(__extension__|__inline__|__inline|inline|__restrict__|__restrict|restrict|register|extern|static|volatile|__volatile__|const|__const)\b", " ", text)
    text = re.sub(r"\b__typeof__\b", "typeof", text)
    return re.sub(r"\s+", " ", text).strip()


def split_top_level(text: str) -> list[str]:
    parts, cur, depth = [], [], 0
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def normalize_type(t: str) -> str:
    t = clean_decl(t)
    t = t.replace("*", " * ")
    t = re.sub(r"\s+", " ", t).strip()
    for old, new in TYPE_ALIASES.items():
        t = re.sub(r"\b" + re.escape(old) + r"\b", new, t)
    # Move a trailing const accepted in pointer declarations out of the way.
    t = re.sub(r"\s+const$", "", t).strip()
    return t


def map_scalar(t: str) -> str | None:
    t = re.sub(r"\s+", " ", t).strip()
    if t in VOID_TYPES:
        return "void"
    if t in ADDR_ONLY:
        return "addr"
    if t in POINTER_TYPEDEFS:
        return "addr"
    if t in CHAR_TYPES:
        return "char"
    if t in FLOAT_TYPES:
        return "float"
    if t in DOUBLE_TYPES:
        return "double"
    if t.startswith("enum "):
        return "int"
    if t.startswith("struct ") or t.startswith("union "):
        return None
    if t in UNSIGNED_16:
        return "ushort"
    if t in SIGNED_16:
        return "short"
    if t in UNSIGNED_32:
        return "uint"
    if t in SIGNED_32:
        return "int"
    if t in UNSIGNED_64:
        return "ulong"
    if t in SIGNED_64:
        return "long"
    # QNX uses a few integer typedefs ending in _t that are plain 32-bit ints.
    if t.endswith("_t") and not any(w in t for w in ("struct", "union", "func", "attr", "cookie", "dl")):
        if t.startswith("u") or t.startswith("uint"):
            return "uint"
        return "int"
    return None


def pointer_type(base: str, depth: int, is_array: bool) -> str:
    base = base.replace("*", " ").strip()
    if depth == 1 and not is_array and base in ("char", "signed char", "unsigned char"):
        return "string"
    if depth == 1 and is_array and base in ("char", "signed char", "unsigned char"):
        return "string"
    return "addr"


def convert_type(t: str, *, is_return: bool = False) -> str | None:
    t = normalize_type(t)
    if not t:
        return None
    if t == "...":
        return "..."
    if "(*" in t or re.search(r"\(\s*\*", t):
        return "addr"
    # Function type parameter syntax: "int (*) (const void *)"
    if "(" in t and ")" in t and "*" not in t:
        # Function parameter written with an unnamed function pointer.
        return "addr"
    depths = t.count("*")
    is_array = "[" in t
    if depths > 0 or is_array:
        base = t.replace("*", " ").strip()
        if depths == 0 and is_array:
            # T name[] decays to a pointer; handle char[] as string.
            base = t.split("[", 1)[0].strip()
            base = re.sub(r"\b(const|volatile)\b", "", base)
            return pointer_type(base, 1, True)
        if depths == 1 and is_array:
            # pointer to array -> address of array
            return "addr"
        base = t.split("*", 1)[0] if depths else base
        base = re.sub(r"\b(const|volatile)\b", "", base)
        # Strip const after stars too.
        base = base.replace("const", " ").strip()
        return pointer_type(base, depths, is_array)
    return map_scalar(t)


def parse_aux_info(path: Path):
    funcs = {}
    skipped = 0
    for line in path.read_text(errors="replace").splitlines():
        m = re.match(r"/\* .*:NC \*/ extern (.*);\s*$", line)
        if not m:
            continue
        decl = clean_decl(m.group(1))
        if not decl:
            continue
        # Find the first opening parenthesis that belongs to the function.
        p = decl.find("(")
        if p < 0:
            continue
        before = decl[:p].strip()
        # Skip function-pointer return declarations such as void (*signal(...))(...)
        if not re.search(r"[A-Za-z_]\w*$", before):
            skipped += 1
            continue
        nm = re.search(r"([A-Za-z_]\w*)$", before)
        if not nm:
            skipped += 1
            continue
        name = nm.group(1)
        ret = before[:nm.start()].strip()
        if not ret or name in INTERNAL_NAMES:
            skipped += 1
            continue
        # Find matching close paren for the parameter list.
        depth = 0
        end = None
        for i in range(p, len(decl)):
            if decl[i] == "(":
                depth += 1
            elif decl[i] == ")":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        if end is None:
            skipped += 1
            continue
        after = decl[end + 1:].strip()
        if after and not after.startswith("__"):
            # Function returning a function pointer (handled only if simple).
            skipped += 1
            continue
        raw_params = decl[p + 1:end].strip()
        params = [] if raw_params in ("", "void") else split_top_level(raw_params)
        funcs[name] = (ret, params, line)
    return funcs, skipped


def build_prototype(name: str, ret_raw: str, raw_params: list[str]) -> str | None:
    ret = convert_type(ret_raw, is_return=True)
    if ret is None or ret in ("...", "string"):
        # Returning a struct/union by value or an unsupported type: skip.
        if ret is None:
            return None
        if ret == "string":
            # char * return is represented as string with the pointer already consumed.
            pass
    variadic = False
    params = []
    for p in raw_params:
        if p.strip() == "...":
            variadic = True
            continue
        mapped = convert_type(p)
        if mapped is None or mapped == "...":
            return None
        params.append(mapped)

    if variadic:
        # ltrace handles printf/scanf-style format strings with the special
        # "format" lens, which consumes the variadic arguments described by
        # the format string.  For other variadic calls, retain only the fixed
        # parameters; ltrace does not understand C varargs otherwise.
        if name in FORMAT_FUNCS:
            for i in range(len(params) - 1, -1, -1):
                if params[i] == "string":
                    params[i] = "format"
                    break
        # Drop trailing/embedded "..." (already omitted).
    if name in ("execl", "execlp", "execle"):
        params = ["string"] * 2 if len(params) >= 2 else params
    return f"{ret} {name}({', '.join(params)});"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cc", help="QNX cross compiler (default: $CC or aarch64-unknown-nto-qnx8.0.0-gcc)")
    ap.add_argument("--output", required=True, help="output ltrace.conf")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    cc = args.cc or os.environ.get("CC") or "aarch64-unknown-nto-qnx8.0.0-gcc"
    with tempfile.TemporaryDirectory(prefix="qnx-ltrace-conf-") as td:
        tdir = Path(td)
        hdr = tdir / "headers.c"
        aux = tdir / "aux.txt"
        hdr.write_text("\n".join(f"#include <{h}>" for h in HEADERS) + "\n")
        cmd = [cc, "-w", "-aux-info", str(aux), "-c", str(hdr), "-o", os.devnull]
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if res.returncode != 0:
            sys.stderr.write(res.stdout)
            sys.stderr.write(res.stderr)
            return res.returncode
        funcs, skipped = parse_aux_info(aux)

    protos = {}
    failed = []
    for name, (ret, params, _line) in sorted(funcs.items()):
        p = build_prototype(name, ret, params)
        if p is None:
            failed.append(name)
        else:
            protos[name] = p

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w") as f:
        f.write("# QNX Neutrino libc / POSIX prototypes extracted from QNX SDP headers.\n")
        f.write("# Generated by etc/qnx/extract-libc-conf.py; install as /etc/ltrace.conf\n")
        f.write("# and as the ltrace pkgdatadir libc.so.conf.\n\n")
        for name in sorted(protos):
            f.write(protos[name] + "\n")
    print(f"wrote {out} ({len(protos)} prototypes, {skipped} non-function declarations skipped, {len(failed)} unsupported)")
    if args.verbose:
        print("unsupported:", " ".join(sorted(failed)), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
