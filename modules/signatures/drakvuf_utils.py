# Helpers for signatures over DRAKVUF's data (sandbox_project's cape_plugin).
#
# Not a signature module: the loader imports modules/signatures/<group>/*.py
# only, and this file sits beside utils.py. A class defined here is not
# registered either -- the loader takes the classes a signature module
# defines itself -- so the bases below are safe to subclass.
#
# What a DRAKVUF call looks like (cape_plugin/behaviour.py):
#   * the kernel's side -- syscall, procmon, filetracer, unixsocketmon,
#     ptracemon, ebpfmon -- is keyed `syscall`, its arguments named as the
#     kernel prints them (pathname, flags, sockfd...), numbers in hex text.
#     A filetracer record of the same syscall is folded in (`FileName`).
#     Linux `status` is False for a -errno return.
#   * apimon/libmon calls are keyed `api`.
# A signature with `kernel_calls = True` gets the first kind only.

import bisect
import ipaddress
import posixpath
import re
from datetime import datetime, timezone

from lib.cuckoo.common.abstracts import Signature

from sandboxd.postprocessing.forkmap import ForkMap
from sandboxd.postprocessing.process_tree import cloned_pid as _cloned_pid

# --- values -----------------------------------------------------------------


def to_int(value):
    """An int from DRAKVUF's text: hex ("0x1ed"), decimal ("-100", "493"),
    or an int. None when it is none of those."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if not isinstance(value, str):
        return None
    text = value.strip()
    try:
        if text.lower().startswith(("0x", "-0x")):
            return int(text, 16)
        return int(text, 10)
    except ValueError:
        return None


def signed(value, bits=64):
    """`value` read as a two's complement integer of `bits`."""
    if value is None:
        return None
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def u32(value):
    value = to_int(value)
    return None if value is None else value & 0xFFFFFFFF


def s32(value):
    value = to_int(value)
    return None if value is None else signed(value, 32)


# --- calls ------------------------------------------------------------------


def name(call):
    return call.get("api") or call.get("syscall") or ""


def is_kernel(call):
    return "api" not in call


def args(call):
    """{name: value}; a later argument of the same name wins, as
    Signature.get_argument."""
    return {a.get("name"): a.get("value") for a in call.get("arguments") or ()}


def arg(call, *names):
    """The first of `names` the call has with a non-empty value."""
    values = args(call)
    for key in names:
        value = values.get(key)
        if value not in (None, ""):
            return value
    return None


def ret(call):
    """The return value, signed; None if the call never returned."""
    value = to_int(call.get("return"))
    return None if value is None else signed(value)


def ok(call):
    """The call succeeded, as far as the record says."""
    if call.get("status") is False:
        return False
    value = ret(call)
    return not (value is not None and -4095 <= value < 0)


def plugin(call):
    return call.get("plugin") or ""


def cloned_pid(call):
    """The number a kernel_clone returned, None where it made nobody: an
    error is printed as a number near 2^64. It is the number the CALLER's PID
    namespace has for the child, which a sample in one of its own chooses."""
    return _cloned_pid({"NewPid": to_int(arg(call, "ProcessId", "NewPid"))})


# --- Linux constants ----------------------------------------------------------

O_ACCMODE, O_WRONLY, O_RDWR = 0o3, 0o1, 0o2
O_CREAT, O_TRUNC, O_APPEND = 0o100, 0o1000, 0o2000
AT_FDCWD = -100

AF_UNIX, AF_INET, AF_INET6, AF_NETLINK, AF_PACKET = 1, 2, 10, 16, 17
SOCK_STREAM, SOCK_DGRAM, SOCK_RAW, SOCK_PACKET = 1, 2, 3, 10
IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_RAW = 1, 58, 255

SOL_SOCKET, SOL_IP, SOL_PACKET = 1, 0, 263
SO_ATTACH_FILTER, SO_ATTACH_BPF, SO_BINDTODEVICE = 26, 50, 25
IP_HDRINCL = 3
PACKET_ADD_MEMBERSHIP = 1

FS_IOC_SETFLAGS = (0x40086602, 0x40046602)   # 64-bit, 32-bit (chattr)
TIOCSTI = 0x5412
WDIOC = (0x80045704, 0x80045705, 0xC0045706, 0x80045706)   # SETOPTIONS, KEEPALIVE, SETTIMEOUT
BLK_WIPE = {0x1277: "BLKDISCARD", 0x127D: "BLKSECDISCARD", 0x127F: "BLKZEROOUT"}
SIOCSIFFLAGS, SIOCGIFHWADDR = 0x8914, 0x8927

LINUX_REBOOT_MAGIC1 = 0xFEE1DEAD
LINUX_REBOOT_CMD = {
    0x00000000: "CAD_OFF", 0x89ABCDEF: "CAD_ON", 0x01234567: "RESTART",
    0xCDEF0123: "HALT", 0x4321FEDC: "POWER_OFF", 0xA1B2C3D4: "RESTART2",
    0xD000FCE2: "SW_SUSPEND", 0x45584543: "KEXEC",
}

CLONE_NEWNS, CLONE_NEWCGROUP, CLONE_NEWUTS = 0x00020000, 0x02000000, 0x04000000
CLONE_NEWIPC, CLONE_NEWUSER, CLONE_NEWPID, CLONE_NEWNET = 0x08000000, 0x10000000, 0x20000000, 0x40000000
MS_REMOUNT, MS_BIND, MS_MOVE = 0x20, 0x1000, 0x2000
MS_PROPAGATION = 0x20000 | 0x40000 | 0x80000 | 0x100000     # UNBINDABLE, PRIVATE, SLAVE, SHARED
MS_MGC_VAL, MS_MGC_MSK = 0xC0ED0000, 0xFFFF0000             # what mount(8) once had to put in the upper half: no flags

SIGNALS = {1: "SIGHUP", 2: "SIGINT", 9: "SIGKILL", 15: "SIGTERM", 19: "SIGSTOP", 5: "SIGTRAP"}

ENOEXEC = 8

F_DUPFD = (0, 1030)     # and F_DUPFD_CLOEXEC

PROT_READ, PROT_WRITE, PROT_EXEC = 0x1, 0x2, 0x4
MAP_SHARED, MAP_PRIVATE, MAP_FIXED, MAP_ANONYMOUS, MAP_HUGETLB = 0x01, 0x02, 0x10, 0x20, 0x40000
MAP_DENYWRITE = 0x800       # the kernel ignores it, and ld.so alone still says it, of every library
_MASK_NAMES = {
    "PROT_NONE": 0, "PROT_READ": PROT_READ, "PROT_WRITE": PROT_WRITE, "PROT_EXEC": PROT_EXEC,
    "PROT_SEM": 0x8, "PROT_GROWSDOWN": 0x01000000, "PROT_GROWSUP": 0x02000000,
    "MAP_SHARED": MAP_SHARED, "MAP_PRIVATE": MAP_PRIVATE, "MAP_SHARED_VALIDATE": 0x03, "MAP_FIXED": MAP_FIXED,
    "MAP_ANONYMOUS": MAP_ANONYMOUS, "MAP_ANON": MAP_ANONYMOUS, "MAP_32BIT": 0x40, "MAP_GROWSDOWN": 0x100,
    "MAP_DENYWRITE": MAP_DENYWRITE, "MAP_EXECUTABLE": 0x1000, "MAP_LOCKED": 0x2000, "MAP_NORESERVE": 0x4000,
    "MAP_POPULATE": 0x8000, "MAP_NONBLOCK": 0x10000, "MAP_STACK": 0x20000, "MAP_HUGETLB": MAP_HUGETLB,
    "MAP_SYNC": 0x80000, "MAP_FIXED_NOREPLACE": 0x100000, "MAP_UNINITIALIZED": 0x4000000,
}
# Every bit mmap's flags can have; with MAP_HUGETLB the page size is in bits 26-31.
_MAP_KNOWN = 0x0F | 0x10 | 0x20 | 0x40 | 0x100 | 0x800 | 0x1000 | 0x2000 | 0x4000 | 0x8000 | 0x10000 | 0x20000 | \
    0x40000 | 0x80000 | 0x100000 | 0x4000000


def mask_bits(value):
    """The bits of a mask DRAKVUF printed by name ("PROT_READ | PROT_WRITE",
    as the syscall plugin does where its table types the argument) or as a
    number ("0x7": i386 mmap2, pkey_mprotect, a mask it has no names for).
    None when it is neither."""
    number = to_int(value)
    if number is not None:
        return number
    if not isinstance(value, str) or not value.strip():
        return None
    bits = 0
    for word in value.replace(",", "|").split("|"):
        word = word.strip()
        if not word:
            continue
        bit = _MASK_NAMES.get(word)
        if bit is None:
            bit = to_int(word)      # the remainder DRAKVUF had no name for
        if bit is None:
            return None
        bits |= bit
    return bits


def mmap_flags(call):
    """mmap/mmap2's flags, or None when the value cannot be flags. x64
    traces before DRAKVUF read r10 for a syscall's fourth argument have
    rcx there instead -- the address the syscall returns to -- which shows
    as bits no flag has, or as no MAP_SHARED/MAP_PRIVATE at all."""
    flags = mask_bits(arg(call, "flags"))
    if flags is None or not flags & 0x3:
        return None
    known = _MAP_KNOWN | (0xFC000000 if flags & MAP_HUGETLB else 0)
    if flags & 0xFFFFFFFF & ~known or flags >> 32:
        return None
    return flags


def mmap_anonymous(call):
    """An mmap of anonymous memory. Without usable flags (mmap_flags), by
    the fd: every libc passes -1 for an anonymous mapping, and a file
    mapping cannot have it."""
    flags = mmap_flags(call)
    if flags is not None:
        return bool(flags & MAP_ANONYMOUS)
    return s32(arg(call, "fd")) == -1


def errno_of(call):
    """The errno of a failed call (8 for -ENOEXEC), 0 for one that did not
    fail. A compat task's return may be printed in 32 bits."""
    value = to_int(call.get("return"))
    if value is None:
        return 0
    result = signed(value, 32) if 0 <= value < 1 << 32 and value >> 31 else signed(value)
    return -result if -4095 <= result < 0 else 0


def open_flags(call):
    """The O_* bits of an open, None when the trace does not have them:
    openat2 keeps them in a struct in the process's memory, and what a record
    calls its `flags` can be that struct's address. sandboxd's
    (postprocessing/linux_paths.py), whatever the call."""
    return call.get("open_flags")


def open_writes(flags):
    """An open with these flags can change the file. One whose flags are not
    known may have: a write nobody could rule out is not called a read."""
    if flags is None:
        return True
    return bool(flags & O_ACCMODE in (O_WRONLY, O_RDWR) or flags & (O_CREAT | O_TRUNC | O_APPEND))


def open_reads(flags):
    return flags is None or flags & O_ACCMODE in (0, O_RDWR)


# --- paths ------------------------------------------------------------------

# Which file a call names is not decided here. `filename`, and `newname` for the
# name a rename or a link gives, are sandboxd's (postprocessing/linux_paths.py):
# absolute when the trace says what the name is relative to, by a dirfd, a chdir
# or the kernel's own working directory; as passed when it does not, and then no
# pattern that starts at the root matches. The arguments stay as passed. The PWD
# of an exec is no source: it is text the sample chose.
RENAME_SERVICES = frozenset(("rename", "renameat", "renameat2"))
LINK_SERVICES = frozenset(("link", "linkat", "symlink", "symlinkat"))
OPEN_SERVICES = frozenset(("open", "openat", "openat2", "creat"))
UNLINK_SERVICES = frozenset(("unlink", "unlinkat", "rmdir"))
CHMOD_SERVICES = frozenset(("chmod", "fchmod", "fchmodat", "fchmodat2"))
UTIME_SERVICES = frozenset(("utime", "utimes", "futimesat", "utimensat", "utimensat_time64"))
TRUNCATE_SERVICES = frozenset(("truncate", "truncate64"))
# x64 has sendfile64 alone, i386 both.
SENDFILE_SERVICES = frozenset(("sendfile", "sendfile64"))
WRITE_SERVICES = frozenset(("write", "pwrite64", "writev", "pwritev", "pwritev2", "ftruncate", "ftruncate64",
                            "fallocate", "copy_file_range", "splice")) | SENDFILE_SERVICES
MMAP_SERVICES = frozenset(("mmap", "mmap2"))     # i386's old mmap takes one pointer: nothing to read
EXECVE_SERVICES = frozenset(("execve", "execveat"))
EXIT_SERVICES = frozenset(("exit", "exit_group", "do_exit"))


# What a session's programs keep in /run/user: GTK's every start opens this one to write
_SESSION_FILE = re.compile(r"^/run/user/[0-9]+/dconf/user$")


def made_up(path):
    """No file that anybody keeps: the kernel's own file systems. /dev/shm
    and /run/user/<uid> are in memory, and hold files like any other."""
    return path.startswith(("/proc/", "/sys/", "/dev/")) and not path.startswith("/dev/shm/") or _SESSION_FILE.match(path) is not None


def _clean(path):
    if not isinstance(path, str) or not path or path.startswith("0x"):
        return None    # a pointer DRAKVUF could not read
    return path


def path_of(call):
    """The file a path-taking call names; for a rename or a link the old one."""
    return _clean(call.get("filename"))


def new_path(call):
    """The name a rename or a link gives; None when the record has none."""
    return _clean(call.get("newname"))


def written_paths(call):
    """The paths a path-taking call creates or changes, [(path, how)]."""
    service = name(call)
    if not ok(call):
        return []
    out = []
    if service in OPEN_SERVICES:
        if open_writes(open_flags(call)):
            out.append((path_of(call), "open-write"))
    elif service in RENAME_SERVICES:
        out.append((new_path(call), "rename-to"))
    elif service in LINK_SERVICES:
        out.append((new_path(call), "link"))
    elif service in TRUNCATE_SERVICES or service in ("mknod", "mknodat", "mkdir", "mkdirat"):
        out.append((path_of(call), service))
    elif service in WRITE_SERVICES:
        # filetracer's path of the fd. In a trace from before 2026-11-13 it
        # has no mount (/2033/oom_score_adj for /proc/2033/oom_score_adj);
        # FdTable has the name the file was opened by.
        filename = _clean(arg(call, "FileName"))
        if filename:
            out.append((filename, "write"))
    return [(p, how) for p, how in out if p]


_REGEX_TOKEN = re.compile(r"\\.|\[\^?\]?(?:\\.|[^\]\\])*\]|\(\?(?:[:=!]|<[=!])|.", re.S)
_NEXT_LINE = re.compile(r"\s*[^\n]*")


def _line_end(text, at):
    end = text.find("\n", at)
    return len(text) if end < 0 else end


class InOrder:
    """`A.*B.*C`, looked for in a time that grows with the text.

    `re` tries every A with every B, and each blank of `A\\s+.*` again: one
    exec with 128 KB of `socat exec:socat exec:...` would have taken it
    hours, and the job its report. All that is asked is whether the parts
    follow each other in one line, and for that the first B after the first A
    is as good as any other: a line is gone through once for each part."""

    def __init__(self, pattern, parts, flags):
        self.pattern = pattern
        self.first, *self.rest = [re.compile(p, flags) for p in parts]

    def search(self, text):
        done = -1       # the end of the last line gone through
        for first in self.first.finditer(text):
            at = first.end()
            if at <= done:
                continue
            done = end = _line_end(text, at)
            for part in self.rest:
                # A part begins in the line; a blank in it may be the line's end (`curl x |\n sh`)
                found = part.search(text, at, _NEXT_LINE.match(text, end).end())
                if found is None or found.start() > end:
                    break
                at = found.end()
                if at > end:
                    end = _line_end(text, at)
            else:
                return first
        return None


def in_order(pattern, flags=0):
    """`pattern` compiled: as InOrder where it is parts with `.*` between
    them, and in no part but the last a group is repeated or holds a `.*`, so
    that the first place a part is found at is the one that ends first."""
    parts, depth, before = [[]], 0, ""
    tokens = _REGEX_TOKEN.findall(pattern)
    for i, token in enumerate(tokens):
        depth += token.startswith("(") - (token == ")")
        if token in ("|", "$") and not depth:
            return re.compile(pattern, flags)
        if token == "." and not depth and tokens[i + 1:i + 2] == ["*"] and tokens[i + 2:i + 3] not in (["?"], ["+"]):
            parts.append([])
        elif not (token == "*" and before == "." and not parts[-1] and len(parts) > 1):
            parts[-1].append(token)
        before = token
    for i, part in enumerate(parts[:-1]):
        if not part or any(t in ("*", "+", "{") and b in (")", ".") and after != "?"
                           for b, t, after in zip(part, part[1:], [*part[2:], ""])):
            return re.compile(pattern, flags)
        blank = part[-2:-1] == ["\\s"] and part[-1] in ("+", "*")
        if part[-1] in ("+", "*") and part[-2].startswith("\\"):
            # `.*` takes the rest of a repetition too
            part[-2:] = part[-2:-1] if part[-1] == "+" else []
        if blank and i == 0:
            part.append(r"(?:\s*\n)?+")     # the blanks reach into the next line: `python3 -c \nimport socket`
    if len(parts) == 1:
        return re.compile(pattern, flags)
    return InOrder(pattern, ["".join(p) for p in parts], flags)


def any_match(patterns, text):
    """The first pattern of a compiled list that matches `text`."""
    if not text:
        return None
    for pattern in patterns:
        if pattern.search(text):
            return pattern
    return None


def compile_all(patterns, flags=0):
    return [in_order(p, flags) for p in patterns]


HOME = r"(?:/root|/home/[^/]+)"

# --- processes ----------------------------------------------------------------

SHELLS = frozenset(("sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "csh", "tcsh", "fish", "busybox", "toybox"))
INTERPRETERS = SHELLS | frozenset(("python", "python2", "python3", "perl", "ruby", "php", "lua", "node", "nodejs", "tclsh", "awk", "gawk", "mawk"))
PACKAGE_MANAGERS = frozenset(("dpkg", "apt", "apt-get", "aptitude", "aptitude-curses", "rpm", "yum", "dnf", "zypper",
                              "pacman", "apk", "snapd", "unattended-upgrade", "unattended-upgrades", "packagekitd",
                              "flatpak"))
# procps, psmisc and their kin: they read every process's /proc entries to
# do what they are for.
PROCESS_TOOLS = frozenset(("ps", "top", "htop", "atop", "btop", "pgrep", "pkill", "pidwait", "killall", "killall5",
                           "pidof", "pstree", "pmap", "pwdx", "w", "uptime", "skill", "snice", "fuser", "lsof",
                           "ss", "netstat", "start-stop-daemon", "systemctl", "loginctl", "busctl"))


def base(path):
    """The program name of a path or a command line's first word."""
    if not path:
        return ""
    return posixpath.basename(str(path).split(" ", 1)[0].rstrip("/"))


def interpreter_name(image):
    """`python3.11` -> `python3`, `bash` -> `bash`."""
    program = base(image).lower()
    return re.sub(r"^(python[23]?|perl|ruby|php|lua|node)[0-9.]*$", r"\1", program)


def exec_info(call):
    """procmon's record of an exec (do_execveat_common), or None."""
    if name(call) != "do_execveat_common":
        return None
    values = args(call)
    command = values.get("CommandLine") or ""
    return {
        # procmon's word for a command line it could not read, and no program's name
        "cmdline": "" if command == "(null)" else command,
        "image": values.get("ImagePathName") or values.get("FileName") or "",
        "filename": values.get("FileName") or "",
        "interp": values.get("interp") or "",
        "env": call.get("environment") or [],
        "euid": to_int(values.get("euid")),
        "oeuid": to_int(values.get("oeuid")),
        "ouid": to_int(values.get("ouid")),
        # where the command line's relative names start (linux_paths); None
        # when the trace does not say
        "cwd": call.get("cwd"),
    }


def resolve(path, cwd=None):
    """`path` against `cwd`, normalized; as given when it is relative and
    there is no cwd."""
    if not path:
        return path
    if path.startswith("/"):
        return "/" + posixpath.normpath(path).lstrip("/")       # normpath leaves two at the start
    return posixpath.normpath(posixpath.join(cwd, path)) if cwd else path


def command_words(cmdline):
    """(program name, its options, its other words) of a command line.
    procmon joins argv with spaces, so a word is not always an argument."""
    words = cmdline.split()
    if not words:
        return "", [], []
    return (posixpath.basename(words[0]), [w for w in words[1:] if w.startswith("-")],
            [w for w in words[1:] if not w.startswith("-")])


def script_of(info):
    """The file a shell exec'd by `info` was told to run (`sh ./x`,
    `bash -x /tmp/y`), unresolved; None for `sh -c ...`, `sh -s` and a
    shell given no file. A file run through its #! line has the kernel
    start the shell with the file after it, the same way."""
    if base(info["image"]) not in SHELLS and base(info["interp"]) not in SHELLS:
        return None
    program, options, rest = command_words(info["cmdline"])
    if program in ("busybox", "toybox") and rest:
        program, rest = rest[0], rest[1:]       # busybox sh ./x
    if program not in SHELLS or program in ("busybox", "toybox") or not rest:
        return None
    if any(re.match(r"^-[a-zA-Z]*[cs]", o) for o in options):
        return None
    return rest[0]


def moved_files(info):
    """[(source, destination)] of an mv, cp, ln or install command line,
    unresolved: the names its files have afterwards."""
    program, options, rest = command_words(info["cmdline"])
    if program not in ("mv", "cp", "ln", "install") or len(rest) < 2:
        return []
    if len(rest) == 2 and not rest[1].endswith("/"):
        return [(rest[0], rest[1])]
    return [(source, posixpath.join(rest[-1], posixpath.basename(source.rstrip("/")))) for source in rest[:-1]]


_CHMOD_X = re.compile(r"(?:^|[\s;&|(/])(?:busybox\s+)?chmod\s+(?:-\S+\s+)*(?:[ugoa]*[+=][rwXst]*x[rwXst]*(?:,\S+)?|[0-7]{0,2}[1357][0-7]{0,2})"
                      r"\s+([^;&|]+)")


def chmod_x_targets(cmdline):
    """The files a command line's `chmod +x` / `chmod 755` name, across
    every chmod in it (a `sh -c` one-liner has several), unresolved."""
    out = []
    for match in _CHMOD_X.finditer(cmdline):
        out.extend(w for w in match.group(1).split() if not w.startswith("-"))
    return out


# --- downloads on a command line ----------------------------------------------

_DOWNLOADERS = frozenset(("wget", "curl", "tftp", "ftpget"))
_DOWNLOADER = re.compile(r"(?:^|[\s;&|(/])(?:busybox\s+)?(wget|curl|tftp|ftpget)\s")
_URL = re.compile(r"\b(https?|ftp|tftp)://(\[[0-9a-fA-F:.]+\]|[^/\s:;'\"]+)(?::(\d+))?(/[^\s;&|'\"]*)?")
_BARE_URL = re.compile(r"(?:^|\s)['\"]?((?:\d{1,3}\.){3}\d{1,3})(?::(\d+))?(/[^\s;&|'\"]*)")
_OUTPUT = {"wget": re.compile(r"(?:\s|^)(?:-[a-zA-Z]*O\s*|--output-document[=\s]+)([^\s;&|-][^\s;&|]*)"),
           "curl": re.compile(r"(?:\s|^)(?:-[a-zA-Z]*o\s*|--output[=\s]+)([^\s;&|-][^\s;&|]*)"),
           "tftp": re.compile(r"(?:\s|^)-l\s*([^\s;&|]+)")}
_TFTP_REMOTE = re.compile(r"(?:\s|^)(?:-r\s*|-c\s+get\s+)([^\s;&|]+)")
_HOST_WORD = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$|^(?=.*[a-zA-Z])[\w-]+(?:\.[\w-]+)+$")


def downloads(cmdline):
    """What a command line fetches with wget, curl, tftp or ftpget (busybox's
    applets too), every invocation in it: [{tool, url, host, port,
    directory, output}]. `url` is without its query, so the same file asked
    for twice is one; `port` is None when the URL names none; `output` is
    the file it is saved as (unresolved), the URL's last part by default.
    tftp and ftpget have no URL: one is made up of their host and file."""
    # The program exec'd is the tool: the line is its arguments, whatever
    # is in them (a User-Agent has `;`). Else it is a shell's or another
    # program's line with the tools somewhere in it, each one's text
    # running to the next.
    words = cmdline.split(None, 2)
    program = posixpath.basename(words[0]) if words else ""
    if program in ("busybox", "toybox") and len(words) > 2 and words[1] in _DOWNLOADERS:
        invocations = [(words[1], words[2])]
    elif program in _DOWNLOADERS:
        invocations = [(program, cmdline.split(None, 1)[1] if len(words) > 1 else "")]
    else:
        starts = list(_DOWNLOADER.finditer(cmdline))
        invocations = [(m.group(1), cmdline[m.end():nxt.start() if nxt else len(cmdline)])
                       for m, nxt in zip(starts, starts[1:] + [None])]
    out = []
    for tool, text in invocations:
        found = []
        for match in _URL.finditer(text):
            found.append((match.group(1), match.group(2), match.group(3), match.group(4) or "/"))
        if not found and tool in ("wget", "curl"):
            for match in _BARE_URL.finditer(text):
                found.append(("http", match.group(1), match.group(2), match.group(3)))
        if not found and tool in ("tftp", "ftpget"):
            # without the options' values (-r FILE -l FILE -u USER -p PASS -P PORT -b SIZE)
            words = re.sub(r"(?:^|\s)-[rlupPb]\s+\S+", " ", re.split(r"[;&|]", text, maxsplit=1)[0]).split()
            words = [w for w in words if not w.startswith("-")]
            host = next((w for w in words if _HOST_WORD.match(w)), None)
            remote = _TFTP_REMOTE.search(text)
            # ftpget HOST LOCAL REMOTE
            remote = remote.group(1) if remote else (words[-1] if tool == "ftpget" and len(words) >= 3 else None)
            if host and remote:
                found.append(("tftp" if tool == "tftp" else "ftp", host, None, "/" + remote.lstrip("/")))
        named = _OUTPUT.get(tool)
        named = named.search(" " + text) if named else None
        for scheme, host, port, path in found:
            path = re.split(r"[?#]", path, maxsplit=1)[0] or "/"
            host = host.strip("[]").lower()
            where = "[{}]".format(host) if ":" in host else host
            out.append({
                "tool": tool, "host": host, "port": to_int(port), "directory": posixpath.dirname(path) or "/",
                "url": "{}://{}{}{}".format(scheme, where, ":" + port if port else "", path),
                "output": named.group(1) if named else posixpath.basename(path) or "index.html",
            })
    return out


def env_values(env, key):
    """Every value the variable `key` has in an exec's environment
    (exec_info's `env`: `NAME=value` strings of the variables in
    sandboxd/data/procmon-envs.txt). A program can be given a name twice, and
    which one counts is up to who reads it, so a signature looks at all."""
    return [variable[len(key) + 1:] for variable in env if variable.startswith(key + "=")]


def processes(results):
    return results.get("behavior", {}).get("processes") or []


def call_time(call):
    """When a call was made, as the processes' `started_ts` and `exited_ts`
    are; None where it does not say. (To the millisecond, cut off.)"""
    try:
        return datetime.strptime(call["timestamp"], "%Y-%m-%d %H:%M:%S,%f").replace(tzinfo=timezone.utc).timestamp()
    except (KeyError, TypeError, ValueError):
        return None


def process_map(results):
    return {p.get("process_id"): p for p in processes(results)}


def descendants(results, pid):
    """The pids under `pid` in the sample's process tree."""
    children = {}
    for proc in processes(results):
        children.setdefault(proc.get("parent_id"), []).append(proc.get("process_id"))
    out, todo = set(), [pid]
    while todo:
        for child in children.get(todo.pop(), ()):
            if child not in out:
                out.add(child)
                todo.append(child)
    return out


# /proc/<pid>/mem, and a thread's under it: the same memory
_PROCESS_MEMORY = re.compile(r"/proc/([0-9]{1,10})/(?:task/[0-9]{1,10}/)?mem")
# A descriptor opened with O_PATH allows no read and no write, whatever else its flags say
O_PATH = 0o10000000


def memory_of(path):
    """The number of the process whose memory file `path` is; None for any
    other path."""
    found = _PROCESS_MEMORY.fullmatch(path) if isinstance(path, str) else None
    return int(found.group(1)) if found else None


# --- network ------------------------------------------------------------------


def ip_kind(text):
    """"loopback", "unspecified", "private", "linklocal", "multicast",
    "public" or None. 0.0.0.0 and :: are "unspecified": bound to, every
    address of the host, the reachable ones included; connected to, the
    host itself. ::ffff:8.8.8.8 is 8.8.8.8, by an IPv6 socket."""
    try:
        ip = ipaddress.ip_address(str(text))
    except ValueError:
        return None
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "linklocal"
    if ip.is_multicast:
        return "multicast"
    if ip.is_private or ip.is_reserved:
        return "private"
    return "public"


def _plain(address):
    """An address as the lists have it: an IPv4 one that an IPv6 socket was
    given (::ffff:8.8.8.8) without what that puts before it."""
    if not isinstance(address, str) or not address.lower().startswith("::ffff:"):
        return address
    try:
        return str(ipaddress.IPv6Address(address).ipv4_mapped or address)
    except ValueError:
        return address


def endpoint(call):
    """unixsocketmon's endpoint of a call: (protocol, remote ip, remote port,
    local ip, local port), or None for another plugin's call."""
    if plugin(call) != "unixsocketmon" or "remoteip" not in call and "localip" not in call:
        return None
    return (str(call.get("protocol") or "").upper(), _plain(call.get("remoteip")), to_int(call.get("remoteport")),
            _plain(call.get("localip")), to_int(call.get("localport")))


# Of one message no more is printed (--unixsocketmon-max-size-print, sandboxd/guests.py)
_PRINTED = 2048


def payload(call):
    """The bytes of a unixsocketmon send/receive. `value` has them as text
    where all of them are printable, and in hex otherwise, and does not say
    which. Hex is twice as long as what it is of, and a text no longer than
    that: `deadbeef` is a message of eight bytes or of four, by its `size`."""
    value = call.get("value")
    if not isinstance(value, str) or not value:
        return b""
    size = to_int(call.get("size"))
    try:
        if size is None or len(value) > min(size - (to_int(call.get("unread")) or 0), _PRINTED):
            return bytes.fromhex(value)
    except ValueError:
        pass
    return value.encode("utf-8", "replace")


def dns_query_name(data, tcp=False):
    """The name a DNS query asks for and its type, from its wire bytes; None
    if not one. A label may have any byte (RFC 2181, 11), and a tunnel's has:
    what is not printable is written \\ddd, as dig does."""
    if tcp:
        data = data[2:]
    if len(data) < 17:
        return None
    flags, qdcount = int.from_bytes(data[2:4], "big"), int.from_bytes(data[4:6], "big")
    if flags & 0x8000 or qdcount < 1:
        return None        # a response, or no question
    labels, i = [], 12
    while i < len(data):
        length = data[i]
        if length == 0:
            break
        if length > 63 or i + 1 + length > len(data):
            return None
        labels.append("".join(chr(c) if 32 < c < 127 else "\\{:03d}".format(c) for c in data[i + 1:i + 1 + length]))
        i += 1 + length
    else:
        return None
    qtype = int.from_bytes(data[i + 1:i + 3], "big") if i + 3 <= len(data) else None
    return (".".join(labels).lower(), qtype) if labels else None


_HTTP_REQUEST = re.compile(rb"\A(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|CONNECT) (\S+) HTTP/1\.[01]\r?\n")
_HTTP_HOST = re.compile(rb"\r?\nHost:[ \t]*([^\r\n:]+)", re.I)


def http_request(data):
    """(method, target, host) of an HTTP/1 request's bytes, or None."""
    match = _HTTP_REQUEST.match(data)
    if not match:
        return None
    host = _HTTP_HOST.search(data)
    return (match.group(1).decode(), match.group(2).decode("latin-1"),
            host.group(1).decode("latin-1").lower() if host else None)


def tls_sni(data):
    """The server name of a TLS ClientHello's bytes, or None."""
    try:
        if len(data) < 43 or data[0] != 0x16 or data[5] != 0x01:
            return None
        i = 43
        i += 1 + data[i]                                     # session id
        i += 2 + int.from_bytes(data[i:i + 2], "big")        # cipher suites
        i += 1 + data[i]                                     # compression
        end = i + 2 + int.from_bytes(data[i:i + 2], "big")
        i += 2
        while i + 4 <= min(end, len(data)):
            kind, size = int.from_bytes(data[i:i + 2], "big"), int.from_bytes(data[i + 2:i + 4], "big")
            if kind == 0:
                j = i + 4 + 2
                if data[j] == 0:
                    length = int.from_bytes(data[j + 1:j + 3], "big")
                    return data[j + 3:j + 3 + length].decode("ascii", "replace").lower()
            i += 4 + size
    except IndexError:
        return None
    return None


def contacted_names(call):
    """The domain names a unixsocketmon send carries: a DNS question, an
    HTTP Host, a TLS server name. [(name, how)]."""
    ep = endpoint(call)
    if ep is None or name(call) not in ("sock_sendmsg", "sendto", "sendmsg"):
        return []
    data = payload(call)
    if not data:
        return []
    out = []
    if ep[2] == 53 or ep[2] == 5353:
        query = dns_query_name(data, tcp=ep[0] == "TCP")
        if query:
            out.append((query[0], "dns"))
    request = http_request(data)
    if request and request[2]:
        out.append((request[2], "http"))
    sni = tls_sni(data)
    if sni:
        out.append((sni, "tls"))
    return out


def domain_in(host, domains):
    """`host` is one of `domains` or a name under one of them."""
    host = (host or "").lower().rstrip(".")
    for domain in domains:
        if host == domain or host.endswith("." + domain):
            return domain
    return None


# --- fd / socket tracking -----------------------------------------------------


class FdTable:
    """What each fd of each process is: a file (path, open flags), a memfd,
    a socket (domain, type, the endpoint connected to), a directory, a
    pipe end. Fed with every call the signature sees in order; a child
    inherits its parent's table at kernel_clone.

    unixsocketmon names a connect/bind/listen's endpoint but not its fd;
    the syscall plugin's record of the same call names the fd. trace_split
    writes a syscall at its return, so unixsocketmon's record comes first
    (the other way round in a trace without sysret): whichever of the two
    comes second on the thread is joined to the first.

    Some twenty signatures have one, and the engine makes them one table
    (`share`): each of them feeds it the call it is given, before it reads
    anything, and the first of them counts. An entry can be several
    processes' (ForkMap), so it is replaced and never changed."""

    APIS = frozenset(("open", "openat", "openat2", "creat", "memfd_create", "socket", "socketpair",
                      "connect", "bind", "listen", "accept", "accept4", "dup", "dup2", "dup3", "fcntl", "fcntl64",
                      "close", "kernel_clone", "pipe", "pipe2"))
    _ENDPOINT_KEYS = ("protocol", "remoteip", "remoteport", "localip", "localport", "remotepath",
                      "localpath", "sockettype")

    def __init__(self):
        self.programs = Programs()      # shared with the table
        self.last = None        # the call fed last
        self.closed = None      # what the fd was that it closed, None for one in no table
        self.fds = {}           # pid -> ForkMap {fd: dict}
        self.pending_ep = {}    # (pid, tid) -> (service, endpoint fields) from unixsocketmon
        self.pending_fd = {}    # (pid, tid) -> (service, fd) from the syscall plugin

    def share(self, other):
        """Be the same table as `other` from here on."""
        self.__dict__ = other.__dict__

    @staticmethod
    def _joined(service, fields):
        """What unixsocketmon's `fields` of a call say of its socket."""
        if service == "listen":
            return dict(fields, listening=True)
        return dict(fields, connected=True) if service == "connect" else fields

    def _socket(self, pid, fd, facts):
        table = self.table(pid)
        table[fd] = {**(table.get(fd) or {"kind": "socket"}), **facts}

    def table(self, pid):
        if pid not in self.fds:
            self.fds[pid] = ForkMap()
        return self.fds[pid]

    def get(self, pid, fd):
        fd = to_int(fd)
        if fd is None:
            return None
        table = self.fds.get(pid)
        return None if table is None else table.get(signed(fd, 32))

    def feed(self, call, pid):
        service = name(call)
        if service not in self.APIS or call is self.last:
            return
        self.last, self.closed = call, None
        key = (pid, call.get("thread_id"))
        result = ret(call)
        table = self.table(pid)
        if plugin(call) == "unixsocketmon":
            fields = {k: call.get(k) for k in self._ENDPOINT_KEYS if call.get(k) not in (None, "")}
            pending = self.pending_fd.pop(key, None)
            if pending is not None and pending[0] == service:
                self._socket(pid, pending[1], self._joined(service, fields))
            elif service in ("connect", "bind", "listen"):
                self.pending_ep[key] = (service, fields)
            return
        if service == "kernel_clone":
            child = cloned_pid(call)
            if child is not None and child != pid:
                self.fds[child] = table.fork()
            return
        if service == "close":
            fd = s32(arg(call, "fd", "FileHandle"))
            if fd is not None:
                self.closed = table.pop(fd, None)
            return
        if service in ("connect", "bind", "listen"):
            fd = s32(arg(call, "sockfd", "fd"))
            if fd is None:
                return
            facts = {}
            pending = self.pending_ep.pop(key, None)
            if pending is not None and pending[0] == service:
                facts = self._joined(service, pending[1])
            else:
                self.pending_fd[key] = (service, fd)
            if service == "connect" and not ok(call):
                facts = dict(facts, connected=False)
            self._socket(pid, fd, facts)
            return
        if result is None or result < 0:
            return
        if service in OPEN_SERVICES:
            table[result] = {"kind": "file", "path": path_of(call), "flags": open_flags(call)}
        elif service == "memfd_create":
            table[result] = {"kind": "memfd", "path": "memfd:" + str(arg(call, "name") or "")}
        elif service == "socket":
            table[result] = {"kind": "socket", "domain": u32(arg(call, "domain")),
                             "type": (u32(arg(call, "type")) or 0) & 0xF,
                             "proto": u32(arg(call, "protocol"))}
        elif service in ("accept", "accept4"):
            listener = self.get(pid, arg(call, "sockfd"))
            table[result] = {"kind": "socket", "accepted": True, "domain": (listener or {}).get("domain")}
        elif service in ("dup", "dup2", "dup3") or service in ("fcntl", "fcntl64") and u32(arg(call, "cmd")) in F_DUPFD:
            old = self.get(pid, arg(call, "oldfd", "fd"))
            if old is not None:
                table[result] = old


class FileLineage:
    """The files the sample's processes wrote or made executable, under the
    name each has now: a dropper's `wget -O a; chmod +x a; mv a b; ./b`
    runs what it downloaded, and neither the chmod nor the exec names the
    file the other does. Followed through rename and link syscalls and
    through mv, cp, ln and install command lines (an old trace's renameat2
    has no readable new name). A command line is what was asked for: whether
    the mv moved anything its rename says, and until then the file has both
    names. Fed with every call after the FdTable."""

    APIS = FdTable.APIS | OPEN_SERVICES | RENAME_SERVICES | LINK_SERVICES | CHMOD_SERVICES | {"do_execveat_common"}

    def __init__(self, fds):
        self.fds = fds
        self.files = {}     # path -> {"written_by": label, "made_executable_by": label}

    def _note(self, path, key, who):
        if path:
            self.files.setdefault(path, {}).setdefault(key, who)

    def _carry(self, old, new, move):
        entry = self.files.pop(old, None) if move else self.files.get(old)
        if entry and new:
            self.files[new] = dict(entry)

    def get(self, path):
        return self.files.get(path)

    def feed(self, call, process):
        pid = process.get("process_id")
        service = name(call)
        info = exec_info(call)
        if info is not None:
            cwd = info["cwd"]
            for target in chmod_x_targets(info["cmdline"]):
                self._note(resolve(target, cwd), "made_executable_by", label(process))
            for source, destination in moved_files(info):
                self._carry(resolve(source, cwd), resolve(destination, cwd), move=False)
            return
        if not ok(call):
            return
        if service in CHMOD_SERVICES:
            mode = to_int(arg(call, "mode"))
            if mode is not None and mode & 0o111:
                if service == "fchmod":
                    path = (self.fds.get(pid, arg(call, "fd")) or {}).get("path")
                else:
                    path = path_of(call)
                self._note(path, "made_executable_by", label(process))
        elif service in RENAME_SERVICES or service in LINK_SERVICES:
            old = path_of(call)
            if old and not service.startswith("symlink"):
                self._carry(old, new_path(call), move=service in RENAME_SERVICES)
        elif service in OPEN_SERVICES:
            for path, _ in written_paths(call):
                self._note(path, "written_by", label(process))


# --- the program a process runs -----------------------------------------------

# Where a system has its own programs, and its libraries
_SYSTEM_PROGRAMS = re.compile(r"^/(?:usr|bin|sbin|lib\w*|opt|snap|system|system_ext|apex|vendor|product)/")
_SYSTEM_LIBRARIES = re.compile(r"^/(?:usr/)?(?:local/)?lib(?:32|64|x32|exec)?/|^/(?:snap|system|apex|vendor)/")
_LOADER_VARIABLES = ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH")
# Where a system keeps files of its own, and no sample is put (sandboxd/guests.py, PATHS)
_SYSTEM_PLACES = re.compile(r"^/(?:usr|bin|sbin|lib\w*|opt|snap|etc|var(?!/tmp(?:/|$))|boot|system|system_ext|apex|vendor|product)(?:/|$)")
# The package managers that are Python programs, where Python looks for its modules, and what it takes for code
_PYTHON_MANAGERS = frozenset(("unattended-upgrade", "unattended-upgrades", "yum", "dnf"))
_PYTHON_VARIABLES = ("PYTHONPATH", "PYTHONHOME", "PYTHONUSERBASE")
_PYTHON_CODE = re.compile(r"\.(?:py|pyc|pth|zip|egg)$")
_PACKAGE_FILE = re.compile(r"\.(?:deb|rpm|apk|snap|flatpak(?:ref)?|pkg\.tar(?:\.\w+)?)$")
# What says where a package manager gets its packages, and whom it believes: files, and directories with all in them
_SOURCE_PLACES = (
    "/etc/apt", "/etc/dpkg", "/etc/yum", "/etc/yum.conf", "/etc/yum.repos.d", "/etc/dnf", "/etc/zypp", "/etc/pacman.conf",
    "/etc/pacman.d", "/etc/apk", "/etc/flatpak", "/usr/share/keyrings", "/var/cache/apt/archives", "/var/cache/dnf",
    "/var/cache/yum", "/var/cache/pacman", "/var/lib/apt/lists", "/etc/ld.so.preload", "/etc/ld.so.conf", "/etc/ld.so.conf.d")
_PACKAGE_SOURCES = re.compile("^(?:{})(?:/|$)".format("|".join(map(re.escape, _SOURCE_PLACES))))
# What makes dpkg and rpm take their words for files; `dpkg --configure foo` and `rpm -e foo` name packages
_TAKES_FILES = re.compile(r"^(?:--(?:install|unpack|record-avail|update-avail|merge-avail|upgrade|freshen|reinstall|import|recursive|build)"
                          r"|-[a-zA-Z]*[iUFARb][a-zA-Z]*)$")
_APT_CONFIGURATION = re.compile(r"\s(?:-c|--config-file)[=\s]*([^\s=]\S*)")
# Where every run writes, its locks and what it downloaded: after one with a package of the sample's the next is no other for that
_BOOKS = ("/var/cache/", "/var/lib/")
# Two names of one file that linux_paths leaves as they are: a system's /bin was a link to usr/bin before the trace, a mount
# point stays as it was given, and so does a write by /proc/1/root (its `keep_init_root`)
_MERGED = re.compile(r"^/(?=(?:s?bin|lib(?:32|64|x32)?)(?:/|$))")
_PROC_ROOT = re.compile(r"^/proc/(?:self|thread-self|[0-9]+)/root(?=/|$)")
_PTRACE_WRITES = frozenset(("PTRACE_POKETEXT", "PTRACE_POKEDATA", "PTRACE_POKEUSER", "PTRACE_SETREGS", "PTRACE_SETREGSET"))


def _one_name(path):
    """The name Programs has a file under."""
    return _MERGED.sub("/usr/", "/" + _PROC_ROOT.sub("", path).lstrip("/")) if path.startswith("/") else path


class ManagerRun:
    """One package manager at work, with the ones it starts: apt-get and its
    dpkg. `held` is what it wrote that a signature looks for, by signature."""

    def __init__(self, parent=None):
        self.parent = parent    # the run it was started beneath
        self.commands = []
        self.images = set()
        self.loaded = set()     # the libraries and modules its processes loaded
        self.words = set()
        self.given = set()      # those of them the sample itself names as a file
        self.held = {}          # signature -> {path: True}, in order


class Programs:
    """Which of the system's own programs each process runs now, by what the
    kernel says of its last exec -- not by `process_name`, which is the path
    the process gave its LAST execve, for everything it did in its life. A
    sample called dpkg, a link /home/user/apt to it, or a last
    `exec /usr/bin/dpkg` was a package manager to eighty signatures, and they
    said nothing of it (2026-12-24).

    `name(pid)`: that program's name, None for one that is not the system's: a
    file elsewhere, one the sample wrote or mounted over, one run with a library
    of the sample's, one the sample wrote into or has set the registers of.
    A package manager and a process tool are asked what they load, too: which
    variable or file led there is the sample's to choose, and procmon prints
    only those of procmon-envs.txt; the file the kernel maps is not.

    `manager(pid)`: the ManagerRun a process is part of while it runs a package
    manager, itself or as a fork of one; an exec of anything else ends it, so a
    package's own scripts are judged like any script. What the genuine program
    writes is the package's doing, and is the sample's where the sample gave it
    the package, the source or the configuration: `steered` says so at the end,
    when every process has been read, and `linux_package_manager_steered`
    reports it once. So is a package nobody is seen writing, where a system
    keeps none: it was unpacked with the sample, before the trace.

    One of these is in every FdTable and shared with it: fed with each call
    before it is asked, and the first of the signatures counts."""

    APIS = OPEN_SERVICES | RENAME_SERVICES | LINK_SERVICES | MMAP_SERVICES | FdTable.APIS | frozenset((
        "do_execveat_common", "mount", "move_mount", "ptrace", "__x64_sys_ptrace", "process_vm_writev"))

    def __init__(self):
        self.last = None
        self.state = {}         # pid -> (name, ManagerRun it is, ManagerRun it is or descends from, seqid)
        self.born = {}          # (number a clone returned, its caller's seqid) -> [what each child began with]
        self.runs = []
        self.writers = {}       # path -> {the writer's ManagerRun, None for the sample itself}
        self.trees = {}         # what a rename, a link or a mount put there whole -> the same: what is in it has no writer of its own
        self.taken = set()      # pids with code of the sample's in them: another process wrote it there, or it was loaded
        self.exec_by_manager = False    # of the exec fed last: a package manager starting one

    # -- what a signature asks ----------------------------------------------------

    def name(self, pid):
        return None if pid in self.taken else self.state.get(pid, (None,))[0]

    def manager(self, pid):
        return None if pid in self.taken else self.state.get(pid, (None, None))[1]

    def process_tool(self, pid):
        """It is one of PROCESS_TOOLS, or one of systemd's own."""
        program = self.name(pid)
        return bool(program) and (program in PROCESS_TOOLS or program.startswith("systemd"))

    # -- what it is fed -----------------------------------------------------------

    def feed(self, call, process):
        if call is self.last:
            return
        self.last = call
        service, pid, seqid = name(call), process.get("process_id"), process.get("seqid")
        state = self.state.get(pid)
        if state is None or state[3] != seqid:
            # Its first call. What it began with is what its parent was then,
            # if that one says so: a number alone can be a process's that has
            # nothing to do with the clone (cloned_pid)
            began = self.born.get((pid, process.get("parent_seqid")))
            state, taken = began.pop(0) if began else ((None, None, None), False)
            if taken:
                self.taken.add(pid)
        if pid in self.taken:
            state = (state[0], None, None)      # what it does and starts is the sample's
        self.state[pid] = state = (*state[:3], seqid)
        if service == "do_execveat_common":
            self._exec(call, pid, state)
        elif service == "kernel_clone":
            child = cloned_pid(call)
            if child is not None and child != pid:
                self.born.setdefault((child, seqid), []).append((state[:3], pid in self.taken))
        elif service in MMAP_SERVICES:
            # A library's code can be in its relocations, and nothing of its file mapped to run
            if (state[1] is not None or state[0] in PROCESS_TOOLS) and (
                    (mask_bits(arg(call, "prot")) or 0) & PROT_EXEC or (mmap_flags(call) or 0) & MAP_DENYWRITE):
                self._loads(pid, state[1], path_of(call) or _clean(arg(call, "FileName")))
        elif service in ("ptrace", "__x64_sys_ptrace", "process_vm_writev"):
            target = to_int(arg(call, "TargetPID", "pid"))
            if state[1] is None and target not in (None, pid) and (
                    service == "process_vm_writev" or str(arg(call, "Type", "request") or "") in _PTRACE_WRITES):
                self.taken.add(target)
        elif service in ("mount", "move_mount"):
            # move_mount goes to a descriptor alone too: `cwd` is that one's path then
            target = _clean(arg(call, "target", "to_path")) or ("." if service == "move_mount" else None)
            flags = to_int(arg(call, "mountflags")) or 0
            if flags & MS_MGC_MSK == MS_MGC_VAL:
                flags &= ~MS_MGC_MSK
            if target and ok(call) and not flags & MS_REMOUNT and (flags & MS_BIND or not flags & MS_PROPAGATION):
                point = _one_name(call.get("point") or resolve(target, call.get("cwd"))).rstrip("/")
                self.trees.setdefault(point, set()).add(state[2])
        else:
            if state[0] in _PYTHON_MANAGERS and state[1] is not None and service in OPEN_SERVICES and ok(call) \
                    and _PYTHON_CODE.search(path_of(call) or ""):
                self._loads(pid, state[1], path_of(call))
            for path, how in written_paths(call):
                path = _one_name(path)
                if state[2] is not None and path.startswith(_BOOKS):
                    continue
                self.writers.setdefault(path, set()).add(state[2])
                if how in ("rename-to", "link"):
                    self.trees.setdefault(path, set()).add(state[2])

    def _exec(self, call, pid, state):
        info = exec_info(call)
        _, now, under, seqid = state
        cwd = info["cwd"]
        for _, destination in moved_files(info):        # see FileLineage
            self.writers.setdefault(_one_name(resolve(destination, cwd)), set()).add(under)
        program = self._program(info, _clean(arg(call, "ImagePathName")))
        manager = program in PACKAGE_MANAGERS
        self.exec_by_manager = manager and now is not None
        if manager:
            run = now
            if run is None:
                run = ManagerRun(under)
                self.runs.append(run)
            if len(run.commands) < 8:
                run.commands.append(info["cmdline"][:300])
            run.images.update(_one_name(p) for p in (info["image"], info["filename"]) if p.startswith("/"))
            words, files = self._files_given(info, program, cwd)
            run.words |= words
            if now is None and under is None:       # not apt's own line for its dpkg, nor a package's script's
                run.given |= files
            self.state[pid] = (program, run, run, seqid)
        else:
            self.state[pid] = (program, None, under, seqid)

    def _loads(self, pid, run, path):
        """A process of the system's program loads code from `path`."""
        if path and (not _SYSTEM_PLACES.match(path) or self._samples(path)):
            self.taken.add(pid)
        elif path and run is not None:
            run.loaded.add(_one_name(path))

    def _program(self, info, image):
        """The name of the system's program an exec runs, None for another."""
        filename = info["filename"]
        if image is None or not _SYSTEM_PROGRAMS.match(image) or self._samples(image):
            return None
        for variable in _LOADER_VARIABLES:
            for part in re.split(r"[:;\s]+", ":".join(env_values(info["env"], variable))):
                # A library's bare name is looked for where the others are; a
                # directory's starts at the working directory. An empty one
                # (`/usr/local/lib:`) is that directory as well, and mostly by
                # accident: whether anything is loaded from there, _loads says
                if "/" in part or part and variable == "LD_LIBRARY_PATH":
                    part = resolve(part, info["cwd"])
                    if not _SYSTEM_LIBRARIES.match(part + "/") or self._samples(part):
                        return None
        for variable in _PYTHON_VARIABLES if posixpath.basename(filename) in _PYTHON_MANAGERS else ():
            # (Printed when procmon-envs.txt has them; without them a module says it when it is opened)
            for part in filter(None, ":".join(env_values(info["env"], variable)).split(":")):
                if not _SYSTEM_PLACES.match(resolve(part, info["cwd"])):
                    return None
        if _SYSTEM_PROGRAMS.match(filename):
            # The name it was asked for by: /bin/ps is busybox's, vi is
            # vim.basic, and of dnf the kernel runs python. Only a whole path
            # says which file that is
            return None if self._samples(filename) else posixpath.basename(filename)
        if info["interp"] and info["interp"] != filename:
            return None     # a script from elsewhere, whatever reads it
        return interpreter_name(image)

    def _samples(self, path):
        """The sample is known, so far, to have written the file, or to have
        put it there with a directory above it: its writer came before in the
        process tree."""
        path = _one_name(path)
        return None in self.writers.get(path, ()) or any(None in self.trees[tree] for tree in self._above(path))

    def _above(self, path):
        """The trees the file is in, itself among them."""
        if not self.trees:
            return []
        parts = path.split("/")
        return [p for p in ("/".join(parts[:i]) for i in range(1, len(parts) + 1)) if p in self.trees]

    @staticmethod
    def _files_given(info, program, cwd):
        """The files and directories a package manager's command line and
        APT_CONFIG name, and which of them can be nothing else. A word is one
        when it reads as one, or `apt install nginx` beside a directory nginx
        would be an install of the sample's; dpkg and rpm take any word for
        one where they install (_TAKES_FILES). `nginx/stable` may be a file
        and is a package of that release."""
        _, options, words = command_words(info["cmdline"])
        words = words + [o for o in options if "=" in o]
        # These are files by where they are, whatever they are called
        configurations = env_values(info["env"], "APT_CONFIG")
        if program.startswith("apt"):
            configurations = configurations + _APT_CONFIGURATION.findall(info["cmdline"])
        words += [c if c.startswith("/") else "./" + c for c in configurations if c]
        out, files = set(), set()
        any_word = program in ("dpkg", "rpm") and any(_TAKES_FILES.match(o) for o in options)
        for word in words:
            word = word.rsplit("=", 1)[-1]
            file = word.startswith(("/", "./", "../")) or _PACKAGE_FILE.search(word) or any_word and not word.isdigit()
            if word and (file or "/" in word or any_word):
                path = word if "://" in word else _one_name(resolve(word, cwd))
                out.add(path)
                if file:
                    files.add(path)
        nothing = {"/", ".", "/dev/null"}
        return out - nothing, files - nothing

    # -- at the end ----------------------------------------------------------------

    def steered(self):
        """{ManagerRun: why its work is the sample's}. A run's own packages may
        change its sources and its programs (a vendor's postinst does), and
        that makes the NEXT run the sample's only if this one was."""
        paths = sorted(self.writers.keys() | self.trees.keys())
        # A tree above a source brings another in its place
        sources = [p for p in paths if _PACKAGE_SOURCES.match(p)
                   or p in self.trees and any(source.startswith(p + "/") for source in _SOURCE_PLACES)]
        why = {}

        def put(path, run):
            """How what is at the very `path` is the sample's: it put it there,
            or a run did that is its own, and then why that one is."""
            writers, tree = self.writers.get(path, ()), self.trees.get(path, ())
            if None in writers:
                return "it wrote " + path
            if None in tree:
                return "it mounted something on " + (path or "/")
            its = [w for w in {*writers, *tree} if w is not run and w in why]
            return why[min(its, key=self.runs.index)] if its else None

        def put_file(path, run):
            return put(path, run) or next(filter(None, (put(tree, run) for tree in self._above(path))), None)

        def reason(run):
            for image in sorted(run.images):
                how = put_file(image, run)
                if how:
                    return "it replaced the program " + image if self._samples(image) else how
            for path in sorted(run.loaded | run.words):
                how = put_file(path, run)
                if how:
                    return how
            for word in sorted(run.words):
                for path in paths[bisect.bisect_left(paths, word + "/"):]:
                    if not path.startswith(word + "/"):
                        break
                    how = put(path, run)
                    if how:
                        return how
            for path in sorted(run.given):
                if not _SYSTEM_PLACES.match(path) and path not in self.writers and not self._above(path):
                    return "it brought " + path
            for path in sources:
                how = put(path, run)
                if how:
                    return how
            return "it was started by one of those" if run.parent in why else None

        found = True
        while found:
            found = False
            for run in self.runs:
                if run not in why:
                    because = reason(run)
                    if because:
                        why[run] = because
                        found = True
        return why


# --- signature bases ----------------------------------------------------------


def with_rest(result, count):
    """A signature's result, with a last entry for the `count` it found and
    does not list: fifty decoys looked like all there was. (`left_out` is of
    what evidence.py cuts for its size, and that makes a report incomplete.)"""
    return dict(result, data=[*result["data"], {"not_listed": count}]) if count > 0 else result


class DrakvufSignature(Signature):
    """A signature over DRAKVUF's calls: its evidence collected once per
    distinct entry, and matched at the end if there is any.

    `data` is what the report lists, MAX_DATA of them and at the end how
    many more there are. What a signature decides at the end it decides on
    `entries()`, which is all: fifty harmless files written first hid the
    sshd replaced after them."""

    name = None     # a base: never loaded (RunSignatures._should_load_signature)
    evented = True
    minimum = "1.3"
    authors = ["sandbox_project"]
    MAX_DATA = 50

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self._hits = {}     # key -> True, in order
        self._tallies = {}

    def hit(self, entry, mark=True):
        """Record `entry` (a dict) once; mark the call it came from."""
        key = tuple(sorted((k, str(v)) for k, v in entry.items()))
        if key in self._hits:
            return False
        self._hits[key] = True
        if len(self._hits) <= self.MAX_DATA:
            self.data.append(entry)
            if mark and self.pid is not None:
                self.mark_call()
        return True

    def tally(self, entry, process, field="times"):
        """Record `entry` once however many processes do it, with the first
        of them and, in `field`, how many times it was seen: a loop's
        thirty identical command lines are one finding."""
        key = tuple(sorted((k, str(v)) for k, v in entry.items()))
        seen = self._tallies.get(key)
        if seen is not None:
            seen[field] += 1
            return False
        entry = dict(entry, process=label(process), **{field: 1})
        self._tallies[key] = entry
        self._hits[key] = True
        if len(self._hits) <= self.MAX_DATA:
            self.data.append(entry)
            if self.pid is not None:
                self.mark_call()
        return True

    def hits(self):
        return len(self._hits)

    def entries(self):
        """Every entry recorded, listed in `data` or not; values as text."""
        return [self._tallies.get(key) or dict(key) for key in self._hits]

    def on_complete(self):
        return bool(self._hits)

    def as_result(self):
        return with_rest(Signature.as_result(self), len(self._hits) - self.MAX_DATA)


class KernelSignature(DrakvufSignature):
    """Reads the kernel's side of the calls (Signature.kernel_calls)."""

    kernel_calls = True

    def running(self, call, process):
        """The Programs table, fed with `call` (after the FdTable)."""
        programs = self.fds.programs
        if programs.last is None:
            # Processes the sample made go on at an address of its own, or wrote the code of
            programs.taken.update(f.get("target_pid") for f in ((self.results or {}).get("trace_split") or {}).get("followed", ())
                                  if str(f.get("how")).startswith(("ptrace", "process_vm_writev", "/proc/")))
        programs.feed(call, process)
        return programs


def label(process):
    """`name (pid)` of a behaviour process."""
    return "{} ({})".format(process.get("process_name"), process.get("process_id"))


# ptrace requests by the number the syscalls plugin's record has (`request`)
PTRACE_REQUESTS = {"PTRACE_PEEKTEXT": 1, "PTRACE_PEEKDATA": 2, "PTRACE_POKETEXT": 4, "PTRACE_POKEDATA": 5,
                   "PTRACE_POKEUSER": 6, "PTRACE_SETREGS": 13, "PTRACE_SETREGSET": 0x4205}


class PtraceCalls:
    """The ptrace calls of some requests that were made, and not refused.

    ptracemon's record of a call names the request and the target, and is of
    the call being made: without an attach before it the kernel answers
    ESRCH, and EPERM to a process that may not trace the target. The
    syscalls plugin's record of the same call has what it returned and comes
    after it in the log, placed at its return. So the first waits for the
    second. A call the syscalls plugin has no record of counts as made, at
    the thread's next one or at the end (`rest`)."""

    def __init__(self, requests):
        self.requests = {request: PTRACE_REQUESTS[request] for request in requests}
        self._waiting = {}      # (pid, thread) -> (request, its number, target, process)

    def feed(self, call, process):
        """[(request, target, process, whether `call` is that call's own
        record)] of the calls `call` settles: the target is a process's
        number, or a thread's where ptracemon named no process."""
        thread = (process.get("process_id"), call.get("thread_id"))
        waiting = self._waiting.get(thread)
        if plugin(call) != "ptracemon":
            if waiting is None or to_int(arg(call, "request")) != waiting[1]:
                return []
            del self._waiting[thread]
            return [(waiting[0], waiting[2], waiting[3], True)] if ok(call) else []
        made = self.rest(thread)
        request = str(arg(call, "Type") or "")
        if request in self.requests:
            self._waiting[thread] = (request, self.requests[request], to_int(arg(call, "TargetPID", "TargetTID")), process)
        return made

    def rest(self, thread=None):
        """The calls still waiting, of `thread` or of all: as made."""
        threads = [thread] if thread is not None else list(self._waiting)
        return [(w[0], w[2], w[3], False) for w in (self._waiting.pop(t, None) for t in threads) if w is not None]


# --- file events --------------------------------------------------------------

PROBE_SERVICES = frozenset(("access", "faccessat", "faccessat2", "stat", "lstat", "newfstatat",
                            "stat64", "lstat64", "fstatat64", "oldstat", "oldlstat",
                            "statx", "readlink", "readlinkat"))
# fchown and fchown32 name an fd: an event only where filetracer resolved it.
CHOWN_SERVICES = frozenset(("chown", "fchownat", "lchown", "fchown", "chown32", "lchown32", "fchown32"))
ATTR_SERVICES = frozenset(CHMOD_SERVICES | UTIME_SERVICES | CHOWN_SERVICES | {"setxattr", "lsetxattr"})
CREATE_SERVICES = frozenset(("mkdir", "mkdirat", "mknod", "mknodat"))

# The services each kind of file event comes from.
EVENT_SERVICES = {
    "write": OPEN_SERVICES | RENAME_SERVICES | LINK_SERVICES | CREATE_SERVICES | TRUNCATE_SERVICES,
    "truncate": OPEN_SERVICES | TRUNCATE_SERVICES,
    "read": OPEN_SERVICES,
    "delete": UNLINK_SERVICES | RENAME_SERVICES,
    "probe": OPEN_SERVICES | PROBE_SERVICES,
    "attr": ATTR_SERVICES,
}


def file_events(call):
    """What a path-taking call did to which file: [(path, kind, succeeded)],
    kind one of write (created or opened to change), truncate, read, delete
    (unlinked, or renamed away), probe (opened, stat'ed or checked in any
    way, whether it exists or not), attr (mode, owner, times)."""
    service = name(call)
    done = ok(call)
    if service in OPEN_SERVICES:
        path = path_of(call)
        if not path:
            return []
        flags = open_flags(call)        # creat's too: O_CREAT | O_WRONLY | O_TRUNC
        out = [(path, "probe", done)]
        if open_writes(flags):
            out.append((path, "write", done))
        if (flags or 0) & O_TRUNC:
            out.append((path, "truncate", done))
        if open_reads(flags):
            out.append((path, "read", done))
        return out
    if service in RENAME_SERVICES:
        return [(p, k, done) for p, k in ((new_path(call), "write"), (path_of(call), "delete")) if p]
    if service in LINK_SERVICES:
        new = new_path(call)
        return [(new, "write", done)] if new else []
    path = path_of(call)
    if not path:
        return []
    if service in UNLINK_SERVICES:
        return [(path, "delete", done)]
    if service in TRUNCATE_SERVICES:
        return [(path, "write", done), (path, "truncate", done)]
    if service in CREATE_SERVICES:
        return [(path, "write", done)]
    if service in PROBE_SERVICES:
        return [(path, "probe", done)]
    if service in ATTR_SERVICES:
        return [(path, "attr", done)]
    return []


class PathSignature(KernelSignature):
    """Files of `paths` (regexes) that a process changed or looked at, as
    `kinds` says, and command lines of `commands` it ran.

    `require_success`: only what succeeded counts. A probe for a file that
    is not there is a check all the same, so discovery leaves it off.
    `min_hits`: distinct (file or command, operation) entries to match.

    Not what a package manager of the system's does (Programs.manager), which
    writes such files all day. A command line is the caller's: exempt is only
    a package manager starting the next one. `held_for_manager`: the files it
    wrote are kept for linux_package_manager_steered."""

    paths = ()
    commands = ()
    kinds = ("write",)
    require_success = True
    min_hits = 1
    held_for_manager = False
    _compiled = {}

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        cls = type(self)
        if cls not in PathSignature._compiled:
            PathSignature._compiled[cls] = (compile_all(cls.paths), compile_all(cls.commands, re.I))
        self.path_res, self.command_res = PathSignature._compiled[cls]
        services = {"kernel_clone", "do_execveat_common"}      # Programs
        for kind in self.kinds:
            services |= EVENT_SERVICES[kind]
        self.filter_apinames = frozenset(services)
        self.fds = FdTable()

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        programs = self.running(call, process)
        info = exec_info(call)
        if info is not None:
            cmdline = info["cmdline"] or info["image"]
            if self.command_res and not programs.exec_by_manager and any_match(self.command_res, cmdline):
                self.hit({"command": cmdline, "process": label(process)})
            return None
        if not self.path_res:
            return None
        manager = programs.manager(pid)
        if manager is not None:
            if self.held_for_manager:
                for path, kind, done in file_events(call):
                    if kind == "write" and done and any_match(self.path_res, path):
                        manager.held.setdefault(self.name, {})[path] = True
            return None
        for path, kind, done in file_events(call):
            if kind in self.kinds and (done or not self.require_success) and self.wanted(path, kind, call, process):
                self.hit({"file": path, "operation": kind, "process": label(process)})
        return None

    def wanted(self, path, kind, call, process):
        return any_match(self.path_res, path) is not None

    def on_complete(self):
        if self.min_hits <= 1:
            return bool(self.hits())
        return bool(self.over_threshold(self.min_hits))

    def over_threshold(self, count, ignore=()):
        """{process: distinct files and commands} of the processes with at
        least `count` of them: a survey is one process's."""
        seen = {}
        for entry in self.entries():
            what = entry.get("file") or entry.get("command")
            if what and what not in ignore:
                seen.setdefault(entry.get("process"), set()).add(what)
        return {proc: items for proc, items in seen.items() if len(items) >= count}


class CommandSignature(PathSignature):
    """Command lines of `commands` a process ran (procmon's exec records)."""

    kinds = ()
