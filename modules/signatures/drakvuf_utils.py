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

import ipaddress
import posixpath
import re

from lib.cuckoo.common.abstracts import Signature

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

SIGNALS = {1: "SIGHUP", 2: "SIGINT", 9: "SIGKILL", 15: "SIGTERM", 19: "SIGSTOP", 5: "SIGTRAP"}


def open_writes(flags):
    """An open with these flags can change the file."""
    flags = to_int(flags)
    if flags is None:
        return False
    return bool(flags & O_ACCMODE in (O_WRONLY, O_RDWR) or flags & (O_CREAT | O_TRUNC | O_APPEND))


def open_reads(flags):
    flags = to_int(flags)
    return flags is not None and flags & O_ACCMODE in (0, O_RDWR)


# --- paths ------------------------------------------------------------------

# The services that take a path, and the argument(s) it is in. A filetracer
# record of the same syscall adds `FileName`, the path resolved in the
# kernel -- wrong for /proc and /sys files written through an fd (it prints
# /2033/oom_score_adj for /proc/self/oom_score_adj), so the syscall's own
# argument comes first and FileName only fills in a relative one.
PATH_SERVICES = {
    "open": ("pathname",), "openat": ("pathname",), "openat2": ("pathname",),
    "creat": ("pathname",), "truncate": ("pathname",), "unlink": ("pathname",),
    "unlinkat": ("pathname",), "chmod": ("pathname",), "fchmodat": ("pathname",),
    "fchmodat2": ("pathname",), "chown": ("pathname",), "fchownat": ("pathname",),
    "lchown": ("pathname",), "mknod": ("pathname",), "mknodat": ("pathname",),
    "mkdir": ("pathname",), "mkdirat": ("pathname",), "rmdir": ("pathname",),
    "utime": ("filename",), "utimes": ("filename",), "futimesat": ("pathname",),
    "utimensat": ("pathname",), "access": ("pathname",), "faccessat": ("pathname",),
    "stat": ("pathname", "filename"), "lstat": ("pathname", "filename"),
    "newfstatat": ("pathname", "filename"), "statx": ("pathname",),
    "readlink": ("pathname", "path"), "readlinkat": ("pathname",),
    "chdir": ("path",), "chroot": ("path",), "setxattr": ("path",),
    "lsetxattr": ("path",), "getxattr": ("path",), "execve": ("filename", "pathname"),
}
RENAME_SERVICES = frozenset(("rename", "renameat", "renameat2"))
LINK_SERVICES = frozenset(("link", "linkat", "symlink", "symlinkat"))
OPEN_SERVICES = frozenset(("open", "openat", "openat2", "creat"))
UNLINK_SERVICES = frozenset(("unlink", "unlinkat", "rmdir"))
CHMOD_SERVICES = frozenset(("chmod", "fchmod", "fchmodat", "fchmodat2"))
UTIME_SERVICES = frozenset(("utime", "utimes", "futimesat", "utimensat"))
WRITE_SERVICES = frozenset(("write", "pwrite64", "writev", "pwritev", "pwritev2", "ftruncate",
                            "fallocate", "sendfile", "copy_file_range", "splice"))


def _clean(path):
    if not isinstance(path, str) or not path or path.startswith("0x"):
        return None    # a pointer DRAKVUF could not read
    return path


def path_of(call, cwd=None):
    """The path a path-taking call names, absolute when it can be made so."""
    service = name(call)
    keys = PATH_SERVICES.get(service, ("pathname", "filename", "path"))
    path = None
    for key in keys:
        path = _clean(arg(call, key))
        if path:
            break
    resolved = _clean(arg(call, "FileName"))
    if path is None:
        return resolved
    if path.startswith("/"):
        return posixpath.normpath(path)
    if resolved and resolved.startswith("/"):
        return resolved
    if cwd:
        return posixpath.normpath(posixpath.join(cwd, path))
    return path


def written_paths(call, cwd=None):
    """The paths a path-taking call creates or changes, [(path, how)]."""
    service = name(call)
    if not ok(call):
        return []
    out = []
    if service in OPEN_SERVICES:
        if service == "creat" or open_writes(arg(call, "flags")):
            out.append((path_of(call, cwd), "open-write"))
    elif service in RENAME_SERVICES:
        out.append((_abs(_clean(arg(call, "newpath")), cwd), "rename-to"))
    elif service in LINK_SERVICES:
        out.append((_abs(_clean(arg(call, "newpath", "linkpath")), cwd), "link"))
    elif service in ("truncate", "mknod", "mknodat", "mkdir", "mkdirat"):
        out.append((path_of(call, cwd), service))
    elif service in WRITE_SERVICES:
        # filetracer's resolved path of the fd (a /proc or /sys path is
        # wrong, see PATH_SERVICES; FdTable is right for those).
        filename = _clean(arg(call, "FileName"))
        if filename:
            out.append((filename, "write"))
    return [(p, how) for p, how in out if p]


def _abs(path, cwd):
    if path and not path.startswith("/") and cwd:
        return posixpath.normpath(posixpath.join(cwd, path))
    return path


def any_match(patterns, text):
    """The first pattern of a compiled list that matches `text`."""
    if not text:
        return None
    for pattern in patterns:
        if pattern.search(text):
            return pattern
    return None


def compile_all(patterns, flags=0):
    return [re.compile(p, flags) for p in patterns]


HOME = r"(?:/root|/home/[^/]+)"

# --- processes ----------------------------------------------------------------

SHELLS = frozenset(("sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "csh", "tcsh", "fish", "busybox", "toybox"))
INTERPRETERS = SHELLS | frozenset(("python", "python2", "python3", "perl", "ruby", "php", "lua", "node", "nodejs", "tclsh", "awk", "gawk", "mawk"))
PACKAGE_MANAGERS = frozenset(("dpkg", "apt", "apt-get", "aptitude", "rpm", "yum", "dnf", "zypper",
                              "pacman", "apk", "snapd", "unattended-upgr", "packagekitd", "flatpak"))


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
    return {
        "cmdline": values.get("CommandLine") or "",
        "image": values.get("ImagePathName") or values.get("FileName") or "",
        "filename": values.get("FileName") or "",
        "interp": values.get("interp") or "",
        "env": values.get("Environment") or "",
        "euid": to_int(values.get("euid")),
        "oeuid": to_int(values.get("oeuid")),
        "ouid": to_int(values.get("ouid")),
    }


def env_value(env, key):
    """A variable of procmon's `Environment` (`K=V,K=V`, the variables in
    sandboxd/data/procmon-envs.txt)."""
    if not env:
        return None
    match = re.search(r"(?:^|,)" + re.escape(key) + r"=([^,]*)", env)
    return match.group(1) if match else None


def processes(results):
    return results.get("behavior", {}).get("processes") or []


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


# --- network ------------------------------------------------------------------


def ip_kind(text):
    """"loopback", "private", "linklocal", "multicast", "public" or None."""
    try:
        ip = ipaddress.ip_address(str(text))
    except ValueError:
        return None
    if ip.is_loopback or ip.is_unspecified:
        return "loopback"
    if ip.is_link_local:
        return "linklocal"
    if ip.is_multicast:
        return "multicast"
    if ip.is_private or ip.is_reserved:
        return "private"
    return "public"


def endpoint(call):
    """unixsocketmon's endpoint of a call: (protocol, remote ip, remote port,
    local ip, local port), or None for another plugin's call."""
    if plugin(call) != "unixsocketmon" or "remoteip" not in call and "localip" not in call:
        return None
    return (str(call.get("protocol") or "").upper(), call.get("remoteip"), to_int(call.get("remoteport")),
            call.get("localip"), to_int(call.get("localport")))


def payload(call):
    """The bytes of a unixsocketmon send/receive (`value`, hex)."""
    value = call.get("value")
    if not isinstance(value, str) or not value:
        return b""
    try:
        return bytes.fromhex(value)
    except ValueError:
        return b""


def dns_query_name(data, tcp=False):
    """The name a DNS query asks for, from its wire bytes; None if not one."""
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
        label = data[i + 1:i + 1 + length]
        if not all(32 < c < 127 for c in label):
            return None
        labels.append(label.decode("ascii"))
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
    inherits its parent's table at kernel_clone, its cwd too.

    unixsocketmon names a connect/bind/listen's endpoint but not its fd;
    the syscall plugin's record of the same call names the fd. trace_split
    writes a syscall at its return, so unixsocketmon's record comes first
    (the other way round in a trace without sysret): whichever of the two
    comes second on the thread is joined to the first."""

    APIS = frozenset(("open", "openat", "openat2", "creat", "memfd_create", "socket", "socketpair",
                      "connect", "bind", "listen", "accept", "accept4", "dup", "dup2", "dup3",
                      "close", "chdir", "kernel_clone", "pipe", "pipe2"))
    _ENDPOINT_KEYS = ("protocol", "remoteip", "remoteport", "localip", "localport", "remotepath",
                      "localpath", "sockettype")

    def __init__(self):
        self.fds = {}           # pid -> {fd: dict}
        self.cwd = {}           # pid -> path
        self.pending_ep = {}    # (pid, tid) -> (service, endpoint fields) from unixsocketmon
        self.pending_fd = {}    # (pid, tid) -> (service, fd) from the syscall plugin

    @staticmethod
    def _join(entry, service, fields):
        entry.update(fields)
        if service == "listen":
            entry["listening"] = True
        elif service == "connect":
            entry["connected"] = True

    def table(self, pid):
        return self.fds.setdefault(pid, {})

    def get(self, pid, fd):
        fd = to_int(fd)
        if fd is None:
            return None
        return self.fds.get(pid, {}).get(signed(fd, 32))

    def feed(self, call, pid):
        service = name(call)
        if service not in self.APIS:
            return
        key = (pid, call.get("thread_id"))
        result = ret(call)
        table = self.table(pid)
        if plugin(call) == "unixsocketmon":
            fields = {k: call.get(k) for k in self._ENDPOINT_KEYS if call.get(k) not in (None, "")}
            pending = self.pending_fd.pop(key, None)
            if pending is not None and pending[0] == service:
                self._join(table.setdefault(pending[1], {"kind": "socket"}), service, fields)
            elif service in ("connect", "bind", "listen"):
                self.pending_ep[key] = (service, fields)
            return
        if service == "kernel_clone":
            child = to_int(arg(call, "ProcessId", "NewPid"))
            if child is not None and child != pid:
                self.fds[child] = {fd: dict(entry) for fd, entry in table.items()}
                if pid in self.cwd:
                    self.cwd[child] = self.cwd[pid]
            return
        if service == "chdir":
            path = path_of(call, self.cwd.get(pid))
            if ok(call) and path:
                self.cwd[pid] = path
            return
        if service == "close":
            fd = s32(arg(call, "fd", "FileHandle"))
            if fd is not None:
                table.pop(fd, None)
            return
        if service in ("connect", "bind", "listen"):
            fd = s32(arg(call, "sockfd", "fd"))
            if fd is None:
                return
            entry = table.setdefault(fd, {"kind": "socket"})
            pending = self.pending_ep.pop(key, None)
            if pending is not None and pending[0] == service:
                self._join(entry, service, pending[1])
            else:
                self.pending_fd[key] = (service, fd)
            if service == "connect" and not ok(call):
                entry["connected"] = False
            return
        if result is None or result < 0:
            return
        if service in OPEN_SERVICES:
            flags = to_int(arg(call, "flags")) or 0
            if service == "creat":
                flags |= O_CREAT | O_WRONLY | O_TRUNC
            table[result] = {"kind": "file", "path": path_of(call, self.cwd.get(pid)), "flags": flags}
        elif service == "memfd_create":
            table[result] = {"kind": "memfd", "path": "memfd:" + str(arg(call, "name") or "")}
        elif service == "socket":
            table[result] = {"kind": "socket", "domain": u32(arg(call, "domain")),
                             "type": (u32(arg(call, "type")) or 0) & 0xF,
                             "proto": u32(arg(call, "protocol"))}
        elif service in ("accept", "accept4"):
            listener = self.get(pid, arg(call, "sockfd"))
            table[result] = {"kind": "socket", "accepted": True, "domain": (listener or {}).get("domain")}
        elif service in ("dup", "dup2", "dup3"):
            old = self.get(pid, arg(call, "oldfd", "fd"))
            if old is not None:
                table[result] = dict(old)


# --- signature bases ----------------------------------------------------------


class DrakvufSignature(Signature):
    """A signature over DRAKVUF's calls: its evidence collected once per
    distinct entry, and matched at the end if there is any."""

    name = None     # a base: never loaded (RunSignatures._should_load_signature)
    evented = True
    minimum = "1.3"
    authors = ["sandbox_project"]
    MAX_DATA = 50

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self._hits = set()

    def hit(self, entry, mark=True):
        """Record `entry` (a dict) once; mark the call it came from."""
        key = tuple(sorted((k, str(v)) for k, v in entry.items()))
        if key in self._hits:
            return False
        self._hits.add(key)
        if len(self._hits) <= self.MAX_DATA:
            self.data.append(entry)
            if mark and self.pid is not None:
                self.mark_call()
        return True

    def hits(self):
        return len(self._hits)

    def on_complete(self):
        return bool(self._hits)


class KernelSignature(DrakvufSignature):
    """Reads the kernel's side of the calls (Signature.kernel_calls)."""

    kernel_calls = True


def label(process):
    """`name (pid)` of a behaviour process."""
    return "{} ({})".format(process.get("process_name"), process.get("process_id"))


# --- file events --------------------------------------------------------------

PROBE_SERVICES = frozenset(("access", "faccessat", "faccessat2", "stat", "lstat", "newfstatat",
                            "statx", "readlink", "readlinkat"))
CHOWN_SERVICES = frozenset(("chown", "fchownat", "lchown"))
ATTR_SERVICES = frozenset(CHMOD_SERVICES | UTIME_SERVICES | CHOWN_SERVICES | {"setxattr", "lsetxattr"})
CREATE_SERVICES = frozenset(("mkdir", "mkdirat", "mknod", "mknodat"))

# The services each kind of file event comes from.
EVENT_SERVICES = {
    "write": OPEN_SERVICES | RENAME_SERVICES | LINK_SERVICES | CREATE_SERVICES | {"truncate"},
    "truncate": OPEN_SERVICES | {"truncate"},
    "read": OPEN_SERVICES,
    "delete": UNLINK_SERVICES | RENAME_SERVICES,
    "probe": OPEN_SERVICES | PROBE_SERVICES,
    "attr": ATTR_SERVICES,
}


def file_events(call, cwd=None):
    """What a path-taking call did to which file: [(path, kind, succeeded)],
    kind one of write (created or opened to change), truncate, read, delete
    (unlinked, or renamed away), probe (opened, stat'ed or checked in any
    way, whether it exists or not), attr (mode, owner, times)."""
    service = name(call)
    done = ok(call)
    if service in OPEN_SERVICES:
        path = path_of(call, cwd)
        if not path:
            return []
        if service == "creat":
            return [(path, "write", done), (path, "probe", done)]
        flags = to_int(arg(call, "flags")) or 0
        out = [(path, "probe", done)]
        if open_writes(flags):
            out.append((path, "write", done))
        if flags & O_TRUNC:
            out.append((path, "truncate", done))
        if open_reads(flags):
            out.append((path, "read", done))
        return out
    if service in RENAME_SERVICES:
        new, old = _abs(_clean(arg(call, "newpath")), cwd), _abs(_clean(arg(call, "oldpath")), cwd)
        return [(p, k, done) for p, k in ((new, "write"), (old, "delete")) if p]
    if service in LINK_SERVICES:
        new = _abs(_clean(arg(call, "newpath", "linkpath")), cwd)
        return [(new, "write", done)] if new else []
    path = path_of(call, cwd)
    if not path:
        return []
    if service in UNLINK_SERVICES:
        return [(path, "delete", done)]
    if service == "truncate":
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
    `min_hits`: distinct (file or command, operation) entries to match."""

    paths = ()
    commands = ()
    kinds = ("write",)
    require_success = True
    min_hits = 1
    exclude_processes = PACKAGE_MANAGERS
    _compiled = {}

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        cls = type(self)
        if cls not in PathSignature._compiled:
            PathSignature._compiled[cls] = (compile_all(cls.paths), compile_all(cls.commands, re.I))
        self.path_res, self.command_res = PathSignature._compiled[cls]
        services = {"chdir", "kernel_clone"}
        for kind in self.kinds:
            services |= EVENT_SERVICES[kind]
        if self.commands:
            services.add("do_execveat_common")
        self.filter_apinames = frozenset(services)
        self.fds = FdTable()

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        if process.get("process_name") in self.exclude_processes:
            return None
        info = exec_info(call)
        if info is not None:
            cmdline = info["cmdline"] or info["image"]
            if self.command_res and any_match(self.command_res, cmdline):
                self.hit({"command": cmdline, "process": label(process)})
            return None
        if not self.path_res:
            return None
        for path, kind, done in file_events(call, self.fds.cwd.get(pid)):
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
        for entry in self.data:
            what = entry.get("file") or entry.get("command")
            if what and what not in ignore:
                seen.setdefault(entry.get("process"), set()).add(what)
        return {proc: items for proc, items in seen.items() if len(items) >= count}


class CommandSignature(PathSignature):
    """Command lines of `commands` a process ran (procmon's exec records)."""

    kinds = ()
