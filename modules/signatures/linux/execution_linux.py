# Linux execution, from the kernel's side of DRAKVUF's trace: procmon's
# command lines, and the fd/socket state of the syscalls around an exec.

import posixpath
import re

from modules.signatures.drakvuf_utils import (
    AF_INET, AF_INET6, ENOEXEC, EXECVE_SERVICES, INTERPRETERS, SHELLS, CommandSignature, FdTable, FileLineage,
    KernelSignature, any_match, chmod_x_targets, compile_all, downloads, errno_of, exec_info,
    interpreter_name, ip_kind, label, name, path_of, resolve, script_of,
)

_ARCH_NAME = re.compile(r"(?:^|[./_-])(?:arm[4-7]?l?|armv\d\w*|mips(?:el|64)?|mpsl|m68k|ppc|powerpc|sh4|spc|sparc|"
                        r"i[3-6]86|x86(?:_64)?|amd64|aarch64|arc|riscv\d*)$", re.I)


# What a shell's signature says of a program that can be one for all its name tells
_UNNAMED = "not a shell by its name, and no program of the system's"


class SuspiciousShellCommand(CommandSignature):
    """One-liners of download-and-run, decode-and-run and reverse shells,
    in any shell or interpreter. procmon has the whole command line of
    `sh -c '...'`, which is how system() and popen() run them."""

    name = "linux_suspicious_shell_command"
    description = "Runs a shell or interpreter one-liner that downloads, decodes or connects back and executes"
    severity = 3
    categories = ["command", "execution"]
    ttps = ["T1059", "T1059.004", "T1059.006", "T1105", "T1140"]
    commands = (
        r"(?:curl|wget|fetch|lwp-download|busybox\s+wget)\s.*\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b",
        r"(?:curl|wget)\s.*\|\s*(?:python[23]?|perl|ruby|php|node)\b",
        r"(?:base64\s+(?:-d|--decode|-D)|xxd\s+-r|uudecode|rev\s*\|\s*base64)\s*.*\|\s*(?:ba|da|z)?sh\b",
        r"openssl\s+(?:enc\s+)?-d\b.*-base64.*\|\s*(?:ba|da|z)?sh\b",
        r"echo\s+[A-Za-z0-9+/=]{40,}\s*\|\s*base64\s+-d",
        r"/dev/(?:tcp|udp)/[^/\s]+/\d+",
        r"(?:nc|ncat|netcat|busybox\s+nc)\s+.*(?:(?<!\S)(?>\S*?-[ec])|-[ec](?=\s))\s*\S*(?:sh|bash)\b",
        r"mkfifo\s+\S+.*(?:nc|ncat|netcat|openssl)\b", r"mknod\s+\S+\s+p\b.*(?:nc|ncat|netcat)\b",
        r"socat\s+.*exec:.*(?:sh|bash)", r"socat\s+.*(?:tcp|udp|openssl)(?:4|6)?(?:-connect)?:.*(?:sh|bash|pty)",
        r"openssl\s+s_client\s+.*-connect.*\|\s*(?:ba)?sh", r"telnet\s+\S+\s+\d+\s*\|\s*(?:ba)?sh",
        r"python[23]?\s+-c\s+.*(?:socket|pty\.spawn|subprocess|os\.dup2|base64|exec\(|urllib|requests)",
        r"perl\s+-(?:e|MIO)\s*.*(?:socket|MIME::Base64|exec|IO::Socket)",
        r"php\s+-r\s+.*(?:fsockopen|exec|system|shell_exec|base64_decode|eval)",
        r"ruby\s+-(?:rsocket|e)\s*.*(?:TCPSocket|exec|spawn|syscall)",
        r"lua\s+-e\s+.*(?:socket|os\.execute)", r"node\s+-e\s+.*(?:child_process|net\.Socket|require\(['\"]net)",
        r"awk\s+.*(?:/inet/tcp/|system\()", r"(?:ba)?sh\s+-i\s*>&\s*/dev/tcp", r"\bexec\s+\d+<>/dev/tcp/",
        r"\beval\s+[\"']?\$\(\s*(?:echo|printf)\s+.*\|\s*base64",
    )


class PayloadDownload(CommandSignature):
    name = "linux_payload_download"
    description = "Downloads a file with a command-line tool"
    severity = 2
    categories = ["command", "network"]
    ttps = ["T1105"]
    commands = (r"\A(?>[\s\S]*?(?:^|[/\s])wget\s)\s*(?:\S+\s+)*(?:https?|ftp)://", r"\A(?>[\s\S]*?(?:^|[/\s])curl\s)\s*(?:\S+\s+)*(?:-[a-zA-Z]*[oO]\b|--output|--remote-name)",
                r"(?:^|[/\s])tftp\s+.*-g\b", r"(?:^|[/\s])tftp\s+-[a-z]*\s*-r\b", r"(?:^|[/\s])ftpget\s", r"(?:^|[/\s])busybox\s+(?:wget|tftp|ftpget)\s",
                r"(?:^|[/\s])(?:axel|aria2c|lwp-download|lynx\s+-source|links\s+-source)\s", r"(?:^|[/\s])scp\s+\S[^\s@]*+@\S[^\s:]*+:\S+\s",
                r"python[23]?\s+-c\s+.*(?:urlretrieve|urlopen|requests\.get)", r"(?:^|[/\s])certutil\s+-urlcache")


class MultiArchDownload(CommandSignature):
    """IoT botnet loaders fetch one build per CPU architecture and run each
    until one works (Mirai, Gafgyt, Mozi droppers). This one goes by the
    builds' names; linux_download_execute_loop by the loop, whatever the
    files are called."""

    name = "linux_multi_arch_download"
    description = "Downloads builds for several CPU architectures (IoT botnet loader)"
    severity = 3
    categories = ["bot", "network"]
    ttps = ["T1105"]
    commands = (r"(?:wget|curl|tftp|ftpget).*[./_-](?:arm[4-7]?|armv\dl|mips(?:el)?|mpsl|m68k|ppc|powerpc|sh4|spc|sparc|i[3-6]86|x86(?:_64)?|aarch64|arc)\b",
                r"for\s+\w+\s+in\s+.*(?:arm|mips|mpsl|x86|m68k|ppc|sh4).*(?:wget|curl|tftp)", r"\bbins\.sh\b")


class EchoHexDropper(CommandSignature):
    """Shells without a download tool get their bot written out by echo:
    `echo -ne '\\x7f\\x45\\x4c\\x46...' > .x`."""

    name = "linux_echo_hex_dropper"
    description = "Writes a binary out with echo or printf escape sequences (busybox-shell dropper)"
    severity = 3
    categories = ["bot", "command"]
    ttps = ["T1105", "T1027"]
    commands = (r"(?:echo\s+-[ne]+|printf)\s+['\"]?(?:\\x[0-9a-fA-F]{2}){8,}", r"\\x7f\\x45\\x4c\\x46")


class BusyboxProbe(CommandSignature):
    """`/bin/busybox ECCHI` and its kin: a made-up applet whose "applet not
    found" error tells a scanner it has a real busybox shell -- the
    hallmark of Mirai's loader on a device it logged into."""

    name = "linux_busybox_probe"
    description = "Runs busybox with an invented applet name (IoT bot shell probe)"
    severity = 3
    categories = ["bot"]
    ttps = ["T1059", "T1059.004"]
    commands = (r"(?:^|[/\s])busybox\s+[A-Z]{4,}\b",)


class DownloadExecuteLoop(KernelSignature):
    """Several files fetched from one directory of one server, each made
    executable: a loader trying one payload after another until one runs.
    Where linux_multi_arch_download knows the builds by their names (mips,
    arm7...), this is the loop itself, so random names match too; a loader
    with architecture names matches both, and `architecture_names` here
    says how many of its files the other signature is about."""

    name = "linux_download_execute_loop"
    description = "Downloads several payloads from one server in a loop and makes each executable"
    severity = 3
    categories = ["dropper", "bot"]
    ttps = ["T1105", "T1059", "T1059.004"]
    filter_apinames = {"do_execveat_common"}
    URLS = 3

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.urls = {}          # (host, port, directory) -> {url: tools}
        self.outputs = {}       # (host, port, directory) -> {output file: urls}
        self.chmods = 0

    def on_call(self, call, process):
        info = exec_info(call)
        if info is None:
            return None
        cwd = info["cwd"]
        for found in downloads(info["cmdline"]):
            key = (found["host"], found["port"], found["directory"])
            self.urls.setdefault(key, {}).setdefault(found["url"], set()).add(found["tool"])
            self.outputs.setdefault(key, {}).setdefault(resolve(found["output"], cwd), set()).add(found["url"])
        self.chmods += len(chmod_x_targets(info["cmdline"]))
        return None

    def on_complete(self):
        if self.chmods < self.URLS:
            return False
        for (host, port, directory), urls in sorted(self.urls.items(), key=lambda kv: -len(kv[1])):
            if len(urls) < self.URLS:
                continue
            shared = max(self.outputs[(host, port, directory)].items(), key=lambda kv: len(kv[1]))
            entry = {"server": host if port is None else "{}:{}".format(host, port), "directory": directory,
                     "urls": len(urls), "made_executable": self.chmods,
                     "urls_tried_with_two_tools": sum(1 for tools in urls.values() if len(tools) > 1),
                     "architecture_names": sum(1 for url in urls if _ARCH_NAME.search(posixpath.basename(url))),
                     "examples": sorted(urls)[:5]}
            if len(shared[1]) > 1:
                entry["urls_saved_as_one_file"] = len(shared[1])
                entry["file"] = shared[0]
            self.data.append(entry)
        return bool(self.data)


class ExecFormatErrorLoop(KernelSignature):
    """execve failing with ENOEXEC in several processes: files that are not
    programs for this machine -- another architecture's build, a truncated
    download, an error page saved as the payload -- run one after another.
    A shell then runs the file itself as a script (`sh ./x`), which is
    reported with it."""

    name = "linux_exec_format_error_loop"
    description = "Repeatedly tries to run files the kernel rejects as not executable (wrong-architecture or broken payloads)"
    severity = 2
    categories = ["dropper", "bot"]
    ttps = ["T1204", "T1204.002"]
    filter_apinames = set(EXECVE_SERVICES) | {"do_execveat_common"}
    PROCESSES = 2

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.failed = {}        # pid -> label
        self.files = set()
        self.fallbacks = {}     # command line -> times

    def on_call(self, call, process):
        pid = process.get("process_id")
        if name(call) in EXECVE_SERVICES:
            if errno_of(call) == ENOEXEC:
                self.failed[pid] = label(process)
                # the syscall plugin prints execve's filename from DRAKVUF's
                # fix of its argument table on; before, nothing
                path = path_of(call)
                if path:
                    self.files.add(path)
            return None
        info = exec_info(call)
        if info is not None and pid in self.failed and script_of(info):
            self.fallbacks[info["cmdline"]] = self.fallbacks.get(info["cmdline"], 0) + 1
        return None

    def on_complete(self):
        if len(self.failed) < self.PROCESSES:
            return False
        entry = {"exec_format_errors": len(self.failed),
                 "processes": [who for _, who in sorted(self.failed.items())[:10]]}
        if self.files:
            entry["files"] = sorted(self.files)[:10]
        if self.fallbacks:
            entry["shell_fallbacks"] = {cmd: n for cmd, n in sorted(self.fallbacks.items(), key=lambda kv: -kv[1])[:5]}
        self.data.append(entry)
        return True


class ChmodThenExec(KernelSignature):
    """A file the sample made executable and then ran. The file need not be
    its own: chmod +x of something it downloaded is the same step. Nor
    need it still have the name it was made executable under (`chmod +x a;
    mv a b; ./b`), or be run by its own name: a shell that gets ENOEXEC
    for `./b` runs `/bin/sh ./b`, and that exec is all procmon records."""

    name = "linux_chmod_then_exec"
    description = "Makes a file executable and runs it"
    severity = 2
    categories = ["execution", "dropper"]
    ttps = ["T1222", "T1222.002", "T1204", "T1204.002"]
    filter_apinames = set(FileLineage.APIS) | set(EXECVE_SERVICES)

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()
        self.files = FileLineage(self.fds)

    def _ran(self, path, how, command, process):
        by = (self.files.get(path) or {}).get("made_executable_by")
        if not by:
            return False
        self.tally({"executed": path, "how": how, "command": command, "made_executable_by": by.split(" (")[0]}, process)
        return True

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        if name(call) in EXECVE_SERVICES:
            # a failed exec: procmon has no record of it, the syscall has its
            # filename (once DRAKVUF prints it)
            path = path_of(call)
            if path and errno_of(call):
                self._ran(path, "exec failed", path, process)
            return None
        info = exec_info(call)
        if info is not None:
            cwd = info["cwd"]
            command = info["cmdline"] or info["image"]
            if not any(self._ran(resolve(path, cwd), "exec", command, process)
                       for path in dict.fromkeys((info["image"], info["filename"])) if path):
                script = script_of(info)
                if script:
                    self._ran(resolve(script, cwd), "shell", command, process)
        self.files.feed(call, process)
        return None


class _ShellOverSocket(KernelSignature):
    """A socket dup2'd onto stdin, stdout and stderr, then a shell or an
    interpreter run in that process: its input and output are the
    network. Connected (reverse shell) or accepted (bind shell). A copy of
    sh can have any name, so a file that is not the system's counts too,
    where the streams are one socket: two that a program opened itself land
    there when it had closed them. The system's sshd or telnetd that a
    server gives a connection is none."""

    name = None     # a base: never loaded (RunSignatures._should_load_signature)
    severity = 3
    categories = ["command", "network"]
    ttps = ["T1059", "T1059.004"]
    filter_apinames = FdTable.APIS | {"do_execveat_common"}
    accepted = False

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        programs = self.running(call, process)
        info = exec_info(call)
        if info is None:
            return None
        known = interpreter_name(info["image"]) in INTERPRETERS
        if not known and programs.name(pid) is not None:
            return None
        table = self.fds.table(pid)
        stdio = [table.get(fd) or {} for fd in (0, 1, 2)]
        # An Internet socket: a UNIX one on stdio is socket activation or a
        # local service's plumbing.
        sockets = [e for e in stdio if e.get("kind") == "socket"
                   and (e.get("domain") in (AF_INET, AF_INET6) or e.get("remoteip"))]
        if len(sockets) >= 2 and any(bool(e.get("accepted")) == self.accepted for e in sockets) \
                and (known or any(a is b for a, b in zip(sockets, sockets[1:]))):
            peer = next((e for e in sockets if e.get("remoteip") or e.get("remotepath")), sockets[0])
            self.hit({"shell": info["cmdline"] or info["image"], **({} if known else {"file": info["image"], "why": _UNNAMED}),
                      "peer": "{}:{}".format(peer.get("remoteip"), peer.get("remoteport")) if peer.get("remoteip")
                      else peer.get("remotepath"), "process": label(process)})
        return None


class ReverseShell(_ShellOverSocket):
    name = "linux_reverse_shell"
    description = "Runs a shell whose input and output are a connection it made (reverse shell)"


class BindShell(_ShellOverSocket):
    name = "linux_bind_shell"
    description = "Runs a shell whose input and output are a connection it accepted (bind shell)"
    accepted = True


class PtyShell(KernelSignature):
    """A pseudo-terminal opened (/dev/ptmx) and a shell run on it by a
    process that has a network connection: an interactive backdoor, or a
    caught shell upgraded with pty.spawn / script. Or a file that is not the
    system's, as in _ShellOverSocket."""

    name = "linux_pty_shell"
    description = "Spawns a shell on a pseudo-terminal, from a process with network connections (interactive backdoor)"
    severity = 2
    categories = ["command"]
    ttps = ["T1059", "T1059.004"]
    filter_apinames = FdTable.APIS | {"do_execveat_common"}
    _COMMANDS = compile_all((r"python[23]?\s+-c\s+.*pty\.spawn", r"(?<!\S)(?!-)\S*script\s+(?:-\S+\s+)*?-c\s+\S*?sh\b.*/dev/null",
                             r"script\s+-qc\s+\S*sh"))

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        programs = self.running(call, process)
        info = exec_info(call)
        if info is None:
            return None
        if any_match(self._COMMANDS, info["cmdline"]):
            self.hit({"command": info["cmdline"], "process": label(process)})
            return None
        known = interpreter_name(info["image"]) in SHELLS
        if not known and programs.name(pid) is not None:
            return None
        table = self.fds.table(pid)
        pty = any((e.get("path") or "").startswith(("/dev/ptmx", "/dev/pts/")) for e in table.values())
        net = any(e.get("kind") == "socket" and ip_kind(e.get("remoteip")) in ("public", "private") for e in table.values())
        if pty and net:
            self.hit({"shell": info["cmdline"] or info["image"], **({} if known else {"file": info["image"], "why": _UNNAMED}),
                      "process": label(process)})
        return None


class CompileAfterDelivery(CommandSignature):
    name = "linux_compile_after_delivery"
    description = "Compiles code in a temporary or hidden location"
    severity = 2
    categories = ["execution", "stealth"]
    ttps = ["T1027", "T1027.004"]
    commands = (r"(?:^|[/\s])(?:gcc|cc|clang|tcc|g\+\+|c\+\+|cc1|as|ld|go\s+build|rustc|make)\s+.*(?:/tmp/|/var/tmp/|/dev/shm/|/\.[^/\s]+/)",
                r"(?:^|[/\s])(?:gcc|cc|clang|tcc)\s+.*-(?:shared|fPIC)\b.*-o\s+\S+\.so\b")


class LdSoProxyExecution(KernelSignature):
    """`/lib64/ld-linux-x86-64.so.2 /path/program`: the dynamic loader
    runs a program from a noexec mount, and process lists show the loader."""

    name = "linux_ld_so_proxy_execution"
    description = "Runs a program through the dynamic loader directly (noexec bypass, proxy execution)"
    severity = 2
    categories = ["execution", "stealth"]
    ttps = ["T1218"]
    filter_apinames = {"do_execveat_common"}
    _LOADER = compile_all((r"/(?:ld-linux[^/]*\.so[^/]*|ld-musl-[^/]+\.so[^/]*|ld\.so)$",))

    def on_call(self, call, process):
        info = exec_info(call)
        if info and any_match(self._LOADER, info["image"]):
            words = info["cmdline"].split()
            program = next((w for w in words[1:] if not w.startswith("-")), None)
            if program and program not in ("--list", "--verify", "--help", "--version"):
                self.hit({"loader": info["image"], "program": program, "process": label(process)})
        return None


class LolbinProxyExecution(CommandSignature):
    """Shells reached through programs that can run commands (GTFOBins),
    to get past command filters or restricted shells."""

    name = "linux_lolbin_proxy_execution"
    description = "Runs a shell or command through a utility that can execute commands (GTFOBins)"
    severity = 2
    categories = ["execution", "stealth"]
    ttps = ["T1218", "T1059"]
    commands = (r"find\s+.*-exec\s+\S*(?:ba|da)?sh\b", r"awk\s+['\"]?BEGIN\s*\{\s*system\(", r"vim?\s+.*-c\s+['\"]?:?!\S*sh",
                r"(?:less|more|man)\s+.*(?<!\S)(?>\S*?!)\S*sh", r"env\s+(?:-\S+\s+)*/bin/(?:ba|da)?sh\b", r"sed\s+-n\s+['\"]1e\s",
                r"tar\s+.*--checkpoint-action=exec", r"zip\s+.*-TT?\s+['\"]?\S*sh", r"rsync\s+.*-e\s+['\"]?\S*sh\s+-c",
                r"ssh\s+.*-o\s*['\"]?(?:ProxyCommand|LocalCommand|PermitLocalCommand)=", r"git\s+.*-c\s+core\.(?:pager|sshCommand)=",
                r"xargs\s+(?:-\S+\s+)*\S*sh\s+-c", r"split\s+.*--filter=", r"tcpdump\s+.*-z\s+\S+", r"crash\s+-h\b",
                r"run-parts\s+.*--new-session.*--regex", r"gdb\s+.*-ex\s+['\"]?(?:!|shell\b|python\s+import\s+os)",
                r"nmap\s+.*--script[= ]\S*\.nse", r"expect\s+-c\s+.*spawn\s+\S*sh",
                r"(?:timeout\s+\S+|nice|ionice|stdbuf\s+\S+|setarch\s+\S+|flock\s+-u\s+/)\s+/bin/(?:ba|da)?sh\b")
