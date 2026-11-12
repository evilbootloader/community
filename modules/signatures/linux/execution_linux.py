# Linux execution, from the kernel's side of DRAKVUF's trace: procmon's
# command lines, and the fd/socket state of the syscalls around an exec.

import posixpath

from modules.signatures.drakvuf_utils import (
    AF_INET, AF_INET6, CHMOD_SERVICES, INTERPRETERS, SHELLS, CommandSignature, FdTable, KernelSignature, any_match, arg, base,
    compile_all, exec_info, interpreter_name, ip_kind, label, name, ok, path_of, s32, to_int,
)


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
        r"(?:base64\s+(?:-d|--decode|-D)|xxd\s+-r|openssl\s+(?:enc\s+)?-d\b.*-base64|uudecode|rev\s*\|\s*base64)\s*.*\|\s*(?:ba|da|z)?sh\b",
        r"echo\s+[A-Za-z0-9+/=]{40,}\s*\|\s*base64\s+-d",
        r"/dev/(?:tcp|udp)/[^/\s]+/\d+",
        r"(?:nc|ncat|netcat|busybox\s+nc)\s+.*-(?:e|c)\s*\S*(?:sh|bash)\b",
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
    commands = (r"(?:^|[/\s])wget\s+(?:\S+\s+)*(?:https?|ftp)://", r"(?:^|[/\s])curl\s+(?:\S+\s+)*(?:-[a-zA-Z]*[oO]\b|--output|--remote-name)",
                r"(?:^|[/\s])tftp\s+.*-g\b", r"(?:^|[/\s])tftp\s+-[a-z]*\s*-r\b", r"(?:^|[/\s])ftpget\s", r"(?:^|[/\s])busybox\s+(?:wget|tftp|ftpget)\s",
                r"(?:^|[/\s])(?:axel|aria2c|lwp-download|lynx\s+-source|links\s+-source)\s", r"(?:^|[/\s])scp\s+\S+@\S+:\S+\s",
                r"python[23]?\s+-c\s+.*(?:urlretrieve|urlopen|requests\.get)", r"(?:^|[/\s])certutil\s+-urlcache")


class MultiArchDownload(CommandSignature):
    """IoT botnet loaders fetch one build per CPU architecture and run each
    until one works (Mirai, Gafgyt, Mozi droppers)."""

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


class ChmodThenExec(KernelSignature):
    """A file the sample made executable and then ran. The file need not be
    its own: chmod +x of something it downloaded is the same step."""

    name = "linux_chmod_then_exec"
    description = "Makes a file executable and runs it"
    severity = 2
    categories = ["execution", "dropper"]
    ttps = ["T1222", "T1222.002", "T1204", "T1204.002"]
    filter_apinames = set(CHMOD_SERVICES) | FdTable.APIS | {"do_execveat_common"}
    _COMMAND = compile_all((r"chmod\s+(?:-\S+\s+)*(?:[ugoa]*\+[rwX]*x[rwX]*|[0-7]*[1357][0-7]{0,2})\s+(\S+)",))

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()
        self.made_executable = {}

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        service = name(call)
        if service in CHMOD_SERVICES and ok(call):
            mode = to_int(arg(call, "mode"))
            if mode is not None and mode & 0o111:
                if service == "fchmod":
                    path = (self.fds.get(pid, arg(call, "fd")) or {}).get("path")
                else:
                    path = path_of(call, self.fds.cwd.get(pid))
                if path:
                    self.made_executable[path] = label(process)
            return None
        info = exec_info(call)
        if info is None:
            return None
        match = self._COMMAND[0].search(info["cmdline"])
        if match:
            target = match.group(1)
            cwd = self.fds.cwd.get(pid)
            self.made_executable[posixpath.normpath(posixpath.join(cwd or "/", target))] = label(process)
            self.made_executable[target] = label(process)
        if info["image"] in self.made_executable:
            self.hit({"executed": info["image"], "made_executable_by": self.made_executable[info["image"]],
                      "process": label(process)})
        return None


class _ShellOverSocket(KernelSignature):
    """A socket dup2'd onto stdin, stdout and stderr, then a shell or an
    interpreter run in that process: its input and output are the
    network. Connected (reverse shell) or accepted (bind shell)."""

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
        info = exec_info(call)
        if info is None:
            return None
        if interpreter_name(info["image"]) not in INTERPRETERS:
            return None
        table = self.fds.table(pid)
        stdio = [table.get(fd) or {} for fd in (0, 1, 2)]
        # An Internet socket: a UNIX one on stdio is socket activation or a
        # local service's plumbing.
        sockets = [e for e in stdio if e.get("kind") == "socket"
                   and (e.get("domain") in (AF_INET, AF_INET6) or e.get("remoteip"))]
        if len(sockets) >= 2 and any(bool(e.get("accepted")) == self.accepted for e in sockets):
            peer = next((e for e in sockets if e.get("remoteip") or e.get("remotepath")), sockets[0])
            self.hit({"shell": info["cmdline"] or info["image"],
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
    caught shell upgraded with pty.spawn / script."""

    name = "linux_pty_shell"
    description = "Spawns a shell on a pseudo-terminal, from a process with network connections (interactive backdoor)"
    severity = 2
    categories = ["command"]
    ttps = ["T1059", "T1059.004"]
    filter_apinames = FdTable.APIS | {"do_execveat_common"}
    _COMMANDS = compile_all((r"python[23]?\s+-c\s+.*pty\.spawn", r"script\s+(?:-\S+\s+)*-c\s+\S*sh\b.*/dev/null",
                             r"script\s+-qc\s+\S*sh"))

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        info = exec_info(call)
        if info is None:
            return None
        if any_match(self._COMMANDS, info["cmdline"]):
            self.hit({"command": info["cmdline"], "process": label(process)})
            return None
        if interpreter_name(info["image"]) not in SHELLS:
            return None
        table = self.fds.table(pid)
        pty = any((e.get("path") or "").startswith(("/dev/ptmx", "/dev/pts/")) for e in table.values())
        net = any(e.get("kind") == "socket" and ip_kind(e.get("remoteip")) in ("public", "private") for e in table.values())
        if pty and net:
            self.hit({"shell": info["cmdline"] or info["image"], "process": label(process)})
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
                r"(?:less|more|man)\s+.*!\S*sh", r"env\s+(?:-\S+\s+)*/bin/(?:ba|da)?sh\b", r"sed\s+-n\s+['\"]1e\s",
                r"tar\s+.*--checkpoint-action=exec", r"zip\s+.*-TT?\s+['\"]?\S*sh", r"rsync\s+.*-e\s+['\"]?\S*sh\s+-c",
                r"ssh\s+.*-o\s*['\"]?(?:ProxyCommand|LocalCommand|PermitLocalCommand)=", r"git\s+.*-c\s+core\.(?:pager|sshCommand)=",
                r"xargs\s+(?:-\S+\s+)*\S*sh\s+-c", r"split\s+.*--filter=", r"tcpdump\s+.*-z\s+\S+", r"crash\s+-h\b",
                r"run-parts\s+.*--new-session.*--regex", r"gdb\s+.*-ex\s+['\"]?(?:!|shell\b|python\s+import\s+os)",
                r"nmap\s+.*--script[= ]\S*\.nse", r"expect\s+-c\s+.*spawn\s+\S*sh",
                r"(?:timeout\s+\S+|nice|ionice|stdbuf\s+\S+|setarch\s+\S+|flock\s+-u\s+/)\s+/bin/(?:ba|da)?sh\b")
