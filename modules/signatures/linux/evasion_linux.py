# Linux defense evasion, from the kernel's side of DRAKVUF's trace.

import posixpath
import re

from sandboxd.postprocessing.process_tree import cloned_pid
from modules.signatures.drakvuf_utils import (
    HOME, INTERPRETERS, SHELLS, CommandSignature, FdTable, FileLineage, KernelSignature, PathSignature, LINUX_REBOOT_CMD, LINUX_REBOOT_MAGIC1,
    MMAP_SERVICES, MS_BIND, OPEN_SERVICES, PROT_EXEC, PROT_WRITE, RENAME_SERVICES, TIOCSTI, UNLINK_SERVICES, UTIME_SERVICES, WDIOC,
    any_match, arg, args, base, command_words, compile_all, exec_info, label, mask_bits, mmap_anonymous, moved_files, name,
    new_path, ok, open_flags, open_writes, path_of, resolve, ret, s32, script_of, to_int, u32,
)

# Names a process takes to pass for something else: kernel threads, and the
# daemons every system runs.
_KERNEL_THREAD_NAMES = compile_all((
    r"^\[.*\]$", r"^(?:kworker|kthreadd|ksoftirqd|kswapd\d*|migration|rcu_\w+|watchdog|jbd2|kauditd|khugepaged|"
    r"kdevtmpfs|irq/\S+|cpuhp|scsi_eh_\d+|writeback|kblockd|ext4-rsv-conver)\b",
))
_DAEMON_NAMES = _KERNEL_THREAD_NAMES + compile_all((
    r"^(?:sshd|systemd|systemd-\w+|init|cron|crond|atd|rsyslogd|syslogd|dbus-daemon|udevd|agetty|getty|login|"
    r"bash|sh|-bash|nginx|httpd|apache2|mysqld|postgres|php-fpm|dhclient|NetworkManager|polkitd|snapd|"
    r"accounts-daemon|gvfsd|pulseaudio|pipewire|Xorg|gnome-shell|top|ps|sleep)(?:[:\s].*)?$",
))
# File names of the daemons and kernel threads a process list always has:
# what a dropped file is called to be overlooked there. Not the shells and
# tools of _DAEMON_NAMES -- a copy of sh or ps is called that anywhere.
_DAEMON_FILE = compile_all((
    r"^(?:sshd|crond?|atd|systemd(?:-[\w-]+)?|init|udevd|dropbear|telnetd|dbus-daemon|rsyslogd|syslogd|klogd|"
    r"agetty|getty|ntpd|chronyd|dhclient|dhcpcd|NetworkManager|polkitd|containerd|dockerd|kubelet|httpd|nginx|"
    r"apache2|auditd|irqbalance|acpid|watchdog|kthreadd|ksoftirqd|kswapd\d*|kdevtmpfs|khugepaged|kauditd)$",
    # the package managers: nobody questions what one of those installs
    r"^(?:dpkg|apt|apt-get|aptitude|rpm|yum|dnf|zypper|pacman|snapd|packagekitd)$",
    r"^kworker\S*$", r"^(?:migration|ksoftirqd|rcu_\w+|irq)/\S+$",
))
# Where a system's own programs are, a container's or a package's copy of
# them too.
_SYSTEM_DIRS = compile_all((
    r"^/(?:usr|bin|sbin|lib\w*|opt|snap|etc|nix|gnu|sysroot|initrd)/", r"^/run/(?:systemd|initramfs)/",
    r"^/var/lib/(?:snapd|docker|containers|containerd|lxc|lxd|flatpak|dpkg|rpm)/", r"^/proc/",
    # not programs, but where a daemon's own files are called after it
    r"^/var/(?:log|spool|cache)/", r"^/(?:var/)?run/[^/]+\.pid$",
))


def _hidden_name(path):
    """A name ls does not show, or one of dots and blanks that reads as
    nothing at all."""
    last = posixpath.basename(path.rstrip("/"))
    return bool(last) and (last.startswith(".") or not last.strip(". \t"))


class ProcessNameChange(KernelSignature):
    """prctl(PR_SET_NAME) names the thread, which ps shows; PR_SET_MM moves
    the argument area or /proc/self/exe's target, so the command line and
    the image a process shows are others than it ran with."""

    name = "linux_process_name_change"
    description = "Changes how the process appears to ps and /proc (its name, command line or executable link)"
    severity = 1
    categories = ["stealth"]
    ttps = ["T1036", "T1036.004"]
    filter_apinames = {"prctl"} | FdTable.APIS | {"write", "pwrite64"}
    # PR_SET_MM's sub-options that rewrite what /proc shows
    _MM = {8: "PR_SET_MM_ARG_START", 9: "PR_SET_MM_ARG_END", 10: "PR_SET_MM_ENV_START",
           11: "PR_SET_MM_ENV_END", 13: "PR_SET_MM_EXE_FILE", 14: "PR_SET_MM_MAP"}

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()
        self.strong = False

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        service = name(call)
        if service == "prctl" and ok(call):
            option = str(arg(call, "option") or "")
            if option == "PR_SET_NAME":
                self.hit({"prctl": option, "process": label(process)})
            elif option == "PR_SET_MM":
                sub = self._MM.get(u32(arg(call, "arg2")))
                if sub:
                    # ARG_START/ARG_END is also how systemd renames the
                    # processes it forks; the executable link is not.
                    if sub == "PR_SET_MM_EXE_FILE":
                        self.strong = True
                    else:
                        self.severity = max(self.severity, 2)
                    self.hit({"prctl": "PR_SET_MM " + sub, "process": label(process)})
        elif service in ("write", "pwrite64") and ok(call):
            entry = self.fds.get(pid, arg(call, "fd")) or {}
            path = entry.get("path") or ""
            if path.startswith(("/proc/self/", "/proc/thread-self/", "/proc/{}/".format(pid))) and \
                    path.endswith(("/comm", "/cmdline")):
                self.hit({"file": path, "process": label(process)})
        return None

    def on_complete(self):
        if self.strong:
            self.severity = 3
        return bool(self.hits())


class ProcessNameMasquerade(KernelSignature):
    """prctl(PR_SET_NAME) to a name that hides the process in a listing:
    nothing, blanks or dots (Mirai's descendants name themselves " "), or
    a kernel thread's (`[kworker/0:1]`, `kworker/u8:2`). Read from the name
    the syscall plugin prints for PR_SET_NAME's arg2; a DRAKVUF that prints
    the pointer there instead gives this nothing to match, and
    linux_process_name_change reports the bare call."""

    name = "linux_process_name_masquerade"
    description = "Renames its process to a blank name or a kernel thread's name"
    severity = 3
    categories = ["stealth"]
    ttps = ["T1036", "T1036.004", "T1564"]
    filter_apinames = {"prctl"}

    def on_call(self, call, process):
        if str(arg(call, "option") or "") != "PR_SET_NAME" or not ok(call):
            return None
        values = args(call)
        new = values.get("arg2")
        # A pointer (the name not read), or no arg2 at all: nothing known.
        if not isinstance(new, str) or to_int(new) is not None:
            return None
        if not new.strip(". \t"):
            self.hit({"prctl": "PR_SET_NAME", "name": new, "why": "blank", "process": label(process)})
        elif any_match(_KERNEL_THREAD_NAMES, new):
            self.hit({"prctl": "PR_SET_NAME", "name": new, "why": "kernel thread name", "process": label(process)})
        return None


class Argv0Spoofing(KernelSignature):
    """An exec whose argv[0] is not the program run -- the name ps shows is
    then whatever the caller chose -- or a re-exec of /proc/self/exe.
    Multi-call binaries (busybox), login shells (`-bash`) and versioned
    names (`python3` for python3.11) are not spoofing; nor is the name of
    a symlink to the program (`pkill`, which is /usr/bin/pgrep), which is
    the path the exec was given (FileName) where ImagePathName is the file
    it resolved to. That goes for the system's own programs: of a file from
    elsewhere the sample chose the name, `bash` or `s`, and to be shown as a
    daemon it has to be called that, but for a version (nginx-1.25). A name
    in brackets is a kernel thread's whatever runs."""

    name = "linux_argv0_spoofing"
    description = "Starts a program under a name other than its own (argv[0]), to pass for another process"
    severity = 2
    categories = ["stealth"]
    ttps = ["T1036", "T1036.005"]
    filter_apinames = {"do_execveat_common"}
    _MULTICALL = frozenset(("busybox", "toybox", "toolbox", "coreutils", "bash", "dash", "sh", "kmod", "snap", "snapd",
                            "systemctl", "udevadm", "ld-linux-x86-64.so.2", "vi", "vim", "x86_64-linux-gnu-gcc"))
    _VERSION = re.compile(r"[-_.:]?(?:\d[\d.]*)?")

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()
        self.strong = False

    def on_call(self, call, process):
        own = self.running(call, process).name(process.get("process_id")) is not None
        info = exec_info(call)
        if not info or not info["cmdline"]:
            return None
        image = base(info["image"])
        argv0 = info["cmdline"].split(" ", 1)[0]
        bracket = argv0.startswith("[") and argv0 != "["        # `[` is a program
        shown = argv0 if bracket else posixpath.basename(argv0).lstrip("-")
        if info["image"].startswith("/proc/self/exe") or info["image"].startswith("/proc/{}/exe".format(process.get("process_id"))):
            self.hit({"exec": info["image"], "argv0": argv0, "process": label(process)})
            return None
        if not shown or not image or own and image in self._MULTICALL and not bracket:
            return None
        daemon = bracket or any_match(_DAEMON_NAMES, argv0) is not None
        # The resolved image, the path exec was given, a script's interpreter.
        for program in (image, base(info["filename"]), base(info["interp"])):
            short, long_ = sorted((shown, program), key=len)
            if program and long_.startswith(short) and (own or not daemon or self._VERSION.fullmatch(long_, len(short))):
                return None
        if daemon:
            self.strong = True
        self.hit({"image": info["image"], "argv0": argv0, "process": label(process)})
        return None

    def on_complete(self):
        if self.strong:
            self.severity = 3
        return bool(self.hits())


class SelfDeletion(KernelSignature):
    """unlink/unlinkat of the image a sample process runs from, or `rm` of
    it: the binary disappears while the process lives on."""

    name = "linux_self_deletion"
    description = "Deletes its own executable after starting"
    severity = 2
    categories = ["stealth"]
    ttps = ["T1070", "T1070.004"]
    filter_apinames = set(UNLINK_SERVICES) | {"do_execveat_common"}

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.images = set()

    def on_call(self, call, process):
        info = exec_info(call)
        if info is not None:
            if info["image"]:
                self.images.add(info["image"])
            words = info["cmdline"].split()
            if words and base(words[0]) in ("rm", "shred", "unlink"):
                for word in words[1:]:
                    if word in self.images:
                        self.hit({"deleted": word, "command": info["cmdline"], "process": label(process)})
            return None
        if process.get("module_path"):
            self.images.add(process["module_path"])
        if name(call) in UNLINK_SERVICES and ok(call):
            path = path_of(call)
            if path in self.images:
                self.hit({"deleted": path, "process": label(process)})
        return None


class SelfRename(KernelSignature):
    """rename of the image a sample process runs from: the file it was
    started as is gone from where it was dropped while the process lives
    on. To a dot-name or a name of dots and blanks (`.  `) it is hidden
    from a directory listing as well. A script does it with mv: the
    file the shell that forked mv was started on."""

    name = "linux_self_rename"
    description = "Renames its own executable while running"
    severity = 2
    categories = ["stealth"]
    ttps = ["T1036", "T1564", "T1564.001"]
    filter_apinames = set(RENAME_SERVICES) | {"do_execveat_common", "kernel_clone"}

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.images = {}        # pid -> the paths its image has

    def on_call(self, call, process):
        pid = process.get("process_id")
        service = name(call)
        images = self.images.setdefault(pid, set())
        if service == "kernel_clone":
            child = cloned_pid({"NewPid": to_int(arg(call, "ProcessId", "NewPid"))})
            if child is not None and child != pid:
                self.images.setdefault(child, set()).update(images)
            return None
        info = exec_info(call)
        if info is not None:
            # what this process was until now: the script whose shell forked it
            cwd = info["cwd"]
            for source, destination in moved_files(info) if base(info["cmdline"]) == "mv" else ():
                if resolve(source, cwd) in images:
                    self._renamed(resolve(source, cwd), resolve(destination, cwd), process, info["cmdline"])
            images.clear()
            images.update(p for p in (info["image"], info["filename"]) if p)
            return None
        if service not in RENAME_SERVICES or not ok(call):
            return None
        old = path_of(call)
        if old and (old in images or old == process.get("module_path")):
            self._renamed(old, new_path(call), process)
        return None

    def _renamed(self, old, new, process, command=None):
        entry = {"renamed": old, "process": label(process)}
        if command:
            entry["command"] = command
        if new:
            entry["to"] = new
            if _hidden_name(new):
                entry["hidden_name"] = True
                self.severity = 3
        self.hit(entry)


class MasqueradeDaemonName(KernelSignature):
    """A file named as a system daemon or a kernel thread (sshd, crond,
    systemd-*, kworker...) made, moved or run where no system has one: the
    dropped payload called `sshd` in /tmp, so that the process list and a
    look at the directory show nothing odd. Seen in mv, cp and ln command
    lines, in a rename's new name, in an exec, and in the file a shell is
    given to run."""

    name = "linux_masquerade_daemon_name"
    description = "Gives a file outside the system directories a system daemon's name, or runs one"
    severity = 3
    categories = ["stealth"]
    ttps = ["T1036", "T1036.005"]
    filter_apinames = set(RENAME_SERVICES) | {"do_execveat_common", "kernel_clone"}

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()

    def _check(self, path, how, process, command=None):
        # Only a full path says where the file is.
        if not path or not path.startswith("/") or any_match(_SYSTEM_DIRS, path):
            return
        if any_match(_DAEMON_FILE, posixpath.basename(path)):
            entry = {"file": path, "how": how}
            if command:
                entry["command"] = command
            self.tally(entry, process)

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        programs = self.running(call, process)
        info = exec_info(call)
        if info is not None:
            cwd = info["cwd"]
            for _, destination in moved_files(info):
                self._check(resolve(destination, cwd), base(info["cmdline"]), process, info["cmdline"])
            script = script_of(info)
            if script:
                self._check(resolve(script, cwd), "shell", process, info["cmdline"])
            for path in dict.fromkeys((info["image"], info["filename"])):
                self._check(path, "exec", process)
        elif name(call) in RENAME_SERVICES and ok(call) and programs.name(pid) not in ("mv", "cp", "ln", "install"):
            # mv's own rename is its command line's, reported there
            self._check(new_path(call), "rename", process)
        return None


class Timestomp(KernelSignature):
    """utime/utimes/utimensat/futimesat with times given (a NULL `times`
    is "now", which every touch does), or touch with a date or reference.
    Which times is in the process's memory. A script's interpreter that
    writes a file while it has another open to read makes a copy or unpacks
    an archive (shutil.copy2, tarfile, npm), and gives it the times of that."""

    name = "linux_timestomp"
    description = "Sets a file's timestamps to chosen values (timestomping)"
    severity = 2
    categories = ["stealth"]
    ttps = ["T1070", "T1070.006"]
    filter_apinames = UTIME_SERVICES | OPEN_SERVICES | {"do_execveat_common", "kernel_clone"}
    # In a shell's line, up to the command's end: `touch x; grep -r y` is none, and a line that ends with a backslash goes on.
    # The touch it then runs is judged by _DATED
    _COMMANDS = compile_all((r"\A(?>[\s\S]*?(?:^|[/\s])touch\s)[^\S\n]*(?:[^\s;&|]+(?:[^\S\n]|(?<=\\)\n)+)*(?:-[acm]*[rdt]\b|--reference|--date|-[acm]*\s*-d)",))
    # An option of touch's own command line that gives a time, its value attached or not, a long one cut short
    _DATED = re.compile(r"\s(?:-[acfhm]*[rdt]|--[dr])")
    # Programs that set times to preserve them: copies, archives, package
    # managers, browsers unpacking add-ons.
    _PRESERVERS = frozenset(("cp", "mv", "install", "rsync", "tar", "bsdtar", "unzip", "7z", "7za", "cpio", "gzip",
                             "gunzip", "xz", "zstd", "bzip2", "dpkg", "rpm", "apt", "snapd", "firefox", "chrome",
                             "chromium", "touch", "wget", "curl", "pip", "pip3"))
    _SCRIPTED = INTERPRETERS - SHELLS
    READING = 16        # files a script has open to read, the latest of them

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()
        self.reading = {}       # pid -> {fd: path} of what its script opened to read
        self.copies = set()     # (pid, path) of what it wrote with one of those open

    def _opened(self, call, pid):
        path, reading = path_of(call), self.reading.setdefault(pid, {})
        if not open_writes(open_flags(call)):
            reading.pop(ret(call), None)
            reading[ret(call)] = path
            if len(reading) > self.READING:
                del reading[next(iter(reading))]
        elif any(source != path and (self.fds.get(pid, fd) or {}).get("path") == source for fd, source in reading.items()):
            self.copies.add((pid, path))
        else:
            self.copies.discard((pid, path))

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        program = self.running(call, process).name(pid)
        info = exec_info(call)
        if info is not None:
            if any_match(self._COMMANDS, info["cmdline"]) or program == "touch" and self._DATED.search(info["cmdline"]):
                self.hit({"command": info["cmdline"], "process": label(process)})
            return None
        if name(call) in OPEN_SERVICES:
            if program in self._SCRIPTED and ok(call):
                self._opened(call, pid)
        elif name(call) in UTIME_SERVICES and ok(call) and to_int(arg(call, "times", "utimes")) not in (0, None) \
                and program not in self._PRESERVERS:
            # Without a name it is of the descriptor (futimens)
            path = path_of(call) or (self.fds.get(pid, arg(call, "dirfd")) or {}).get("path")
            if program not in self._SCRIPTED or (pid, path) not in self.copies:
                self.hit({"file": path, "process": label(process)})
        return None


class LogTampering(PathSignature):
    """Logs truncated, deleted or renamed away, a log of the system's that a
    file was renamed over (`grep -v me auth.log > x; mv x auth.log`) or that
    is now a link to /dev/null, and the login records (utmp, wtmp, btmp,
    lastlog) written, which is how log cleaners remove single entries. Not a
    process that appends to a log, nor a log of its own that an installer
    moves to /var/log, nor logrotate with the guest's configuration."""

    name = "linux_log_tampering"
    description = "Deletes, truncates or rewrites system logs or login records"
    severity = 3
    categories = ["stealth"]
    ttps = ["T1070", "T1070.002"]
    kinds = ("truncate", "delete", "write")
    paths = (r"^/var/log/", r"^/var/adm/", r"^/(?:var/)?run/utmp$")
    commands = (r"journalctl\s+.*--(?:vacuum-(?:size|time|files)|rotate)", r"(?:shred|wipe|srm)\s+.*/var/log/",
                r"(?:rm|unlink)\s+.*/var/log/", r"logrotate\s+-f", r"utmpdump\s+-r",
                r"(?:auditctl\s+-D|service\s+rsyslog\s+stop|systemctl\s+stop\s+(?:rsyslog|systemd-journald|syslog))")
    _LOGIN_RECORDS = compile_all((r"^/var/(?:log|run)/(?:wtmp|btmp|lastlog|faillog|utmp)$", r"^/run/utmp$"))
    # The logs of rsyslog, journald, auditd, the package manager and the web servers: there before the sample, so a rename to one replaced it
    _SYSTEM_LOGS = compile_all((
        r"^/var/(?:log|adm)/(?:(?:syslog|messages|secure|maillog|cron|debug|dmesg|(?:auth|kern|daemon|user|mail|cron|boot|sudo)\.log|"
        r"audit/audit\.log|dpkg\.log|apt/(?:history|term)\.log)(?:\.\d+)?|journal/.+|(?:apache2|httpd|nginx)/[^/]*(?:access|error)[^/]*)$",))
    _ROTATION = compile_all((r"^/etc/logrotate\.(?:conf$|d/)", r"^/var/lib/logrotate/"))

    def __init__(self, *args, **kwargs):
        PathSignature.__init__(self, *args, **kwargs)
        self.rotating = set()   # pids whose command line names the guest's logrotate configuration and no other file
        self.rotated = []       # what logrotate did in those

    def on_call(self, call, process):
        info = exec_info(call)
        if info is not None:
            self.rotating.discard(process.get("process_id"))
            words = command_words(info["cmdline"])[2]
            if words and all(any_match(self._ROTATION, word) for word in words):
                self.rotating.add(process.get("process_id"))
        return PathSignature.on_call(self, call, process)

    def wanted(self, path, kind, call, process):
        if not PathSignature.wanted(self, path, kind, call, process):
            return False
        if kind == "write" and not any_match(self._LOGIN_RECORDS, path) and not (
                any_match(self._SYSTEM_LOGS, path) and (name(call) in RENAME_SERVICES or arg(call, "target") == "/dev/null")):
            return False
        pid = process.get("process_id")
        if pid in self.rotating and self.fds.programs.name(pid) == "logrotate":
            if len(self.rotated) < self.MAX_DATA:
                self.rotated.append({"file": path, "operation": kind, "process": label(process)})
            return False
        return True

    def on_complete(self):
        # logrotate did what the sample told it, where that wrote the configuration
        if self.rotated and any(None in writers and any_match(self._ROTATION, path)
                                for path, writers in self.fds.programs.writers.items()):
            for entry in self.rotated:
                self.hit(entry, mark=False)
        return PathSignature.on_complete(self)


class KernelLogClear(CommandSignature):
    """syslog(2) READ_CLEAR (4) or CLEAR (5) empties the kernel ring buffer;
    CONSOLE_OFF (6) silences it."""

    name = "linux_kernel_log_clear"
    description = "Clears or silences the kernel log ring buffer"
    severity = 2
    categories = ["stealth"]
    ttps = ["T1070", "T1070.002"]
    commands = (r"dmesg\s+(?:-\S*[cC]\b|--clear|--read-clear|-D|--console-off)",)

    def __init__(self, *args, **kwargs):
        CommandSignature.__init__(self, *args, **kwargs)
        self.filter_apinames = self.filter_apinames | {"syslog"}

    def on_call(self, call, process):
        if name(call) == "syslog":
            kind = s32(arg(call, "type"))
            if kind in (4, 5, 6) and ok(call):
                self.hit({"syslog": {4: "READ_CLEAR", 5: "CLEAR", 6: "CONSOLE_OFF"}[kind], "process": label(process)})
            return None
        return CommandSignature.on_call(self, call, process)


class ShellHistoryTampering(PathSignature):
    name = "linux_shell_history_tampering"
    description = "Deletes, truncates or redirects shell history, or turns it off"
    severity = 2
    categories = ["stealth"]
    ttps = ["T1070", "T1070.003"]
    kinds = ("truncate", "delete", "write")
    paths = (r"/\.(?:bash|zsh|sh|ksh|ash|mksh|python|mysql|psql|sqlite|node_repl|rediscli)_history$",
             r"/\.(?:zhistory|history|lesshst|viminfo)$", r"/\.local/share/fish/fish_history$")
    commands = (r"history\s+-[cw]", r"unset\s+HISTFILE", r"HISTFILE=/dev/null", r"HISTSIZE=0", r"HISTFILESIZE=0",
                r"set\s+\+o\s+history", r"ln\s+-s\S*\s+/dev/null\s+\S*history",
                r"(?:rm|shred|unlink|truncate)\s+.*_history")

    def wanted(self, path, kind, call, process):
        if not PathSignature.wanted(self, path, kind, call, process):
            return False
        # A shell appends to its own history; rewriting it or linking one in
        # place (to /dev/null) is the tampering.
        return kind != "write" or name(call) in ("rename", "renameat", "renameat2", "link", "linkat",
                                                 "symlink", "symlinkat")


class FilelessExecution(KernelSignature):
    """A program run from memory: an exec of a memfd (`/memfd:name`,
    /proc/self/fd/N, /dev/fd/N), or execveat after memfd_create -- nothing
    of it is ever on disk."""

    name = "linux_fileless_execution"
    description = "Runs a program from memory (memfd_create and exec of the file descriptor)"
    severity = 3
    categories = ["stealth", "injection"]
    ttps = ["T1620", "T1106", "T1027"]
    filter_apinames = {"memfd_create", "execveat", "do_execveat_common"}
    _MEMORY_IMAGE = compile_all((r"^/?memfd:", r"\(deleted\)$"))

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.memfd = {}

    def on_call(self, call, process):
        pid = process.get("process_id")
        service = name(call)
        if service == "memfd_create" and ok(call):
            self.memfd[pid] = str(arg(call, "name") or "")
        elif service == "execveat" and pid in self.memfd:
            self.hit({"memfd": self.memfd[pid], "exec": "execveat", "process": label(process)})
        else:
            info = exec_info(call)
            # ImagePathName is the file the fd was: /memfd:x (deleted) for a
            # memfd; a disk file run through /proc/self/fd/N (snap-confine's
            # fexecve) names itself there.
            image = (info["image"] or info["filename"]) if info else ""
            if image and any_match(self._MEMORY_IMAGE, image) and not image.startswith("/proc/"):
                self.hit({"exec": info["image"] or info["filename"], "command": info["cmdline"], "process": label(process)})
        return None


class NetworkPayloadToMemory(KernelSignature):
    """What a process received from the network written into a memfd: the
    first half of a fileless loader (Snowlight: connect, memfd_create, recv,
    write), which linux_fileless_execution sees only once the memfd is
    exec'd -- and a server that sends no payload never lets it get there.
    Internet sockets only: a desktop's programs pass memfds over unix ones."""

    name = "linux_network_payload_to_memory"
    description = "Writes data received from the network into an anonymous memory file (memfd)"
    severity = 3
    categories = ["stealth", "network"]
    ttps = ["T1620", "T1105", "T1027"]
    _RECEIVE = frozenset(("recv", "recvfrom", "recvmsg", "read", "readv"))
    _WRITE = frozenset(("write", "pwrite64", "writev", "pwritev"))
    _COPY = frozenset(("sendfile", "sendfile64", "splice"))
    _INET = (2, 10)   # AF_INET, AF_INET6
    filter_apinames = FdTable.APIS | _RECEIVE | _WRITE | _COPY

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()
        self.received = {}   # pid -> the socket it last received from

    def _internet(self, pid, fd):
        entry = self.fds.get(pid, fd) or {}
        return entry if entry.get("kind") == "socket" and entry.get("domain") in self._INET else None

    def _memfd(self, pid, fd):
        entry = self.fds.get(pid, fd) or {}
        return entry if entry.get("kind") == "memfd" else None

    def _hit(self, process, memfd, sock):
        peer = "{}:{}".format(sock["remoteip"], sock.get("remoteport")) if sock.get("remoteip") else None
        self.hit({"memfd": memfd["path"], "from": peer or "an internet socket", "process": label(process)})

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        service = name(call)
        if service in self._RECEIVE:
            sock = self._internet(pid, arg(call, "sockfd", "fd"))
            if sock is not None and ok(call) and (to_int(call.get("return")) or 0) > 0:
                self.received[pid] = sock
        elif service in self._WRITE:
            memfd = self._memfd(pid, arg(call, "fd"))
            if memfd is not None and pid in self.received and ok(call):
                self._hit(process, memfd, self.received[pid])
        elif service in self._COPY:
            memfd = self._memfd(pid, arg(call, "out_fd", "fd_out"))
            sock = self._internet(pid, arg(call, "in_fd", "fd_in"))
            if memfd is not None and sock is not None and ok(call):
                self._hit(process, memfd, sock)
        return None


class ExecutionFromUnusualPath(KernelSignature):
    """A program run from a world-writable or temporary directory, from
    under /dev or /boot, or from a hidden directory. And a file there
    that the sample wrote or made executable, given to a shell to run
    (`sh ./x`): what a shell does by itself with a file the kernel will
    not execute, and what a dropper does with a script. Any other script a
    shell is given from such a place is not counted: installers and
    package scripts run theirs from /tmp."""

    name = "linux_execution_from_unusual_path"
    description = "Runs a program from a temporary, world-writable or hidden location"
    severity = 2
    categories = ["stealth", "execution"]
    ttps = ["T1036", "T1564", "T1564.001"]
    filter_apinames = set(FileLineage.APIS)
    _PATHS = compile_all((r"^/(?:tmp|var/tmp|dev/shm|run/shm|var/lock|run/lock|dev|boot|var/run|run/user/\d+|"
                          r"var/crash|var/mail|var/spool/mail|var/www|var/backups)/", r"/\.[^/]+/", r"/\.\.\.?[^/]*/"))

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()
        self.files = FileLineage(self.fds)

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        info = exec_info(call)
        if info is not None:
            if any_match(self._PATHS, info["image"]):
                if "/." in info["image"]:
                    self.severity = 3
                self.hit({"image": info["image"], "command": info["cmdline"], "process": label(process)})
            else:
                script = resolve(script_of(info), info["cwd"])
                if script and any_match(self._PATHS, script) and self.files.get(script):
                    if "/." in script:
                        self.severity = 3
                    self.tally({"image": script, "command": info["cmdline"], "how": "shell"}, process)
        self.files.feed(call, process)
        return None


class HiddenArtifacts(PathSignature):
    """Dot-named files or directories created where software does not keep
    any: temporary directories and system directories (a home directory's
    dotfiles are just configuration). Names of only dots and spaces --
    `...`, `. `, `.. ` -- are the old rootkit trick and count anywhere."""

    name = "linux_hidden_artifacts"
    description = "Creates hidden files or directories in temporary or system locations, or ones named with only dots and spaces anywhere"
    severity = 2
    categories = ["stealth"]
    ttps = ["T1564", "T1564.001"]
    kinds = ("write",)
    paths = (r"^/(?:tmp|var/tmp|dev/shm|run/shm|usr|etc|lib|lib64|bin|sbin|opt|var|boot|dev|mnt|srv)/(?:.*/)?\.[^/.][^/]*$",
             r"/[. ]*\.\.[. ]*(?:/|$)", r"/\.\s+(?:/|$)", r"/\.\.\s+(?:/|$)")
    # What desktops and toolkits keep there under dot-names.
    _ORDINARY = compile_all((r"/\.(?:X\d+-lock|X11-unix|ICE-unix|font-unix|XIM-unix|Test-unix|xfsm-ICE-\w+|"
                             r"com\.google\.Chrome\.\w+|org\.chromium\.Chromium\.\w+|mount_\w+|s\.PGSQL\.\d+.*|"
                             r"lock|keep|gitkeep|placeholder|pwd\.lock|snapshots|ldconfig|updated|uuid|parentlock|"
                             r"build-id|debug|dpkg-\w+|nfs\w+)$", r"/\.cache/", r"/\.pip/"))

    def wanted(self, path, kind, call, process):
        return PathSignature.wanted(self, path, kind, call, process) and not any_match(self._ORDINARY, path)


class DisableSecurityTools(PathSignature):
    name = "linux_disable_security_tools"
    description = "Disables or removes security tooling (SELinux, AppArmor, auditd, an EDR or monitoring agent)"
    severity = 3
    categories = ["stealth", "anti-av"]
    ttps = ["T1562", "T1562.001"]
    kinds = ("write", "delete")
    paths = (r"^/sys/fs/selinux/enforce$", r"^/etc/selinux/config$", r"^/sys/kernel/security/apparmor/\.(?:remove|replace|load)$",
             r"^/etc/apparmor\.d/disable/", r"^/etc/audit/(?:audit\.rules|auditd\.conf|rules\.d/)",
             r"^/opt/(?:CrowdStrike|carbonblack|sentinelone|SentinelOne|microsoft/mdatp|sophos-spl|eset|kaspersky|"
             r"Symantec|McAfee|traps|cortex|ds_agent|Tanium|qualys|rapid7|nessus_agent|cylance|bitdefender|osquery|"
             r"wazuh|threatstack|lacework|sysdig|cybereason|fireeye|trendmicro|f-secure|drweb|elastic)/",
             r"^/var/ossec/", r"^/etc/(?:falco|osquery|ossec|wazuh)/")
    commands = (r"setenforce\s+(?:0|permissive)", r"(?:aa-teardown|aa-disable|aa-complain)\b", r"apparmor_parser\s+-R",
                r"auditctl\s+(?:-e\s*0|-D)",
                r"(?:systemctl|service|rc-service|/etc/init\.d/).*(?<!\S)(?:stop|disable|mask|kill)\s+.*"
                r"(?:apparmor|auditd|selinux|falco|osquery|wazuh|ossec|falcon|crowdstrike|cbagent|sentinel|mdatp|"
                r"sophos|eset|kesl|klnagent|ds_agent|bdsec|clamav|clamd|rkhunter|aide|tripwire|sysdig|tracee|"
                r"elastic-agent|auditbeat|filebeat|splunk|qualys|nessus|ir_agent|cybereason|taniumclient)",
                r"(?:pkill|killall)\s+.*(?:falcon|osquery|wazuh|auditd|sentinel|mdatp|clamd|sysdig)",
                r"(?:apt(?:-get)?|yum|dnf|rpm|dpkg)\s+.*(?:remove|purge|erase|-e|-r)\s+.*"
                r"(?:apparmor|auditd|falco|osquery|wazuh|ossec|falcon|clamav|rkhunter|aide)")


class CloudAgentRemoval(PathSignature):
    """The cloud providers' host agents that miners and cloud worms
    (TeamTNT, Kinsing, WatchDog, 8220, Rocke) uninstall first: Alibaba's
    Aegis (AliYunDun), Tencent's YunJing/stargate, Huawei's HostGuard,
    Baidu's BCM agent, the cloud monitors."""

    name = "linux_cloud_agent_removal"
    description = "Removes or stops a cloud provider's host security or monitoring agent"
    severity = 3
    categories = ["stealth", "anti-av"]
    ttps = ["T1562", "T1562.001"]
    kinds = ("delete", "write")
    paths = (r"^/usr/local/(?:aegis|qcloud|cloudmonitor|share/aliyun-assist|yunjing|hostguard|uniagent|bcm-agent)/",
             r"^/etc/init\.d/(?:aegis|agentwatch|aliyun-service|cloudmonitor|qcloud|YDService|hostguard)",
             r"^/usr/sbin/aliyun-service$", r"^/etc/systemd/system/(?:aliyun|aegis|cloudmonitor|tat_agent|YDService)")
    commands = (r"(?<!\S)(?>\S*?uninstall)\S*\.sh", r"/usr/local/aegis/", r"/usr/local/qcloud/",
                r"(?:pkill|killall|kill)\s+.*(?:aegis|AliYunDun|aliyun|YunJing|YDService|barad_agent|sgagent|"
                r"hostguard|cloudmonitor|CmsGoAgent|bcm-agent|tat_agent)",
                r"(?:systemctl|service)\s+(?:stop|disable)\s+(?:aegis|aliyun|cloudmonitor|tat_agent|YDService)")


class FirewallTampering(CommandSignature):
    name = "linux_firewall_tampering"
    description = "Flushes, disables or opens up the host firewall"
    severity = 2
    categories = ["stealth"]
    ttps = ["T1562", "T1562.004"]
    commands = (r"(?:ip6?tables|iptables-legacy|iptables-nft)\s+(?:-t\s+\S+\s+)?(?:-F|--flush|-X|--delete-chain|"
                r"-P\s+(?:INPUT|OUTPUT|FORWARD)\s+ACCEPT)",
                r"(?:ip6?tables)\s+.*-[IA]\s+INPUT\s+.*-j\s+ACCEPT", r"ufw\s+(?:disable|allow|--force\s+disable)",
                r"nft\s+(?:flush\s+ruleset|delete\s+table|flush\s+table)", r"firewall-cmd\s+.*--(?:add-port|panic-off|set-default-zone=trusted)",
                r"(?:systemctl|service)\s+(?:stop|disable|mask)\s+(?:firewalld|ufw|iptables|nftables)")


class KernelTunableTampering(PathSignature):
    """Writes to kernel settings that guard against exploitation,
    debugging and crashes, or the files that set them at boot."""

    name = "linux_kernel_tunable_tampering"
    description = "Changes security-relevant kernel settings (ASLR, ptrace scope, kernel pointer exposure, watchdogs)"
    severity = 2
    categories = ["stealth"]
    ttps = ["T1562", "T1562.001"]
    kinds = ("write",)
    paths = (r"^/proc/sys/kernel/(?:randomize_va_space|kptr_restrict|dmesg_restrict|yama/ptrace_scope|perf_event_paranoid|"
             r"unprivileged_bpf_disabled|unprivileged_userns_clone|sysrq|nmi_watchdog|watchdog|soft_watchdog|"
             r"panic\w*|modules_disabled|kexec_load_disabled|ftrace_enabled|io_uring_disabled)$",
             r"^/proc/sys/fs/(?:suid_dumpable|protected_\w+)$", r"^/proc/sys/vm/mmap_min_addr$",
             r"^/proc/sys/net/ipv4/(?:ip_forward|conf/[^/]+/(?:rp_filter|accept_redirects|send_redirects|accept_source_route))$",
             r"^/proc/sys/user/max_user_namespaces$", r"^/etc/sysctl\.conf$", r"^/etc/sysctl\.d/")
    commands = (r"sysctl\s+(?:-w\s+)?(?:kernel\.(?:randomize_va_space|kptr_restrict|dmesg_restrict|yama\.ptrace_scope|"
                r"perf_event_paranoid|unprivileged_bpf_disabled|sysrq|nmi_watchdog|watchdog)|fs\.suid_dumpable|"
                r"vm\.mmap_min_addr|net\.ipv4\.ip_forward)\s*=", r"setarch\s+.*(?:-R|--addr-no-randomize)")


class CtrlAltDelDisabled(KernelSignature):
    name = "linux_ctrl_alt_del_disabled"
    description = "Disables Ctrl-Alt-Del rebooting with reboot(2), as IoT bots do so the device stays up"
    severity = 2
    categories = ["stealth", "bot"]
    ttps = ["T1562"]
    filter_apinames = {"reboot"}

    def on_call(self, call, process):
        if u32(arg(call, "magic")) == LINUX_REBOOT_MAGIC1 and u32(arg(call, "cmd")) == 0 and ok(call):
            self.hit({"reboot": "LINUX_REBOOT_CMD_CAD_OFF", "process": label(process)})
        return None


class WatchdogTampering(KernelSignature):
    """Opening a watchdog device arms it; WDIOC_SETOPTIONS can disarm it.
    IoT bots (Mirai and its descendants) hold it so the device is never
    rebooted by it."""

    name = "linux_watchdog_tampering"
    description = "Opens and controls the hardware watchdog"
    severity = 2
    categories = ["stealth", "bot"]
    ttps = ["T1562"]
    filter_apinames = FdTable.APIS | {"ioctl", "write"}
    _DEVICES = compile_all((r"^/dev/(?:watchdog\d*|misc/watchdog|FTWDT101_watchdog|FTWDT101\\? watchdog)$",))

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        service = name(call)
        if service in OPEN_SERVICES and ok(call):
            path = path_of(call)
            if any_match(self._DEVICES, path):
                self.hit({"device": path, "process": label(process)})
        elif service == "ioctl" and u32(arg(call, "request")) in WDIOC:
            entry = self.fds.get(pid, arg(call, "fd")) or {}
            self.hit({"device": entry.get("path") or "fd " + str(arg(call, "fd")),
                      "ioctl": hex(u32(arg(call, "request"))), "process": label(process)})
        return None


class OomKillerEvasion(KernelSignature):
    """oom_score_adj/oom_adj written for itself, or its priority raised: the
    process makes itself the last one the kernel kills and the first one it
    schedules."""

    name = "linux_oom_killer_evasion"
    description = "Protects itself from the out-of-memory killer or raises its own scheduling priority"
    severity = 1
    categories = ["stealth"]
    ttps = ["T1562"]
    filter_apinames = {"setpriority", "do_execveat_common"} | OPEN_SERVICES
    _PATH = compile_all((r"^/proc/(?:self|thread-self)/(?:task/\d+/)?oom_(?:score_)?adj$",))
    _COMMANDS = compile_all((r"renice\s+(?:-n\s+)?-\d+", r"nice\s+-n\s*-\d+", r"choom\s+.*-n\s+-\d+"))

    def on_call(self, call, process):
        pid = process.get("process_id")
        service = name(call)
        if service in OPEN_SERVICES and ok(call):
            path = path_of(call)
            own = path and path.startswith("/proc/{}/".format(pid)) and path.endswith(("/oom_score_adj", "/oom_adj"))
            if (own or any_match(self._PATH, path)) and (open_flags(call) or 0) & 0o3:
                self.hit({"file": path, "process": label(process)})
        elif service == "setpriority" and ok(call):
            prio = s32(arg(call, "prio"))
            if prio is not None and prio < 0:
                self.hit({"setpriority": prio, "process": label(process)})
        else:
            info = exec_info(call)
            if info and any_match(self._COMMANDS, info["cmdline"]):
                self.hit({"command": info["cmdline"], "process": label(process)})
        return None


class AntiDump(KernelSignature):
    name = "linux_antidump"
    description = "Makes itself non-dumpable (prctl PR_SET_DUMPABLE 0): no core dumps, no ptrace attach by its user"
    severity = 2
    categories = ["anti-debug"]
    ttps = ["T1622"]
    filter_apinames = {"prctl"}

    def on_call(self, call, process):
        if str(arg(call, "option")) == "PR_SET_DUMPABLE" and to_int(arg(call, "arg2")) == 0 and ok(call):
            self.hit({"prctl": "PR_SET_DUMPABLE 0", "process": label(process)})
        return None


class AslrDisabled(KernelSignature):
    """personality(ADDR_NO_RANDOMIZE), which packers and exploits re-exec
    themselves under for fixed addresses; 0xffffffff only queries."""

    name = "linux_aslr_disabled"
    description = "Turns off address space layout randomization for itself (personality ADDR_NO_RANDOMIZE)"
    severity = 2
    categories = ["stealth"]
    ttps = ["T1562", "T1562.001"]
    filter_apinames = {"personality"}

    def on_call(self, call, process):
        persona = u32(arg(call, "persona"))
        if persona is not None and persona != 0xFFFFFFFF and persona & 0x0040000:
            self.hit({"personality": hex(persona), "process": label(process)})
        return None


class SyscallInterception(KernelSignature):
    """Ways a process takes over its own system calls or the time stamp
    counter: syscall user dispatch (its syscalls outside a region trap to
    a handler of its own), seccomp filters of its own (which can also deny
    ptrace and kill to an analyst), and PR_SET_TSC (RDTSC faults, so it
    can tell how it is timed)."""

    name = "linux_syscall_interception"
    description = "Intercepts or restricts its own system calls or the timestamp counter (syscall user dispatch, seccomp, PR_SET_TSC)"
    severity = 2
    categories = ["anti-debug", "stealth"]
    ttps = ["T1622", "T1497", "T1497.003"]
    filter_apinames = {"prctl", "seccomp"}
    strong = False

    def on_call(self, call, process):
        if not ok(call):
            return None
        if name(call) == "seccomp":
            if u32(arg(call, "operation")) == 1:       # SECCOMP_SET_MODE_FILTER
                self.hit({"seccomp": "SECCOMP_SET_MODE_FILTER", "process": label(process)})
            return None
        option = str(arg(call, "option") or "")
        if option == "PR_SET_SECCOMP":
            self.hit({"prctl": option, "process": label(process)})
        elif option in ("PR_SET_SYSCALL_USER_DISPATCH", "PR_SET_TSC"):
            if option == "PR_SET_SYSCALL_USER_DISPATCH" and to_int(arg(call, "arg2")) == 0:
                return None     # PR_SYS_DISPATCH_OFF
            self.strong = True
            self.hit({"prctl": option, "process": label(process)})
        return None

    def on_complete(self):
        # A seccomp filter of its own is what sandboxed programs (browsers,
        # systemd services) all do; it stays at 1 without the others.
        if not self.strong:
            self.severity = 1
        return bool(self.hits())


class RwxMemory(KernelSignature):
    """Anonymous memory mapped or reprotected writable and executable at
    once, where unpacked or injected code goes. JIT runtimes do this too."""

    name = "linux_rwx_memory"
    description = "Allocates or reprotects memory as writable and executable"
    severity = 2
    categories = ["allocation", "injection"]
    ttps = ["T1027", "T1620"]
    filter_apinames = set(MMAP_SERVICES) | {"mprotect", "pkey_mprotect"}

    def on_call(self, call, process):
        # by name from the x64 table ("PROT_READ | PROT_WRITE"), a number
        # from i386's mmap2 and from pkey_mprotect
        prot = mask_bits(arg(call, "prot"))
        if prot is None or prot & (PROT_WRITE | PROT_EXEC) != PROT_WRITE | PROT_EXEC or not ok(call):
            return None
        # A file mapped writable and executable is a loader's business
        # (a text relocation); anonymous memory is where code is written.
        if name(call) in MMAP_SERVICES and not mmap_anonymous(call):
            return None
        shown = " | ".join(n for n, bit in (("PROT_READ", 1), ("PROT_WRITE", PROT_WRITE), ("PROT_EXEC", PROT_EXEC)) if prot & bit)
        self.hit({name(call): shown, "process": label(process)})
        return None


class ExecutableMappingFromTemp(KernelSignature):
    """mmap(PROT_EXEC) of a file the process opened from a temporary or
    hidden place, or of a memfd: a library or code loaded from there,
    whatever loaded it (ld.so, dlopen, a loader of the sample's own)."""

    name = "linux_executable_mapping_from_temp"
    description = "Maps code from a file in a temporary or hidden location, or from a memory file, as executable"
    severity = 2
    categories = ["stealth", "injection"]
    ttps = ["T1129", "T1620", "T1574", "T1574.006"]
    filter_apinames = FdTable.APIS | MMAP_SERVICES
    _PATHS = compile_all((r"^/(?:tmp|var/tmp|dev/shm|run/shm|run/user/\d+)/", r"^memfd:",
                          r"^/(?:usr|etc|lib|lib64|opt|var|boot)/(?:.*/)?\.[^/]+/"))

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        if name(call) not in MMAP_SERVICES or not (mask_bits(arg(call, "prot")) or 0) & PROT_EXEC or not ok(call):
            return None
        # By the fd alone: an anonymous mapping's is -1, which no table has.
        entry = self.fds.get(pid, arg(call, "fd")) or {}
        path = entry.get("path") or ""
        if any_match(self._PATHS, path):
            if path.startswith("memfd:"):
                self.severity = 3
            self.hit({"mapped": path, "process": label(process)})
        return None


class ProcessHidingBindMount(KernelSignature):
    """A bind mount over /proc/<pid> hides that process from ps and every
    /proc reader; remounting /proc with hidepid hides all but one's own. The
    mount point is a name like any other: from a directory on, or with `..`.
    A bare number counts where the trace does not say the directory."""

    name = "linux_process_hiding_mount"
    description = "Hides processes by mounting over /proc/<pid> or remounting /proc with hidepid"
    severity = 3
    confidence = 80
    categories = ["stealth", "rootkit"]
    ttps = ["T1564", "T1564.013"]
    filter_apinames = {"mount", "move_mount", "do_execveat_common"}
    _TARGET = compile_all((r"^/+proc/(?:\d+|self)$", r"^\d+$"))
    _COMMANDS = compile_all((r"mount\s+.*(?<!\S)(?:--bind|-o\s*\S*bind|--rbind)\s+\S+\s+/proc/\d+",
                             r"mount\s+.*(?:(?<!\S)(?>\S*?-o)|-o(?=\s))\s*\S*hidepid=", r"mount\s+.*remount.*hidepid"))

    def on_call(self, call, process):
        info = exec_info(call)
        if info is not None:
            if any_match(self._COMMANDS, info["cmdline"]):
                self.hit({"command": info["cmdline"], "process": label(process)})
            return None
        target = call.get("point") or resolve(str(arg(call, "target", "to_path") or ""), call.get("cwd"))
        flags = to_int(arg(call, "mountflags")) or 0
        if any_match(self._TARGET, target) or (target.lstrip("/") == "proc" and flags & MS_BIND == 0 and flags & 0x20):
            self.hit({"mount": "{} on {}".format(arg(call, "source", "from_path"), target), "flags": hex(flags),
                      "process": label(process)})
        return None


class TtyInjection(KernelSignature):
    """TIOCSTI pushes characters into a terminal's input as if typed: a
    command run in someone else's shell."""

    name = "linux_tty_injection"
    description = "Injects keystrokes into a terminal (TIOCSTI)"
    severity = 3
    categories = ["injection", "execution"]
    ttps = ["T1059", "T1055"]
    filter_apinames = {"ioctl"}

    def on_call(self, call, process):
        if u32(arg(call, "request")) == TIOCSTI:
            self.hit({"ioctl": "TIOCSTI", "process": label(process)})
        return None


class IoUringUsage(KernelSignature):
    """io_uring performs file and network I/O without a system call per
    operation, out of sight of syscall tracing ("Curing", 2025).
    A trace of an engine from before 2026-12-29 has these calls of 32-bit
    programs only: its x86-64 table stopped at statx (332)."""

    name = "linux_io_uring_usage"
    description = "Uses io_uring, which performs I/O without system calls a monitor would see"
    severity = 2
    categories = ["stealth"]
    ttps = ["T1562", "T1562.001", "T1106"]
    filter_apinames = {"io_uring_setup", "io_uring_enter", "io_uring_register"}

    def on_call(self, call, process):
        self.hit({"syscall": name(call), "process": label(process)})
        return None

