# Linux privilege escalation and container escape, from the kernel's side
# of DRAKVUF's trace.

import posixpath
import re

from sandboxd.postprocessing.process_tree import cloned_pid
from modules.signatures.drakvuf_utils import (
    CLONE_NEWNS, CLONE_NEWUSER, OPEN_SERVICES, CommandSignature, FdTable, KernelSignature, PathSignature, any_match, arg, base, compile_all,
    env_values, exec_info, file_events, label, name, ok, open_flags, path_of, to_int, u32,
)

# Programs that are setuid-root by design: an exec of one that raises the
# effective uid is normal, where the system has them.
_SETUID_PLACES = re.compile(r"^/(?:usr|bin|sbin|lib\w*|opt|snap|system|system_ext|apex|vendor|product)/")
SETUID_PROGRAMS = frozenset((
    "sudo", "sudoedit", "su", "pkexec", "passwd", "chsh", "chfn", "newgrp", "gpasswd", "mount", "umount", "fusermount",
    "fusermount3", "ping", "ping6", "at", "crontab", "ssh-keysign", "dbus-daemon-launch-helper", "polkit-agent-helper-1",
    "Xorg.wrap", "Xorg", "unix_chkpwd", "pam_timestamp_check", "chrome-sandbox", "snap-confine", "ntfs-3g", "pppd",
    "traceroute6.iputils", "newuidmap", "newgidmap", "expiry", "chage", "wall", "write", "ssh-agent", "mtr-packet",
    "vmware-user-suid-wrapper", "doas", "staprun", "lxc-user-nic", "kismet_cap_linux_wifi", "exim4", "sendmail",
))


class PrivilegeEscalationExec(KernelSignature):
    """An exec that turned a non-root caller's effective uid into root
    (procmon's old and new credentials) for a program that is not one of
    the system's setuid tools: a setuid copy of a shell, a setuid program
    planted earlier, an exploit's payload, whatever it is called. (Not
    Programs.name, which is None for a program started with a library path of
    an application's: the loader takes none in a setuid program.)"""

    name = "linux_privilege_escalation_exec"
    description = "Gains root through an exec of a program that is not a standard setuid tool"
    severity = 3
    confidence = 80
    categories = ["privilege_escalation", "exploit"]
    ttps = ["T1068", "T1548", "T1548.001"]
    filter_apinames = {"do_execveat_common"}

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()

    def on_call(self, call, process):
        programs = self.running(call, process)
        info = exec_info(call)
        if not info or info["euid"] != 0 or info["oeuid"] in (None, 0):
            return None
        if base(info["image"]) in SETUID_PROGRAMS and _SETUID_PLACES.match(info["image"]) and not programs._samples(info["image"]):
            return None
        self.hit({"image": info["image"], "command": info["cmdline"], "euid_before": info["oeuid"], "process": label(process)})
        return None


class PwnKit(KernelSignature):
    """CVE-2021-4034: pkexec run with an empty argv, its environment
    carrying a GCONV_PATH (or CHARSET) that loads the attacker's library.
    GCONV_PATH is printed only when procmon-envs.txt lists it."""

    name = "linux_pwnkit_exploit"
    description = "Runs pkexec the way the PwnKit exploit does (CVE-2021-4034)"
    severity = 3
    confidence = 90
    categories = ["privilege_escalation", "exploit"]
    ttps = ["T1068"]
    filter_apinames = {"do_execveat_common"}

    def on_call(self, call, process):
        info = exec_info(call)
        if not info or base(info["image"]) != "pkexec":
            return None
        env = info["env"]
        if not info["cmdline"].strip() or any(env_values(env, "GCONV_PATH")) or any(env_values(env, "CHARSET")) \
                or any("pwnkit" in variable.lower() for variable in env):
            self.hit({"command": info["cmdline"] or "(empty argv)", "environment": ",".join(env), "process": label(process)})
        return None


class LooneyTunables(KernelSignature):
    """CVE-2023-4911: a setuid program started with a GLIBC_TUNABLES that
    overflows ld.so's parser (`glibc.malloc.mxfast=glibc.malloc.mxfast=...`)."""

    name = "linux_looney_tunables_exploit"
    description = "Starts a program with a malformed GLIBC_TUNABLES (Looney Tunables, CVE-2023-4911)"
    severity = 3
    confidence = 90
    categories = ["privilege_escalation", "exploit"]
    ttps = ["T1068"]
    filter_apinames = {"do_execveat_common"}

    def on_call(self, call, process):
        info = exec_info(call)
        for value in env_values(info["env"], "GLIBC_TUNABLES") if info else ():
            if value.count("=") > value.count(":") + 1 or len(value) > 512:
                self.hit({"GLIBC_TUNABLES": value[:120], "image": info["image"], "process": label(process)})
        return None


class SudoExploitation(CommandSignature):
    name = "linux_sudo_exploitation"
    description = "Runs sudo the way known sudo exploits do (Baron Samedit, runas -1, chroot NSS)"
    severity = 3
    confidence = 80
    categories = ["privilege_escalation", "exploit"]
    ttps = ["T1068", "T1548", "T1548.003"]
    commands = (r"sudoedit\s+-s\s+.*\\\s*$", r"sudoedit\s+-s\s+['\"]?\\", r"(?<!\S)(?!-)\S*sudo\s+(?:-\S+\s+)*-u\s*#-1",
                r"(?<!\S)(?!-)\S*sudo\s+(?:-\S+\s+)*-u\s*#4294967295", r"(?<!\S)(?!-)\S*sudo\s+(?:-\S+\s+)*(?:-R|--chroot)\s+\S+")


class DirtyPipe(KernelSignature):
    """CVE-2022-0847: a file the process may only read (a setuid program,
    /etc/passwd) opened read-only and spliced into a pipe, whose stale
    page flags then let a write to the pipe change the file's page cache.
    The pairing is by order, for an older engine's trace has no arguments of
    a splice: an open of such a file, a splice right after it on the same
    thread."""

    name = "linux_dirty_pipe_exploit"
    description = "Splices a protected read-only file into a pipe (Dirty Pipe pattern, CVE-2022-0847)"
    severity = 3
    confidence = 60
    categories = ["privilege_escalation", "exploit"]
    ttps = ["T1068"]
    filter_apinames = {"splice"} | OPEN_SERVICES
    _TARGETS = compile_all((r"^/etc/(?:passwd|shadow|sudoers|group)$", r"^/(?:usr/)?s?bin/(?:su|sudo|passwd|pkexec|mount|chsh|chfn|newgrp|gpasswd)$",
                            r"^/usr/lib/(?:openssh|dbus-1\.0)/"))

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.last = {}

    def on_call(self, call, process):
        thread = (process.get("process_id"), call.get("thread_id"))
        if name(call) == "splice":
            opened = self.last.pop(thread, None)
            if opened:
                self.hit({"file": opened, "process": label(process)})
            return None
        if ok(call) and not (open_flags(call) or 0) & 0o3:
            path = path_of(call) or ""
            if any_match(self._TARGETS, path):
                self.last[thread] = path
                return None
        self.last.pop(thread, None)
        return None


class UserNamespaceExploit(KernelSignature):
    """A new user namespace (unshare CLONE_NEWUSER) followed by a mount or
    a file-capability xattr, or by writing its own uid map: the setup of
    the namespace-based kernel exploits (OverlayFS CVE-2023-0386 and
    GameOver(lay), fsconfig CVE-2022-0185, cgroup release_agent). By unshare
    or by clone, and in the processes born into it: `unshare -Urm sh -c
    'mount ...'` mounts in a grandchild. The system's own programs that put
    themselves or a container in one are left out, not what they run."""

    name = "linux_user_namespace_exploit"
    description = "Creates a user namespace and mounts or sets file capabilities in it (namespace-based exploit setup)"
    severity = 2
    confidence = 60
    categories = ["privilege_escalation", "exploit"]
    ttps = ["T1068", "T1611"]
    filter_apinames = {"unshare", "mount", "fsopen", "setxattr", "lsetxattr", "fsetxattr", "setns", "kernel_clone",
                       "do_execveat_common"} | OPEN_SERVICES
    _BOXES = frozenset(("bwrap", "podman", "buildah", "crun", "runc", "rootlesskit", "firefox", "firefox-bin", "thunderbird",
                        "chrome", "chromium", "chromium-browser", "msedge", "brave", "opera"))

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()
        self.userns = set()     # (pid, seqid) of a process in one
        self.born = set()       # (pid, its parent's seqid) of one that began in it

    def on_call(self, call, process):
        program = self.running(call, process).name(process.get("process_id"))
        pid = process.get("process_id"), process.get("seqid")
        if (pid[0], process.get("parent_seqid")) in self.born:
            self.userns.add(pid)
        service = name(call)
        if service == "kernel_clone":
            child = cloned_pid({"NewPid": to_int(arg(call, "ProcessId", "NewPid"))}), pid[1]
            flags = str(arg(call, "Flags") or "")
            if child[0] is None or "CLONE_THREAD" in flags:
                return None
            if "CLONE_NEWUSER" in flags and program not in self._BOXES:
                self.hit({"clone": flags, "process": label(process)}, mark=False)
            (self.born.add if "CLONE_NEWUSER" in flags or pid in self.userns else self.born.discard)(child)
            return None
        if service == "unshare" and ok(call):
            flags = to_int(arg(call, "flags")) or 0
            if flags & CLONE_NEWUSER:
                self.userns.add(pid)
                self.hit({"unshare": hex(flags), "process": label(process)}, mark=False)
            return None
        if pid not in self.userns or program in self._BOXES:
            return None
        if service in ("mount", "fsopen"):
            fstype = str(arg(call, "filesystemtype", "fs_name") or "")
            self.severity = 3 if fstype in ("overlay", "fuse", "cgroup", "cgroup2") else self.severity
            self.hit({"mount": fstype or str(arg(call, "source")), "target": arg(call, "target"), "process": label(process)})
        elif service in ("setxattr", "lsetxattr", "fsetxattr"):
            attr = str(arg(call, "name") or "")
            if attr.startswith(("security.capability", "trusted.overlay")):
                self.severity = 3
                self.hit({"xattr": attr, "file": arg(call, "path"), "process": label(process)})
        else:
            for path, kind, done in file_events(call):
                if kind == "write" and path.endswith(("/uid_map", "/gid_map", "/setgroups")):
                    self.hit({"file": path, "process": label(process)})
        return None

    def on_complete(self):
        # The namespace alone is a sandboxing browser's; what follows in it is the setup.
        return any("unshare" not in e and "clone" not in e for e in self.entries())


class KernelExploitPrimitives(KernelSignature):
    """What kernel exploits are built from and ordinary programs seldom
    use: userfaultfd (to stall the kernel mid-copy), and sprays of
    msg_msg, keys, xattrs or pipes to shape the kernel heap."""

    name = "linux_kernel_exploit_primitives"
    description = "Uses kernel exploitation primitives (userfaultfd, kernel heap spraying)"
    severity = 2
    confidence = 60
    categories = ["privilege_escalation", "exploit"]
    ttps = ["T1068"]
    filter_apinames = {"userfaultfd", "msgsnd", "add_key", "keyctl", "setxattr", "pipe", "pipe2"} | OPEN_SERVICES
    SPRAY = 200

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.counts = {}

    def on_call(self, call, process):
        service = name(call)
        if service == "userfaultfd":
            self.severity = 3
            self.hit({"syscall": "userfaultfd", "process": label(process)})
            return None
        if service in OPEN_SERVICES:
            if (path_of(call) or "") != "/dev/ptmx":
                return None
            service = "ptmx"
        key = (process.get("process_id"), service)
        self.counts[key] = self.counts.get(key, 0) + 1 + (to_int(call.get("repeated")) or 0)
        return None

    def on_complete(self):
        for (pid, service), count in self.counts.items():
            if count >= self.SPRAY:
                self.data.append({"spray": service, "calls": count, "pid": pid})
        return bool(self.data)


class CapabilitiesAbuse(KernelSignature):
    name = "linux_capabilities_abuse"
    description = "Raises its own capabilities (capset, ambient capabilities)"
    severity = 2
    categories = ["privilege_escalation"]
    ttps = ["T1548", "T1134"]
    # Not capset: sandboxes call it to drop capabilities, and its arguments
    # are pointers the trace does not show.
    filter_apinames = {"prctl", "do_execveat_common"}
    _COMMANDS = compile_all((r"capsh\s+.*--(?:caps|addamb|inh)=", r"setpriv\s+.*--(?:ambient|inh)-caps\s+\+"))

    def on_call(self, call, process):
        info = exec_info(call)
        if info is not None:
            if any_match(self._COMMANDS, info["cmdline"]):
                self.hit({"command": info["cmdline"], "process": label(process)})
        elif str(arg(call, "option") or "") == "PR_CAP_AMBIENT" and u32(arg(call, "arg2")) == 2 and ok(call):
            self.hit({"prctl": "PR_CAP_AMBIENT_RAISE", "capability": u32(arg(call, "arg3")), "process": label(process)})
        return None


class ContainerEscape(PathSignature):
    """Ways out of a container to the host: the cgroup v1 release_agent,
    the host's namespaces entered through PID 1, the host's disk mounted,
    its root reached through /proc/1/root: written below, or made the root
    or the working directory. (A look at it is systemctl's and a package
    script's, to know whether they are in a chroot.)"""

    name = "linux_container_escape"
    description = "Attempts to escape a container to the host (release_agent, host namespaces, host disk)"
    severity = 3
    confidence = 70
    categories = ["privilege_escalation", "exploit"]
    ttps = ["T1611"]
    kinds = ("write",)
    paths = (r"/release_agent$", r"/notify_on_release$", r"^/proc/sysrq-trigger$", r"^/sys/kernel/uevent_helper$",
             r"^/proc/1/root/(?:etc|root|var/spool/cron|usr/bin|usr/sbin|bin|sbin)/")
    commands = (r"(?<!\S)(?!-)\S*nsenter\s+(?:-\S+\s+)*-t\s*1\b", r"docker\s+run\s+.*(?:--privileged|-v\s+/:/|--pid=host|--net=host)",
                r"(?:ctr|crictl|nerdctl)\s+.*(?:--privileged|run)\b.*/:/", r"chroot\s+/(?:host|mnt|hostfs)\b",
                r"mount\s+/dev/(?:sd|vd|nvme|xvd)\S*\s+/\S+", r"kubectl\s+.*(?:exec|run)\b.*--privileged")
    _INIT_ROOT = re.compile(r"/proc/1/(?:root|cwd)(?:/|$)")

    def __init__(self, *args, **kwargs):
        PathSignature.__init__(self, *args, **kwargs)
        self.filter_apinames = self.filter_apinames | {"chroot", "chdir"}

    def on_call(self, call, process):
        if name(call) in ("chroot", "chdir"):
            path = posixpath.normpath(str(arg(call, "path") or ""))
            if ok(call) and any(self._INIT_ROOT.match(p) for p in (path, path_of(call) or "")):
                self.hit({name(call): path, "process": label(process)})
            return None
        return PathSignature.on_call(self, call, process)


class PolkitDbusExploit(CommandSignature):
    """CVE-2021-3560: a D-Bus call to accountsservice that creates a user
    or sets a password, killed mid-way so polkit takes the caller for root."""

    name = "linux_polkit_dbus_exploit"
    description = "Asks accountsservice over D-Bus to create a user or set a password (polkit CVE-2021-3560 pattern)"
    severity = 3
    confidence = 70
    categories = ["privilege_escalation", "exploit"]
    ttps = ["T1068"]
    commands = (r"dbus-send\s+.*org\.freedesktop\.Accounts.*(?:CreateUser|SetPassword)",
                r"gdbus\s+call\s+.*org\.freedesktop\.Accounts.*(?:CreateUser|SetPassword)")
