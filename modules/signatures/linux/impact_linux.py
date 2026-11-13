# Linux impact: encryption, deletion, wiping, stopping services and the
# system, from the kernel's side of DRAKVUF's trace.

import posixpath
import re

from modules.signatures.drakvuf_utils import (
    BLK_WIPE, CommandSignature, EXIT_SERVICES, FdTable, KernelSignature, LINUX_REBOOT_CMD, LINUX_REBOOT_MAGIC1, PathSignature,
    RENAME_SERVICES, UNLINK_SERVICES, any_match, arg, compile_all, descendants, exec_info, file_events, label, name,
    ok, path_of, s32, to_int, u32,
)

_USER_DATA = re.compile(r"^(?:/home/|/root/|/srv/|/var/www/|/var/lib/(?:mysql|postgresql|docker)/|/opt/|/mnt/|/media/|/vmfs/)")
_SKIP_EXT = re.compile(r"\.(?:tmp|swp|lock|part|log|pid|cache)$|~$")


class RansomwareFileModifications(KernelSignature):
    """Many user files renamed to one new extension, or overwritten and
    then deleted: encryption in place or to a copy."""

    name = "linux_ransomware_file_modifications"
    description = "Renames or rewrites many user files in a pattern consistent with encryption"
    severity = 3
    confidence = 80
    categories = ["ransomware"]
    ttps = ["T1486"]
    filter_apinames = set(RENAME_SERVICES) | set(UNLINK_SERVICES) | {"open", "openat", "openat2", "chdir", "kernel_clone"}
    THRESHOLD = 20

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()
        self.extensions = {}
        self.rewritten = set()
        self.deleted_after_rewrite = set()

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        service = name(call)
        if not ok(call):
            return None
        if service in RENAME_SERVICES:
            old, new = str(arg(call, "oldpath") or ""), str(arg(call, "newpath") or "")
            if new.startswith(old + ".") and (_USER_DATA.match(old) or not old.startswith("/")):
                ext = new[len(old) + 1:]
                if 1 <= len(ext) <= 40 and "/" not in ext:
                    self.extensions.setdefault(ext, set()).add(old)
            return None
        for path, kind, done in file_events(call, self.fds.cwd.get(pid)):
            if not _USER_DATA.match(path) or _SKIP_EXT.search(path):
                continue
            if kind == "truncate":
                self.rewritten.add(path)
            elif kind == "delete":
                stem = posixpath.splitext(path)[0]
                if path in self.rewritten or stem in self.rewritten:
                    self.deleted_after_rewrite.add(path)
                else:
                    self.rewritten.discard(path)
        return None

    def on_complete(self):
        for ext, files in self.extensions.items():
            if len(files) >= self.THRESHOLD:
                self.data.append({"new_extension": ext, "files": len(files), "examples": sorted(files)[:5]})
        if len(self.rewritten) >= 3 * self.THRESHOLD:
            self.data.append({"files_rewritten": len(self.rewritten), "examples": sorted(self.rewritten)[:5]})
        if len(self.deleted_after_rewrite) >= self.THRESHOLD:
            self.data.append({"rewritten_then_deleted": len(self.deleted_after_rewrite)})
        return bool(self.data)


class RansomNote(PathSignature):
    name = "linux_ransom_note"
    description = "Writes the same ransom-note-like file into several directories"
    severity = 3
    confidence = 80
    categories = ["ransomware"]
    ttps = ["T1486", "T1491"]
    kinds = ("write",)
    paths = (r"/[^/]*(?:readme|read_me|how[_-]?to|decrypt|restore|recover|ransom|instruction|!+)[^/]*\.(?:txt|html?|hta|log)$",)
    _NAME = re.compile(r"(?:readme|read_me|how[_-]?to|decrypt|restore|recover|ransom|instruction)", re.I)

    def wanted(self, path, kind, call, process):
        return self._NAME.search(posixpath.basename(path)) is not None

    def on_complete(self):
        dirs = {}
        for entry in self.data:
            if "file" in entry:
                dirs.setdefault(posixpath.basename(entry["file"]).lower(), set()).add(posixpath.dirname(entry["file"]))
        notes = {n: d for n, d in dirs.items() if len(d) >= 3}
        if notes:
            self.data.append({"notes": {n: len(d) for n, d in notes.items()}})
        return bool(notes)


class EsxiVmTargeting(CommandSignature):
    """ESXi lockers (Babuk, LockBit Linux, BlackCat, Royal, Akira) stop the
    virtual machines before encrypting their disks."""

    name = "linux_esxi_vm_targeting"
    description = "Lists, stops or snapshots-away virtual machines with ESXi tools (ESXi ransomware)"
    severity = 3
    confidence = 80
    categories = ["ransomware"]
    ttps = ["T1486", "T1489", "T1490"]
    commands = (r"esxcli\s+(?:vm\s+process\s+(?:list|kill)|system\s+(?:settings|syslog|coredump))", r"vim-cmd\s+vmsvc/",
                r"vmdumper\s+-l", r"(?:\.vmdk|\.vmx|\.vmsn|\.vswp|/vmfs/volumes)")


class InhibitRecovery(CommandSignature):
    name = "linux_inhibit_recovery"
    description = "Deletes backups or snapshots, or disables recovery"
    severity = 3
    categories = ["ransomware", "wiper"]
    ttps = ["T1490"]
    commands = (r"(?:lvremove|lvchange\s+-an)\s+.*snap", r"btrfs\s+subvolume\s+delete", r"zfs\s+destroy", r"timeshift\s+--delete",
                r"snapper\s+delete", r"rm\s+(?:-\S+\s+)*.*(?:/var/backups|/backup|\.bak\b|/snapshots?)",
                r"vim-cmd\s+vmsvc/snapshot\.removeall", r"rm\s+(?:-\S+\s+)*/boot\b", r"grub-editenv\s+.*unset")


class MassDeletion(KernelSignature):
    name = "linux_mass_deletion"
    description = "Deletes a large number of files (data destruction)"
    severity = 3
    categories = ["wiper"]
    confidence = 70
    ttps = ["T1485"]
    filter_apinames = set(UNLINK_SERVICES) | {"do_execveat_common", "chdir", "kernel_clone"}
    THRESHOLD = 100
    _COMMANDS = compile_all((r"rm\s+(?:-\S+\s+)*-[a-zA-Z]*r[a-zA-Z]*f?\s+(?:--no-preserve-root\s+)?/(?:\s|\*|$)",
                             r"rm\s+.*--no-preserve-root", r"(?:shred|wipe|srm)\s+(?:-\S+\s+)*.*(?:-r|/home|/etc|/var)"))

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()
        self.deleted = set()

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        info = exec_info(call)
        if info is not None:
            if any_match(self._COMMANDS, info["cmdline"]):
                self.hit({"command": info["cmdline"], "process": label(process)})
            return None
        if name(call) in UNLINK_SERVICES and ok(call):
            path = path_of(call, self.fds.cwd.get(pid)) or ""
            if not path.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/proc/", "/run/")):
                self.deleted.add(path)
        return None

    def on_complete(self):
        if len(self.deleted) >= self.THRESHOLD:
            self.data.append({"files_deleted": len(self.deleted), "examples": sorted(self.deleted)[:10]})
        return bool(self.data)


class DiskWipe(KernelSignature):
    """A disk opened for writing as a block device, or discarded/zeroed
    with BLKDISCARD, BLKSECDISCARD or BLKZEROOUT: the partition table and
    file systems overwritten underneath."""

    name = "linux_disk_wipe"
    description = "Writes to or discards a disk's block device directly (disk wipe)"
    severity = 3
    confidence = 80
    categories = ["wiper"]
    ttps = ["T1561", "T1561.001", "T1561.002", "T1485"]
    filter_apinames = FdTable.APIS | {"ioctl", "do_execveat_common"}
    _DISK = re.compile(r"^/dev/(?:sd[a-z]+\d*|hd[a-z]+\d*|vd[a-z]+\d*|xvd[a-z]+\d*|nvme\d+n\d+(?:p\d+)?|mmcblk\d+(?:p\d+)?|dm-\d+|mapper/.+|md\d+|disk/by-\w+/.+)$")
    _COMMANDS = compile_all((r"dd\s+.*of=/dev/(?:sd|hd|vd|xvd|nvme|mmcblk|dm-|mapper/)", r"(?:shred|wipefs|blkdiscard|sgdisk\s+--zap-all)\s+.*/dev/",
                             r"mkfs(?:\.\w+)?\s+(?:-\S+\s+)*/dev/(?:sd|vd|nvme|xvd)", r"cat\s+/dev/(?:zero|urandom)\s*>\s*/dev/(?:sd|vd|nvme)"))

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        info = exec_info(call)
        service = name(call)
        if info is not None:
            if any_match(self._COMMANDS, info["cmdline"]):
                self.hit({"command": info["cmdline"], "process": label(process)})
        elif service in ("open", "openat", "openat2") and ok(call):
            path = path_of(call) or ""
            if self._DISK.match(path) and (to_int(arg(call, "flags")) or 0) & 0o3:
                self.hit({"device": path, "process": label(process)})
        elif service == "ioctl" and u32(arg(call, "request")) in BLK_WIPE:
            entry = self.fds.get(pid, arg(call, "fd")) or {}
            self.hit({"device": entry.get("path"), "ioctl": BLK_WIPE[u32(arg(call, "request"))], "process": label(process)})
        return None


class SystemShutdownReboot(KernelSignature):
    name = "linux_system_shutdown_reboot"
    description = "Reboots, halts or powers off the system"
    severity = 2
    categories = ["generic"]
    ttps = ["T1529"]
    filter_apinames = {"reboot", "do_execveat_common"} | FdTable.APIS | {"write"}
    _COMMANDS = compile_all((r"(?:^|[/\s])(?:reboot|halt|poweroff)(?:\s+-\S+)*\s*$", r"(?:^|[/\s])shutdown\s+(?:-\S+\s+)*(?:now|\+?\d+|-r|-h)",
                             r"(?:^|[/\s])init\s+[06]\s*$", r"systemctl\s+(?:reboot|poweroff|halt|kexec)", r"echo\s+[bo]\s*>\s*/proc/sysrq-trigger"))

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        service = name(call)
        info = exec_info(call)
        if info is not None:
            if any_match(self._COMMANDS, info["cmdline"]):
                self.hit({"command": info["cmdline"], "process": label(process)})
        elif service == "reboot" and u32(arg(call, "magic")) == LINUX_REBOOT_MAGIC1:
            cmd = LINUX_REBOOT_CMD.get(u32(arg(call, "cmd")))
            if cmd and cmd not in ("CAD_OFF", "CAD_ON"):
                self.hit({"reboot": cmd, "process": label(process)})
        elif service == "write":
            entry = self.fds.get(pid, arg(call, "fd")) or {}
            if entry.get("path") == "/proc/sysrq-trigger":
                self.hit({"file": "/proc/sysrq-trigger", "process": label(process)})
        return None


class KillsProcesses(KernelSignature):
    """SIGKILL or SIGTERM sent to many processes that are not its own
    children, or to every process (kill -1): a bot's killer clearing the
    device of competitors, or a wiper's last step."""

    name = "linux_kills_processes"
    description = "Kills many processes that are not its own (competitor killing or impact)"
    severity = 2
    categories = ["generic", "bot"]
    ttps = ["T1489", "T1562", "T1562.001"]
    filter_apinames = {"send_signal", "kill", "tgkill", "do_execveat_common"}
    THRESHOLD = 5
    _COMMANDS = compile_all((r"(?:pkill|killall)\s+-9\s", r"kill\s+-9\s+(?:-1|\$\(|`)", r"kill\s+-9\s+\d+\s+\d+\s+\d+"))

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.targets = {}

    def on_call(self, call, process):
        info = exec_info(call)
        if info is not None:
            if any_match(self._COMMANDS, info["cmdline"]):
                self.hit({"command": info["cmdline"], "process": label(process)})
            return None
        pid = process.get("process_id")
        service = name(call)
        if service == "send_signal":
            signal = to_int(arg(call, "Signal"))
            target = to_int(arg(call, "TargetPID"))
            target_name = arg(call, "TargetProcessName")
        else:
            signal = s32(arg(call, "sig"))
            target = s32(arg(call, "pid", "tgid"))
            target_name = None
            if service == "kill" and target == -1 and signal in (9, 15) and ok(call):
                self.hit({"kill": "-1 (every process)", "signal": signal, "process": label(process)})
                return None
        if signal not in (9, 15, 19) or target in (None, pid, 0) or target < 0:
            return None
        if target in descendants(self.results, pid) or target == process.get("parent_id"):
            return None
        self.targets.setdefault(target, target_name or "")
        return None

    def on_complete(self):
        if len(self.targets) >= self.THRESHOLD:
            self.data.append({"processes_signalled": len(self.targets),
                              "examples": ["{} {}".format(pid, n) for pid, n in sorted(self.targets.items())[:10]]})
        return bool(self.data)


class Daemonize(KernelSignature):
    """fork, setsid in the child, chdir("/") and stdio pointed at /dev/null
    or closed, the parent gone as soon as it has forked: a program
    detaching itself from the terminal and its parent, as a daemon or a
    bot does at start. The steps are spread over the fork -- chdir("/")
    before it, setsid after -- so a child starts with its parent's, and
    is reported for the ones it adds."""

    name = "linux_daemonize"
    description = "Detaches into the background as a daemon (fork, setsid, stdio to /dev/null or closed)"
    severity = 1
    categories = ["generic"]
    ttps = ["T1543"]
    filter_apinames = FdTable.APIS | {"setsid"} | EXIT_SERVICES
    # Calls of the ones seen here a parent may make between its fork and
    # its exit and still have "exited right after": closing what it had open.
    PARENT_CALLS = 4

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()
        self.steps = {}         # pid -> every step in effect for it, its parent's included
        self.own = {}           # pid -> the steps it took itself
        self.closed = {}        # pid -> which of fds 0, 1, 2 it closed
        self.forked = {}        # pid -> [children, calls since the last fork]
        self.labels = {}

    def _step(self, pid, step):
        # One its parent took already is in effect, not taken again: a
        # daemon's child closing fd 0 closes a socket that landed there.
        steps = self.steps.setdefault(pid, set())
        if step not in steps:
            steps.add(step)
            self.own.setdefault(pid, set()).add(step)

    def on_call(self, call, process):
        pid = process.get("process_id")
        service = name(call)
        # stdio from before the trace is in no table; a file or socket the
        # process opened onto 0-2 itself is
        inherited_stdio = service == "close" and self.fds.get(pid, arg(call, "fd")) is None
        self.fds.feed(call, pid)
        self.labels[pid] = label(process)
        since = self.forked.get(pid)
        if service == "kernel_clone":
            child = to_int(arg(call, "ProcessId", "NewPid"))
            if child is None or child == pid or "CLONE_THREAD" in str(arg(call, "Flags") or ""):
                return None
            # The session, the working directory and stdio are inherited.
            self.steps.setdefault(child, set()).update(self.steps.get(pid, ()))
            self.forked[pid] = [(since[0] if since and since[1] == 0 else []) + [child], 0]
            return None
        if service in EXIT_SERVICES:
            # a thread's exit is not the process's
            if since and str(call.get("thread_id")) in (str(pid), "None") and since[1] <= self.PARENT_CALLS:
                for child in since[0]:
                    self.steps.setdefault(child, set()).add("parent exited after fork")
            self.forked.pop(pid, None)
            return None
        if since:
            since[1] += 1
        if service == "setsid" and ok(call):
            self._step(pid, "setsid")
        elif service == "chdir" and ok(call) and self.fds.cwd.get(pid) == "/":
            self._step(pid, "chdir /")
        elif service in ("dup2", "dup3") and ok(call):
            entry = self.fds.get(pid, arg(call, "newfd")) or {}
            if entry.get("path") == "/dev/null" and s32(arg(call, "newfd")) in (0, 1, 2):
                self._step(pid, "stdio /dev/null")
        elif inherited_stdio and ok(call) and s32(arg(call, "fd")) in (0, 1, 2):
            closed = self.closed.setdefault(pid, set())
            closed.add(s32(arg(call, "fd")))
            if len(closed) == 3:
                self._step(pid, "stdio closed")
        return None

    def on_complete(self):
        for pid, own in sorted(self.own.items()):
            steps = self.steps.get(pid, set())
            # A new session and at least one more step, one of them its
            # own: a process that inherited them all is the daemon's child.
            if own and "setsid" in steps and len(steps) >= 2:
                self.data.append({"steps": ", ".join(sorted(steps)), "process": self.labels.get(pid, pid)})
        return bool(self.data)


class ServiceStop(CommandSignature):
    """Databases, web servers, backups and virtualization stopped together:
    the files they hold open are then free to encrypt or delete."""

    name = "linux_service_stop"
    description = "Stops database, web, backup or virtualization services"
    severity = 2
    categories = ["ransomware"]
    confidence = 60
    ttps = ["T1489"]
    commands = (r"(?:systemctl|service|rc-service|/etc/init\.d/)\s*(?:\S+\s+)*(?:stop|disable|kill)\s+.*"
                r"(?:mysql|mariadb|postgres|mongod|redis|elasticsearch|oracle|nginx|apache2|httpd|docker|containerd|"
                r"libvirtd|vmware|xen|backup|bacula|veeam|rsync|samba|smbd|nfs)",
                r"(?:pkill|killall)\s+.*(?:mysqld|postgres|mongod|redis-server|java|qemu|vmx)")


class TimeTampering(KernelSignature):
    name = "linux_time_tampering"
    description = "Sets the system clock"
    severity = 1
    categories = ["stealth"]
    ttps = ["T1070", "T1070.006"]
    filter_apinames = {"settimeofday", "clock_settime", "adjtimex", "clock_adjtime", "do_execveat_common"}
    _COMMANDS = compile_all((r"(?:^|[/\s])date\s+(?:-s|--set)", r"hwclock\s+--(?:set|systohc)", r"timedatectl\s+set-time"))

    def on_call(self, call, process):
        info = exec_info(call)
        if info is not None:
            if any_match(self._COMMANDS, info["cmdline"]):
                self.hit({"command": info["cmdline"], "process": label(process)})
        elif name(call) in ("settimeofday", "clock_settime") and ok(call):
            self.hit({"syscall": name(call), "process": label(process)})
        return None
