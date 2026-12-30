# Linux rootkits and kernel-level code: preload hijacking, kernel modules,
# eBPF programs, a new kernel loaded, physical memory.

import posixpath
import re

from modules.signatures.drakvuf_utils import (
    CommandSignature, FdTable, KernelSignature, PathSignature, any_match, arg, compile_all, env_values, exec_info, label,
    name, ok, plugin, resolve, to_int, u32,
)


class LdPreloadRootkit(PathSignature):
    """/etc/ld.so.preload is loaded into every dynamically linked program:
    the userland rootkits' hook point (Symbiote, OrBit, Kinsing's
    libsystem.so, Azazel, Jynx) for hiding files, processes and sockets."""

    name = "linux_ld_preload_rootkit"
    description = "Writes /etc/ld.so.preload, loading a library into every program (userland rootkit)"
    severity = 3
    confidence = 80
    categories = ["rootkit", "persistence", "stealth"]
    ttps = ["T1574", "T1574.006", "T1014"]
    kinds = ("write", "delete")
    paths = (r"^/etc/ld\.so\.preload$",)
    commands = (r"(?:echo|printf|cat|tee)\s+.*/etc/ld\.so\.preload",)


class LdPreloadEnvironment(KernelSignature):
    """A program started with LD_PRELOAD, LD_AUDIT or a library path in a
    temporary or hidden directory: code injected into it at load time.
    procmon prints these variables (sandboxd/data/procmon-envs.txt). Each
    name in them is taken for the file the loader opens, and a library the
    sample wrote is its own wherever it is."""

    name = "linux_ld_preload_environment"
    description = "Starts a program with LD_PRELOAD or LD_AUDIT set, or a library path in a temporary location"
    severity = 2
    categories = ["injection", "stealth"]
    ttps = ["T1574", "T1574.006"]
    filter_apinames = {"do_execveat_common"}
    _TEMP = compile_all((r"^/(?:tmp|var/tmp|dev/shm|run/user/\d+)/", r"/\.[^/]+/",))
    # Where an installed package's preload library lives: snap's launchers
    # preload their own (bindtextdomain.so) into every snapped program, and
    # stdbuf one from /usr/libexec.
    _SYSTEM = re.compile(r"^/(?:(?:snap|opt|system|system_ext|apex|vendor|product)|(?:usr/(?:local/)?)?lib(?:32|64|x32|exec)?)/")
    _LIBRARY = re.compile(r"\.so(?:\.[0-9.]+)?$")

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()
        self.from_cwd = {}      # temporary directory -> an exec that looks for libraries where it is started

    @staticmethod
    def _place(name, cwd):
        path = resolve(name, cwd)
        return "/" + path.lstrip("/") if path.startswith("/") else path

    def _ordinary(self, entry, cwd, directories, programs):
        """A preloaded library that is the system's or a package's."""
        if "/" not in entry:
            # A bare name (libmozsandbox.so) is looked up in the library
            # path, like any NEEDED library.
            return not any(programs._samples(directory + entry) for directory in directories)
        path = self._place(entry, cwd)
        # The loader puts more than one name for a $LIB, so what a `..` behind it leaves is not known
        return bool(self._SYSTEM.match(path)) and not programs._samples(path) and not ("$" in entry and ".." in entry)

    def on_call(self, call, process):
        info = exec_info(call)
        if not info:
            return None
        programs, cwd = self.running(call, process), info["cwd"]
        paths = [value for value in env_values(info["env"], "LD_LIBRARY_PATH") if value]
        directories = [self._place(e, cwd).rstrip("/") + "/" for value in paths for e in re.split("[:;]", value) if e]
        for var in ("LD_PRELOAD", "LD_AUDIT"):
            for value in env_values(info["env"], var):
                if not all(self._ordinary(e, cwd, directories, programs) for e in re.split(r"[:\s]+", value) if e):
                    self.severity = 3
                    self.hit({var: value, "image": info["image"], "process": label(process)})
        for value in paths:
            entry = {"LD_LIBRARY_PATH": value, "image": info["image"], "process": label(process)}
            elements = re.split("[:;]", value)
            if any(any_match(self._TEMP, self._place(e, cwd).rstrip("/") + "/") for e in elements if e):
                self.hit(entry)
            elif "" in elements and any_match(self._TEMP, (cwd or "") + "/") and len(self.from_cwd) < self.MAX_DATA:
                # An empty element is the working directory. `/opt/x/lib:$LD_LIBRARY_PATH` leaves one by
                # mistake, so it counts with a library of the sample's there (on_complete)
                self.from_cwd.setdefault(cwd, entry)
        return None

    def on_complete(self):
        if self.from_cwd:
            theirs = {posixpath.dirname(path) for path, writers in self.fds.programs.writers.items()
                      if None in writers and self._LIBRARY.search(path)}
            for cwd, entry in self.from_cwd.items():
                if cwd in theirs:
                    self.hit(entry, mark=False)
        return KernelSignature.on_complete(self)


class KernelModuleLoad(KernelSignature):
    name = "linux_kernel_module_load"
    description = "Loads a kernel module (init_module / finit_module, insmod or modprobe)"
    severity = 3
    confidence = 70
    categories = ["rootkit", "persistence"]
    ttps = ["T1547", "T1547.006", "T1014"]
    filter_apinames = {"init_module", "finit_module", "do_execveat_common", "open", "openat"}
    _COMMANDS = compile_all((r"(?:^|[/\s])insmod\s+\S+", r"(?:^|[/\s])modprobe\s+(?!-r)(?:-\S+\s+)*\S+", r"kmod\s+load"))
    _FILES = compile_all((r"^/etc/modules$", r"^/etc/modules-load\.d/", r"^/(?:usr/)?lib/modules-load\.d/",
                          r"^/etc/modprobe\.d/", r"^/(?:usr/)?lib/modprobe\.d/", r"^/(?:usr/)?lib/modules/[^/]+/.+\.ko(?:\.[xg]z|\.zst)?$"))

    def on_call(self, call, process):
        from modules.signatures.drakvuf_utils import file_events
        service = name(call)
        info = exec_info(call)
        if info is not None:
            if any_match(self._COMMANDS, info["cmdline"]) and "modprobe -r" not in info["cmdline"]:
                self.hit({"command": info["cmdline"], "process": label(process)})
        elif service in ("init_module", "finit_module"):
            self.hit({"syscall": service, "params": arg(call, "param_values"), "succeeded": ok(call),
                      "process": label(process)})
        else:
            for path, kind, done in file_events(call):
                if kind == "write" and done and any_match(self._FILES, path):
                    self.hit({"file": path, "process": label(process)})
        return None


class KernelModuleUnload(KernelSignature):
    name = "linux_kernel_module_unload"
    description = "Unloads a kernel module (delete_module or rmmod), possibly a security or monitoring one"
    severity = 2
    categories = ["stealth"]
    ttps = ["T1562", "T1562.001"]
    filter_apinames = {"delete_module", "do_execveat_common"}
    _COMMANDS = compile_all((r"(?:^|[/\s])(?:rmmod|modprobe\s+-r)\s+\S+",))

    def on_call(self, call, process):
        info = exec_info(call)
        if info is not None:
            if any_match(self._COMMANDS, info["cmdline"]):
                self.hit({"command": info["cmdline"], "process": label(process)})
        elif name(call) == "delete_module":
            self.hit({"module": arg(call, "name"), "process": label(process)})
        return None


class EbpfProgramLoad(KernelSignature):
    """bpf(BPF_PROG_LOAD) and the attaching commands: eBPF rootkits
    (LinkPro, TripleCross, ebpfkit, BPFDoor's successors) hook syscalls
    and network paths from inside the kernel. Pinning keeps them loaded
    after the process exits. The syscall plugin prints the command as a
    number, ebpfmon by name."""

    name = "linux_ebpf_program_load"
    description = "Loads or attaches an eBPF program in the kernel"
    severity = 2
    categories = ["rootkit", "stealth"]
    confidence = 60
    ttps = ["T1014", "T1562"]
    filter_apinames = {"bpf", "open", "openat", "mkdir"}
    _CMDS = {5: "BPF_PROG_LOAD", 6: "BPF_OBJ_PIN", 8: "BPF_PROG_ATTACH", 17: "BPF_RAW_TRACEPOINT_OPEN", 28: "BPF_LINK_CREATE"}
    _ATTACH_TYPES = ("KPROBE", "TRACEPOINT", "RAW_TRACEPOINT", "TRACING", "LSM", "XDP", "SCHED_CLS", "SOCKET_FILTER", "CGROUP")

    def on_call(self, call, process):
        from modules.signatures.drakvuf_utils import file_events
        service = name(call)
        if service == "bpf":
            if plugin(call) == "ebpfmon":
                command = str(arg(call, "Value") or "")
                prog_type = str(arg(call, "Type") or "")
            else:
                command = self._CMDS.get(to_int(arg(call, "cmd")), "")
                prog_type = ""
            if command in self._CMDS.values():
                # systemd and snap-confine load and pin cgroup programs; a
                # program hooking kernel functions or syscalls is a rootkit's.
                if any(t in prog_type for t in ("KPROBE", "LSM", "TRACING", "RAW_TRACEPOINT", "TRACEPOINT")) \
                        or command == "BPF_RAW_TRACEPOINT_OPEN":
                    self.severity = 3
                self.hit({"bpf": command, "program_type": prog_type or None, "process": label(process)})
            return None
        for path, kind, done in file_events(call):
            if kind == "write" and done and path.startswith("/sys/fs/bpf/"):
                self.hit({"pinned": path, "process": label(process)})
        return None


class KexecLoad(KernelSignature):
    name = "linux_kexec_load"
    description = "Loads a new kernel to boot into (kexec)"
    severity = 3
    categories = ["rootkit", "persistence"]
    confidence = 70
    ttps = ["T1542", "T1014"]
    filter_apinames = {"kexec_load", "kexec_file_load", "do_execveat_common"}
    _COMMANDS = compile_all((r"(?:^|[/\s])kexec\s+(?:-l|-p|--load|-e)",))

    def on_call(self, call, process):
        info = exec_info(call)
        if info is not None:
            if any_match(self._COMMANDS, info["cmdline"]):
                self.hit({"command": info["cmdline"], "process": label(process)})
        elif name(call) in ("kexec_load", "kexec_file_load"):
            self.hit({"syscall": name(call), "process": label(process)})
        return None


class PhysicalMemoryAccess(PathSignature):
    """/dev/mem, /dev/kmem, /dev/port and /proc/kcore: the kernel's and the
    machine's memory, which rootkits patch and dumpers read."""

    name = "linux_physical_memory_access"
    description = "Opens physical or kernel memory (/dev/mem, /dev/kmem, /proc/kcore)"
    severity = 3
    categories = ["rootkit"]
    confidence = 70
    ttps = ["T1014", "T1003"]
    kinds = ("read", "write")
    require_success = False
    paths = (r"^/dev/(?:mem|kmem|port)$", r"^/proc/kcore$", r"^/dev/crash$", r"^/sys/firmware/memmap/")
