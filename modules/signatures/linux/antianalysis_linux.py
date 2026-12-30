# Linux anti-debugging, anti-VM and sandbox checks, from the kernel's side of
# DRAKVUF's trace. Probes count whether or not the file existed: looking
# for /proc/xen is the check, whatever the answer.

from modules.signatures.drakvuf_utils import (
    FdTable, KernelSignature, PathSignature, arg, compile_all, descendants, label, name, ok, path_of,
    plugin, s32, to_int, u32,
)


def _mark(who, cid):
    """mark_call's entry for a call of before, `who` its (pid, seqid)."""
    pid, seqid = who
    return {"type": "call", "pid": pid, "cid": cid, **({"seqid": seqid} if seqid is not None else {})}


class AntiDebugPtraceTraceme(KernelSignature):
    """PTRACE_TRACEME fails when a debugger is attached already, and once
    it succeeds no debugger can attach: the oldest Linux anti-debug check."""

    name = "linux_antidebug_ptrace_traceme"
    description = "Checks for a debugger with ptrace(PTRACE_TRACEME)"
    severity = 2
    categories = ["anti-debug"]
    ttps = ["T1622"]
    filter_apinames = {"ptrace", "__x64_sys_ptrace", "__ia32_sys_ptrace"}

    def on_call(self, call, process):
        request = str(arg(call, "request", "Type") or "")
        if request == "PTRACE_TRACEME":
            self.hit({"ptrace": "PTRACE_TRACEME", "process": label(process)})
        return None


class AntiDebugSelfPtrace(KernelSignature):
    """A process that attaches to its own parent or child: the
    fork-and-trace guard (nothing else can then attach), or nanomites."""

    name = "linux_antidebug_self_ptrace"
    description = "Attaches to its own parent or child with ptrace, so no debugger can"
    severity = 3
    categories = ["anti-debug"]
    ttps = ["T1622"]
    filter_apinames = {"ptrace", "__x64_sys_ptrace", "__ia32_sys_ptrace"}

    def on_call(self, call, process):
        request = str(arg(call, "request", "Type") or "")
        if request not in ("PTRACE_ATTACH", "PTRACE_SEIZE"):
            return None
        target = to_int(arg(call, "TargetPID", "pid"))
        pid = process.get("process_id")
        if target is not None and (target == process.get("parent_id") or target in descendants(self.results, pid)):
            self.hit({"ptrace": request, "target": target, "process": label(process)})
        return None


class AntiDebugProcfsChecks(PathSignature):
    """What a process reads of /proc to find a tracer: its parent's command
    line or executable (gdb, strace, a sandbox's agent), its own status
    (TracerPid). The status alone is common; the parent's files are not.
    A process that goes through everyone's entries -- pkill, killall, ps,
    a bot's killer -- reads its parent's among them and is not looking at
    its parent: linux_process_discovery's, not this."""

    name = "linux_antidebug_procfs_checks"
    description = "Inspects its parent process or its own tracer state in /proc (debugger detection)"
    severity = 2
    categories = ["anti-debug"]
    ttps = ["T1622", "T1057"]
    kinds = ("probe",)
    require_success = False
    paths = (r"^/proc/\d+/(?:cmdline|comm|exe|status|stat|environ|cwd)$",)
    # Processes whose entries one process looked at, from which it is a
    # walk of /proc rather than a look at its parent.
    WALK = 5

    def __init__(self, *args, **kwargs):
        PathSignature.__init__(self, *args, **kwargs)
        self.inspected = {}     # (pid, seqid) -> the pids whose entries it looked at
        self.checks = {}        # the same -> [(entry, call index)] on its parent

    def wanted(self, path, kind, call, process):
        if not PathSignature.wanted(self, path, kind, call, process) or self.fds.programs.process_tool(process.get("process_id")):
            return False
        pid, parent = (process.get("process_id"), self.seqid), process.get("parent_id")
        self.inspected.setdefault(pid, set()).add(path.split("/")[2])
        if parent not in (None, 0, 1) and path.startswith("/proc/{}/".format(parent)):
            entry = {"file": path, "operation": kind, "process": label(process)}
            if entry not in [e for e, _ in self.checks.setdefault(pid, [])]:
                self.checks[pid].append((entry, self.cid))
        # Decided at the end, when it is known whether this was a walk.
        return False

    def on_complete(self):
        for pid, checks in self.checks.items():
            if len(self.inspected.get(pid, ())) >= self.WALK:
                continue
            for entry, cid in checks[:self.MAX_DATA]:
                self.data.append(entry)
                self.data.append(_mark(pid, cid))
        return any("file" in e for e in self.data)


class AntiDebugTrapHandler(KernelSignature):
    """A handler installed for SIGTRAP: the program raises int3 itself and
    tells a debugger, which takes the trap, from no debugger."""

    name = "linux_antidebug_sigtrap_handler"
    description = "Installs a SIGTRAP handler (breakpoint-based debugger detection)"
    severity = 2
    categories = ["anti-debug"]
    ttps = ["T1622"]
    filter_apinames = {"rt_sigaction", "sigaction", "signal"}
    # A runtime or crash reporter that handles every signal (Go installs
    # handlers for all 65, crash reporters for every fatal one) handles
    # SIGTRAP with the rest; Mirai handles ten, SIGTRAP among them on purpose.
    GENERIC = 20

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.handled = {}
        self.traps = {}

    def on_call(self, call, process):
        signum = s32(arg(call, "signum", "sig"))
        # i386's signal(sig, handler): SIG_DFL and SIG_IGN are 0 and 1
        if signum is None or to_int(arg(call, "act", "handler")) in (0, 1, None) or not ok(call):
            return None
        pid = process.get("process_id"), self.seqid
        self.handled.setdefault(pid, set()).add(signum)
        if signum == 5:
            self.traps[pid] = (label(process), self.cid)
        return None

    def on_complete(self):
        for pid, (who, cid) in self.traps.items():
            if len(self.handled.get(pid, ())) < self.GENERIC:
                self.data.append({"handler": "SIGTRAP", "process": who})
                self.data.append(_mark(pid, cid))
        return any("handler" in e for e in self.data)


class AntiVmArtifacts(PathSignature):
    name = "linux_antivm_artifacts"
    description = "Checks for virtual machine or hypervisor artifacts (DMI strings, hypervisor nodes, virtual devices)"
    severity = 2
    categories = ["anti-vm"]
    ttps = ["T1497", "T1497.001"]
    kinds = ("probe",)
    require_success = False
    min_hits = 2
    paths = (r"^/sys/(?:class|devices/virtual)/dmi/id/(?:product_name|product_version|product_uuid|product_serial|sys_vendor|"
             r"board_vendor|board_name|board_serial|bios_vendor|bios_version|chassis_vendor|chassis_asset_tag|modalias)$",
             r"^/proc/scsi/scsi$", r"^/sys/hypervisor/", r"^/proc/xen(?:/|$)", r"^/dev/(?:vboxguest|vboxuser|vmci|xen/)",
             r"^/proc/vz(?:/|$)", r"^/proc/bc(?:/|$)", r"^/proc/ide/",
             r"^/sys/firmware/acpi/tables/", r"^/proc/device-tree/(?:hypervisor|compatible)", r"^/proc/sysinfo$",
             r"^/sys/module/(?:vboxguest|vboxsf|vmw_\w+|virtio\w*|xen\w*|hv_\w+|kvm\w*|qemu\w*)",
             r"^/sys/devices/system/clocksource/clocksource0/current_clocksource$", r"^/sys/bus/vmbus/",
             r"^/dev/disk/by-id/", r"^/usr/(?:s?bin|lib)/(?:VBox\w+|vmtoolsd|vmware-\w+|qemu-ga|xe-daemon|spice-vdagent)",
             r"^/etc/(?:vmware-tools|VBoxGuest|qemu-ga)")
    commands = (r"(?:^|[/\s])(?:systemd-detect-virt|virt-what|imvirt|dmidecode|lshw|hwinfo)\b",
                r"(?:^|[/\s])lspci\b", r"hostnamectl(?:\s+status)?\s*$",
                r"(?:cat|grep)\s+.*(?:/sys/class/dmi/id/|/proc/scsi/scsi|hypervisor)")

    def on_complete(self):
        return any("command" in e for e in self.entries()) or bool(self.over_threshold(self.min_hits))


class AntiVmCpuid(KernelSignature):
    """CPUID leaves from 0x40000000 are the hypervisor's (its vendor string,
    its features), its own at 0x40000100 or a later block where Hyper-V's
    come first: who looks for them goes on to 0x40010000. cpuidmon records
    each executed CPUID."""

    name = "linux_antivm_cpuid"
    description = "Queries the hypervisor's CPUID leaves"
    severity = 2
    categories = ["anti-vm"]
    ttps = ["T1497", "T1497.001"]
    filter_apinames = {"cpuid"}

    def on_call(self, call, process):
        leaf = u32(arg(call, "Leaf"))
        if leaf is not None and 0x40000000 <= leaf <= 0x400100FF:
            self.hit({"leaf": hex(leaf), "process": label(process)})
        return None


class AntiVmPortIo(KernelSignature):
    """iopl/ioperm give a process the I/O ports; outside device drivers'
    helpers that is VMware's backdoor port (0x5658, "VX") being asked."""

    name = "linux_antivm_port_io"
    description = "Requests direct I/O port access (iopl/ioperm), as for the VMware backdoor port check"
    severity = 2
    categories = ["anti-vm"]
    ttps = ["T1497", "T1497.001"]
    filter_apinames = {"iopl", "ioperm"}

    def on_call(self, call, process):
        start = u32(arg(call, "from"))
        if start is not None and start <= 0x5658 < start + (u32(arg(call, "num")) or 1):
            self.severity = 3
        self.hit({name(call): str(arg(call, "level", "from")), "process": label(process)})
        return None


class SandboxFingerprinting(PathSignature):
    """What tells a fresh VM from a used machine: uptime, memory, CPU count,
    load, input devices, a battery, thermal sensors, sound and graphics
    hardware. Each alone is ordinary; four distinct ones are a survey."""

    name = "linux_sandbox_fingerprinting"
    description = "Surveys uptime, hardware and input devices (sandbox detection)"
    severity = 1
    categories = ["anti-vm"]
    ttps = ["T1497", "T1497.001", "T1497.002"]
    kinds = ("probe",)
    require_success = False
    min_hits = 4
    paths = (r"^/proc/uptime$", r"^/proc/meminfo$", r"^/proc/stat$", r"^/proc/loadavg$", r"^/proc/bus/input/devices$",
             r"^/dev/input/", r"^/sys/class/(?:power_supply|thermal|hwmon|backlight|bluetooth|sound|drm|input|leds)/?",
             r"^/proc/acpi/", r"^/proc/asound/", r"^/sys/devices/system/cpu/(?:possible|present)$",
             r"^/sys/class/net/?$", r"^/var/log/wtmp$", r"^/home/?$")

    def on_complete(self):
        return bool(self.over_threshold(self.min_hits))


class LocaleGeofencing(PathSignature):
    name = "linux_locale_geofencing"
    description = "Checks the system's language or time zone (geofencing)"
    severity = 1
    categories = ["discovery"]
    ttps = ["T1614", "T1614.001"]
    kinds = ("probe",)
    require_success = False
    paths = (r"^/etc/timezone$", r"^/etc/default/locale$", r"^/etc/locale\.conf$", r"^/etc/sysconfig/(?:clock|i18n)$",
             r"^/var/lib/locales/supported\.d/")
    commands = (r"(?:^|[/\s])(?:locale|localectl|timedatectl)(?:\s+status)?\s*$", r"(?:cat|grep)\s+.*/etc/timezone")
