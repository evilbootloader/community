# Linux discovery, from the kernel's side of DRAKVUF's trace. Most of these
# are low-severity on their own: a survey, counted by distinct sources.

from modules.signatures.drakvuf_utils import (
    HOME, FdTable, KernelSignature, PathSignature, CommandSignature, arg, compile_all, any_match, endpoint,
    ip_kind, label, name, ok, path_of, payload, process_tool, ret, to_int,
)


class _Survey(PathSignature):
    """Distinct files and commands, matched at `min_hits`."""

    name = None     # a base: never loaded (RunSignatures._should_load_signature)
    kinds = ("probe",)
    require_success = False
    severity = 1
    categories = ["discovery"]

    def on_complete(self):
        return bool(self.over_threshold(self.min_hits))


class SystemInfoDiscovery(_Survey):
    name = "linux_system_info_discovery"
    description = "Collects operating system, kernel, hardware and host identity information"
    ttps = ["T1082"]
    min_hits = 3
    paths = (r"^/etc/(?:os-release|lsb-release|issue|issue\.net|debian_version|redhat-release|centos-release|"
             r"system-release|alpine-release|arch-release|SuSE-release|hostname|machine-id)$", r"^/usr/lib/os-release$",
             r"^/proc/(?:version|cpuinfo|sys/kernel/(?:osrelease|ostype|version|hostname))$", r"^/var/lib/dbus/machine-id$",
             r"^/sys/class/dmi/id/product_uuid$", r"^/proc/sys/kernel/random/boot_id$", r"^/system/build\.prop$")
    commands = (r"(?:^|[/\s])uname(?:\s+-\S+)*\s*$", r"(?:^|[/\s])(?:hostnamectl|lscpu|lsb_release|arch|nproc|getconf)\b",
                r"(?:^|[/\s])hostname(?:\s+-\S+)?\s*$", r"(?:cat|grep|head)\s+.*(?:/etc/\S*release|/proc/version|/proc/cpuinfo)")


class NetworkConfigDiscovery(_Survey):
    name = "linux_network_config_discovery"
    description = "Collects network interfaces, addresses, routes, neighbours and connections"
    ttps = ["T1016", "T1049"]
    min_hits = 2
    paths = (r"^/proc/net/(?:route|tcp6?|udp6?|arp|dev|if_inet6|unix|fib_trie|raw6?|wireless|ipv6_route)$",
             r"^/proc/self/net/(?:route|tcp6?|udp6?|arp|dev)$", r"^/sys/class/net/[^/]+/(?:address|operstate|carrier)$",
             r"^/etc/network/interfaces$", r"^/etc/netplan/", r"^/etc/NetworkManager/system-connections/?$")
    commands = (r"(?:^|[/\s])(?:ifconfig|iwconfig|iwlist|nmcli|arp|route|netstat|ss|ip)\b(?!\S)",
                r"(?:cat|grep)\s+.*/proc/net/")


class LocalAddressDiscovery(KernelSignature):
    """A UDP socket "connected" to a public address is never sent on: the
    kernel picks the source address for it, which getsockname then tells.
    Bots (Mirai's util_local_addr) learn their outbound address this way,
    typically against 8.8.8.8:53."""

    name = "linux_local_address_discovery"
    description = "Learns its outbound IP address by connecting a UDP socket it never sends on"
    severity = 1
    categories = ["discovery"]
    ttps = ["T1016"]
    filter_apinames = {"connect", "sock_sendmsg", "sendto", "sendmsg", "getsockname", "close"} | FdTable.APIS

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()
        self.candidates = {}    # (pid, fd) -> endpoint, connected and not yet sent on

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        service = name(call)
        fd = arg(call, "sockfd", "fd")
        if service == "connect":
            entry = self.fds.get(pid, fd) or {}
            if str(entry.get("protocol") or "").upper() == "UDP" and ip_kind(entry.get("remoteip")) == "public":
                self.candidates[(pid, str(fd))] = "{}:{}".format(entry.get("remoteip"), entry.get("remoteport"))
        elif service in ("sendto", "sendmsg", "close"):
            self.candidates.pop((pid, str(fd)), None)
        elif service == "getsockname" and (pid, str(fd)) in self.candidates:
            self.hit({"udp_connect": self.candidates.pop((pid, str(fd))), "process": label(process)})
        return None


class ProcessDiscovery(KernelSignature):
    """/proc listed and other processes' command lines, executables or
    status read: what a killer of competing malware does (Mirai's
    killer.c), and what ps does. Five distinct processes looked at."""

    name = "linux_process_discovery"
    description = "Enumerates running processes through /proc"
    severity = 1
    categories = ["discovery"]
    ttps = ["T1057"]
    filter_apinames = FdTable.APIS | {"getdents64", "getdents", "readlink", "readlinkat", "do_execveat_common"}
    _COMMANDS = compile_all((r"(?:^|[/\s])(?:ps|pgrep|pidof|pstree|top\s+-b)\b",))

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()
        self.listed = set()
        self.pids = {}
        self.labels = {}

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        service = name(call)
        if service in ("getdents64", "getdents"):
            entry = self.fds.get(pid, arg(call, "fd")) or {}
            if entry.get("path") in ("/proc", "/proc/"):
                self.listed.add(pid)
            return None
        info_cmd = None
        if service == "do_execveat_common":
            info_cmd = str(arg(call, "CommandLine") or "")
            if any_match(self._COMMANDS, info_cmd):
                self.hit({"command": info_cmd, "process": label(process)})
            return None
        path = path_of(call, self.fds.cwd.get(pid)) if service not in FdTable.APIS or service.startswith("open") else None
        if not path:
            return None
        parts = path.split("/")
        if len(parts) >= 4 and parts[1] == "proc" and parts[2].isdigit() and int(parts[2]) != pid \
                and parts[3] in ("cmdline", "comm", "exe", "stat", "status", "maps", "cwd"):
            self.pids.setdefault(pid, {}).setdefault(parts[2], path)
            self.labels[pid] = label(process)
        return None

    def on_complete(self):
        for pid, seen in self.pids.items():
            if len(seen) >= 5:
                self.data.append({"process": self.labels[pid], "processes_inspected": len(seen),
                                  "proc_listed": pid in self.listed, "examples": sorted(seen.values())[:10]})
                if pid in self.listed:
                    self.severity = 2
        return bool(self.data) or bool(self.hits())


class ProcKillerScan(KernelSignature):
    """/proc walked again and again by one process, each time through
    other processes' exe links, command lines or stat: the loop of a bot's
    killer (Mirai's killer.c and every descendant's), which finds
    competing malware and whatever holds the ports it wants, and of a
    watchdog guarding its own processes. ps, top, pgrep and their kin walk
    /proc too -- once per run, or by a name this leaves out."""

    name = "linux_proc_killer_scan"
    description = "Sweeps /proc repeatedly, inspecting every process's executable or command line (competitor killer or watchdog loop)"
    severity = 3
    categories = ["bot", "discovery"]
    ttps = ["T1057", "T1489"]
    filter_apinames = FdTable.APIS | {"getdents64", "getdents", "readdir", "readlink", "readlinkat"}
    SWEEPS = 5
    PIDS = 20
    _OPENS = frozenset(("open", "openat", "openat2", "readlink", "readlinkat"))
    _FILES = frozenset(("cmdline", "stat", "status", "maps", "comm"))

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()
        self.opened = {}        # pid -> times /proc was opened
        self.listed = {}        # pid -> times a listing of /proc reached its end
        self.exes = {}          # pid -> the pids whose exe it resolved or opened
        self.others = {}        # pid -> the pids whose cmdline, stat... it opened
        self.labels = {}

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        if process_tool(process):
            return None
        service = name(call)
        times = 1 + (to_int(call.get("repeated")) or 0)
        if service in ("getdents64", "getdents", "readdir"):
            # 0 is the end of the directory: one whole pass over it, for a
            # process that rewinds an fd it keeps instead of reopening
            if ret(call) == 0 and (self.fds.get(pid, arg(call, "fd")) or {}).get("path") == "/proc":
                self.listed[pid] = self.listed.get(pid, 0) + times
            return None
        if service not in self._OPENS:
            return None
        # i386 and static programs say open/readlink, x64 libcs openat/readlinkat
        path = path_of(call, self.fds.cwd.get(pid)) or ""
        if path == "/proc":
            if service.startswith("open") and ok(call):
                self.opened[pid] = self.opened.get(pid, 0) + times
                self.labels[pid] = label(process)
            return None
        parts = path.split("/")
        # whether it is there or not: a kernel thread's exe is ENOENT
        if len(parts) == 4 and parts[1] == "proc" and parts[2].isdigit() and int(parts[2]) != pid:
            if parts[3] == "exe":
                self.exes.setdefault(pid, set()).add(parts[2])
            elif parts[3] in self._FILES and service.startswith("open"):
                self.others.setdefault(pid, set()).add(parts[2])
            self.labels[pid] = label(process)
        return None

    def on_complete(self):
        for pid in sorted(self.labels):
            sweeps = max(self.opened.get(pid, 0), self.listed.get(pid, 0))
            exes, others = len(self.exes.get(pid, ())), len(self.others.get(pid, ()))
            if sweeps < self.SWEEPS or max(exes, others) < self.PIDS:
                continue
            self.data.append({"process": self.labels[pid], "proc_sweeps": sweeps, "exe_links_of_processes": exes,
                              "cmdline_or_stat_of_processes": others})
        return bool(self.data)


class UserDiscovery(_Survey):
    """passwd is read by every lookup of a user name (curl's and wget's
    for the home directory, ls -l's for an owner), so it counts, and is
    listed, only for a process with something else: the login records,
    the group file, or a command. And these are files to read: rm's stat
    of the wtmp it deletes is log tampering, not a look at who logged in."""

    name = "linux_user_discovery"
    description = "Enumerates users, groups and logged-in sessions"
    ttps = ["T1033", "T1087", "T1087.001"]
    kinds = ("read",)
    min_hits = 2
    paths = (r"^/(?:var/)?run/utmp$", r"^/var/log/(?:wtmp|lastlog|btmp)$", r"^/etc/group$", r"^/etc/sudoers$",
             r"^/home/?$", r"^/etc/passwd$")
    commands = (r"(?:^|[/\s])(?:whoami|id|w|who|users|last|lastlog|finger|getent\s+(?:passwd|group|shadow))\b",
                r"(?:cat|grep|awk|cut)\s+.*/etc/(?:passwd|group|sudoers)")

    def on_complete(self):
        if not any("command" in e for e in self.data) and \
                not self.over_threshold(self.min_hits, ignore=("/etc/passwd",)):
            return False
        # passwd alone says nothing of its reader: drop it, and its call mark
        others = {e.get("process") for e in self.data if e.get("command") or e.get("file") not in (None, "/etc/passwd")}
        kept, skip = [], False
        for entry in self.data:
            if entry.get("type") == "call":
                if not skip:
                    kept.append(entry)
                continue
            skip = entry.get("file") == "/etc/passwd" and entry.get("process") not in others
            if not skip:
                kept.append(entry)
        self.data[:] = kept
        return True


class SecuritySoftwareDiscovery(_Survey):
    name = "linux_security_software_discovery"
    description = "Looks for installed security, EDR or monitoring software"
    severity = 2
    ttps = ["T1518", "T1518.001"]
    paths = (r"^/opt/(?:CrowdStrike|carbonblack|sentinelone|SentinelOne|microsoft/mdatp|sophos-spl|eset|kaspersky|Symantec|"
             r"McAfee|traps|cortex|ds_agent|Tanium|qualys|rapid7|nessus_agent|cylance|bitdefender|osquery|wazuh|threatstack|"
             r"lacework|sysdig|cybereason|fireeye|trendmicro|f-secure|drweb|elastic)",
             r"^/usr/local/(?:aegis|qcloud|cloudmonitor|yunjing|hostguard)", r"^/var/ossec", r"^/etc/(?:falco|osquery|ossec|wazuh|audit)/",
             r"^/etc/init\.d/(?:aegis|falcon|osquery|wazuh|auditd|clamav)", r"^/usr/bin/(?:falcon|osqueryi|clamscan|rkhunter|chkrootkit)$")
    commands = (r"(?:ps|pgrep|pidof|grep|systemctl\s+(?:status|is-active))\s+.*(?:falcon|osquery|wazuh|ossec|auditd|sentinel|"
                r"mdatp|clamd|sysdig|aegis|AliYunDun|YunJing|cbagent|elastic-agent|tracee|falco)",
                r"(?:getenforce|sestatus|aa-status|apparmor_status)\b")


class ContainerDiscovery(_Survey):
    name = "linux_container_discovery"
    description = "Checks whether it runs in a container or a Kubernetes pod"
    ttps = ["T1613", "T1497"]
    paths = (r"^/\.dockerenv$", r"^/run/\.containerenv$", r"^/proc/1/(?:cgroup|sched|environ|mountinfo)$",
             r"^/var/run/secrets/kubernetes\.io/?$", r"^/proc/self/mountinfo$")
    commands = (r"systemd-detect-virt\s+(?:-c|--container)", r"(?:cat|grep)\s+.*/proc/1/cgroup", r"(?:kubectl|crictl|docker)\s+(?:ps|info|version)")

    def on_complete(self):
        return bool(self.over_threshold(1, ignore=("/proc/self/mountinfo",)))


class SuidEnumeration(CommandSignature):
    name = "linux_suid_enumeration"
    description = "Searches for setuid/setgid programs or file capabilities (privilege escalation reconnaissance)"
    severity = 2
    categories = ["discovery"]
    ttps = ["T1083", "T1548", "T1548.001"]
    commands = (r"find\s+.*-perm\s+(?:-|/|\+)?(?:[246]000|u=s|g=s|-u=s|/u=s)", r"getcap\s+-r\b",
                r"(?:linpeas|linenum|lse|linux-exploit-suggester|les)\.sh", r"sudo\s+-l\b", r"pspy\d*\b")


class KernelExploitRecon(_Survey):
    """Kernel symbol addresses (/proc/kallsyms, System.map), the kernel's
    build configuration and loaded modules: what a kernel exploit or an
    LKM rootkit reads before it starts."""

    name = "linux_kernel_exploit_recon"
    description = "Reads kernel symbol addresses or build configuration (kernel exploit or rootkit preparation)"
    severity = 2
    ttps = ["T1068", "T1082", "T1014"]
    paths = (r"^/proc/kallsyms$", r"^/boot/System\.map", r"^/boot/config-", r"^/proc/config\.gz$", r"^/sys/kernel/notes$",
             r"^/proc/sys/kernel/(?:kptr_restrict|unprivileged_userns_clone|unprivileged_bpf_disabled)$",
             r"^/sys/kernel/btf/vmlinux$", r"^/proc/modules$")
    commands = (r"(?:^|[/\s])(?:linux-exploit-suggester(?:-2)?(?:\.(?:sh|pl))?|les\.sh)\b",
                r"(?:cat|grep)\s+.*(?:/proc/kallsyms|System\.map)")

    def on_complete(self):
        return bool(self.over_threshold(1, ignore=("/proc/modules",)))


class FileDiscovery(KernelSignature):
    """Directory listings across the file system (getdents64 on fifty or
    more directories): a stealer looking for documents and keys, a
    ransomware or wiper walking the disk."""

    name = "linux_file_discovery"
    description = "Walks the file system, listing many directories"
    severity = 1
    categories = ["discovery"]
    ttps = ["T1083"]
    filter_apinames = FdTable.APIS | {"getdents64", "getdents"}
    THRESHOLD = 50

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()
        self.dirs = {}
        self.labels = {}

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        if name(call) in ("getdents64", "getdents"):
            path = (self.fds.get(pid, arg(call, "fd")) or {}).get("path")
            if path and not path.startswith(("/proc", "/sys", "/dev", "/usr/lib", "/usr/share", "/lib", "/etc/ld.so")):
                self.dirs.setdefault(pid, set()).add(path)
                self.labels[pid] = label(process)
        return None

    def on_complete(self):
        for pid, dirs in self.dirs.items():
            if len(dirs) >= self.THRESHOLD:
                under_home = sum(1 for d in dirs if d.startswith(("/home", "/root")))
                self.data.append({"process": self.labels[pid], "directories_listed": len(dirs), "under_home": under_home,
                                  "examples": sorted(dirs)[:10]})
        return bool(self.data)


class SoftwareDiscovery(_Survey):
    name = "linux_software_discovery"
    description = "Lists installed packages or services"
    ttps = ["T1518", "T1007"]
    paths = (r"^/var/lib/dpkg/status$", r"^/var/lib/rpm/(?:Packages|rpmdb\.sqlite)$", r"^/var/lib/pacman/local/?$")
    commands = (r"dpkg\s+(?:-l|--list|--get-selections)", r"rpm\s+-q[a]", r"apt\s+list\s+--installed", r"snap\s+list",
                r"systemctl\s+list-(?:units|unit-files)", r"service\s+--status-all", r"chkconfig\s+--list")


class DomainDiscovery(_Survey):
    name = "linux_domain_discovery"
    description = "Looks up Active Directory or Kerberos realm configuration"
    ttps = ["T1482", "T1087", "T1087.002"]
    paths = (r"^/etc/krb5\.conf$", r"^/etc/sssd/sssd\.conf$", r"^/etc/samba/smb\.conf$", r"^/var/lib/sss/pubconf/")
    commands = (r"(?:realm\s+(?:list|discover)|adcli\s+info|net\s+ads|ldapsearch|wbinfo|klist)\b",)


class PublicIpLookup(KernelSignature):
    """What-is-my-IP services, named in a DNS question, an HTTP Host or a
    TLS server name the process sent, or on a command line."""

    name = "linux_public_ip_lookup"
    description = "Looks up its public IP address through an IP echo service"
    severity = 2
    categories = ["discovery", "network"]
    ttps = ["T1016", "T1016.001"]
    filter_apinames = {"sock_sendmsg", "do_execveat_common"}
    DOMAINS = ("icanhazip.com", "ifconfig.me", "ifconfig.co", "ipinfo.io", "api.ipify.org", "ipify.org", "checkip.amazonaws.com",
               "ipecho.net", "wtfismyip.com", "myexternalip.com", "ident.me", "ip-api.com", "ipapi.co", "ip.sb",
               "myip.opendns.com", "checkip.dyndns.org", "whatismyipaddress.com", "api.myip.com", "ipwho.is",
               "ifcfg.me", "l2.io", "ip4.seeip.org", "geoplugin.net", "freegeoip.app", "iplocation.net", "ipv4.icanhazip.com")

    def on_call(self, call, process):
        from modules.signatures.drakvuf_utils import contacted_names, domain_in
        if name(call) == "do_execveat_common":
            cmdline = str(arg(call, "CommandLine") or "")
            for domain in self.DOMAINS:
                if domain in cmdline:
                    self.hit({"command": cmdline, "process": label(process)})
                    break
            return None
        for host, how in contacted_names(call):
            if domain_in(host, self.DOMAINS):
                self.hit({"domain": host, "via": how, "process": label(process)})
        return None
