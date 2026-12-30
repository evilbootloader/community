# Linux lateral movement: SSH with keys and host lists found on the box,
# and a program that copies itself to other hosts.

from modules.signatures.drakvuf_utils import (
    CommandSignature, FdTable, KernelSignature, PathSignature, SENDFILE_SERVICES, any_match, arg, compile_all,
    endpoint, exec_info, ip_kind, label, name, ok, path_of, to_int,
)


class SshLateralMovement(CommandSignature):
    """SSH run non-interactively against other hosts with found keys, or
    over hosts read from known_hosts and the history (TeamTNT, Outlaw,
    FritzFrog, the SSH worms)."""

    name = "linux_ssh_lateral_movement"
    description = "Runs SSH or SCP non-interactively to other hosts (lateral movement)"
    severity = 3
    categories = ["lateral"]
    confidence = 70
    ttps = ["T1021", "T1021.004", "T1570"]
    commands = (r"ssh\s+.*-o\s*['\"]?(?:StrictHostKeyChecking=no|BatchMode=yes|UserKnownHostsFile=/dev/null)",
                r"(?<!\S)(?!-)\S*ssh\s+(?:-\S+\s+)*?-i\s+\S.*\s(?=\S+@\S)\S++\s+['\"]?(?:curl|wget|sh|bash|\(|echo)",
                r"sshpass\s+-[pfe]", r"(?:awk|grep|cut|cat)\s+.*known_hosts.*\|\s*.*ssh",
                r"for\s+\w+\s+in\s+.*(?:known_hosts|\.bash_history|/etc/hosts).*ssh", r"ssh-copy-id\s",
                r"scp\s+(?:-\S+\s+)*(?:/proc/self/exe|\$0|/tmp/\S+)\s+\S[^\s@]*+@\S[^\s:]*+:")


class KnownHostsAccess(PathSignature):
    name = "linux_known_hosts_access"
    description = "Reads SSH known hosts or client configuration (targets for lateral movement)"
    severity = 2
    categories = ["discovery", "lateral"]
    ttps = ["T1018", "T1021", "T1021.004"]
    kinds = ("read",)
    require_success = False
    paths = (r"/\.ssh/(?:known_hosts2?|config)$", r"^/etc/ssh/ssh_known_hosts$")

    def wanted(self, path, kind, call, process):
        # ssh itself reads these; a sample's own process doing so is the finding.
        return self.fds.programs.name(process.get("process_id")) not in ("ssh", "scp", "sftp", "ssh-keygen") and \
            PathSignature.wanted(self, path, kind, call, process)


class SelfPropagation(KernelSignature):
    """A process that read its own executable and sent a comparable amount
    of data to another host: the program copying itself over the network (a
    worm), or uploading itself. In whichever order: the sends a sendfile
    makes are in the trace before the call, which is there at its return."""

    name = "linux_self_propagation"
    description = "Reads its own executable and sends it to another host (worm propagation)"
    severity = 3
    confidence = 60
    categories = ["lateral", "network"]
    ttps = ["T1570", "T1105"]
    filter_apinames = FdTable.APIS | {"read", "pread64", "sock_sendmsg"} | SENDFILE_SERVICES

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()
        self.read_self = {}
        self.sent = {}

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        service, times = name(call), 1 + (to_int(call.get("repeated")) or 0)
        image = process.get("module_path") or ""
        # x64's sendfile is sendfile64 (out_fd, in_fd, offset, count); i386 has both
        if (service in ("read", "pread64") or service in SENDFILE_SERVICES) and ok(call):
            fd = arg(call, "fd", "in_fd")
            path = (self.fds.get(pid, fd) or {}).get("path") or ""
            if path in ("/proc/self/exe", "/proc/{}/exe".format(pid)) or (image and path == image):
                self.read_self[pid] = self.read_self.get(pid, 0) + max(to_int(call.get("return")) or 0, 0) * times
        elif service == "sock_sendmsg":
            ep = endpoint(call)
            if ep and ip_kind(ep[1]) in ("public", "private"):
                key = (pid, ep[1])
                self.sent[key] = self.sent.get(key, 0) + (to_int(call.get("size")) or 0) * times
        return None

    def on_complete(self):
        for (pid, ip), size in self.sent.items():
            own = self.read_self.get(pid, 0)
            if own >= 4096 and size >= own // 2:
                self.data.append({"pid": pid, "remote": ip, "read_of_self": own, "sent": size})
        return bool(self.data)
