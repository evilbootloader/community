# sandbox_project: rewritten for DRAKVUF's trace (the kernel's side of the
# calls, Signature.kernel_calls). The original read CAPE's strace analyzer's
# argument names ("int flags", "const char *filename"), compared return
# values as strings and counted every open as a drop.

from lib.cuckoo.common.abstracts import Signature
from modules.signatures.drakvuf_utils import FdTable, OPEN_SERVICES, O_CREAT, arg, label, name, ok, path_of, to_int

PSEUDO = ("/proc/", "/sys/", "/dev/", "/run/user/")


class LinuxDropsFiles(Signature):
    name = "drops_files"
    description = "Drops files onto disk"
    os = "linux"
    severity = 2
    categories = ["dropper"]
    authors = ["winson0123", "sandbox_project"]
    minimum = "1.3"
    evented = True
    kernel_calls = True
    ttps = []  # MITRE v6,7,8
    mbcs = []

    filter_apinames = set(OPEN_SERVICES) | {"chdir", "kernel_clone"}

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.fds = FdTable()
        self.dropped = set()

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        if name(call) not in OPEN_SERVICES or not ok(call):
            return None
        if name(call) != "creat" and not (to_int(arg(call, "flags")) or 0) & O_CREAT:
            return None
        path = path_of(call, self.fds.cwd.get(pid))
        if path and not path.startswith(PSEUDO) and path not in self.dropped:
            self.dropped.add(path)
            if len(self.dropped) <= 50:
                self.data.append({"DroppedFile": path, "process": label(process)})
                self.mark_call()
        return None

    def on_complete(self):
        return bool(self.dropped)
