# sandbox_project: rewritten for DRAKVUF's trace (the kernel's side of the
# calls, Signature.kernel_calls). The original read CAPE's strace analyzer's
# argument names ("int flags", "const char *filename"), compared return
# values as strings and counted every open as a drop.

from lib.cuckoo.common.abstracts import Signature
from modules.signatures.drakvuf_utils import OPEN_SERVICES, O_CREAT, label, name, ok, open_flags, path_of, with_rest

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

    filter_apinames = set(OPEN_SERVICES)

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.dropped = set()

    def on_call(self, call, process):
        if name(call) not in OPEN_SERVICES or not ok(call):
            return None
        if not (open_flags(call) or 0) & O_CREAT:
            return None
        path = path_of(call)
        if path and not path.startswith(PSEUDO) and path not in self.dropped:
            self.dropped.add(path)
            if len(self.dropped) <= 50:
                self.data.append({"DroppedFile": path, "process": label(process)})
                self.mark_call()
        return None

    def on_complete(self):
        return bool(self.dropped)

    def as_result(self):
        return with_rest(Signature.as_result(self), len(self.dropped) - 50)
