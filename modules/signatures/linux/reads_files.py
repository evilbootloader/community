# sandbox_project: rewritten for DRAKVUF's trace (the kernel's side of the
# calls, Signature.kernel_calls). The original took the file name from an
# strace-style first argument; DRAKVUF's read names an fd, resolved here
# through the opens before it (and filetracer's FileName).

from lib.cuckoo.common.abstracts import Signature
from modules.signatures.drakvuf_utils import FdTable, arg, label, made_up, name, ok, with_rest

PSEUDO = ("/run/", "/etc/ld.so.cache", "/usr/lib/locale/", "/usr/share/locale/")


class LinuxReadsFiles(Signature):
    name = "reads_files"
    description = "Reads files from disk"
    os = "linux"
    severity = 1
    categories = ["discovery"]
    authors = ["winson0123", "sandbox_project"]
    minimum = "1.3"
    evented = True
    kernel_calls = True
    ttps = []  # MITRE v6,7,8
    mbcs = []

    READS = {"read", "readv", "pread", "preadv", "preadv2", "pread64"}
    filter_apinames = READS | FdTable.APIS

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.fds = FdTable()
        self.files = set()

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        if name(call) not in self.READS or not ok(call):
            return None
        entry = self.fds.get(pid, arg(call, "fd")) or {}
        path = entry.get("path") if entry.get("kind") == "file" else None
        path = path or (arg(call, "FileName") if entry.get("kind") is None else None)
        if path and isinstance(path, str) and path.startswith("/") and not made_up(path) and not path.startswith(PSEUDO) \
                and path not in self.files and not path.endswith((".so", ".mo")) and ".so." not in path:
            self.files.add(path)
            if len(self.files) <= 50:
                self.data.append({"ReadFile": path, "process": label(process)})
        return None

    def on_complete(self):
        return bool(self.files)

    def as_result(self):
        return with_rest(Signature.as_result(self), len(self.files) - 50)
