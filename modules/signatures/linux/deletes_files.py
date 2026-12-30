# sandbox_project: rewritten for DRAKVUF's trace (the kernel's side of the
# calls, Signature.kernel_calls). The original read CAPE's strace analyzer's
# argument names and compared return values as strings ("0").

from lib.cuckoo.common.abstracts import Signature
from modules.signatures.drakvuf_utils import FdTable, OPEN_SERVICES, O_CREAT, O_TRUNC, arg, label, made_up, name, ok, open_flags, path_of, \
    to_int, with_rest


class LinuxDeletesFiles(Signature):
    name = "deletes_files"
    description = "Deletes files from disk"
    os = "linux"
    severity = 3
    categories = ["persistence", "stealth"]
    authors = ["winson0123", "sandbox_project"]
    minimum = "1.3"
    evented = True
    kernel_calls = True
    ttps = ["T1107"]  # MITRE v6
    ttps += ["T1070", "T1070.004"]  # MITRE v7,8
    mbcs = ["OB0006", "F0007"]
    mbcs += ["OC0001", "C0047"]  # micro-behaviour

    # truncating makes file empty, take as a form of deletion
    filter_apinames = {"truncate", "ftruncate", "truncate64", "ftruncate64", "unlink", "unlinkat"} | FdTable.APIS

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.fds = FdTable()
        self.deleted = set()

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        service = name(call)
        if not ok(call):
            return None
        path = None
        if service in ("unlink", "unlinkat", "truncate", "truncate64"):
            path = path_of(call)
        # i386's ftruncate64 has the length in two halves
        elif service in ("ftruncate", "ftruncate64") and not any(
                to_int(arg(call, key)) for key in ("length", "length_lo", "length_hi")):
            path = (self.fds.get(pid, arg(call, "fd")) or {}).get("path") or arg(call, "FileName")
        elif service in OPEN_SERVICES and service != "creat" and \
                (open_flags(call) or 0) & (O_TRUNC | O_CREAT) == O_TRUNC:
            # O_CREAT|O_TRUNC is fopen(path, "w") making a file, whether
            # one was there or not; O_TRUNC alone empties one that was.
            path = path_of(call)
        # sem_open(3) makes a semaphore under another name first and unlinks that; the file's making is drops_files' to say
        if path and not made_up(path) and not path.startswith("/dev/shm/sem.") and path not in self.deleted:
            self.deleted.add(path)
            if len(self.deleted) <= 50:
                self.data.append({"DeletedFile": path, "operation": service, "process": label(process)})
                self.mark_call()
        return None

    def on_complete(self):
        return bool(self.deleted)

    def as_result(self):
        return with_rest(Signature.as_result(self), len(self.deleted) - 50)
