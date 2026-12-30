# sandbox_project's own. capa's rule for this, "clear file content", is a call of SetEndOfFile with no SetFilePointer
# near it: capa compares neither the handles of two calls nor an offset, so one SetFilePointer(h, 0, ...), or one on
# another file, keeps it out of the report, and a program that sets a file's size after writing it is in. DRAKVUF's
# record of the kernel's call has the file and the size it was given.

from lib.cuckoo.common.abstracts import Signature
from modules.signatures.windows_memory import number

FILE_CREATED, FILE_OVERWRITTEN = 2, 3       # what an open did, in IoStatusBlock
FILE_OVERWRITE = 4                          # and what it was asked to do
MAX_LISTED = 50
# SQLite empties these beside a database in its everyday work: the log when it has copied it, the journal when a
# change is done, the index when it is the first to open the database
SIDE_FILES = ("-journal", "-wal", "-shm")


class ClearsFileContent(Signature):
    name = "clears_file_content"
    description = "Empties a file that had content"
    severity = 1
    categories = ["impact"]
    authors = ["sandbox_project"]
    minimum = "1.3"
    evented = True
    ttps = ["T1485", "T1070"]
    mbcs = ["OC0001", "C0052"]

    # The kernel's side, which has every way to the call
    kernel_calls = True
    filter_apinames = {"NtCreateFile", "NtOpenFile", "NtWriteFile", "NtSetInformationFile"}

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.opened = {}        # (pid, handle) -> the file, for a record that could not read the name
        self.of_process = {}    # pid -> the files it opened
        self.empty = set()      # files that the sample made, or emptied, and nobody wrote to since
        self.cleared = {}       # file -> its entry in data

    def _file(self, call, pid):
        path = (self.get_argument(call, "HandleName") or self.get_argument(call, "FileName") or "").lower()
        if "\\" not in path:
            path = self.opened.get((pid, self.get_argument(call, "FileHandle")), "")
        return path if ":\\" in path or path.startswith("\\\\") else ""     # `nul` and a pipe have no content

    def on_call(self, call, process):
        if not call["status"] or call.get("plugin") != "filetracer":
            return None
        pid, service = process.get("process_id"), call["syscall"]
        if service in ("NtCreateFile", "NtOpenFile"):
            path = (self.get_argument(call, "FileName") or "").lower()
            self.opened[pid, self.get_argument(call, "FileHandle")] = path
            self.of_process.setdefault(pid, set()).add(path)
            did = number(self.get_argument(call, "IoStatusBlock"))
            if service == "NtCreateFile" and did == FILE_CREATED:
                self.empty.add(path)
            # TRUNCATE_EXISTING. CREATE_ALWAYS is how a program writes a file whether there is one or not
            elif did == FILE_OVERWRITTEN and number(self.get_argument(call, "CreateDisposition")) == FILE_OVERWRITE:
                self._clear(path, "opened to be emptied", process)
            return None

        path = self._file(call, pid)
        if not path:
            return None
        if service == "NtWriteFile":
            self._written(path)
        elif self.get_argument(call, "Operation") == "FileEndOfFileInformation":
            if number(self.get_argument(call, "FileSize")) == 0:
                self._clear(path, "its end set to 0", process)
            else:
                self._written(path)
        return None

    def _written(self, path):
        self.empty.discard(path)
        if path in self.cleared:
            self.cleared[path]["written_again"] = True

    def _clear(self, path, how, process):
        if path in self.empty:
            return
        self.empty.add(path)
        side = next((path[:-len(end)] for end in SIDE_FILES if path.endswith(end)), None)
        if side is not None and side in self.of_process.get(process.get("process_id"), ()):
            return
        if path not in self.cleared:
            entry = self.cleared[path] = {"file": path, "how": how, "written_again": False,
                                          "process": f"{process.get('process_name')} ({process.get('process_id')})"}
            if len(self.cleared) <= MAX_LISTED:
                self.data.append(entry)
                self.mark_call()

    def on_complete(self):
        # Chrome saves its settings.dat so. Still said: one byte written after it must not hide that a file was emptied
        if self.cleared and all(entry["written_again"] for entry in self.cleared.values()):
            self.description = "Empties a file that had content, and writes to it again"
        if len(self.cleared) > MAX_LISTED:
            self.data.append({"more_files": len(self.cleared) - MAX_LISTED})
        return bool(self.cleared)
