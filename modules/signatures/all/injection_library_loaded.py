# A library the sample wrote, loaded by a process outside it: what the report
# followed for that reason (trace_split.followed), named.

from lib.cuckoo.common.abstracts import Signature
from modules.signatures.drakvuf_utils import with_rest


class LibraryLoadedByOtherProcess(Signature):
    """A process that is not the sample's loads a library the sample wrote.

    No call of the sample's goes into that process: a window hook's DLL
    (SetWindowsHookEx), a provider or a handler registered for it, a library
    put where a program finds it before the real one; on Linux one named in
    /etc/ld.so.preload, a module of PAM's or NSS's. The report follows the
    process from the load on, and until 2026-12-27 nothing said by what: a
    hook injection into explorer.exe scored 3.2, Clean, on a clone.

    What was followed for this reason has the file and the program that
    loaded it as fields of their own (`library`, `loaded_by`; sandboxd,
    cape_plugin/trace_split.py follow_transfers). They are read, and the
    words of `how` are not: a file's name is the sample's to choose, and one
    with a line feed in it, or with the words of another reason, made a
    pattern over `how` miss a load or take a started program for one.
    sandboxd/tests/test_follow_injection.py holds the two to each other.

    Severity 2 and not 3: explorer.exe loading the shell extension an
    installer has just registered is the same thing done for an honest
    reason, and nothing in a trace tells the two apart."""

    name = "injection_library_loaded_by_other_process"
    description = "A library it wrote was loaded by a process it did not start (hook, provider or search-order injection)"
    severity = 2
    confidence = 60
    categories = ["injection"]
    authors = ["sandbox_project"]
    minimum = "1.3"
    evented = False
    ttps = ["T1055", "T1055.001", "T1574"]
    MAX_DATA = 50
    # Of a name kept: a path is 4 KB on Linux and 32 KB on Windows
    MAX_TEXT = 512

    def run(self):
        results = self.results or {}
        # The writer by its `seqid`: a PID can have been several processes,
        # and then the number alone names none of them
        names, by_pid = {}, {}
        for process in (results.get("behavior") or {}).get("processes") or ():
            if isinstance(process, dict) and isinstance(process.get("process_id"), int):
                names[process.get("seqid")] = process.get("process_name")
                by_pid.setdefault(process["process_id"], []).append(process.get("process_name"))
        self.seen = seen = set()
        for entry in (results.get("trace_split") or {}).get("followed") or ():
            library = entry.get("library") if isinstance(entry, dict) else None
            if not isinstance(library, str) or not library:
                continue
            pid, target = entry.get("pid"), entry.get("target_pid")
            key = (str(pid), str(target), library)
            if key in seen:
                continue
            seen.add(key)
            name = names.get(entry["seqid"]) if entry.get("seqid") is not None else None
            if name is None and isinstance(pid, int) and len(by_pid.get(pid, ())) == 1:
                [name] = by_pid[pid]
            if len(self.data) < self.MAX_DATA:
                self.data.append({
                    "library": library[:self.MAX_TEXT],
                    "loaded_by": "{} ({})".format(str(entry.get("loaded_by"))[:self.MAX_TEXT], str(target)[:20]),
                    "process": "{} ({})".format(str(name)[:self.MAX_TEXT], str(pid)[:20]),
                })
        return bool(seen)

    def as_result(self):
        return with_rest(Signature.as_result(self), len(self.seen) - self.MAX_DATA)
