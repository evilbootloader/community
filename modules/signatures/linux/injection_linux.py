# Linux process injection, from the kernel's side of DRAKVUF's trace: the
# memory of a running process written, or where it runs set, by a process
# that did not start it.

from bisect import bisect_left, bisect_right

from modules.signatures.drakvuf_utils import (
    O_ACCMODE, O_PATH, O_RDWR, O_WRONLY, OPEN_SERVICES, KernelSignature, PtraceCalls, arg, call_time, label, memory_of,
    name, ok, open_flags, path_of, processes, ret, to_int,
)

# ptrace requests that put bytes into the target, and that set where it goes on
_PTRACE_CODE = frozenset(("PTRACE_POKETEXT", "PTRACE_POKEDATA"))
_PTRACE_REGISTERS = frozenset(("PTRACE_POKEUSER", "PTRACE_SETREGS", "PTRACE_SETREGSET"))
# The services whose record names the file the bytes go to. sendfile's, which
# is a write service too, names the one they come from: a memory file opened
# to be read and sent somewhere was "written" until the review of 2026-12-27
_WRITES = frozenset(("write", "pwrite64", "writev", "pwritev", "pwritev2"))


class _Tree:
    """The report's processes as a forest, to ask whether one is under
    another without walking: each gets the numbers at which a walk of the
    forest enters and leaves it, and a process is under another when its
    numbers lie within the other's.

    A process's parent is the entry its `parent_seqid` names; in a report
    without those, the last process of its `parent_id` listed before it. Made
    once, in a time and a memory that grow with the number of processes.
    Before the review of 2026-12-27 every caller's whole set of descendants
    was made and kept (350 MB for a line of 3,000 forks), and after it the
    walk went up from the target with a limit on its steps in all, which a
    sample could use up: from then on its own children were reported as
    targets, and filled the list before the daemon it then wrote into."""

    # The entries of one number looked at for one call, the last that began
    # before it: a number is given out again, and a sample chooses how often
    MAX_SAME = 64

    def __init__(self, entries):
        entries = self.entries = [p for p in entries if isinstance(p, dict)]
        self.index = {id(p): i for i, p in enumerate(entries)}
        self.by_seqid, self.by_pid, self.by_thread = {}, {}, {}
        self.by_start = {}      # number -> [(start, entry)] of those that had it, made when it is asked for
        for i, process in enumerate(entries):
            if process.get("seqid") is not None:
                self.by_seqid.setdefault(process["seqid"], i)
            self.by_pid.setdefault(process.get("process_id"), []).append(i)
            for thread in process.get("threads") or ():
                self.by_thread.setdefault(to_int(thread), []).append(i)
        children = {}
        roots = []
        for i, process in enumerate(entries):
            # One whose parent the report names and does not have is under nobody in it: that parent's number may be
            # another process's by now
            parent = self.by_seqid.get(process.get("parent_seqid"))
            if parent is None and process.get("parent_seqid") is None:
                same = self.by_pid.get(process.get("parent_id"), ())
                at = bisect_left(same, i)
                parent = same[at - 1] if at else None
            if parent is None or parent == i:
                roots.append(i)
            else:
                children.setdefault(parent, []).append(i)
        # Entries that are each other's parents have no root above them and
        # get no numbers: they are under nobody
        self.enter, self.leave = [None] * len(entries), [None] * len(entries)
        clock = 0
        for root in roots:
            self.enter[root], clock = clock, clock + 1
            walk = [(root, iter(children.get(root, ())))]
            while walk:
                node, rest = walk[-1]
                child = next(rest, None)
                if child is None:
                    self.leave[node], clock = clock, clock + 1
                    walk.pop()
                elif self.enter[child] is None:
                    self.enter[child], clock = clock, clock + 1
                    walk.append((child, iter(children.get(child, ()))))

    def of(self, process):
        """The entry `process` is: itself, else by its `seqid`, else the
        last of its number."""
        found = self.index.get(id(process))
        if found is None and process.get("seqid") is not None:
            found = self.by_seqid.get(process["seqid"])
        if found is None:
            found = (self.by_pid.get(process.get("process_id")) or [None])[-1]
        return found

    def _had(self, number, when):
        """The entries that had `number` at `when`, as far as the report
        says; with no time to go by, the last that had it."""
        entries = self.by_start.get(number)
        if entries is None:
            entries = self.by_start[number] = []
            for entry in {*self.by_pid.get(number, ()), *self.by_thread.get(number, ())}:
                started = self.entries[entry].get("started_ts")
                entries.append((started if isinstance(started, (int, float)) else float("-inf"), entry))
            entries.sort()
        if when is None:
            return [entry for _, entry in entries[-self.MAX_SAME:]]
        end = bisect_right(entries, (when + 0.001, len(self.entries)))      # a call's time is cut to the ms
        there = [entry for _, entry in entries[max(0, end - self.MAX_SAME):end]]
        return [entry for entry in there if not isinstance(self.entries[entry].get("exited_ts"), (int, float))
                or when <= self.entries[entry]["exited_ts"]]

    def under(self, number, process, call=None):
        """Whether `number` -- a process's, or a thread's -- is `process`,
        one it started or one under those, or a thread of theirs. Of the
        processes that had the number, those that ran at `call` are asked:
        with all of them, a daemon that was given the number of the sample's
        dead child was the sample's own child (the third review of
        2026-12-27), and so was one whose number the sample's children had
        after it. Where none ran, the target is one the report does not
        have, and not the caller's."""
        if number == process.get("process_id"):
            return True
        above = self.of(process)
        if above is None or self.enter[above] is None:
            return False
        first, last = self.enter[above], self.leave[above]
        for entry in self._had(number, call_time(call) if call is not None else None):
            if self.enter[entry] is not None and first <= self.enter[entry] and self.leave[entry] <= last:
                return True
        return False


class ProcessInjection(KernelSignature):
    """Code put into a running process by one of the three ways Linux has:

    * ptrace: PTRACE_POKETEXT / POKEDATA write its memory, PTRACE_SETREGS,
      SETREGSET and POKEUSER set its registers, the instruction pointer
      among them;
    * process_vm_writev, once it wrote something;
    * /proc/<pid>/mem opened for writing, or written: that file ignores
      what the pages allow, so code is replaced where it stands.

    The target is a process the caller did not start. A debugger and a
    packer do all three to their own child, whose every call is the
    sample's in the report anyway; what this is about is the sample's code
    running under the name of a daemon of the guest's. ptrace names a
    thread: one that is no process's first (`TargetTID` alone) counts unless
    it is a thread of the caller's own processes.

    An attach alone is not one (linux_antidebug_self_ptrace,
    linux_auth_process_tracing), nor is a read (linux_process_memory_read),
    nor a call the kernel refused (PtraceCalls has how a ptrace call is
    known to have been).

    Not seen: a memory file opened by a name that is not its own
    (/proc/self/root/proc/<pid>/mem, a link to it) and then written with
    writev, which the engine prints no record of."""

    name = "linux_process_injection"
    description = "Writes into the memory of a running process it did not start, or sets where it runs (process injection)"
    severity = 3
    categories = ["injection"]
    confidence = 80
    ttps = ["T1055", "T1055.008", "T1055.009"]
    filter_apinames = OPEN_SERVICES | _WRITES | {"process_vm_writev", "ptrace", "__x64_sys_ptrace", "__ia32_sys_ptrace",
                                                 "__ia32_compat_sys_ptrace"}

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self._tree = None
        self._call = None       # the one being looked at
        self._ptrace = PtraceCalls(_PTRACE_CODE | _PTRACE_REGISTERS)

    def _own(self, target, process, call):
        """Whether `target` is the caller, a process it started or one
        under those, or a thread of theirs (_Tree)."""
        if self._tree is None:
            self._tree = _Tree(processes(self.results))
        return self._tree.under(target, process, call)

    def _found(self, target, process, entry, mark=True):
        # `mark` is whether it is of the call being looked at: one judged later has no time to go by
        if target is not None and target > 0 and not self._own(target, process, self._call if mark else None):
            self.hit(dict(entry, target=target, process=label(process)), mark)

    def _traced(self, calls):
        for request, target, process, own in calls:
            what = "wrote its memory" if request in _PTRACE_CODE else "set its registers"
            self._found(target, process, {"ptrace": request, "what": what}, own)

    def on_call(self, call, process):
        self._call = call
        service = name(call)
        if service in OPEN_SERVICES:
            path, flags = path_of(call), open_flags(call)
            # One whose mode is not known may have been a read: linux_process_memory_read has it
            if ok(call) and flags is not None and flags & O_ACCMODE in (O_WRONLY, O_RDWR) and not flags & O_PATH:
                self._found(memory_of(path), process, {"file": path, "how": "opened for writing"})
        elif service in _WRITES:
            path = arg(call, "FileName")
            if ok(call):
                self._found(memory_of(path), process, {"file": path, "how": "written"})
        elif service == "process_vm_writev":
            wrote = ret(call)
            if ok(call) and (wrote is None or wrote > 0):
                self._found(to_int(arg(call, "pid")), process, {"process_vm_writev": "wrote its memory"})
        else:
            self._traced(self._ptrace.feed(call, process))
        return None

    def on_complete(self):
        self._traced(self._ptrace.rest())
        return KernelSignature.on_complete(self)
