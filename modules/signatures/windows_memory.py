# What the Windows signatures on memory and injection ask of a call, for all of
# them once: which process it was given, whether it was done, and what of a new
# process its creation itself did.
#
# Not a signature module (see drakvuf_utils.py): the loader imports
# modules/signatures/<group>/*.py only.

OWN_PROCESS = (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFF)
OWN_THREAD = (0xFFFFFFFFFFFFFFFE, 0xFFFFFFFE)
STATUS_PARTIAL_COPY = 0x8000000D
# Win32's that say with 0 that they failed, a BOOL and an address or a handle;
# the engine's `status` of a call knows NTSTATUS, and of these nothing
FALSE_FAILS = frozenset(("ReadProcessMemory", "WriteProcessMemory", "VirtualFree", "VirtualFreeEx", "VirtualProtect", "VirtualProtectEx"))
NULL_FAILS = frozenset(("VirtualAlloc", "VirtualAllocEx", "CreateThread", "CreateRemoteThread", "CreateRemoteThreadEx"))
WRITES = frozenset(("NtWriteVirtualMemory", "NtWow64WriteVirtualMemory64", "WriteProcessMemory"))
# Those that start sandboxed processes of their own program and write into
# them before they run: the policy, and hooks of ntdll
BROKERS = frozenset(("chrome.exe", "msedge.exe", "msedgewebview2.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe",
                     "acrobat.exe", "acrord32.exe", "acrocef.exe", "rdrcef.exe"))
# Windows' own, which read, stop and resume the process that crashed
CRASH_REPORTERS = frozenset(("werfault.exe", "werfaultsecure.exe"))


def number(value):
    """A number of a call: `0x1a4`, or in decimal as a PID is; None for what is none."""
    try:
        return int(value, 0) if isinstance(value, str) else None if value is None else int(value)
    except ValueError:
        return None


def argument(sig, call, *names):
    """The first of `names` the call has as a number."""
    for name in names:
        value = number(sig.get_argument(call, name))
        if value is not None:
            return value
    return None


def instance(process):
    """This process, and not another that had its PID."""
    seqid = process.get("seqid")
    return process.get("process_id") if seqid is None else seqid


def target_of(sig, call, process, thread=False):
    """The PID of the process a call was given by a handle to it, or to a
    `thread` of it: the caller's own for its pseudo-handle, else what the
    engine read in the handle table, or whose the handle was seen to be. Where
    nobody could say, the handle: a number of this process alone, and the
    kernel reads none of its two lowest bits. None for a call without one."""
    handle = argument(sig, call, *(("ThreadHandle", "hThread") if thread else ("ProcessHandle", "hProcess")))
    if handle in (OWN_THREAD if thread else OWN_PROCESS):
        return process["process_id"]
    pid = argument(sig, call, "TargetPID", "ProcessId")
    if pid:
        return pid
    return (instance(process), "thread" if thread else "process", handle & ~3) if handle else None


def named(sig, target):
    """A target_of for a reader."""
    return f"handle {target[2]:#x}" if isinstance(target, tuple) else f"{sig.get_name_from_pid(target)}({target})"


def done(call):
    """Whether a call did something, as far as the trace says: not one that
    was refused. One that copied a part of what it was to copy did."""
    value, api = number(call.get("return")), call["api"]
    if value is None:
        return call["status"] is not False
    if api in NULL_FAILS:
        return value != 0
    if api in FALSE_FAILS:
        return value & 0xFFFFFFFF != 0
    return call["status"] is not False or value & 0xFFFFFFFF == STATUS_PARTIAL_COPY


class Creations:
    """The calls of a process on other processes, without what a creation does
    in the process it makes.

    Between the return of NtCreateUserProcess and its own, on one thread,
    CreateProcess writes into the new process (the data of the compatibility
    layer, and into the PEB where they are) and resumes it. So a call on the
    new process in between is held until CreateProcessInternalW returns with
    that process, and is then the creation's; one after a creation by
    NtCreateUserProcess alone, which nothing follows, is not.

    KNOWN GAP: a program that hooks the functions CreateProcess calls in
    itself can write a little into its child in between."""

    CALLS = frozenset(("NtCreateUserProcess", "CreateProcessInternalW", "NtOpenProcess"))
    MOST_HELD = 16          # a creation makes three
    MOST_WRITTEN = 0x4000   # in one of them: Windows 10 writes 0x11c0 bytes and 8

    def __init__(self):
        self.process = None
        self.children = {}      # PID: (its first thread, the program it runs)
        self.handles = {}       # what of them the engine may not know: target_of's: PID
        self.under_way = {}     # thread: (PID, [the calls held])

    def calls(self, sig, call, process, thread=False):
        """[(process, target, TargetTID, call, where it is)] of what is now known to be a call on
        another process and none of a creation: this one, or ones held before it."""
        out = []
        if process is not self.process:
            out += self.rest()
            self.process, self.children, self.handles = process, {}, {}
        tid, api = call.get("thread_id"), call["api"]
        if api == "NtOpenProcess":
            # Without procmon's record of it the engine names no owner later
            handle = argument(sig, call, "ProcessHandle")
            if handle and call["status"] is True and not call.get("opened_handle"):
                self.handles[instance(process), "process", handle & ~3] = argument(sig, call, "ProcessId", "ProcessIdentifier")
            return out
        if api in self.CALLS:
            pid = argument(sig, call, "ProcessId", "NewPid")
            made, held = self.under_way.pop(tid, (None, []))
            if api == "NtCreateUserProcess" or call["status"] is not True or pid not in (None, made):
                out += held
            if pid and call["status"] is not False:
                self.children[pid] = argument(sig, call, "ThreadId", "NewTid"), str(sig.get_argument(call, "ImagePathName") or "")
                handle = argument(sig, call, "NewThreadHandle", "ThreadHandle")
                if handle:
                    self.handles[instance(process), "thread", handle & ~3] = pid
                if api == "NtCreateUserProcess":
                    self.under_way[tid] = pid, []
            return out
        target = target_of(sig, call, process, thread)
        target = self.handles.get(target) or target
        if target in (None, process["process_id"]) or not done(call) or self._sandboxes(sig, process, target):
            return out
        if thread and isinstance(target, tuple):        # it may be a thread of the caller's own
            return out
        entry = process, target, argument(sig, call, "TargetTID", "ThreadId"), call, (sig.pid, sig.cid, sig.seqid)
        made, held = self.under_way.get(tid, (None, []))
        if made != target or (argument(sig, call, "NumberOfBytesToWrite", "nSize") or 0) > self.MOST_WRITTEN:
            return out + [entry]
        held.append(entry)
        if len(held) > self.MOST_HELD:
            del self.under_way[tid]
            out += held
        return out

    def rest(self):
        """The calls held for a creation that never returned."""
        out = [entry for _, held in self.under_way.values() for entry in held]
        self.under_way = {}
        return out

    def is_first_thread(self, target, tid):
        """Whether `tid` is the thread that a child of the process looked at was created with."""
        return target in self.children and (tid is None or self.children[target][0] in (None, tid))

    def _sandboxes(self, sig, process, target):
        """A browser's sandboxed child: its own program, started by itself."""
        image = self.children.get(target, (None, ""))[1].lower()
        return bool(image) and image == (process.get("module_path") or "").lower() and sig.is_installed_program(process, BROKERS)


def mark(sig, where):
    """mark_call for a call looked at before this one."""
    sig.pid, sig.cid, sig.seqid = where
    sig.mark_call()
