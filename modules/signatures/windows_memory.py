# What the Windows signatures on memory and injection ask of a call, for all of
# them once: which process it was given, whether it was done, what of a new
# process its creation itself did, and what memory no file is behind.
#
# Not a signature module (see drakvuf_utils.py): the loader imports
# modules/signatures/<group>/*.py only.

import weakref
from bisect import bisect_left, bisect_right, insort

OWN_PROCESS = (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFF)
OWN_THREAD = (0xFFFFFFFFFFFFFFFE, 0xFFFFFFFE)
STATUS_PARTIAL_COPY = 0x8000000D
# The protections that let code run, PAGE_EXECUTE to PAGE_EXECUTE_WRITECOPY, and
# those that let it be written too. The other bits are modifiers (PAGE_GUARD,
# PAGE_NOCACHE, PAGE_WRITECOMBINE, PAGE_TARGETS_INVALID)
EXECUTABLE, WRITABLE_CODE = 0xF0, 0xC0
# Win32's that say with 0 that they failed, a BOOL and an address or a handle;
# the engine's `status` of a call knows NTSTATUS, and of these nothing
FALSE_FAILS = frozenset(("ReadProcessMemory", "WriteProcessMemory", "VirtualFree", "VirtualFreeEx", "VirtualProtect", "VirtualProtectEx"))
NULL_FAILS = frozenset(("VirtualAlloc", "VirtualAllocEx", "CreateThread", "CreateRemoteThread", "CreateRemoteThreadEx"))
# The newer forms of some calls, which VirtualAlloc2 and MapViewOfFile3 end in: the same to a signature
NEWER = {name + "Ex": name for name in ("NtAllocateVirtualMemory", "NtCreateSection", "NtMapViewOfSection", "NtReadVirtualMemory",
                                        "NtUnmapViewOfSection")}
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


def api_of(call):
    """The call's name, of a newer form the older one."""
    return NEWER.get(call["api"], call["api"])


def either_form(names):
    """`names` with the newer forms of those that have one, for a filter."""
    return set(names) | {newer for newer, older in NEWER.items() if older in names}


def argument(sig, call, *names):
    """The first of `names` the call has as a number."""
    for name in names:
        value = number(sig.get_argument(call, name))
        if value is not None:
            return value
    return None


# Every way to a function's address: GetProcAddress uses the second since Windows 8
RESOLVES = frozenset(("LdrGetProcedureAddress", "LdrGetProcedureAddressForCaller"))
KERNELS = ("ntoskrnl.exe", "ntkrnlpa.exe", "ntkrnlmp.exe", "ntkrpamp.exe")


def function_asked(sig, call):
    """The name of the function whose address a call of RESOLVES gave."""
    return sig.get_argument(call, "ProcedureName") or sig.get_argument(call, "FunctionName") or ""


def loads_kernel(sig, call):
    """Whether a LdrLoadDll loads the kernel's file, as only what looks for places in the kernel does."""
    return call["api"] == "LdrLoadDll" and (sig.get_argument(call, "FileName") or "").lower().rpartition("\\")[2] in KERNELS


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


def process_at(sig, pid, call):
    """The process of the report that had `pid` when the call was made, or None."""
    now = float(call.get("timestamp") or 0)
    had = [p for p in sig.results.get("behavior", {}).get("processes", []) if p["process_id"] == pid]
    there = [p for p in had if (p.get("exited_ts") or now) >= now] or had
    # In the order they started. One made by this very call starts after it
    there = [p for p in there if (p.get("started_ts") or 0) <= now] or there[:1]
    return there[-1] if there else None


def writable_code(protection):
    """Whether a protection is PAGE_EXECUTE_READWRITE, whatever modifies it."""
    return (protection or 0) & 0xFF == 0x40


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


def changes_code(sig, call, process):
    """(address, size) of the code of its own that a call lets `process` write,
    or writes. A protection without execution is not that: the loader gives
    one to the tables of every module, and so to those of one that
    shellcode loads."""
    api = call["api"]
    if target_of(sig, call, process) not in (None, process["process_id"]) or not done(call):
        return None
    if api in WRITES:
        names = ("NumberOfBytesToWrite", "nSize")
    elif api in ("NtProtectVirtualMemory", "VirtualProtect", "VirtualProtectEx"):
        names = ("RegionSize", "dwSize")
        if not (argument(sig, call, "NewProtection", "NewAccessProtection", "flNewProtect") or 0) & WRITABLE_CODE:
            return None
    else:
        return None
    address = argument(sig, call, "BaseAddress", "lpBaseAddress", "lpAddress")
    return None if address is None else (address, argument(sig, call, *names) or 1)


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


class Ranges:
    """Ranges of addresses that do not overlap."""

    def __init__(self):
        self.starts, self.ends = [], []

    def cut(self, start, end):
        first, last = bisect_right(self.ends, start), bisect_left(self.starts, end)
        if first >= last:
            return
        left = [(self.starts[first], start)] if self.starts[first] < start else []
        right = [(end, self.ends[last - 1])] if self.ends[last - 1] > end else []
        self.starts[first:last] = [s for s, _ in left + right]
        self.ends[first:last] = [e for _, e in left + right]

    def add(self, start, end):
        if start < end:
            self.cut(start, end)
            at = bisect_left(self.starts, start)
            self.starts.insert(at, start)
            self.ends.insert(at, end)

    def end(self, address):
        """The end of the range that `address` is in, or None."""
        at = bisect_right(self.starts, address) - 1
        return self.ends[at] if at >= 0 and address < self.ends[at] else None


class UnbackedMemory:
    """The memory of each process that no file is behind: what was allocated,
    and the views of a section made without a file. `follow` is given every
    call of CALLS, then `holds` says whether code at an address runs from it.
    `of`: one for all signatures of a report, which are given the same calls.

    Not the memory a JIT compiler makes for the code of .NET and Java
    programs, which is the program's own as an .exe's is: by the module the
    allocation comes from, not by a module being loaded, which a sample can do.

    KNOWN GAPS: what the sample makes in a process that ran before it did
    (explorer.exe): the signatures get the calls of one process after
    another's, in the order they began. A section opened by its name."""

    ALLOCATIONS = frozenset(("NtAllocateVirtualMemory", "VirtualAlloc", "VirtualAllocEx", "VirtualAllocExNuma"))
    MEMORY_ONLY = frozenset(either_form(ALLOCATIONS | {"NtFreeVirtualMemory", "NtCreateSection", "NtOpenSection", "NtMapViewOfSection",
                                                       "NtUnmapViewOfSection", "DllLoadNotification"}))
    CALLS = MEMORY_ONLY | {"NtProtectVirtualMemory"}
    JITS = frozenset(("clr.dll", "clrjit.dll", "coreclr.dll", "mscorwks.dll", "jvm.dll"))
    MODULE = 0x4000000      # more than any of them, and than any of Windows' DLLs, takes
    _of = weakref.WeakValueDictionary()     # by the report; the signatures hold it, and it goes with them

    @classmethod
    def of(cls, sig):
        table = cls._of.get(id(sig.results))
        if table is None:
            table = cls._of[id(sig.results)] = cls()
        return table

    def __init__(self):
        self.call = None        # the last one it was given
        self.memory = {}        # instance, or (instance,) for what it made in others: (all of it, what may run)
        self.views = {}         # (instance, where a view begins): where it ends
        self.sections = set()   # (instance, handle) of those without a file
        self.modules = {}       # instance: (where its modules begin, in order; {begin: name}, the memory of its JITs)

    def follow(self, sig, call, process):
        """True for a call that says nothing but this."""
        api = api_of(call)
        if call is self.call:
            return api in self.MEMORY_ONLY
        self.call = call
        if api == "DllLoadNotification":
            self._loaded(sig, call, process)
        elif api in self.CALLS and done(call):
            if api in ("NtCreateSection", "NtOpenSection"):
                section = instance(process), (argument(sig, call, "SectionHandle") or 0) & ~3
                if api == "NtCreateSection" and not argument(sig, call, "FileHandle"):
                    self.sections.add(section)
                else:
                    self.sections.discard(section)
            else:
                self._changed(sig, call, process, api)
        return api in self.MEMORY_ONLY

    def holds(self, process, address, runs=False):
        """Whether `address` of `process` is in such memory; `runs`: in what was made executable of it."""
        return self._holds(instance(process), address, runs)

    def made_elsewhere(self, process, address, runs=False):
        """Whether `process` made such memory at `address` of another process."""
        return self._holds((instance(process),), address, runs)

    def reaches(self, process, target, address, runs=False):
        """Whether `address` is in such memory of the process a call was given
        (target_of); of its own and of others where nobody knows which that is:
        an address of one process means nothing in another."""
        own = target in (None, process["process_id"])
        return (own or isinstance(target, tuple)) and self.holds(process, address, runs) or not own and self.made_elsewhere(
            process, address, runs)

    def _holds(self, key, address, runs):
        memory, code = self.memory.get(key) or (None, None)
        return memory is not None and memory.end(address) is not None and (not runs or code.end(address) is not None)

    def module(self, process, address):
        """The name of the module of `process` that `address` is in, in lower
        case, as far as where they begin says it; None for other memory."""
        bases, names, jit = self.modules.get(instance(process)) or ((), {}, None)
        at = bisect_right(bases, address) - 1
        if at < 0 or address - bases[at] >= self.MODULE or jit.end(address) is not None or self.holds(process, address):
            return None
        return names[bases[at]]

    def _loaded(self, sig, call, process):
        base = argument(sig, call, "DllBase")
        path = str(sig.get_argument(call, "DllName") or "").lower()
        if base:
            bases, names, _ = self.modules.setdefault(instance(process), ([], {}, Ranges()))
            if base not in names:
                insort(bases, base)
            names[base] = name = path.rpartition("\\")[2]
            # Of the file alone: a process that was injected into, or that the
            # shell started for the launch, has the guest's own as well
            if name in self.JITS and not sig.is_installed_program(
                    {"module_path": path if path[1:2] == ":" else "c:" + path}, self.JITS):
                names[base] = ""        # one the sample brought

    def _changed(self, sig, call, process, api):
        base = argument(sig, call, "BaseAddress", "lpAddress")
        size = argument(sig, call, "RegionSize", "ViewSize", "dwSize") or 0
        target = target_of(sig, call, process)
        own = target in (None, process["process_id"])
        if not base:        # none was given
            return
        start, end = base & ~0xFFF, (base + size + 0xFFF) & ~0xFFF
        places = [self.memory.setdefault(instance(process) if own else (instance(process),), (Ranges(), Ranges()))]
        if not own and isinstance(target, int):
            there = process_at(sig, target, call)
            places.append(self.memory.setdefault(instance(there) if there else ("pid", target), (Ranges(), Ranges())))

        if api in ("NtFreeVirtualMemory", "NtUnmapViewOfSection"):
            # What another process made here was here, though it took it away
            # after: its calls come before those of this one
            if not own or call["status"] is not True:
                return
            if api == "NtUnmapViewOfSection":
                end = self.views.pop((instance(process), start), start)
            elif not size:
                end = places[0][0].end(start) or start
            for ranges in places[0]:
                ranges.cut(start, end)
            return

        protection = argument(sig, call, "NewProtection", "NewAccessProtection", "PageProtection", "Protection", "flProtect") or 0
        if api != "NtProtectVirtualMemory":
            if api == "NtMapViewOfSection":
                if (instance(process), (argument(sig, call, "SectionHandle") or 0) & ~3) not in self.sections:
                    return
                if own:
                    self.views[instance(process), start] = end
            if own and self._by_jit(process, call, api):
                places[0][0].cut(start, end)
                self.modules[instance(process)][2].add(start, end)
                return
            for memory, _ in places:
                memory.add(start, end)
        for _, code in places:
            if protection & EXECUTABLE:
                code.add(start, end)
            elif own:
                code.cut(start, end)

    def _by_jit(self, process, call, api):
        # Win32's function returns to the compiler, and says it of what this one made; of a view nothing else does
        return self.by_jit(process, call, unknown=api == "NtMapViewOfSection")

    def by_jit(self, process, call, unknown=True):
        """Whether a JIT compiler of the guest's own made the call. `unknown`:
        what to say where there is one and the engine could not follow the call
        to who made it."""
        if instance(process) not in self.modules:
            return False
        if self.module(process, number(call.get("caller")) or 0) in self.JITS:
            return True
        return unknown and call.get("caller_known") is False and not self.JITS.isdisjoint(self.modules[instance(process)][1].values())
