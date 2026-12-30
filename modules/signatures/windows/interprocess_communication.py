# Copyright (C) 2026 Kevin Ross & Gemini
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

import re

from lib.cuckoo.common.abstracts import Signature

from modules.signatures.windows_memory import done, instance, mark

# What Windows' own libraries make by a fixed name in every process that uses
# them, without its directory
SYSTEM_OBJECTS = re.compile(
    r"(global\\)?("
    r"(ms)?ctf\.[a-z.]*mutexdefault(s-1-[\d-]+|\d*)|zones(cache|lockedcache)?countermutex|zoneattributecachecountermutex"
    r"|sm0:\d+:\d+:wil(staging|error)_\d+(_p0h?)?|sessionimmersivecolor(mutex|preference)|wininet(startup|connection|proxyregistry)mutex"
    r"|!ietld!mutex|raspbfile|_shuassist\.mtx|clr_(casoff|perfmon_wrap)mutex|\.net clr networking|netfxeventlog\.1\.0"
    r"|__comcatalogcache__|windows_shell_global_counters|cor_(private_ipcblock_v4|teb)_\d+|cor_sxspublic_ipcblock)"
)


def object_name(name):
    """A mutex's or a section's name as every process spells it, in lower case: the session's directory and `Local\\` say nothing."""
    name = re.sub(r"^\\sessions\\\d+\\basenamedobjects\\", "", name.lower())
    return re.sub(r"^local\\", "", re.sub(r"^\\basenamedobjects\\", r"global\\", name))


class SharedObjects:
    """Which processes made and which opened each object of a name. They are
    paired when all calls are known: those of one process come after those of
    another, and which one runs first is the sample's to choose.

    Not two programs of the guest's own (is_installed_program) among
    themselves, as a browser and its children are, or the console hosts."""

    MOST = 10000

    def __init__(self):
        self.made, self.opened = {}, {}

    def add(self, sig, process, name, shown, made):
        table = self.made if made else self.opened
        if name not in table and len(table) >= self.MOST:
            return
        by = table.setdefault(name, {})
        if instance(process) not in by and len(by) < 64:
            program = (process.get("module_path") or "").lower().rpartition("\\")[2]
            label = f"{process.get('process_name', 'unknown')} (PID: {process.get('process_id')})"
            by[instance(process)] = shown, label, sig.is_installed_program(process, (program,)), (sig.pid, sig.cid, sig.seqid)

    def pairs(self, sig):
        """[(name, who made it, who opened it or made it too)]; their calls are marked."""
        out = []
        for name, made in self.made.items():
            (_, maker, its_installed, _), *others = made.values()
            others += [entry for who, entry in self.opened.get(name, {}).items() if who not in made]
            for shown, label, installed, where in others:
                if not (installed and its_installed):
                    out.append((shown, maker, label))
                    mark(sig, where)
        return out


class InterProcessCommsNamedPipe(Signature):
    name = "interprocess_comms_named_pipe"
    description = "Inter-process communication via named pipes, possibly to route local C2 traffic"
    # Many a program that is several processes does (an updater, its reporter of crashes)
    severity = 1
    confidence = 100
    categories = ["lateral_movement", "c2", "ipc", "stealth"]
    authors = ["Kevin Ross", "Gemini"]
    minimum = "1.3"
    evented = True
    ttps = ["T1559"]
    mbcs = ["E1559"]

    CREATE = {"CreateNamedPipeW", "CreateNamedPipeA", "NtCreateNamedPipeFile"}
    filter_apinames = CREATE | {"CreateFileW", "CreateFileA", "NtCreateFile", "NtOpenFile", "CallNamedPipeW", "CallNamedPipeA"}

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.pipes = SharedObjects()

    def on_call(self, call, process):
        for argument in ("PipeName", "lpNamedPipeName", "lpFileName", "FileName", "lpName", "Name", "ObjectAttributes"):
            pipe_name = self.get_argument(call, argument)
            # \\\\.\\pipe\\x, \\??\\pipe\\x, \\Device\\NamedPipe\\x and \\\\localhost\\pipe\\x are one
            found = re.search(r"\\(?:named)?pipe\\(.+)", pipe_name.lower(), re.S) if isinstance(pipe_name, str) else None
            if found and done(call):
                self.pipes.add(self, process, found[1], pipe_name, call["api"] in self.CREATE)
                return

    def on_complete(self):
        events = [{"pipe_name": n, "server_process": maker, "client_process": user} for n, maker, user in self.pipes.pairs(self)]
        if events:
            self.data.append({"ipc_named_pipe_communications": events})
        return bool(events)


class InterProcessCommsMutex(Signature):
    name = "interprocess_comms_mutex"
    description = "Inter-process synchronization via mutexes, possibly for routing local C2 traffic or injection"
    # So does a program that wants to be started once
    severity = 1
    confidence = 100
    categories = ["lateral_movement", "c2", "ipc", "stealth"]
    authors = ["Kevin Ross", "Gemini"]
    minimum = "1.3"
    evented = True
    ttps = ["T1559"]
    mbcs = ["E1559"]

    CREATE = {"CreateMutexW", "CreateMutexA", "NtCreateMutant"}
    filter_apinames = CREATE | {"OpenMutexW", "OpenMutexA", "NtOpenMutant"}

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.mutexes = SharedObjects()

    def on_call(self, call, process):
        mutex_name = (
            self.get_argument(call, "Name") or self.get_argument(call, "MutexName") or self.get_argument(call, "ObjectName")
        )
        if not mutex_name or not isinstance(mutex_name, str) or not done(call):
            return

        mutex_lower = object_name(mutex_name)
        if not SYSTEM_OBJECTS.fullmatch(mutex_lower):
            self.mutexes.add(self, process, mutex_lower, mutex_name, call["api"] in self.CREATE)

    def on_complete(self):
        events = [{"mutex_name": n, "creator_process": maker, "accessor_process": user} for n, maker, user in self.mutexes.pairs(self)]
        if events:
            self.data.append({"ipc_mutex_synchronization": events})
        return bool(events)


class InterProcessCommsSharedMemory(Signature):
    name = "interprocess_comms_shared_memory"
    description = (
        "Inter-process communication via named shared memory (file mappings), possibly for routing local C2 traffic or injection"
    )
    severity = 1
    confidence = 100
    categories = ["lateral_movement", "c2", "ipc", "stealth"]
    authors = ["Kevin Ross", "Gemini"]
    minimum = "1.3"
    evented = True
    ttps = ["T1559"]
    mbcs = ["E1559"]

    CREATE = {"CreateFileMappingW", "CreateFileMappingA", "NtCreateSection"}
    filter_apinames = CREATE | {"OpenFileMappingW", "OpenFileMappingA", "NtOpenSection"}

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.sections = SharedObjects()

    def on_call(self, call, process):
        section_name = (
            self.get_argument(call, "Name")
            or self.get_argument(call, "lpName")
            or self.get_argument(call, "ObjectName")
            or self.get_argument(call, "FileName")
            or self.get_argument(call, "ObjectAttributesName")
        )
        if not section_name or not isinstance(section_name, str) or not done(call):
            return

        section_lower = object_name(section_name)
        if SYSTEM_OBJECTS.fullmatch(section_lower):
            return

        if "c:\\" in section_lower or "\\??\\c:\\" in section_lower:
            is_suspicious_mapping = False

            if section_lower.endswith(".exe") or section_lower.endswith(".bin") or section_lower.endswith(".tmp"):
                is_suspicious_mapping = True

            elif "\\users\\" in section_lower and any(p in section_lower for p in ("\\temp\\", "\\appdata\\", "\\downloads\\")):
                is_suspicious_mapping = True

            if not is_suspicious_mapping:
                return

        self.sections.add(self, process, section_lower, section_name, call["api"] in self.CREATE)

    def on_complete(self):
        events = [
            {"shared_memory_name": n, "creator_process": maker, "accessor_process": user} for n, maker, user in self.sections.pairs(self)
        ]
        if events:
            self.data.append({"ipc_shared_memory_transfers": events})
        return bool(events)


class WmCopyDataIPC(Signature):
    name = "wm_copydata_ipc"
    description = "Possible Inter-Process Communication (IPC) via WM_COPYDATA messages"
    severity = 3
    confidence = 80
    categories = ["evasion", "lateral_movement", "botnet", "ipc"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    references = ["https://cloud.google.com/blog/topics/threat-intelligence/stockstay-turla-intelligence-gathering"]
    ttps = ["T1559"]
    mbcs = ["E1559"]

    filter_apinames = {"SendMessageW", "SendMessageA", "SendMessageTimeoutW", "SendMessageTimeoutA"}

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.ret = False
        self.ipc_events = set()

    def on_call(self, call, process):
        api = call["api"]
        pid = process.get("process_id", "unknown")
        proc_name = process.get("process_name", "unknown")

        if api in ("SendMessageW", "SendMessageA", "SendMessageTimeoutW", "SendMessageTimeoutA"):
            msg = self.get_argument(call, "Msg")
            if msg:
                try:
                    if isinstance(msg, str):
                        try:
                            msg_val = int(msg, 0)
                        except ValueError:
                            msg_val = int(msg, 16)
                    else:
                        msg_val = int(msg)
                    # 0x004A is the Windows constant for WM_COPYDATA, which allows passing memory buffers between processes
                    if msg_val == 0x004A:
                        hwnd = self.get_argument(call, "hWnd") or "unknown"
                        event_msg = f"Process '{proc_name}' (PID: {pid}) sent a WM_COPYDATA message (0x4A) to window handle {hwnd}."
                        self._add_event(event_msg)
                except (ValueError, TypeError):
                    pass

    def _add_event(self, msg):
        if msg not in self.ipc_events:
            self.ipc_events.add(msg)
            self.mark_call()
            self.ret = True

    def on_complete(self):
        if self.ret:
            self.data.append({"wm_copydata_ipc_detected": list(self.ipc_events)})
        return self.ret
