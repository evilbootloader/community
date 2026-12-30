# Copyright (C) 2012-2016 JoseMi "h0rm1" Holguin (@j0sm1), Optiv, Inc. (brad.spengler@optiv.com), KillerInstinct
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

from lib.cuckoo.common.abstracts import Signature

from modules.signatures.windows_memory import WRITES, Creations, api_of, either_form, mark, named


class InjectionCRT(Signature):
    name = "injection_createremotethread"
    description = "Code injection with CreateRemoteThread in a remote process"
    severity = 3
    categories = ["injection"]
    authors = ["JoseMi Holguin", "nex", "Optiv", "KillerInstinct"]
    minimum = "1.3"
    evented = True
    ttps = ["T1055"]  # MITRE v6,7,8
    ttps += ["U1226"]  # Unprotect
    mbcs = ["OB0006", "OB0013", "E1055"]

    # The calls on another process that the steps are made of, and on a thread of it
    ON_THREAD = {"NtQueueApcThread", "NtQueueApcThreadEx", "NtQueueApcThreadEx2"}
    THREADS = {"CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThread", "NtCreateThreadEx"}
    ALLOCATIONS = {"VirtualAllocEx", "VirtualAllocExNuma", "NtAllocateVirtualMemory"}
    filter_apinames = Creations.CALLS | WRITES | THREADS | ON_THREAD | either_form(ALLOCATIONS | {"NtMapViewOfSection"})

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.lastprocess = None
        self.creations = Creations()

    def on_call(self, call, process):
        if process is not self.lastprocess:
            if self.on_complete():
                return True
            self.sequence = 0
            self.lastprocess = process

        # What CreateProcess does in the child it makes is no injection
        for entry in self.creations.calls(self, call, process, call["api"] in self.ON_THREAD):
            if self._step(*entry):
                return True

    def on_complete(self):
        return any(self._step(*entry) for entry in self.creations.rest())

    def _step(self, process, target, tid, call, where):
        api = api_of(call)
        if api == "NtMapViewOfSection" and self.sequence == 0:
            self.sequence = 2
        elif api in self.ALLOCATIONS and self.sequence == 0:
            self.sequence = 1
        elif api in WRITES and self.sequence == 1:
            self.sequence = 2
        elif api in WRITES and self.sequence == 2:
            addr = int(self.get_argument(call, "BaseAddress"), 16)
            buf = self.get_argument(call, "Buffer")
            if addr >= 0x7C900000 and addr < 0x80000000 and buf.startswith("\\xe9"):
                self.description = "Code injection via WriteProcessMemory-modified NTDLL code in a remote process"
                return self._found(process, target, where)
        elif api in self.THREADS and self.sequence == 2:
            return self._found(process, target, where)
        elif api in self.ON_THREAD and self.sequence == 2:
            self.description = "Code injection with NtQueueApcThread in a remote process"
            return self._found(process, target, where)

    def _found(self, process, target, where):
        self.data.append({"injection": "{0}({1}) -> {2}".format(process["process_name"], process["process_id"], named(self, target))})
        mark(self, where)
        return True
