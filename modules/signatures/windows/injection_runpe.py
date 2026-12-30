# Copyright (C) 2014-2016 glysbays, Optiv, Inc. (brad.spengler@optiv.com), KillerInstinct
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


class InjectionRUNPE(Signature):
    name = "injection_runpe"
    description = "Executed a process and injected code into it, probably while unpacking"
    severity = 3
    categories = ["injection"]
    authors = ["glysbaysb", "Optiv", "KillerInstinct"]
    minimum = "1.3"
    evented = True
    ttps = ["T1055"]  # MITRE v6,7,8
    mbcs = ["OB0006", "OB0013", "E1055"]

    # The calls on another process that the steps are made of, and on a thread of it
    ON_THREAD = {"NtGetContextThread", "NtSetContextThread", "NtResumeThread"}
    filter_apinames = Creations.CALLS | WRITES | ON_THREAD | either_form({
        "NtUnmapViewOfSection", "NtAllocateVirtualMemory", "NtMapViewOfSection", "NtResumeProcess"})

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.lastprocess = None
        self.creations = Creations()

    def on_call(self, call, process):
        if process is not self.lastprocess:
            if self.on_complete():
                return True
            # technically we should have a separate state machine for each created process, but a sample
            # may use a handle to its child that nobody can tell whose it is: this is sufficient
            self.sequence = 0
            self.lastprocess = process

        # CreateProcess itself allocates in the new process, writes into it and
        # resumes it, all before it returns: that is no injection
        for entry in self.creations.calls(self, call, process, call["api"] in self.ON_THREAD):
            if self._step(*entry):
                return True

    def on_complete(self):
        return any(self._step(*entry) for entry in self.creations.rest())

    def _step(self, process, target, tid, call, where):
        api, child = api_of(call), target in self.creations.children
        if not self.creations.children or not child and isinstance(target, int):
            return
        if api in ("NtUnmapViewOfSection", "NtAllocateVirtualMemory", "NtGetContextThread") and self.sequence == 0:
            self.sequence = 1
        elif (api in WRITES or api in ("NtMapViewOfSection", "NtSetContextThread")) and self.sequence in (1, 2):
            self.sequence = self.sequence + 1
        elif api in ("NtResumeThread", "NtResumeProcess") and self.sequence in (2, 3) and child:
            self.data.append({"injection": "{0}({1}) -> {2}".format(process["process_name"], process["process_id"], named(self, target))})
            mark(self, where)
            return True
