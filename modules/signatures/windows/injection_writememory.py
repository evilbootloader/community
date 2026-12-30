# Copyright (C) 2024 Kevin Ross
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

from modules.signatures.windows_memory import WRITES, Creations, done, instance, mark, named, target_of


class InjectionWriteRemoteProcess(Signature):
    name = "injection_write_process"
    description = "Writes to the memory another process"
    severity = 2
    categories = ["injection", "unpacking"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    ttps = ["T1055"]  # MITRE v6,7,8

    filter_apinames = WRITES | Creations.CALLS

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.pairs = set()
        self.creations = Creations()

    def on_call(self, call, process):
        self._wrote(self.creations.calls(self, call, process))

    def _wrote(self, calls):
        for process, target, _, _, where in calls:
            if (instance(process), target) not in self.pairs:
                self.pairs.add((instance(process), target))
                self.data.append(
                    {
                        "write_memory": "Process %s with process ID %s wrote to the memory of process %s"
                        % (process["process_name"].lower(), process["process_id"], named(self, target))
                    }
                )
            mark(self, where)

    def on_complete(self):
        self._wrote(self.creations.rest())
        return bool(self.pairs)


class InjectionWriteEXEProcess(Signature):
    name = "injection_write_exe_process"
    description = "Writes an executable to the memory of another process"
    severity = 3
    categories = ["injection", "unpacking"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    ttps = ["T1055"]  # MITRE v6,7,8

    filter_apinames = set(["NtWow64WriteVirtualMemory64", "WriteProcessMemory", "NtWriteVirtualMemory"])

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.pairs = set()

    def on_call(self, call, process):
        target = target_of(self, call, process)
        if target in (None, process["process_id"]) or not done(call):
            return
        pair = instance(process), target
        if (self.get_argument(call, "Buffer") or "").startswith("MZ") or pair in self.pairs:
            if pair not in self.pairs:
                self.pairs.add(pair)
                self.data.append(
                    {
                        "write_exe_memory": "Process %s with process ID %s wrote an executable to the process %s"
                        % (process["process_name"].lower(), process["process_id"], named(self, target))
                    }
                )
            self.mark_call()

    def on_complete(self):
        return bool(self.pairs)
