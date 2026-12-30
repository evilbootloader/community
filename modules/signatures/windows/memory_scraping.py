# Copyright (C) 2025 Kevin Ross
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

from modules.signatures.windows_memory import CRASH_REPORTERS, done, either_form, instance, named, target_of


class ReadsMemoryRemoteProcess(Signature):
    name = "reads_memory_remote_process"
    description = "Reads from the memory of another process"
    severity = 2
    categories = ["memory scraping", "injection"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True

    # Windows' own, and Office's helper, which reads the program that started it
    READERS = CRASH_REPORTERS | {"aimgr.exe"}
    filter_apinames = either_form(["ReadProcessMemory", "NtReadVirtualMemory"])

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.pairs = set()

    def on_call(self, call, process):
        # A real handle to the caller itself (OpenProcess on its own PID) is
        # not another process: the PID the handle is of, where the monitor
        # gives it, decides
        target = target_of(self, call, process)
        if target in (None, process["process_id"]) or not done(call) or self.is_installed_program(process, self.READERS):
            return
        pair = instance(process), target
        if pair not in self.pairs:
            self.pairs.add(pair)
            self.data.append(
                {
                    "read_memory": "Process %s with process ID %s read from the memory of process %s"
                    % (process["process_name"].lower(), process["process_id"], named(self, target))
                }
            )
        self.mark_call()

    def on_complete(self):
        return bool(self.pairs)
