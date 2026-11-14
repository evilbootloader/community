# Copyright (C) 2017 Kevin Ross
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


class TerminatesRemoteProcess(Signature):
    name = "terminates_remote_process"
    description = "Terminates another process"
    severity = 2
    categories = ["persistence", "stealth"]
    # Migrated by @CybercentreCanada
    authors = ["Kevin Ross", "@CybercentreCanada"]
    minimum = "1.2"
    mbcs = ["C0018"]
    evented = True

    filter_apinames = set(["NtTerminateProcess"])

    # NtTerminateProcess on itself: the pseudo-handle -1, or 0 (every other
    # thread of the caller, the first half of ExitProcess).
    _SELF = (0, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF)

    @staticmethod
    def _number(value):
        try:
            return int(str(value), 16)
        except ValueError:
            return None

    def on_call(self, call, process):
        # As a number: DRAKVUF prints 0x0 where capemon prints 0x00000000, and
        # every process that exits was "terminating another process".
        if self._number(self.get_argument(call, "ProcessHandle")) in self._SELF:
            return
        # A real handle to itself (OpenProcess on its own pid): procmon's
        # ExitPid names the process that ends.
        target = self._number(self.get_argument(call, "ExitPid"))
        if target is not None and target == process.get("process_id"):
            return
        if self.pid:
            self.mark_call()
            self.data.append({"process": self.get_name_from_pid(self.pid)})

    def on_complete(self):
        if self.data:
            return True
        else:
            return False
