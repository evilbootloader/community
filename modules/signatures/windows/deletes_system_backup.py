# Copyright (C) 2022 ditekshen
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


class DeletesSystemStateBackup(Signature):
    name = "deletes_system_state_backup"
    description = "Attempts to delete system state backup"
    severity = 3
    categories = ["ransomware"]
    authors = ["ditekshen", "Zane C. Bowers-Hadley"]
    minimum = "1.3"
    evented = True
    ttps = ["T1490"]  # MITRE v6,7,8
    mbcs = ["OB0008", "F0014"]

    filter_apinames = set(["CreateProcessInternalW", "ShellExecuteExW", "NtCreateUserProcess"])

    @staticmethod
    def _deletes(command):
        return "wbadmin" in command and "delete" in command and ("systemstatebackup" in command or "catalog" in command)

    def on_call(self, call, process):
        if call["api"] == "ShellExecuteExW":
            command = "%s %s" % (self.get_argument(call, "FilePath"), self.get_argument(call, "Parameters"))
        else:
            command = self.get_argument(call, "CommandLine") or ""
        if self._deletes(command.lower()):
            if self.pid:
                self.mark_call()
            return True

    def on_complete(self):
        # A process made by a system call of the sample's own has no API's
        # record: the kernel's command line of it is in the summary
        for command in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            if self._deletes(command.lower()):
                self.data.append({"command": command})
                return True
        return False
