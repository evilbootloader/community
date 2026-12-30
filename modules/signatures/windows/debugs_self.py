# Copyright (C) 2014 Optiv Inc. (brad.spengler@optiv.com)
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

from modules.signatures.windows_memory import argument, process_at


class DebugsSelf(Signature):
    name = "debugs_self"
    description = "Debugs itself to thwart analysis"
    severity = 3
    categories = ["stealth"]
    authors = ["Optiv"]
    minimum = "1.2"
    evented = True
    mbcs = ["OB0001", "B0002", "B0002.024"]

    filter_apinames = set(["CreateProcessInternalW"])

    def on_call(self, call, process):
        # DEBUG_PROCESS, DEBUG_ONLY_THIS_PROCESS
        if (argument(self, call, "CreationFlags") or 0) & 3:
            proc = process_at(self, argument(self, call, "ProcessId"), call)
            if proc and proc["module_path"] and proc["module_path"].lower() == (process["module_path"] or "").lower():
                # On a copy of ourselves
                if self.pid:
                    self.mark_call()
                return True
