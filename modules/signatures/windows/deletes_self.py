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


class DeletesSelf(Signature):
    name = "deletes_self"
    description = "Deletes its original binary from disk"
    severity = 3
    categories = ["persistence"]
    authors = ["Optiv"]
    minimum = "1.2"
    evented = True
    ttps = ["T1107"]  # MITRE v6
    ttps += ["T1070"]  # MITRE v6,7,8
    ttps += ["T1070.004"]  # MITRE v7,8
    mbcs = ["OB0006", "F0007"]
    mbcs += ["OC0001", "C0047"]  # micro-behaviour

    filter_apinames = set(
        ["NtDeleteFile", "DeleteFileA", "DeleteFileW", "MoveFileWithProgressW", "MoveFileWithProgressTransactedW"]
    )

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        # get the path of the initial monitored executable: of the first
        # process that is not sandboxd's own launch (`launcher`)
        self.initialpath = None
        initialproc = next((p for p in self.results.get("behavior", {}).get("processes", []) if not p.get("launcher")), None)
        if initialproc and initialproc["module_path"]:
            self.initialpath = initialproc["module_path"].lower()

    def on_call(self, call, process):
        if not call["status"]:
            return None

        if call["api"] != "MoveFileWithProgressW" and call["api"] != "MoveFileWithProgressTransactedW":
            filename = self.get_argument(call, "FileName").lower()
            if filename == self.initialpath:
                if self.pid:
                    self.mark_call()
                return True
        elif self.initialpath:
            filename = self.get_argument(call, "ExistingFileName").lower()
            # here we treat any move from the original binary's location as a deletion, including
            # cases where the original containing directory has been moved
            if filename == self.initialpath or (
                len(filename) > 1
                and (
                    (filename[-1] == "\\" and self.initialpath.startswith(filename)) or self.initialpath.startswith(filename + "\\")
                )
            ):
                if self.pid:
                    self.mark_call()
                return True

    def on_complete(self):
        # What none of the calls above shows: a deletion through the handle of
        # the open file or by a system call of the sample's own, and the file
        # of a script or a document, which a program of Windows runs. That one
        # is known by its name; written again it was saved, not deleted.
        summary = self.results.get("behavior", {}).get("summary", {})
        name = (self.results.get("target", {}).get("file", {}).get("name") or "").lower()
        if (self.initialpath or "").endswith("\\" + name):
            name = ""
        written = {path.lower() for path in summary.get("write_files", [])} if name else ()
        for path in summary.get("delete_files", []):
            lower = path.lower()
            if lower == self.initialpath or (name and lower.endswith("\\" + name) and lower not in written):
                self.data.append({"file": path})
                return True
        return False
