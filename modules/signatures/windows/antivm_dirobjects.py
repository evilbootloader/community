# Copyright (C) 2015 KillerInstinct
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


class AntiVMDirectoryObjects(Signature):
    name = "antivm_directory_objects"
    description = "Enumerates directory objects, possibly probing for Virtual Machine objects."
    # 2 for the devices and drivers. The other names, the letters of the drives and of the serial ports among them, are what a terminal
    # program or a setup lists too (QueryDosDevice)
    severity = 1
    confidence = 80
    categories = ["anti-vm"]
    authors = ["KillerInstinct"]
    minimum = "1.3"
    evented = True
    ttps = ["T1083"]  # MITRE v6,7,8
    ttps += ["U1332"]  # Unprotect
    mbcs = ["OB0001", "B0009", "B0009.001", "OB0007", "E1083"]
    mbcs += ["OC0001"]  # micro-behaviour

    filter_apinames = set(["NtOpenDirectoryObject", "NtQueryDirectoryObject"])

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.directories = set()
        # An open directory by its handle: its name, and how often it was asked for more entries
        self.opened = {}

    def on_call(self, call, process):
        handle = (process["process_id"], process["first_seen"], self.get_argument(call, "DirectoryHandle"))
        if call["api"] == "NtOpenDirectoryObject":
            if call["status"]:
                self.opened[handle] = [self.get_argument(call, "ObjectAttributes"), 0]
        elif handle in self.opened:
            directory = self.opened[handle]
            directory[1] += 1 + (call.get("repeated") or 0)
            # Read to its end, in however few calls (STATUS_NO_MORE_ENTRIES), or a good way
            if (call["return"] == "0x8000001a" or directory[1] > 40) and directory[0] and directory[0] not in self.directories:
                self.directories.add(directory[0])
                if directory[0].lower().rstrip("\\") in ("\\device", "\\driver"):
                    self.severity = 2
                if self.pid:
                    self.mark_call()

    def on_complete(self):
        if self.directories:
            for dirobj in self.directories:
                self.data.append({"Object": dirobj})
                self.weight += 1
            return True

        return False
