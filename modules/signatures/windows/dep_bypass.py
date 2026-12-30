# Copyright (C) 2015 Optiv, Inc. (brad.spengler@optiv.com)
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


class DEPBypass(Signature):
    name = "dep_bypass"
    description = "Made the stack of a thread or the data of an image executable (DEP bypass)"
    severity = 3
    categories = ["exploit"]
    authors = ["Optiv"]
    minimum = "1.3"
    evented = True
    ttps = ["T1089"]  # MITRE v6
    ttps += ["T1562", "T1562.001"]  # MITRE v7,8
    mbcs = ["OB0006", "B0037"]

    # The kernel's side: that also has the calls of a program that goes past ntdll
    kernel_calls = True

    filter_apinames = set(["NtProtectVirtualMemory"])

    # DRAKVUF says what the memory is that a call makes executable (procmon's MemUse), and only of such a call.
    # Private memory, going from RW to RWX, is what .NET, Java and VBA do with the code that they compile: it is
    # none of the two, and nor is the code of an image, where Office, Chrome and .NET put their hooks.
    USES = {"STACK": "the stack of the calling thread", "IMAGE_DATA": "the data of an image"}

    # An image's data counts where the program could write to it and not run it. Windows makes a page of wow64cpu.dll
    # that is only read executable in every 32-bit process, and Chrome and PowerShell one of theirs. What it was is
    # not known of a call that went past ntdll: that one counts.
    WRITABLE = {0x04, 0x08}     # PAGE_READWRITE, PAGE_WRITECOPY

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.found = {}

    def on_call(self, call, process):
        memory = self.USES.get(self.get_argument(call, "MemUse"))
        if memory is None or not call["status"]:
            return
        before = self.get_raw_argument(call, "OldProtection")
        if self.get_argument(call, "MemUse") == "IMAGE_DATA" and before is not None:
            # Without the modifiers (PAGE_GUARD and those above it)
            if int(str(before), 16) & 0xFF not in self.WRITABLE:
                return
        self.found[f"{process['process_name']}:{process['process_id']}", memory] = True
        if self.pid:
            self.mark_call()

    def on_complete(self):
        for process, memory in self.found:
            self.data.append({"process": process, "memory": memory})
        return bool(self.found)
