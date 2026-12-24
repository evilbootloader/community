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


class Suspicious_NTDLL_DiskLoad(Signature):
    name = "suspicious_ntdll_disk_load"
    description = "Loads clean ntdll.dll from disk, possibly for syscall/anti-EDR"
    severity = 3
    categories = ["syscall", "anti-edr", "unhooking"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    ttps = ["T1562.001", "T1055"]  # MITRE v6,7,8

    filter_apinames = set(["NtCreateFile", "NtCreateSection", "NtOpenFile", "NtProtectVirtualMemory", "NtReadFile"])

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.ret = False
        self.filehandle = ""
        self.opened = False
        self.mapped = False

    def on_call(self, call, process):
        if call["api"] in ["NtCreateFile", "NtOpenFile"]:
            filename = self.get_argument(call, "FileName")
            if filename and filename.lower().endswith(r"\system32\ntdll.dll"):
                filehandle = self.get_argument(call, "FileHandle")
                self.filehandle = filehandle
                self.opened = True
                self.mark_call()
                # The open alone is no load: the WoW64 loader opens
                # system32\ntdll.dll (READ_CONTROL, nothing read or mapped)
                # at the start of every 32-bit process. Reading the file, or
                # mapping it and making the copy writable, is.

        # A later call belongs to the file by the name it carries itself, and
        # by the handle only where it has none: the number is another file's
        # once this one is closed, which DRAKVUF's apimon does not report. Any
        # program that looks at ntdll.dll and then loads a DLL matched so.
        if call["api"] == ("NtReadFile") and self.opened:
            filehandle = self.get_argument(call, "FileHandle")
            handlename = self.get_argument(call, "HandleName") or ""
            if "ntdll.dll" in handlename.lower() and (
                filehandle == self.filehandle or handlename.lower().endswith("\\ntdll.dll")
            ):
                self.mark_call()
                self.ret = True

        if call["api"] == ("NtCreateSection") and self.opened:
            filehandle = self.get_argument(call, "FileHandle")
            filename = self.get_argument(call, "FileName") or ""
            if filename.lower().endswith("\\ntdll.dll") if filename else filehandle == self.filehandle:
                self.mapped = True
                self.mark_call()

        if call["api"] == ("NtProtectVirtualMemory"):
            if self.mapped:
                # The module, where the monitor names it (capemon); the
                # mapped copy has no module name of its own otherwise
                modulename = self.get_argument(call, "ModuleName")
                if not modulename or modulename.lower() == "ntdll.dll":
                    protection = self.get_argument(call, "NewAccessProtection")
                    try:
                        protection = int(str(protection), 16)
                    except ValueError:
                        protection = 0
                    # 0x40 PAGE_EXECUTE_READWRITE, 0x80 PAGE_EXECUTE_WRITECOPY, 0x04 PAGE_READWRITE
                    if protection in (0x40, 0x80, 0x04):
                        self.mark_call()
                        self.ret = True

    def on_complete(self):
        return self.ret
