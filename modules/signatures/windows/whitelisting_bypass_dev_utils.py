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

from modules.signatures.utils import re


class PersistsDotNetDevUtility(Signature):
    name = "persists_dev_util"
    description = "Attempts to bypass application allowlisting by copying and persisting .NET utility"
    severity = 3
    categories = ["masquerading", "evasion", "execution", "dotnet"]
    authors = ["ditekshen"]
    minimum = "1.3"
    evented = True
    ttps = ["T1118"]  # MITRE v6
    ttps += ["T1127", "T1218"]  # MITRE v6,7,8
    ttps += ["T1218.004"]  # MITRE v7,8

    filter_apinames = set(["CopyFileA", "CopyFileW", "CopyFileExW", "RegSetValueExA", "RegSetValueExW", "NtSetValueKey"])

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.devtools = [
            re.compile(r"[A-Za-z]:\\Windows\\Microsoft\.NET\\Framework(64)?\\v[^\\]*\\RegAsm\.exe", re.IGNORECASE),
            re.compile(r"[A-Za-z]:\\Windows\\Microsoft\.NET\\Framework(64)?\\v[^\\]*\\MSBuild\.exe", re.IGNORECASE),
            re.compile(r"[A-Za-z]:\\Windows\\Microsoft\.NET\\Framework(64)?\\v[^\\]*\\RegSvcs\.exe", re.IGNORECASE),
            re.compile(r"[A-Za-z]:\\Windows\\Microsoft\.NET\\Framework(64)?\\v[^\\]*\\InstallUtil\.exe", re.IGNORECASE),
        ]
        # The copy: what it is one of, in lower case both. Another copy made later hides none
        self.copies = dict()

    def on_call(self, call, process):
        if call["api"].startswith("CopyFile"):
            sname = self.get_argument(call, "ExistingFileName") or ""
            dname = self.get_argument(call, "NewFileName")
            if dname and any(re.search(tool, sname) for tool in self.devtools):
                self.copies[dname.lower()] = sname.lower()

        if call["api"] in ("RegSetValueExA", "RegSetValueExW", "NtSetValueKey"):
            buff = (self.get_argument(call, "Buffer") or "").lower()
            copy = next((copy for copy in self.copies if copy in buff), None)
            if copy:
                self.data.append({"copy": self.copies[copy] + " > " + copy})
                fname = self.get_argument(call, "FullName")
                if fname:
                    self.data.append({"regkey": fname})
                if self.pid:
                    self.mark_call()

    def on_complete(self):
        if len(self.data) > 0:
            return True

        return False


class SpwansDotNetDevUtiliy(Signature):
    name = "spawns_dev_util"
    description = "Application allowlisting bypass and injection detected"
    severity = 3
    categories = ["masquerading", "evasion", "execution", "dotnet"]
    authors = ["ditekshen", "Zane C. Bowers-Hadley"]
    minimum = "1.3"
    evented = True
    ttps = ["T1118"]  # MITRE v6
    ttps += ["T1127", "T1218"]  # MITRE v6,7,8
    ttps += ["T1218.004"]  # MITRE v7,8

    filter_apinames = set(
        ["CreateProcessInternalA", "CreateProcessInternalW", "CopyFileA", "CopyFileW", "CopyFileExW", "NtCreateUserProcess"]
    )

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.devtools = [
            re.compile(r"[A-Za-z]:\\Windows\\Microsoft\.NET\\Framework(64)?\\v[^\\]*\\RegAsm\.exe", re.IGNORECASE),
            re.compile(r"[A-Za-z]:\\Windows\\Microsoft\.NET\\Framework(64)?\\v[^\\]*\\MSBuild\.exe", re.IGNORECASE),
            re.compile(r"[A-Za-z]:\\Windows\\Microsoft\.NET\\Framework(64)?\\v[^\\]*\\RegSvcs\.exe", re.IGNORECASE),
            re.compile(r"[A-Za-z]:\\Windows\\Microsoft\.NET\\Framework(64)?\\v[^\\]*\\InstallUtil\.exe", re.IGNORECASE),
            re.compile(r"[A-Za-z]:\\Windows\\Microsoft\.NET\\Framework(64)?\\v[^\\]*\\mscorsvw\.exe", re.IGNORECASE),
            re.compile(r"[A-Z]:\\Windows\\Microsoft\.NET\\Framework(64)?\\v[^\\]*\\CasPol\.exe", re.IGNORECASE),
            re.compile(r"[A-Z]:\\Windows\\Microsoft\.NET\\Framework(64)?\\v[^\\]*\\MSBuild\.exe", re.IGNORECASE),
            re.compile(r"[A-Za-z]:\\Windows\\Microsoft\.NET\\Framework(64)?\\v[^\\]*\\AppLaunch\.exe", re.IGNORECASE),
            re.compile(r"[A-Za-z]:\\Windows\\Microsoft\.NET\\Framework(64)?\\v[^\\]*\\aspnet_regbrowsers\.exe", re.IGNORECASE),
            re.compile(r"[A-Za-z]:\\Windows\\Microsoft\.NET\\Framework(64)?\\v[^\\]*\\ilasm.exe", re.IGNORECASE),
        ]
        # The copy: what it is one of, in lower case both. Another copy made later hides none
        self.copies = dict()
        self.executecopy = False

    def on_call(self, call, process):
        if call["api"].startswith("CopyFile"):
            sname = self.get_argument(call, "ExistingFileName") or ""
            dname = self.get_argument(call, "NewFileName")
            if dname and any(re.search(tool, sname) for tool in self.devtools):
                self.copies[dname.lower()] = sname.lower()

        if (
            call["api"] == "CreateProcessInternalA"
            or call["api"] == "CreateProcessInternalW"
            or call["api"] == "NtCreateUserProcess"
        ):
            # What compiles for .NET starts mscorsvw.exe itself
            if self.is_installed_program(process, ("ngen.exe", "mscorsvw.exe", "ngentask.exe")):
                return
            cmdline = (self.get_argument(call, "CommandLine") or "").lower()
            appname = self.get_argument(call, "ApplicationName")
            if cmdline:
                creation_flags = self.get_argument(call, "CreationFlags")
                if creation_flags is None:
                    return
                flags = int(creation_flags, 16)
                # CREATE_SUSPENDED. Without a window alone is how an installer registers its assembly
                if flags & 0x4:
                    copy = next((copy for copy in self.copies if copy in cmdline), None)
                    for tool in self.devtools:
                        if "{path}" in cmdline:
                            appname = self.get_argument(call, "ApplicationName")
                            if appname:
                                if re.search(tool, appname):
                                    procname = process["process_name"]
                                    self.data.append({"process": procname + " > " + appname})
                                    if self.pid:
                                        self.mark_call()
                        elif copy:
                            self.executecopy = True
                            procname = process["process_name"]
                            self.data.append({"copy": self.copies[copy] + " > " + copy})
                            self.data.append({"process": procname + " > " + copy})
                            if self.pid:
                                self.mark_call()
                        elif re.search(tool, cmdline):
                            procname = process["process_name"]
                            spawnapp = self.get_argument(call, "ApplicationName")
                            if not spawnapp:
                                spawnapp = cmdline
                            self.data.append({"process": procname + " > " + spawnapp})
                            if self.pid:
                                self.mark_call()
            # Handle cases were CommandLine is null
            elif appname:
                flags = int(self.get_argument(call, "CreationFlags"), 16)
                # CREATE_SUSPENDED. Without a window alone is how an installer registers its assembly
                if flags & 0x4:
                    for tool in self.devtools:
                        if re.search(tool, appname):
                            procname = process["process_name"]
                            self.data.append({"process": procname + " > " + appname})
                            if self.pid:
                                self.mark_call()

    def on_complete(self):
        if len(self.data) > 0:
            if self.executecopy:
                self.description = "{0} {1}".format(self.description, "by copying and executing .NET utility in a suspended state")
            else:
                self.description = "{0} {1}".format(self.description, "by executing .NET utility in a suspended state")
            return True

        return False
