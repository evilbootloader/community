# Copyright (C) 2015 Optiv, Inc. (brad.spengler@optiv.com)
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

from lib.cuckoo.common.abstracts import Signature


class DeletesShadowCopies(Signature):
    name = "deletes_shadow_copies"
    description = "Attempts to delete or modify volume shadow copies"
    severity = 3
    categories = ["ransomware"]
    authors = ["Optiv", "Zane C. Bowers-Hadley"]
    minimum = "1.2"
    evented = True
    ttps = ["T1490"]  # MITRE v6,7,8
    mbcs = ["OB0008", "F0014"]

    filter_apinames = set(["CreateProcessInternalW", "ShellExecuteExW", "NtCreateUserProcess"])

    @staticmethod
    def _deletes(command):
        if "vssadmin" in command:
            return "delete" in command and "shadows" in command or "resize" in command and "shadowstorage" in command
        return ("wmic" in command or "win32_shadowcopy" in command) and "shadowcopy" in command and "delete" in command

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
