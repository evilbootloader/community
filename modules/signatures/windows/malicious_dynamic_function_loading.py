# CAPE - Config And Payload Extraction
# Copyright(C) 2018 redsand (redsand@redsand.net)
#
# This program is free software : you can redistribute it and / or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.If not, see <http://www.gnu.org/licenses/>.

from lib.cuckoo.common.abstracts import Signature

from modules.signatures.windows_memory import RESOLVES, function_asked, instance


class malicious_dynamic_function_loading(Signature):
    name = "malicious_dynamic_function_loading"
    description = "Possible malicious dynamic function loading detected"
    severity = 1
    confidence = 30     # its category alone would make a program Malicious
    categories = ["malware"]
    authors = ["redsand"]
    minimum = "1.3"
    evented = True
    ttps = ["T1073"]  # MITRE v6
    ttps += ["T1574", "T1574.002"]  # MITRE v7,8
    mbcs = ["F0015"]

    filter_apinames = RESOLVES | {"LdrLoadDll"}

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.dll_loaded = False
        self.found = {}
        self.malicious_functions = [
            "LookupAccountNameLocalW",
            "LookupAccountNameLocalA",
            "LookupAccountSidW",
            "LookupAccountSidA",
            "LookupAccountSidLocalW",
            "LookupAccountSidLocalA",
            "LookupAccountNameW",
            "LookupAccountNameA",
            "NetLocalGroupGetMembers",
            "SamConnect",
            "SamLookupNamesInDomain",
            "OpenProcessToken",
            "SetThreadToken",
            "DuplicateTokenEx",
            "AdjustTokenPrivileges",
            "OpenThreadToken",
        ]

    def on_call(self, call, process):
        if call["api"] == "LdrLoadDll":
            self.dll_loaded = True
        elif self.dll_loaded and call["api"] in RESOLVES and not self.is_installed_program(process, (process["process_name"].lower(),)):
            arg = function_asked(self, call)
            found = self.found.setdefault(instance(process), set())
            if arg in self.malicious_functions and arg not in found:
                found.add(arg)
                self.data.append({"SuspiciousDynamicFunction": arg})
                if self.pid:
                    self.mark_call()

    def on_complete(self):
        # An installer looks up two, OpenProcessToken and AdjustTokenPrivileges, to restart Windows (NSIS)
        return any(len(found) > 2 for found in self.found.values())
