# Copyright (C) 2020 ditekshen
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
from modules.signatures.windows.windows_utilities import programs


def runs(signature, names, arguments=""):
    """Whether a command starts one of `names`, with arguments that the expression `arguments` is in. cmd.exe puts a second
    blank after the name."""
    for cmdline in signature.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
        if not programs(cmdline).isdisjoint(names) and re.search(arguments, cmdline, re.I):
            signature.data.append({"command": cmdline})
            return True
    return False


class SystemInfoDiscoveryCMD(Signature):
    name = "system_info_discovery_cmd"
    description = "Collects system information via command line"
    severity = 2
    categories = ["discovery"]
    authors = ["ditekshen"]
    minimum = "1.3"
    evented = True
    ttps = ["T1082", "T1059"]  # MITRE v6,7,8
    mbcs = ["OB0007", "E1082", "OB0009", "E1059"]

    def on_complete(self):
        return runs(self, {"hostname", "systeminfo"}) or runs(self, {"net", "net1"}, r"\sconfig\s+(server|workstation)")


class SystemUserDiscoveryCMD(Signature):
    name = "system_user_discovery_cmd"
    description = "Collects system owner/user information via command line"
    severity = 2
    categories = ["discovery"]
    authors = ["ditekshen"]
    minimum = "1.3"
    evented = True
    ttps = ["T1033", "T1059", "T1082"]  # MITRE v6,7,8
    mbcs = ["OB0007", "E1082", "OB0009", "E1059"]

    def on_complete(self):
        return runs(self, {"whoami"})


class SystemAccountDiscoveryCMD(Signature):
    name = "system_account_discovery_cmd"
    description = "Collects system account information via command line"
    severity = 2
    categories = ["discovery"]
    authors = ["ditekshen"]
    minimum = "1.3"
    evented = True
    ttps = ["T1059", "T1082", "T1087"]  # MITRE v6,7,8
    mbcs = ["OB0007", "E1082", "OB0009", "E1059"]

    def on_complete(self):
        return runs(self, {"net", "net1"}, r"\s(user|group|localgroup)\b")


class SystemNetworkDiscoveryCMD(Signature):
    name = "system_network_discovery_cmd"
    description = "Collects system network information via command line"
    severity = 2  # as its neighbours: an administrator's batch file asks for the same
    categories = ["discovery"]
    authors = ["ditekshen"]
    minimum = "1.3"
    evented = True
    ttps = ["S0103", "S0359"]  # MITRE
    ttps += ["T1016", "T1059", "T1082"]  # MITRE v6,7,8
    mbcs = ["OB0007", "E1082", "OB0009", "E1059"]

    def on_complete(self):
        return (
            runs(self, {"route", "ipconfig", "nltest"})
            or runs(self, {"netsh"}, r"\swlan\s+show\s+(profile|networks)")
            or runs(self, {"net", "net1"}, r"\sview\b")
        )


class SystemInfoDiscoveryPWSH(Signature):
    name = "system_info_discovery_pwsh"
    description = "Collects system information via PowerShell"
    severity = 2
    categories = ["discovery"]
    authors = ["ditekshen"]
    minimum = "1.3"
    evented = True
    ttps = ["T1059", "T1082"]  # MITRE v6,7,8
    ttps += ["T1059.001"]  # MITRE v7,8
    mbcs = ["OB0007", "E1082", "OB0009", "E1059"]

    def on_complete(self):
        indicators = [
            ".*Get-Host.*",
            ".*Get-ComputerInfo.*",
            ".*Get-WmiObject.*Win32_Computersystem.*",
        ]

        for indicator in indicators:
            match = self.check_executed_command(pattern=indicator, regex=True)
            if match:
                self.data.append({"command": match})
                return True

        return False


class SystemNetworkDiscoveryPWSH(Signature):
    name = "system_network_discovery_pwsh"
    description = "Collects system network information via PowerShell"
    severity = 3
    categories = ["discovery"]
    authors = ["ditekshen"]
    minimum = "1.3"
    evented = True
    ttps = ["T1016", "T1059", "T1082"]  # MITRE v6,7,8
    ttps += ["T1059.001"]  # MITRE v7,8
    mbcs = ["OB0007", "E1082", "OB0009", "E1059"]

    def on_complete(self):
        indicators = [
            ".*Get-NetIPConfiguration.*",
            ".*Get-NetIPAddress.*",
        ]

        for indicator in indicators:
            match = self.check_executed_command(pattern=indicator, regex=True)
            if match:
                self.data.append({"command": match})
                return True

        return False


class SystemCurrentlyLoggedinUserCMD(Signature):
    name = "system_currently_loggedin_user_cmd"
    description = "Queries for the currently logged-in user"
    severity = 2
    categories = ["discovery"]
    authors = ["ditekshen"]
    minimum = "1.3"
    evented = True
    ttps = ["T1082", "T1059"]  # MITRE v6,7,8
    mbcs = ["OB0007", "E1082", "OB0009", "E1059"]

    def on_complete(self):
        return runs(self, {"quser"})
