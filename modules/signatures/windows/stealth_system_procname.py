# Copyright (C) 2017 Kevin Ross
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


class StealthSystemProcName(Signature):
    name = "stealth_system_procname"
    description = "Created a process named as a common system process"
    severity = 2
    categories = ["stealth"]
    # Migrated by @CybercentreCanada
    authors = ["Kevin Ross", "@CybercentreCanada"]
    minimum = "1.2"
    ttps = ["T1036"]
    mbcs = ["C0017"]

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.systemprocs = [
            "csrss.exe",
            "explorer.exe",
            "lsass.exe",
            "spoolsv.exe",
            "services.exe",
            "svchost.exe",
            "taskmgr.exe",
            "winlogon.exe",
        ]

    def run(self):
        # By the file the kernel started, whatever call or service did it. explorer.exe is in Windows itself
        for process in self.results.get("behavior", {}).get("processes", []):
            folder, _, name = (process.get("module_path") or "").lower().rpartition("\\")
            home = r"\\windows(\\syswow64)?$" if name == "explorer.exe" else r"\\windows\\(system32|syswow64)$"
            if name in self.systemprocs and folder and not re.match(r"([a-z]:|\\device\\harddiskvolume\d+|\\systemroot)?" + home, folder):
                if name != "svchost.exe":
                    self.severity = 3
                self.data.append({"process": process["module_path"]})
        return bool(self.data)
