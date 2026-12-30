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


class SetupAPIDiskInformation(Signature):
    name = "antivm_generic_disk_setupapi"
    description = "Queries information on disks for anti-virtualization via Device Information APIs"
    # Backup and disc burning programs and driver setups list them too: no name of a virtual machine is asked for
    severity = 1
    categories = ["anti-vm"]
    authors = ["Optiv"]
    minimum = "1.3"
    evented = True
    ttps = ["T1082", "T1497"]  # MITRE v6
    ttps += ["T1497.001"]  # MITRE v7,8
    ttps += ["U1332"]  # Unprotect
    mbcs = ["OB0001", "B0009", "OB0007", "E1082"]

    filter_apinames = set(["SetupDiGetClassDevsA", "SetupDiGetClassDevsW"])

    def on_call(self, call, process):
        # The setup classes DiskDrive and CDROM, and the interface classes of the same
        guid = (self.get_argument(call, "ClassGuid") or "").strip('"{}').upper()
        if guid in (
            "4D36E967-E325-11CE-BFC1-08002BE10318",
            "4D36E965-E325-11CE-BFC1-08002BE10318",
            "53F56307-B6BF-11D0-94F2-00A0C91EFB8B",
            "53F56308-B6BF-11D0-94F2-00A0C91EFB8B",
        ):
            if self.pid:
                self.mark_call()
            return True
