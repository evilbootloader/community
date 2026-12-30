# Copyright (C) 2016 Claudio "nex" Guarnieri (@botherder)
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


class ZoneID(Signature):
    name = "modify_zoneid_ads"
    description = "Modifies the ZoneTransfer.ZoneID in Zone.Identifier ADS, " "generally to disable security warnings"
    severity = 2
    categories = ["generic"]
    # Migrated by @CybercentreCanada
    authors = ["nex", "@CybercentreCanada"]
    minimum = "2.0"
    ttps = ["T1070", "T1096"]
    evented = True

    filter_apinames = set(["NtWriteFile"])

    def on_call(self, call, _):
        file_path = self.get_argument(call, "HandleName") or ""
        if file_path.lower().endswith((":zone.identifier", ":zone.identifier:$data")):
            # 3 and 4 are the internet and what is not trusted: what a browser writes there, and what the warning comes from
            if re.search(r"zoneid\s*=\s*[0-2]\b", self.get_argument(call, "Buffer") or "", re.I):
                self.data.append({"file": file_path})
                if self.pid:
                    self.mark_call()
                return True
