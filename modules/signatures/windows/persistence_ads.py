# Copyright (C) 2012,2015 Claudio "nex" Guarnieri (@botherder), Optiv, Inc. (brad.spengler@optiv.com)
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

# The lines of a mark of the web. Two long addresses fit
ZONE_LINE = re.compile(
    r"\s*($|\[ZoneTransfer\]|(ZoneId|ReferrerUrl|HostUrl|HostIpAddress|AppZoneId|AppDefinedZoneId|LastWriterPackageFamilyName)\s*=)", re.I
)
MAX_ZONE = 8192


class ADS(Signature):
    name = "persistence_ads"
    description = "Attempts to interact with an Alternate Data Stream (ADS)"
    severity = 3
    categories = ["persistence"]
    authors = ["nex", "Optiv"]
    minimum = "0.5"
    ttps = ["T1096"]  # MITRE v6
    ttps += ["T1564", "T1564.004"]  # MITRE v7,8
    ttps += ["U0501"]  # Unprotect
    mbcs = ["OB0012"]
    evented = True

    filter_apinames = set(["NtWriteFile"])

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        # Streams of the names that are left out below, with something else in them than what Windows keeps there
        self.stored = set()

    def on_call(self, call, process):
        name = (self.get_argument(call, "HandleName") or "").lower()
        if name.endswith((":zone.identifier", ":zone.identifier:$data")):
            text = (self.get_argument(call, "Buffer") or "")[:MAX_ZONE]
            if (self.get_raw_argument(call, "Length") or 0) > MAX_ZONE or not all(ZONE_LINE.match(line) for line in text.splitlines()):
                self.stored.add(name)
        elif name.endswith(":favicon"):
            self.stored.add(name)

    def on_complete(self):
        return self.run()

    def run(self):
        result = False
        for file_path in self.results.get("behavior", {}).get("summary", {}).get("files") or ():
            if len(file_path) <= 3:
                continue

            if ":" in file_path.split("\\")[-1]:
                if not file_path.lower().startswith(r"c:\\dosdevices\\") and not file_path[-1] == ":":
                    # we have a different signature to deal with removal of Zone.Identifier
                    if file_path.lower() in self.stored or (
                        not file_path.startswith("\\??\\http://")
                        and not file_path.lower().endswith((":zone.identifier", ":zone.identifier:$data"))
                        and not re.match(
                            r"^[A-Z]?:\\(Users|Documents and Settings)\\[^\\]+\\Favorites\\Links\\Suggested Sites\.url:favicon$",
                            file_path,
                            re.IGNORECASE,
                        )
                    ):
                        self.data.append({"file": file_path})
                        result = True

        return result
