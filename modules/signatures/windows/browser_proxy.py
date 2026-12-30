# Copyright (C) 2015 Kevin Ross, Optiv, Inc. (brad.spengler@optiv.com)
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


class ModifyProxy(Signature):
    name = "modify_proxy"
    description = "Attempts to modify proxy settings"
    severity = 3
    categories = ["browser"]
    authors = ["Kevin Ross", "Optiv"]
    minimum = "1.2"
    ttps = ["T1112"]  # MITRE v6,7,8
    mbcs = ["OB0006", "E1112"]
    mbcs += ["OC0008", "C0036", "C0036.001"]  # micro-behaviour

    filter_analysistypes = set(["file"])

    def run(self):
        # Not ProxyEnable, ZoneMap\ProxyBypass and Wpad: WinINet writes those itself in every program that uses it
        indicators = (
            r".*\\SOFTWARE\\(Wow6432Node\\)?Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ProxyServer$",
            r".*\\SOFTWARE\\(Wow6432Node\\)?Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ProxyOverride$",
        )
        for indicator in indicators:
            for match in self.check_write_key(pattern=indicator, regex=True, all=True) or ():
                self.data.append({"regkey": match})

        return len(self.data) > 0
