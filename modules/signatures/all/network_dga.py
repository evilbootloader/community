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


class NetworkDGA(Signature):
    name = "network_dga"
    description = "Likely use of Domain Generation Algorithm (DGA)"
    severity = 3
    categories = ["network"]
    authors = ["Optiv"]
    minimum = "1.3"
    ttps = ["T1483"]  # MITRE v6
    ttps += ["T1568", "T1568.002"]  # MITRE v7,8
    ttps += ["U0906"]  # Unprotect
    mbcs = ["B0031"]
    mbcs += ["OC0006", "C0011"]  # micro-behaviour

    def run(self):
        # Each name once: how many addresses it has is up to who owns it
        resolved = set()
        failed = set()
        dga_score = 0

        if "network" in self.results:
            if "dns" in self.results["network"]:
                if len(self.results["network"]["dns"]) > 0:
                    for dns in self.results["network"]["dns"]:
                        for ans in dns["answers"]:
                            if ans["type"] == "NXDOMAIN":
                                if dns["request"].count(".") == 1 and dns["request"].lower() not in failed:
                                    failed.add(dns["request"].lower())
                                    num_cnt = sum(c.isdigit() for c in dns["request"])
                                    # whitelist domains with potentially the year in the name
                                    if num_cnt > 1 and "20" not in dns["request"]:
                                        dga_score += num_cnt
                                    if len(dns["request"]) > 20:
                                        dga_score += 2
                                    if len(dns["request"]) > 30:
                                        dga_score += 10
                                    if dns["request"].endswith((".su", ".kz", ".cc", ".ws", ".tk", ".so", ".to")):
                                        dga_score += 2
                                    dga_score += 1
                            else:
                                resolved.add(dns["request"].lower())

        # to deal with old malware with completely dead domains
        if not resolved:
            return False
        # Many names that do not exist are a sign by themselves; a few are one beside few that do
        if len(failed) >= 10 or dga_score / len(resolved) > 4:
            self.data.extend({"domain": name} for name in sorted(failed)[:20])
            return True
        return False
