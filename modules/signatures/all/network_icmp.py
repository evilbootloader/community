# Copyright (C) 2013 David Maciejak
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

from ipaddress import ip_address

from lib.cuckoo.common.abstracts import Signature


class NetworkICMP(Signature):
    name = "network_icmp"
    description = "Generates some ICMP traffic"
    severity = 3
    categories = ["network"]
    authors = ["David Maciejak"]
    minimum = "1.0"
    ttps = ["T1095"]  # MITRE v6,7,8
    mbcs = ["OC0006", "C0014"]  # micro-behaviour

    def answers(self, icmp, pings):
        """Whether a reply is one to a ping, and an error one about a datagram that its receiver sent, which it quotes."""
        if icmp["type"] == 0:
            return (icmp["dst"], icmp["src"]) in pings
        quoted = bytes.fromhex(icmp.get("data") or "")[4:]
        if not quoted:
            return True
        sender = quoted[8:24] if quoted[0] >> 4 == 6 else quoted[12:16]
        return len(sender) in (4, 16) and ip_address(sender) == ip_address(icmp["dst"])

    def run(self):
        if "network" in self.results:
            if "icmp" in self.results["network"]:
                pings = {(icmp["src"], icmp["dst"]) for icmp in self.results["network"]["icmp"] if icmp["type"] == 8}
                for icmp in self.results["network"]["icmp"]:
                    if icmp["type"] not in [0, 3] or not self.answers(icmp, pings):
                        self.data.append({"ip": icmp["dst"]})

        if len(self.data) > 0:
            return True
        else:
            return False
