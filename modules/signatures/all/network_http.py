# Copyright (C) 2013-2015 Claudio "nex" Guarnieri (@botherder), Optiv, Inc. (brad.spengler@optiv.com)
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


def leads(results):
    """{(host, address)} of what the guest was told by DNS, and of what a service of Windows was seen to ask for."""
    network = results.get("network", {})
    found = {(dns["request"].lower().rstrip("."), answer.get("data")) for dns in network.get("dns", []) for answer in dns["answers"]}
    return found | {(str(s.get("host")).lower(), s.get("dst")) for s in network.get("services", [])}


def goes_to(req, hosts, known):
    """Whether a request went to one of `hosts` or below it. The Host header is the sample's text: it counts where the name leads to the
    address that the request went to. Without an address the host is the one a library was told to connect to."""
    host = (req.get("host") or "").lower().partition(":")[0].rstrip(".")
    if not any(("." + host).endswith("." + name) for name in hosts):
        return False
    return not req.get("dst") or (host, req["dst"]) in known


class NetworkHTTP(Signature):
    name = "network_http"
    description = "Performs some HTTP requests"
    severity = 2
    confidence = 30
    categories = ["network"]
    authors = ["nex", "Optiv"]
    minimum = "0.5"
    ttps = ["T1071", "T1071.001"]  # MITRE v6,7,8
    mbcs = ["OC0006", "C0002"]  # micro-behaviour

    filter_analysistypes = set(["file"])

    def run(self):
        urls = []
        known = leads(self.results)
        # The last two: Windows' test whether there is a network
        whitelist = [
            "crl.microsoft.com",
            "ctldl.microsoft.com",
            "ctldl.windowsupdate.com",
            "go.microsoft.com",
            "www.msftconnecttest.com",
            "www.msftncsi.com",
        ]
        if "file" in self.results.get("target", {}):
            if "PDF" in self.results["target"]["file"].get("type", "") or self.results["info"]["package"] == "pdf":
                whitelist.append("adobe.com")

        if "network" in self.results and "http" in self.results["network"]:
            for req in self.results["network"]["http"]:
                is_whitelisted = goes_to(req, whitelist, known) or (
                    req["uri"].lower().endswith(".crl") and "?" not in req["uri"] and goes_to(req, ["www.microsoft.com"], known)
                )
                if not is_whitelisted and req["uri"] not in urls:
                    urls.append(req["uri"])

        for url in urls:
            self.data.append({"url": url})

        if urls:
            return True

        return False
