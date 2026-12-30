# Copyright (C) 2015 KillerInstinct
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


class Internet_Dropper(Signature):
    name = "internet_dropper"
    description = "Behavior consistent with a dropper attempting to download the next stage."
    severity = 3
    categories = ["network"]
    authors = ["KillerInstinct"]
    minimum = "1.2"
    evented = True
    ttps = ["T1071"]  # MITRE v6,7,8
    mbcs = ["OB0004", "B0030", "B0030.005"]
    mbcs += ["OC0006", "C0002"]  # micro-behaviour

    # May need to expand this later (eg. InternetSetOption* for handle management)
    filter_apinames = set(["HttpOpenRequestA", "HttpOpenRequestW", "InternetConnectA", "InternetConnectW"])

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.hosts = dict()
        # {path: {host it was asked of}}
        self.uris = dict()

    @staticmethod
    def owner(host):
        """example.co.uk, not co.uk, and hp.com: two mirrors of one vendor are his."""
        labels = host.lower().rstrip(".").split(".")
        if labels[-1].isdigit() or len(labels) < 3:
            return host.lower()
        return ".".join(labels[-3 if len(labels[-1]) == 2 and len(labels[-2]) <= 3 else -2:])

    def on_call(self, call, process):
        if call["api"].startswith("InternetConnect"):
            self.hosts[process["process_id"], str(call["return"])] = self.get_argument(call, "ServerName")
        elif call["api"].startswith("HttpOpenRequest"):
            host = self.hosts.get((process["process_id"], str(self.get_argument(call, "InternetHandle"))))
            uri = self.get_argument(call, "Path")
            if host and uri and uri != "/" and (len(self.uris) < 20000 or uri[:512] in self.uris):
                self.uris.setdefault(uri[:512], set()).add(host.lower())
                if self.pid:
                    self.mark_call()

    def on_complete(self):
        ret = False
        for uri, hosts in sorted(self.uris.items()):
            if uri.endswith("/rdr/ENU/win/nooem/none/message.zip") and hosts == {"acroipm.adobe.com", "acroipm2.adobe.com"}:
                continue
            if len({self.owner(host) for host in hosts}) > 1:
                ret = True
                self.data.append({"File": "%s was requested from hosts: %s" % (uri, ", ".join(sorted(hosts)[:20]))})

        return ret
