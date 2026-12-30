# Copyright (C) 2013 Claudio "nex" Guarnieri (@botherder), Optiv, Inc. (brad.spengler@optiv.com)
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


class NetworkBIND(Signature):
    name = "network_bind"
    description = "Starts servers listening on {0}"
    severity = 3
    categories = ["network"]
    authors = ["nex", "Optiv"]
    minimum = "1.0"
    evented = True
    mbcs = ["OB0004", "B0030"]
    mbcs += ["OC0006", "C0001"]  # micro-behaviour

    filter_apinames = set(["bind", "listen"])

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.binds = []
        self.bindmap = dict()

    def on_call(self, call, process):
        key = (process["process_id"], self.get_argument(call, "socket"))
        if call["api"] == "bind":
            self.bindmap[key] = (self.get_argument(call, "ip"), self.get_argument(call, "port"))
        elif call["api"] == "listen" and key in self.bindmap:
            # Now, for the number of a socket is given out again
            ip, port = self.bindmap[key]
            # A pair of sockets that a program talks to itself with, as curl and Python do: nobody else is told the port
            if str(ip) in ("127.0.0.1", "::1") and str(port) == "0":
                return None
            bind = "{0}:{1}".format(ip, port)
            if bind not in self.binds and len(self.binds) < 50:
                self.binds.append(bind)
                if self.pid:
                    self.mark_call()

    def on_complete(self):
        if self.binds:
            self.description = self.description.format(", ".join(self.binds))
            return True
