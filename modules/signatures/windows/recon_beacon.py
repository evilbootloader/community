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

import re

from lib.cuckoo.common.abstracts import Signature


class Recon_Beacon(Signature):
    name = "recon_beacon"
    description = "A process sent information about the computer to a remote location."
    weight = 2
    severity = 3
    categories = ["network", "discovery"]
    authors = ["KillerInstinct"]
    minimum = "1.3"
    evented = True
    ttps = ["T1041", "T1082"]  # MITRE v6,7,8
    ttps += ["T1592", "T1592.004"]  # MITRE v8
    mbcs = ["OB0004", "B0030", "OB0007", "E1082"]
    mbcs += ["OC0006", "C0002"]  # micro-behaviour

    # Where in a call what is sent is: a path, a body, headers
    SENT = ("Path", "PostData", "ObjectName", "Optional", "Headers")
    # A name of an account that says nothing: as a word it is in any program's requests, `/user/login`
    COMMON = {"admin", "administrator", "default", "guest", "home", "owner", "pc", "public", "root", "system", "test", "user", "users"}

    # A name of a computer that is a word of requests too, `m365-device-desktop-light.png`: only in capitals, as
    # Windows has it
    WORDS = {"computer", "desktop", "laptop", "notebook", "office", "server", "win10", "win11", "windows", "workstation"}

    filter_apinames = {
        "HttpOpenRequestA",
        "HttpOpenRequestW",
        "HttpSendRequestA",
        "HttpSendRequestW",
        "WinHttpOpenRequest",
        "WinHttpSendRequest",
    }

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.ret = False
        self.names = None

    def on_call(self, call, process):
        if self.names is None:
            initproc = self.get_initial_process()
            names = [self.get_environ_entry(initproc, name) or "" for name in ("ComputerName", "UserName")]
            names = [name for name in names if name and name.lower() not in self.COMMON]
            # As a word of its own: DESKTOP-1 is not in DESKTOP-10
            self.names = (
                re.compile(
                    "(?<![A-Za-z0-9])(?:%s)(?![A-Za-z0-9])"
                    % "|".join(
                        re.escape(name.upper()) if name.lower() in self.WORDS else "(?i:%s)" % re.escape(name) for name in names
                    )
                )
                if names
                else False
            )
        if not self.names:
            return
        for name in self.SENT:
            # UTF-16 as well
            sent = str(self.get_argument(call, name) or "").replace("\0", "")
            if self.names.search(sent):
                self.ret = True
                beacon = {"Beacon": "%s: %s" % (process["process_name"], sent)}
                if beacon not in self.data:
                    self.data.append(beacon)
                if self.pid:
                    self.mark_call()

    def on_complete(self):
        return self.ret
