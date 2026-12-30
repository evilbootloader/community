# Copyright (C) 2015 Optiv, Inc. (brad.spengler@optiv.com)
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

from lib.cuckoo.common.abstracts import Signature


class StealthTimeout(Signature):
    name = "stealth_timeout"
    description = "Possible date expiration check, exits too soon after checking local time"
    severity = 1
    confidence = 40
    categories = ["stealth"]
    authors = ["Optiv"]
    minimum = "1.3"
    evented = True
    ttps = ["T1497"]  # MITRE v6,7,8
    ttps += ["T1497.003"]  # MITRE v7,8
    mbcs = ["OB0001", "B0003", "B0003.003"]

    filter_apinames = set(
        [
            # Not GetSystemTimeAsFileTime: the C runtime of every program calls it at its start
            "GetSystemTime",
            "GetLocalTime",
            "NtQuerySystemTime",
            "NtTerminateProcess",
        ]
    )

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.lastprocess = 0
        self.systimeidx = None

    def on_call(self, call, process):
        if process is not self.lastprocess:
            self.lastprocess = process
            self.systimeidx = None

        if call["api"] != "NtTerminateProcess":
            self.systimeidx = call["id"]
        # The process itself: 0 for its other threads, -1 in the width of a 32-bit and of a 64-bit program
        elif int(self.get_argument(call, "ProcessHandle") or "1", 16) in (0, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF):
            # Of all the calls of the process, not only of those this signature hears
            if self.systimeidx is not None and call["id"] - self.systimeidx < 100:
                self.data.append({"process": process["process_name"] + ", PID " + str(process["process_id"])})
                if self.pid:
                    self.mark_call()
                return True

        return None
