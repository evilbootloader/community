# Copyright (C) 2015 KillerInstinct
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

from lib.cuckoo.common.abstracts import Signature


class AntiSandboxSleep(Signature):
    name = "antisandbox_sleep"
    description = "A process attempted to delay the analysis task."
    severity = 2
    categories = ["anti-sandbox"]
    authors = ["KillerInstinct"]
    minimum = "1.2"
    evented = True
    mbcs = ["OB0001", "B0007", "B0007.008"]

    filter_apinames = set(["NtDelayExecution"])

    # Sleep(INFINITE): the longest interval there is. A thread that has nothing more to do, and no delay of anything
    FOREVER = 2**63 // 10000

    # Not powershell.exe: what it runs is the sample's
    proc_whitelist = [
        "dwm.exe",
        "adobearm.exe",
        "iexplore.exe",
        "acrord32.exe",
        "winword.exe",
        "excel.exe",
        "splwow64.exe",
        "outlook.exe",
    ]

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.procs = dict()

    def on_call(self, call, process):
        if call["api"] == "NtDelayExecution":
            sleepy = self.get_argument(call, "Milliseconds")
            if sleepy is not None and int(sleepy) < self.FOREVER and not self.is_installed_program(process, self.proc_whitelist):
                proc = self.procs.setdefault(process["process_name"], {"Attempted": 0, "Actual": 0, "Asleep": False})
                slept = int(sleepy) * (1 + (call.get("repeated") or 0))
                proc["Attempted"] += slept
                # Nothing here cuts a sleep short. One that has no return value was not over when the recording ended
                if call["return"] is None:
                    proc["Asleep"] = True
                else:
                    proc["Actual"] += slept
                if self.pid:
                    self.mark_call()
        return None

    def on_complete(self):
        ret = False
        procs = self.procs
        for process in procs:
            if procs[process]["Attempted"] >= 250000:
                ret = True
                actual = str(procs[process]["Actual"] / 1000)
                attempted = str(procs[process]["Attempted"] / 1000)
                self.data.append(
                    {
                        "note": "%s tried to sleep %s seconds, actually delayed analysis time by %s seconds"
                        % (process, attempted, actual)
                        + (", and was asleep when the recording ended" if procs[process]["Asleep"] else "")
                    }
                )
            if procs[process]["Attempted"] >= 2100000:
                self.severity = 3
                self.description = "A process attempted to delay the analysis task by a long amount of time."

        return ret
