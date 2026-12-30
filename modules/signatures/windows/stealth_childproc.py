# Copyright (C) 2022 Optiv, Inc. (brad.spengler@optiv.com)
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

from lib.cuckoo.common.abstracts import Signature

from modules.signatures.windows_memory import argument, done, process_at


class StealthChildProc(Signature):
    name = "stealth_childproc"
    description = "Forces a created process to be the child of an unrelated process"
    severity = 3
    confidence = 100
    categories = ["stealth"]
    authors = ["Optiv", "Zane C. Bowers-Hadley"]
    minimum = "1.2"
    evented = True
    references = ["https://www.countercept.com/blog/detecting-parent-pid-spoofing/"]

    filter_apinames = set(
        ["NtCreateProcess", "NtCreateProcessEx", "RtlCreateUserProcess", "CreateProcessInternalW", "NtCreateUserProcess"]
    )

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.ret = False

    def on_call(self, call, process):
        if not done(call):
            return
        parenthandle = self.get_argument(call, "ParentHandle")
        pname = process["process_name"].lower()
        cmdline = self.get_argument(call, "CommandLine")
        # CreateProcess names the parent in an attribute (PROC_THREAD_ATTRIBUTE_PARENT_PROCESS)
        # that the trace has not: the new process says whose child it is
        child = process_at(self, argument(self, call, "ProcessId", "NewPid"), call)
        if child and child.get("parent_id") == process["process_id"]:
            return
        spoofed = child is not None and child.get("parent_id") and child is not process
        if spoofed or parenthandle and parenthandle != "0xffffffff" and parenthandle != "0xffffffffffffffff":
            self.ret = True
            self.data.append(
                {"created_process": "Process %s has spoofed parent process with real parent process %s" % (cmdline, pname)}
            )
            if self.pid:
                self.mark_call()

    def on_complete(self):
        return self.ret
