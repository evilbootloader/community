# Copyright (C) 2014 Optiv, Inc. (brad.spengler@optiv.com)
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

from lib.cuckoo.common.abstracts import Signature

from modules.signatures.windows_memory import UnbackedMemory, argument, done, writable_code


class InjectionRWX(Signature):
    name = "injection_rwx"
    description = "Creates RWX memory"
    severity = 2
    confidence = 50
    categories = ["injection"]
    authors = ["Optiv"]
    minimum = "1.2"
    evented = True
    ttps = ["T1055"]  # MITRE v6,7,8
    mbcs = ["OB0006", "OB0013", "E1055"]

    filter_apinames = UnbackedMemory.CALLS | {"VirtualProtectEx"}
    filter_analysistypes = set(["file"])

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.dont_check = False
        self.memory = UnbackedMemory.of(self)

        if self.results["info"]["package"] not in ["exe", "rar", "zip", "dll", "regsvr"]:
            self.dont_check = True

    def on_call(self, call, process):
        if self.dont_check:
            return False

        self.memory.follow(self, call, process)
        if call["api"] == "NtAllocateVirtualMemory" or call["api"] == "VirtualProtectEx":
            protection = argument(self, call, "Protection")
        elif call["api"] == "NtProtectVirtualMemory":
            protection = argument(self, call, "NewAccessProtection")
        else:
            return False
        # Not the code a .NET or a Java program is compiled to as it runs
        if writable_code(protection) and done(call) and not self.memory.by_jit(process, call):
            if self.pid:
                self.mark_call()
            return True
