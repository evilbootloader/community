# Copyright (C) 2014-2016 Optiv, Inc. (brad.spengler@optiv.com), KillerInstinct
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.
from lib.cuckoo.common.abstracts import Signature



class InstalledApps(Signature):
    name = "recon_programs"
    description = "Collects information about installed applications"
    # Ordinary installers and inventory tools do the same
    severity = 1
    confidence = 20
    categories = ["discovery"]
    authors = ["Optiv"]
    minimum = "1.2"
    evented = True
    ttps = ["T1012", "T1082", "T1518"]  # MITRE v6,7,8
    mbcs = ["OB0007"]
    mbcs += ["OC0008", "C0036"]  # micro-behaviour

    filter_apinames = set(["RegQueryValueExA", "RegQueryValueExW", "NtQueryValueKey"])

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.programs = set()
        self.check = True
        office_pkgs = ["ppt", "doc", "xls", "eml", "pdf"]
        if any(e in self.results["info"]["package"] for e in office_pkgs):
            self.check = False

    def on_call(self, call, process):
        if not self.check:
            return None

        keyname = self.get_argument(call, "FullName") or ""
        uninstall = "\\microsoft\\windows\\currentversion\\uninstall\\"
        if uninstall in keyname.lower() and keyname.lower().endswith("\\displayname"):
            # The key's own name: what a query of the registry returned is not in the trace
            app = keyname[keyname.lower().index(uninstall) + len(uninstall) :].rpartition("\\")[0]
            if app and app not in self.programs:
                self.programs.add(app)
                if self.pid:
                    self.mark_call()

    def on_complete(self):
        # An installer asks for its own entry, in both views of the registry and by an older name
        if len(self.programs) > 3:
            for program in self.programs:
                self.data.append({"Program": program})
            return True

        return False
