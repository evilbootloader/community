# Copyright (C) 2014 Optiv, Inc. (brad.spengler@optiv.com)
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

from lib.cuckoo.common.abstracts import Signature

from modules.signatures.utils import re


class MimicsFiletime(Signature):
    name = "mimics_filetime"
    description = "Mimics the file times of a Windows system file"
    severity = 3
    categories = ["generic"]
    authors = ["Optiv"]
    minimum = "1.0"
    evented = True
    ttps = ["T1099"]  # MITRE v6
    ttps += ["T1036", "T1070"]  # MITRE v6,7,8
    ttps += ["T1070.006"]  # MITRE v7,8

    # The kernel's side: the calls have a pointer, and filetracer's record of them the times, in seconds since 1970
    kernel_calls = True

    filter_apinames = set(["NtQueryInformationFile", "NtQueryAttributesFile", "NtQueryFullAttributesFile", "NtSetInformationFile"])

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.lastprocess = 0
        # The system files whose times this process has read, by the time they were created
        self.system_files = dict()
        self.mimics = set()

    def on_call(self, call, process):
        if process is not self.lastprocess:
            self.system_files = dict()
            self.lastprocess = process

        filename = self.get_argument(call, "FileName")
        # The time of creation: a copy of a file has the time of the last change from the original, as every program copies
        created = self.get_argument(call, "CreationTime")
        # 0 and -1 leave a time as it is, and are far from any date here
        if not filename or not created or not 0 < int(created, 0) < 2**33:
            return None
        created = int(created, 0)
        if call["syscall"] != "NtSetInformationFile":
            if re.match(r"([A-Z]:|\\Device\\HarddiskVolume\d+)?\\Windows\\", filename, re.IGNORECASE):
                self.system_files[created] = filename
        elif self.system_files.get(created, filename).lower() != filename.lower():
            self.mimics.add((self.system_files[created], filename))
            if self.pid:
                self.mark_call()
        return None

    def on_complete(self):
        if self.mimics:
            for mimic in self.mimics:
                self.data.append({"mimic_source": mimic[0], "mimic_dest": mimic[1]})
            return True
        return False
