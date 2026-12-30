# Copyright (C) 2014 Optiv, Inc. (brad.spengler@optiv.com)
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

from lib.cuckoo.common.abstracts import Signature

from modules.signatures.utils import re


class StealthFile(Signature):
    name = "stealth_file"
    description = "Creates a hidden or system file"
    severity = 3
    confidence = 50
    categories = ["stealth"]
    authors = ["Optiv"]
    minimum = "1.2"
    evented = True
    ttps = ["T1158"]  # MITRE v6
    ttps += ["T1564", "T1564.001"]  # MITRE v7,8
    mbcs = ["OB0006", "F0005"]
    mbcs += ["OC0001", "C0016"]  # micro-behaviour

    # The kernel's side: what NtSetInformationFile sets is a pointer in the call, and filetracer's record has the attributes and the name
    kernel_calls = True

    filter_apinames = set(["NtCreateFile", "NtSetInformationFile"])
    filter_analysistypes = set(["file"])

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.stealth_files = []
        self.created_hidden = False
        self.is_office = False
        office_pkgs = ["ppt", "doc", "xls", "eml"]
        if any(e in self.results["info"]["package"] for e in office_pkgs):
            self.is_office = True

    def on_call(self, call, process):
        attributes = self.get_argument(call, "FileAttributes") or ""
        # SYSTEM or HIDDEN
        if not call["status"] or not attributes.startswith("0x") or not int(attributes, 16) & 6:
            return None
        if call["syscall"] == "NtCreateFile":
            # FILE_OPEN / FILE_OPEN_IF
            if self.get_argument(call, "CreateDisposition") in ("1", "3"):
                return None
            self.created_hidden = True
        filename = self.get_argument(call, "FileName")
        if filename and filename not in self.stealth_files:
            self.stealth_files.append(filename)
            if self.pid:
                self.mark_call()

        return None

    def on_complete(self):
        whitelists = [
            r"^[A-Z]?:\\Documents and Settings\\[^\\]+\\Local Settings\\Temporary Internet Files$",
            r"^[A-Z]?:\\Documents and Settings\\[^\\]+\\Local Settings\\History$",
            r"^[A-Z]?:\\Documents and Settings\\[^\\]+\\Local Settings\\Temporary Internet Files\\Content\.IE5\\?$",
            r"^[A-Z]?:\\Documents and Settings\\[^\\]+\\Local Settings\\History\\History\.IE5\\?$",
            r"^[A-Z]?:\\Documents and Settings\\[^\\]+\\Local Settings\\History\\History\.IE5\\MSHist[0-9]+\\$",
            r"^[A-Z]?:\\Documents and Settings\\[^\\]+\\Local Settings\\History\\History\.IE5\\MSHist[0-9]+\\index\.dat$",
            r"^[A-Z]?:\\Documents and Settings\\[^\\]+\\Application Data\\Microsoft\\CryptnetUrlCache\\Content\\[A-F0-9]{32}$",
            r"^[A-Z]?:\\Documents and Settings\\[^\\]+\\Application Data\\Microsoft\\CryptnetUrlCache\\Metadata\\[A-F0-9]{32}$",
            r"^[A-Z]?:\\Documents and Settings\\[^\\]+\\Cookies\\$",
            r"^[A-Z]?:\\Documents and Settings\\[^\\]+\\PrivacIE\\$",
            r"^[A-Z]?:\\Documents and Settings\\[^\\]+\\PrivacIE\\index\.dat$",
            r"^[A-Z]?:\\Documents and Settings\\[^\\]+\\Local Settings\\Application Data\\Microsoft\\Feeds\\.*",
            r"^[A-Z]?:\\Documents and Settings\\[^\\]+\\Local Settings\\Application Data\\Microsoft\\Internet Explorer\\DOMStore\\$",
            r"^[A-Z]?:\\Documents and Settings\\[^\\]+\\Local Settings\\Application Data\\Microsoft\\Feeds Cache\\$",
            r"^[A-Z]?:\\Documents and Settings\\[^\\]+\\Local Settings\\Application Data\\Microsoft\\Feeds Cache\\index\.dat$",
            r"^[A-Z]?:\\Documents and Settings\\[^\\]+\\IETldCache\\$",
            r"^[A-Z]?:\\Documents and Settings\\[^\\]+\\IETldCache\\index\.dat$",
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Local\\Microsoft\\Windows\\Temporary Internet Files\\Content\.IE5\\$",
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Roaming\\Microsoft\\Windows\\Cookies\\$",
            r"^[A-Z]?:\\Users\\[^\\]+\\Favorites\\Links\\.*",
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Local\\Microsoft\\Windows\\Temporary Internet Files\\Virtualized$",
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Local\\Microsoft\\Feeds\\.*",
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Local\\Microsoft\\Feeds Cache\\$",
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Local\\Microsoft\\Feeds Cache\\index\.dat$",
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Roaming\\Microsoft\\Templates\\~\$Normal\.dotm$",
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Roaming\\Microsoft\\Windows\\IETldCache\\$",
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Roaming\\Microsoft\\Windows\\IETldCache\\index\.dat$",
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Roaming\\Microsoft\\Windows\\IECompatUACache\\Low$",
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Roaming\\Microsoft\\Windows\\IECompatCache\\$",
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Roaming\\Microsoft\\Windows\\IECompatCache\\Low$",
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Roaming\\Microsoft\\Windows\\IECompatCache\\index.dat$",
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Roaming\\Microsoft\\Windows\\PrivacIE\\$",
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Roaming\\Microsoft\\Windows\\PrivacIE\\Low$",
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Roaming\\Microsoft\\Windows\\PrivacIE\\index\.dat$",
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Roaming\\Microsoft\\Windows\\IEDownloadHistory\\$",
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Local\\Microsoft\\Internet Explorer\\DOMStore\\$",
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Local\\Microsoft\\Internet Explorer\\DOMStore\\.*",
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Local\\Microsoft\\Windows\\History\\History\.IE5\\$",
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Local\\Microsoft\\Windows\\History\\History\.IE5\\MSHist[0-9]+\\$",
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Local\\Microsoft\\Windows\\History\\History\.IE5\\MSHist[0-9]+\\index\.dat$",
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Local\\Temp\\[^\\]+\.(xls|xlsx|doc|docx|ppt|pptx)$",
        ]
        url_whitelist = [
            r"^[A-Z]?:\\Users\\[^\\]+\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\CustomDestinations\\.*\.customDestinations.*\.TMP$",
        ]
        saw_stealth = False
        target_name = None

        if self.is_office and "file" in self.results.get("target", {}):
            target_name = self.results["target"]["file"]["name"]

        if "url" in self.results.get("target", {}):
            whitelists.extend(url_whitelist)

        for hfile in self.stealth_files:
            addit = True
            for entry in whitelists:
                if re.match(entry, hfile, re.IGNORECASE | re.DOTALL):
                    addit = False

            if self.is_office and target_name and not hfile.endswith("\\"):
                # Office's lock file: ~$ before the name, or in place of its first characters
                lock, fname = hfile.split("\\")[-1][:2], hfile.split("\\")[-1][2:].replace("(", "_").replace(")", "_")
                if lock == "~$" and fname and target_name.endswith(fname) and len(target_name) - len(fname) <= 2:
                    addit = False

            if addit:
                saw_stealth = True
                self.data.append({"file": hfile})

        # Git, setups and players hide a folder or a file of data of theirs, with SetFileAttributes
        program = r".*\.(exe|dll|scr|com|pif|sys|cpl|msi|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|jar)$"
        if not self.created_hidden and not any(re.match(program, d["file"], re.IGNORECASE | re.DOTALL) for d in self.data if "file" in d):
            self.severity = 1

        return saw_stealth
