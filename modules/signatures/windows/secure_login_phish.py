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

try:
    import re2 as re
except:
    import re

from lib.cuckoo.common.abstracts import Signature


class Secure_Login_Phish(Signature):
    name = "secure_login_phishing"
    description = "'{0}' in HTML Title but connection is not HTTPS. Possibly indicative of phishing."
    severity = 2
    categories = ["phishing"]
    authors = ["KillerInstinct"]
    minimum = "1.2"
    evented = True
    ttps = ["T1192"]  # MITRE v6
    ttps += ["T1566", "T1566.002"]  # MITRE v7,8

    filter_apinames = set(
        [
            "InternetCrackUrlA",
            "InternetCrackUrlW",
            "InternetConnectA",
            "InternetConnectW",
            "HttpOpenRequestA",
            "HttpOpenRequestW",
            "InternetOpenUrlA",
            "InternetOpenUrlW",
            "InternetReadFile",
        ]
    )

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        # By process and handle; and the last one of a process that is not https, for a handle that nobody saw opened
        self.handles = dict()
        self.plain = dict()
        self.phishingurls = set()

    def on_call(self, call, process):
        pid = process["process_id"]
        handle = self.get_argument(call, "InternetHandle")
        if call["api"].startswith("InternetCrackUrl"):
            url = self.get_argument(call, "Url")
            if url and not (url.lower().startswith("https") and pid in self.plain):
                self.plain[pid] = url
        elif call["api"].startswith("InternetConnect"):
            self.handles[pid, str(call["return"])] = "%s:%s" % (self.get_argument(call, "ServerName"), self.get_argument(call, "ServerPort"))
        elif call["api"].startswith("HttpOpenRequest"):
            # INTERNET_FLAG_SECURE
            secure = int(self.get_argument(call, "Flags") or "0", 0) & 0x800000
            if (pid, handle) in self.handles:
                url = "%s://%s/%s" % ("https" if secure else "http", self.handles[pid, handle], (self.get_argument(call, "Path") or "").lstrip("/"))
                self.handles[pid, str(call["return"])] = url
        elif call["api"].startswith("InternetOpenUrl"):
            self.handles[pid, str(call["return"])] = self.get_argument(call, "URL") or ""
        elif call["api"] == "InternetReadFile":
            buf = self.get_argument(call, "Buffer")
            lasturl = self.handles.get((pid, handle), self.plain.get(pid, ""))
            if buf and not lasturl.lower().startswith("https"):
                if "<title>" in buf:
                    if re.search(r"<title>\s*Secure\s*Login\s*</t", buf, re.I):
                        self.phishingurls.add(lasturl[:1024])
                        self.description = self.description.format("Secure Login")
                        if self.pid:
                            self.mark_call()
                    elif re.search(r"<title>Goog[li]e\sDoc.*</t", buf, re.I):
                        self.phishingurls.add(lasturl[:1024])
                        self.description = self.description.format("Google Doc")
                        if self.pid:
                            self.mark_call()
                    elif re.search(r"<title>\s*Dropbox.*</t", buf, re.I):
                        self.phishingurls.add(lasturl[:1024])
                        self.description = self.description.format("Dropbox")
                        if self.pid:
                            self.mark_call()
                    elif re.search(r"<title>Goog[li]e\sDrive.*</t", buf, re.I):
                        self.phishingurls.add(lasturl[:1024])
                        self.description = self.description.format("Google Drive")
                        if self.pid:
                            self.mark_call()
                    elif re.search(r"<title>\s*Outlook.*</t", buf, re.I):
                        self.phishingurls.add(lasturl[:1024])
                        self.description = self.description.format("Microsoft Outlook")
                        if self.pid:
                            self.mark_call()

    def on_complete(self):
        if self.phishingurls:
            for url in self.phishingurls:
                self.data.append({"url": url})
            return True

        return False
