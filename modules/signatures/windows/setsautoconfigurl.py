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


class SetsAutoconfigURL(Signature):
    name = "sets_autoconfig_url"
    description = "Sets an Autoconfig URL, likely to hijack browser settings."
    severity = 3
    categories = ["network"]
    authors = ["KillerInstinct"]
    minimum = "1.2"
    evented = True
    ttps = ["T1090"]  # MITRE v6,7,8

    # RegSetValueEx, A and W, is NtSetValueKey in the end, which has the whole key and the whole value
    filter_apinames = set(["NtSetValueKey", "NtWriteFile"])

    configkey = re.compile(
        r".*\\Software\\(?:Policies\\|Wow6432Node\\)?Microsoft\\Windows\\CurrentVersion\\Internet Settings\\AutoConfigURL$", re.I | re.S
    )
    setting = re.compile(r"""user_pref\(\s*["']network\.proxy\.autoconfig_url["']\s*,\s*["']([^"']{0,512})""")

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.values = {}
        self.paths = []

        self.procwhitelist = [
            "acrobat.exe",
            "acrord32.exe",
            "chrome.exe",
            "firefox.exe",
            "iexplore.exe",
            "java.exe",
            "outlook.exe",
        ]

    def on_call(self, call, process):
        if self.is_installed_program(process, self.procwhitelist):
            return None
        if call["api"] == "NtSetValueKey":
            key = self.get_argument(call, "FullName") or ""
            if self.configkey.match(key):
                self.values[key.lower()] = (self.get_argument(call, "Buffer") or "")[:512]
                if self.pid:
                    self.mark_call()

        elif call["api"] == "NtWriteFile":
            path = (self.get_argument(call, "HandleName") or "").lower()
            if "\\mozilla\\firefox\\profiles\\" in path and path.endswith(("\\prefs.js", "\\user.js")):
                buf = self.get_argument(call, "Buffer") or ""
                if "network.proxy.autoconfig_url" in buf and len(self.paths) < 100:
                    # Firefox takes the last one
                    urls = self.setting.findall(buf)
                    self.paths.append(urls[-1] if urls else path)
                    if self.pid:
                        self.mark_call()

    def on_complete(self):
        # By the summary: a direct system call has no NtSetValueKey of a library
        summary = self.results.get("behavior", {}).get("summary", {})
        for process in self.results.get("behavior", {}).get("processes", []):
            if self.is_installed_program(process, self.procwhitelist):
                continue
            seqid = process.get("seqid")
            own = "pid:%s" % process.get("process_id") if seqid is None else str(seqid)
            for key in summary.get("by_process", {}).get(own, {}).get("write_keys", []):
                # An empty value takes the script away
                if self.configkey.match(key) and self.values.get(key.lower()) != "":
                    self.data.append({"InternetSettings": self.values.get(key.lower(), key)})
        self.data.extend({"MozillaSettings": url} for url in self.paths)

        return any("type" not in d for d in self.data)
