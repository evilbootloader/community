# Copyright (C) 2021 bartblaze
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

from lib.cuckoo.common.abstracts import Signature

from modules.signatures.utils import re


class CookiesStealer(Signature):
    name = "infostealer_cookies"
    description = "Touches a file containing cookies, possibly for information gathering"
    severity = 3
    categories = ["infostealer"]
    authors = ["bartblaze"]
    minimum = "0.5"
    ttps = ["T1539"]  # MITRE v6,7,8

    browsers = ("chrome.exe", "firefox.exe", "iexplore.exe", "opera.exe", "msedge.exe", "brave.exe", "acrobat.exe", "excel.exe", "winword.exe")

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.indicators = (
            r".*\\Chromium\\User Data\\.*\\Cookies$",
            r".*\\Google\\Chrome\\User Data\\.*\\Cookies$",
            r".*\\Microsoft\\Edge\\User Data\\.*\\Cookies$",
            r".*\\Packages\\[^\\]+\\AC\\(?:[^\\]+\\)?MicrosoftEdge\\Cookies$",
            r".*\\UCBrowser\\User Data_i18n\\.*\\Cookies.9$",
            r".*\\Yandex\\YandexBrowser\\User Data\\.*\\Cookies$",
            r".*\\Apple Computer\\Safari\\Cookies\\Cookies.binarycookies$",
            r".*\\Mozilla\\Firefox\\Profiles\\.*\\cookies.sqlite$",
            r".*\\Opera Software\\Opera Stable\\Cookies$",
            r".*\\Brave-Browser\\User Data\\.*\\Cookies$",
        )

    def run(self):
        # The kernel's side of it: a file opened in place, copied, or looked for, by a library's call or by the sample's own
        summary = self.results.get("behavior", {}).get("summary", {})
        for process in self.results.get("behavior", {}).get("processes", []):
            if self.is_installed_program(process, self.browsers):
                continue
            seqid = process.get("seqid")
            key = "pid:%s" % process.get("process_id") if seqid is None else str(seqid)
            for filename in summary.get("by_process", {}).get(key, {}).get("read_files", []):
                # A profile's path is short, and a sample's can be made for these patterns to take long over
                if len(filename) > 1024 or "cookies" not in filename.lower().rpartition("\\")[2]:
                    continue
                if any(re.match(indicator, filename, re.I | re.S) for indicator in self.indicators):
                    self.add_match(process, "file", filename)

        return self.has_matches()
