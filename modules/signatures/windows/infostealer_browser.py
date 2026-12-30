# Copyright (C) 2012-2015 Claudio "nex" Guarnieri (@botherder), Optiv, Inc. (brad.spengler@optiv.com)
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


class BrowserStealer(Signature):
    name = "infostealer_browser"
    description = "Steals private information from local Internet browsers"
    severity = 3
    confidence = 30
    categories = ["infostealer"]
    authors = ["nex", "Optiv"]
    minimum = "1.2"
    ttps = ["T1081", "T1503"]  # MITRE v6
    ttps += ["T1003", "T1005"]  # MITRE v6,7,8
    ttps += ["T1552", "T1552.001", "T1555", "T1555.003"]  # MITRE v7,8
    mbcs = ["OB0005"]
    mbcs += ["OC0001", "C0051"]  # micro-behaviour

    # Their own profiles, and each other's on the first run
    browsers = ("iexplore.exe", "firefox.exe", "chrome.exe", "msedge.exe", "brave.exe", "opera.exe")

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.MALICIOUS_ARTIFACTS_THRESHOLD = 3
        self.indicators = [
            # Firefox
            re.compile(r".*\\Mozilla\\Firefox\\Profiles\\[^\\]+\\signons\.sqlite$", re.I),
            re.compile(r".*\\Mozilla\\Firefox\\Profiles\\[^\\]+\\cookies\.sqlite$", re.I),
            re.compile(r".*\\Mozilla\\Firefox\\Profiles\\[^\\]+\\secmod\.db$", re.I),
            re.compile(r".*\\Mozilla\\Firefox\\Profiles\\[^\\]+\\cert[89]\.db$", re.I),
            re.compile(r".*\\Mozilla\\Firefox\\Profiles\\[^\\]+\\key[34]\.db$", re.I),
            re.compile(r".*\\Mozilla\\Firefox\\Profiles\\[^\\]+\\places\.sqlite$", re.I),
            re.compile(r".*\\Mozilla\\Firefox\\Profiles\\[^\\]+\\logins\.json$", re.I),
            re.compile(r".*\\Mozilla\\Firefox\\Profiles\\[^\\]+\\formhistory\.sqlite$", re.I),
            # Internet Explorer/Edge
            re.compile(r".*\\History\\History.IE5\\index\.dat$", re.I),
            re.compile(r".*\\Cookies\\.*", re.I),
            re.compile(r".*\\Temporary Internet Files\\Content.IE5\\index\.dat$", re.I),
            re.compile(r".*\\Microsoft\\Edge\\User Data\\Default\\.*", re.I),
            # Google Chrome
            re.compile(r".*\\Application\\User Data\\Google\\Chrome\\.*", re.I),
            re.compile(r".*\\Local\\Google\\Chrome\\User Data\\Default\\.*", re.I),
            re.compile(r".*\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\.*", re.I),
            # Chromium-based Browsers
            re.compile(r".*\\Application\\User Data\\Chromium\\.*", re.I),
            re.compile(r".*\\AppData\\Local\\Chromium\\.*", re.I),
            re.compile(r".*\\Application\\User Data\\ChromePlus\\.*", re.I),
            re.compile(r".*\\AppData\\Local\\MapleStudio\\ChromePlus\\.*", re.I),
            re.compile(r".*\\Application\\User Data\\Nichrome\\.*", re.I),
            re.compile(r".*\\AppData\\Local\\Nichrome\\User Data\\Default\\.*", re.I),
            re.compile(r".*\\Application\\User Data\\Bromium\\.*", re.I),
            re.compile(r".*\\AppData\\Local\\Bromium\\User Data\\Default\\.*", re.I),
            re.compile(r".*\\Application\\User Data\\RockMelt\\.*", re.I),
            re.compile(r".*\\AppData\\Local\\RockMelt\\User Data\\Default\\.*", re.I),
            re.compile(r".*\\Application\\User Data\\Flock\\.*", re.I),
            re.compile(r".*\\AppData\\Local\\Flock\\.*", re.I),
            re.compile(r".*\\Application\\User Data\\Comodo\\Dragon\\.*", re.I),
            re.compile(r".*\\AppData\\Local\\Comodo\\Dragon\\.*", re.I),
            re.compile(r".*\\BraveSoftware\\Brave-Browser\\User Data\\Default\\.*", re.I),
            # Opera
            re.compile(r".*\\Application\\User Data\\Opera\\.*", re.I),
            re.compile(r".*\\AppData\\Roaming\\Opera\\Opera\\.*", re.I),
            re.compile(r".*\\AppData\\Roaming\\Opera Software\\Opera Stable\\.*", re.I),
            # Safari
            re.compile(r".*\\Apple Computer\\Safari\\WebpageIcons\.db$", re.I),
            re.compile(r".*\\Apple Computer\\Safari\\History\.db$", re.I),
            re.compile(r".*\\Apple Computer\\Safari\\LastSession\.plist$", re.I),
            # Others
            re.compile(r".*\\AppData\\Local\\Spark\\User Data\\Default\\.*", re.I),
            re.compile(r".*\\AppData\\Local\\Nichrome\\User Data\\Default\\.*", re.I),
            re.compile(r".*\\AppData\\Local\\Titan Browser\\User Data\\Default\\.*", re.I),
            re.compile(r".*\\AppData\\Local\\Rockmelt\\User Data\\Default\\.*", re.I),
            re.compile(r".*\\AppData\\Local\\Torch\\User Data\\Default\\.*", re.I),
            re.compile(r".*\\AppData\\Local\\.*\\YandexBrowser\\User Data\\Default\\.*", re.I),
        ]

    def run(self):
        filematches = set()
        # The kernel's side of it: a file opened in place, copied, or looked for, by a library's call or by the sample's own
        summary = self.results.get("behavior", {}).get("summary", {})
        for process in self.results.get("behavior", {}).get("processes", []):
            if self.is_installed_program(process, self.browsers):
                continue
            seqid = process.get("seqid")
            key = "pid:%s" % process.get("process_id") if seqid is None else str(seqid)
            for filename in summary.get("by_process", {}).get(key, {}).get("read_files", []):
                # A profile's path is short, and a sample's can be made for these patterns to take long over
                if len(filename) <= 1024 and any(indicator.match(filename) for indicator in self.indicators):
                    filematches.add(filename)

        if len(filematches) < self.MALICIOUS_ARTIFACTS_THRESHOLD:
            return False
        for file in sorted(filematches):
            self.data.append({"file": file})
        return True
