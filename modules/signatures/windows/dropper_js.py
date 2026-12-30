# Copyright (C) 2015 Kevin Ross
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

from modules.signatures.utils import re, script_text


class EXEDropper_JS(Signature):
    name = "exe_dropper_js"
    description = "Executes obfuscated JavaScript which drops an executable file"
    weight = 3
    severity = 3
    categories = ["dropper", "downloader"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    ttps = ["T1064"]  # MITRE v6
    ttps += ["T1059", "T1059.007"]  # MITRE v7,8
    mbcs = ["OB0009", "E1059"]

    filter_analysistypes = set(["file"])

    filter_apinames = set(["AmsiScanBuffer"])

    def on_call(self, call, process):
        buf = script_text(self, call)
        if not buf:
            return

        # On one line: a script's other calls are on lines of their own
        found = re.search(r'[^\n]*(Save|Write)ToFile(\(|\/)[^\n]*?\.exe"[^\n]*', buf, re.IGNORECASE)
        if found:
            self.data.append({"dropper_script": found.group(0)})
            if self.pid:
                self.mark_call()
            return True
