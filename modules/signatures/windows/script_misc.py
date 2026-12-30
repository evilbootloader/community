# Copyright (C) 2024 Kevin Ross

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
from modules.signatures.utils import script_text


class JavaScriptTimer(Signature):
    name = "javascript_timer"
    description = "JavaScript timer detected to delay or measure execution time"
    severity = 1
    confidence = 50
    categories = ["anti-sandbox"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.ret = False
        self.javascripttimer = [
            "setinterval",
            "settimeout",
        ]

    filter_apinames = set(["AmsiScanBuffer"])

    def on_call(self, call, process):
        script = script_text(self, call)
        for line in script.splitlines():
            if any(word in line.lower() for word in self.javascripttimer):
                self.ret = True
                if {"process": process["process_name"], "script": line} not in self.data:
                    self.data.append({"process": process["process_name"], "script": line})
                if self.pid:
                    self.mark_call()
                break

    def on_complete(self):
        return self.ret
