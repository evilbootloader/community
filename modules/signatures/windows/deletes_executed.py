# Copyright (C) 2014 Optiv Inc. (brad.spengler@optiv.com), Converted 2016 for Cuckoo 2.0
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

# Programs, what a program loads as code, and what an interpreter of Windows (or
# Java, Python) runs by its name
RUNNABLE = (
    ".exe", ".com", ".scr", ".pif", ".dll", ".ocx", ".cpl", ".sys", ".drv", ".xll",
    ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".sct", ".wsc", ".hta", ".chm",
    ".msi", ".msp", ".msc", ".inf", ".lnk", ".jar", ".py", ".pyw",
)


class DeletesExecutedFiles(Signature):
    name = "deletes_executed_files"
    description = "Deletes executed files from disk"
    severity = 3
    categories = ["persistence", "stealth"]
    # Migrated by @CybercentreCanada
    authors = ["Optiv", "Kevin Ross", "@CybercentreCanada"]
    minimum = "1.2"
    ttps = ["T1070"]
    mbcs = ["F0007"]
    evented = True

    @staticmethod
    def _program(cmdline, path):
        """Whether `path` is what `cmdline` starts, quoted or not."""
        start = cmdline.lstrip(' "')
        return start.startswith(path) and start[len(path) : len(path) + 1] in ("", '"', " ", "\t")

    def run(self):
        # In lower case, as the sample can write a name one way in the command
        # and another in the deletion
        cmdlines = [c.lower() for c in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", [])]
        # A command names what it reads and writes as well (`tar -xf a.tar`), and
        # a script that clears that away executed none of it. So the file has to
        # be of a kind that runs, or to be the program of a command, under any
        # name. Not seen: code under another extension that something else
        # loads (`rundll32 x.dat,Entry`).

        if cmdlines:
            for deletedfile in self.results.get("behavior", {}).get("summary", {}).get("delete_files", []):
                path = deletedfile.lower()
                runs = path.endswith(RUNNABLE)
                if any(path in cmdline if runs else self._program(cmdline, path) for cmdline in cmdlines):
                    self.data.append({"file": deletedfile})

        if len(self.data) > 0:
            return True
        else:
            return False
