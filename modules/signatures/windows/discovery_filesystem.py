# Copyright (C) 2026 Kevin Ross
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


class FolderEnumeration(Signature):
    name = "folder_enumeration"
    description = "Systematically searches multiple user directories using wildcards, common in ransomware/wipers/infostealers"
    severity = 3
    confidence = 70
    categories = ["ransomware", "wiper", "infostealer", "discovery"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    enabled = True
    ttps = ["T1083"]

    # The list of files has no search patterns
    filter_apinames = set(["FindFirstFileA", "FindFirstFileW", "FindFirstFileExA", "FindFirstFileExW"])

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.targeted_folders = set()
        self.personal = set()

    def on_call(self, call, process):
        # Only the Ex forms have CAPE's name for it
        name = self.get_argument(call, "FileName") or self.get_argument(call, "lpFileName") or ""
        folder, _, pattern = name.lower().rpartition("\\")
        match = re.match(r"(?:\\\\\?\\)?[a-z]:\\users(?:\\[^\\]+(?:\\onedrive[^\\]*)?(?:\\([^\\]+))?)?", folder)
        if "*" not in pattern or not match:
            return None
        if match.group(1) in ("documents", "desktop", "downloads", "music", "videos", "pictures"):
            self.personal.add(match.group(1))
        if folder not in self.targeted_folders and len(self.targeted_folders) <= 10:
            self.targeted_folders.add(folder)
            self.data.append({"target_folder": name})
            if self.pid:
                self.mark_call()
        # Several kinds of them: a browser lists many folders of its own profile, an editor those of one project
        if len(self.targeted_folders) > 10 and len(self.personal) > 2:
            return True
