# Copyright (C) 2016 Kevin Ross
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


class RansomwareFileModifications(Signature):
    name = "ransomware_file_modifications"
    description = "Exhibits possible ransomware or wiper file modification behavior"
    severity = 3
    confidence = 50
    categories = ["ransomware", "wiper"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    ttps = ["T1486"]  # MITRE v6,7,8
    mbcs = ["OB0008", "E1486"]

    # The kernel's side says what an open found, and has every call
    kernel_calls = True
    filter_apinames = set(["NtCreateFile", "NtOpenFile", "NtWriteFile", "NtSetInformationFile"])

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.ret = False
        self.movefilecount = 0
        self._renames = set()
        self.appendcount = 0
        self.appendemailcount = 0
        self.modifiedexistingcount = 0
        self.newextensions = []
        self._created = set()  # files that this run made
        self._overwritten_files = set()
        self._behaviour_tags = []
        self.noise_paths = [
            "\\appdata\\local\\microsoft\\windows\\explorer\\iconcache",
            "\\inetcache",
            "\\temporary internet files",
            "\\cache",
            "\\temp\\",
            "\\windows\\",
            "\\program files\\",
            "\\program files (x86)\\",
            "\\programdata\\microsoft\\",
        ]

    def _is_noise_path(self, path):
        pl = path.lower()
        return any(fragment in pl for fragment in self.noise_paths)

    @staticmethod
    def _without_volume(path):
        return re.sub(r"^(?:\\\?\?\\)?(?:[a-z]:|\\device\\harddiskvolume\d+)", "", path.lower())

    def _append_tag(self, tag, mbcs_extra=None):
        if tag not in self._behaviour_tags:
            self._behaviour_tags.append(tag)
            if mbcs_extra:
                self.mbcs += mbcs_extra

    def _handle_rename(self, origfile, newfile):
        if not origfile or not newfile:
            return
        # Where the file was: the new name is the sample's choice
        if self._is_noise_path(origfile):
            return

        names = (self._without_volume(origfile), newfile.rsplit("\\", 1)[-1].lower())
        if (self.pid, names) in self._renames:
            return
        self._renames.add((self.pid, names))
        self.movefilecount += 1

        if origfile.lower() == newfile.lower():
            return

        orig_basename = origfile.rsplit("\\", 1)[-1].lower()
        new_basename = newfile.rsplit("\\", 1)[-1].lower()
        if "@" in new_basename and "@" not in orig_basename:
            self.appendemailcount += 1
            if self.pid and self.appendemailcount <= 10:
                self.mark_call()
            return

        orig_base_no_ext = orig_basename.rsplit(".", 1)[0] or orig_basename
        if not new_basename.startswith(orig_base_no_ext):
            return

        origextextract = re.search(r"(\.[a-zA-Z0-9_\-]{1,})$", orig_basename)
        newextextract = re.search(r"(\.[a-zA-Z0-9_\-]{1,})$", new_basename)
        if not origextextract or not newextextract:
            return
        origextension = origextextract.group(1)
        newextension = newextextract.group(1)

        # (x.docx.part that becomes x.docx loses one)
        if newextension != ".tmp" and origextension != newextension and not orig_basename.startswith(new_basename):
            self.appendcount += 1
            if newextension not in self.newextensions:
                self.newextensions.append(newextension)

    def on_call(self, call, process):
        # filetracer's records alone: of each call one, by an API or a system
        # call of the sample's own, with the names on both ends of a rename
        if not call["status"] or call.get("plugin") != "filetracer":
            return None

        filepath = self.get_argument(call, "HandleName") or self.get_argument(call, "FileName") or ""
        name = self._without_volume(filepath)

        if call["syscall"] in ("NtCreateFile", "NtOpenFile"):
            # What the kernel did for the open: 2 made the file, anything else found it there
            if int(self.get_argument(call, "IoStatusBlock") or "0", 16) == 2:
                self._created.add(name)

        elif call["syscall"] == "NtWriteFile":
            if name in self._created or name in self._overwritten_files:
                return None
            # (a name that filetracer could not read is `<UNKNOWN>`)
            if "\\" not in name or name.startswith("\\device\\") or "\\appdata\\" in name or self._is_noise_path(name):
                return None
            self._overwritten_files.add(name)
            self.modifiedexistingcount += 1
            if self.modifiedexistingcount <= 10:
                self.mark_call()
            self.data.append({"overwritten_file": filepath})

        elif "Rename" in (self.get_argument(call, "Operation") or ""):
            # A file of its own that it gives the final name is how an installer,
            # a download or a synchronisation puts one in place
            origfile = self.get_argument(call, "FileSrc") or filepath
            newfile = self.get_argument(call, "FileDst") or ""
            if self._without_volume(origfile) in self._created:
                self._created.add(self._without_volume(newfile))
            elif not origfile.lower().endswith(".tmp"):
                self._handle_rename(origfile, newfile)

    def on_complete(self):
        deletedfiles = self.results.get("behavior", {}).get("summary", {}).get("delete_files", [])
        # (the deletions made through a handle too)
        deleted = set()
        for deletedfile in deletedfiles:
            if not self._is_noise_path(deletedfile) and self._without_volume(deletedfile) not in self._created:
                self.data.append({"deleted_file": deletedfile})
                deleted.add(self._without_volume(deletedfile))

        effective_deletedcount = len(deleted)

        if effective_deletedcount > 40:
            self._append_tag("mass_file_deletion", ["OC0001", "C0047"])

        if self.movefilecount > 20:
            self._append_tag("suspicious_file_moves", ["OC0005", "C0027"])

        if self.appendemailcount > 20:
            self._append_tag("appends_email_to_filenames")

        if self.modifiedexistingcount > 30:
            self._append_tag("overwrites_existing_files")

        if self.appendcount > 25:
            if len(self.newextensions) > 15:
                self._append_tag("appends_new_extensions_to_files", ["OC0001", "C0015"])
            else:
                self._append_tag(
                    "appends_new_extensions_to_files({})".format(",".join(sorted(self.newextensions))),
                    ["OC0001", "C0015"],
                )

        # Fire if 2 or more sub-behaviours each exceed a lower watermark,
        # catching ransomware that spreads activity across multiple axes.
        composite_hits = sum(
            [
                effective_deletedcount > 20,
                self.movefilecount > 10,
                self.appendemailcount > 10,
                self.modifiedexistingcount > 15,
                self.appendcount > 12,
            ]
        )
        if composite_hits >= 2:
            self._append_tag("composite_ransomware_file_behaviour")

        if self._behaviour_tags:
            self.ret = True
            self.description = "Exhibits possible ransomware or wiper file modification behavior: " + ", ".join(
                self._behaviour_tags
            )

        return self.ret
