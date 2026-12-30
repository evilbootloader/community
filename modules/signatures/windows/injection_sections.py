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

from modules.signatures.windows_memory import api_of, argument, done, either_form, instance, named, target_of


class SectionMappingInjection(Signature):
    name = "section_mapping_injection"
    description = "Maps a shared memory section into both the local and a remote process, possibly to inject code without using WriteProcessMemory"
    severity = 3
    confidence = 100
    categories = ["injection", "evasion", "stealth"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    ttps = ["T1055"]

    filter_apinames = either_form({"NtMapViewOfSection", "NtCreateSection", "NtOpenSection"})

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.ret = False
        self.mapped_sections = {}
        self.injected_sections = []

    def on_call(self, call, process):
        section_handle = argument(self, call, "SectionHandle")
        if not section_handle or not done(call):
            return
        # A handle's number is of this process alone, and of one section until it is given out again
        section = instance(process), section_handle & ~3
        if api_of(call) != "NtMapViewOfSection":
            self.mapped_sections.pop(section, None)
            return

        target = target_of(self, call, process)
        if target:
            targets = self.mapped_sections.setdefault(section, set())
            targets.add(target)
            remote = targets - {process["process_id"]}
            if len(remote) < len(targets) and remote:
                proc_name = process.get("process_name", "unknown")
                self.injected_sections.append(
                    f"Process {proc_name} mapped shared Section {section_handle:#x} into a remote process, "
                    + ", ".join(sorted(named(self, t) for t in remote))
                )
                self.mark_call()
                self.ret = True

    def on_complete(self):
        if self.ret:
            self.data.append({"section_mapping_injections": self.injected_sections})
        return self.ret
