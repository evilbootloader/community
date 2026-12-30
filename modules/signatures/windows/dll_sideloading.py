# Copyright (C) 2025 Kevin Ross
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


class DLLLoadSuspiciousDirectory(Signature):
    name = "dllload_suspicious_directory"
    description = "A DLL was loaded from a suspicious directory"
    # An installer and a program installed for one user load their own from such
    # a directory too
    severity = 1
    confidence = 50
    categories = ["side loading"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    enabled = True
    ttps = ["T1574"]  # MITRE v6,7,8
    mbcs = ["F0015"]

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.ret = False
        self.seen = set()
        self.programs = {(p.get("module_path") or "").lower() for p in self.results.get("behavior", {}).get("processes", [])}
        # Any exclusions added to this list needs to be in lower format. Defender's
        # and the packaged applications' are there, in every program that starts
        self.ignore_directories = ["c:\\programdata\\microsoft\\"]

    filter_apinames = set(["DllLoadNotification"])

    def on_call(self, call, process):
        if not call["status"]:
            return None

        if call["api"] == "DllLoadNotification":
            notificationreason = self.get_argument(call, "Event")
            dllname = self.get_argument(call, "DllName") or ""
            if notificationreason == "load" and "\\" in dllname:
                pname = process["process_name"].lower()
                dllnamelower = dllname.lower()
                # The kernel's name of the file, without the volume
                if dllnamelower.startswith("\\"):
                    dllnamelower = "c:" + dllnamelower
                # Where programs are installed, unless this run wrote it there: of
                # the file alone, whatever got into the process
                installed = self.is_installed_program({"module_path": dllnamelower}, (dllnamelower.rpartition("\\")[2],))
                written = self.results["behavior"]["summary"].get("write_files") or []
                is_ignored = installed or (
                    any(dllnamelower.startswith(d) for d in self.ignore_directories)
                    and dllnamelower not in (name.lower() for name in written)
                )
                # A program is a module of its own process, and of its console host for the icon;
                # a DLL that was submitted is where it was put
                sample = ((self.results.get("target") or {}).get("file") or {}).get("name") or ""
                if dllnamelower in self.seen or dllnamelower in self.programs or dllnamelower.endswith("\\" + sample.lower()):
                    return None
                if not is_ignored:
                    self.seen.add(dllnamelower)
                    self.mark_call()
                    self.data.append(
                        {
                            "suspicious_dll_load": "Process %s loaded %s from a suspicious directory, this is possibly indicative of DLL side loading/search order hijacking"
                            % (pname, dllname)
                        }
                    )
                    self.ret = True

    def on_complete(self):
        return self.ret
