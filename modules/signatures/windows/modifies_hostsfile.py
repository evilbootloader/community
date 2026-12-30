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

from lib.cuckoo.common.abstracts import Signature

# What is looked at of a hosts file. The sample writes it, and as large as it likes
MAX_BYTES = 64 << 10


class Modifies_HostFile(Signature):
    name = "modify_hostfile"
    description = "The sample wrote data to the system hosts file."
    severity = 3
    categories = ["generic"]
    authors = ["KillerInstinct"]
    minimum = "1.2"
    mbcs = ["OB0006", "OB0012", "B0047"]
    mbcs += ["OC0001", "C0052"]  # micro-behaviour

    def run(self):
        ret = False
        match = self.check_write_file(pattern=r".*\\Windows\\(System32|SysWow64)\\drivers\\etc\\hosts$", regex=True)
        if match:
            ret = True
            hfile = match.lower()
            data = b""
            if "dropped" in self.results:
                for dfile in self.results["dropped"]:
                    if hfile in map(str.lower, dfile["guest_paths"]):
                        try:
                            with open(dfile["path"], "rb") as rfile:
                                data = rfile.read(MAX_BYTES + 1)
                        except OSError:
                            # That it was written is known without its content
                            self.data.append({"not read": match})
                        break
                if data:
                    for line in data[:MAX_BYTES].decode("utf-8", "replace").splitlines():
                        if not line.startswith("#") and len(line) > 4:
                            self.data.append({"added": line})
                    if len(data) > MAX_BYTES:
                        self.data.append({"not looked at": f"what is behind the first {MAX_BYTES} bytes"})

        return ret
