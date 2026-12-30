# Copyright (C) 2026 Kevin Ross, created with assistance from Gemini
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


class AmsiEnumeration(Signature):
    name = "amsi_enumeration"
    description = "Enumerated Anti-Malware Scan Interface (AMSI) providers, a potential precursor to AMSI bypass or EDR unhooking"
    severity = 3
    confidence = 40
    categories = ["discovery", "defense_evasion"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    ttps = ["T1518", "T1562"]

    filter_apinames = {
        "NtOpenKey",
        "NtOpenKeyEx",
        "RegOpenKeyExA",
        "RegOpenKeyExW",
        "RegEnumKeyExA",
        "RegEnumKeyExW",
        "RegQueryValueExA",
        "RegQueryValueExW",
    }

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.ret = False
        self.amsi_events = set()

    def on_call(self, call, process):
        # Extract the registry key being queried directly
        key_name = (
            self.get_argument(call, "FullName") or self.get_argument(call, "ObjectAttributes") or self.get_argument(call, "SubKey")
        )

        if key_name and "software\\microsoft\\amsi" in str(key_name).lower():
            # AmsiInitialize, which every script host (wscript, cscript,
            # powershell) and the CLR run at start, opens Providers and
            # Providers2 read-only and enumerates them: that is AMSI being
            # used, not probed. What is left is a key opened for writing or
            # deletion, and any other AMSI key (a provider's own).
            access = self.get_argument(call, "DesiredAccess") or self.get_argument(call, "samDesired") or "0"
            try:
                access = int(str(access), 16)
            except ValueError:
                access = 0
            # KEY_SET_VALUE | KEY_CREATE_SUB_KEY | KEY_CREATE_LINK | DELETE | WRITE_DAC |
            # WRITE_OWNER | MAXIMUM_ALLOWED | GENERIC_ALL | GENERIC_WRITE
            writes = access & 0x520D0026
            if str(key_name).lower().rstrip("\\").endswith(("\\amsi\\providers", "\\amsi\\providers2")) and not writes:
                return
            proc_name = process.get("process_name", "unknown")
            pid = process.get("process_id", "unknown")
            event_msg = f"{proc_name} (PID: {pid}) probed AMSI registry '{key_name}'"

            if event_msg not in self.amsi_events:
                self.amsi_events.add(event_msg)
                self.mark_call()
                self.ret = True

    def on_complete(self):
        if self.ret:
            self.data.append({"amsi_enumeration": list(self.amsi_events)})
        return self.ret


class AmsiScanRefused(Signature):
    name = "amsi_scan_refused"
    description = "AMSI refused to scan a script or an assembly as if it had been called wrongly, though the call was right: its code or its context in the process was written over"
    severity = 3
    confidence = 90
    categories = ["defense_evasion"]
    authors = ["sandbox_project"]
    minimum = "1.3"
    evented = True
    ttps = ["T1562", "T1562.001"]

    filter_apinames = {"AmsiScanBuffer"}

    # E_INVALIDARG is what the usual patch of AmsiScanBuffer returns (mov eax, 80070057h; ret), and what the
    # function itself says where the context is no longer one. Of a call that has content and a length AMSI has
    # no other reason to say it.
    def on_call(self, call, process):
        try:
            status = int(str(call.get("return")), 0) & 0xFFFFFFFF
            length = int(str(self.get_argument(call, "Length")), 0)
        except ValueError:
            return
        content = self.get_argument(call, "Script") or self.get_argument(call, "Buffer")
        if status != 0x80070057 or not length or content in (None, "", "0x0"):
            return
        if self.pid:
            self.mark_call()
        self.data.append({"process": f"{process['process_name']} (PID: {process['process_id']})"})
        return True
