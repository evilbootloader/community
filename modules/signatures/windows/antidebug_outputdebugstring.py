# CAPE - Config And Payload Extraction
# Copyright(C) 2018 redsand (redsand@redsand.net)
#
# This program is free software : you can redistribute it and / or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.If not, see <http://www.gnu.org/licenses/>.

from lib.cuckoo.common.abstracts import Signature


class antidebug_outputdebugstring(Signature):
    name = "antidebug_outputdebugstring"
    description = "OutputDebugString detected (possible anti-debug)"
    severity = 1
    categories = ["anti-debug"]
    authors = ["redsand"]
    minimum = "1.3"
    evented = True
    ttps = ["T1106"]  # MITRE v6,7,8
    ttps += ["U0117"]  # Unprotect
    mbcs = ["OB0001", "B0001", "B0001.016"]

    filter_apinames = set(["OutputDebugStringA", "OutputDebugStringW", "GetLastError"])

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        # (process, thread) -> the error OutputDebugString found and the one it left
        self.written = {}

    # SetLastError is ntdll's RtlSetLastWin32Error, which every program calls all the time and which is
    # not hooked. That a program set an error itself is known from the thread's last error at
    # OutputDebugString's entry, where no call of the thread that failed had left it.
    def on_call(self, call, process):
        thread = (process["process_id"], call["thread_id"])
        if call["api"] != "GetLastError":
            before = call.get("last_error_before")
            if before and not call.get("last_error_by"):
                self.written[thread] = (before, call.get("last_error", 0))
                if self.pid:
                    self.mark_call()
            else:
                self.written.pop(thread, None)
            return None
        before, after = self.written.pop(thread, (None, None))
        if before is None or not call.get("return"):
            return None
        # The answer to its question, and not another call's error
        if int(str(call["return"]), 0) & 0xFFFFFFFF != after:
            return None
        if self.pid:
            self.mark_call()
        self.data.append({"error_set_before": before, "error_after": after})
        return True
