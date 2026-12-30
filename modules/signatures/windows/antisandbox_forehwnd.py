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


class AntiSandboxForegroundWindow(Signature):
    name = "antisandbox_foregroundwindows"
    description = (
        "Checks whether any human activity is being performed " "by constantly checking whether the foreground window changed"
    )
    severity = 2
    categories = ["anti-sandbox"]
    # Migrated by @CybercentreCanada
    authors = ["Cuckoo Technologies", "@CybercentreCanada"]
    minimum = "1.2"
    evented = True
    mbcs = ["OB0001", "B0007"]

    filter_apinames = set(["GetForegroundWindow", "NtDelayExecution"])

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.asleep = set()
        self.looks = {}

    def on_call(self, call, process):
        # A thread that sleeps between its looks. A program with windows asks which one is in front as well, and other threads of it sleep
        thread = (process["process_id"], process["first_seen"], call["thread_id"])
        if call["api"] == "NtDelayExecution":
            self.asleep.add(thread)
        elif thread in self.asleep:
            self.asleep.discard(thread)
            self.looks[thread] = self.looks.get(thread, 0) + 1
            if self.pid:
                self.mark_call()
            if self.looks[thread] > 100:
                return True
