# Copyright (C) 2024 Kevin Ross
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

from modules.signatures.windows_memory import CRASH_REPORTERS, WRITES, Creations, done, either_form, instance, mark, named, number, target_of


class ThreadManipulationRemoteProcess(Signature):
    name = "resumethread_remote_process"
    description = "Resumed a thread in another process"
    severity = 2
    categories = ["injection", "unpacking"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    ttps = ["T1055"]  # MITRE v6,7,8

    # What changes a process before a thread of it is let run
    CHANGES = WRITES | either_form({"NtMapViewOfSection", "NtUnmapViewOfSection", "NtSetContextThread"})
    filter_apinames = {"NtResumeThread"} | CHANGES | Creations.CALLS

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.pairs = set()
        self.changed = set()
        self.creations = Creations()

    def on_call(self, call, process):
        thread = call["api"] in ("NtResumeThread", "NtSetContextThread")
        self._resumed(self.creations.calls(self, call, process, thread))

    def _resumed(self, calls):
        for process, target, tid, call, where in calls:
            pair = instance(process), target
            if call["api"] in self.CHANGES:
                self.changed.add(pair)
                continue
            # Every program that starts another resumes its first thread, some
            # of them after they have put it in a job or given it a token
            if pair not in self.changed and self.creations.is_first_thread(target, tid):
                continue
            if self.is_installed_program(process, CRASH_REPORTERS):
                continue
            if pair not in self.pairs:
                self.pairs.add(pair)
                self.data.append(
                    {
                        "thread_resumed": "Process %s with process ID %s resumed a thread in another process, %s"
                        % (process["process_name"].lower(), process["process_id"], named(self, target))
                    }
                )
            mark(self, where)

    def on_complete(self):
        self._resumed(self.creations.rest())
        return bool(self.pairs)


class ApcInjection(Signature):
    name = "apc_injection"
    description = "Queues an Asynchronous Procedure Call (APC) to a thread, indicative of injection"
    severity = 3
    confidence = 80
    categories = ["injection", "evasion"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    ttps = ["T1055", "T1055.004"]
    mbcs = ["E1055", "E1055.004"]

    filter_apinames = {"NtQueueApcThread", "NtQueueApcThreadEx", "NtQueueApcThreadEx2", "QueueUserAPC"}

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.ret = False
        self.apc_targets = set()

    def on_call(self, call, process):
        target = target_of(self, call, process, thread=True)
        apc_routine = self.get_argument(call, "ApcRoutine") or self.get_argument(call, "pfnAPC")
        # A handle nobody can name may be of a thread of the caller's own
        if isinstance(target, int) and target != process["process_id"] and number(apc_routine) and done(call):
            target_thread = instance(process), target, self.get_argument(call, "ThreadId")
            if target_thread not in self.apc_targets:
                self.apc_targets.add(target_thread)
                self.mark_call()
                self.ret = True

    def on_complete(self):
        return self.ret
