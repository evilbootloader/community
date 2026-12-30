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

"""Syscalls made where the system makes none, as DRAKVUF saw them.

sandboxd (cape_plugin/syscall_origin.py) logs a `syscall` call beside each
syscall DRAKVUF saw made outside Windows' own stubs, or on Linux from memory no
file backs or a 64-bit process's 32-bit entry, with capemon's `Return Address`
and `Module` and its own `Technique`, `Service` and `Evidence`.
direct_syscall_evasion and unbacked_syscall_execution (windows/
bypass_edr_syscalls.py) read the same calls but tell them by address range, or
by an allocation they saw: a 64-bit image at 0x7ff6... passes the first, an
indirect syscall from the sample's image the second. These read the technique.

In `all`, for both platforms: each technique is one platform's, so a
signature never matches on the other.
"""

from lib.cuckoo.common.abstracts import Signature


class _SyscallOrigin:
    """The calls of its `techniques`: each process, service and module once,
    the first MAX_MARKS of them marked. Not a Signature itself, so that it is
    never registered."""

    techniques = ()
    MAX_MARKS = 20

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.seen = {}

    def on_call(self, call, process):
        if self.get_argument(call, "Technique") not in self.techniques:
            return None
        service = self.get_argument(call, "Service")
        # A PID can have been several processes
        who = process.get("seqid")
        key = (process.get("process_id") if who is None else ("seqid", who), service, self.get_argument(call, "Module"))
        if key in self.seen:
            return None
        self.seen[key] = "{} ({}): {}: {}".format(
            process.get("process_name"), process.get("process_id"), service, self.get_argument(call, "Evidence")
        )
        if len(self.seen) <= self.MAX_MARKS:
            self.mark_call()
        return None

    def on_complete(self):
        if not self.seen:
            return False
        self.data.append({"syscalls": list(self.seen.values())})
        return True


class DirectSyscall(_SyscallOrigin, Signature):
    name = "direct_syscall"
    description = (
        "Makes system calls from its own code instead of ntdll's stubs, out of sight of hooks in ntdll "
        "(Hell's Gate, SysWhispers)"
    )
    severity = 3
    confidence = 90
    categories = ["evasion", "stealth"]
    authors = ["sandboxd"]
    minimum = "1.3"
    evented = True
    ttps = ["T1106"]
    filter_apinames = {"syscall"}
    techniques = ("direct", "wow64_direct")


class IndirectSyscall(_SyscallOrigin, Signature):
    name = "indirect_syscall"
    description = (
        "Makes system calls through ntdll's syscall instruction from stubs of its own, so that they "
        "appear to come from ntdll (HellsHall, SysWhispers3)"
    )
    severity = 3
    confidence = 80
    categories = ["evasion", "stealth"]
    authors = ["sandboxd"]
    minimum = "1.3"
    evented = True
    ttps = ["T1106"]
    filter_apinames = {"syscall"}
    techniques = ("indirect", "wow64_indirect")


class HeavensGateSyscall(_SyscallOrigin, Signature):
    name = "heavens_gate_syscall"
    description = "A 32-bit process makes system calls from 64-bit code of its own, around WoW64 (Heaven's Gate)"
    severity = 3
    confidence = 90
    categories = ["evasion", "stealth"]
    authors = ["sandboxd"]
    minimum = "1.3"
    evented = True
    ttps = ["T1106"]
    filter_apinames = {"syscall"}
    techniques = ("heavens_gate",)


class SyscallFromUnbackedMemory(_SyscallOrigin, Signature):
    name = "syscall_from_unbacked_memory"
    description = (
        "Makes system calls from memory no file backs: shellcode, injected code, or a packed "
        "program unpacked into memory (UPX)"
    )
    severity = 2
    confidence = 70
    categories = ["evasion", "shellcode"]
    authors = ["sandboxd"]
    minimum = "1.3"
    evented = True
    ttps = ["T1106", "T1620"]
    filter_apinames = {"syscall"}
    techniques = ("unbacked",)


class CompatSyscallFrom64Bit(_SyscallOrigin, Signature):
    name = "compat_syscall_from_64bit"
    description = (
        "A 64-bit process makes 32-bit system calls (int 0x80), past tools that trace only the "
        "64-bit syscall table and seccomp filters written for it"
    )
    severity = 3
    confidence = 80
    categories = ["evasion"]
    authors = ["sandboxd"]
    minimum = "1.3"
    evented = True
    ttps = ["T1106"]
    filter_apinames = {"syscall"}
    techniques = ("compat_from_64bit",)
