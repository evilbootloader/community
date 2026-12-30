# Copyright (C) 2018 Kevin Ross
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


class LsassCredentialDumping(Signature):
    name = "lsass_credential_dumping"
    description = "Requests access to read memory contents of lsass.exe potentially indicative of credential dumping"
    severity = 3
    categories = ["persistence", "lateral", "credential_dumping"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    ttps = ["T1003"]  # MITRE v6,7,8
    ttps += ["T1003.001"]  # MITRE v7,8
    mbcs = ["OB0005"]
    references = [
        "cyberwardog.blogspot.co.uk/2017/03/chronicles-of-threat-hunter-hunting-for_22.html",
        "cyberwardog.blogspot.co.uk/2017/04/chronicles-of-threat-hunter-hunting-for.html",
    ]

    # The kernel's side of a call: a sample that makes the system calls by itself has no other
    kernel_calls = True
    filter_apinames = set(["NtOpenProcess", "NtReadVirtualMemory"])

    # PROCESS_VM_READ, and the rights that hold it: MAXIMUM_ALLOWED, GENERIC_ALL, GENERIC_READ
    reads = 0x92000010
    # What a list of the running programs and their modules asks for (Task Manager, tasklist, Get-Process), which then reads a name at a time
    listing = (0x410, 0x1410)
    large_read = 0x1000

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.lsasspids = set()
        self.lsasshandles = set()
        self.readaccessprocs = set()
        self.creddumpprocs = set()

    def number(self, call, name):
        return int(self.get_argument(call, name) or "0", 0)

    def on_call(self, call, process):
        pid = process["process_id"]
        pname = process["process_name"].lower()
        if call["syscall"] == "NtOpenProcess":
            opened = (self.get_argument(call, "ClientName") or "").lower()
            access = self.number(call, "DesiredAccess")
            handle = (pid, self.get_argument(call, "ProcessHandle"))
            if not opened.endswith("\\windows\\system32\\lsass.exe") or self.number(call, "ClientID") == pid:
                if opened:
                    self.lsasshandles.discard(handle)
                return None
            self.lsasspids.add(self.number(call, "ClientID"))
            self.lsasshandles.add(handle)
            if access & self.reads and access not in self.listing and pid not in self.readaccessprocs:
                self.readaccessprocs.add(pid)
                self.data.append({"lsass read access": "The process %s requested read access to the lsass.exe process" % (pname)})
                self.mark_call()

        elif self.number(call, "BufferSize") >= self.large_read:
            # Whose the handle is; not said for one that a system call of the sample's own has opened
            owner = self.number(call, "ProcessId")
            if owner in self.lsasspids or not owner and (pid, self.get_argument(call, "ProcessHandle")) in self.lsasshandles:
                if pid in self.creddumpprocs:
                    return None
                self.creddumpprocs.add(pid)
                self.description = "Locates and dumps memory from the lsass.exe process indicative of credential dumping"
                self.data.append({"lsass credential dumping": "The process %s is reading memory from the lsass.exe process" % (pname)})
                self.mark_call()

    def on_complete(self):
        return bool(self.readaccessprocs or self.creddumpprocs)


class RegistryCredentialDumping(Signature):
    name = "registry_credential_dumping"
    description = "Dumps credentials from the registry using the Windows reg utility"
    severity = 3
    categories = ["persistence", "lateral", "credential_dumping"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    ttps = ["T1003"]  # MITRE v6,7,8
    ttps += ["T1003.002"]  # MITRE v7,8
    mbcs = ["OB0005"]

    def run(self):
        ret = False
        cmdlines = self.results.get("behavior", {}).get("summary", {}).get("executed_commands", [])
        for cmdline in cmdlines:
            # The whole hive: an administrator saves single keys below SYSTEM
            if re.search(r'\breg(?:\.exe)?"?\s+save\s+"?(?:hklm|hkey_local_machine)\\(?:sam|system|security)\\?(?:["\s]|$)', cmdline, re.I):
                ret = True
                self.data.append({"command": cmdline})

        return ret


class RegistryCredentialStoreAccess(Signature):
    name = "registry_credential_store_access"
    description = "Accessed credential storage registry keys"
    severity = 3
    categories = ["persistence", "lateral", "credential_dumping"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    ttps = ["T1003"]  # MITRE v6,7,8
    ttps += ["T1003.002"]  # MITRE v7,8
    mbcs = ["OB0005"]

    def run(self):
        ret = False
        reg_indicators = (
            r"HKEY_LOCAL_MACHINE\\SAM$",
            r"HKEY_LOCAL_MACHINE\\SYSTEM$",
        )

        for indicator in reg_indicators:
            match = self.check_key(pattern=indicator, regex=True)
            if match:
                self.data.append({"regkey": match})
                ret = True
        # Tweak
        if "PDF" in self.results["target"]["file"].get("type", ""):
            self.severity = 1
        return ret


class RegistryLSASecretsAccess(Signature):
    name = "registry_lsa_secrets_access"
    description = "Accesses LSA Secrets that are stored in registry"
    severity = 3
    categories = ["credential_dumping"]
    authors = ["bartblaze"]
    minimum = "1.3"
    evented = True
    ttps = ["T1003"]  # MITRE v6,7,8
    ttps += ["T1003.004"]  # MITRE v7,8
    mbcs = ["OB0005"]

    def run(self):
        indicators = (r"HKEY_LOCAL_MACHINE\\SECURITY\\Policy\\Secrets$",)

        for indicator in indicators:
            match = self.check_key(pattern=indicator, regex=True)
            if match:
                self.data.append({"regkey": match})
                return True

        return False


class FileCredentialStoreAccess(Signature):
    name = "file_credential_store_access"
    description = "Accessed credential storage files"
    severity = 3
    categories = ["credential_access", "credential_dumping"]
    authors = ["bartblaze"]
    minimum = "1.3"
    evented = True
    ttps = ["T1003"]  # MITRE v6,7,8
    ttps += ["T1003.002"]  # MITRE v7,8
    mbcs = ["OB0005"]

    def run(self):
        indicators = (
            r".*\\Windows\\repair\\sam",
            r".*\\Windows\\System32\\config\\RegBack\\SAM",
            r".*\\Windows\\system32\\config\\SAM",
        )

        for indicator in indicators:
            match = self.check_file(pattern=indicator, regex=True)
            if match:
                self.data.append({"file": match})
                return True

        return False


class FileCredentialStoreWrite(Signature):
    name = "file_credential_store_write"
    description = "Writes to or from credential storage files"
    severity = 3
    categories = ["credential_access", "credential_dumping"]
    authors = ["bartblaze"]
    minimum = "1.3"
    evented = True
    ttps = ["T1003"]  # MITRE v6,7,8
    ttps += ["T1003.002"]  # MITRE v7,8
    mbcs = ["OB0005"]

    def run(self):
        indicators = (
            r".*\\Windows\\repair\\sam",
            r".*\\Windows\\System32\\config\\RegBack\\SAM",
            r".*\\Windows\\system32\\config\\SAM",
        )

        for indicator in indicators:
            match = self.check_write_file(pattern=indicator, regex=True)
            if match:
                self.data.append({"file": match})
                return True

        return False


class DumpLSAViaWindowsErrorReporting(Signature):
    name = "dump_lsa_via_windows_error_reporting"
    description = "Attempts to create LSASS crash dump via Windows Error Reporting process"
    severity = 3
    categories = ["credential_access", "credential_dumping"]
    authors = ["@para0x0dise"]
    minimum = "0.5"
    evented = True
    ttps = ["T1003"]
    references = [
        "https://github.com/elastic/protections-artifacts/blob/main/behavior/rules/windows/credential_access_lsa_dump_via_windows_error_reporting.toml"
    ]

    filter_apinames = set(["NtCreateFile"])

    def on_call(self, call, process):
        # Checking parent process for false positives.
        if process["process_name"].lower() in ("werfaultsecure.exe", "werfault.exe") and call["api"] == "NtCreateFile":
            filename = (self.get_argument(call, "FileName") or "").lower()
            # lsass_*.dmp, and lsass.exe.<PID>.dmp of the dumps a registry key turns on
            if filename.endswith(".dmp") and filename.rpartition("\\")[2].startswith("lsass"):
                self.mark_call()
                return True


class KerberosCredentialAccessViaRubeus(Signature):
    name = "kerberos_credential_access_via_rubeus"
    description = "Attempts to manipulate/abuse Kerberos Ticketing System via Rubeus toolset"
    severity = 3
    categories = ["credential_access", "credential_dumping"]
    authors = ["@para0x0dise"]
    minimum = "0.5"
    evented = True
    ttps = ["T1003"]
    references = [
        "https://github.com/elastic/protections-artifacts/blob/main/behavior/rules/windows/credential_access_potential_credential_access_via_rubeus.toml"
    ]

    def run(self):
        for cmdline in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            lower = cmdline.lower()
            if any(
                # By the arguments where nothing else has them: the file can be called anything
                arg in lower and ("rubeus" in lower or arg.startswith(("ask", "s4u", "ptt", "golden", "createnetonly", "dump /service")))
                for arg in (
                    "asreproast",
                    "dump /service:krbtgt",
                    "dump /luid",
                    "kerberoast",
                    "createnetonly /program",
                    "ptt /ticket",
                    "/impersonateuser",
                    "renew /ticket",
                    "asktgt /user",
                    "asktgs /ticket",
                    "harvest /interval",
                    "s4u /user",
                    "s4u /ticket",
                    "hash /password",
                    "tgtdeleg",
                    "tgtdeleg /target",
                    "golden /des",
                    "golden /rc4",
                    "golden /aes128",
                    "golden /aes256",
                    "changepw /ticket",
                )
            ):
                self.data.append({"command": cmdline})
                return True
        return False
