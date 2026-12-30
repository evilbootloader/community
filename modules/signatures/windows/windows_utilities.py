# Copyright (C) 2010-2015 Cuckoo Foundation.
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.
from lib.cuckoo.common.abstracts import Signature

from modules.signatures.utils import re


def programs(command):
    """The programs that a command starts, in lower case, without path and .exe: the first, and those of the text that a shell
    is given in it. What stands elsewhere in the command is an argument: any text, which its author chooses."""
    found = set()
    for part in re.split(r"[&|()\n]|\s/[ckr]|\s-c\w*\s", command.lower().replace("^", "")):
        part = part.strip(" \t'@=,;")
        words = (part.lstrip('"').split(None, 1) or [""])[0], part[1:].partition('"')[0] if part.startswith('"') else ""
        for word in words:
            found.add(re.sub(r"\.(?:exe|com)$", "", word.replace('"', "").replace("/", "\\").rpartition("\\")[2]))
    return found


def commands(results):
    """The commands of a report without those of sandboxd's own launch: a batch file runs in the very shell that waited with ping."""
    behavior = results.get("behavior", {})
    launch = {p.get("environ", {}).get("CommandLine") for p in behavior.get("processes", []) if p.get("launcher")}
    executed = behavior.get("summary", {}).get("executed_commands", [])
    return [c for c in executed if " ".join(c.replace('"', "").split()) not in launch]


class UsesWindowsUtilitiesScheduler(Signature):
    name = "uses_windows_utilities_to_create_scheduled_task"
    description = "Uses Windows utilities to create a scheduled task"
    severity = 2
    confidence = 80
    categories = ["command", "lateral"]
    authors = ["Cuckoo Technologies", "Kevin Ross"]
    minimum = "1.3"
    ttps = ["T1053"]  # MITRE v6,7,8

    evented = True

    filter_processnames = set(
        [
            "at ",
            "at.exe",
            "schtasks",
            "schtasks.exe",
        ]
    )

    def on_call(self, _, process):
        if process["process_name"].lower() in self.filter_processnames:
            # ToDo this doesn't apply MITRE map conversion for newer versions
            self.ttps = self.ttps + (["T1053.005"] if process["process_name"].lower() == "schtasks.exe" else ["T1053.002"])  # MITRE v7,8
            for cmdline in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
                if re.search(process["process_name"].lower(), cmdline.lower()):
                    self.data.append({"command": cmdline})
            return True
        return False


class UsesWindowsUtilities(Signature):
    name = "uses_windows_utilities"
    description = "Uses Windows utilities for basic functionality"
    severity = 1  # as any batch file and many an installer
    confidence = 80
    categories = ["command", "lateral"]
    authors = ["Cuckoo Technologies", "Kevin Ross"]
    minimum = "1.3"
    ttps = ["T1202"]  # MITRE v6,7,8
    mbcs = ["OB0009", "E1203.m06"]

    evented = True

    def run(self):
        utilities = [
            "attrib",
            "copy",
            "del",
            "dir",
            "echo",
            "erase",
            "fsutil",
            "getmac",
            "ipconfig",
            "md",
            "mkdir",
            "move",
            "msdt",
            "nbtstat",
            "net",
            "net1",
            "netsh",
            "netstat",
            "nslookup",
            "ping",
            "powercfg",
            "qprocess",
            "query",
            "quser",
            "qwinsta",
            "rd",
            "reg",
            "regsvr32",
            "ren",
            "rename",
            "route",
            "runas",
            "rwinsta",
            "sc",
            "set",
            "shutdown",
            "systeminfo",
            "tasklist",
            "telnet",
            "tracert",
            "tree",
            "type",
            "ver",
            "whoami",
            "wmic",
            "wusa",
        ]
        ret = False
        for cmdline in commands(self.results):
            if not programs(cmdline).isdisjoint(utilities):
                ret = True
                self.data.append({"command": cmdline})

        return ret


class SuspiciousCommandTools(Signature):
    name = "suspicious_command_tools"
    description = "Uses suspicious command line tools or Windows utilities"
    severity = 3
    confidence = 80
    categories = ["command", "lateral"]
    authors = ["Cuckoo Technologies", "Kevin Ross"]
    minimum = "1.3"
    evented = True
    ttps = ["T1202"]  # MITRE v6,7,8
    mbcs = ["OB0009"]

    def run(self):
        utilities = [
            "accesschk",
            "accessenum",
            "adexplorer",
            "adinsight",
            "adrestore",
            "autologon",
            "autoruns",
            "bcdedit",
            "bitsadmin",
            "bginfo",
            "cacls",
            "certutil",
            "csvde",
            "devcon",
            "diskshadow",
            "dsquery",
            "icacls",
            "klist",
            "psexec",
            "psfile",
            "psgetsid",
            "psinfo",
            "psping",
            "pskill",
            "pslist",
            "psloggedon",
            "psloglist",
            "pspasswd",
            "psservice",
            "psshutdown",
            "pssuspend",
            "rexec",
            "shareenum",
            "shellrunas",
            "takeown",
            "taskkill",
            "volumeid",
            "vssadmin",
            "wbadmin",
            "wevtutil",
            "whois",
            "xcacls",
        ]

        # (del, net, rd and sc, which any batch file has, are in the list above)
        ret = False
        for cmdline in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            if not programs(cmdline).isdisjoint(utilities):
                ret = True
                self.data.append({"command": cmdline})

        return ret


class ScriptToolExecuted(Signature):
    name = "script_tool_executed"
    description = "A scripting utility was executed"
    severity = 2
    confidence = 80
    categories = ["command"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    ttps = ["T1064"]  # MITRE v6
    ttps += ["T1059"]  # MITRE v6,7,8
    mbcs = ["OB0009", "E1059"]

    def run(self):
        utilities = [
            "cscript",
            "powershell",
            "wscript",
        ]

        ret = False
        for cmdline in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            lower = cmdline.lower()
            for utility in utilities:
                if utility in lower:
                    if utility == "powershell":
                        self.ttps += ["T1059.001"]  # MITRE v7,8
                    ret = True
                    self.data.append({"command": cmdline})

        return ret


class SuspiciousPingUse(Signature):
    name = "suspicious_ping_use"
    description = "A ping command was executed with the -n argument possibly to delay analysis"
    severity = 1  # 2 from half a minute: a few seconds are how a batch file waits
    confidence = 100
    categories = ["command"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    mbcs = ["OC0006", "C0014"]  # micro-behaviour

    def run(self):
        ret = False
        for cmdline in commands(self.results):
            count = re.search(r"\s[-/]n\s*(\d+)", cmdline, re.I)
            if count and "ping" in programs(cmdline):
                ret = True
                self.data.append({"command": cmdline})
                if len(count.group(1)) > 2 or int(count.group(1)) >= 30:
                    self.severity = 2

        return ret


class WMICCommandSuspicious(Signature):
    name = "wmic_command_suspicious"
    description = "Suspicious wmic.exe use was detected"
    severity = 3
    confidence = 80
    categories = ["command"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    ttps = ["T1047"]  # MITRE v6,7,8

    def run(self):
        self.arguments = [
            "antivirusproduct",
            "baseboard",
            "bios",
            "computersystem",
            "datafile",
            "diskdrive",
            "group",
            "fsdir",
            "logicaldisk",
            "memcache",
            "memorychip",
            "nicconfig",
            "nteventlog",
            "onboarddevice",
            "os get",
            "process",
            "product",
            "qfe",
            "service",
            "startup",
            "sysdriver",
            "useraccount",
        ]

        ret = False
        for cmdline in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            lower = cmdline.lower()
            if "wmic" in lower:
                for argument in self.arguments:
                    if argument in lower:
                        ret = True
                        self.data.append({"command": cmdline})

        return ret


class AltersWindowsUtility(Signature):
    name = "alters_windows_utility"
    description = "Attempts to move, copy or rename a command line or scripting utility likely for evasion"
    severity = 3
    confidence = 100
    categories = ["command", "stealth", "evasion"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    ttps = ["T1036"]  # MITRE v6,7,8
    ttps += ["T1036.003"]  # MITRE v7,8

    filter_apinames = set(["CopyFileExA", "CopyFileExW", "MoveFileWithProgressW", "MoveFileWithProgressTransactedW"])

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.ret = False
        self.utilities = [
            "at.exe",
            "bcdedit.exe",
            "bitsadmin.exe",
            "cmd.exe",
            "cscript.exe",
            "dir.exe",
            "nbtstat.exe",
            "net.exe",
            "netsh.exe",
            "nslookup.exe",
            "powershell.exe",
            "regsvr32.exe",
            "sc.exe",
            "schtasks.exe",
            "systeminfo.exe",
            "tasklist.exe",
            "vssadmin.exe",
            "wevtutil.exe",
            "wmic.exe",
            "wscript.exe",
        ]

    def on_call(self, call, process):
        origfile = self.get_argument(call, "ExistingFileName") or ""
        destfile = self.get_argument(call, "NewFileName") or ""
        # (the whole name: dotnet.exe is not net.exe)
        if origfile.lower().rpartition("\\")[2] in self.utilities:
            self.ret = True
            self.data.append({"utility": "source file %s destination file %s" % (origfile, destfile)})
            if self.pid:
                self.mark_call()

    def on_complete(self):
        return self.ret


class SuspiciousCertutilUse(Signature):
    name = "suspicious_certutil_use"
    description = "Suspicious use of certutil was detected"
    severity = 3
    confidence = 100
    categories = ["command"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    ttps = ["T1130"]  # MITRE v6
    ttps += ["T1105", "T1140"]  # MITRE v6,7,8
    ttps += ["T1553", "T1553.004"]  # MITRE v7,8
    references = ["https://www.sentinelone.com/blog/malware-living-off-land-with-certutil/"]

    def run(self):
        ret = False
        for cmdline in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            lower = cmdline.lower()
            if "certutil" in lower and ("urlcache" in lower or "encode" in lower or "decode" in lower or "addstore" in lower):
                ret = True
                self.data.append({"command": cmdline})

        return ret


class OverwritesAccessibilityUtility(Signature):
    name = "overwrites_accessibility_utility"
    description = "Overwrites an accessibility feature binary for Windows login bypass, persistence or privilege escalation"
    severity = 3
    confidence = 100
    categories = ["evasion", "persistence"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    ttps = ["T1015"]  # MITRE v6
    ttps += ["T1546", "T1546.008"]  # MITRE v7,8

    filter_apinames = set(["CopyFileExA", "CopyFileExW", "MoveFileWithProgressW", "MoveFileWithProgressTransactedW"])

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.ret = False
        self.utilities = [
            "atbroker.exe",
            "displayswitch.exe",
            "magnify.exe",
            "narrator.exe",
            "osk.exe",
            "sethc.exe",
            "utilman.exe",
        ]

    def on_call(self, call, process):
        origfile = self.get_argument(call, "ExistingFileName") or ""
        destfile = self.get_argument(call, "NewFileName") or ""
        # (the whole name: dotnet.exe is not net.exe)
        if destfile.lower().rpartition("\\")[2] in self.utilities:
            self.ret = True
            self.data.append({"utility": "source file %s destination file %s" % (origfile, destfile)})
            if self.pid:
                self.mark_call()

    def on_complete(self):
        return self.ret


class DotNETCSCBuild(Signature):
    name = "dotnet_csc_build"
    description = "Uses csc.exe C# compiler to build and execute code"
    severity = 3
    confidence = 20
    categories = ["command"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    references = [
        "https://docs.microsoft.com/en-us/dotnet/csharp/language-reference/compiler-options/command-line-building-with-csc-exe"
    ]
    ttps = ["T1500"]  # MITRE v6
    ttps += ["T1027"]  # MITRE v6,7,8
    ttps += ["T1027.004"]  # MITRE v7,8

    def run(self):
        ret = False
        for cmdline in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            lower = cmdline.lower()
            if "csc " in lower or "csc.exe" in lower:
                ret = True
                self.data.append({"command": cmdline})

        return ret


class SuspiciousMpCmdRunUse(Signature):
    name = "suspicious_mpcmdrun_use"
    description = "Suspicious use of MpCmdRun was detected"
    severity = 3
    categories = ["command"]
    authors = ["ditekshen"]
    minimum = "1.3"
    evented = True
    ttps = ["T1105"]  # MITRE v6,7,8
    mbcs = ["E1105"]

    def run(self):
        indicators = [
            r".*MpCmdRun(\.exe)?.*-url.*",
        ]

        for indicator in indicators:
            match = self.check_executed_command(pattern=indicator, regex=True)
            if match:
                self.data.append({"command": match})
                return True

        return False


class MultipleExplorerInstances(Signature):
    name = "multiple_explorer_instances"
    description = "Spawns another instance of explorer"
    severity = 2
    categories = ["command", "evasion"]
    authors = ["bartblaze"]
    minimum = "1.3"
    evented = True
    references = ["https://twitter.com/CyberRaiju/status/1273597319322058752"]

    def run(self):
        for cmdline in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            if "explorer" in programs(cmdline) and re.search(r"[\s,]/root\b", cmdline, re.I):
                self.data.append({"command": cmdline})
                return True

        return False


class UsesWindowsUtilitiesAppCmd(Signature):
    name = "uses_windows_utilities_appcmd"
    description = "Uses the IIS Command Line Tool, likely for installing a service or loading a file"
    severity = 3
    categories = ["evasion"]
    authors = ["bartblaze"]
    minimum = "1.3"
    evented = True
    ttps = ["T1202"]  # MITRE v6,7,8
    references = ["https://docs.microsoft.com/en-us/iis/get-started/getting-started-with-iis/getting-started-with-appcmdexe"]

    def run(self):
        ret = False
        for cmdline in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            # (a site or a pool is what any installer for this server adds)
            if "appcmd" in programs(cmdline) and any(word in cmdline.lower() for word in (" module", "/text:", "password")):
                ret = True
                self.data.append({"command": cmdline})

        return ret


class UsesWindowsUtilitiesCipher(Signature):
    name = "uses_windows_utilities_cipher"
    description = "Uses cipher.exe to wipe the free space, as seen in some ransomware"
    severity = 3
    categories = ["command", "ransomware"]
    authors = ["bartblaze"]
    minimum = "1.3"
    evented = True
    ttps = ["T1485"]  # MITRE v6,7,8
    mbcs = ["OB0008", "E1485"]

    def run(self):
        ret = False
        for cmdline in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            # (/w wipes; without it, it lists or encrypts files as their owner asks)
            if "cipher" in programs(cmdline) and "/w" in cmdline.lower():
                ret = True
                self.data.append({"command": cmdline})

        return ret


class UsesWindowsUtilitiesClickOnce(Signature):
    name = "uses_windows_utilities_clickonce"
    description = "Uses ClickOnce Deployment Manifests for download or installation"
    severity = 1
    categories = ["command", "evasion"]
    authors = ["bartblaze"]
    minimum = "1.3"
    evented = True
    ttps = ["T1218"]  # MITRE v6,7,8
    references = ["http://blog.redxorblue.com/2020/07/one-click-to-compromise-fun-with.html"]

    def run(self):
        utilities = [
            "dfsvc ",
            "dfsvc.exe",
            "dfshim.dll",
        ]

        ret = False
        for cmdline in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            lower = cmdline.lower()
            for utility in utilities:
                if utility in lower:
                    ret = True
                    self.data.append({"command": cmdline})

        return ret


class UsesWindowsUtilitiesCSVDELDFIDE(Signature):
    name = "uses_windows_utilities_csvde_ldifde"
    description = "Attempts to Import or Export Active Directory data to a file"
    severity = 3
    categories = ["discovery"]
    authors = ["bartblaze"]
    minimum = "1.3"
    evented = True
    ttps = ["T1087"]  # MITRE v6,7,8
    references = ["https://ss64.com/nt/csvde.html"]

    def run(self):
        ret = False
        for cmdline in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            if programs(cmdline) & {"csvde", "ldifde"}:
                ret = True
                self.data.append({"command": cmdline})

        return ret


class UsesWindowsUtilitiesCurl(Signature):
    name = "uses_windows_utilities_curl"
    description = "Uses the cURL utility, most likely to download a file"
    severity = 1
    categories = ["network"]
    authors = ["@CybercentreCanada"]
    minimum = "1.3"
    evented = True
    ttps = ["T1202"]  # MITRE v6,7,8
    mbcs = ["OB0009", "E1203.m06"]

    def run(self):
        ret = False
        for cmdline in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            if "curl" in programs(cmdline):
                ret = True
                self.data.append({"command": cmdline})

        return ret


class UsesWindowsUtilitiesDSQuery(Signature):
    name = "uses_windows_utilities_dsquery"
    description = "Searches for an Active Directory object"
    severity = 3
    categories = ["discovery"]
    authors = ["bartblaze"]
    minimum = "1.3"
    evented = True
    ttps = ["S0105"]  # MITRE
    ttps += ["T1069", "T1087", "T1482"]  # MITRE v6,7,8
    references = ["https://ss64.com/nt/dsquery.html"]

    def run(self):
        ret = False
        for cmdline in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            if "dsquery" in programs(cmdline):
                ret = True
                self.data.append({"command": cmdline})

        return ret


class UsesWindowsUtilitiesEsentutl(Signature):
    name = "uses_windows_utilities_esentutl"
    description = "Uses esentutl for copying files"
    severity = 2
    categories = ["evasion"]
    authors = ["bartblaze"]
    minimum = "1.3"
    evented = True

    def run(self):
        ret = False
        for cmdline in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            if "esentutl" in programs(cmdline):
                ret = True
                self.data.append({"command": cmdline})

        return ret


class UsesWindowsUtilitiesFinger(Signature):
    name = "uses_windows_utilities_finger"
    description = "Uses the TCPIP Finger Command for downloading files or connecting to a remote server"
    severity = 3
    categories = ["evasion"]
    authors = ["bartblaze"]
    minimum = "1.3"
    evented = True
    ttps = ["T1202"]  # MITRE v6,7,8

    def run(self):
        ret = False
        for cmdline in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            if "finger" in programs(cmdline):
                ret = True
                self.data.append({"command": cmdline})

        return ret


class UsesWindowsUtilitiesMode(Signature):
    name = "uses_windows_utilities_mode"
    description = "Uses MODE to configure a system device or change the code page"
    severity = 1
    categories = ["command"]
    authors = ["bartblaze"]
    minimum = "1.3"
    evented = True
    references = ["https://www.robvanderwoude.com/mode.php"]

    def run(self):
        utilities = [
            "mode con ",
            "mode lpt ",
            "mode com ",
        ]

        ret = False
        for cmdline in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            lower = cmdline.lower()
            for utility in utilities:
                if utility in lower:
                    ret = True
                    self.data.append({"command": cmdline})

        return ret


class UsesWindowsUtilitiesNltest(Signature):
    name = "uses_windows_utilities_nltest"
    description = "Uses nltest to query the Domain Controller"
    severity = 3
    categories = ["discovery"]
    authors = ["bartblaze"]
    minimum = "1.3"
    evented = True
    ttps = ["S0359"]  # MITRE
    ttps += ["T1016", "T1082", "T1482"]  # MITRE v6,7,8
    mbcs = ["E1082"]
    references = ["https://ss64.com/nt/nltest.html"]

    def run(self):
        ret = False
        for cmdline in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            if "nltest" in programs(cmdline):
                ret = True
                self.data.append({"command": cmdline})

        return ret


class UsesWindowsUtilitiesNTDSutil(Signature):
    name = "uses_windows_utilities_ntdsutil"
    description = "Uses ntdsutil to potentially dump ntds.dit, dump the Active Directory or other actions"
    severity = 3
    categories = ["discovery"]
    authors = ["bartblaze"]
    minimum = "1.3"
    evented = True
    ttps = ["T1003"]  # MITRE v6,7,8
    references = ["https://ss64.com/nt/ntdsutil.html"]

    def run(self):
        ret = False
        for cmdline in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            if "ntdsutil" in programs(cmdline):
                ret = True
                self.data.append({"command": cmdline})

        return ret


class UsesWindowsUtilitiesXcopy(Signature):
    name = "uses_windows_utilities_xcopy"
    description = "Uses XCOPY for copying files"
    severity = 1  # as any batch file
    categories = ["evasion"]
    authors = ["bartblaze"]
    minimum = "1.3"
    evented = True

    def run(self):
        ret = False
        for cmdline in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            if "xcopy" in programs(cmdline):
                ret = True
                self.data.append({"command": cmdline})

        return ret


class UsesPowerShellCopyItem(Signature):
    name = "uses_powershell_copyitem"
    description = "Uses PowerShell for copying files"
    severity = 2
    categories = ["evasion"]
    authors = ["ditekshen"]
    minimum = "1.3"
    evented = True

    def run(self):
        indicators = [".*powershell.*copy-item.*"]

        for indicator in indicators:
            match = self.check_executed_command(pattern=indicator, regex=True)
            if match:
                self.data.append({"command": match})
                return True

        return False


class UsesMicrosoftHTMLHelpExecutable(Signature):
    name = "uses_Microsoft_HTML_Help_Executable"
    description = "Uses Microsoft HTML Help Executable for executing PE files"
    severity = 3
    categories = ["evasion", "execution"]
    authors = ["@para0x0dise"]
    minimum = "0.5"
    evented = True
    ttps = ["T1566", "T1218.001"]
    references = [
        "https://www.ptsecurity.com/ww-en/analytics/pt-esc-threat-intelligence/higaisa-or-winnti-apt-41-backdoors-old-and-new/",
        "https://oddvar.moe/2017/08/13/bypassing-device-guard-umci-using-chm-cve-2017-8625/",
    ]

    filter_apinames = set(["NtCreateFile", "CreateProcessInternalW"])

    def on_call(self, call, process):
        if process["process_name"].lower() == "hh.exe":
            if call["api"] == "NtCreateFile":
                fileName = self.get_argument(call, "FileName")
                if ".exe" in fileName:
                    return True
            if call["api"] == "CreateProcessInternalW":
                cmdline = self.get_argument(call, "CommandLine")
                lower = cmdline.lower()
                if ".exe" in lower:
                    return True


class PotentialWebShellViaScreenConnectServer(Signature):
    name = "potential_WebShell_Via_ScreenConnectServer"
    description = "Uses ScreenConnect for executing scripts"
    severity = 3
    categories = ["evasion", "execution"]
    authors = ["@para0x0dise"]
    minimum = "0.5"
    evented = True
    ttps = ["T1566", "T1218.001"]
    references = [
        "https://github.com/elastic/protections-artifacts/blob/main/behavior/rules/windows/initial_access_potential_webshell_via_screenconnect_server.toml"
    ]

    filter_apinames = set(["CreateProcessInternalW"])

    def on_call(self, call, process):
        pname = process["process_name"].lower()
        if pname == "screenconnect.service.exe" and call["api"] == "CreateProcessInternalW":
            cmdline = self.get_argument(call, "CommandLine")
            lower = cmdline.lower()
            if any(process in lower for process in ("cmd.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe", "csc.exe")):
                return True


class PotentialLateralMovementViaSMBEXEC(Signature):
    name = "Potential_Lateral_Movement_Via_SMBEXEC"
    description = "Attempts to execute a service via Windows Command Shell which may indicate lateral movement attempt"
    severity = 3
    categories = ["evasion", "execution"]
    authors = ["@para0x0dise"]
    minimum = "0.5"
    evented = True
    ttps = ["T1059"]
    references = [
        "https://github.com/elastic/protections-artifacts/blob/main/behavior/rules/windows\lateral_movement_potential_lateral_movement_via_smbexec.toml"
    ]

    filter_apinames = set(["CreateProcessInternalW"])

    def on_call(self, call, process):
        if process["process_name"].lower() == "services.exe" and call["api"] == "CreateProcessInternalW":
            cmdline = self.get_argument(call, "CommandLine")
            lower = cmdline.lower()
            if any(process in lower for process in ["cmd.exe"]) and any(arg in lower for arg in ("/q", "echo", ".bat", "del")):
                return True


class MavInjectLolbin(Signature):
    name = "mavinject_lolbin"
    description = "Uses mavinject to inject code"
    severity = 3
    categories = ["injection", "anti-av", "lolbin"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    ttps = ["T1218.013"]

    def run(self):
        ret = False
        for cmdline in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            lower = cmdline.lower()
            if "mavinject" in lower and ("injectrunning" in lower or "hmodule" in lower):
                ret = True
                self.data.append({"command": cmdline})

        return ret


class UsesWindowsUtilitiesSetx(Signature):
    name = "uses_windows_utilities_setx"
    description = "Uses setx to set an environment variable, likely to read or load data from"
    severity = 2
    categories = ["evasion"]
    authors = ["bartblaze"]
    minimum = "1.3"
    evented = True

    def run(self):
        ret = False
        for cmdline in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            if "setx" in programs(cmdline):
                ret = True
                self.data.append({"command": cmdline})

        return ret
