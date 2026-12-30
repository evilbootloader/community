# Copyright (C) 2015 Optiv, Inc. (brad.spengler@optiv.com)
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

from lib.cuckoo.common.abstracts import Signature


class StealthNetwork(Signature):
    name = "stealth_network"
    description = "Network activity detected but not expressed in monitor API logs"
    severity = 1
    categories = ["stealth"]
    authors = ["Optiv"]
    minimum = "1.2"
    evented = True

    filter_categories = set(["network"])

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.foundnetwork = False

    def on_call(self, call, process):
        self.foundnetwork = True

    # sandbox_project: hosts and domains listed, the rest counted.
    MAX_LISTED = 20

    def monitored(self):
        """sandbox_project (DRAKVUF): the hosts and names the monitor saw
        the sample's processes use from the kernel's side, on a Linux
        guest. A static or direct-syscall Linux program makes no library
        call for libmon to log, and unixsocketmon records its sockets all
        the same (behavior.network_map): that is the monitor's log of it.
        On Windows the API log stays the only one that counts -- traffic
        socketmon alone saw is what this signature is for."""
        machine = (self.results.get("info") or {}).get("machine") or {}
        if machine.get("platform") != "linux":
            return set()
        netmap = (self.results.get("behavior") or {}).get("network_map") or {}
        seen = set()
        for entry in netmap.get("endpoint_map") or ():
            seen.add(str(entry.get("ip") or "").lower())
        for key, field in (("http_host_map", "host"), ("dns_intents", "domain")):
            for entry in netmap.get(key) or ():
                seen.add(str(entry.get(field) or "").lower().rsplit(":", 1)[0])
        seen.discard("")
        return seen

    def unlogged(self):
        """sandbox_project (DRAKVUF): the hosts that socketmon saw a process
        of the sample connect to and no logged call names, where other calls
        are logged: one harmless lookup does not speak for the rest. An
        address counts as named by its name too, for ConnectEx, which most
        libraries connect with, is not hooked."""
        machine = (self.results.get("info") or {}).get("machine") or {}
        netmap = (self.results.get("behavior") or {}).get("network_map") or {}
        if machine.get("platform") == "linux":
            return []
        names, logged = set(), set()
        for entry in netmap.get("dns_intents") or ():
            for intent in entry.get("intents") or ():
                if "apimon" in intent.get("sources", ()):
                    names.add(str(entry.get("domain")).lower())
                    logged.update(intent.get("answers") or ())
        for entry in netmap.get("http_host_map") or ():
            if any(p.get("source") == "apimon" for p in entry.get("pinfo") or ()):
                names.add(str(entry.get("host")).lower().rsplit(":", 1)[0])
        for dns in self.results["network"].get("dns") or ():
            if str(dns.get("request")).lower() in names:
                logged.update(answer.get("data") for answer in dns.get("answers") or ())
        found = {}
        for entry in netmap.get("endpoint_map") or ():
            sources = {s for p in entry.get("pinfo") or () for s in p.get("sources") or ()}
            if "apimon" in sources:
                logged.add(entry.get("ip"))
            elif "socketmon" in sources:
                found[entry.get("ip")] = {"ip": entry.get("ip")}
        return [host for ip, host in found.items() if ip not in logged | names and not str(ip).startswith("127.") and ip != "::1"]

    def on_complete(self):
        initialproc = self.get_initial_process()
        if "network" in self.results and initialproc:
            found = self.unlogged() if self.foundnetwork else []
            monitored = self.monitored()
            for key, field in (("hosts", "ip"), ("domains", "domain")) if not self.foundnetwork else ():
                for host in self.results["network"].get(key, []):
                    if str(host[field]).lower() not in monitored:
                        found.append({field: host[field]})
            if found:
                self.data.extend(found[:self.MAX_LISTED])
                if len(found) > self.MAX_LISTED:
                    self.data.append({"hosts_and_domains": len(found), "listed": self.MAX_LISTED})
                return True
        return False
