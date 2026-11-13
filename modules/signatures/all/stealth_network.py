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
        if self.pid:
            self.mark_call()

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

    def on_complete(self):
        initialproc = self.get_initial_process()
        if "network" in self.results and initialproc and not self.foundnetwork:
            monitored = self.monitored()
            found = []
            for key, field in (("hosts", "ip"), ("domains", "domain")):
                for host in self.results["network"].get(key, []):
                    if str(host[field]).lower() not in monitored:
                        found.append({field: host[field]})
            if found:
                self.data.extend(found[:self.MAX_LISTED])
                if len(found) > self.MAX_LISTED:
                    self.data.append({"hosts_and_domains": len(found), "listed": self.MAX_LISTED})
                return True
        return False
