import re

from lib.cuckoo.common.abstracts import Signature

from data.cryptopools import pool_domains

# The list has names, and patterns with a *
POOLS = frozenset(pool.lower().rstrip("/") for pool in pool_domains if "*" not in pool)
PATTERNS = [re.compile(pool, re.I) for pool in pool_domains if "*" in pool]
NAMES = re.compile(r"[\w-]{1,63}(?:\.[\w-]{1,63})+")


def is_pool(name):
    """Whether a host is one of the list or below it. The name is the sample's text, so it is looked up and no pattern."""
    labels = name.lower().rstrip(".").split(".")
    return any(".".join(labels[i:]) in POOLS for i in range(len(labels) - 1)) or any(p.fullmatch(name) for p in PATTERNS)


class MINERS(Signature):
    name = "cryptopool_domains"
    description = "Connects to crypto currency mining pool"
    severity = 1
    categories = ["cryptomining"]
    authors = ["doomedraven", "bartblaze"]
    minimum = "1.2"
    ttps = ["T1496"]  # MITRE v6,7,8
    mbcs = ["OB0008", "B0018"]
    evented = True
    enabled = True

    filter_apinames = set(["GetAddrInfoW", "getaddrinfo"])

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.pools = set()

    def on_call(self, call, process):
        name = self.get_argument(call, "NodeName")
        if name and is_pool(name):
            self.pools.add(name.lower())
            self.mark_call()

    def on_complete(self):
        self.pools.update(d["domain"].lower() for d in self.results.get("network", {}).get("domains", []) if is_pool(d["domain"]))
        for command in self.results.get("behavior", {}).get("summary", {}).get("executed_commands", []):
            self.pools.update(name.lower() for name in NAMES.findall(command) if is_pool(name))
        if self.pools:
            self.data.extend({"domain": name} for name in sorted(self.pools))
            self.malfamily = "crypto miner"
            self.results["malfamily"] = "crypto miner"
            self.results["malfamily_tag"] = "Behavior"

            return True
        return False
