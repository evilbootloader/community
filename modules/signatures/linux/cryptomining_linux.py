# Linux cryptomining: the pool protocol in what the process sent, pool
# domains it looked up, miner command lines, the system tuning miners do,
# and the competitors they remove.

import re

from modules.signatures.drakvuf_utils import (
    CommandSignature, KernelSignature, PathSignature, any_match, compile_all, contacted_names, domain_in, endpoint,
    exec_info, label, name, payload, plugin,
)

try:
    from data.cryptopools import pool_domains as _POOLS
except Exception:  # noqa: BLE001 - the community tree's data/ may be absent
    _POOLS = []
POOL_DOMAINS = tuple(sorted({d.lower() for d in _POOLS} | {
    "moneroocean.stream", "supportxmr.com", "xmrpool.eu", "nanopool.org", "minexmr.com", "hashvault.pro",
    "c3pool.com", "herominers.com", "2miners.com", "f2pool.com", "unmineable.com", "kryptex.network",
    "zephyrprotocol.com", "monerohash.com", "xmrfast.com", "gulf.moneroocean.stream", "pool.hashvault.pro",
    "auto.c3pool.org", "rx.unmineable.com", "xmr.2miners.com", "pool.supportxmr.com"}))


class CryptoMiner(KernelSignature):
    name = "linux_cryptominer"
    description = "Mines cryptocurrency (stratum pool protocol, pool domains or miner command line)"
    severity = 3
    confidence = 90
    categories = ["cryptomining", "network"]
    ttps = ["T1496"]
    filter_apinames = {"connect", "sock_sendmsg", "do_execveat_common"}
    _STRATUM = re.compile(rb'"method"\s*:\s*"(?:mining\.(?:subscribe|authorize|submit|extranonce\.subscribe)|login|submit|keepalived)"'
                          rb'|"agent"\s*:\s*"(?:XMRig|xmr-stak|cpuminer|SRBMiner|lolMiner|T-Rex|NBMiner|TeamRedMiner)', re.I)
    _COMMANDS = compile_all((r"stratum\+(?:tcp|ssl|tls)://", r"--donate-level\b", r"--(?:cpu-max-threads-hint|cpu-priority|randomx-1gb-pages)\b",
                             r"(?:^|[/\s])(?:xmrig|xmr-stak|minerd|cpuminer|ccminer|SRBMiner|nbminer|lolminer|t-rex|ethminer|"
                             r"phoenixminer|nanominer|bminer|gminer|teamredminer)\b",
                             r"\s-[ao]\s+\S+:\d{4,5}\s.*\s-u\s+[0-9A-Za-z]{90,}",
                             r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b"), re.I)

    def on_call(self, call, process):
        info = exec_info(call)
        if info is not None:
            if any_match(self._COMMANDS, info["cmdline"]):
                self.hit({"command": info["cmdline"], "process": label(process)})
            return None
        if plugin(call) == "unixsocketmon" and name(call) == "sock_sendmsg":
            data = payload(call)
            if self._STRATUM.search(data):
                ep = endpoint(call)
                self.hit({"stratum": data[:120].decode("latin-1", "replace"),
                          "pool": "{}:{}".format(ep[1], ep[2]) if ep else None, "process": label(process)})
        for host, how in contacted_names(call):
            if domain_in(host, POOL_DOMAINS):
                self.hit({"pool_domain": host, "via": how, "process": label(process)})
        return None


class MiningSystemTuning(PathSignature):
    """What XMRig's RandomX setup does to the host: huge pages reserved,
    the msr module loaded and its MSRs written (prefetcher tweaks), the
    NMI watchdog turned off."""

    name = "linux_mining_system_tuning"
    description = "Tunes the system for mining (huge pages, MSR writes, msr module)"
    severity = 2
    categories = ["cryptomining"]
    ttps = ["T1496"]
    kinds = ("write",)
    paths = (r"^/proc/sys/vm/nr_hugepages$", r"^/sys/kernel/mm/hugepages/hugepages-\d+kB/nr_hugepages$",
             r"^/sys/devices/system/node/node\d+/hugepages/", r"^/dev/cpu/\d+/msr$", r"^/sys/module/msr/parameters/allow_writes$",
             r"^/proc/sys/kernel/nmi_watchdog$")
    commands = (r"(?:modprobe|insmod)\s+msr\b", r"sysctl\s+(?:-w\s+)?vm\.nr_hugepages\s*=", r"wrmsr\s+",
                r"(?:echo\s+\d+\s*>\s*)?/proc/sys/vm/nr_hugepages")


class KillsCompetingMiners(CommandSignature):
    """Commands that name other mining malware to kill or delete: Kinsing's
    kdevtmpfsi, kworkerds, sysupdate, the watchbog, ddgs and their kin.
    Every major Linux mining family does this first."""

    name = "linux_kills_competing_miners"
    description = "Kills or deletes other cryptominers and mining malware"
    severity = 3
    confidence = 90
    categories = ["cryptomining"]
    ttps = ["T1489", "T1496", "T1562", "T1562.001"]
    _MINERS = (r"(?:kdevtmpfsi|kinsing|kworkerds|sysupdate|networkservice|sysguard|"
               r"watchbog|ddgs|qW3xT|t00ls|xmrig|xmr-stak|minerd|cpuminer|kthreaddi|kthreaddk|solr\.sh|dbused|"
               r"\.systemd-service\.sh|pastebin|zigw|bashirc|AliHids|crypto-pool|minexmr|stratum)")
    commands = (r"(?:pkill|killall|kill|rm)\s+.*" + _MINERS, r"ps\s.*grep\s+.*" + _MINERS,
                r"netstat\s+.*\|\s*grep\s+.*(?::3333|:4444|:5555|:7777|:14444|:14433|:45700)",
                r"crontab\s+-r", r"chattr\s+-[ia].*(?:/etc/cron|/var/spool/cron|ld\.so\.preload)")
