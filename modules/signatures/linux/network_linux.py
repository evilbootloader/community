# Linux network behaviour, from the kernel's side of DRAKVUF's trace:
# unixsocketmon's endpoints and the bytes the process sent (`value`), and
# the syscall plugin's socket()/setsockopt(). The payload is the guest's
# own, so these work for a job run without network access, where there is
# no pcap to read: connection attempts and what would have been sent are
# still in the trace.

import math
import re

from modules.signatures.drakvuf_utils import (
    AF_INET, AF_INET6, AF_PACKET, CommandSignature, FdTable, IP_HDRINCL, IPPROTO_ICMP, IPPROTO_ICMPV6,
    KernelSignature, PACKET_ADD_MEMBERSHIP, SIOCSIFFLAGS, SO_ATTACH_BPF, SO_ATTACH_FILTER, SOCK_PACKET, SOCK_RAW,
    SOL_IP, SOL_PACKET, SOL_SOCKET, any_match, arg, compile_all, contacted_names, dns_query_name, domain_in,
    downloads, endpoint, exec_info, ip_kind, label, name, ok, payload, plugin, to_int, u32,
)

_SEND = ("sock_sendmsg",)
_NET_APIS = frozenset(("connect", "sock_sendmsg", "bind", "listen", "accept", "sock_recvmsg"))


def _is_connect(call):
    return plugin(call) == "unixsocketmon" and name(call) == "connect"


def _is_send(call):
    return plugin(call) == "unixsocketmon" and name(call) in _SEND


class HardcodedDnsResolver(KernelSignature):
    """DNS sent straight to a server instead of through the system's
    resolver (systemd-resolved at 127.0.0.53 on the Ubuntu guests): the
    resolver is hardcoded in the program, as IoT bots and many RATs do,
    which also keeps the lookups out of the host's resolver logs."""

    name = "linux_hardcoded_dns_resolver"
    description = "Sends DNS queries directly to a hardcoded server, bypassing the system resolver"
    severity = 2
    categories = ["network"]
    ttps = ["T1071", "T1071.004"]
    filter_apinames = _NET_APIS
    PUBLIC_RESOLVERS = frozenset(("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112",
                                  "208.67.222.222", "208.67.220.220", "64.6.64.6", "64.6.65.6", "77.88.8.8", "77.88.8.1",
                                  "114.114.114.114", "223.5.5.5", "223.6.6.6", "180.76.76.76", "119.29.29.29",
                                  "94.140.14.14", "185.228.168.9", "76.76.2.0", "4.2.2.1", "4.2.2.2", "4.2.2.3",
                                  "4.2.2.4", "8.26.56.26", "156.154.70.1", "199.85.126.10", "84.200.69.80"))

    def on_call(self, call, process):
        ep = endpoint(call)
        if not ep or ep[2] != 53 or ep[0] not in ("UDP", "TCP"):
            return None
        if ip_kind(ep[1]) in ("public", "private"):
            entry = {"server": ep[1], "process": label(process)}
            if ep[1] in self.PUBLIC_RESOLVERS:
                entry["public_resolver"] = True
            query = dns_query_name(payload(call), tcp=ep[0] == "TCP") if _is_send(call) else None
            if query:
                entry["query"] = query[0]
            self.hit(entry)
        return None


class AlternativeDnsRoot(KernelSignature):
    """A name under a top-level domain the ICANN root does not have:
    OpenNIC's (.dyn, .geek, .libre...), Namecoin's .bit, Emercoin's .coin,
    .emc, .lib and .bazar. Only resolvers of those roots answer for them,
    so the program carries its own, and no registrar can take the name
    away: command-and-control addresses of Mirai's descendants, Necurs,
    Dimnie and others."""

    name = "linux_alternative_dns_root"
    description = "Resolves a name under an alternative DNS root (OpenNIC, Namecoin, Emercoin): takedown-resistant command and control"
    severity = 3
    categories = ["network", "command"]
    ttps = ["T1568", "T1071", "T1071.004"]
    filter_apinames = {"sock_sendmsg"}
    ROOTS = {"OpenNIC": ("bbs", "chan", "cyb", "dyn", "epic", "geek", "gopher", "indy", "libre", "neo", "null", "o",
                         "oss", "oz", "parody", "pirate"),
             "Namecoin": ("bit",), "Emercoin": ("coin", "emc", "lib", "bazar")}
    _TLD = {tld: root for root, tlds in ROOTS.items() for tld in tlds}

    def on_call(self, call, process):
        ep = endpoint(call)
        if not ep or ep[2] != 53 or not _is_send(call):
            return None
        query = dns_query_name(payload(call), tcp=ep[0] == "TCP")
        if not query or "." not in query[0]:
            return None
        root = self._TLD.get(query[0].rsplit(".", 1)[-1])
        if root:
            self.hit({"query": query[0], "root": root, "process": label(process)})
        return None


class DnsResolverRotation(KernelSignature):
    """One name asked of several public DNS servers directly, over and
    over: a list of resolvers built into the program and walked until one
    answers, as a bot does for its command-and-control name."""

    name = "linux_dns_resolver_rotation"
    description = "Asks several DNS servers of its own for the same name, repeatedly"
    severity = 2
    categories = ["network", "command"]
    ttps = ["T1568", "T1008", "T1071", "T1071.004"]
    filter_apinames = {"sock_sendmsg"}
    RESOLVERS = 3
    QUERIES = 10

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.names = {}

    def on_call(self, call, process):
        ep = endpoint(call)
        # A private address is the network's own resolver, the loopback
        # ones the system's.
        if not ep or ep[2] != 53 or not _is_send(call) or ip_kind(ep[1]) != "public":
            return None
        query = dns_query_name(payload(call), tcp=ep[0] == "TCP")
        if query:
            seen = self.names.setdefault(query[0], {"resolvers": set(), "queries": 0, "processes": set()})
            seen["resolvers"].add(ep[1])
            seen["queries"] += 1 + (to_int(call.get("repeated")) or 0)
            seen["processes"].add(label(process))
        return None

    def on_complete(self):
        for query, seen in sorted(self.names.items(), key=lambda kv: -kv[1]["queries"]):
            if len(seen["resolvers"]) >= self.RESOLVERS and seen["queries"] >= self.QUERIES:
                self.data.append({"query": query, "resolvers": len(seen["resolvers"]), "queries": seen["queries"],
                                  "examples": sorted(seen["resolvers"])[:10], "process": ", ".join(sorted(seen["processes"])[:5])})
        return bool(self.data)


class DnsOverHttps(KernelSignature):
    name = "linux_dns_over_https"
    description = "Resolves names over HTTPS (DoH), hiding its lookups from DNS monitoring"
    severity = 2
    categories = ["network", "stealth"]
    ttps = ["T1071", "T1071.004", "T1572"]
    filter_apinames = _NET_APIS
    DOH_IPS = frozenset(("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "94.140.14.14",
                         "208.67.222.222", "45.90.28.0", "223.5.5.5", "1.12.12.12", "120.53.53.53"))
    DOH_NAMES = ("dns.google", "cloudflare-dns.com", "dns.quad9.net", "doh.opendns.com", "dns.nextdns.io", "doh.pub",
                 "dns.alidns.com", "dns.adguard-dns.com", "doh.cleanbrowsing.org", "dns.sb", "doh.dns.sb",
                 "mozilla.cloudflare-dns.com", "doh.mullvad.net", "dns.controld.com", "freedns.controld.com")

    def on_call(self, call, process):
        ep = endpoint(call)
        if not ep:
            return None
        if ep[0] == "TCP" and ep[2] in (443, 853) and ep[1] in self.DOH_IPS:
            self.hit({"server": "{}:{}".format(ep[1], ep[2]), "process": label(process)})
        for host, how in contacted_names(call):
            if domain_in(host, self.DOH_NAMES):
                self.hit({"server": host, "via": how, "process": label(process)})
        return None


class DnsTunneling(KernelSignature):
    """Many distinct long or random-looking names under one domain, or
    TXT/NULL records asked again and again: data carried in DNS."""

    name = "linux_dns_tunneling"
    description = "Sends DNS queries shaped like a DNS tunnel (many long, random subdomains of one domain)"
    severity = 3
    categories = ["network", "command"]
    ttps = ["T1071", "T1071.004", "T1572", "T1048"]
    filter_apinames = {"sock_sendmsg"}

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.subdomains = {}
        self.txt = {}

    @staticmethod
    def _entropy(text):
        counts = {c: text.count(c) for c in set(text)}
        return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values()) if text else 0.0

    def on_call(self, call, process):
        ep = endpoint(call)
        if not ep or ep[2] != 53:
            return None
        query = dns_query_name(payload(call), tcp=ep[0] == "TCP")
        if not query:
            return None
        qname, qtype = query
        labels = qname.split(".")
        if len(labels) < 3:
            return None
        parent = ".".join(labels[-2:])
        sub = ".".join(labels[:-2])
        if len(sub) >= 25 or (len(sub) >= 12 and self._entropy(sub) >= 3.8):
            self.subdomains.setdefault(parent, set()).add(sub)
        if qtype in (16, 10, 65399):
            self.txt[parent] = self.txt.get(parent, 0) + 1 + (to_int(call.get("repeated")) or 0)
        return None

    def on_complete(self):
        for parent, subs in self.subdomains.items():
            if len(subs) >= 15:
                self.data.append({"domain": parent, "distinct_subdomains": len(subs), "examples": sorted(subs)[:5]})
        for parent, count in self.txt.items():
            if count >= 20:
                self.data.append({"domain": parent, "txt_or_null_queries": count})
        return bool(self.data)


class NetworkScanning(KernelSignature):
    """Connection attempts to many hosts, or to one port across many hosts:
    a scanner or a worm looking for its next victim. Counted on
    unixsocketmon's connects, which a job without network access still has."""

    name = "linux_network_scanning"
    description = "Attempts connections to many distinct hosts (network scanning)"
    severity = 2
    categories = ["network", "bot"]
    ttps = ["T1046", "T1595"]
    filter_apinames = {"connect", "sock_sendmsg"}
    HOSTS = 20
    SAME_PORT = 10

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.hosts = set()
        self.by_port = {}

    def on_call(self, call, process):
        ep = endpoint(call)
        if not ep or not _is_connect(call) or ip_kind(ep[1]) not in ("public", "private"):
            return None
        if ep[2] == 53:
            return None
        self.hosts.add(ep[1])
        self.by_port.setdefault(ep[2], set()).add(ep[1])
        return None

    def on_complete(self):
        ports = {port: len(hosts) for port, hosts in self.by_port.items() if len(hosts) >= self.SAME_PORT}
        if len(self.hosts) >= self.HOSTS or ports:
            self.data.append({"distinct_hosts": len(self.hosts), "ports_swept": ports,
                              "examples": sorted(self.hosts)[:10]})
            return True
        return False


class RemoteLoginBruteforce(KernelSignature):
    """Connections to SSH and Telnet on many hosts -- including the
    alternative ports 2222 and 2323 that IoT devices and honeypots expose
    -- the way Mirai, Gafgyt, Outlaw and FritzFrog spread."""

    name = "linux_remote_login_bruteforce"
    description = "Connects to SSH or Telnet on many hosts (credential brute-forcing, worm propagation)"
    severity = 3
    categories = ["network", "bot"]
    ttps = ["T1110", "T1110.001", "T1021", "T1021.004"]
    filter_apinames = {"connect", "sock_sendmsg"}
    PORTS = frozenset((22, 23, 2222, 2323))
    HOSTS = 5

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.hosts = {}

    def on_call(self, call, process):
        ep = endpoint(call)
        if ep and _is_connect(call) and ep[2] in self.PORTS and ip_kind(ep[1]) in ("public", "private"):
            self.hosts.setdefault(ep[2], set()).add(ep[1])
        return None

    def on_complete(self):
        total = set().union(*self.hosts.values()) if self.hosts else set()
        if len(total) < self.HOSTS:
            return False
        self.data.append({"hosts": len(total), "by_port": {p: len(h) for p, h in sorted(self.hosts.items())},
                          "examples": sorted(total)[:10]})
        return True


class ExploitPropagation(KernelSignature):
    """Requests the process sent that carry known exploit payloads of IoT
    and server software (router CGI injections, Log4Shell, Redis and
    Docker API abuse, PHPUnit, ThinkPHP...): a worm's propagation, read
    from the bytes it sent rather than a capture."""

    name = "linux_exploit_propagation"
    description = "Sends known exploit payloads for routers, IoT devices or servers (worm propagation)"
    severity = 3
    confidence = 80
    categories = ["network", "bot", "exploit"]
    ttps = ["T1190", "T1210"]
    filter_apinames = {"sock_sendmsg"}
    MARKERS = [(re.compile(p, re.I), what) for p, what in (
        (rb"GponForm/diag_Form", "GPON router RCE (CVE-2018-10561/2)"),
        (rb"/setup\.cgi\?next_file=netgear\.cfg", "Netgear setup.cgi RCE"),
        (rb"/HNAP1/", "D-Link HNAP"), (rb"NewStatusURL", "Huawei HG532 (CVE-2017-17215)"),
        (rb"/ctrlt/DeviceUpgrade_1", "Huawei HG532 (CVE-2017-17215)"),
        (rb"/picsdesc\.xml.*NewInternalClient|NewInternalClient.*\$\(", "Realtek SDK miniigd (CVE-2014-8361)"),
        (rb"/tmUnblock\.cgi|/hndUnblock\.cgi", "Linksys E-series"), (rb"/shell\?cd\+/tmp|/shell\?(?:wget|curl)", "MVPower DVR shell"),
        (rb"/language/Swedish\$\{IFS\}", "Vacron NVR"), (rb"/boaform/admin/formLogin", "Boa/Realtek router"),
        (rb"/cgi-bin/ViewLog\.asp", "Zyxel/TP-Link ViewLog"), (rb"/cgi-bin/luci/;stok=", "OpenWrt LuCI"),
        (rb"/apply\.cgi.*ping_ip=", "router ping injection"), (rb"\$\{jndi:(?:ldap|rmi|dns)", "Log4Shell (CVE-2021-44228)"),
        (rb"/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin\.php", "PHPUnit RCE (CVE-2017-9841)"),
        (rb"index\.php\?s=/?index/\\?think\\app/invokefunction", "ThinkPHP RCE"),
        (rb"/_ignition/execute-solution", "Laravel Ignition (CVE-2021-3129)"),
        (rb"/actuator/gateway/routes", "Spring Cloud Gateway (CVE-2022-22947)"),
        (rb"class\.module\.classLoader", "Spring4Shell (CVE-2022-22965)"),
        (rb"/ws/v1/cluster/apps/new-application", "Hadoop YARN RCE"),
        (rb"(?:POST|GET) /(?:v\d\.\d+/)?containers/create", "Docker API container creation"),
        (rb"CONFIG SET dir|SLAVEOF|MODULE LOAD|config set dbfilename", "Redis abuse"),
        (rb"/solr/admin/cores\?", "Apache Solr"), (rb"/manager/html/upload", "Tomcat manager deploy"),
        (rb"/wp-content/plugins/[^ ]+\.php\?.*(?:cmd|exec)=", "WordPress plugin RCE"),
        (rb"cd /tmp(?:;|%3B|\+|\$\{IFS\})+(?:wget|curl|tftp)", "download-and-run command injection"),
        (rb"(?:;|%3B|\||`|\$\()\s*(?:wget|curl)(?:\+|%20|\$\{IFS\}| )+http", "download-and-run command injection"),
        (rb"/bin/busybox(?:\+|%20| )+[A-Z]{4,}", "busybox shell probe"),
        (rb"/cgi-bin/(?:supervisor/CloudSetup\.cgi|mainfunction\.cgi|admin\.cgi\?Command)", "NVR/router CGI RCE"),
        (rb"/goform/(?:setUsbUnload|set_LimitClient_cfg|formSysCmd|setSysAdm)", "Tenda/router goform RCE"),
    )]

    def on_call(self, call, process):
        if not _is_send(call):
            return None
        data = payload(call)
        if len(data) < 8:
            return None
        ep = endpoint(call)
        for pattern, what in self.MARKERS:
            if pattern.search(data):
                self.hit({"exploit": what, "target": "{}:{}".format(ep[1], ep[2]) if ep else None,
                          "process": label(process)})
                break
        return None


class IrcCommandAndControl(KernelSignature):
    name = "linux_irc_command_and_control"
    description = "Speaks IRC (bot command and control)"
    severity = 3
    categories = ["network", "bot", "command"]
    ttps = ["T1071", "T1071.001"]
    filter_apinames = {"connect", "sock_sendmsg"}
    IRC_PORTS = frozenset(list(range(6660, 6670)) + [6697, 7000])
    _IRC = re.compile(rb"(?:^|\r?\n)(?:NICK \S+|USER \S+ \S+ \S+ :?|JOIN #\S*|PRIVMSG #?\S+ :|PONG :?)", re.I)

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.protocol = False

    def on_call(self, call, process):
        ep = endpoint(call)
        if not ep:
            return None
        if _is_send(call) and self._IRC.search(payload(call)):
            self.protocol = True
            self.hit({"irc": payload(call)[:80].decode("latin-1", "replace"), "server": "{}:{}".format(ep[1], ep[2]),
                      "process": label(process)})
        elif _is_connect(call) and ep[0] == "TCP" and ep[2] in self.IRC_PORTS and ip_kind(ep[1]) == "public":
            self.hit({"server": "{}:{}".format(ep[1], ep[2]), "process": label(process)})
        return None

    def on_complete(self):
        if not self.protocol:
            self.severity = 2
        return bool(self.hits())


class DhtPeerToPeer(KernelSignature):
    """BitTorrent DHT messages (bencoded ping/find_node/get_peers) or the
    DHT bootstrap nodes: a peer-to-peer botnet's control channel (Mozi,
    Hajime, the BitTorrent-based ones)."""

    name = "linux_dht_peer_to_peer"
    description = "Joins a BitTorrent DHT network (peer-to-peer botnet control)"
    severity = 3
    categories = ["network", "bot"]
    ttps = ["T1090", "T1571", "T1008"]
    filter_apinames = {"connect", "sock_sendmsg"}
    _DHT = re.compile(rb"d1:ad2:id20:|1:q4:ping|1:q9:find_node|1:q9:get_peers|1:q13:announce_peer|1:y1:q")
    BOOTSTRAP = ("router.bittorrent.com", "dht.transmissionbt.com", "router.utorrent.com", "bttracker.debian.org",
                 "dht.libtorrent.org", "router.bitcomet.com")

    def on_call(self, call, process):
        ep = endpoint(call)
        if not ep:
            return None
        if _is_send(call) and self._DHT.search(payload(call)[:200]):
            self.hit({"dht": ep[1], "port": ep[2], "process": label(process)})
        for host, how in contacted_names(call):
            if domain_in(host, self.BOOTSTRAP):
                self.hit({"bootstrap": host, "via": how, "process": label(process)})
        return None


class RawSocket(KernelSignature):
    """socket(AF_PACKET) or SOCK_RAW, and IP_HDRINCL: packets built by hand
    -- floods with spoofed sources (Mirai's attack.c), SYN scanning,
    magic-packet backdoors. Needs CAP_NET_RAW."""

    name = "linux_raw_socket"
    description = "Opens a raw or packet socket (crafted packets: floods, scans, packet-triggered backdoors)"
    severity = 2
    categories = ["network"]
    ttps = ["T1095", "T1498"]
    filter_apinames = {"socket", "setsockopt"}

    def on_call(self, call, process):
        if not ok(call):
            return None
        if name(call) == "socket":
            domain, kind = u32(arg(call, "domain")), (u32(arg(call, "type")) or 0) & 0xF
            proto = u32(arg(call, "protocol"))
            # AF_NETLINK's SOCK_RAW is how programs talk to the kernel (udev,
            # routes), not a raw network socket.
            if domain == AF_PACKET or (kind in (SOCK_RAW, SOCK_PACKET) and domain in (AF_INET, AF_INET6)):
                if proto in (IPPROTO_ICMP, IPPROTO_ICMPV6) and domain in (AF_INET, AF_INET6):
                    return None     # linux_icmp_socket
                self.hit({"socket": "domain={} type={} protocol={}".format(domain, kind, proto), "process": label(process)})
        elif u32(arg(call, "level")) == SOL_IP and u32(arg(call, "optname")) == IP_HDRINCL:
            self.severity = 3
            self.hit({"setsockopt": "IP_HDRINCL", "process": label(process)})
        return None


class IcmpSocket(KernelSignature):
    name = "linux_icmp_socket"
    description = "Opens an ICMP socket (ICMP tunnel or backdoor, or its own ping)"
    severity = 1
    categories = ["network"]
    ttps = ["T1095"]
    filter_apinames = {"socket", "do_execveat_common", "kernel_clone"}

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()

    def on_call(self, call, process):
        self.fds.feed(call, process.get("process_id"))
        program = self.running(call, process).name(process.get("process_id"))
        if name(call) == "socket" and ok(call) and u32(arg(call, "domain")) in (AF_INET, AF_INET6) and \
                u32(arg(call, "protocol")) in (IPPROTO_ICMP, IPPROTO_ICMPV6) and program not in ("ping", "ping6"):
            self.hit({"socket": "ICMP type={}".format((u32(arg(call, "type")) or 0) & 0xF), "process": label(process)})
        return None


class PacketSniffing(KernelSignature):
    """A packet socket put in promiscuous mode (PACKET_ADD_MEMBERSHIP), or
    an interface's flags set from a process that has one: capturing traffic
    not addressed to it."""

    name = "linux_packet_sniffing"
    description = "Captures network traffic (packet socket in promiscuous mode)"
    severity = 3
    categories = ["network", "infostealer"]
    ttps = ["T1040"]
    filter_apinames = {"socket", "setsockopt", "ioctl", "do_execveat_common"}
    _COMMANDS = compile_all((r"(?:^|[/\s])(?:tcpdump|tshark|dumpcap|ettercap|dsniff|arpspoof|bettercap)\b",
                             r"ip\s+link\s+set\s+\S+\s+promisc\s+on", r"ifconfig\s+\S+\s+promisc"))

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.packet = set()

    def on_call(self, call, process):
        pid = process.get("process_id")
        service = name(call)
        info = exec_info(call)
        if info is not None:
            if any_match(self._COMMANDS, info["cmdline"]):
                self.hit({"command": info["cmdline"], "process": label(process)})
        elif service == "socket" and ok(call) and u32(arg(call, "domain")) == AF_PACKET:
            self.packet.add(pid)
        elif service == "setsockopt" and u32(arg(call, "level")) == SOL_PACKET and u32(arg(call, "optname")) == PACKET_ADD_MEMBERSHIP:
            self.hit({"setsockopt": "PACKET_ADD_MEMBERSHIP", "process": label(process)})
        elif service == "ioctl" and pid in self.packet and u32(arg(call, "request")) == SIOCSIFFLAGS:
            self.hit({"ioctl": "SIOCSIFFLAGS on a host with a packet socket", "process": label(process)})
        return None


class SocketBpfFilter(KernelSignature):
    """A classic BPF filter attached to a socket (SO_ATTACH_FILTER) or an
    eBPF one (SO_ATTACH_BPF): BPFDoor and its kin listen on a raw socket
    for one magic packet, with no port open."""

    name = "linux_socket_bpf_filter"
    description = "Attaches a BPF filter to a socket (packet-triggered backdoor such as BPFDoor)"
    severity = 3
    categories = ["network", "stealth"]
    ttps = ["T1205", "T1205.002"]
    filter_apinames = {"setsockopt"}

    def on_call(self, call, process):
        if u32(arg(call, "level")) == SOL_SOCKET and u32(arg(call, "optname")) in (SO_ATTACH_FILTER, SO_ATTACH_BPF):
            self.hit({"setsockopt": "SO_ATTACH_FILTER" if u32(arg(call, "optname")) == SO_ATTACH_FILTER else "SO_ATTACH_BPF",
                      "process": label(process)})
        return None


class NetworkFlood(KernelSignature):
    """Hundreds of sends to one port of a host, or of datagrams to many of
    its ports: a denial-of-service attack. An ordinary program sends much to
    a server's port 443 (QUIC acknowledges what it gets with packets of its
    own) and to its resolver: thousands of those. TCP is not added up over
    the ports: an FTP client has a new one for each file."""

    name = "linux_network_flood"
    description = "Sends a flood of packets to one host (denial of service)"
    severity = 3
    categories = ["network", "bot"]
    ttps = ["T1498", "T1498.001"]
    filter_apinames = {"sock_sendmsg"}
    THRESHOLD = 500
    BUSY = {53: 10000, 443: 10000}

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.sends = {}

    def on_call(self, call, process):
        ep = endpoint(call)
        if ep and ip_kind(ep[1]) in ("public", "private"):
            key = (ep[1], ep[2], ep[0])
            self.sends[key] = self.sends.get(key, 0) + 1 + to_int(call.get("repeated") or 0)
        return None

    def on_complete(self):
        hosts = {}
        for (ip, port, proto), count in sorted(self.sends.items(), key=lambda kv: -kv[1]):
            if count >= self.BUSY.get(port, self.THRESHOLD):
                self.data.append({"target": "{}:{}".format(ip, port), "protocol": proto, "sends": count})
            elif port not in self.BUSY and proto != "TCP":
                ports, sends = hosts.get((ip, proto), (0, 0))
                hosts[ip, proto] = ports + 1, sends + count
        for (ip, proto), (ports, sends) in hosts.items():
            if sends >= self.THRESHOLD:
                self.data.append({"target": ip, "ports": ports, "protocol": proto, "sends": sends})
        return bool(self.data)


class ListeningPort(KernelSignature):
    """A socket listening on an address other hosts can reach: a backdoor
    or a bot's own service."""

    name = "linux_listening_port"
    description = "Listens for incoming connections on a reachable address"
    severity = 2
    categories = ["network"]
    ttps = ["T1571", "T1205"]
    filter_apinames = {"listen", "bind", "accept"}

    def on_call(self, call, process):
        if plugin(call) != "unixsocketmon" or name(call) not in ("listen", "accept"):
            return None
        local = call.get("localip")
        # 0.0.0.0 and :: ("unspecified") are every address, the reachable ones too
        if local and ip_kind(local) != "loopback":
            self.hit({"listening": "{}:{}".format(local, call.get("localport")), "process": label(process)})
        return None


class SingleInstanceLock(KernelSignature):
    """How a Linux program makes sure it runs once, as a Windows one does
    with a mutex: a fixed loopback port bound and listened on (Mirai binds
    127.0.0.1:48101 and kills whoever holds it), an abstract UNIX socket
    name, or an exclusive non-blocking flock on a pid file. A port bound
    on every address (0.0.0.0) is a service others can reach, whatever
    else it is for: linux_listening_port's."""

    name = "linux_single_instance_lock"
    description = "Ensures a single running instance (loopback port, abstract socket or lock file)"
    severity = 1
    categories = ["generic"]
    ttps = ["T1480"]
    filter_apinames = FdTable.APIS | {"flock"}

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.fds = FdTable()

    def on_call(self, call, process):
        pid = process.get("process_id")
        self.fds.feed(call, pid)
        service = name(call)
        if plugin(call) == "unixsocketmon" and service in ("bind", "listen"):
            local, path = call.get("localip"), str(call.get("localpath") or "")
            if local and ip_kind(local) == "loopback" and to_int(call.get("localport")):
                self.hit({"loopback_port": "{}:{}".format(local, call.get("localport")), "process": label(process)})
            elif path.startswith(("@", "\\0", "\x00")):
                self.hit({"abstract_socket": path, "process": label(process)})
        elif service == "flock" and ok(call) and (to_int(arg(call, "operation")) or 0) & 0x6 == 0x6:
            entry = self.fds.get(pid, arg(call, "fd")) or {}
            path = entry.get("path") or ""
            if path.startswith(("/var/run/", "/run/", "/tmp/", "/var/lock/", "/run/lock/", "/dev/shm/", "/var/tmp/")):
                self.hit({"lock_file": path, "process": label(process)})
        return None


class TorUsage(KernelSignature):
    name = "linux_tor_usage"
    description = "Uses Tor (a local SOCKS proxy, onion addresses, Tor relay ports or tools)"
    severity = 3
    categories = ["network", "stealth"]
    ttps = ["T1090", "T1090.003"]
    filter_apinames = {"connect", "sock_sendmsg", "do_execveat_common"}
    _COMMANDS = compile_all((r"(?:^|[/\s])(?:tor|torsocks|torify)\b", r"\.onion\b", r"--socks5(?:-hostname)?\s+127\.0\.0\.1:9[01]50"))
    _ONION = re.compile(rb"[a-z2-7]{16}(?:[a-z2-7]{40})?\.onion")

    def on_call(self, call, process):
        info = exec_info(call)
        if info is not None:
            if any_match(self._COMMANDS, info["cmdline"]):
                self.hit({"command": info["cmdline"], "process": label(process)})
            return None
        ep = endpoint(call)
        if not ep:
            return None
        if _is_connect(call) and ip_kind(ep[1]) in ("loopback", "unspecified") and ep[2] in (9050, 9150):
            self.hit({"socks": "{}:{}".format(ep[1], ep[2]), "process": label(process)})
        elif _is_send(call) and self._ONION.search(payload(call)):
            self.hit({"onion": self._ONION.search(payload(call)).group(0).decode(), "process": label(process)})
        for host, how in contacted_names(call):
            if host.endswith((".onion", ".onion.to", ".onion.ws", ".onion.ly", ".onion.pet", ".tor2web.org")):
                self.hit({"onion": host, "via": how, "process": label(process)})
        return None


class TunnelingTools(CommandSignature):
    name = "linux_tunneling_tools"
    description = "Runs a tunnelling or reverse-proxy tool (ngrok, frp, chisel, gost, cloudflared, SSH forwarding)"
    severity = 3
    categories = ["network", "command"]
    ttps = ["T1572", "T1090"]
    commands = (r"(?:^|[/\s])(?:ngrok|frpc|frps|chisel|gost|iox|npc|ligolo(?:-ng)?|rathole|bore|gs-netcat|gsocket|"
                r"stunnel|ssf|revsocks|pwnat|dnscat2?|iodine|hans|ptunnel)\b",
                r"cloudflared\s+(?:tunnel|access)", r"ssh\s+.*-[a-zA-Z]*[RD]\s*\d+.*-N", r"ssh\s+.*-N.*-[a-zA-Z]*[RD]\s*\d+",
                r"socat\s+.*TCP(?:4|6)?-LISTEN:\d+.*TCP(?:4|6)?:", r"(?:^|[/\s])proxychains\d?\b")


class SuspiciousServiceDomains(KernelSignature):
    """Domains of services malware uses to fetch payloads, take commands or
    exfiltrate: dynamic DNS, paste sites, anonymous file sharing, tunnels,
    and the Telegram and Discord bot APIs."""

    name = "linux_suspicious_service_domains"
    description = "Contacts dynamic DNS, paste, file-sharing, tunnelling or messaging-bot services"
    severity = 2
    categories = ["network"]
    ttps = ["T1102", "T1568", "T1567"]
    filter_apinames = {"sock_sendmsg", "do_execveat_common"}
    DOMAINS = ("duckdns.org", "no-ip.com", "no-ip.org", "noip.me", "ddns.net", "hopto.org", "zapto.org", "sytes.net",
               "serveftp.com", "servebeer.com", "myftp.biz", "dyndns.org", "dynu.com", "freedns.afraid.org", "afraid.org",
               "changeip.com", "3utilities.com", "bounceme.net", "ddnsking.com", "gotdns.ch", "kozow.com", "linkpc.net",
               "pastebin.com", "paste.ee", "hastebin.com", "ghostbin.com", "rentry.co", "pastebin.pl", "controlc.com",
               "transfer.sh", "temp.sh", "file.io", "0x0.st", "gofile.io", "anonfiles.com", "bashupload.com",
               "oshi.at", "catbox.moe", "files.catbox.moe", "termbin.com", "ix.io", "sprunge.us", "tmpfiles.org",
               "ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "serveo.net", "localhost.run",
               "loca.lt", "pagekite.me", "portmap.io", "api.telegram.org", "discord.com", "discordapp.com",
               "webhook.site", "requestbin.net", "pipedream.net", "interact.sh", "oast.fun", "burpcollaborator.net",
               "raw.githubusercontent.com", "gist.githubusercontent.com", "bitbucket.org", "gitee.com")
    _WEBHOOK = re.compile(r"discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot")

    def on_call(self, call, process):
        if name(call) == "do_execveat_common":
            cmdline = str(arg(call, "CommandLine") or "")
            for domain in self.DOMAINS:
                if domain in cmdline:
                    self.hit({"command": cmdline, "domain": domain, "process": label(process)})
                    break
            return None
        for host, how in contacted_names(call):
            domain = domain_in(host, self.DOMAINS)
            if domain:
                self.hit({"domain": host, "via": how, "process": label(process)})
        return None


class DownloadSpoofedUserAgent(KernelSignature):
    """wget or curl told to send a web browser's User-Agent: the request
    is to pass for a person's, to a server that turns scanners and
    sandboxes away by it or to a proxy's log."""

    name = "linux_download_spoofed_user_agent"
    description = "Downloads with wget or curl under a web browser's User-Agent"
    severity = 2
    categories = ["network", "stealth"]
    ttps = ["T1036", "T1071", "T1071.001"]
    filter_apinames = {"do_execveat_common"}
    # wget's -U and curl's -A; each has the other's letter for something else
    _AGENT = {"wget": re.compile(r"\s(?:-[a-zA-Z]*U\s*|--user-agent[=\s]\s*|--header[=\s]\s*['\"]?User-Agent:\s*)(.+)", re.I),
              "curl": re.compile(r"\s(?:-[a-zA-Z]*A\s*|--user-agent[=\s]\s*|(?:-H|--header)[=\s]\s*['\"]?User-Agent:\s*)(.+)", re.I)}
    # procmon joins argv with spaces: the agent ends where the next option or the URL starts
    _END = re.compile(r"['\"]?\s+(?:-{1,2}[a-zA-Z]|(?:https?|ftp)://)|['\"]\s*$")
    _BROWSER = re.compile(r"^['\"]?(?:Mozilla/\d|Opera/\d)|\b(?:Chrome|Firefox|Safari|MSIE|Trident|Edge?|OPR|AppleWebKit|Gecko)/[\d.]+", re.I)

    def on_call(self, call, process):
        info = exec_info(call)
        if info is None:
            return None
        for tool in dict.fromkeys(found["tool"] for found in downloads(info["cmdline"])):
            match = self._AGENT[tool].search(info["cmdline"]) if tool in self._AGENT else None
            if not match:
                continue
            agent = self._END.split(match.group(1), maxsplit=1)[0].strip("'\" ")
            if self._BROWSER.search(agent):
                self.tally({"tool": tool, "user_agent": agent}, process)
        return None


class DownloadIpLiteralPort(KernelSignature):
    """A download from an address, not a name, on a port no web or FTP
    server is usually on: a payload server stood up on a compromised or
    rented host for the campaign."""

    name = "linux_download_ip_literal_port"
    description = "Downloads from a bare IP address on a non-standard port with a command-line tool"
    severity = 2
    categories = ["network", "dropper"]
    ttps = ["T1105", "T1571"]
    filter_apinames = {"do_execveat_common"}
    USUAL_PORTS = frozenset((80, 443, 8080, 21))

    def on_call(self, call, process):
        info = exec_info(call)
        if info is None:
            return None
        for found in downloads(info["cmdline"]):
            # an address others can be reached at: not a name, not this host
            if found["port"] is None or found["port"] in self.USUAL_PORTS or \
                    ip_kind(found["host"]) not in ("public", "private", "linklocal"):
                continue
            host = "[{}]".format(found["host"]) if ":" in found["host"] else found["host"]
            self.tally({"server": "{}:{}".format(host, found["port"]), "tool": found["tool"]}, process, field="downloads")
        return None


class LargeUpload(KernelSignature):
    name = "linux_large_upload"
    description = "Sends a large amount of data to one remote host (exfiltration)"
    severity = 2
    categories = ["network", "infostealer"]
    confidence = 50
    ttps = ["T1041", "T1048"]
    filter_apinames = {"sock_sendmsg"}
    THRESHOLD = 1 << 20

    def __init__(self, *args, **kwargs):
        KernelSignature.__init__(self, *args, **kwargs)
        self.sent = {}

    def on_call(self, call, process):
        ep = endpoint(call)
        if ep and ip_kind(ep[1]) in ("public", "private"):
            size = to_int(call.get("size")) or len(payload(call))
            self.sent[ep[1]] = self.sent.get(ep[1], 0) + size * (1 + (to_int(call.get("repeated")) or 0))
        return None

    def on_complete(self):
        for ip, size in self.sent.items():
            if size >= self.THRESHOLD:
                self.data.append({"remote": ip, "bytes": size})
        return bool(self.data)


class ExfiltrationCommands(CommandSignature):
    name = "linux_exfiltration_commands"
    description = "Uploads files with a command-line tool"
    severity = 2
    categories = ["network", "infostealer"]
    ttps = ["T1048", "T1567", "T1041"]
    commands = (r"curl\s+.*(?:-T\s|--upload-file|-F\s+['\"]?\w+=@|--form\s+['\"]?\w+=@|--data-binary\s+@|-d\s+@)",
                r"wget\s+.*--post-(?:file|data)", r"(?:nc|ncat|netcat)\s+.*<\s*\S+", r"\|\s*(?:nc|ncat|netcat)\s+\S+\s+\d+",
                r"rclone\s+(?:copy|sync|move)\s+\S+\s+\S+:", r"scp\s+(?:-\S+\s+)*(?:/|~|\.)\S*\s+\S[^\s@]*+@\S[^\s:]*+:",
                r"rsync\s+.*\s\S[^\s@]*+@\S[^\s:]*+:", r"(?:smbclient|ftp|lftp|sftp)\s+.*(?:put|mput)\b", r"ssh\s+\S+\s+['\"]?cat\s*>\s*")


class ArchiveCollection(CommandSignature):
    name = "linux_archive_collection"
    description = "Archives sensitive directories (credentials, home, configuration) for collection"
    severity = 2
    categories = ["infostealer"]
    ttps = ["T1560", "T1560.001", "T1005"]
    commands = (r"(?:tar|zip|7z|7za|rar|gzip)\s+.*(?:\.ssh|\.aws|\.kube|\.gnupg|\.mozilla|\.config/google-chrome|/etc/shadow|"
                r"\.bash_history|wallet|keyrings|/home\b|/root\b)",
                r"tar\s+.*(?<!\S)(?>\S*?c)\S*(?<=f)\s+-\s+.*\|\s*(?:nc|curl|ssh|openssl)")
