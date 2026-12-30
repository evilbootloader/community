#
# Based on internet_request.py by KillerInstinct
#

from lib.cuckoo.common.abstracts import Signature

try:
    from data.safelist.domains import domain_passlist
except ImportError:
    print("Please update CAPE from main repo")
    domain_passlist = ["acroipm.adobe.com", "acroipm2.adobe.com", "microsoft.com", "ocsp.digicert.com", "apps.identrust.com"]


class HTTP_Request(Signature):
    name = "http_request"
    description = "Performs HTTP requests potentially not found in PCAP."
    severity = 2
    categories = ["network"]
    authors = ["enzok", "ditekshen"]
    minimum = "1.2"
    evented = True
    ttps = ["T1071"]  # MITRE v6,7,8
    ttps += ["T1071.001"]  # MITRE v7,8
    mbcs = ["OC0006", "C0002"]  # micro-behaviour

    filter_apinames = set(
        [
            "HttpOpenRequestA",
            "HttpOpenRequestW",
            "InternetConnectA",
            "InternetConnectW",
            "WinHttpGetProxyForUrl",
            "InternetOpenUrlW",
            "InternetOpenUrlA",
        ]
    )

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.hosts = dict()
        self.urls = set()

    def on_call(self, call, process):
        # By process and connection: another one in between says nothing of this
        if call["api"].startswith("InternetConnect"):
            host = self.get_argument(call, "ServerName")
            self.hosts[process["process_id"], str(call["return"])] = (host, self.get_argument(call, "ServerPort"))
        elif call["api"].startswith("HttpOpenRequest"):
            host, port = self.hosts.get((process["process_id"], str(self.get_argument(call, "InternetHandle"))), (None, None))
            uri = self.get_argument(call, "Path")
            if host and uri and uri != "/" and not any(domain in host for domain in domain_passlist) and len(self.urls) < 1000:
                self.urls.add("{}:{}/{}".format(host, port, uri.lstrip("/"))[:1024])
                if self.pid:
                    self.mark_call()
        elif call["api"] == "WinHttpGetProxyForUrl":
            url = self.get_argument(call, "Url")
            if url:
                if any(domain in url for domain in domain_passlist):
                    return None
                else:
                    if len(self.urls) < 1000:
                        self.urls.add(url[:1024])
                    if self.pid:
                        self.mark_call()
        elif call["api"].startswith("InternetOpenUrl"):
            url = self.get_argument(call, "URL")
            if url:
                if any(domain in url for domain in domain_passlist):
                    return None
                else:
                    if len(self.urls) < 1000:
                        self.urls.add(url[:1024])
                    if self.pid:
                        self.mark_call()

    def on_complete(self):
        ret = False
        # Parse to create self.data
        for url in sorted(self.urls):
            self.data.append({"url": url})

        if len(self.data) > 0:
            ret = True

        return ret
