import logging

from lib.cuckoo.common.abstracts import Signature

from modules.signatures.windows.network_legitdomainabuse import host_of, is_below

log = logging.getLogger(__name__)

urls_startswith = (
    "https://files.catbox.moe/",
    "https://cdn.discordapp.com/attachments/",
    "https://anonymousfiles.io/",
)


class Modiloader_APIs(Signature):
    name = "downloads_from_filehosting"
    description = "Downloads probably next stage from public file hosting"
    weight = 3
    severity = 3
    categories = ["loader"]
    authors = ["doomedraven"]
    minimum = "1.2"
    evented = True
    ttps = ["T1071"]  # MITRE v6,7,8
    ttps += ["T1071.001"]  # MITRE v7,8
    mbcs = ["OC0006", "C0002"]  # micro-behaviour

    filter_apinames = set(
        [
            "InternetOpenUrlA",
            "InternetOpenUrlW",
            "URLDownloadToFileA",
            "URLDownloadToFileW",
            "WinHttpConnect",
            "WinHttpOpenRequest",
            "WinHttpGetProxyForUrl",
        ]
    )

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.urls = list()
        self.servers = dict()

    def on_call(self, call, process):
        url = False
        server = ""
        if call["api"].startswith(("InternetOpenUrl", "URLDownloadToFile")):
            url = self.get_argument(call, "URL")
        elif call["api"] == "WinHttpConnect":
            self.servers[process["process_id"], str(call["return"])] = self.get_argument(call, "ServerName")
        elif call["api"] == "WinHttpOpenRequest":
            url = self.get_argument(call, "ObjectName")
            server = self.servers.get((process["process_id"], self.get_argument(call, "InternetHandle"))) or ""
            if url and server:
                url = "https://" + server + "/" + url.lstrip("/")
        elif call["api"] == "WinHttpGetProxyForUrl":
            url = self.get_argument(call, "Url")
        # By the server: every site can have a path called /attachments/
        if url and len(self.urls) < 200:
            path = "/" + url.partition("://")[2].partition("/")[2]
            if (
                url.lower().startswith(urls_startswith)
                or path.startswith("/u/0/uc?id=")
                and is_below(host_of(url), ["drive.google.com"])
                or "/p/" in path
                and is_below(host_of(url), ["basecamp.com"])
            ):
                if self.pid:
                    self.mark_call()
                self.urls.append(url[:512])

    def on_complete(self):
        if self.urls:
            self.data.append({"urls": self.urls})
        return bool(self.urls)
