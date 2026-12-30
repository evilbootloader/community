# Copyright (C) 2010-2015 Cuckoo Foundation.
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# This signature was contributed by RedSocks - http://redsocks.nl
# See the file 'docs/LICENSE' for copying permission.

from lib.cuckoo.common.abstracts import Signature


class NetworkDynDNS(Signature):
    name = "network_dyndns"
    description = "Connects to a Dynamic DNS Domain"
    severity = 2
    categories = ["network"]
    authors = ["RedSocks"]
    minimum = "1.2"
    ttps = ["T1568"]
    mbcs = ["B0030"]

    def run(self):
        domains_re = [
            r".*\.no-ip\.[a-z]+(?:\.uk)?$",
            r".*\.strangled\.net$",
            r".*\.noip\.[a-z]+(?:\.uk)?$",
            r".*\.x64\.me$",
            r".*\.ddns\.[a-z]+(?:\.uk)?$",
            r".*\.myvnc\.com$",
            r".*\.user32\.com$",
            r".*\.dyndns\.[a-z]+(?:\.uk)?$",
            r".*\.codns\.com$",
            r".*\.servebeer\.[a-z]+(?:\.uk)?$",
            r".*\.serveminecraft\.[a-z]+(?:\.uk)?$",
            r".*\.servebbs\.[a-z]+(?:\.uk)?$",
            r".*\.serveblog\.[a-z]+(?:\.uk)?$",
            r".*\.servecounterstrike\.[a-z]+(?:\.uk)?$",
            r".*\.ntdll\.net$",
            r".*\.servehttp\.[a-z]+(?:\.uk)?$",
            r".*\.bounceme\.net$",
            r".*\.servequake\.com$",
            r".*\.3utilities\.[a-z]+(?:\.uk)?$",
            r".*\.redirectme\.net$",
            r".*\.servehalflife\.com$",
            r".*\.gicp\.net$",
            r".*\.zapto\.org$",
            r".*\.hopto\.org$",
            r".*\.tftpd\.net$",
            r".*\.myq-see\.com$",
            r".*\.3322\.org$",
            r".*\.8866\.org$",
            r".*\.sytes\.net$",
            r".*\.serveftp\.[a-z]+(?:\.uk)?$",
            r".*\.servemp3\.[a-z]+(?:\.uk)?$",
            r".*\.mooo\.com$",
            r".*\.dnsget\.org$",
            r".*\.f3322\.org$",
            r".*\.publicvm\.com$",
            r".*\.dlinkddns\.com$",
            r".*\.authorizeddns\.[a-z]+(?:\.uk)?$",
            r".*\.chickenkiller\.[a-z]+(?:\.uk)?$",
            r".*\.8800\.org$",
            r".*\.adultdns\.[a-z]+(?:\.uk)?$",
            r".*\.myfreeip\.[a-z]+(?:\.uk)?$",
            r".*\.linkpc\.net$",
            r".*\.myftp\.[a-z]+(?:\.uk)?$",
            r".*\.servegame\.[a-z]+(?:\.uk)?$",
            r".*\.ignorelist\.[a-z]+(?:\.uk)?$",
            r".*\.duckdns\.org$",
            r".*\.ddnsking\.[a-z]+(?:\.uk)?$",
            r".*\.hopper\.pw$",
            r".*\.couchpotatofries\.[a-z]+(?:\.uk)?$",
            r".*\.dyndns.*ip\.com$",
            r".*\.dynamic-dns\.net$",
            r".*\.now-ip\.org$",
            r".*\.now-ip\.net$",
            r".*\.now-ip\.xyz$",
            r".*\.zapto\.xyz$",
            r".*\.mypi\.co$",
            r".*\.001www\.com$",
            r".*\.16-b\.it$",
            r".*\.32-b\.it$",
            r".*\.64-b\.it$",
            r".*\.crafting\.xyz$",
            r".*\.forumz\.info$",
            r".*\.hicam\.net$",
            r".*\.myiphost\.com$",
            r".*\.mypi\.co$",
            r".*\.n4t\.co$",
            r".*\.tcp4\.me$",
            r".*\.x443\.pw$",
        ]

        found_matches = False
        for indicator in domains_re:
            matches = self.check_domain(pattern=indicator, regex=True, all=True)
            if matches:
                found_matches = True
                for match in matches:
                    self.data.append({"domain": match})

        return found_matches
