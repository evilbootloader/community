# Falco's rules, evaluated by sandboxd over the same trace (cape_plugin's
# `falco` processing module, results["falco"]), as a signature: so that what
# they found counts in the score and the TTPs like any signature's.

import re

from lib.cuckoo.common.abstracts import Signature

_PRIORITY = {"emergency": 3, "alert": 3, "critical": 3, "error": 3, "warning": 2, "notice": 1, "informational": 1,
             "info": 1, "debug": 1}
_TTP = re.compile(r"^T\d{4}(?:\.\d{3})?$")


class FalcoAlerts(Signature):
    name = "falco_alerts"
    description = "Falco rules matched the sample's behaviour"
    severity = 1
    confidence = 80
    categories = ["generic"]
    authors = ["sandbox_project"]
    minimum = "1.3"
    ttps = []

    def run(self):
        alerts = (self.results.get("falco") or {}).get("alerts") or []
        if not alerts:
            return False
        ttps = set()
        for alert in alerts:
            priority = str(alert.get("priority") or "").lower()
            self.severity = max(self.severity, _PRIORITY.get(priority, 1))
            for tag in alert.get("tags") or ():
                if _TTP.match(str(tag)):
                    ttps.add(str(tag))
                    ttps.add(str(tag).split(".")[0])
            self.data.append({"rule": alert.get("rule"), "priority": alert.get("priority"), "pid": alert.get("pid"),
                              "count": alert.get("count", 1), "output": alert.get("output")})
        # Per instance, for RunSignatures._add_ttps.
        self.ttps = sorted(ttps)
        return True
