"""What was written to a registry value, for the signatures on a protection that is switched off.

`check_write_key` has the names of the written values and not what was written: a script that puts a protection right writes the same
names as a sample that takes it away.
"""

import re

# Of a value whose key ends so (in lower case): which numbers, or texts, leave the protection on. The first that fits decides. A value that is
# in no line counts whatever is written to it.
_LEAVES_ON = [(re.compile(key + r"\Z", re.S), on) for key, on in (
    # Whatever the excluded file is called
    (r".*\\windows defender\\exclusions\\.*", lambda n: False),
    (r".*\\services\\windefend\\start", lambda n: n == 2),
    # Clean, quarantine, remove, block. 6 allows it and 9 does nothing
    (r".*defaultaction(\\[^\\]*)?", lambda n: n in (1, 2, 3, 10)),
    (r".*\\tamperprotection", lambda n: n in (1, 5)),
    (r".*\\submitsamplesconsent", lambda n: n in (0, 1, 3)),
    (r".*\\auoptions", lambda n: n in (2, 3, 4, 5, 7)),
    # 2 and 4 look into a session without asking its user
    (r".*\\terminal services\\shadow", lambda n: n in (0, 1, 3)),
    # The handler Defender has there
    (r".*\\contextmenuhandlers\\epp\\\(default\)", lambda n: n == "{09a47860-11b0-4da5-afa5-26d86198a780}"),
    (r".*\\smartscreenenabled", lambda n: n in (1, "on", "warn", "prompt", "requireadmin", "block")),
    # 1 is off
    (r".*\\([^\\]*(disable|override|nowarn)[^\\]*|(no|hide)[^\\]*|startmenulogoff|taskbarnopinnedlist)", lambda n: n == 0),
    # 0 is off
    (r".*\\(enable[^\\]*|warnon[^\\]*|[^\\]*etwenabled|donotallowexceptions|mpenablepus|puaprotection|spynetreporting|sfcscan|start)",
     lambda n: isinstance(n, int) and n != 0),
)]
# The settings of Defender that take something from it, as policies and as its own. A script that hardens it writes others below the same keys
DEFENDER_OFF = (
    r".*\\SOFTWARE\\(Wow6432Node\\)?(Policies\\)?Microsoft\\Windows Defender\\(.*\\)?"
    r"(Disable[^\\]*|Exclusions\\[^\\]+\\.+|[^\\]*DefaultAction(\\[^\\]+)?|MpEnablePus|PUAProtection|TamperProtection|SpynetReporting"
    r"|SubmitSamplesConsent|EnableControlledFolderAccess|EnableNetworkProtection)$"
)
_BYTES = re.compile(r"[0-9a-fA-F]{2}(?: [0-9a-fA-F]{2}){1,7}")


def leaves_on(key, value):
    """Whether `value`, as regmon prints it, leaves on the protection that `key` is for; None for a key that nothing is known of."""
    on = next((on for name, on in _LEAVES_ON if name.match(key)), None)
    if on is None:
        return None
    if value is None:
        return False
    if _BYTES.fullmatch(value):         # a number
        return on(int.from_bytes(bytes.fromhex(value), "little"))
    return on(int(value) if value.isdecimal() and len(value) < 20 else value.strip().lower())


class SwitchedOff:
    """Before `Signature` among the bases of a signature that asks `check_write_key` for the settings of a protection. The answer then leaves out
    the values to which nothing was written but what leaves it on. One write that does not, or that could not be read, and the value is in it.

    Read on the kernel's side: every write is there, whichever call made it, so a harmless one through the API hides none made past it.
    """

    evented = True
    kernel_calls = True
    filter_apinames = {"NtSetValueKey"}
    # Keys remembered. One past them is not left out
    MAX_KEYS = 10000
    # Not in __init__: some of the signatures call Signature's and pass over this one
    _left_on = None

    def on_call(self, call, process):
        if self._left_on is None:
            self._left_on = {}
        key = (self.get_argument(call, "FullName") or "").lower()
        # The syscall plugin's record of the same call has the value's name alone, and an address for the data
        if not key.startswith("hkey_") or (key not in self._left_on and len(self._left_on) >= self.MAX_KEYS):
            return
        on = leaves_on(key, call.get("value"))
        # Another thread put other data there during the call, and either can be what was written
        before = self.get_argument(call, "ValueAtEntry")
        if on is not None:
            self._left_on[key] = self._left_on.get(key, True) and on and (before is None or leaves_on(key, before))

    def check_write_key(self, pattern, regex=False, all=False):
        found = super().check_write_key(pattern=pattern, regex=regex, all=all)
        if not found or not self._left_on:
            return found
        keys = super().check_write_key(pattern=pattern, regex=regex, all=True)
        keys = {key for key in ([keys] if isinstance(keys, str) else keys) if not self._left_on.get(key.lower())}
        return (keys if all else min(keys)) if keys else None

    def on_complete(self):
        return self.run()


class ShellPolicy(SwitchedOff):
    """A policy that takes something from the shell. For the machine a script that sets up a kiosk or a terminal server writes the same, and
    above 70 the category of these signatures alone makes a report malicious (scoring.py)."""

    def on_complete(self):
        matched = self.run()
        if matched and not self.check_write_key(r"HKEY_(CURRENT_USER|USERS)\\.*\\Policies\\.*", regex=True):
            self.confidence = min(self.confidence, 60)
        return matched
