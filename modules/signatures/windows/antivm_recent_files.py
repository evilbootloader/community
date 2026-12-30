from lib.cuckoo.common.abstracts import Signature


class DetectVirtualizationViaRecentFiles(Signature):
    name = "detect_virtualization_via_recent_files"
    description = "Detects virtualization via checking the last access time of recent files"
    # Launchers and cleaners list them too: no name of a virtual machine is asked for
    severity = 1
    categories = ["anti-vm"]
    authors = ["@para0x0dise"]
    minimum = "0.5"
    evented = True
    ttps = ["T1497", "T1083"]
    references = [
        "https://www.linkedin.com/posts/malcore_today-we-will-be-continuing-our-vm-detection-activity-7257056918160986115-Ihh9?utm_source=share&utm_medium=member_desktop"
    ]

    filter_apinames = set(
        [
            "SHGetFolderPathA",
            "SHGetFolderPathW",
            "SHGetKnownFolderPath",
            "FindFirstFileA",
            "FindFirstFileW",
            "FindFirstFileExA",
            "FindFirstFileExW",
        ]
    )

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.recents = False
        self.enumerate = False

    def on_call(self, call, _):
        if call["api"].startswith("SHGet"):
            folder = self.get_argument(call, "Folder") or "0"
            # CSIDL_RECENT, whatever flags it has; FOLDERID_Recent
            if int(folder, 16) & 0xFF == 8 or "AE50C081-EBD2-438A-8655-8A092E34987A" in (self.get_argument(call, "rfid") or "").upper():
                if self.pid:
                    self.mark_call()
                self.recents = True

        if call["api"].startswith("FindFirstFile"):
            # Only the Ex forms have CAPE's name for it
            folder = (self.get_argument(call, "FileName") or self.get_argument(call, "lpFileName") or "").lower()
            if "\\windows\\recent\\" in folder and "*" in folder:
                if self.pid:
                    self.mark_call()
                self.enumerate = True

    def on_complete(self):
        if self.recents and self.enumerate:
            return True
        return False
