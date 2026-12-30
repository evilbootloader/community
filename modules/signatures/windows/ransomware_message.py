# Copyright (C) 2016 Kevin Ross
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

from lib.cuckoo.common.abstracts import Signature

from modules.signatures.utils import re


class RansomwareMessage(Signature):
    name = "ransomware_message"
    description = "Writes a potential ransom message to disk"
    severity = 3
    categories = ["ransomware"]
    authors = ["Kevin Ross", "bartblaze"]
    minimum = "1.3"
    evented = True
    ttps = ["T1486"]
    mbcs = ["OB0008", "E1486", "OC0001", "C0016"]

    filter_apinames = {"NtWriteFile"}

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.ret = False

        self.indicators = [
            "your files",
            "your data",
            "your documents",
            "restore files",
            "restore data",
            "restore the files",
            "restore the data",
            "recover files",
            "recover data",
            "recover the files",
            "recover the data",
            "has been locked",
            "pay fine",
            "pay a fine",
            "pay the fine",
            "decrypt",
            "encrypt",
            "recover them",
            "recover your",
            "recover personal",
            "bitcoin",
            "secret server",
            "secret internet server",
            "install tor",
            "download tor",
            "tor browser",
            "tor gateway",
            "tor-browser",
            "tor-gateway",
            "torbrowser",
            "torgateway",
            "torproject.org",
            "tox.chat",
            "ransom",
            "bootkit",
            "rootkit",
            "payment",
            "victim",
            "AES128",
            "AES256",
            "AES 128",
            "AES 256",
            "AES-128",
            "AES-256",
            "RSA1024",
            "RSA2048",
            "RSA4096",
            "RSA 1024",
            "RSA 2048",
            "RSA 4096",
            "RSA-1024",
            "RSA-2048",
            "RSA-4096",
            "private key",
            "personal key",
            "your code",
            "private code",
            "personal code",
            "enter code",
            "your key",
            "unique key",
            "your database",
            "encrypted",
            "bit coin",
            "BTC",
            "ethereum",
            "what happened",
            "decryptor",
            "decrypter",
            "personal ID",
            "unique ID",
            "encryption ID",
            "device ID",
            "hardwareid",
            "recover my",
            "wallet address",
            "localbitcoins",
            "Attention!",
            "restore the system",
            "restore system",
            "military grade encryption",
            "personal identifier",
            "personal identification code",
            "get back my",
            "get back your",
            "your network",
        ]

        # Words that the documents of ordinary programs have together: an archiver
        # encrypts with AES-256, a library has a private key and a payment
        self.documentation = re.compile(r"[ad]es|rsa|[de]n?crypt|key|code|payment|victim|kit$|i(?:d|dentifier)$|attention|system")

        self.regex = re.compile("|".join(re.escape(i.lower()) for i in self.indicators))
        self.notes = {}  # {file: what is known of its text}

    @staticmethod
    def _is_target_path(path):
        path = re.sub(r"^\\(?:\?\?|\\\.)\\", "", path.lower())
        # The documentation of what is installed, and what an installer unpacks to show
        if re.match(r"[a-z]:\\(?:program files(?: \(x86\))?|users\\[^\\]+\\appdata\\local\\temp)\\", path):
            return False
        return (
            # A disk or a volume, not a file on one
            re.match(r"physicaldrive\d+$|[a-z]:$|\\device\\harddisk(?:\d+\\|volume\d+\\?$)", path)
            or path.endswith((".txt", ".html", ".hta", ".rtf"))
            or any(word in path for word in ("readme", "read_me", "read-me", "decrypt"))
        )

    def _is_note(self, path, text):
        """Whether `text`, the next piece that is written to `path`, makes a note of what was written there."""
        note = self.notes.setdefault(path, {"words": set(), "length": 0, "tail": "", "beginning": ""})
        text = text.replace("\x00", "")  # UTF-16
        note["length"] += len(text)
        note["beginning"] += text[: 2000 - len(note["beginning"])]
        text = note["tail"] + text.lower()
        note["words"].update(self.regex.findall(text))
        # A word can begin in this piece and end in the next
        note["tail"] = text[-40:]
        if len(self.notes) > 256:
            self.notes.pop(next(iter(self.notes)))
        words = note["words"]
        return note["length"] >= 128 and len(words) > 1 and any(not self.documentation.search(word) for word in words)

    def on_call(self, call, process):
        filepath = self.get_argument(call, "HandleName") or self.get_argument(call, "FileName")
        if not filepath or not self._is_target_path(filepath):
            return

        buff = self.get_raw_argument(call, "Buffer")
        if buff:
            if isinstance(buff, (bytes, bytearray)):
                buff = buff.decode("utf-8", errors="replace")
            if self._is_note(filepath, buff):
                self.data.append({"ransom_note": filepath})
                self.data.append({"beginning_of_ransom_message": self.notes.pop(filepath)["beginning"]})
                if self.pid:
                    self.mark_call()
                self.ret = True

    def on_complete(self):
        # A note that no call shows the text of (a mapped file, a system call of
        # the sample's own) is in the copy of the file
        if not self.ret:
            for dropped in self.results.get("dropped") or []:
                name = next((p for p in dropped.get("guest_paths") or [] if self._is_target_path(p)), None)
                if name and dropped.get("path"):
                    try:
                        with open(dropped["path"], "rb") as copy:
                            text = copy.read(65536).decode("utf-8", errors="replace")
                    except OSError:
                        continue
                    self.notes.clear()
                    if self._is_note(name, text):
                        self.data.append({"ransom_note": name})
                        self.data.append({"beginning_of_ransom_message": self.notes[name]["beginning"]})
                        self.ret = True
                        break

        return self.ret


class MassRansomNoteDrop(Signature):
    name = "mass_ransom_note_drop"
    description = "Writes or copies the same ransom note filename across multiple directories"
    severity = 3
    categories = ["ransomware"]
    authors = ["Kevin Ross"]
    minimum = "1.3"
    evented = True
    ttps = ["T1486"]
    mbcs = ["OB0008", "E1486"]

    filter_apinames = set(
        [
            "NtWriteFile",
            "WriteFile",
            "CopyFileA",
            "CopyFileW",
            "CopyFileExA",
            "CopyFileExW",
            "MoveFileA",
            "MoveFileW",
            "MoveFileExA",
            "MoveFileExW",
        ]
    )

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.ret = False
        self.marked_calls = 0
        self.dropped_notes = {}
        self.note_keywords = ("readme", "read_me", "decrypt", "restore", "instructions", "recover")
        # Names that ordinary programs give a different text in each directory
        self.common_names = ("readme", "read_me", "instructions")
        self.extensions = (".txt", ".html", ".hta", ".rtf", ".url")

    def on_call(self, call, process):
        pid = process.get("process_id")

        filepath = (
            self.get_argument(call, "NewFileName") or self.get_argument(call, "HandleName") or self.get_argument(call, "FileName")
        )

        if not isinstance(filepath, str):
            return

        filepath = filepath.replace("/", "\\")
        if "\\" not in filepath:
            return

        dirname, _, filename = filepath.rpartition("\\")
        filename_lower = filename.lower()

        if not filename_lower.endswith(self.extensions):
            return

        if not any(kw in filename_lower for kw in self.note_keywords):
            return

        dirname_lower = dirname.lower()
        if any(kw in filename_lower for kw in self.common_names):
            text = self.get_argument(call, "Buffer") or self.get_argument(call, "ExistingFileName") or ""
            filename_lower = "%s (%s)" % (filename_lower, text[:200])

        if pid not in self.dropped_notes:
            self.dropped_notes[pid] = {}

        if filename_lower not in self.dropped_notes[pid]:
            self.dropped_notes[pid][filename_lower] = set()

        if dirname_lower in self.dropped_notes[pid][filename_lower]:
            return

        self.dropped_notes[pid][filename_lower].add(dirname_lower)
        dir_count = len(self.dropped_notes[pid][filename_lower])

        if dir_count >= 2 and self.marked_calls < 5:
            self.mark_call()
            self.marked_calls += 1

        if dir_count >= 5:
            self.ret = True

    def on_complete(self):
        if self.ret:
            for pid, notes in self.dropped_notes.items():
                for note_name, dirs in notes.items():
                    if len(dirs) >= 5:
                        self.data.append({"ransom_note": note_name, "pid": pid, "directories_count": len(dirs)})
        return self.ret
