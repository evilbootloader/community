# Copyright (C) 2014 Optiv, Inc. (brad.spengler@optiv.com)
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

import struct

from lib.cuckoo.common.abstracts import Signature


class HandleInfo:
    def __init__(self, handle, filename):
        self.handle = handle
        self.filename = filename
        self.fpos = 0
        self.performed_read = False

    def __repr__(self):
        return "HandleInfo(%x)" % self.handle

    def __eq__(self, other):
        if isinstance(other, HandleInfo):
            return self.handle == other.handle
        else:
            return False

    def __ne__(self, other):
        return not self.__eq__(other)

    def __hash__(self):
        return hash(self.__repr__())

    def set_file_pos(self, buffer):
        if buffer.startswith("0x"):
            # DRAKVUF prints where the position is stored, not the position
            self.fpos = None
            return
        self.fpos = struct.unpack_from("Q", buffer.encode("utf-8"))[0]

    def read(self, len):
        if self.fpos is not None:
            self.fpos = self.fpos + len


class ProcResults:
    def __init__(self, process):
        self.process = process
        self.handles = dict()
        self.old_handles = []
        self.reads = []
        self.unplaced = 0

    def merge_reads(self):
        # cheap implementation, just merges typical linear accesses broke up into chunks
        outlist = []
        slist = sorted(self.reads)
        laststart = slist[0][0]
        for i, read in enumerate(slist):
            if i == len(slist) - 1:
                outlist.append((laststart, read[1]))
            elif read[1] != slist[i + 1][0]:
                outlist.append((laststart, read[1]))
                laststart = slist[i + 1][0]
        return outlist

    def add_handle(self, handle, filename):
        if handle not in self.handles:
            self.handles[handle] = HandleInfo(handle, filename)

    def close_handle(self, handle):
        if handle in self.handles:
            self.old_handles.append(self.handles[handle])
            del self.handles[handle]


class ReadsSelf(Signature):
    name = "reads_self"
    description = "Reads data out of its own binary image"
    severity = 2
    confidence = 30
    categories = ["generic"]
    authors = ["Optiv"]
    minimum = "1.2"
    evented = True
    mbcs = ["OC0001", "C0051"]

    filter_analysistypes = set(["file"])
    filter_apinames = set(["NtOpenFile", "NtCreateFile", "NtClose", "NtReadFile", "NtSetInformationFile"])

    def __init__(self, *args, **kwargs):
        Signature.__init__(self, *args, **kwargs)
        self.lastprocess = 0
        self.lastres = None
        self.processes = []
        self.is_office = False
        office_pkgs = ["ppt", "doc", "xls", "eml", "js"]
        if any(e in self.results["info"]["package"] for e in office_pkgs):
            self.is_office = True

    def on_call(self, call, process):
        FilePositionInformation = 14

        if self.is_office:
            return False
        # Windows' own: it reads its file for the icon of every console window
        if (process.get("module_path") or "").lower() == "c:\\windows\\system32\\conhost.exe":
            return None

        if process is not self.lastprocess:
            self.lastprocess = process
            self.lastres = ProcResults(process)
            self.processes.append(self.lastres)

        if call["api"] == "NtOpenFile" or call["api"] == "NtCreateFile" and call["status"]:
            handle = int(self.get_argument(call, "FileHandle"), 16)
            filename = self.get_argument(call, "FileName")
            # Just returned, so whatever had this number is closed (DRAKVUF's
            # apimon does not report NtClose)
            self.lastres.close_handle(handle)
            if filename.lower() == self.lastprocess["module_path"].lower():
                self.lastres.add_handle(handle, filename)
        elif call["api"] == "NtClose":
            handle = int(self.get_argument(call, "Handle"), 16)
            self.lastres.close_handle(handle)
        elif call["api"] == "NtReadFile" and call["status"]:
            handle = int(self.get_argument(call, "FileHandle"), 16)
            # The number can be another file's by now (no NtClose is reported):
            # the call names the one it reads
            read = (self.get_argument(call, "HandleName") or "").lower()
            if handle in self.lastres.handles and read and (
                read.rsplit("\\", 1)[-1] != self.lastres.handles[handle].filename.lower().rsplit("\\", 1)[-1]
            ):
                self.lastres.close_handle(handle)
            if handle in self.lastres.handles:
                obj = self.lastres.handles[handle]
                length = int(self.get_argument(call, "Length"))
                if obj.fpos is None:
                    self.lastres.unplaced += length
                elif (obj.fpos, obj.fpos + length) not in self.lastres.reads:
                    self.lastres.reads.append((obj.fpos, obj.fpos + length))
                obj.read(length)
        elif call["api"] == "NtSetInformationFile" and call["status"]:
            handle = int(self.get_argument(call, "FileHandle"), 16)
            settype = int(self.get_argument(call, "FileInformationClass"), 10)
            if settype == FilePositionInformation:
                if handle in self.lastres.handles:
                    obj = self.lastres.handles[handle]
                    obj.set_file_pos(self.get_argument(call, "FileInformation"))

        return None

    def on_complete(self):
        performed_read = False
        for res in self.processes:
            if not res.reads and not res.unplaced:
                continue
            performed_read = True
            if res.unplaced:
                self.data.append(
                    {
                        "self_read": "process: %s, pid: %s, offset: not known, length: 0x%08x in all"
                        % (res.process["process_name"], res.process["process_id"], res.unplaced)
                    }
                )
            newreads = res.merge_reads() if res.reads else []
            for read in newreads:
                self.data.append(
                    {
                        "self_read": "process: "
                        + res.process["process_name"]
                        + ", pid: "
                        + str(res.process["process_id"])
                        + ", offset: "
                        + "0x{0:08x}".format(read[0])
                        + ", length: "
                        + "0x{0:08x}".format(read[1] - read[0])
                    }
                )
        return performed_read
