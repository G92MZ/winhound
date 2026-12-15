"""Timeline of a DocuTraceX Dynamic run (``timeline_<run>.jsonl``) loaded as Sysmon events.

DocuTraceX runs a sample in a sandbox with no Windows event log, and exports what it did as JSON lines with
Sysmon's field names and EventIDs (``Channel: DocuTraceX/Dynamic``, ``TimeIsSimulated: true``). Each line is
turned into the same record an EVTX gives (System + EventData) and normalised like one, on the channel the
event belongs to (Sysmon, PowerShell, Security, System), so the Explorer, the timeline and the Sigma rules work on
it next to a case's real EVTX.

Times are emulated: every event of a run gets the run's time plus its ``Sequence`` in milliseconds (the order is
right, the time of day is not); ``extra`` keeps ``TimeIsSimulated``, ``RunId`` and ``Tool`` to tell them apart.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Iterator, Optional

from .evtx_parse import normalize
from .schema import Event

CHANNEL = "DocuTraceX/Dynamic"
HOST = "docutracex-sandbox"
_SYSMON = ("Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon")
_CHANNELS = {4104: ("Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-PowerShell"),
             4698: ("Security", "Microsoft-Windows-Security-Auditing"),
             7045: ("System", "Service Control Manager")}
_META = {"UtcTime", "TimeIsSimulated", "Channel", "RunId", "Tool", "Sequence", "TraceIndex", "EventID", "Event",
         "Tags"}
_BASE = datetime(2000, 1, 1)


def is_dtx_timeline(path: str) -> bool:
    """A ``.jsonl`` whose first record is a DocuTraceX Dynamic event."""
    if not path.lower().endswith((".jsonl", ".ndjson")):
        return False
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.strip():
                    return json.loads(line).get("Channel") == CHANNEL
    except (OSError, ValueError, AttributeError):
        return False
    return False


def _time(v: Optional[str]) -> datetime:
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")).replace(tzinfo=None)
    except (TypeError, ValueError):
        return _BASE


def to_record(d: dict) -> dict:
    """One timeline line → an EVTX-shaped record (Event.System / Event.EventData)."""
    eid = int(d.get("EventID") or 0)
    channel, provider = _CHANNELS.get(eid, _SYSMON)
    seq = int(d.get("Sequence") or 0)
    ts = _time(d.get("UtcTime")) + timedelta(milliseconds=seq)
    data = {k: v for k, v in d.items() if k not in _META and v not in (None, "")}
    sample = data.pop("Image", "") or ""
    if eid == 1:                                   # the process it starts: TargetImage, else the command's program
        cmd = str(data.get("CommandLine") or "")
        first = cmd.strip().split('"')[1] if cmd.strip().startswith('"') else (cmd.split() or [""])[0]
        data["Image"] = data.pop("TargetImage", "") or first
        data["ParentImage"] = sample
    elif sample:
        data["Image"] = sample
    if eid == 4104:
        data.setdefault("ScriptBlockText", data.get("Source") or data.get("ScriptBlockFile") or "")
    data.update(TimeIsSimulated=True, RunId=d.get("RunId") or "", Tool=d.get("Tool") or "")
    if d.get("Tags"):
        data["Tags"] = ",".join(d["Tags"])
    return {"Event": {"System": {"Provider": {"#attributes": {"Name": provider}}, "EventID": eid,
                                 "TimeCreated": {"#attributes": {"SystemTime": ts.isoformat() + "Z"}},
                                 "EventRecordID": seq, "Channel": channel, "Computer": HOST, "Level": 4},
                      "EventData": data}}


def iter_dtx(path: str) -> Iterator[Event]:
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if not isinstance(d, dict) or d.get("Channel") != CHANNEL:
                continue
            ev = normalize(to_record(d), src_file=path)
            if ev is not None:
                yield ev


def count_lines(path: str) -> int:
    with open(path, encoding="utf-8", errors="replace") as f:
        return sum(1 for line in f if line.strip())
