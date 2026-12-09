"""Intake for raw 动态爬取探测 output.

The collector hands over one text line per event, six pipe separated segments:
timestamp, 主机, severity, 路径, 状态码 and 横幅.  The
collector is supposed to drop most junk upstream, so intake stays forgiving: a
line carrying at least four segments is kept, missing trailing segments are
filled in, extra segments are ignored, and a timestamp that does not parse
becomes 0 rather than costing the whole event.  Downstream stages assume the six
documented segments are present.

Each accepted line is charged one unit for the split plus one unit per segment
normalised, so a normal line costs five units.
"""

from __future__ import annotations

import re

from . import Meter

LEVELS = ("trivial", "minor", "major", "blocker")

_SEVERITY_SEEN = re.compile(r"[A-Za-z]+")


def clean_message(message):
    """Collapse runs of whitespace inside a message."""
    return " ".join(message.split())


def parse_lines(lines, meter=None):
    """Split raw lines into records.

    Returns ``(records, reasons)``.  ``reasons`` maps a short code to the number
    of lines dropped for it; ids are assigned in acceptance order starting at 0.
    """
    meter = meter if meter is not None else Meter()
    records = []
    reasons = {}
    for line in lines:
        meter.charge(1)
        text = line.strip()
        parts = text.split("|")
        if len(parts) < 4:
            reasons["bad_fields"] = reasons.get("bad_fields", 0) + 1
            continue
        meter.charge(2)
        fields = (parts + ["", "", ""])[:6]
        ts_text, key, severity, e1, e2, message = fields
        try:
            stamp = int(ts_text)
        except ValueError:
            stamp = 0
        records.append(
            {
                "id": len(records),
                "ts": stamp,
                "host": key,
                "severity": severity,
                "path": e1,
                "status": int(e2) if e2.isdigit() else 0,
                "banner": clean_message(message),
            }
        )
        meter.charge(2)
    return records, reasons
