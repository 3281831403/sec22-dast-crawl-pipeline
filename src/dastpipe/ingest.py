"""Intake for raw 动态爬取探测 output.

The collector hands over one text line per event, six pipe separated segments:
timestamp, 主机, severity, 路径, 状态码 and 横幅.  Every segment is validated
against the same grammar the independent reference reader uses, so a line the
reference would skip is rejected here and never reaches the index or any hit.

Accepted records keep their input order and receive sequential ``id`` values
(0, 1, 2, ...) counting only accepted lines; those ids are the identity the
retrieval answers are judged by.  Rejections are counted under stable reason
codes whose totals always add up to the rejected line count.

Work accounting (abstract units via :class:`dastpipe.Meter`): one unit per raw
line inspected; the index stage charges one unit per accepted record filed, so
the 400/20 batch costs exactly 400 + 380 = 780 build units.
"""

from __future__ import annotations

import re

from . import Meter

LEVELS = ("trivial", "minor", "major", "blocker")
RANK = {name: position for position, name in enumerate(LEVELS)}

TS_MIN = 1_600_000_000
TS_MAX = 1_900_000_000
MSG_MAX = 120
PATH_MAX = 100
STATUS_MIN = 100
STATUS_MAX = 599

_TS = re.compile(r"[0-9]{10}\Z")
_KEY = re.compile(r"[a-z0-9][a-z0-9.-]{2,38}\.[a-z]{2,6}\Z")
_PATH = re.compile(r"/[A-Za-z0-9._~/-]{0,99}\Z")
_STATUS = re.compile(r"[0-9]{1,6}\Z")

# Stable rejection codes.  Their counters are the ``reject_reasons`` panel and
# the codes are reported in first-failure field order.
REASON_BAD_FIELDS = "bad_fields"
REASON_BAD_TIMESTAMP = "bad_timestamp"
REASON_BAD_HOST = "bad_host"
REASON_BAD_SEVERITY = "bad_severity"
REASON_BAD_PATH = "bad_path"
REASON_BAD_STATUS = "bad_status"
REASON_BAD_BANNER = "bad_banner"


def clean_message(message):
    """Collapse runs of whitespace inside a message."""
    return " ".join(message.split())


def validate_line(line):
    """Validate one raw line.

    Returns ``(record, None)`` for an accepted line (canonical lower-cased
    severity and numeric timestamp/status), or ``(None, reason_code)`` for a
    rejected one.  The accepted record carries no final ``id`` yet when this
    is called outside :func:`parse_lines`; the caller assigns acceptance ids.
    """
    if not isinstance(line, str):
        return None, REASON_BAD_FIELDS

    text = line.strip()
    parts = text.split("|")
    if len(parts) != 6:
        return None, REASON_BAD_FIELDS

    ts_text, key, severity_text, path, status_text, message_text = parts

    if not _TS.match(ts_text):
        return None, REASON_BAD_TIMESTAMP
    timestamp = int(ts_text)
    if not TS_MIN <= timestamp <= TS_MAX:
        return None, REASON_BAD_TIMESTAMP

    if not _KEY.match(key):
        return None, REASON_BAD_HOST

    severity = severity_text.lower()
    if severity not in RANK:
        return None, REASON_BAD_SEVERITY

    if not _PATH.match(path) or len(path) > PATH_MAX:
        return None, REASON_BAD_PATH

    if not _STATUS.match(status_text):
        return None, REASON_BAD_STATUS
    status = int(status_text)
    if not STATUS_MIN <= status <= STATUS_MAX:
        return None, REASON_BAD_STATUS

    banner = clean_message(message_text)
    if not banner or len(banner) > MSG_MAX:
        return None, REASON_BAD_BANNER

    return (
        {
            "ts": timestamp,
            "host": key,
            "severity": severity,
            "path": path,
            "status": status,
            "banner": banner,
        },
        None,
    )


def parse_lines(lines, meter=None):
    """Split and validate raw lines into records.

    Returns ``(records, reasons)``.  ``reasons`` maps a short code to the
    number of lines dropped for it; record ids are assigned in acceptance
    order starting at 0.
    """
    meter = meter if meter is not None else Meter()
    records = []
    reasons = {}
    for line in lines:
        meter.charge(1)
        record, reason = validate_line(line)
        if reason is not None:
            reasons[reason] = reasons.get(reason, 0) + 1
            continue
        record["id"] = len(records)
        records.append(record)
    return records, reasons
