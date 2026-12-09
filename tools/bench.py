"""Print the current value of every counted target next to its threshold.

Run from the repository root::

    python tools/bench.py

The batch is generated here, so the numbers move only when the implementation
moves.  Every line is one target: current value, comparison, threshold, verdict.
"""

from __future__ import annotations

import gc
import random
import re
import sys
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dastpipe import Meter, index, pipeline  # noqa: E402

LEVELS = ("trivial", "minor", "major", "blocker")
KEYS = (('shop.example.com', 'api.example.com', 'auth.example.com', 'cdn.example.net', 'mail.example.org', 'docs.example.io', 'admin.example.co', 'static.example.dev', 'app.example.com', 'beta.example.net', 'edge.example.org', 'img.example.dev'))
E1S = (('/index', '/login', '/api/v2/users', '/api/v2/orders', '/admin', '/static/main.css', '/search', '/checkout'))
E2S = (())
MSGS = (('跳转', '登录页', '目录', '上传点', '接口', '旧版本', '错误页', '默认页'))
WEIGHTS = (0.35, 0.35, 0.2, 0.1)
RANK = {name: position for position, name in enumerate(LEVELS)}

MSG_MAX = 120
E1_MAX = 100
E2_OK = "200"
BAD_KEYS = (('bad host', 'x', ''))
BAD_E1 = (('path/without/slash', '/bad path', ''))
BAD_E2 = (('99', '600', 'oops'))
KEY = "host"
E1 = "path"

CORPUS = 400
BATCH_BAD = 20
QUERIES = 40
CAPACITY = 8

LARGE_CORPUS = 4000
LARGE_BAD = 200
LARGE_QUERIES = 400

ACC_MIN = 0.98
QUERY_OPS_MAX = 1147
QUERY_OPS_ONE_MAX = 1193
WARM_RATIO_MAX = 0.05
INDEX_BYTES_MAX = 6086
BUILD_OPS_MAX = 819
LARGE_QUERY_OPS_MAX = 113677
LARGE_MEMORY_MAX = 2619000
ACCEPTED_EXPECT = CORPUS - BATCH_BAD

_TS = re.compile(r"[0-9]{10}\Z")
_KEY = re.compile(r"[a-z0-9][a-z0-9.-]{2,38}\.[a-z]{2,6}\Z")
_E1 = re.compile(r"/[A-Za-z0-9._~/-]{0,99}\Z")
_E2 = re.compile(r"[0-9]{1,6}\Z")


def row(ts, key, level, e1, e2, msg):
    return "%s|%s|%s|%s|%s|%s" % (ts, key, level, e1, e2, msg)


def make_lines(seed, n):
    rng = random.Random(seed)
    stamp = 1700000000
    lines = []
    for _ in range(n):
        stamp += rng.randint(17, 57)
        level = rng.choices(LEVELS, weights=WEIGHTS)[0]
        if rng.random() < 0.15:
            level = level.upper()
        key = rng.choice(KEYS)
        if False and rng.random() < 0.15:
            key = key.upper()
        e1 = rng.choice(E1S)
        e2 = str(rng.choice((200, 301, 403, 404, 500)))
        msg = "%s %s" % (rng.choice(MSGS), rng.choice(MSGS))
        lines.append(row(stamp, key, level, e1, e2, msg))
    return lines


def bad_lines():
    good = row(1700000000, KEYS[0], LEVELS[0], E1S[0], E2_OK, "clean text")
    return [
        "not-a-log-line",
        good.rsplit("|", 1)[0],
        good + "|extra",
        row(170000000, KEYS[0], LEVELS[0], E1S[0], E2_OK, "clean text"),
        row(1500000000, KEYS[0], LEVELS[0], E1S[0], E2_OK, "clean text"),
        row(1700000000, KEYS[0], "fatal", E1S[0], E2_OK, "clean text"),
        row(1700000000, BAD_KEYS[0], LEVELS[0], E1S[0], E2_OK, "clean text"),
        row(1700000000, KEYS[0], LEVELS[0], BAD_E1[0], E2_OK, "clean text"),
        row(1700000000, KEYS[0], LEVELS[0], E1S[0], E2_OK, ""),
        row(1700000000, KEYS[0], LEVELS[0], E1S[0], E2_OK, "x" * (MSG_MAX + 1)),
    ]


def parse_reference(lines):
    records = []
    for line in lines:
        parts = line.strip().split("|")
        if len(parts) != 6:
            continue
        ts_text, key, level, e1, e2, msg = parts
        if not _TS.match(ts_text):
            continue
        if not 1600000000 <= int(ts_text) <= 1900000000:
            continue

        if not _KEY.match(key):
            continue
        level = level.lower()
        if level not in RANK:
            continue
        if not _E1.match(e1) or len(e1) > E1_MAX:
            continue
        if not _E2.match(e2):
            continue
        e2_value = int(e2)
        if not 100 <= e2_value <= 599:
            continue
        msg = " ".join(msg.split())
        if not msg or len(msg) > MSG_MAX:
            continue
        records.append(
            {
                "id": len(records),
                "ts": int(ts_text),
                KEY: key,
                "severity": level,
                E1: e1,
            }
        )
    return records


def reference_hits(records, spec):
    floor = RANK[spec["min_severity"]]
    hits = [
        {"id": r["id"], "ts": r["ts"], KEY: r[KEY], "severity": r["severity"], E1: r[E1]}
        for r in records
        if r[KEY] == spec[KEY] and RANK[r["severity"]] >= floor
    ]
    hits.sort(key=lambda item: (-item["ts"], item["id"]))
    return hits[: spec["limit"]]


def make_specs(seed, n, limit=5):
    rng = random.Random(seed)
    return [
        {KEY: rng.choice(KEYS), "min_severity": rng.choice(LEVELS), "limit": limit}
        for _ in range(n)
    ]


def f1(got, want):
    got_ids = {hit["id"] for hit in got}
    want_ids = {hit["id"] for hit in want}
    if not want_ids:
        return 1.0 if not got_ids else 0.0
    if not got_ids:
        return 0.0
    common = len(got_ids & want_ids)
    if not common:
        return 0.0
    precision = common / len(got_ids)
    recall = common / len(want_ids)
    return 2 * precision * recall / (precision + recall)


def batch_with_rejects(seed, total, bad):
    good = make_lines(seed, total - bad)
    half = len(good) // 2
    noisy = bad_lines() * (bad // len(bad_lines()))
    return good[:half] + noisy + good[half:]


def rows():
    out = []
    random.seed(20261119)
    lines = batch_with_rejects(21, CORPUS, BATCH_BAD)
    reference = parse_reference(lines)

    build_meter = Meter()
    state = pipeline.build(lines, capacity=CAPACITY, meter=build_meter)
    out.append(("ingest+build ops", build_meter.ops, "<=", BUILD_OPS_MAX))

    report = pipeline.summarize(state)
    out.append(("accepted count", report["accepted"], "==", ACCEPTED_EXPECT))

    data = index.serialize(state["index"])
    out.append(("serialized bytes", len(data), "<=", INDEX_BYTES_MAX))

    specs = make_specs(31, QUERIES)
    scores = []
    for spec in specs:
        got = pipeline.search(state, spec)["hits"]
        scores.append(f1(got, reference_hits(reference, spec)))
    out.append(("mean f1", round(sum(scores) / len(scores), 4), ">=", ACC_MIN))

    state2 = pipeline.build(lines, capacity=CAPACITY)
    for spec in specs:
        pipeline.search(state2, spec)
    out.append(("query ops (40)", state2["meter"].ops, "<=", QUERY_OPS_MAX))

    state3 = pipeline.build(lines, capacity=CAPACITY)
    for spec in make_specs(32, QUERIES, limit=1):
        pipeline.search(state3, spec)
    out.append(("query ops (limit 1)", state3["meter"].ops, "<=", QUERY_OPS_ONE_MAX))

    large_lines = batch_with_rejects(71, LARGE_CORPUS, LARGE_BAD)
    large_reference = parse_reference(large_lines)
    large_state = pipeline.build(large_lines, capacity=CAPACITY)
    large_specs = make_specs(201, LARGE_QUERIES)
    large_scores = [
        f1(pipeline.search(large_state, spec)["hits"], reference_hits(large_reference, spec))
        for spec in large_specs
    ]
    out.append(("10x mean f1", round(sum(large_scores) / len(large_scores), 4), ">=", ACC_MIN))
    out.append(("10x query ops", large_state["meter"].ops, "<=", LARGE_QUERY_OPS_MAX))

    memory_lines = batch_with_rejects(72, LARGE_CORPUS, LARGE_BAD)
    memory_specs = make_specs(202, LARGE_QUERIES)
    gc.collect()
    tracemalloc.start()
    memory_state = pipeline.build(memory_lines, capacity=CAPACITY)
    for spec in memory_specs[:100]:
        pipeline.search(memory_state, spec)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    out.append(("10x peak memory", peak, "<=", LARGE_MEMORY_MAX))

    state4 = pipeline.build(lines, capacity=CAPACITY)
    warm_specs = [
        {KEY: KEYS[position % 4], "min_severity": LEVELS[position % len(LEVELS)], "limit": 5}
        for position in range(8)
    ]
    before = state4["meter"].ops
    first = [pipeline.search(state4, spec)["hits"] for spec in warm_specs]
    first_cost = state4["meter"].ops - before
    before = state4["meter"].ops
    second = [pipeline.search(state4, spec)["hits"] for spec in warm_specs]
    second_cost = state4["meter"].ops - before
    ratio = 1.0 if not first_cost else second_cost / first_cost
    out.append(("warm/cold ops ratio", round(ratio, 3), "<=", WARM_RATIO_MAX))
    warm_wrong = sum(
        1
        for spec, hits in zip(warm_specs, second)
        if f1(hits, reference_hits(reference, spec)) < 1.0
    )
    out.append(("warm answers wrong", warm_wrong, "==", 0))

    cold = pipeline.build(lines, capacity=CAPACITY)
    mismatches = 0
    for spec in specs[:12]:
        want = reference_hits(reference, spec)
        a = pipeline.search(cold, spec)["hits"]
        b = pipeline.search(cold, spec)["hits"]
        if a != b or f1(a, want) < 1.0:
            mismatches += 1
    out.append(("consistency mismatches", mismatches, "==", 0))

    malformed_state = pipeline.build(bad_lines())
    bad_report = pipeline.summarize(malformed_state)
    out.append(("malformed rejected", bad_report["rejected"], "==", 10))

    probe = pipeline.build(make_lines(22, 60), capacity=CAPACITY)
    snapshot = (pipeline.text(probe), index.serialize(probe["index"]))
    leaked = 0
    for spec in (
        {KEY: BAD_KEYS[0], "min_severity": LEVELS[0], "limit": 5},
        {KEY: KEYS[0], "min_severity": "fatal", "limit": 5},
        {KEY: KEYS[0], "min_severity": LEVELS[0], "limit": 0},
        {KEY: KEYS[0], "min_severity": LEVELS[0], "limit": 99},
        {KEY: "", "min_severity": LEVELS[0], "limit": 5},
        {KEY: 7, "min_severity": LEVELS[0], "limit": 5},
        {KEY: KEYS[0], "min_severity": LEVELS[0]},
        {KEY: KEYS[0], "min_severity": LEVELS[0], "limit": 5, "extra": 1},
        {KEY: KEYS[0], "min_severity": LEVELS[0], "limit": True},
        "not a condition",
    ):
        try:
            answer = pipeline.search(probe, spec)
            if answer.get("ok"):
                leaked += 1
        except Exception:
            leaked += 1
    if (pipeline.text(probe), index.serialize(probe["index"])) != snapshot:
        leaked += 1
    out.append(("bad requests accepted", leaked, "==", 0))

    one = pipeline.build(make_lines(23, CORPUS), capacity=CAPACITY)
    two = pipeline.build(make_lines(23, CORPUS), capacity=CAPACITY)
    same_bytes = index.serialize(one["index"]) == index.serialize(two["index"])
    out.append(("identical bytes", 1 if same_bytes else 0, "==", 1))
    same_text = pipeline.text(one) == pipeline.text(two)
    out.append(("identical summary", 1 if same_text else 0, "==", 1))
    return out


def main():
    print("%-24s %14s %5s %-10s %s" % ("target", "value", "", "threshold", "verdict"))
    failures = 0
    try:
        measured = rows()
    except Exception as exc:  # pragma: no cover - the initial build can raise
        print("measurement failed: %r" % (exc,))
        return 1
    for name, value, op, limit in measured:
        if op == "<=":
            ok = value <= limit
        elif op == ">=":
            ok = value >= limit
        else:
            ok = value == limit
        failures += 0 if ok else 1
        print(
            "%-24s %14s %5s %-10s %s"
            % (name, value, "", op + " " + str(limit), "PASS" if ok else "FAIL")
        )
    print("\n%d/%d targets met" % (len(measured) - failures, len(measured)))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
