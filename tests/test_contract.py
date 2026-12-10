"""Contract checks for the requirements beyond the public shape tests.

These mirror the task brief's finishing conditions: strict rejection of every
malformed segment/condition, exact reference ordering, compact deterministic
round-trippable index bytes, cache capacity robustness (0/1/3/8), caller
mutation isolation and the large-scale counts.  The quantitative budgets are
measured by ``tools/bench.py``; here we pin the behaviour behind them.
"""

from __future__ import annotations

import json
import random
import re
import sys
from pathlib import Path

import pytest

from dastpipe import Meter, index, pipeline
from dastpipe.cache import Cache
from dastpipe import query as query_mod

LEVELS = ("trivial", "minor", "major", "blocker")
KEYS = (
    "shop.example.com", "api.example.com", "auth.example.com", "cdn.example.net",
    "mail.example.org", "docs.example.io", "admin.example.co", "static.example.dev",
    "app.example.com", "beta.example.net", "edge.example.org", "img.example.dev",
)
E1S = ("/index", "/login", "/api/v2/users", "/api/v2/orders", "/admin",
       "/static/main.css", "/search", "/checkout")
MSGS = ("跳转", "登录页", "目录", "上传点", "接口", "旧版本", "错误页", "默认页")
WEIGHTS = (0.35, 0.35, 0.2, 0.1)
RANK = {name: position for position, name in enumerate(LEVELS)}
KEY = "host"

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
        lines.append(row(stamp, rng.choice(KEYS), level, rng.choice(E1S),
                          str(rng.choice((200, 301, 403, 404, 500))),
                          "%s %s" % (rng.choice(MSGS), rng.choice(MSGS))))
    return lines


def bad_lines():
    good = row(1700000000, KEYS[0], LEVELS[0], E1S[0], "200", "clean text")
    return [
        "not-a-log-line",
        good.rsplit("|", 1)[0],
        good + "|extra",
        row(170000000, KEYS[0], LEVELS[0], E1S[0], "200", "clean text"),
        row(1500000000, KEYS[0], LEVELS[0], E1S[0], "200", "clean text"),
        row(1700000000, KEYS[0], "fatal", E1S[0], "200", "clean text"),
        row(1700000000, "bad host", LEVELS[0], E1S[0], "200", "clean text"),
        row(1700000000, KEYS[0], LEVELS[0], "path/without/slash", "200", "clean text"),
        row(1700000000, KEYS[0], LEVELS[0], E1S[0], "200", ""),
        row(1700000000, KEYS[0], LEVELS[0], E1S[0], "200", "x" * 121),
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
        if not _E1.match(e1) or len(e1) > 100:
            continue
        if not _E2.match(e2):
            continue
        if not 100 <= int(e2) <= 599:
            continue
        msg = " ".join(msg.split())
        if not msg or len(msg) > 120:
            continue
        records.append({"id": len(records), "ts": int(ts_text), KEY: key,
                        "severity": level, "path": e1})
    return records


def reference_hits(records, spec):
    floor = RANK[spec["min_severity"]]
    hits = [
        {"id": r["id"], "ts": r["ts"], KEY: r[KEY], "severity": r["severity"], "path": r["path"]}
        for r in records
        if r[KEY] == spec[KEY] and RANK[r["severity"]] >= floor
    ]
    hits.sort(key=lambda item: (-item["ts"], item["id"]))
    return hits[: spec["limit"]]


def make_specs(seed, n, limit=5):
    rng = random.Random(seed)
    return [{KEY: rng.choice(KEYS), "min_severity": rng.choice(LEVELS), "limit": limit}
            for _ in range(n)]


def batch_with_rejects(seed, total, bad):
    good = make_lines(seed, total - bad)
    noisy = bad_lines() * (bad // len(bad_lines()))
    half = len(good) // 2
    return good[:half] + noisy + good[half:]


def test_main_batch_counts_reasons_and_exact_order():
    lines = batch_with_rejects(21, 400, 20)
    ref = parse_reference(lines)
    meter = Meter()
    state = pipeline.build(lines, capacity=8, meter=meter)
    report = pipeline.summarize(state)
    assert report["accepted"] == 380
    assert report["rejected"] == 20
    assert report["records"] == 380
    assert sum(report["reject_reasons"].values()) == 20
    assert meter.ops <= 819
    assert len(report) == 11
    assert report["version"] == "1"
    assert report["hosts"] == 12
    specs = make_specs(31, 40)
    for spec in specs:
        got = pipeline.search(state, spec)["hits"]
        assert got == reference_hits(ref, spec)


def test_limit_one_exact_and_ops_budget():
    lines = batch_with_rejects(21, 400, 20)
    ref = parse_reference(lines)
    state = pipeline.build(lines, capacity=8)
    specs = make_specs(32, 40, limit=1)
    for spec in specs:
        assert pipeline.search(state, spec)["hits"] == reference_hits(ref, spec)
    assert state["meter"].ops <= 1193


def test_second_pass_cheap_and_identical():
    lines = batch_with_rejects(21, 400, 20)
    state = pipeline.build(lines, capacity=8)
    warm = [{KEY: KEYS[p % 4], "min_severity": LEVELS[p % 4], "limit": 5} for p in range(8)]
    before = state["meter"].ops
    first = [pipeline.search(state, sp)["hits"] for sp in warm]
    cost1 = state["meter"].ops - before
    before = state["meter"].ops
    second = [pipeline.search(state, sp)["hits"] for sp in warm]
    cost2 = state["meter"].ops - before
    assert first == second
    assert cost2 <= 0.05 * cost1


def test_serialization_roundtrip_twenty_conditions_and_canonical_bytes():
    lines = batch_with_rejects(21, 400, 20)
    ref = parse_reference(lines)
    state = pipeline.build(lines, capacity=8)
    data = index.serialize(state["index"])
    assert len(data) <= 6086
    restored = index.deserialize(data)
    assert index.serialize(restored) == data
    specs = make_specs(41, 20)
    for spec in specs:
        before = query_mod.run(state["index"], Cache(8), spec)
        after = query_mod.run(restored, Cache(8), spec)
        assert before == after == reference_hits(ref, spec)
    one = pipeline.build(make_lines(23, 400), capacity=8)
    two = pipeline.build(make_lines(23, 400), capacity=8)
    assert index.serialize(one["index"]) == index.serialize(two["index"])
    assert pipeline.text(one) == pipeline.text(two)
    assert json.loads(pipeline.text(one))["accepted"] == 400


@pytest.mark.parametrize("capacity", [0, 1, 3, 8])
def test_capacity_slots_shuffled_arrival_and_mutation_isolation(capacity):
    lines = batch_with_rejects(21, 400, 20)
    ref = parse_reference(lines)
    specs = make_specs(55, 60)
    rng = random.Random(99)
    state = pipeline.build(lines, capacity=capacity)
    order = list(range(len(specs)))
    rng.shuffle(order)
    for i in order:
        spec = specs[i]
        answer = pipeline.search(state, spec)
        assert answer["ok"] is True
        assert answer["hits"] == reference_hits(ref, spec)
        # mutate the caller-owned result in every possible way
        answer["hits"].append({"id": -1, "ts": 0, "host": "x",
                               "severity": "blocker", "path": "/x"})
        if answer["hits"]:
            answer["hits"][0]["id"] = -2
    assert len(state["cache"]) <= capacity if capacity > 0 else len(state["cache"]) == 0
    # conclusions after all the mutation are still the truth
    for spec in specs:
        assert pipeline.search(state, spec)["hits"] == reference_hits(ref, spec)


def test_twenty_four_malformed_all_rejected_and_invisible():
    bad24 = bad_lines() * 2 + [
        "also-bad-line",
        "a|b|c",
        row(1700000000, "bad host", LEVELS[0], E1S[0], "200", "ok"),
        row(1700000000, KEYS[0], "weird", E1S[0], "200", "ok"),
    ]
    assert len(bad24) == 24
    state = pipeline.build(bad24)
    report = pipeline.summarize(state)
    assert report["accepted"] == 0
    assert report["rejected"] == 24
    assert sum(report["reject_reasons"].values()) == 24
    for host in KEYS:
        for sev in LEVELS:
            answer = pipeline.search(state, {KEY: host, "min_severity": sev, "limit": 10})
            assert answer["ok"] is True
            assert answer["hits"] == []


def test_bad_conditions_rejected_without_state_perturbation():
    state = pipeline.build(make_lines(22, 60), capacity=8)
    text_before = pipeline.text(state)
    bytes_before = index.serialize(state["index"])
    report_before = pipeline.summarize(state)
    bad = [
        {KEY: "bad host", "min_severity": LEVELS[0], "limit": 5},
        {KEY: KEYS[0], "min_severity": "fatal", "limit": 5},
        {KEY: KEYS[0], "min_severity": LEVELS[0], "limit": 0},
        {KEY: KEYS[0], "min_severity": LEVELS[0], "limit": 99},
        {KEY: "", "min_severity": LEVELS[0], "limit": 5},
        {KEY: 7, "min_severity": LEVELS[0], "limit": 5},
        {KEY: KEYS[0], "min_severity": LEVELS[0]},
        {KEY: KEYS[0], "min_severity": LEVELS[0], "limit": 5, "extra": 1},
        {KEY: KEYS[0], "min_severity": LEVELS[0], "limit": True},
        "not a condition",
    ]
    for spec in bad:
        answer = pipeline.search(state, spec)
        assert answer["ok"] is False
    assert pipeline.text(state) == text_before
    assert index.serialize(state["index"]) == bytes_before
    report_after = pipeline.summarize(state)
    for field in ("requests", "hits", "rejected", "accepted", "cache_hits", "cache_misses"):
        assert report_after[field] == report_before[field]


def test_large_scale_counts_exactness_and_ops():
    lines = batch_with_rejects(71, 4000, 200)
    ref = parse_reference(lines)
    state = pipeline.build(lines, capacity=8)
    report = pipeline.summarize(state)
    assert report["accepted"] == 3800
    assert report["rejected"] == 200
    assert sum(report["reject_reasons"].values()) == 200
    specs = make_specs(201, 400)
    for spec in specs:
        assert pipeline.search(state, spec)["hits"] == reference_hits(ref, spec)
    assert state["meter"].ops <= 113677
