"""search: argument checks, parameters passed to the API, counts and paging."""

import asyncio
import json

import pytest
from mcp.server.fastmcp import FastMCP

from bgphorizon_mcp.tools.search import register_search_tools, result_counts

IRR = {
    "query": "RL-925", "parsed_as": "Free text search: RL-925", "start_date": "2026-11-14", "end_date": "2026-12-14",
    "prefixes": [{"cidr": "103.37.0.0/22", "origin_asns": [958], "matched_on": "mnt_by"}],
    "asns": [{"asn": 958, "matched_on": "route origin"}, {"asn": 64013, "matched_on": "as-set member"}],
    "contacts": [], "maintainers": [], "route_sets": [],
    "as_sets": [{"as_set_name": "AS-64013", "members": ["AS64013"], "matched_on": "mnt_by"}],
    "peeringdb": {"networks": [{"asn": 958}], "facilities": [], "exchanges": [], "organizations": [], "contacts": []},
    "pagination": {"offset": 0, "limit": 200, "total": 5, "has_more": False},
    "query_time_ms": 12, "warnings": [],
}


class FakeClient:
    def __init__(self, resp):
        self.resp, self.calls = resp, []

    def search(self, **p):
        self.calls.append(p)
        return self.resp


def call(client, args):
    mcp = FastMCP(name="test")
    register_search_tools(mcp, client)
    result = asyncio.run(mcp.call_tool("search", args))
    payload = result[1] if isinstance(result, tuple) else result
    if isinstance(payload, dict) and "result" in payload:
        payload = payload["result"]
    if isinstance(payload, list) and payload and hasattr(payload[0], "text"):
        payload = json.loads(payload[0].text)
    return payload


def test_irr_defaults_and_counts():
    c = FakeClient(IRR)
    out = call(c, {"query": " RL-925 "})
    assert c.calls == [{"type": "irr", "q": "RL-925", "start_date": None, "end_date": None, "collector_id": None,
                        "limit": 200, "offset": 0}]
    assert out["type"] == "irr" and out["total"] == 5 and out["next_offset"] is None
    assert out["counts"]["prefixes"] == 1 and out["counts"]["asns"] == 2 and out["counts"]["peeringdb_networks"] == 1
    assert [a["matched_on"] for a in out["asns"]] == ["route origin", "as-set member"]
    assert "pagination" not in out and out["warnings"] == []


def test_events_paging_warns_with_next_offset():
    resp = {"query": "asn:13335", "events": [{"prefix": "1.1.1.0"}] * 3,
            "pagination": {"offset": 0, "limit": 3, "total": 10, "has_more": True}}
    c = FakeClient(resp)
    out = call(c, {"query": "asn:13335", "type": "events", "collector_id": "rrc00", "limit": 3, "offset": 6})
    assert c.calls[0]["collector_id"] == "rrc00" and c.calls[0]["offset"] == 6
    assert out["next_offset"] == 9 and out["counts"] == {"events": 3}
    assert [w["code"] for w in out["warnings"]] == ["more_results"]


def test_no_matches_warns():
    out = call(FakeClient({"incidents": [], "pagination": {"total": 0}}),
               {"query": "detection.type:moas_conflict", "type": "detections"})
    assert out["counts"] == {"incidents": 0}
    assert [w["code"] for w in out["warnings"]] == ["no_matches"]


@pytest.mark.parametrize("args", [
    {"query": "  "},
    {"query": "asn:1", "type": "irr", "collector_id": "rrc00"},
])
def test_bad_arguments(args):
    c = FakeClient(IRR)
    with pytest.raises(Exception):
        call(c, args)
    assert c.calls == []


def test_result_counts_tolerates_missing_lists():
    assert result_counts("irr", {})["prefixes"] == 0
    assert result_counts("events", {}) == {"events": 0}
