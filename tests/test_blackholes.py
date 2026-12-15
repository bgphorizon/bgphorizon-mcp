"""blackholes: argument checks, the per-block rollup and the truncation warnings."""

import asyncio
import json

import pytest
from mcp.server.fastmcp import FastMCP

from bgphorizon_mcp.tools.blackholes import block_of, register_blackhole_tools, rollup


def _route(cidr, origin=219289, first="2026-12-02T16:22:33Z", last="2026-12-02T16:24:28Z", comms=("65535:666",)):
    ip, ln = cidr.split("/")
    return {"prefix": ip, "prefix_len": int(ln), "cidr": cidr, "origin_as": origin, "communities": list(comms),
            "first_seen": first, "last_seen": last, "sessions": 3}


class FakeClient:
    def __init__(self, routes, total=None):
        self.routes, self.total, self.calls = routes, total, []

    def _resp(self, **extra):
        return {**extra, "start": "2026-09-04T12:00:00Z", "end": "2026-12-03T12:00:00Z", "days": 90,
                "routes": self.routes, "total": self.total if self.total is not None else len(self.routes),
                "note": "coverage note"}

    def prefix_blackholes(self, prefix, **p):
        self.calls.append(("prefix", prefix, p))
        return self._resp(cidr="39.109.50.0/24")

    def asn_blackholes(self, asn, **p):
        self.calls.append(("asn", asn, p))
        return self._resp(asn=asn)


def call(client, args):
    mcp = FastMCP(name="test")
    register_blackhole_tools(mcp, client)
    result = asyncio.run(mcp.call_tool("blackholes", args))
    payload = result[1] if isinstance(result, tuple) else result
    if isinstance(payload, dict) and "result" in payload:
        payload = payload["result"]
    if isinstance(payload, list) and payload and hasattr(payload[0], "text"):
        payload = json.loads(payload[0].text)
    return payload


def test_block_of():
    assert block_of("39.109.50.35/32") == "39.109.50.0/24"
    assert block_of("192.0.2.0/24") == "192.0.2.0/24"
    assert block_of("10.0.0.0/16") == "10.0.0.0/16"
    assert block_of("2001:db8:1:2::5/128") == "2001:db8:1::/48"
    assert block_of("2001:db8::/32") == "2001:db8::/32"


def test_rollup_groups_blocks_origins_communities():
    routes = [_route(f"39.109.50.{i}/32", first=f"2026-12-02T16:22:{i:02d}Z", last=f"2026-12-02T17:00:{i:02d}Z")
              for i in range(3)]
    routes.append(_route("198.51.100.7/32", origin=64500, comms=("64500:666",)))
    r = rollup(routes)
    assert r["blocks"][0] == {"block": "39.109.50.0/24", "routes": 3, "origins": [219289],
                              "first_seen": "2026-12-02T16:22:00Z", "last_seen": "2026-12-02T17:00:02Z"}
    assert r["blocks"][1]["block"] == "198.51.100.0/24"
    assert r["origins"] == [{"asn": 219289, "routes": 3}, {"asn": 64500, "routes": 1}]
    assert r["communities"] == {"65535:666": 3, "64500:666": 1}


def test_prefix_call_passes_window():
    c = FakeClient([_route("39.109.50.35/32")])
    out = call(c, {"prefix": "39.109.50.0/24", "start": "2026-12-02", "end": "2026-12-02T18:00:00Z"})
    assert c.calls == [("prefix", "39.109.50.0/24",
                        {"start_date": "2026-12-02", "end_date": "2026-12-02T18:00:00Z", "limit": 1000})]
    assert out["prefix"] == "39.109.50.0/24" and out["total"] == 1 and out["block_count"] == 1
    assert out["warnings"] == []


def test_asn_call_and_empty_result_warns():
    c = FakeClient([])
    out = call(c, {"asn": 219289})
    assert c.calls[0][0:2] == ("asn", 219289)
    assert out["asn"] == 219289 and out["routes"] == []
    assert [w["code"] for w in out["warnings"]] == ["coverage"]


def test_truncation_warnings():
    routes = [_route(f"10.{i // 256}.{i % 256}.1/32") for i in range(300)]
    out = call(FakeClient(routes, total=5000), {"prefix": "10.0.0.0/8", "max_listed": 50})
    codes = [w["code"] for w in out["warnings"]]
    assert codes == ["blackholes_truncated", "blackholes_listed_partially", "blocks_listed_partially"]
    assert len(out["routes"]) == 50 and len(out["blocks"]) == 25 and out["block_count"] == 300


@pytest.mark.parametrize("args", [{}, {"prefix": "192.0.2.0/24", "asn": 1}])
def test_needs_exactly_one_target(args):
    with pytest.raises(Exception, match="exactly one of prefix or asn"):
        call(FakeClient([]), args)
