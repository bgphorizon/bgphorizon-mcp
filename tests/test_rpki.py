"""rpki_repositories, aspa, and the repository fields on the existing RPKI checks."""

import asyncio
import json

import pytest
from mcp.server.fastmcp import FastMCP

from bgphorizon_mcp.tools import _shape
from bgphorizon_mcp.tools.operator import _repository_finding, _roa_repositories
from bgphorizon_mcp.tools.rpki import PROVIDERS_MAX, RUNS_MAX, compact_runs, register_rpki_tools

IDNIC = "rsync://rpki-rsync.idnic.net/repo"
KRILL = "rsync://krill.example.net/repo"


def _repo(uri, status="ok", vrps=100, baseline=100, sync="synced"):
    return {"repository": uri, "host": uri[8:].split("/")[0], "trust_anchors": ["apnic"], "status": status,
            "vrps": vrps, "prefixes": vrps, "origin_asns": 5, "baseline_vrps": baseline, "change_pct": 0,
            "min_vrps": vrps, "min_at": "2026-11-18T00:00:00Z", "incidents": 0,
            "sync": {"state": sync, "last_synced": "2026-11-18T23:37:39Z", "failed_runs": 0}}


class FakeClient:
    def __init__(self):
        self.calls = []

    def rpki_repositories(self, **p):
        self.calls.append(("repositories", p))
        return {"as_of": "2026-11-18T23:37:39Z", "window_days": p.get("days"), "runs": 250,
                "status_counts": {"ok": 1, "outage": 1}, "trust_anchors": [], "unlabelled_vrps": 0,
                "repositories": [_repo(KRILL, "outage", 0, 39, "failed"), _repo(IDNIC, vrps=15497, baseline=15338),
                                 _repo("rsync://krill.other.net/repo")]}

    def rpki_repository(self, repository, **p):
        self.calls.append(("repository", repository, p))
        runs = [{"t": f"2026-10-05T{h:02d}:00:00Z", "vrps": v} for h, v in
                enumerate([14950, 14951, 14949, 11021, 1367, 250, 250, 10033, 14951])]
        return {"repository": repository, "trust_anchors": ["apnic"], "as_of": "2026-10-05T08:00:00Z",
                "window_days": p.get("days"), "status": "ok", "baseline_vrps": 14950, "change_pct": 0,
                "runs": runs, "incidents": [{"start": "2026-10-05T04:00:00Z", "ongoing": False, "min_vrps": 250}],
                "latest": [], "top_origins": [{"asn": a, "vrps": 10} for a in range(20)],
                "objects": {"manifest:valid": 14, "manifest:failed parse": 0},
                "parse_failures": {"runs": 29, "runs_total": 331, "first": "2026-12-14T10:34:43Z",
                                   "last": "2026-12-20T14:41:49Z", "max": {"manifest:failed parse": 8}},
                "missing_origins": {"reference_run": "2026-10-05T03:00:00Z", "total": 80,
                                    "origins": [{"asn": a, "vrps": 1} for a in range(80)]}}

    def aspa_verify(self, as_path, **p):
        self.calls.append(("verify", as_path, p))
        return {"path": as_path, "compressed": [174, 3356, 293, 43], "as_of": "2026-11-18T23:37:39Z",
                "upstream": {"outcome": "unknown", "reason": "AS3356 has no ASPA"},
                "downstream": {"outcome": "invalid", "reason": "ramps apart"},
                "hops": [{"from": 43, "to": 293, "up": "Provider+", "down": "Not Provider+"}],
                "aspas": [{"customer_asn": 14789, "providers": list(range(1, 300))}]}

    def aspa_asn(self, asn, **p):
        self.calls.append(("asn", asn, p))
        return {"asn": asn, "as_of": "2026-11-18T23:37:39Z", "has_aspa": True,
                "aspa": {"customer_asn": asn, "providers": [293]},
                "provider_of": {"total": 300, "customers": list(range(300))},
                "history": [{"date": "2026-11-01", "customer_asn": asn, "change": "providers_changed",
                             "providers": list(range(100)), "providers_added": [7]},
                            {"date": "2026-09-09", "customer_asn": asn, "change": "added", "providers": [293]}]}

    def aspa_changes(self, **p):
        self.calls.append(("changes", p))
        return {"from": p["from"], "to": p["to"], "total": 1, "counts": {"added": 1},
                "changes": [{"date": "2026-11-17", "customer_asn": 1, "change": "added", "providers": [2]}]}


def call(client, name, args):
    mcp = FastMCP(name="test")
    register_rpki_tools(mcp, client)
    result = asyncio.run(mcp.call_tool(name, args))
    payload = result[1] if isinstance(result, tuple) else result
    if isinstance(payload, dict) and "result" in payload:
        payload = payload["result"]
    if isinstance(payload, list) and payload and hasattr(payload[0], "text"):
        payload = json.loads(payload[0].text)
    return payload


def test_list_puts_problems_first_and_drops_sparklines():
    c = FakeClient()
    out = call(c, "rpki_repositories", {"days": 500})
    assert c.calls[0] == ("repositories", {"days": 90, "series": "false", "status": None, "ta": None})
    assert [r["repository"] for r in out["problems"]] == [KRILL]
    assert len(out["repositories"]) == 3 and "series" not in out["repositories"][0]
    assert out["problems"][0]["sync"]["state"] == "failed"


def test_one_repository_by_unique_name():
    c = FakeClient()
    out = call(c, "rpki_repositories", {"repository": "idnic", "days": 2})
    assert c.calls[-1] == ("repository", IDNIC, {"days": 2})
    # The drop and recovery are kept; the 14,950 -> 14,951 noise is not.
    assert [r["vrps"] for r in out["runs"]] == [14950, 11021, 1367, 250, 10033, 14951]
    assert out["runs_total"] == 9
    assert len(out["top_origins"]) == 10
    assert out["missing_origins"]["total"] == 80 and len(out["missing_origins"]["origins"]) == 50
    # Failures seen on some runs are reported even when the latest run reads clean.
    assert out["objects"]["manifest:failed parse"] == 0
    assert out["parse_failures"]["runs"] == 29 and out["parse_failures"]["max"]["manifest:failed parse"] == 8


def test_repository_name_must_be_unique():
    with pytest.raises(Exception, match="matches 2 repositories"):
        call(FakeClient(), "rpki_repositories", {"repository": "krill"})
    with pytest.raises(Exception, match="no RPKI repository matches"):
        call(FakeClient(), "rpki_repositories", {"repository": "nowhere"})


def test_full_uri_is_used_as_given():
    c = FakeClient()
    call(c, "rpki_repositories", {"repository": KRILL})
    assert [x[0] for x in c.calls] == ["repository"]


def test_compact_runs_caps_and_keeps_sync_changes():
    runs = [{"t": str(i), "vrps": 1000 + (i % 2) * 50, "sync_state": "synced"} for i in range(1000)]
    kept, dropped = compact_runs(runs)
    assert len(kept) == RUNS_MAX and dropped == 1000 - RUNS_MAX
    assert kept[0]["t"] == "0" and kept[-1]["t"] == "999"
    kept, _ = compact_runs([{"t": "a", "vrps": 5, "sync_state": "synced"},
                            {"t": "b", "vrps": 5, "sync_state": "failed"},
                            {"t": "c", "vrps": 5, "sync_state": "failed"},
                            {"t": "d", "vrps": 5, "sync_state": "failed"}])
    assert [k["t"] for k in kept] == ["a", "b", "d"]


def test_aspa_path_flags_invalid_and_caps_providers():
    c = FakeClient()
    out = call(c, "aspa", {"path": " 174 3356 293 43 ", "date": "2026-10-01"})
    assert c.calls[0] == ("verify", "174 3356 293 43", {"date": "2026-10-01"})
    v = out["verification"]
    assert v["downstream"]["outcome"] == "invalid"
    assert v["aspas"][0]["provider_count"] == 299 and len(v["aspas"][0]["providers"]) == PROVIDERS_MAX
    assert any(w["code"] == "aspa_invalid" for w in out["warnings"])
    assert "changes" not in out and "asn" not in out


def test_aspa_asn_window_and_caps():
    c = FakeClient()
    out = call(c, "aspa", {"asn": 43, "start": "2026-09-01", "end": "2026-10-31"})
    assert c.calls[0][0:2] == ("asn", 43) and c.calls[0][2]["days"] >= 79
    a = out["asn"]
    assert [h["date"] for h in a["history"]] == ["2026-09-09"]  # 2026-11-01 is after end
    assert a["provider_of"]["total"] == 300 and len(a["provider_of"]["customers"]) == 100
    out = call(FakeClient(), "aspa", {"asn": 43})
    assert out["asn"]["history"][0]["providers_truncated"] and out["asn"]["history"][0]["provider_count"] == 100


def test_aspa_changes_by_default():
    c = FakeClient()
    out = call(c, "aspa", {"provider": 3356, "limit": 5})
    assert c.calls[0][0] == "changes" and c.calls[0][1]["provider"] == 3356 and c.calls[0][1]["limit"] == 5
    assert out["changes"]["total"] == 1


def test_rpki_state_carries_the_repository():
    st = _shape.rpki_state([{"cidr": "10.0.0.0/23", "origin_asn": 0, "max_length": 23, "repository": IDNIC},
                            {"cidr": "10.0.0.0/22", "origin_asn": 9, "max_length": 22}], 64500, 24)
    assert st["state"] == "invalid"
    assert st["covering_roas"][0] == {"cidr": "10.0.0.0/22", "origin_asn": 9, "max_length": 22}
    assert st["covering_roas"][1]["repository"] == IDNIC


def test_health_check_repository_rows_and_finding():
    roas = [{"cidr": "10.0.0.0/24", "repository": KRILL}, {"cidr": "10.0.1.0/24", "repository": KRILL},
            {"cidr": "10.0.2.0/24", "repository": IDNIC}, {"cidr": "10.0.3.0/24"}]
    rows = _roa_repositories(roas, FakeClient().rpki_repositories(days=7))
    assert [(r["repository"], r["roas"], r["status"]) for r in rows] == [(KRILL, 2, "outage"), (IDNIC, 1, "ok")]
    assert rows[0]["sync_state"] == "failed" and "vrps" not in rows[1]
    f = _repository_finding(64500, [r for r in rows if r["status"] != "ok"])
    assert f["check"] == "rpki_repository" and f["severity"] == "high" and f["count"] == 2
    # Without the status call, the counts are still there and nothing is flagged.
    rows = _roa_repositories(roas, RuntimeError("down"))
    assert all("status" not in r for r in rows)
    assert _roa_repositories([{"cidr": "10.0.0.0/24"}], None) is None


class ChangesClient(FakeClient):
    def rpki_repository_changes(self, repository, **p):
        self.calls.append(("repo_changes", repository, p))
        vrps = [{"change": "removed", "prefix": f"10.{i // 256}.{i % 256}.0/24", "max_length": 24,
                 "origin_asn": 64500 + i % 60, "ta": "apnic", "elsewhere": i == 0} for i in range(400)]
        return {"repository": repository, "date": p.get("date", "2026-12-18"), "from_run": "2026-12-17T23:39:03Z",
                "to_run": "2026-12-18T12:49:24Z", "ongoing": "date" not in p, "vrps_added": 0, "vrps_removed": 400,
                "by_origin": [{"asn": 64500 + i, "added": 0, "removed": 7} for i in range(60)],
                "vrps": vrps, "limit": 5000, "truncated": False, "aspa_compared": True,
                "aspas": [{"change": "changed", "customer_asn": 1, "ta": "ripe",
                           "providers_before": [2, 3], "providers_after": [3, 4]}]}


def test_repository_changes_for_a_day():
    c = ChangesClient()
    out = call(c, "rpki_repositories", {"repository": "idnic", "date": "2026-12-17"})
    assert c.calls[-1] == ("repo_changes", IDNIC, {"limit": 5000, "date": "2026-12-17"})
    assert out["vrps_removed"] == 400 and len(out["vrps"]) == 300
    assert out["removed_still_published_elsewhere"] == 1
    assert len(out["by_origin"]) == 50 and out["by_origin_total"] == 60
    assert out["aspas"][0]["providers_added"] == [4] and out["aspas"][0]["providers_removed"] == [2]
    codes = [w["code"] for w in out["warnings"]]
    assert codes.count("truncated") == 2 and "ongoing" not in codes


def test_repository_changes_today_is_ongoing():
    c = ChangesClient()
    out = call(c, "rpki_repositories", {"repository": IDNIC, "date": "today"})
    assert c.calls[-1] == ("repo_changes", IDNIC, {"limit": 5000})
    assert "ongoing" in [w["code"] for w in out["warnings"]]


def test_repository_lists_only_days_with_changes():
    class C(FakeClient):
        def rpki_repository(self, repository, **p):
            d = super().rpki_repository(repository, **p)
            d["daily_changes"] = [{"date": "2026-10-04", "vrps_added": 0, "vrps_removed": 0},
                                  {"date": "2026-10-05", "vrps_added": 0, "vrps_removed": 14700}]
            return d
    out = call(C(), "rpki_repositories", {"repository": IDNIC})
    assert [d["date"] for d in out["daily_changes"]] == ["2026-10-05"]
