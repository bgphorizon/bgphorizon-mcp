"""RPKI infrastructure tools (2): repository health and ASPA.

``rpki_repositories`` answers "is the RPKI repository publishing these ROAs up?",
which separates a holder withdrawing its ROAs from a repository outage (the IDNIC
outage of 2026-10-05 removed about 14,700 VRPs for three hours without any holder
changing anything). ``aspa`` reads ASPA records and checks AS paths against them
(draft-ietf-sidrops-aspa-verification).
"""

from __future__ import annotations

import datetime as _dt
from typing import Annotated, Any, Literal, Optional

from mcp.server.fastmcp import FastMCP
from pydantic import Field

from ..client import BGPHorizonClient
from ..common import api_tool, default_window, meta, normalize_asn, warning

# Runs kept when a repository's per-run series is compacted for a model.
RUNS_MAX = 300
# Providers listed per ASPA before the list is cut (the count is always given).
PROVIDERS_MAX = 40
# VRPs and origins listed for one day's repository changes (counts cover all).
CHANGES_VRPS_MAX = 300
CHANGES_ORIGINS_MAX = 50


def _repo_row(r: dict) -> dict:
    """One repository from /rpki/repositories, without the sparkline."""
    sync = r.get("sync") or {}
    row = {
        "repository": r.get("repository"),
        "status": r.get("status"),
        "trust_anchors": r.get("trust_anchors") or [],
        "vrps": r.get("vrps"),
        "baseline_vrps": r.get("baseline_vrps"),
        "change_pct": r.get("change_pct"),
        "min_vrps": r.get("min_vrps"),
        "min_at": r.get("min_at"),
        "incidents": r.get("incidents"),
    }
    if sync:
        row["sync"] = {k: sync.get(k) for k in ("state", "last_synced", "failed_runs") if sync.get(k) is not None}
    if r.get("earliest_expiry"):
        row["earliest_expiry"] = r["earliest_expiry"]
    return row


def compact_runs(runs: list[dict], cap: int = RUNS_MAX) -> tuple[list[dict], int]:
    """Keep the first and last run, every change of sync state, and every run whose
    VRP count moved by at least 1% (or 10 VRPs, whichever is more) from the last run
    kept: the shape of the series without the day-to-day noise of a few VRPs. Then
    cap, keeping the oldest and newest halves. Returns the runs and how many the cap
    dropped."""
    kept: list[dict] = []
    last_v: Optional[int] = None
    last_sync: Optional[str] = None
    for i, r in enumerate(runs):
        v = r.get("vrps") or 0
        moved = last_v is not None and abs(v - last_v) >= max(10, last_v // 100)
        if last_v is None or i == len(runs) - 1 or moved or r.get("sync_state") != last_sync:
            kept.append({k: r[k] for k in ("t", "vrps", "sync_state") if r.get(k) is not None})
            last_v = v
        last_sync = r.get("sync_state")
    dropped = max(0, len(kept) - cap)
    if dropped:
        kept = kept[:cap // 2] + kept[-(cap - cap // 2):]
    return kept, dropped


def _cap_providers(rec: dict) -> dict:
    out = {k: rec.get(k) for k in ("customer_asn", "no_providers", "repository", "ta", "expires") if rec.get(k) is not None}
    ps = rec.get("providers") or []
    out["provider_count"] = len(ps)
    out["providers"] = ps[:PROVIDERS_MAX]
    if len(ps) > PROVIDERS_MAX:
        out["providers_truncated"] = True
    return out


def _cap_change(ch: dict) -> dict:
    """An ASPA change with its full provider list cut to PROVIDERS_MAX (the
    providers added and removed are kept whole)."""
    out = dict(ch)
    ps = ch.get("providers") or []
    if len(ps) > PROVIDERS_MAX:
        out["providers"] = ps[:PROVIDERS_MAX]
        out["provider_count"] = len(ps)
        out["providers_truncated"] = True
    return out


def resolve_repository(client: BGPHorizonClient, name: str, days: int) -> str:
    """An rsync URI as given, or the one repository whose URI contains name."""
    name = name.strip()
    if name.startswith("rsync://"):
        return name
    listing = client.rpki_repositories(days=days, series="false")
    matches = [r["repository"] for r in listing.get("repositories") or []
               if name.lower() in (r.get("repository") or "").lower()]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise ValueError(f"no RPKI repository matches {name!r}; call rpki_repositories without repository for the list")
    raise ValueError(f"{name!r} matches {len(matches)} repositories: {', '.join(matches[:10])}; pass the full rsync URI")


def _aspa_day_change(a: dict) -> dict:
    """An ASPA added, removed or changed in a repository: the providers gained
    and lost, each list cut to PROVIDERS_MAX."""
    before, after = a.get("providers_before") or [], a.get("providers_after") or []
    added = [p for p in after if p not in before]
    removed = [p for p in before if p not in after]
    out = {"change": a.get("change"), "customer_asn": a.get("customer_asn"), "ta": a.get("ta"),
           "provider_count": len(after) if a.get("change") != "removed" else len(before),
           "providers_added": added[:PROVIDERS_MAX], "providers_removed": removed[:PROVIDERS_MAX]}
    if len(added) > PROVIDERS_MAX or len(removed) > PROVIDERS_MAX:
        out["providers_truncated"] = True
    return out


def repository_changes(d: dict) -> dict:
    """One day's changes in a repository, capped for a model."""
    vrps = d.get("vrps") or []
    origins = d.get("by_origin") or []
    total = (d.get("vrps_added") or 0) + (d.get("vrps_removed") or 0)
    warnings: list[dict] = []
    if len(vrps) > CHANGES_VRPS_MAX or d.get("truncated"):
        warnings.append(warning("truncated", f"{min(len(vrps), CHANGES_VRPS_MAX)} of {total} changed VRPs listed (removed first); "
                                             "vrps_added, vrps_removed and by_origin cover all of them."))
    if len(origins) > CHANGES_ORIGINS_MAX:
        warnings.append(warning("truncated", f"{CHANGES_ORIGINS_MAX} of {len(origins)} origin ASNs listed in by_origin, most changes first."))
    if d.get("ongoing"):
        warnings.append(warning("ongoing", "The day is not over: to_run is the latest run, so later runs can change the result."))
    removed = [v for v in vrps if v.get("change") == "removed"]
    return {
        "repository": d.get("repository"),
        "date": d.get("date"),
        "from_run": d.get("from_run"),
        "to_run": d.get("to_run"),
        "ongoing": d.get("ongoing"),
        "vrps_added": d.get("vrps_added"),
        "vrps_removed": d.get("vrps_removed"),
        "removed_still_published_elsewhere": sum(1 for v in removed if v.get("elsewhere")),
        "by_origin": origins[:CHANGES_ORIGINS_MAX],
        "by_origin_total": len(origins),
        "vrps": vrps[:CHANGES_VRPS_MAX],
        "aspa_compared": d.get("aspa_compared"),
        "aspas": [_aspa_day_change(a) for a in d.get("aspas") or []],
        "warnings": warnings + [warning("partial_result", w) for w in d.get("warnings") or []],
        "meta": meta("registry"),
    }


def register_rpki_tools(mcp: FastMCP, client: BGPHorizonClient) -> None:
    # -- rpki_repositories ---------------------------------------------------
    @api_tool(mcp)
    def rpki_repositories(
        repository: Annotated[Optional[str], Field(description="One repository: its rsync URI, or a unique part of it such as 'idnic'")] = None,
        days: Annotated[int, Field(description="Window in days, ending now (1-90)")] = 7,
        status: Optional[Literal["outage", "degraded", "sync_failing", "ok", "inactive"]] = None,
        trust_anchor: Optional[Literal["afrinic", "apnic", "arin", "lacnic", "ripe"]] = None,
        date: Annotated[Optional[str], Field(description="With repository: list the VRPs and ASPAs it added and removed on this UTC day (YYYY-MM-DD, or 'today')")] = None,
    ) -> dict:
        """Health of the RPKI repositories (publication points) that publish ROAs and
        ASPAs. When a repository cannot be fetched, validators keep serving cached
        objects until they expire, then its VRPs vanish and the affected routes turn
        RPKI NotFound (or Invalid, under a covering ROA) without the holders changing
        anything. Use this before reading an RPKI state change as the holder's doing.

        Without `repository`: every repository our validator fetched, worst first, with
        `status` (`outage`: VRPs below half the baseline, the median over the window;
        `degraded`: below 90%; `sync_failing`: counts normal but every fetch has failed for
        2 hours or more, so the VRPs are served from cache until `earliest_expiry`; `ok`; `inactive`: the
        fetch fails and it had no VRPs in the window, so nothing depends on it), the VRP count
        against the baseline, the lowest count in the window and the number of drops
        (`incidents`). Drops of fewer than 10 VRPs are ignored.

        With `repository`: that repository run by run (`runs`, kept where the count moved
        by 1% or 10 VRPs, or the sync state changed), each drop with start, low point and recovery, the origin
        ASNs with the most VRPs there, and during an ongoing drop `missing_origins`: the
        ASNs whose VRPs are gone. `daily_changes` lists the days in the window when VRPs or
        ASPAs were added or removed (the last run of each UTC day against the day before).
        `objects` is the latest run's object counts (valid, invalid, failed parse).
        `parse_failures` (absent when none) counts the runs in the window in which objects
        failed to parse or validate, with the first and last such run and the most of
        each kind in one run. A broken CA can fail only on some runs, so check it even
        when `objects` reads clean: VRPs that vanish while the repository syncs, with
        manifests failing to parse, point to the CAs publishing there, not to holders
        deleting their ROAs.

        With `repository` and `date`: that day's changes in full. `vrps` lists each VRP
        added or removed; `elsewhere` on a removed VRP means another repository still
        publishes it, so route validation did not change, and on an added VRP that it moved
        here from another repository. `by_origin` counts the changes per origin ASN; `aspas`
        lists ASPAs added, removed or with changed providers (from 2026-11-19). Use it to
        name the networks a drop affected.

        Our validator runs about every 40 minutes; counts go back to 2026-08-19, sync
        state to 2026-11-18."""
        days = max(1, min(int(days), 90))
        if repository and date:
            uri = resolve_repository(client, repository, days)
            params: dict[str, Any] = {"limit": 5000}
            if date.strip().lower() not in ("today", "latest"):
                params["date"] = date.strip()
            return repository_changes(client.rpki_repository_changes(uri, **params))
        if repository:
            uri = resolve_repository(client, repository, days)
            d = client.rpki_repository(uri, days=days)
            runs, dropped = compact_runs(d.get("runs") or [])
            warnings: list[dict] = []
            if dropped:
                warnings.append(warning("truncated", f"{dropped} changed runs left out of `runs` (first and last {RUNS_MAX // 2} kept); incidents cover the whole window."))
            out: dict[str, Any] = {
                "repository": d.get("repository"),
                "trust_anchors": d.get("trust_anchors") or [],
                "as_of": d.get("as_of"),
                "window_days": d.get("window_days"),
                "status": d.get("status"),
                "baseline_vrps": d.get("baseline_vrps"),
                "change_pct": d.get("change_pct"),
                "latest": d.get("latest") or [],
                "sync": d.get("sync"),
                "objects": d.get("objects") or {},
                "parse_failures": d.get("parse_failures"),
                "incidents": d.get("incidents") or [],
                "top_origins": (d.get("top_origins") or [])[:10],
                "runs": runs,
                "runs_total": len(d.get("runs") or []),
            }
            out["daily_changes"] = [c for c in d.get("daily_changes") or []
                                    if c.get("vrps_added") or c.get("vrps_removed") or c.get("aspas_added")
                                    or c.get("aspas_removed") or c.get("aspas_changed")]
            if d.get("missing_origins"):
                mo = d["missing_origins"]
                out["missing_origins"] = {"reference_run": mo.get("reference_run"), "total": mo.get("total"),
                                          "origins": (mo.get("origins") or [])[:50]}
            out["warnings"] = warnings
            out["meta"] = meta("registry")
            return out

        d = client.rpki_repositories(days=days, series="false", status=status, ta=trust_anchor)
        rows = [_repo_row(r) for r in d.get("repositories") or []]
        return {
            "as_of": d.get("as_of"),
            "window_days": d.get("window_days"),
            "runs": d.get("runs"),
            "status_counts": d.get("status_counts") or {},
            "trust_anchors": d.get("trust_anchors") or [],
            "unlabelled_vrps": d.get("unlabelled_vrps"),
            "problems": [r for r in rows if r["status"] not in ("ok", "inactive")],
            "repositories": rows,
            "warnings": [],
            "meta": meta("registry", repositories=len(rows)),
        }

    # -- aspa ----------------------------------------------------------------
    @api_tool(mcp)
    def aspa(
        asn: Annotated[Optional[int], Field(description="An ASN: its ASPA, who names it as a provider, and its ASPA history")] = None,
        path: Annotated[Optional[str], Field(description="An AS path to verify, neighbor first, origin last, e.g. '3356 1299 13335'")] = None,
        date: Annotated[Optional[str], Field(description="Verify the path against this day's ASPAs (YYYY-MM-DD) instead of the latest")] = None,
        start: Optional[str] = None,
        end: Optional[str] = None,
        provider: Annotated[Optional[int], Field(description="With neither asn nor path: only changes adding or removing this provider")] = None,
        limit: int = 200,
    ) -> dict:
        """ASPA (Autonomous System Provider Authorization): the upstream providers a
        network publishes in RPKI, which let anyone detect route leaks and forged
        paths by the networks' own declarations.

        With `path`: verifies the AS path (draft-ietf-sidrops-aspa-verification).
        `downstream` is the result for a route received from a provider, which is the
        case for paths seen at route collectors; `upstream` for a route received from a
        customer or peer. `invalid` means the path contradicts a published ASPA (a leak
        or a forged hop, with `reason`); `unknown` means an AS on the path has no ASPA,
        so it cannot be fully checked. `hops` shows each adjacent pair's attestation.

        With `asn`: its ASPA (providers; `no_providers` when it lists only AS0, the
        holder stating it has none), the customers naming it as a provider, and its
        ASPA changes (window `start`/`end`, default the last 90 days).

        With neither: ASPA changes across all networks, day by day (default the last 7
        days), optionally only those adding or removing `provider`.

        History starts 2026-08-19; before 2026-11-18 it comes from rpkiviews' daily
        snapshots. The two validators differ slightly, so changes dated 2026-11-18 can
        reflect the switch (a `source_switch` warning says so)."""
        limit = max(1, min(int(limit), 2000))
        out: dict[str, Any] = {}
        warnings: list[dict] = []
        if path:
            v = client.aspa_verify(path.strip(), date=date)
            down = (v.get("downstream") or {}).get("outcome")
            out["verification"] = {
                "path": v.get("path"),
                "compressed": v.get("compressed"),
                "as_of": v.get("as_of"),
                "downstream": v.get("downstream"),
                "upstream": v.get("upstream"),
                "hops": v.get("hops") or [],
                "aspas": [_cap_providers(a) for a in v.get("aspas") or []],
                "applies": "downstream for paths seen at route collectors (full tables from providers); "
                           "upstream for routes received from customers or peers",
            }
            if down == "invalid":
                warnings.append(warning("aspa_invalid", "The path contradicts published ASPAs as seen from a provider: "
                                        "a route leak or a forged hop. Check `reason` and `hops` before naming a culprit."))
        if asn is not None:
            a = client.aspa_asn(normalize_asn(asn), days=_days_back(start))
            po = a.get("provider_of") or {}
            out["asn"] = {
                "asn": a.get("asn"),
                "as_of": a.get("as_of"),
                "has_aspa": a.get("has_aspa"),
                "aspa": _cap_providers(a["aspa"]) if a.get("aspa") else None,
                "provider_of": {"total": po.get("total", 0), "customers": (po.get("customers") or [])[:100]},
                "history": [_cap_change(h) for h in a.get("history") or [] if not end or h.get("date", "") <= end[:10]][:limit],
            }
        if not path and asn is None:
            s, e = default_window(start, end, days=7)
            c = client.aspa_changes(**{"from": s, "to": e, "provider": provider, "limit": limit})
            out["changes"] = {
                "from": c.get("from"), "to": c.get("to"), "total": c.get("total"),
                "counts": c.get("counts") or {}, "changes": [_cap_change(x) for x in c.get("changes") or []],
            }
        out["warnings"] = warnings
        out["meta"] = meta("registry")
        return out


def _days_back(start: Optional[str]) -> int:
    """The /aspa/asn window, which always ends today, reaching back to start
    (default 90 days). History after `end` is filtered by the caller."""
    if not start:
        return 90
    try:
        s = _dt.date.fromisoformat(start[:10])
    except ValueError as exc:
        raise ValueError("start must be a date like 2026-10-05") from exc
    return max(1, min((_dt.date.today() - s).days + 1, 365))
