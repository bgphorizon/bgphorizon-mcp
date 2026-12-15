"""Blackhole (RTBH) routes tool (1): ``blackholes``.

A blackhole route asks networks to drop all traffic to an address, usually to protect
it during a DDoS. The API lists the ones the public route collectors saw (65535:666 at
any length, or another <asn>:666 on a /32 or /128), inside a prefix or originated by an
ASN. This tool adds a per-block rollup (the /24 or /48 they sit in, the grouping the
blackhole_route detection uses) and per-origin and per-community counts.
"""

from __future__ import annotations

import ipaddress
from typing import Annotated, Any, Optional

from mcp.server.fastmcp import FastMCP
from pydantic import Field

from ..client import BGPHorizonClient
from ..common import api_tool, meta, normalize_asn, warning

# Most routes fetched per call (the API's own cap).
FETCH_MAX = 1000
# Blocks and origins listed in the rollups (counts always cover every fetched route).
ROLLUP_MAX = 25


def block_of(cidr: str) -> str:
    """The /24 (IPv4) or /48 (IPv6) a route sits in, or the route itself when it is
    shorter: the grouping of the blackhole_route detection."""
    net = ipaddress.ip_network(cidr, strict=False)
    width = 24 if net.version == 4 else 48
    if net.prefixlen <= width:
        return str(net)
    return str(net.supernet(new_prefix=width))


def rollup(routes: list[dict]) -> dict:
    """Counts over the fetched routes: per block, per origin, per community."""
    blocks: dict[str, dict] = {}
    origins: dict[int, int] = {}
    communities: dict[str, int] = {}
    for r in routes:
        cidr = r.get("cidr")
        if not cidr:
            continue
        b = blocks.setdefault(block_of(cidr), {"routes": 0, "origins": set(), "first_seen": None, "last_seen": None})
        b["routes"] += 1
        if r.get("origin_as") is not None:
            b["origins"].add(r["origin_as"])
            origins[r["origin_as"]] = origins.get(r["origin_as"], 0) + 1
        fs, ls = r.get("first_seen"), r.get("last_seen")
        # RFC3339 UTC strings from the API compare correctly as text.
        if fs and (b["first_seen"] is None or fs < b["first_seen"]):
            b["first_seen"] = fs
        if ls and (b["last_seen"] is None or ls > b["last_seen"]):
            b["last_seen"] = ls
        for c in r.get("communities") or []:
            communities[c] = communities.get(c, 0) + 1
    block_rows = [
        {"block": k, "routes": v["routes"], "origins": sorted(v["origins"]),
         "first_seen": v["first_seen"], "last_seen": v["last_seen"]}
        for k, v in blocks.items()
    ]
    block_rows.sort(key=lambda x: (-x["routes"], x["block"]))
    return {
        "blocks": block_rows,
        "origins": [{"asn": a, "routes": n} for a, n in sorted(origins.items(), key=lambda kv: (-kv[1], kv[0]))],
        "communities": dict(sorted(communities.items(), key=lambda kv: (-kv[1], kv[0]))),
    }


def register_blackhole_tools(mcp: FastMCP, client: BGPHorizonClient) -> None:
    @api_tool(mcp)
    def blackholes(
        prefix: Annotated[Optional[str], Field(description="A prefix in CIDR notation: the blackhole routes inside it, itself included")] = None,
        asn: Annotated[Optional[int], Field(description="An ASN: the blackhole routes it originated (IPv4 and IPv6)")] = None,
        start: Annotated[Optional[str], Field(description="YYYY-MM-DD or RFC3339 (2026-11-18T14:00:00Z); default 90 days before end")] = None,
        end: Annotated[Optional[str], Field(description="YYYY-MM-DD (the whole day) or RFC3339; default now")] = None,
        max_listed: Annotated[int, Field(ge=1, le=FETCH_MAX)] = 200,
    ) -> dict:
        """Blackhole (RTBH) routes seen by the route collectors, inside a prefix or
        originated by an ASN, over a window (at most 400 days; kept 400 days, history
        starts 90 days before this tool launched). A blackhole route asks networks to
        drop all traffic to an address, usually to protect it from a DDoS, so a run of
        them shows which addresses were under attack, or were cut off, and when.

        A route counts when it carried 65535:666 (RFC 7999) at any length, or another
        `<asn>:666` on a /32 or /128 (`:666` on ordinary routes is not trusted: 3356:666
        is Lumen's peer-route tag). Each entry is one route and origin, most recently
        announced first, with its blackhole `communities`, `first_seen` and `last_seen`
        (its first and last tagged announcement in the window) and `sessions` (collector
        sessions that received it). A blackhole left in place sends no new
        announcements, so it can still be active after `last_seen`.

        `blocks` groups the routes by /24 (IPv4) or /48 (IPv6): a block with dozens of
        addresses blackholed at once is one attack or one cleanup, not many. Only
        blackholes that reach the public collectors are visible; most stay between a
        network and its upstream, so an empty result does not mean none happened."""
        if bool(prefix) == (asn is not None):
            raise ValueError("give exactly one of prefix or asn")
        params: dict[str, Any] = {"start_date": start, "end_date": end, "limit": FETCH_MAX}
        if prefix:
            resp = client.prefix_blackholes(prefix.strip(), **params)
            target: dict[str, Any] = {"prefix": resp.get("cidr") or prefix.strip()}
        else:
            n = normalize_asn(asn)
            target = {"asn": n}
            resp = client.asn_blackholes(n, **params)

        routes = resp.get("routes") or []
        total = resp.get("total") or len(routes)
        roll = rollup(routes)
        warnings: list[dict] = []
        if total > len(routes):
            warnings.append(warning(
                "blackholes_truncated",
                f"{total} blackhole routes match; the {len(routes)} most recently announced were fetched. "
                "`blocks`, `origins` and `communities` count those only. Narrow the window or the prefix for the rest.",
            ))
        if len(routes) > max_listed:
            warnings.append(warning(
                "blackholes_listed_partially",
                f"Listed the {max_listed} most recently announced of {len(routes)} fetched routes; the rollups use all "
                "of them. Raise max_listed for more.",
            ))
        if len(roll["blocks"]) > ROLLUP_MAX:
            warnings.append(warning("blocks_listed_partially",
                                    f"Listed the {ROLLUP_MAX} blocks with the most routes of {len(roll['blocks'])}."))
        if not routes:
            warnings.append(warning(
                "coverage",
                "No blackhole route reached the public route collectors in this window. Most blackholing stays "
                "between a network and its upstream, so this does not show that none happened.",
            ))
        return {
            **target,
            "start": resp.get("start"),
            "end": resp.get("end"),
            "total": total,
            "routes": routes[:max_listed],
            "blocks": roll["blocks"][:ROLLUP_MAX],
            "block_count": len(roll["blocks"]),
            "origins": roll["origins"][:ROLLUP_MAX],
            "communities": roll["communities"],
            "note": resp.get("note"),
            "warnings": warnings,
            "meta": meta("rollup"),
        }
