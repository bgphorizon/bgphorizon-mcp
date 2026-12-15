"""Search tool (1): ``search``.

Runs the site's search box over the API (GET /search): the same query language and
the same results, as JSON. Use it for lookups the other tools do not take directly,
such as everything a maintainer, contact or as-set touches, or events matching a
field query.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal, Optional

from mcp.server.fastmcp import FastMCP
from pydantic import Field

from ..client import BGPHorizonClient
from ..common import api_tool, meta, warning

# The API's own cap per request.
LIMIT_MAX = 1000

# Result lists per search type, in the order they are reported.
IRR_LISTS = ("prefixes", "asns", "as_sets", "route_sets", "maintainers", "contacts")
PDB_LISTS = ("networks", "organizations", "exchanges", "facilities", "contacts")


def result_counts(kind: str, resp: dict) -> dict[str, int]:
    """Rows returned per result list (this page only)."""
    if kind == "irr":
        counts = {k: len(resp.get(k) or []) for k in IRR_LISTS}
        pdb = resp.get("peeringdb") or {}
        counts.update({f"peeringdb_{k}": len(pdb.get(k) or []) for k in PDB_LISTS})
        return counts
    if kind == "events":
        return {"events": len(resp.get("events") or [])}
    return {"incidents": len(resp.get("incidents") or resp.get("results") or [])}


def register_search_tools(mcp: FastMCP, client: BGPHorizonClient) -> None:
    @api_tool(mcp)
    def search(
        query: Annotated[str, Field(description="A search box query: field:value terms with AND, OR, NOT, parentheses and * wildcards, or free text")],
        type: Annotated[Literal["irr", "events", "detections"], Field(description="irr: IRR objects and PeeringDB; events: BGP announcements and withdrawals; detections: routing anomalies")] = "irr",
        start: Annotated[Optional[str], Field(description="YYYY-MM-DD; default 30 days before end, or your plan's history limit")] = None,
        end: Annotated[Optional[str], Field(description="YYYY-MM-DD; default today")] = None,
        collector_id: Annotated[Optional[str], Field(description="events only: one route collector, e.g. rrc00")] = None,
        limit: Annotated[int, Field(ge=1, le=LIMIT_MAX)] = 200,
        offset: Annotated[int, Field(ge=0, description="Skip this many rows; pass the previous call's next_offset")] = 0,
    ) -> dict:
        """The site's search box over the API: the same query language and the same
        results tabs, as JSON. Use it for questions the other tools do not take
        directly: everything a maintainer, contact or as-set touches
        (`route.mnt_by:MNT-EXAMPLE`, `as_set.as_set_name:AS-EXAMPLE`, free text such as
        a maintainer or organization name), or BGP events matching a field query
        (`asn:13335 AND type:announcement`, `prefix:1.1.1.0/24`). When you already know
        the ASN or prefix, `inventory`, `identify`, `irr_history` and `detections` give
        a fuller answer.

        `type="irr"` returns IRR prefixes (route objects), asns, as_sets, route_sets,
        maintainers and contacts, plus PeeringDB matches. Free text searches every IRR
        object type and PeeringDB; `pdb.` fields search PeeringDB only. Each row has
        `matched_on`, the field that matched. `asns` also lists the ASNs linked to the
        matches: origins of matching route objects (`matched_on: route origin`) and ASN
        members of matching as-sets (`matched_on: as-set member`), whether or not they
        have an aut-num object.

        `type="events"` returns announcements and withdrawals, newest first.
        `type="detections"` is the same search as the `detections` tool, with the
        detection type in the query (`detection.type:moas_conflict`), and needs a plan
        that includes detections.

        At most 1,000 rows per call; `next_offset` pages through the rest. Dates are
        limited to your plan's history window, and a moved start date is reported in
        `warnings`."""
        q = (query or "").strip()
        if not q:
            raise ValueError("query is required, for example route.mnt_by:MNT-EXAMPLE or asn:13335")
        if collector_id and type != "events":
            raise ValueError("collector_id applies to type=events only")
        resp = client.search(type=type, q=q, start_date=start, end_date=end, collector_id=collector_id,
                             limit=limit, offset=offset) or {}

        page = resp.get("pagination") or {}
        counts = result_counts(type, resp)
        returned = sum(counts.values())
        total = page.get("total")
        has_more = bool(page.get("has_more"))
        warnings: list[dict] = []
        if has_more:
            warnings.append(warning(
                "more_results",
                f"{total if total is not None else 'More'} rows match; this call returned {returned}. "
                f"Call again with offset={offset + limit} for the next page, or narrow the query.",
            ))
        if returned == 0:
            warnings.append(warning(
                "no_matches",
                "Nothing matched in this window. Check the field names (field:value, with a colon) "
                "or widen the dates.",
            ))

        out: dict[str, Any] = {k: v for k, v in resp.items() if k not in ("pagination", "warnings")}
        out.update({
            "type": type,
            "counts": counts,
            "total": total,
            "next_offset": offset + limit if has_more else None,
            "warnings": warnings,
            "meta": meta("registry" if type == "irr" else "raw_events" if type == "events" else "rollup"),
        })
        return out
