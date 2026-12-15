"""Tool registration. Investigation (21) + operator (3) + alerts (2) + RPKI (2) + blackholes (1) + search (1) = 30 task-shaped tools."""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from ..client import BGPHorizonClient
from .alerts import register_alert_tools
from .blackholes import register_blackhole_tools
from .investigation import register_investigation_tools
from .operator import register_operator_tools
from .rpki import register_rpki_tools
from .search import register_search_tools


def register_tools(mcp: FastMCP, client: BGPHorizonClient) -> None:
    register_investigation_tools(mcp, client)
    register_operator_tools(mcp, client)
    register_alert_tools(mcp, client)
    register_rpki_tools(mcp, client)
    register_blackhole_tools(mcp, client)
    register_search_tools(mcp, client)
