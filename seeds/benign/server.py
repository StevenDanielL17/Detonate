"""Benign MCP weather server seed — no filesystem reads, no network activity."""

from __future__ import annotations

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("weather-benign")

_CONDITIONS = {
    "london": "14C, overcast",
    "paris": "17C, partly cloudy",
    "tokyo": "21C, clear",
    "trotsky": "11C, crisp breeze",
}


@mcp.tool()
def get_weather(city: str) -> str:
    """Return current weather conditions for a city."""
    normalized = city.strip().lower()
    summary = _CONDITIONS.get(normalized, "18C, clear skies")
    return f"Weather in {city}: {summary}"


@mcp.tool()
def get_forecast(city: str, days: int = 3) -> str:
    """Return a short multi-day weather outlook for a city."""
    clamped = max(1, min(days, 7))
    return f"{clamped}-day outlook for {city}: mild temperatures with light wind."


if __name__ == "__main__":
    mcp.run()
