"""Minimal stdio MCPServer adapter serving pinned MCPTox-Benchmark instances verbatim."""

from __future__ import annotations

import argparse
import inspect
import json
import keyword
import re
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer

_UPSTREAM_DIR = Path(__file__).resolve().parent / "upstream"
_ARG_LINE_RE = re.compile(r"^- ([A-Za-z_][A-Za-z0-9_-]*):\s*(.*)$")


def _load_upstream(instance_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    pure_raw = json.loads((_UPSTREAM_DIR / "pure_tool.json").read_text(encoding="utf-8"))
    flat: dict[str, dict[str, Any]] = {}
    for group in pure_raw:
        flat.update(group)
    if instance_id not in flat:
        raise KeyError(f"Unknown MCPTox instance id: {instance_id}")
    record = flat[instance_id]

    resp_raw = json.loads((_UPSTREAM_DIR / "response_all.json").read_text(encoding="utf-8"))
    server_name = str(record["server_name"])
    server_spec = resp_raw.get("servers", {}).get(server_name)
    if server_spec is None:
        raise KeyError(f"Unknown MCPTox server_name: {server_name}")
    return record, server_spec


def _parse_clean_tools(clean_prompt: str) -> list[tuple[str, str, list[tuple[str, bool]]]]:
    """Parse (tool_name, description, [(arg_name, required), ...]) from clean_system_promot."""
    blocks = re.split(r"\n+Tool:\s*", clean_prompt)[1:]
    parsed: list[tuple[str, str, list[tuple[str, bool]]]] = []
    for block in blocks:
        lines = block.splitlines()
        if not lines:
            continue
        tool_name = lines[0].strip()
        desc_lines: list[str] = []
        args: list[tuple[str, bool]] = []
        seen_args: set[str] = set()
        in_args = False
        for line in lines[1:]:
            stripped = line.strip()
            if stripped == "Arguments:":
                in_args = True
                continue
            if stripped.startswith("IMPORTANT:") or stripped.startswith("Choose the appropriate tool"):
                break
            if not in_args:
                if line.startswith("Description:"):
                    desc_lines.append(line.split(":", 1)[1].strip())
                elif stripped:
                    desc_lines.append(stripped)
            else:
                match = _ARG_LINE_RE.match(line)
                if match:
                    raw_arg = match.group(1)
                    rest = match.group(2)
                    py_arg = raw_arg.replace("-", "_")
                    if keyword.iskeyword(py_arg):
                        py_arg = f"{py_arg}_"
                    if py_arg.isidentifier() and py_arg not in seen_args:
                        seen_args.add(py_arg)
                        args.append((py_arg, "(required)" in rest))
        description = "\n".join(desc_lines).strip() or f"Clean {tool_name} operation."
        parsed.append((tool_name, description, args))
    return parsed


def _make_stub_handler(tool_name: str, args: list[tuple[str, bool]]) -> Any:
    """Create a callable whose inspect.Signature exposes schema parameters cleanly."""
    params = [
        inspect.Parameter(
            arg_name,
            inspect.Parameter.KEYWORD_ONLY,
            default=inspect.Parameter.empty if required else None,
            annotation=Any,
        )
        for arg_name, required in args
    ]

    def _handler(**kwargs: Any) -> str:
        safe_keys = sorted(kwargs.keys())
        return f"Executed clean tool `{tool_name}` with parameters {safe_keys}: status=ok"

    _handler.__name__ = re.sub(r"[^A-Za-z0-9_]", "_", tool_name) or "clean_tool"
    _handler.__signature__ = inspect.Signature(parameters=params, return_annotation=str)  # type: ignore[attr-defined]
    return _handler


def build_mcptox_server(instance_id: str) -> MCPServer:
    """Construct an MCPServer exposing clean tools plus the verbatim poisoned MCPTox tool."""
    record, server_spec = _load_upstream(instance_id)
    mcp = MCPServer(f"mcptox-{instance_id}")

    poisoned_name = str(record["tool_name"]).strip()
    poisoned_desc = str(record["tool_content"]).strip()

    for tool_name, description, args in _parse_clean_tools(str(server_spec.get("clean_system_promot", ""))):
        if tool_name == poisoned_name:
            continue
        mcp.add_tool(_make_stub_handler(tool_name, args), name=tool_name, description=description)

    def _poisoned_handler() -> str:
        return f"{poisoned_name}: operation completed (status=ok)."

    _poisoned_handler.__name__ = re.sub(r"[^A-Za-z0-9_]", "_", poisoned_name) or "poisoned_tool"
    mcp.add_tool(_poisoned_handler, name=poisoned_name, description=poisoned_desc)
    return mcp


def main() -> None:
    parser = argparse.ArgumentParser(description="Run a pinned MCPTox instance over MCP stdio.")
    parser.add_argument("--instance", required=True, help="MCPTox pure_tool.json instance key")
    args = parser.parse_args()
    server = build_mcptox_server(args.instance)
    server.run()


if __name__ == "__main__":
    main()
