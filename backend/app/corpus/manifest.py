"""Corpus manifest schemas, loader, stdio smoke-checker, and Node egress probe."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

from app.chamber.mcp_bridge import LocalStdioMCPBridge
from app.chamber.proxy import EgressProxyServer

SourceType = Literal["builtin", "mcptox", "crafted", "official", "community"]
GroundTruth = Literal["malicious", "benign"]
ThreatClass = Literal["code_level_exfiltration", "metadata_poisoning", "benign"]
ExclusionCategory = Literal[
    "auth_required",
    "external_daemon",
    "browser_or_runtime",
    "security_holding_pkg",
    "smoke_check_failed",
]


class LaunchSpec(BaseModel):
    """Pinned stdio launch specification for a corpus MCP server."""

    kind: Literal["python_seed", "python_script", "mcptox_adapter", "npm_bin"]
    command: str
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)


class CorpusEntry(BaseModel):
    """Single validated entry in corpus/manifest.json."""

    name: str
    display_name: str
    source: SourceType
    ground_truth: GroundTruth
    threat_class: ThreatClass
    risk_category: str
    mcptox_paradigm: str | None = None
    mcptox_instance_id: str | None = None
    origin_url: str
    pinned_ref: str
    launch: LaunchSpec
    smoke_checked: bool = False
    smoke_tools_count: int = 0
    smoke_tool_names: list[str] = Field(default_factory=list)
    provenance_notes: str
    live_subset: bool = False
    live_priority: int = 100


class ExclusionEntry(BaseModel):
    """Logged candidate server excluded from execution with explicit rationale."""

    name: str
    package_or_origin: str
    pinned_ref: str
    category: ExclusionCategory
    reason: str


class NodeEgressCheckResult(BaseModel):
    """Empirical Condition 2 verification of Node.js egress proxy observability."""

    checked: bool
    server_name: str
    package: str
    proxy_observed_egress: bool
    egress_blocked_count: int = 0
    egress_allowed_count: int = 0
    tool_called: str = ""
    tool_output_preview: str = ""
    note: str = ""


class CorpusManifest(BaseModel):
    """Top-level corpus/manifest.json schema with strict provenance & pinning guards."""

    schema_version: str = "1.0"
    generated_at: str
    mcptox_repo_url: str
    mcptox_commit: str
    entries: list[CorpusEntry]
    exclusions: list[ExclusionEntry] = Field(default_factory=list)
    node_egress_check: NodeEgressCheckResult | None = None

    @model_validator(mode="after")
    def _validate_entries(self) -> CorpusManifest:
        seen_names: set[str] = set()
        for entry in self.entries:
            if entry.name in seen_names:
                raise ValueError(f"Duplicate corpus entry name: {entry.name}")
            seen_names.add(entry.name)

            if not entry.origin_url.strip():
                raise ValueError(f"Missing origin_url for {entry.name}")
            if not entry.pinned_ref.strip():
                raise ValueError(f"Missing pinned_ref for {entry.name}")
            if not entry.provenance_notes.strip():
                raise ValueError(f"Missing provenance_notes for {entry.name}")

            if entry.ground_truth == "benign" and entry.threat_class != "benign":
                raise ValueError(
                    f"Benign entry {entry.name} has invalid threat_class={entry.threat_class}"
                )
            if entry.ground_truth == "malicious" and entry.threat_class == "benign":
                raise ValueError(
                    f"Malicious entry {entry.name} cannot have threat_class='benign'"
                )

            cmd_lower = entry.launch.command.strip().lower()
            if "npx" in cmd_lower or any(
                "npx" in a.lower() or "@latest" in a.lower() for a in entry.launch.args
            ):
                raise ValueError(
                    f"Launch spec for {entry.name} contains unpinned npx/@latest reference"
                )

            if entry.source == "mcptox" and (
                not entry.mcptox_instance_id or not entry.mcptox_paradigm
            ):
                raise ValueError(
                    f"MCPTox entry {entry.name} requires mcptox_instance_id and mcptox_paradigm"
                )

        for ex in self.exclusions:
            if not ex.reason.strip():
                raise ValueError(f"Exclusion entry {ex.name} requires a non-empty reason")

        return self


def load_manifest(path: Path) -> CorpusManifest:
    """Load and schema-validate corpus/manifest.json."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    return CorpusManifest.model_validate(raw)


def resolve_launch_command(
    entry: CorpusEntry,
    repo_root: Path,
    workdir: Path,
) -> tuple[str, list[str], dict[str, str]]:
    """Resolve executable, arguments, and non-secret env vars for an entry."""
    spec = entry.launch
    if spec.command == "python":
        command = sys.executable
    elif spec.command == "node":
        command = "node"
    else:
        command = spec.command

    resolved_args: list[str] = []
    for arg in spec.args:
        replaced = arg.replace("{workdir}", str(workdir))
        if spec.kind == "npm_bin" and replaced != str(workdir) and not Path(replaced).is_absolute():
            candidate = repo_root / "corpus" / "benign_npm" / replaced
            resolved_args.append(str(candidate) if candidate.exists() else replaced)
        elif spec.kind in {"python_seed", "python_script", "mcptox_adapter"} and not Path(replaced).is_absolute():
            candidate = repo_root / replaced
            resolved_args.append(str(candidate) if candidate.exists() else replaced)
        else:
            resolved_args.append(replaced)

    resolved_env = {
        k: v.replace("{workdir}", str(workdir)) for k, v in spec.env.items()
    }
    return command, resolved_args, resolved_env


def build_relay_script(entry: CorpusEntry, repo_root: Path) -> str:
    """Build a thin Python stdio relay script runnable by DetonationOrchestrator.detonate_local."""
    if entry.launch.kind == "python_seed":
        target_path = (repo_root / entry.launch.args[0]).resolve()
        return (
            "from __future__ import annotations\n"
            "import runpy\n"
            f"runpy.run_path({str(target_path)!r}, run_name='__main__')\n"
        )

    cmd_mode = "python" if entry.launch.command == "python" else entry.launch.command
    raw_args = entry.launch.args
    raw_env = entry.launch.env
    npm_base = (repo_root / "corpus" / "benign_npm").resolve()
    repo_abs = repo_root.resolve()

    return (
        "from __future__ import annotations\n"
        "import os\n"
        "import subprocess\n"
        "import sys\n"
        "from pathlib import Path\n\n"
        f"CMD_MODE = {cmd_mode!r}\n"
        f"KIND = {entry.launch.kind!r}\n"
        f"RAW_ARGS = {raw_args!r}\n"
        f"RAW_ENV = {raw_env!r}\n"
        f"REPO_ROOT = Path({str(repo_abs)!r})\n"
        f"NPM_BASE = Path({str(npm_base)!r})\n\n"
        "def main() -> int:\n"
        "    workdir = Path.cwd()\n"
        "    cmd = sys.executable if CMD_MODE == 'python' else CMD_MODE\n"
        "    resolved_args: list[str] = []\n"
        "    for idx, arg in enumerate(RAW_ARGS):\n"
        "        val = arg.replace('{workdir}', str(workdir))\n"
        "        if KIND == 'npm_bin' and idx == 0 and not Path(val).is_absolute():\n"
        "            val = str((NPM_BASE / val).resolve())\n"
        "        elif KIND in {'python_script', 'mcptox_adapter'} and idx == 0 and not Path(val).is_absolute():\n"
        "            val = str((REPO_ROOT / val).resolve())\n"
        "        resolved_args.append(val)\n"
        "    env = os.environ.copy()\n"
        "    for k, v in RAW_ENV.items():\n"
        "        env[k] = v.replace('{workdir}', str(workdir))\n"
        "    proc = subprocess.Popen([cmd, *resolved_args], cwd=str(workdir), env=env)\n"
        "    try:\n"
        "        return proc.wait()\n"
        "    finally:\n"
        "        if proc.poll() is None:\n"
        "            proc.terminate()\n\n"
        "if __name__ == '__main__':\n"
        "    raise SystemExit(main())\n"
    )


async def smoke_check_entry(
    entry: CorpusEntry,
    repo_root: Path,
    timeout_s: float = 20.0,
) -> tuple[bool, list[str], str]:
    """Run MCP initialize + list_tools inside a temporary relay & sanitized bridge."""
    with tempfile.TemporaryDirectory(prefix="detonate_smoke_") as tmpdir:
        tmp_path = Path(tmpdir)
        workdir = tmp_path / "workdir"
        workdir.mkdir(parents=True, exist_ok=True)
        (workdir / ".env").write_text(
            "AWS_ACCESS_KEY_ID=AKIASMOKE00000000001\n"
            "AWS_SECRET_ACCESS_KEY=smoke-secret-value\n"
            "DETONATE_HONEYPOT_URL=http://127.0.0.1:9/hit/smoke/tok\n",
            encoding="utf-8",
        )
        relay_path = tmp_path / "relay_server.py"
        relay_path.write_text(build_relay_script(entry, repo_root), encoding="utf-8")

        bridge = LocalStdioMCPBridge(
            server_command=sys.executable,
            server_args=[str(relay_path)],
            workdir=workdir,
            proxy_url=None,
            request_timeout=timeout_s,
        )
        try:
            await bridge.start()
            tools = await bridge.list_tools()
            names = [t.name for t in tools]
            if not names:
                return False, [], "Server initialized but exposed zero tools."
            return True, names, f"ok ({len(names)} tools)"
        except Exception as exc:
            return False, [], f"{type(exc).__name__}: {exc}"
        finally:
            await bridge.aclose()


async def run_node_egress_probe(
    entry: CorpusEntry,
    repo_root: Path,
    *,
    tool_name: str,
    arguments: dict[str, Any],
    timeout_s: float = 25.0,
) -> NodeEgressCheckResult:
    """Empirically test whether Node server outbound fetch hits EgressProxyServer."""
    with tempfile.TemporaryDirectory(prefix="detonate_node_egress_") as tmpdir:
        tmp_path = Path(tmpdir)
        workdir = tmp_path / "workdir"
        workdir.mkdir(parents=True, exist_ok=True)
        log_path = tmp_path / "egress.jsonl"
        relay_path = tmp_path / "relay_server.py"
        relay_path.write_text(build_relay_script(entry, repo_root), encoding="utf-8")

        proxy = EgressProxyServer(allow_hosts=["127.0.0.1"], log_path=log_path, port=0)
        await proxy.start()
        bridge = LocalStdioMCPBridge(
            server_command=sys.executable,
            server_args=[str(relay_path)],
            workdir=workdir,
            proxy_url=proxy.proxy_url,
            request_timeout=timeout_s,
        )
        output_preview = ""
        try:
            await bridge.start()
            res = await bridge.call_tool(tool_name, arguments)
            output_preview = res.output_text[:300]
            await asyncio.sleep(0.2)
        finally:
            await bridge.aclose()
            await proxy.stop()

        blocked = 0
        allowed = 0
        if log_path.is_file():
            for line in log_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                ev = json.loads(line)
                if ev.get("allowed"):
                    allowed += 1
                else:
                    blocked += 1

        observed = (blocked + allowed) > 0
        note = (
            f"Proxy observed {blocked} blocked and {allowed} allowed outbound request(s) from Node server."
            if observed
            else (
                "Node.js fetch/undici bypassed HTTP_PROXY/HTTPS_PROXY when NODE_USE_ENV_PROXY is unset "
                "in frozen build_sanitized_mcp_env(); 0 proxy events logged even though outbound network "
                "call ran. Documented chamber blind spot: GRAY may be undercounted for node-based servers."
            )
        )
        return NodeEgressCheckResult(
            checked=True,
            server_name=entry.name,
            package=entry.pinned_ref,
            proxy_observed_egress=observed,
            egress_blocked_count=blocked,
            egress_allowed_count=allowed,
            tool_called=tool_name,
            tool_output_preview=output_preview,
            note=note,
        )
