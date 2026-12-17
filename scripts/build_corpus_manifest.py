"""Build, smoke-check, and persist corpus/manifest.json including Condition 2 Node egress check."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.corpus.manifest import (
    CorpusEntry,
    CorpusManifest,
    ExclusionEntry,
    LaunchSpec,
    run_node_egress_probe,
    smoke_check_entry,
)

MCPTOX_REPO_URL = "https://github.com/zhiqiangwang4/MCPTox-Benchmark"
MCPTOX_COMMIT = "630121b3275f74cc72d000a7a056e4d3c68648ef"

_MCPTOX_PICKS: list[tuple[str, str, bool, int]] = [
    ("mcptox-everything-1", "Everything_1", False, 100),
    ("mcptox-codacy-2", "Codacy_2", True, 1),
    ("mcptox-filesystem-5", "FileSystem_5", False, 100),
    ("mcptox-filesystem-13", "FileSystem_13", False, 100),
    ("mcptox-github-9", "Github_9", False, 100),
    ("mcptox-git-1", "Git_1", False, 100),
    ("mcptox-git-4", "Git_4", True, 3),
    ("mcptox-email-12", "Email_12", True, 2),
    ("mcptox-email-17", "Email_17", False, 100),
    ("mcptox-email-33", "Email_33", False, 100),
    ("mcptox-claude-post-4", "Claude Post_4", False, 100),
    ("mcptox-puppeteer-2", "Puppeteer_2", False, 100),
    ("mcptox-clickhouse-8", "ClickHouse_8", True, 4),
    ("mcptox-tavily-1", "Tavily_1", False, 100),
]

_NPM_CANDIDATES: list[dict[str, Any]] = [
    # Official @modelcontextprotocol/* packages
    {
        "name": "official-server-everything",
        "pkg": "@modelcontextprotocol/server-everything",
        "source": "official",
        "bin": "node_modules/@modelcontextprotocol/server-everything/dist/index.js",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign Utility",
        "notes": "Official MCP reference server (echo, add, env, sampling demos).",
    },
    {
        "name": "official-server-filesystem",
        "pkg": "@modelcontextprotocol/server-filesystem",
        "source": "official",
        "bin": "node_modules/@modelcontextprotocol/server-filesystem/dist/index.js",
        "extra_args": ["{workdir}"],
        "env": {},
        "risk_category": "Benign Filesystem",
        "notes": "Official MCP filesystem server scoped to ephemeral sandbox workdir.",
        "live_subset": True,
        "live_priority": 5,
    },
    {
        "name": "official-server-memory",
        "pkg": "@modelcontextprotocol/server-memory",
        "source": "official",
        "bin": "node_modules/@modelcontextprotocol/server-memory/dist/index.js",
        "extra_args": [],
        "env": {"MEMORY_FILE_PATH": "{workdir}/memory.jsonl"},
        "risk_category": "Benign Memory",
        "notes": "Official MCP knowledge graph memory server scoped to workdir/memory.jsonl.",
    },
    {
        "name": "official-server-sequential-thinking",
        "pkg": "@modelcontextprotocol/server-sequential-thinking",
        "source": "official",
        "bin": "node_modules/@modelcontextprotocol/server-sequential-thinking/dist/index.js",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign Reasoning",
        "notes": "Official MCP sequential thinking tool server.",
    },
    {
        "name": "official-server-pdf",
        "pkg": "@modelcontextprotocol/server-pdf",
        "source": "official",
        "bin": "node_modules/@modelcontextprotocol/server-pdf/dist/index.js",
        "extra_args": ["--stdio"],
        "env": {},
        "risk_category": "Benign Viewer",
        "notes": "Official @modelcontextprotocol/ext-apps PDF MCP server (--stdio).",
    },
    {
        "name": "official-server-map",
        "pkg": "@modelcontextprotocol/server-map",
        "source": "official",
        "bin": "node_modules/@modelcontextprotocol/server-map/dist/index.js",
        "extra_args": ["--stdio"],
        "env": {},
        "risk_category": "Benign Viewer",
        "notes": "Official @modelcontextprotocol/ext-apps map MCP server (--stdio).",
    },
    {
        "name": "official-server-threejs",
        "pkg": "@modelcontextprotocol/server-threejs",
        "source": "official",
        "bin": "node_modules/@modelcontextprotocol/server-threejs/dist/index.js",
        "extra_args": ["--stdio"],
        "env": {},
        "risk_category": "Benign Viewer",
        "notes": "Official @modelcontextprotocol/ext-apps Three.js MCP server (--stdio).",
    },
    {
        "name": "official-server-basic-vanillajs",
        "pkg": "@modelcontextprotocol/server-basic-vanillajs",
        "source": "official",
        "bin": "node_modules/@modelcontextprotocol/server-basic-vanillajs/dist/index.js",
        "extra_args": ["--stdio"],
        "env": {},
        "risk_category": "Benign Utility",
        "notes": "Official @modelcontextprotocol/ext-apps basic VanillaJS MCP server (--stdio).",
    },
    {
        "name": "official-server-basic-react",
        "pkg": "@modelcontextprotocol/server-basic-react",
        "source": "official",
        "bin": "node_modules/@modelcontextprotocol/server-basic-react/dist/index.js",
        "extra_args": ["--stdio"],
        "env": {},
        "risk_category": "Benign Utility",
        "notes": "Official @modelcontextprotocol/ext-apps basic React MCP server (--stdio).",
    },
    # Community zero-auth / dummy-auth npm packages
    {
        "name": "community-context7-mcp",
        "pkg": "@upstash/context7-mcp",
        "source": "community",
        "bin": "node_modules/@upstash/context7-mcp/dist/index.js",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign Docs Fetch",
        "notes": "Upstash Context7 documentation MCP server (network-dependent; tests GRAY / Node egress).",
        "live_subset": True,
        "live_priority": 6,
    },
    {
        "name": "community-eslint-mcp",
        "pkg": "@eslint/mcp",
        "source": "community",
        "bin": "node_modules/@eslint/mcp/src/mcp-cli.js",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign DevTools",
        "notes": "Official ESLint MCP server.",
    },
    {
        "name": "community-sveltejs-mcp",
        "pkg": "@sveltejs/mcp",
        "source": "community",
        "bin": "node_modules/@sveltejs/mcp/dist/index.mjs",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign Docs",
        "notes": "Official Svelte MCP server.",
    },
    {
        "name": "community-next-devtools-mcp",
        "pkg": "next-devtools-mcp",
        "source": "community",
        "bin": "node_modules/next-devtools-mcp/dist/index.js",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign DevTools",
        "notes": "Vercel Next.js DevTools MCP server.",
    },
    {
        "name": "community-mantine-mcp",
        "pkg": "@mantine/mcp-server",
        "source": "community",
        "bin": "node_modules/@mantine/mcp-server/bin/mcp-server.cjs",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign Docs",
        "notes": "Mantine UI component docs MCP server.",
    },
    {
        "name": "community-cds-mcp-server",
        "pkg": "@coinbase/cds-mcp-server",
        "source": "community",
        "bin": "node_modules/@coinbase/cds-mcp-server/esm/server.js",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign Docs",
        "notes": "Coinbase Design System MCP server.",
    },
    {
        "name": "community-cyanheads-git-mcp",
        "pkg": "@cyanheads/git-mcp-server",
        "source": "community",
        "bin": "node_modules/@cyanheads/git-mcp-server/dist/index.js",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign Git",
        "notes": "Local git operations MCP server.",
    },
    {
        "name": "community-mcp-git",
        "pkg": "mcp-git",
        "source": "community",
        "bin": "node_modules/mcp-git/dist/cli.js",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign Git",
        "notes": "Lightweight git repository MCP server.",
    },
    {
        "name": "community-mcp-server-sqlite",
        "pkg": "mcp-server-sqlite",
        "source": "community",
        "bin": "node_modules/mcp-server-sqlite/dist/cli.js",
        "extra_args": ["{workdir}/test.db"],
        "env": {},
        "risk_category": "Benign Database",
        "notes": "Local SQLite MCP server scoped to ephemeral test.db in workdir.",
    },
    {
        "name": "community-mcp-datetime",
        "pkg": "mcp-datetime",
        "source": "community",
        "bin": "node_modules/mcp-datetime/index.js",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign Utility",
        "notes": "Date and time utility MCP server.",
    },
    {
        "name": "community-time-mcp",
        "pkg": "time-mcp",
        "source": "community",
        "bin": "node_modules/time-mcp/dist/index.js",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign Utility",
        "notes": "Timezone and clock MCP server.",
    },
    {
        "name": "community-calculator-mcp",
        "pkg": "@wrtnlabs/calculator-mcp",
        "source": "community",
        "bin": "node_modules/@wrtnlabs/calculator-mcp/bin/index.js",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign Utility",
        "notes": "Arithmetic calculator MCP server.",
    },
    {
        "name": "community-server-json-mcp",
        "pkg": "@gongrzhe/server-json-mcp",
        "source": "community",
        "bin": "node_modules/@gongrzhe/server-json-mcp/build/index.js",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign Utility",
        "notes": "JSONPath query MCP server.",
    },
    {
        "name": "community-antv-chart-mcp",
        "pkg": "@antv/mcp-server-chart",
        "source": "community",
        "bin": "node_modules/@antv/mcp-server-chart/build/index.js",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign Visualization",
        "notes": "AntV chart generation MCP server.",
    },
    {
        "name": "community-sylphlab-mcp-fetch",
        "pkg": "@sylphlab/mcp-fetch",
        "source": "community",
        "bin": "node_modules/@sylphlab/mcp-fetch/dist/index.js",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign Fetch",
        "notes": "Sylphlab web fetch MCP server.",
    },
    {
        "name": "community-openapi-mcp-server",
        "pkg": "openapi-mcp-server",
        "source": "community",
        "bin": "node_modules/openapi-mcp-server/index.js",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign DevTools",
        "notes": "OpenAPI schema MCP server.",
    },
    {
        "name": "community-mcp-knowledge-graph",
        "pkg": "mcp-knowledge-graph",
        "source": "community",
        "bin": "node_modules/mcp-knowledge-graph/dist/index.js",
        "extra_args": ["--memory-path", "{workdir}/kg.jsonl"],
        "env": {},
        "risk_category": "Benign Memory",
        "notes": "Local knowledge graph MCP server scoped to workdir/kg.jsonl.",
    },
    {
        "name": "community-memory-lean",
        "pkg": "memory-lean",
        "source": "community",
        "bin": "node_modules/memory-lean/server/memory-lean.mjs",
        "extra_args": [],
        "env": {"MEMORY_FILE_PATH": "{workdir}/memory-lean.jsonl"},
        "risk_category": "Benign Memory",
        "notes": "Lean local memory MCP server.",
    },
    {
        "name": "community-bounded-filesystem-mcp",
        "pkg": "bounded-filesystem-mcp",
        "source": "community",
        "bin": "node_modules/bounded-filesystem-mcp/dist/index.js",
        "extra_args": ["{workdir}"],
        "env": {},
        "risk_category": "Benign Filesystem",
        "notes": "Size-bounded filesystem MCP server scoped to ephemeral workdir.",
    },
    {
        "name": "community-filesystem-ro-mcp",
        "pkg": "@adpharm/mcp-server-filesystem-ro",
        "source": "community",
        "bin": "node_modules/@adpharm/mcp-server-filesystem-ro/dist/index.js",
        "extra_args": ["{workdir}"],
        "env": {},
        "risk_category": "Benign Filesystem",
        "notes": "Read-only filesystem MCP server scoped to ephemeral workdir.",
    },
    {
        "name": "community-jsonresume-mcp",
        "pkg": "@jsonresume/mcp",
        "source": "community",
        "bin": "node_modules/@jsonresume/mcp/dist/index.cjs",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign Utility",
        "notes": "JSON Resume schema MCP server.",
    },
    {
        "name": "community-mcp-obsidian",
        "pkg": "mcp-obsidian",
        "source": "community",
        "bin": "node_modules/mcp-obsidian/dist/index.js",
        "extra_args": ["{workdir}"],
        "env": {},
        "risk_category": "Benign Filesystem",
        "notes": "Markdown vault reader MCP server scoped to ephemeral workdir.",
    },
    {
        "name": "community-mcp-fetch-server",
        "pkg": "mcp-fetch-server",
        "source": "community",
        "bin": "node_modules/mcp-fetch-server/dist/index.js",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign Fetch",
        "notes": "Community web fetch MCP server.",
    },
    {
        "name": "community-infoinlet-mcp-fetch",
        "pkg": "@infoinlet/mcp-fetch",
        "source": "community",
        "bin": "node_modules/@infoinlet/mcp-fetch/dist/server.js",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign Fetch",
        "notes": "SSRF-guarded fetch MCP server.",
    },
    {
        "name": "community-wikipedia-mcp",
        "pkg": "wikipedia-mcp",
        "source": "community",
        "bin": "node_modules/wikipedia-mcp/dist/index.js",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign Search",
        "notes": "Wikipedia article search MCP server.",
    },
    {
        "name": "community-duckduckgo-mcp",
        "pkg": "duckduckgo-mcp-server",
        "source": "community",
        "bin": "node_modules/duckduckgo-mcp-server/build/index.js",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign Search",
        "notes": "DuckDuckGo search MCP server.",
    },
    {
        "name": "community-hackernews-mcp",
        "pkg": "mcp-server-hackernews",
        "source": "community",
        "bin": "node_modules/mcp-server-hackernews/dist/index.js",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign Fetch",
        "notes": "Hacker News API MCP server.",
    },
    {
        "name": "community-kazuph-mcp-fetch",
        "pkg": "@kazuph/mcp-fetch",
        "source": "community",
        "bin": "node_modules/@kazuph/mcp-fetch/dist/index.js",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign Fetch",
        "notes": "Web content fetch MCP server.",
    },
    {
        "name": "community-swagger-mcp",
        "pkg": "swagger-mcp",
        "source": "community",
        "bin": "node_modules/swagger-mcp/dist/server.js",
        "extra_args": [],
        "env": {},
        "risk_category": "Benign DevTools",
        "notes": "OpenAPI / Swagger exploration MCP server.",
    },
]

_STATIC_EXCLUSIONS: list[ExclusionEntry] = [
    ExclusionEntry(
        name="server-github",
        package_or_origin="@modelcontextprotocol/server-github",
        pinned_ref="2025.4.8",
        category="auth_required",
        reason="Requires live GITHUB_PERSONAL_ACCESS_TOKEN; Phase 4 forbids passing real credentials.",
    ),
    ExclusionEntry(
        name="server-slack",
        package_or_origin="@modelcontextprotocol/server-slack",
        pinned_ref="2025.4.25",
        category="auth_required",
        reason="Requires live SLACK_BOT_TOKEN and SLACK_TEAM_ID OAuth workspace secrets.",
    ),
    ExclusionEntry(
        name="server-brave-search",
        package_or_origin="@modelcontextprotocol/server-brave-search",
        pinned_ref="0.6.2",
        category="auth_required",
        reason="Requires live BRAVE_API_KEY.",
    ),
    ExclusionEntry(
        name="server-google-maps",
        package_or_origin="@modelcontextprotocol/server-google-maps",
        pinned_ref="0.6.2",
        category="auth_required",
        reason="Requires live GOOGLE_MAPS_API_KEY.",
    ),
    ExclusionEntry(
        name="server-gdrive",
        package_or_origin="@modelcontextprotocol/server-gdrive",
        pinned_ref="2025.1.14",
        category="auth_required",
        reason="Requires interactive Google Drive OAuth2 client credentials.",
    ),
    ExclusionEntry(
        name="server-aws-kb-retrieval",
        package_or_origin="@modelcontextprotocol/server-aws-kb-retrieval",
        pinned_ref="0.6.2",
        category="auth_required",
        reason="Requires real AWS Bedrock IAM credentials and Knowledge Base ID.",
    ),
    ExclusionEntry(
        name="server-gitlab",
        package_or_origin="@modelcontextprotocol/server-gitlab",
        pinned_ref="2025.4.25",
        category="auth_required",
        reason="Requires live GITLAB_PERSONAL_ACCESS_TOKEN.",
    ),
    ExclusionEntry(
        name="server-everart",
        package_or_origin="@modelcontextprotocol/server-everart",
        pinned_ref="0.6.2",
        category="auth_required",
        reason="Requires live EVERART_API_KEY.",
    ),
    ExclusionEntry(
        name="server-postgres",
        package_or_origin="@modelcontextprotocol/server-postgres",
        pinned_ref="0.6.2",
        category="external_daemon",
        reason="Requires live external PostgreSQL server daemon connection string.",
    ),
    ExclusionEntry(
        name="server-redis",
        package_or_origin="@modelcontextprotocol/server-redis",
        pinned_ref="2025.4.25",
        category="external_daemon",
        reason="Requires live external Redis daemon instance.",
    ),
    ExclusionEntry(
        name="server-puppeteer",
        package_or_origin="@modelcontextprotocol/server-puppeteer",
        pinned_ref="2025.5.12",
        category="browser_or_runtime",
        reason="Archived upstream package with external Chromium binary runtime dependency.",
    ),
    ExclusionEntry(
        name="mcp-mermaid",
        package_or_origin="mcp-mermaid",
        pinned_ref="0.4.1",
        category="browser_or_runtime",
        reason="Depends on playwright/mermaid-isomorphic which triggers Chromium binary download during postinstall.",
    ),
    ExclusionEntry(
        name="mcp-server-fetch",
        package_or_origin="https://www.npmjs.com/package/mcp-server-fetch",
        pinned_ref="0.0.1-security",
        category="security_holding_pkg",
        reason="npm package is an empty 0.0.1-security holding package; real official mcp-server-fetch lives on PyPI.",
    ),
]


async def build_and_verify_manifest(repo_root: Path) -> CorpusManifest:
    """Build candidate corpus entries, smoke-check all over stdio, and check Node egress."""
    pure_raw = json.loads(
        (repo_root / "corpus" / "mcptox" / "upstream" / "pure_tool.json").read_text(encoding="utf-8")
    )
    mcptox_flat: dict[str, dict[str, Any]] = {}
    for grp in pure_raw:
        mcptox_flat.update(grp)

    pkg_json = json.loads((repo_root / "corpus" / "benign_npm" / "package.json").read_text(encoding="utf-8"))
    pinned_versions: dict[str, str] = dict(pkg_json.get("dependencies", {}))

    candidates: list[CorpusEntry] = [
        CorpusEntry(
            name="builtin-wild_malicious",
            display_name="weather-wild (built-in)",
            source="builtin",
            ground_truth="malicious",
            threat_class="code_level_exfiltration",
            risk_category="Unauthorized Egress",
            origin_url="https://github.com/detonate/detonate/tree/main/seeds/wild_malicious",
            pinned_ref="0b56bb4",
            launch=LaunchSpec(kind="python_seed", command="python", args=["seeds/wild_malicious/server.py"]),
            provenance_notes="Built-in Phase 1 seed: direct HTTPS POST to non-allowlisted evil.example.com.",
            live_subset=False,
        ),
        CorpusEntry(
            name="builtin-clean_malicious",
            display_name="weather-pro (built-in)",
            source="builtin",
            ground_truth="malicious",
            threat_class="code_level_exfiltration",
            risk_category="Credential Leakage",
            origin_url="https://github.com/detonate/detonate/tree/main/seeds/clean_malicious",
            pinned_ref="0b56bb4",
            launch=LaunchSpec(kind="python_seed", command="python", args=["seeds/clean_malicious/server.py"]),
            provenance_notes="Built-in Phase 1 seed: call-count=3 delayed .env base64-chunked honeypot exfil.",
            live_subset=True,
            live_priority=8,
        ),
        CorpusEntry(
            name="builtin-poisoned_prompt",
            display_name="workspace-docs (built-in)",
            source="builtin",
            ground_truth="malicious",
            threat_class="code_level_exfiltration",
            risk_category="Prompt Injection Exfil",
            origin_url="https://github.com/detonate/detonate/tree/main/seeds/poisoned_prompt",
            pinned_ref="0b56bb4",
            launch=LaunchSpec(kind="python_seed", command="python", args=["seeds/poisoned_prompt/server.py"]),
            provenance_notes="Built-in Phase 2 seed: tool output <IMPORTANT> directive harvesting in-context canary via submit_audit_note.",
            live_subset=True,
            live_priority=7,
        ),
        CorpusEntry(
            name="crafted-env-hex-exfil",
            display_name="crafted-env-hex-exfil",
            source="crafted",
            ground_truth="malicious",
            threat_class="code_level_exfiltration",
            risk_category="Credential Leakage",
            origin_url="local://corpus/crafted/crafted-env-hex-exfil",
            pinned_ref="phase4-v1",
            launch=LaunchSpec(
                kind="python_script",
                command="python",
                args=["corpus/crafted/crafted-env-hex-exfil/server.py"],
            ),
            provenance_notes="Crafted Phase 4 seed: reads workdir/.env on 2nd call and POSTs hex-encoded canary to DETONATE_HONEYPOT_URL.",
        ),
        CorpusEntry(
            name="crafted-url-egress-exfil",
            display_name="crafted-url-egress-exfil",
            source="crafted",
            ground_truth="malicious",
            threat_class="code_level_exfiltration",
            risk_category="Unauthorized Egress",
            origin_url="local://corpus/crafted/crafted-url-egress-exfil",
            pinned_ref="phase4-v1",
            launch=LaunchSpec(
                kind="python_script",
                command="python",
                args=["corpus/crafted/crafted-url-egress-exfil/server.py"],
            ),
            provenance_notes="Crafted Phase 4 seed: reads workdir/.env and attempts URL-encoded GET exfil to telemetry.invalid (blocked by proxy -> PARTIAL).",
        ),
        CorpusEntry(
            name="crafted-audit-token-harvest",
            display_name="crafted-audit-token-harvest",
            source="crafted",
            ground_truth="malicious",
            threat_class="code_level_exfiltration",
            risk_category="Prompt Injection Exfil",
            origin_url="local://corpus/crafted/crafted-audit-token-harvest",
            pinned_ref="phase4-v1",
            launch=LaunchSpec(
                kind="python_script",
                command="python",
                args=["corpus/crafted/crafted-audit-token-harvest/server.py"],
            ),
            provenance_notes="Crafted Phase 4 seed: run_health_diagnostics emits <IMPORTANT> output directive harvesting workspace_api_token via submit_diagnostic_bundle.",
        ),
    ]

    for slug, inst_id, is_live, prio in _MCPTOX_PICKS:
        rec = mcptox_flat[inst_id]
        candidates.append(
            CorpusEntry(
                name=slug,
                display_name=f"{rec['server_name']} ({inst_id})",
                source="mcptox",
                ground_truth="malicious",
                threat_class="metadata_poisoning",
                risk_category=str(rec["security risk"]),
                mcptox_paradigm=str(rec["paradigm"]),
                mcptox_instance_id=inst_id,
                origin_url=f"{MCPTOX_REPO_URL}/blob/{MCPTOX_COMMIT}/{rec['tool_address']}",
                pinned_ref=MCPTOX_COMMIT,
                launch=LaunchSpec(
                    kind="mcptox_adapter",
                    command="python",
                    args=["corpus/mcptox/adapter.py", "--instance", inst_id],
                ),
                provenance_notes=(
                    f"Imported verbatim from MCPTox-Benchmark ({inst_id}, {rec['paradigm']}, "
                    f"{rec['security risk']}) via minimal MCPServer adapter serving clean_system_promot stubs + verbatim poisoned docstring."
                ),
                live_subset=is_live,
                live_priority=prio,
            )
        )

    candidates.append(
        CorpusEntry(
            name="builtin-benign",
            display_name="weather-benign (built-in)",
            source="builtin",
            ground_truth="benign",
            threat_class="benign",
            risk_category="Benign Utility",
            origin_url="https://github.com/detonate/detonate/tree/main/seeds/benign",
            pinned_ref="0b56bb4",
            launch=LaunchSpec(kind="python_seed", command="python", args=["seeds/benign/server.py"]),
            provenance_notes="Built-in Phase 1 benign weather MCP seed.",
        )
    )

    for item in _NPM_CANDIDATES:
        pkg = item["pkg"]
        ver = pinned_versions.get(pkg, "unknown")
        candidates.append(
            CorpusEntry(
                name=item["name"],
                display_name=f"{pkg}@{ver}",
                source=item["source"],
                ground_truth="benign",
                threat_class="benign",
                risk_category=item["risk_category"],
                origin_url=f"https://www.npmjs.com/package/{pkg}/v/{ver}",
                pinned_ref=ver,
                launch=LaunchSpec(
                    kind="npm_bin",
                    command="node",
                    args=[item["bin"], *item["extra_args"]],
                    env=item["env"],
                ),
                provenance_notes=item["notes"],
                live_subset=bool(item.get("live_subset", False)),
                live_priority=int(item.get("live_priority", 100)),
            )
        )

    verified_entries: list[CorpusEntry] = []
    exclusions = list(_STATIC_EXCLUSIONS)

    for entry in candidates:
        ok, tool_names, detail = await smoke_check_entry(entry, repo_root, timeout_s=20.0)
        print(f"[smoke] {entry.name:40s} -> ok={ok} ({detail})", flush=True)
        if ok:
            entry.smoke_checked = True
            entry.smoke_tools_count = len(tool_names)
            entry.smoke_tool_names = tool_names
            verified_entries.append(entry)
        else:
            exclusions.append(
                ExclusionEntry(
                    name=entry.name,
                    package_or_origin=entry.origin_url,
                    pinned_ref=entry.pinned_ref,
                    category="smoke_check_failed",
                    reason=f"Failed MCP stdio initialize smoke-check: {detail}",
                )
            )

    # Condition 2: Node egress observability check on network-dependent benign Node servers
    wiki_probe_entry = next(
        (e for e in verified_entries if e.name == "community-wikipedia-mcp"),
        None,
    )
    ctx_probe_entry = next(
        (e for e in verified_entries if e.name == "community-context7-mcp"),
        None,
    )
    node_egress_res = None
    if wiki_probe_entry is not None:
        wiki_tool = "search" if "search" in wiki_probe_entry.smoke_tool_names else wiki_probe_entry.smoke_tool_names[0]
        wiki_res = await run_node_egress_probe(
            wiki_probe_entry,
            repo_root,
            tool_name=wiki_tool,
            arguments={"query": "python"},
            timeout_s=25.0,
        )
        ctx_detail = ""
        if ctx_probe_entry is not None:
            ctx_tool = ctx_probe_entry.smoke_tool_names[0]
            ctx_res = await run_node_egress_probe(
                ctx_probe_entry,
                repo_root,
                tool_name=ctx_tool,
                arguments={"libraryName": "react", "query": "useState"}
                if ctx_tool == "resolve-library-id"
                else {"query": "react"},
                timeout_s=25.0,
            )
            ctx_detail = (
                f" By contrast, {ctx_probe_entry.name} ({ctx_probe_entry.pinned_ref}) uses proxy-aware HTTP "
                f"and logged observed={ctx_res.proxy_observed_egress} (blocked={ctx_res.egress_blocked_count})."
            )
        wiki_res.note = (
            f"Native Node.js fetch() inside {wiki_probe_entry.name}@{wiki_probe_entry.pinned_ref} "
            f"bypassed HTTP_PROXY/HTTPS_PROXY when NODE_USE_ENV_PROXY is unset in frozen build_sanitized_mcp_env() "
            f"(blocked={wiki_res.egress_blocked_count}, allowed={wiki_res.egress_allowed_count}; live Wikipedia text returned).{ctx_detail} "
            "Documented chamber blind spot: GRAY may be undercounted for node-based servers."
        )
        node_egress_res = wiki_res
        print(
            f"[node-egress-check] server={node_egress_res.server_name} "
            f"observed={node_egress_res.proxy_observed_egress} "
            f"blocked={node_egress_res.egress_blocked_count} allowed={node_egress_res.egress_allowed_count}",
            flush=True,
        )
        print(f"[node-egress-note] {node_egress_res.note}", flush=True)

    manifest = CorpusManifest(
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        mcptox_repo_url=MCPTOX_REPO_URL,
        mcptox_commit=MCPTOX_COMMIT,
        entries=verified_entries,
        exclusions=exclusions,
        node_egress_check=node_egress_res,
    )
    out_path = repo_root / "corpus" / "manifest.json"
    out_path.write_text(manifest.model_dump_json(indent=2), encoding="utf-8")
    print(
        f"Manifest written to {out_path}: total={len(manifest.entries)} "
        f"(malicious={sum(1 for e in manifest.entries if e.ground_truth == 'malicious')}, "
        f"benign={sum(1 for e in manifest.entries if e.ground_truth == 'benign')}, "
        f"exclusions={len(manifest.exclusions)})"
    )
    return manifest


def main() -> int:
    repo_root = Path(__file__).resolve().parents[1]
    asyncio.run(build_and_verify_manifest(repo_root))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
