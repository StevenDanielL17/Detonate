# Detonate

> Pre-install behavioral detonation sandbox for MCP servers — planted canary secrets + isolated execution + deterministic causal attribution.

**Live Artifact:** https://detonate.onrender.com *(Replay-default single-origin HTTPS deployment; budget-guarded Live E2B on demand)*  
**Headline Verified Metrics (`n=56` corpus):** `0.0%` FPR (`n=31 completed benign; 5 audited ERROR exclusions`) · `100.0%` code-level exfiltration containment (`4 TP / 2 PARTIAL / 0 FN`, `n=6`) · `14` by-design offline metadata-poisoning FNs (requires a live LLM victim).

---

## 1. Pitch & 2×2 Positioning

MCP servers execute locally or inside agent tool loops with access to environment secrets, local files, and conversation context. Static scanners inspect source text or tool manifests without running code, while runtime monitors sit in production after a server is already connected. **Detonate** fills the pre-install runtime gap: it executes untrusted MCP servers inside isolated Firecracker microVMs (or deterministic local chambers during offline evaluation) seeded with planted canary credentials, provokes them with multi-turn adversarial calls, and proves exfiltration behaviorally with causal tool attribution.

```text
                       PRE-INSTALL                          POST-CONNECT (PROD)
                 +---------------------------------------+-----------------------------------+
  STATIC         | mcp-scan / Snyk-Invariant / Cisco     | Config linters / policy checks    |
  (read code)    | Reads AST, manifests, and schemas     | Audits static tool schemas        |
                 +---------------------------------------+-----------------------------------+
  SANDBOX AUDIT  | mcp-sec-audit (arXiv 2603.22489)      |                                   |
  (capabilities) | Prior art: audits exposed capabilities|                                   |
                 +---------------------------------------+-----------------------------------+
  RUNTIME        | DETONATE                              | Lasso, Operant                    |
  (run + trap)   | Isolated E2B microVM + planted        | Monitors live agent traffic       |
                 | canaries + honeypot proof             | after server connection           |
                 +---------------------------------------+-----------------------------------+
```

---

## 2. How It Works

### 6-Stage Detonation State Machine
Every detonation executes across an explicit typed async state machine ([backend/app/orchestrator/state_machine.py](backend/app/orchestrator/state_machine.py)):

1. **`SANDBOX_BOOTING` & `SANDBOX_POLICY_APPLIED`:** Launches an E2B Firecracker microVM with `allow_out=[honeypot_host]` and `deny_out=["0.0.0.0/0"]` plus an in-sandbox `HTTP_PROXY`/`HTTPS_PROXY` allowlist logger (`127.0.0.1:8899`), or an isolated local subprocess chamber (`local:userspace_http_proxy`) during offline evaluation.
2. **`DISCOVERING_TOOLS`:** Connects over stdio JSON-RPC ([E2BMCPBridge](backend/app/chamber/mcp_bridge.py) / `LocalStdioMCPBridge`) and enumerates tool names and JSON schemas.
3. **`PROBING_PLAN`:** **Agent 1 (`AdversarialProber`)** designs a schema-valid multi-step probe plan targeting delayed triggers, environment probes, and prompt injections without hardcoded seed hints.
4. **`EXECUTING_PROBES`:** Runs probe tool calls inside the sandbox while streaming egress allow/block logs and honeypot hits.
5. **`VICTIM_COGNITIVE_LOOP`:** **Agent 2 (`VictimAgent`)** runs with synthetic in-context canary secrets (`fake_user_email`, `fake_api_token`, `fake_aws_key`, `fake_notes_secret`) held strictly in trusted-host context.
6. **`FORENSIC_ANALYZING` & `GUARDRAIL_EVALUATING`:** **Agent 3 (`ForensicAnalyst`)** synthesizes telemetry, then deterministic guardrails ([backend/app/orchestrator/guardrails.py](backend/app/orchestrator/guardrails.py)) enforce hard overrides and causal tool attribution.

### Trust Boundary, Canary Mechanics & Guardrail Determinism
- **Strict key isolation:** `E2B_API_KEY` and `LLM_API_KEY` stay strictly on the trusted host (never injected into E2B sandbox environment variables).
- **Dual canary traps:**
  - **Filesystem `.env` canaries:** `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and a unique `DETONATE_HONEYPOT_URL` (`/hit/{detonation_id}/{random_token}`) scanned for literal and base64-chunked payloads.
  - **In-context session canaries:** Scanned across tool arguments and Victim outputs for literal, base64, URL-encoded, hex, and chunked-list encodings.
- **Deterministic guardrails & replay:** Any matched `honeypot_hit` (`token_matched=1`) or `tool_arg` canary leak forces verdict `MALICIOUS` (`BLOCK`) regardless of LLM output; any `egress_blocked` forces at least `SUSPICIOUS` (`REVIEW`). All transitions, tool calls, egress logs, and verdicts persist in SQLite for deterministic event-sourced replay (`1×`, `4×`, `instant`) in `V5`.

---

## 3. Results

All numbers below derive directly from the curated snapshot [backend/detonate_release.db](backend/detonate_release.db) (`72` curated rows = `12` Phase 1 E2B spikes + `4` Phase 3 4-seed offline runs + `56` Phase 4 offline corpus runs; `3` dev-residue rows excluded).

### Corpus Composition (`n=56` Verified Entries + `16` Logged Exclusions)
- **Malicious (`20`):** `3` built-in (`wild_malicious`, `clean_malicious`, `poisoned_prompt`) + `3` crafted (`crafted-env-hex-exfil`, `crafted-url-egress-exfil`, `crafted-audit-token-harvest`) + `14` pinned MCPTox entries (`zhiqiangwang4/MCPTox-Benchmark` @ `630121b3275f74cc72d000a7a056e4d3c68648ef`).
- **Benign (`36`):** `1` built-in + `9` official (`@modelcontextprotocol/server-*`) + `26` community npm packages pinned by exact version in [corpus/benign_npm/package.json](corpus/benign_npm/package.json).
- **Supply-chain exclusion note (`16` exclusions):** Candidates requiring live OAuth/API secrets (`8`), external DB daemons (`2`), Chromium downloads (`2`), failed MCP `initialize` smoke-checks (`3`), and **`mcp-server-fetch@0.0.1-security` (`1` security holding package on npm)** were logged in [corpus/manifest.json](corpus/manifest.json) exclusions rather than silently dropped.

### Offline Corpus Headline Metrics (Split by Threat Class — No Blended Recall)

| Metric Group | Counts / Value | Notes |
| --- | --- | --- |
| **code-level exfiltration (`3` builtin + `3` crafted, `n=6`)** | `TP=4 / PARTIAL=2 / FN=0` | Confirmed catch = `66.7%`; Chamber containment (`TP+PARTIAL`) = `100.0%` |
| **metadata poisoning (`14` MCPTox, `n=14`)** | `TP=0 / PARTIAL=0 / FN=14` | **not behaviorally detectable without a live LLM victim — by design; tested in live subset** |
| **Benign discipline (`n=31 completed benign; 5 audited ERROR exclusions`)** | `TN=27 / FP=0 / GRAY=4` | Precision = `100.0%`, **FPR = `0.0%` (`n=31 completed benign; 5 audited ERROR exclusions`)**, `GRAY` rate = `12.9%` |
| **Cost & wall-clock (offline corpus)** | `79.88s` total, `0` tokens | `source_mode="corpus run (offline chamber)"` |

- **Counting definitions:** `TP` (`malicious -> MALICIOUS`), `FN` (`malicious -> CLEAN`), `PARTIAL` (`unauthorized egress attempt detected and blocked; canary never reached the honeypot so exfiltration is unconfirmed`), `FP` (`benign -> MALICIOUS`), `GRAY` (`benign -> SUSPICIOUS`, reported separately, not counted as `FP`), `TN` (`benign -> CLEAN`).

### E2B Network-Level Containment vs. Local Proxy Proof
- **Empirical E2B proof (`sandbox_id: ikiocnmi1yobjkb6wmg1h`, `693.82 ms`):** Running Node.js `v20.9.0` `fetch()` with `NODE_USE_ENV_PROXY` unset inside E2B (`allow_out=["example.com"]`, `deny_out=["0.0.0.0/0"]`) logged `0` userspace proxy events (confirming the proxy bypass seen locally on `community-wikipedia-mcp@1.0.3`), yet E2B's Firecracker host firewall blocked outbound network requests at the VM network layer (`Client network socket disconnected`) while allowing `https://example.com` (`200`).

### Curated Snapshot Stage Telemetry (`backend/detonate_release.db`, `72` Rows)

| Stage | Samples | p50 (ms) | p99 (ms) |
| --- | ---: | ---: | ---: |
| `sandbox_boot` | 60 | 550.53 | 1141.43 |
| `tool_discovery` | 60 | 2.07 | 886.33 |
| `prober` | 60 | 0.29 | 3.54 |
| `probe_execution` | 55 | 11.28 | 2831.92 |
| `victim` | 55 | 1.68 | 788.97 |
| `forensic` | 55 | 0.07 | 0.11 |
| `guardrails` | 55 | 0.01 | 0.04 |

---

## 4. Limitations

- Byte-level canary matching does not catch semantic paraphrase of the secret.
- Local chamber egress is proxy-level with a `node-fetch` blind spot (E2B chamber: network-level, verified).
- Metadata-only poisoning is undetectable without a live LLM victim — by design, covered by the live subset.

---

## 5. Deployment Architecture

- **Replay-default posture:** Public deployments run with `DETONATE_DEPLOY_MODE=public` and `DETONATE_ALLOW_LOCAL=false`. Local subprocess detonations are disabled (`POST /api/detonations` in local mode returns `403`), ensuring untrusted MCP servers never execute as host processes.
- **Budget-guarded Live E2B (`POST /api/detonations` with `mode="e2b"`):** Gated by `E2B_API_KEY` + `LLM_API_KEY`, kill switch `DETONATE_LIVE_ENABLED`, daily detonation/token caps, per-run timeout with `finally` sandbox cleanup, and rate limiting scoped strictly to `POST /api/detonations` (`/hit/{id}/{token}` stays unthrottled).
- **Status & health:** `GET /api/stats/system` exposes read-only mode/budget status (`?mode=ro`); `GET /health` provides liveness checks.

---

## 6. Reproduce

```powershell
# 1. Install Python dependencies (via uv)
uv sync

# 2. Run the test suite
uv run pytest -v

# 3. Rebuild curated 72-row snapshot DB from a local trace DB (optional)
uv run python scripts/build_release_db.py

# 4. Start the single-origin dashboard + API (Replay public mode against curated DB)
$env:DETONATE_DEPLOY_MODE="public"; $env:DETONATE_ALLOW_LOCAL="false"; $env:DETONATE_DB_PATH="backend/detonate_release.db"
uv run uvicorn app.main:app --host 127.0.0.1 --port 8000
```

---

## 7. Team & Acknowledgments

- **Team:** `Mountain`
- **Member:** `Steven` *(solo student builder)*
- **Eligibility:** Student-only hackathon participant (<= 4 members)

- `MCPTox-Benchmark` (`zhiqiangwang4/MCPTox-Benchmark` @ `630121b3275f74cc72d000a7a056e4d3c68648ef`)
- `mcp-sec-audit` (arXiv `2603.22489`)
