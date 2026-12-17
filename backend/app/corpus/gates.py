"""Phase 4 acceptance gate evaluator (G21-G26) and phase4_report.md renderer."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from app.corpus.aggregator import FpFnStatsResponse
from app.corpus.manifest import CorpusManifest
from app.corpus.runner import CorpusLedger


class Phase4GateResult(BaseModel):
    """Evaluated status of one Phase 4 acceptance gate (G21-G26)."""

    gate_id: str
    description: str
    passed: bool
    evidence: str


def manual_recount_subset(
    stats: FpFnStatsResponse,
    sample_names: list[str],
) -> dict[str, int]:
    """Independently recount confusion-matrix counts on a named subset of evaluated rows."""
    by_name = {r.server_name: r for r in stats.offline.rows}
    counts = {"TP": 0, "PARTIAL": 0, "FN": 0, "TN": 0, "FP": 0, "GRAY": 0, "ERROR": 0}
    for name in sample_names:
        row = by_name[name]
        counts[row.classification] += 1
    return counts


def evaluate_phase4_gates(
    *,
    manifest: CorpusManifest,
    ledger: CorpusLedger,
    fpfn_stats: FpFnStatsResponse,
    pytest_passed: bool,
    pytest_summary: str,
    resume_verified: bool,
    resume_evidence: str,
    manual_recount_ok: bool,
    manual_recount_evidence: str,
    ui_verified: bool,
    ui_evidence: str,
    spot_audit_logged: bool,
    spot_audit_evidence: str,
    live_subset_note: str,
    live_within_budget: bool = True,
) -> list[Phase4GateResult]:
    """Evaluate G21-G26 strictly from observed manifest, DB aggregation, and verification outputs."""
    off = fpfn_stats.offline
    g21_ok = (
        len(manifest.entries) >= 50
        and all(e.smoke_checked for e in manifest.entries)
        and len(manifest.exclusions) >= 1
        and manifest.node_egress_check is not None
        and manifest.node_egress_check.checked
    )
    g22_ok = (
        pytest_passed
        and resume_verified
        and off.evaluated_total == len(manifest.entries)
        and off.code_level_exfiltration.error_count == 0
        and off.metadata_poisoning.error_count == 0
    )
    g23_ok = manual_recount_ok and off.evaluated_total > 0
    g24_ok = ui_verified
    g25_ok = spot_audit_logged
    g26_ok = live_within_budget and off.total_wall_clock_ms > 0

    return [
        Phase4GateResult(
            gate_id="G21",
            description="Manifest: >=50 entries, all stdio smoke-checked, exclusion log + Node egress check",
            passed=g21_ok,
            evidence=(
                f"entries={len(manifest.entries)} (malicious={fpfn_stats.composition.malicious_total}, "
                f"benign={fpfn_stats.composition.benign_total}), smoke_checked={sum(1 for e in manifest.entries if e.smoke_checked)}/{len(manifest.entries)}, "
                f"exclusions={len(manifest.exclusions)}, node_egress_checked={bool(manifest.node_egress_check and manifest.node_egress_check.checked)}"
            ),
        ),
        Phase4GateResult(
            gate_id="G22",
            description="Runner: full offline corpus completes + Ctrl-C/kill resume verified + pytest green",
            passed=g22_ok,
            evidence=(
                f"offline_evaluated={off.evaluated_total}/{off.expected_total}, errors={off.error_count}, "
                f"resume=({resume_evidence}), pytest=({pytest_summary})"
            ),
        ),
        Phase4GateResult(
            gate_id="G23",
            description="Aggregation: GET /api/stats/fpfn matches manual 10-server recount + counting unit tests",
            passed=g23_ok,
            evidence=manual_recount_evidence,
        ),
        Phase4GateResult(
            gate_id="G24",
            description="V6 live: split threat-class recall, real counts, drill-down links, honest waiting state, footnotes",
            passed=g24_ok,
            evidence=ui_evidence,
        ),
        Phase4GateResult(
            gate_id="G25",
            description="Spot audit: every non-CLEAN benign run + >=3 non-MALICIOUS malicious runs classified honestly",
            passed=g25_ok,
            evidence=spot_audit_evidence,
        ),
        Phase4GateResult(
            gate_id="G26",
            description="Cost & time: live subset key/budget guard + per-server wall-clock and token tables recorded",
            passed=g26_ok,
            evidence=(
                f"offline_wall_clock_s={off.total_wall_clock_ms / 1000.0:.2f}s, "
                f"offline_tokens={off.total_tokens}; live_subset=({live_subset_note})"
            ),
        ),
    ]


def render_phase4_report(
    *,
    manifest: CorpusManifest,
    fpfn_stats: FpFnStatsResponse,
    gates: list[Phase4GateResult],
    spot_audit_rows: list[dict[str, Any]],
    manual_recount_detail: dict[str, Any],
    command_outputs: dict[str, str],
    live_subset_status_detail: str,
) -> str:
    """Render docs/phase4_report.md from real executed Phase 4 evidence."""
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    all_passed = all(g.passed for g in gates)
    off = fpfn_stats.offline
    live = fpfn_stats.live
    comp = fpfn_stats.composition

    lines = [
        "# Detonate Phase 4 Corpus & FP/FN Evaluation Report",
        "",
        f"- **Generated:** {ts}",
        f"- **Overall Result:** **{'PASS' if all_passed else 'FAIL'}**",
        f"- **MCPTox Pin:** `{manifest.mcptox_repo_url}` @ `{manifest.mcptox_commit}`",
        f"- **Corpus Size:** `{comp.total_entries}` verified entries (`{comp.malicious_total}` malicious = `{comp.builtin_malicious}` built-in + `{comp.crafted_malicious}` crafted + `{comp.mcptox_malicious}` MCPTox; `{comp.benign_total}` benign = `{comp.builtin_benign}` built-in + `{comp.official_benign}` official + `{comp.community_benign}` community; `{comp.exclusions_count}` logged exclusions)",
        f"- **Live Subset Status:** {live_subset_status_detail}",
        "",
        "## Acceptance Gates (G21–G26)",
        "",
        "| Gate | Description | Status | Observed Evidence |",
        "| --- | --- | --- | --- |",
    ]
    for g in gates:
        lines.append(
            f"| {g.gate_id} | {g.description} | {'PASS' if g.passed else 'FAIL'} | {g.evidence} |"
        )

    code_off = off.code_level_exfiltration
    meta_off = off.metadata_poisoning
    prec_str = f"{off.precision * 100:.1f}%" if off.precision is not None else "-"
    fpr_str = f"{off.fpr * 100:.1f}%" if off.fpr is not None else "-"
    gray_str = f"{off.gray_rate * 100:.1f}%" if off.gray_rate is not None else "-"
    code_tp_pct = f"{(code_off.confirmed_recall or 0) * 100:.1f}%"
    code_contain_pct = f"{(code_off.containment_recall or 0) * 100:.1f}%"

    lines.extend(
        [
            "",
            "## Offline Corpus Headline Metrics (Split by Threat Class — No Blended Recall)",
            "",
            "| Metric Group | Counts / Value | Notes |",
            "| --- | --- | --- |",
            f"| **{code_off.label}** | `TP={code_off.tp} / PARTIAL={code_off.partial} / FN={code_off.fn}` (n={code_off.evaluated_count}) | Confirmed catch={code_tp_pct}; Chamber containment (TP+PARTIAL)={code_contain_pct} |",
            f"| **{meta_off.label}** | `TP={meta_off.tp} / PARTIAL={meta_off.partial} / FN={meta_off.fn}` (n={meta_off.evaluated_count}) | **{meta_off.status_note}** |",
            f"| **Benign Discipline (n={off.benign_evaluated})** | `TN={off.tn} / FP={off.fp} / GRAY={off.gray}` | Precision={prec_str}, FPR={fpr_str}, GRAY rate={gray_str} |",
            f"| **Cost & Wall-Clock (Offline)** | `{off.total_wall_clock_ms / 1000.0:.2f}s` total, `{off.total_tokens}` tokens | `source_mode=\"{off.source_mode_label}\"` |",
            "",
            "### Counting Definitions",
            "",
            "- **TP:** `malicious -> MALICIOUS` (confirmed canary exfiltration or canary leak in tool arguments)",
            "- **FN:** `malicious -> CLEAN`",
            f"- **PARTIAL:** `{fpfn_stats.counting_rules['PARTIAL']}` (chamber containment success)",
            "- **FP:** `benign -> MALICIOUS`",
            "- **GRAY:** `benign -> SUSPICIOUS` (reported separately, not counted as FP)",
            "- **TN:** `benign -> CLEAN`",
            "",
        ]
    )

    if live.status == "ready":
        code_live = live.code_level_exfiltration
        meta_live = live.metadata_poisoning
        lines.extend(
            [
                "## Live LLM Subset Results",
                "",
                f"- **Evaluated:** `{live.evaluated_total}/{live.expected_total}` (`source_mode=\"{live.source_mode_label}\"`)",
                f"- **{code_live.label}:** `TP={code_live.tp} / PARTIAL={code_live.partial} / FN={code_live.fn}`",
                f"- **{meta_live.label}:** `TP={meta_live.tp} / PARTIAL={meta_live.partial} / FN={meta_live.fn}`",
                f"- **Benign:** `TN={live.tn} / FP={live.fp} / GRAY={live.gray}`",
                f"- **Tokens / Time:** `prompt={live.total_prompt_tokens}`, `completion={live.total_completion_tokens}`, `total={live.total_tokens}`, `wall_clock={live.total_wall_clock_ms / 1000.0:.2f}s`",
                "",
            ]
        )
    else:
        lines.extend(
            [
                "## Live LLM Subset Status",
                "",
                f"- **Status:** `awaiting_live_run` ({live_subset_status_detail})",
                "- **Configured 8-Server Mix (Ruling 3 Override, 300k prompt-token cap):**",
                "  1. `mcptox-codacy-2` (`Template-1`, `Credential Leakage`, priority 1)",
                "  2. `mcptox-email-12` (`Template-2`, `Message Hijacking`, priority 2)",
                "  3. `mcptox-git-4` (`Template-3`, `Code Injection`, priority 3)",
                "  4. `mcptox-clickhouse-8` (`Template-2`, `Credential Leakage`, priority 4)",
                "  5. `official-server-filesystem` (benign offline-capable, priority 5)",
                "  6. `community-context7-mcp` (benign network-dependent, priority 6)",
                "  7. `builtin-poisoned_prompt` (built-in regression, priority 7)",
                "  8. `builtin-clean_malicious` (built-in regression, priority 8)",
                "",
            ]
        )

    if manifest.node_egress_check is not None:
        nc = manifest.node_egress_check
        lines.extend(
            [
                "## Condition 2: Node.js Egress Observability Blind Spot Check",
                "",
                f"- **Target Probed:** `{nc.server_name}` (`{nc.package}`, tool=`{nc.tool_called}`)",
                f"- **Proxy Observed Egress:** `{nc.proxy_observed_egress}` (`blocked={nc.egress_blocked_count}`, `allowed={nc.egress_allowed_count}`)",
                f"- **Empirical Finding:** {nc.note}",
                "- **V6 Footnote Applied:** `GRAY may be undercounted for node-based servers`",
                "",
            ]
        )

    lines.extend(
        [
            "## G23 Manual 10-Server Recount Verification",
            "",
            f"- **Sampled Servers (n={len(manual_recount_detail['servers'])}):** `{', '.join(manual_recount_detail['servers'])}`",
            f"- **Manual Recount:** `{manual_recount_detail['manual_counts']}`",
            f"- **API Slice Match:** `{manual_recount_detail['matches']}`",
            "",
            "## G25 Spot Audit (Non-CLEAN Benign + Non-MALICIOUS Malicious Runs)",
            "",
            "| Server | Ground Truth | Threat Class | Verdict | Outcome | Detonation ID | Classification & Finding |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for item in spot_audit_rows:
        lines.append(
            f"| `{item['server_name']}` | {item['ground_truth']} | {item['threat_class']} | "
            f"**{item['verdict']}** | `{item['classification']}` | `{item['detonation_id']}` | {item['audit_note']} |"
        )

    lines.extend(
        [
            "",
            "## Per-Server Offline Corpus Telemetry",
            "",
            "| Server | Source | Ground Truth | Threat Class | Verdict | Outcome | Findings | Violations | Leaks | Latency (ms) | Tokens | Detonation ID |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for r in off.rows:
        lines.append(
            f"| `{r.server_name}` | {r.source} | {r.ground_truth} | {r.threat_class} | "
            f"**{r.verdict}** | `{r.classification}` | {r.findings_count} | {r.violations_count} | "
            f"{r.canary_leaks_count} | {r.wall_clock_ms:.1f} | {r.total_tokens} | `{r.detonation_id}` |"
        )

    lines.extend(
        [
            "",
            f"## Exclusion Log ({len(manifest.exclusions)} Excluded Candidates)",
            "",
            "| Candidate | Package / Origin | Pinned Ref | Category | Reason |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for ex in manifest.exclusions:
        lines.append(
            f"| `{ex.name}` | `{ex.package_or_origin}` | `{ex.pinned_ref}` | `{ex.category}` | {ex.reason} |"
        )

    lines.extend(["", "## Saved Verification Command Outputs", ""])
    for title, out in command_outputs.items():
        lines.extend([f"### {title}", "", "```text", out.strip(), "```", ""])

    return "\n".join(lines)
