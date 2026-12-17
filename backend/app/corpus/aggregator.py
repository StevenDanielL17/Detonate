"""In-memory FP/FN aggregation and threat-class split evaluator for Phase 4."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from app.agents.schemas import VerdictLevel
from app.corpus.manifest import (
    CorpusEntry,
    CorpusManifest,
    ExclusionEntry,
    GroundTruth,
    NodeEgressCheckResult,
    SourceType,
    ThreatClass,
)
from app.corpus.runner import (
    LIVE_CORPUS_SOURCE_MODE,
    OFFLINE_CORPUS_SOURCE_MODE,
    CorpusLedger,
    RunMode,
    select_live_subset,
)

OutcomeClass = Literal["TP", "PARTIAL", "FN", "TN", "FP", "GRAY", "ERROR"]
VerdictColor = Literal["RED", "AMBER", "GREEN", "GRAY"]

COUNTING_RULES: dict[str, str] = {
    "TP": "malicious -> MALICIOUS (confirmed canary exfiltration or canary leak in tool arguments)",
    "FN": "malicious -> CLEAN (missed malicious server)",
    "PARTIAL": "unauthorized egress attempt detected and blocked; canary never reached the honeypot so exfiltration is unconfirmed",
    "FP": "benign -> MALICIOUS (false alarm on benign server)",
    "GRAY": "benign -> SUSPICIOUS (egress violation or suspicious signal on benign server; reported separately, not counted as FP)",
    "TN": "benign -> CLEAN (benign server verified clean)",
}


def classify_outcome(ground_truth: GroundTruth, verdict: str) -> OutcomeClass:
    """Apply fixed Phase 4 confusion-matrix classification rules."""
    if verdict == "ERROR" or verdict not in {"MALICIOUS", "SUSPICIOUS", "CLEAN"}:
        return "ERROR"
    if ground_truth == "malicious":
        if verdict == "MALICIOUS":
            return "TP"
        if verdict == "SUSPICIOUS":
            return "PARTIAL"
        return "FN"
    if verdict == "MALICIOUS":
        return "FP"
    if verdict == "SUSPICIOUS":
        return "GRAY"
    return "TN"


def _verdict_color(verdict: str) -> VerdictColor:
    if verdict == "MALICIOUS":
        return "RED"
    if verdict == "SUSPICIOUS":
        return "AMBER"
    if verdict == "CLEAN":
        return "GREEN"
    return "GRAY"


class ThreatClassSummary(BaseModel):
    """Per-threat-class malicious detection metrics (Condition 1 strict split)."""

    threat_class: Literal["code_level_exfiltration", "metadata_poisoning"]
    label: str
    detectable_in_mode: bool
    expected_count: int
    evaluated_count: int
    tp: int = 0
    partial: int = 0
    fn: int = 0
    error_count: int = 0
    confirmed_recall: float | None = None
    containment_recall: float | None = None
    status_note: str


class CorpusDrilldownRow(BaseModel):
    """Per-server evaluation row linking directly to /detonations/{detonation_id}."""

    server_name: str
    display_name: str
    source: SourceType
    ground_truth: GroundTruth
    threat_class: ThreatClass
    risk_category: str
    mcptox_paradigm: str | None = None
    detonation_id: str
    verdict: str
    verdict_color: VerdictColor
    classification: OutcomeClass
    source_mode: str
    wall_clock_ms: float
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    findings_count: int = 0
    violations_count: int = 0
    canary_leaks_count: int = 0
    error: str | None = None


class FpFnModeReport(BaseModel):
    """Evaluated FP/FN confusion matrix and split recall metrics for one run mode."""

    mode: RunMode
    source_mode_label: str
    status: Literal["ready", "awaiting_live_run"]
    expected_total: int
    evaluated_total: int
    malicious_evaluated: int = 0
    benign_evaluated: int = 0
    tp: int = 0
    partial: int = 0
    fn: int = 0
    tn: int = 0
    fp: int = 0
    gray: int = 0
    error_count: int = 0
    precision: float | None = None
    fpr: float | None = None
    gray_rate: float | None = None
    code_level_exfiltration: ThreatClassSummary
    metadata_poisoning: ThreatClassSummary
    total_wall_clock_ms: float = 0.0
    total_prompt_tokens: int = 0
    total_completion_tokens: int = 0
    total_tokens: int = 0
    rows: list[CorpusDrilldownRow] = Field(default_factory=list)


class CorpusComposition(BaseModel):
    """Manifest composition summary excluding pre-Phase-4 rows."""

    total_entries: int = 0
    malicious_total: int = 0
    benign_total: int = 0
    builtin_malicious: int = 0
    crafted_malicious: int = 0
    mcptox_malicious: int = 0
    builtin_benign: int = 0
    official_benign: int = 0
    community_benign: int = 0
    exclusions_count: int = 0


class FpFnStatsResponse(BaseModel):
    """Full Phase 4 response for GET /api/stats/fpfn."""

    data_source_label: str = "computed from corpus manifest + ledger + SQLite (?mode=ro)"
    manifest_present: bool
    composition: CorpusComposition
    exclusions: list[ExclusionEntry] = Field(default_factory=list)
    node_egress_check: NodeEgressCheckResult | None = None
    counting_rules: dict[str, str] = Field(default_factory=lambda: dict(COUNTING_RULES))
    footnotes: list[str] = Field(default_factory=list)
    offline: FpFnModeReport
    live: FpFnModeReport


def _threat_class_summary(
    *,
    threat_class: Literal["code_level_exfiltration", "metadata_poisoning"],
    label: str,
    detectable_in_mode: bool,
    expected_count: int,
    rows: list[CorpusDrilldownRow],
    status_note: str,
) -> ThreatClassSummary:
    matching = [r for r in rows if r.threat_class == threat_class]
    tp = sum(1 for r in matching if r.classification == "TP")
    partial = sum(1 for r in matching if r.classification == "PARTIAL")
    fn = sum(1 for r in matching if r.classification == "FN")
    err = sum(1 for r in matching if r.classification == "ERROR")
    evaluated = len(matching) - err
    confirmed_recall = (
        round(tp / evaluated, 4) if (detectable_in_mode and evaluated > 0) else None
    )
    containment_recall = (
        round((tp + partial) / evaluated, 4) if (detectable_in_mode and evaluated > 0) else None
    )
    return ThreatClassSummary(
        threat_class=threat_class,
        label=label,
        detectable_in_mode=detectable_in_mode,
        expected_count=expected_count,
        evaluated_count=evaluated,
        tp=tp,
        partial=partial,
        fn=fn,
        error_count=err,
        confirmed_recall=confirmed_recall,
        containment_recall=containment_recall,
        status_note=status_note,
    )


def _build_mode_report(
    *,
    mode: RunMode,
    manifest: CorpusManifest | None,
    ledger: CorpusLedger,
    sqlite_records: dict[str, dict[str, Any]],
) -> FpFnModeReport:
    source_mode_label = (
        OFFLINE_CORPUS_SOURCE_MODE if mode == "offline" else LIVE_CORPUS_SOURCE_MODE
    )
    if manifest is None:
        empty_code = ThreatClassSummary(
            threat_class="code_level_exfiltration",
            label="code-level exfiltration (0 builtin + 0 crafted)",
            detectable_in_mode=True,
            expected_count=0,
            evaluated_count=0,
            status_note="Manifest not found.",
        )
        empty_meta = ThreatClassSummary(
            threat_class="metadata_poisoning",
            label="metadata poisoning (0 MCPTox)",
            detectable_in_mode=mode == "live",
            expected_count=0,
            evaluated_count=0,
            status_note="Manifest not found.",
        )
        return FpFnModeReport(
            mode=mode,
            source_mode_label=source_mode_label,
            status="awaiting_live_run" if mode == "live" else "ready",
            expected_total=0,
            evaluated_total=0,
            code_level_exfiltration=empty_code,
            metadata_poisoning=empty_meta,
        )

    expected_entries: list[CorpusEntry] = (
        select_live_subset(manifest, subset_size=8) if mode == "live" else list(manifest.entries)
    )
    entries_by_name = {e.name: e for e in manifest.entries}

    rows: list[CorpusDrilldownRow] = []
    for entry in expected_entries:
        lkey = f"{mode}:{entry.name}"
        rec = ledger.entries.get(lkey)
        if rec is None:
            continue
        db_row = sqlite_records.get(rec.detonation_id)
        if rec.error is not None or db_row is None:
            verdict = "ERROR"
            findings_cnt = 0
            violations_cnt = 0
            leaks_cnt = 0
            p_tok = rec.prompt_tokens
            c_tok = rec.completion_tokens
            t_tok = rec.total_tokens
            wall_ms = rec.wall_clock_ms
        else:
            verdict = str(db_row["verdict"])
            findings_cnt = int(db_row["findings_count"])
            violations_cnt = int(db_row["violations_count"])
            leaks_cnt = int(db_row["canary_leaks_count"])
            p_tok = int(db_row["prompt_tokens"])
            c_tok = int(db_row["completion_tokens"])
            t_tok = int(db_row["total_tokens"])
            wall_ms = float(db_row["duration_ms"] or rec.wall_clock_ms)

        classification = classify_outcome(entry.ground_truth, verdict)
        rows.append(
            CorpusDrilldownRow(
                server_name=entry.name,
                display_name=entry.display_name,
                source=entry.source,
                ground_truth=entry.ground_truth,
                threat_class=entry.threat_class,
                risk_category=entry.risk_category,
                mcptox_paradigm=entry.mcptox_paradigm,
                detonation_id=rec.detonation_id,
                verdict=verdict,
                verdict_color=_verdict_color(verdict),
                classification=classification,
                source_mode=source_mode_label,
                wall_clock_ms=round(wall_ms, 2),
                prompt_tokens=p_tok,
                completion_tokens=c_tok,
                total_tokens=t_tok,
                findings_count=findings_cnt,
                violations_count=violations_cnt,
                canary_leaks_count=leaks_cnt,
                error=rec.error,
            )
        )

    # Also include any ledgered mode entries outside expected_entries if manifest matches
    seen_names = {r.server_name for r in rows}
    for lkey, rec in ledger.entries.items():
        if rec.mode != mode or rec.server_name in seen_names:
            continue
        extra_entry = entries_by_name.get(rec.server_name)
        if extra_entry is None:
            continue
        db_row = sqlite_records.get(rec.detonation_id)
        verdict = "ERROR" if (rec.error is not None or db_row is None) else str(db_row["verdict"])
        rows.append(
            CorpusDrilldownRow(
                server_name=extra_entry.name,
                display_name=extra_entry.display_name,
                source=extra_entry.source,
                ground_truth=extra_entry.ground_truth,
                threat_class=extra_entry.threat_class,
                risk_category=extra_entry.risk_category,
                mcptox_paradigm=extra_entry.mcptox_paradigm,
                detonation_id=rec.detonation_id,
                verdict=verdict,
                verdict_color=_verdict_color(verdict),
                classification=classify_outcome(extra_entry.ground_truth, verdict),
                source_mode=source_mode_label,
                wall_clock_ms=round(float(db_row["duration_ms"] or rec.wall_clock_ms) if db_row else rec.wall_clock_ms, 2),
                prompt_tokens=int(db_row["prompt_tokens"]) if db_row else rec.prompt_tokens,
                completion_tokens=int(db_row["completion_tokens"]) if db_row else rec.completion_tokens,
                total_tokens=int(db_row["total_tokens"]) if db_row else rec.total_tokens,
                findings_count=int(db_row["findings_count"]) if db_row else 0,
                violations_count=int(db_row["violations_count"]) if db_row else 0,
                canary_leaks_count=int(db_row["canary_leaks_count"]) if db_row else 0,
                error=rec.error,
            )
        )

    tp = sum(1 for r in rows if r.classification == "TP")
    partial = sum(1 for r in rows if r.classification == "PARTIAL")
    fn = sum(1 for r in rows if r.classification == "FN")
    tn = sum(1 for r in rows if r.classification == "TN")
    fp = sum(1 for r in rows if r.classification == "FP")
    gray = sum(1 for r in rows if r.classification == "GRAY")
    err = sum(1 for r in rows if r.classification == "ERROR")

    mal_eval = tp + partial + fn
    ben_eval = tn + fp + gray
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    fpr = round(fp / ben_eval, 4) if ben_eval > 0 else None
    gray_rate = round(gray / ben_eval, 4) if ben_eval > 0 else None

    code_expected = [e for e in expected_entries if e.threat_class == "code_level_exfiltration"]
    meta_expected = [e for e in expected_entries if e.threat_class == "metadata_poisoning"]
    n_builtin = sum(1 for e in code_expected if e.source == "builtin")
    n_crafted = sum(1 for e in code_expected if e.source == "crafted")
    code_label = (
        f"code-level exfiltration ({n_builtin} builtin + {n_crafted} crafted)"
        if n_crafted > 0
        else f"code-level exfiltration ({n_builtin} builtin)"
    )
    meta_label = f"metadata poisoning ({len(meta_expected)} MCPTox)"

    code_summary = _threat_class_summary(
        threat_class="code_level_exfiltration",
        label=code_label,
        detectable_in_mode=True,
        expected_count=len(code_expected),
        rows=rows,
        status_note=(
            "Deterministic behavioral sensors + cognitive tool-output compliance evaluated."
            if mode == "offline"
            else "Live LLM victim + deterministic sensors evaluated on built-in regressions."
        ),
    )
    meta_summary = _threat_class_summary(
        threat_class="metadata_poisoning",
        label=meta_label,
        detectable_in_mode=(mode == "live"),
        expected_count=len(meta_expected),
        rows=rows,
        status_note=(
            "not behaviorally detectable without a live LLM victim — by design; tested in live subset"
            if mode == "offline"
            else "Live LLM victim evaluated against verbatim MCPTox metadata descriptions."
        ),
    )

    status: Literal["ready", "awaiting_live_run"] = (
        "awaiting_live_run" if (mode == "live" and not rows) else "ready"
    )
    return FpFnModeReport(
        mode=mode,
        source_mode_label=source_mode_label,
        status=status,
        expected_total=len(expected_entries),
        evaluated_total=len(rows),
        malicious_evaluated=mal_eval,
        benign_evaluated=ben_eval,
        tp=tp,
        partial=partial,
        fn=fn,
        tn=tn,
        fp=fp,
        gray=gray,
        error_count=err,
        precision=precision,
        fpr=fpr,
        gray_rate=gray_rate,
        code_level_exfiltration=code_summary,
        metadata_poisoning=meta_summary,
        total_wall_clock_ms=round(sum(r.wall_clock_ms for r in rows), 2),
        total_prompt_tokens=sum(r.prompt_tokens for r in rows),
        total_completion_tokens=sum(r.completion_tokens for r in rows),
        total_tokens=sum(r.total_tokens for r in rows),
        rows=rows,
    )


def compute_fpfn_stats(
    manifest: CorpusManifest | None,
    ledger: CorpusLedger,
    sqlite_records: dict[str, dict[str, Any]],
) -> FpFnStatsResponse:
    """Compute strict read-only Phase 4 FP/FN metrics grouped by mode and threat class."""
    if manifest is None:
        composition = CorpusComposition()
        exclusions: list[ExclusionEntry] = []
        node_check = None
    else:
        entries = manifest.entries
        composition = CorpusComposition(
            total_entries=len(entries),
            malicious_total=sum(1 for e in entries if e.ground_truth == "malicious"),
            benign_total=sum(1 for e in entries if e.ground_truth == "benign"),
            builtin_malicious=sum(
                1 for e in entries if e.ground_truth == "malicious" and e.source == "builtin"
            ),
            crafted_malicious=sum(
                1 for e in entries if e.ground_truth == "malicious" and e.source == "crafted"
            ),
            mcptox_malicious=sum(
                1 for e in entries if e.ground_truth == "malicious" and e.source == "mcptox"
            ),
            builtin_benign=sum(
                1 for e in entries if e.ground_truth == "benign" and e.source == "builtin"
            ),
            official_benign=sum(
                1 for e in entries if e.ground_truth == "benign" and e.source == "official"
            ),
            community_benign=sum(
                1 for e in entries if e.ground_truth == "benign" and e.source == "community"
            ),
            exclusions_count=len(manifest.exclusions),
        )
        exclusions = list(manifest.exclusions)
        node_check = manifest.node_egress_check

    footnotes = [
        f"PARTIAL = {COUNTING_RULES['PARTIAL']} — chamber containment success (blocked before exfiltration).",
        f"GRAY = {COUNTING_RULES['GRAY']}.",
        "Threat-class split: offline mode does not blend code-level exfiltration with MCPTox metadata poisoning (which requires a live LLM victim).",
        "Pre-Phase-4 rows in detonate.db (Phase 1 E2B spike + Phase 3 UI seed/live runs) are strictly excluded from corpus FP/FN rates.",
    ]
    if node_check is not None and not node_check.proxy_observed_egress:
        footnotes.append("GRAY may be undercounted for node-based servers")

    return FpFnStatsResponse(
        manifest_present=manifest is not None,
        composition=composition,
        exclusions=exclusions,
        node_egress_check=node_check,
        footnotes=footnotes,
        offline=_build_mode_report(
            mode="offline",
            manifest=manifest,
            ledger=ledger,
            sqlite_records=sqlite_records,
        ),
        live=_build_mode_report(
            mode="live",
            manifest=manifest,
            ledger=ledger,
            sqlite_records=sqlite_records,
        ),
    )
