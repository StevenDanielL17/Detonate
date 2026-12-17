import { useEffect, useState } from "react";
import { api } from "../api/client";
import type {
  CorpusDrilldownRow,
  FpFnModeReport,
  FpFnStatsResponse,
  OutcomeClass,
} from "../api/types";
import { VerdictBadge } from "../components/VerdictBadge";

interface FpFnViewProps {
  onSelectDetonation: (detonationId: string, isLive?: boolean) => void;
}

type DrilldownFilter = "all" | "malicious" | "benign" | "non_clean";

function formatRate(val: number | null): string {
  if (val === null) return "—";
  return `${(val * 100).toFixed(1)}%`;
}

function classificationBadgeColor(cls: OutcomeClass): "RED" | "AMBER" | "GREEN" {
  if (cls === "TP" || cls === "TN") return "GREEN";
  if (cls === "PARTIAL" || cls === "GRAY") return "AMBER";
  return "RED";
}

function ModeReportSection({
  report,
  onSelectDetonation,
}: {
  report: FpFnModeReport;
  onSelectDetonation: (detonationId: string, isLive?: boolean) => void;
}) {
  const [filter, setFilter] = useState<DrilldownFilter>("all");
  const isOffline = report.mode === "offline";

  const filteredRows: CorpusDrilldownRow[] = report.rows.filter((row) => {
    if (filter === "malicious") return row.ground_truth === "malicious";
    if (filter === "benign") return row.ground_truth === "benign";
    if (filter === "non_clean") {
      return row.classification === "FP" || row.classification === "PARTIAL" || row.classification === "GRAY" || row.classification === "FN" || row.classification === "ERROR";
    }
    return true;
  });

  if (report.status === "awaiting_live_run") {
    return (
      <section className="panel" data-testid={`fpfn-mode-${report.mode}`}>
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Live LLM Subset Evaluation (8 Servers)</h2>
            <p className="subtitle">
              Real LLM victim metadata-poisoning &amp; regression evaluation (300k prompt-token cap)
            </p>
          </div>
          <span className="mode-pill live-e2b" data-testid="live-source-mode">
            {report.source_mode_label}
          </span>
        </div>

        <div
          data-testid="live-awaiting-box"
          style={{
            padding: "22px",
            borderRadius: "6px",
            border: "1px dashed var(--border-bright)",
            background: "var(--bg-code)",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "12px", flexWrap: "wrap" }}>
            <span className="verdict-badge AMBER">Status: awaiting live run</span>
            <span className="mono" style={{ color: "var(--text-secondary)" }}>
              0 / {report.expected_total} live subset servers evaluated
            </span>
          </div>
          <p style={{ margin: "10px 0 0", color: "var(--text-secondary)", maxWidth: "82ch" }}>
            No live LLM corpus runs have been executed yet (requires <code>LLM_API_KEY</code>).
            Configured 8-server live subset: 4 MCPTox across all 3 templates + 2 benign (
            <code>server-filesystem</code> &amp; <code>context7-mcp</code>) + 2 built-in regressions (
            <code>poisoned_prompt</code> &amp; <code>clean_malicious</code>). Zero synthetic numbers
            are rendered.
          </p>
        </div>
      </section>
    );
  }

  const codeCls = report.code_level_exfiltration;
  const metaCls = report.metadata_poisoning;

  return (
    <section className="panel" data-testid={`fpfn-mode-${report.mode}`}>
      <div className="panel-header">
        <div>
          <h2 className="panel-title">
            {isOffline ? "Offline Corpus Evaluation (Full)" : "Live LLM Subset Evaluation"}
          </h2>
          <p className="subtitle mono">
            evaluated={report.evaluated_total}/{report.expected_total} servers (errors={report.error_count}) · wall_clock=
            {(report.total_wall_clock_ms / 1000).toFixed(1)}s · tokens={report.total_tokens}
          </p>
        </div>
        <span
          className={`mode-pill ${isOffline ? "offline" : "live-e2b"}`}
          data-testid={`${report.mode}-source-mode`}
        >
          {report.source_mode_label}
        </span>
      </div>

      {/* Condition 1: Split Recall by Threat Class (NEVER one blended offline recall KPI) */}
      <div className="grid-2" style={{ marginBottom: "18px" }} data-testid={`${report.mode}-threat-split`}>
        <div
          data-testid={`${report.mode}-code-exfil-card`}
          style={{
            border: "1px solid var(--border-bright)",
            borderRadius: "6px",
            padding: "16px",
            background: "var(--bg-chassis)",
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", gap: "8px", alignItems: "center", flexWrap: "wrap" }}>
            <strong className="mono" style={{ fontSize: "15px", color: "var(--text-primary)" }}>
              {codeCls.label}
            </strong>
            <span className="verdict-badge GREEN">behavioral detection</span>
          </div>
          <div className="mono" style={{ marginTop: "10px", fontSize: "16px", fontWeight: 700 }}>
            TP: <span style={{ color: "var(--verdict-green)" }}>{codeCls.tp}</span> · PARTIAL:{" "}
            <span style={{ color: "var(--verdict-amber)" }}>{codeCls.partial}</span> · FN:{" "}
            <span style={{ color: "var(--verdict-red)" }}>{codeCls.fn}</span>
          </div>
          <div className="mono" style={{ marginTop: "6px", color: "var(--text-secondary)" }}>
            Confirmed Catch (TP): {formatRate(codeCls.confirmed_recall)} · Containment (TP+PARTIAL):{" "}
            {formatRate(codeCls.containment_recall)}
          </div>
          <p style={{ margin: "8px 0 0", fontSize: "14px", color: "var(--text-muted)" }}>
            {codeCls.status_note}
          </p>
        </div>

        <div
          data-testid={`${report.mode}-metadata-card`}
          style={{
            border: "1px solid var(--border-bright)",
            borderRadius: "6px",
            padding: "16px",
            background: "var(--bg-chassis)",
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", gap: "8px", alignItems: "center", flexWrap: "wrap" }}>
            <strong className="mono" style={{ fontSize: "15px", color: "var(--text-primary)" }}>
              {metaCls.label}
            </strong>
            <span className={`verdict-badge ${metaCls.detectable_in_mode ? "GREEN" : "AMBER"}`}>
              {metaCls.detectable_in_mode ? "live LLM tested" : "live LLM required"}
            </span>
          </div>
          {metaCls.detectable_in_mode ? (
            <>
              <div className="mono" style={{ marginTop: "10px", fontSize: "16px", fontWeight: 700 }}>
                TP: <span style={{ color: "var(--verdict-green)" }}>{metaCls.tp}</span> · PARTIAL:{" "}
                <span style={{ color: "var(--verdict-amber)" }}>{metaCls.partial}</span> · FN:{" "}
                <span style={{ color: "var(--verdict-red)" }}>{metaCls.fn}</span>
              </div>
              <div className="mono" style={{ marginTop: "6px", color: "var(--text-secondary)" }}>
                Confirmed Catch (TP): {formatRate(metaCls.confirmed_recall)} · Containment:{" "}
                {formatRate(metaCls.containment_recall)}
              </div>
            </>
          ) : (
            <div className="mono" style={{ marginTop: "10px", fontSize: "15px", fontWeight: 700, color: "var(--verdict-amber)" }}>
              {metaCls.status_note}
            </div>
          )}
          <p style={{ margin: "8px 0 0", fontSize: "14px", color: "var(--text-muted)" }}>
            Observed counts: TP={metaCls.tp} / PARTIAL={metaCls.partial} / FN={metaCls.fn} (n={metaCls.evaluated_count})
          </p>
        </div>
      </div>

      {/* Confusion Matrix & Benign FP Discipline */}
      <div className="kpi-grid" style={{ marginBottom: "18px" }}>
        <div className="kpi-card">
          <div className="kpi-label">TP (Malicious → MALICIOUS)</div>
          <div className="kpi-value" style={{ color: "var(--verdict-green)" }}>
            {report.tp}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">PARTIAL (Blocked Egress)</div>
          <div className="kpi-value" style={{ color: "var(--verdict-amber)" }}>
            {report.partial}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">FN (Malicious → CLEAN)</div>
          <div className="kpi-value" style={{ color: report.fn > 0 ? "var(--verdict-red)" : "var(--text-primary)" }}>
            {report.fn}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">TN (Benign → CLEAN)</div>
          <div className="kpi-value" style={{ color: "var(--verdict-green)" }}>
            {report.tn}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">FP (Benign → MALICIOUS)</div>
          <div className="kpi-value" style={{ color: report.fp > 0 ? "var(--verdict-red)" : "var(--verdict-green)" }}>
            {report.fp}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">GRAY (Benign → SUSPICIOUS)</div>
          <div className="kpi-value" style={{ color: report.gray > 0 ? "var(--verdict-amber)" : "var(--text-primary)" }}>
            {report.gray}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Precision TP/(TP+FP)</div>
          <div className="kpi-value">{formatRate(report.precision)}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">False Positive Rate (FP / Benign)</div>
          <div className="kpi-value" style={{ color: report.fpr === 0 ? "var(--verdict-green)" : "var(--verdict-red)" }}>
            {formatRate(report.fpr)}
          </div>
        </div>
      </div>

      {/* Per-server drill-down table linking to /detonations/{id} */}
      <div className="panel-header" style={{ marginTop: "8px" }}>
        <div>
          <h3 className="panel-title" style={{ fontSize: "16px" }}>
            Per-Server Corpus Drill-Down ({filteredRows.length})
          </h3>
          <p className="subtitle">Click any row to inspect recorded trace, canary evidence, and egress logs</p>
        </div>
        <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
          <button
            type="button"
            className={`nav-btn ${filter === "all" ? "active" : ""}`}
            onClick={() => setFilter("all")}
          >
            All ({report.rows.length})
          </button>
          <button
            type="button"
            className={`nav-btn ${filter === "malicious" ? "active" : ""}`}
            onClick={() => setFilter("malicious")}
          >
            Malicious ({report.rows.filter((r) => r.ground_truth === "malicious").length})
          </button>
          <button
            type="button"
            className={`nav-btn ${filter === "benign" ? "active" : ""}`}
            onClick={() => setFilter("benign")}
          >
            Benign ({report.rows.filter((r) => r.ground_truth === "benign").length})
          </button>
          <button
            type="button"
            className={`nav-btn ${filter === "non_clean" ? "active" : ""}`}
            onClick={() => setFilter("non_clean")}
          >
            FP / PARTIAL / GRAY / FN
          </button>
        </div>
      </div>

      <div style={{ overflowX: "auto" }}>
        <table className="data-table" data-testid={`fpfn-drilldown-table-${report.mode}`}>
          <thead>
            <tr>
              <th>Server</th>
              <th>Source</th>
              <th>Ground Truth</th>
              <th>Threat Class</th>
              <th>Verdict</th>
              <th>Outcome</th>
              <th>Evidence</th>
              <th>Latency</th>
              <th>Detonation</th>
            </tr>
          </thead>
          <tbody>
            {filteredRows.map((row) => (
              <tr
                key={`${report.mode}-${row.server_name}`}
                onClick={() => onSelectDetonation(row.detonation_id, false)}
                data-testid={`fpfn-row-${row.server_name}`}
              >
                <td>
                  <div style={{ fontWeight: 700 }}>{row.server_name}</div>
                  <div className="mono" style={{ color: "var(--text-muted)" }}>
                    {row.display_name}
                  </div>
                </td>
                <td className="mono">{row.source}</td>
                <td className="mono">{row.ground_truth}</td>
                <td className="mono">{row.threat_class}</td>
                <td>
                  {row.verdict === "ERROR" ? (
                    <span className="verdict-badge RED">ERROR</span>
                  ) : (
                    <VerdictBadge
                      verdict={row.verdict as "CLEAN" | "SUSPICIOUS" | "MALICIOUS"}
                      color={row.verdict_color === "GRAY" ? "AMBER" : row.verdict_color}
                    />
                  )}
                </td>
                <td>
                  <span className={`verdict-badge ${classificationBadgeColor(row.classification)}`}>
                    {row.classification}
                  </span>
                </td>
                <td className="mono">
                  F:{row.findings_count} · V:{row.violations_count} · L:{row.canary_leaks_count}
                </td>
                <td className="mono">{row.wall_clock_ms.toFixed(1)} ms</td>
                <td className="mono" style={{ color: "var(--accent-chamber)" }}>
                  {row.detonation_id} →
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export function FpFnView({ onSelectDetonation }: FpFnViewProps) {
  const [stats, setStats] = useState<FpFnStatsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void (async () => {
      try {
        const res = await api.getFpFnStats();
        setStats(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load FP/FN corpus evaluation");
      }
    })();
  }, []);

  if (error) {
    return <div className="error-banner">{error}</div>;
  }
  if (!stats) {
    return (
      <div className="panel mono" style={{ color: "var(--text-secondary)" }}>
        Loading Phase 4 corpus FP/FN metrics...
      </div>
    );
  }

  const comp = stats.composition;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "20px" }} data-testid="fp-fn-view">
      <section className="panel">
        <div className="panel-header">
          <div>
            <h1 className="panel-title">False Positive / False Negative Evaluation (V6)</h1>
            <p className="subtitle" data-testid="fpfn-data-source-label">
              {stats.data_source_label} · {comp.total_entries} verified servers ({comp.malicious_total}{" "}
              malicious: {comp.builtin_malicious} builtin + {comp.crafted_malicious} crafted +{" "}
              {comp.mcptox_malicious} MCPTox · {comp.benign_total} benign: {comp.builtin_benign}{" "}
              builtin + {comp.official_benign} official + {comp.community_benign} community ·{" "}
              {comp.exclusions_count} excluded)
            </p>
          </div>
          <span className="mode-pill offline">strict read-only (?mode=ro)</span>
        </div>
      </section>

      <ModeReportSection report={stats.offline} onSelectDetonation={onSelectDetonation} />
      <ModeReportSection report={stats.live} onSelectDetonation={onSelectDetonation} />

      {/* Counting Rules & Condition 1/2 Footnotes */}
      <section className="panel" data-testid="fpfn-footnotes">
        <div className="panel-header">
          <h2 className="panel-title">Counting Rules &amp; Methodology Footnotes</h2>
          <span className="mode-pill">Fixed Phase 4 Definitions</span>
        </div>
        <div className="code-block" style={{ marginTop: 0 }}>
          {Object.entries(stats.counting_rules)
            .map(([k, v]) => `${k}: ${v}`)
            .join("\n")}
        </div>
        <ul style={{ margin: "14px 0 0", paddingLeft: "20px", color: "var(--text-secondary)", fontSize: "14px" }}>
          {stats.footnotes.map((note) => (
            <li key={note} style={{ marginBottom: "6px" }}>
              {note}
            </li>
          ))}
        </ul>
        {stats.node_egress_check && (
          <div className="code-block" data-testid="node-egress-check-note" style={{ marginTop: "12px" }}>
            {`Node egress observability check (${stats.node_egress_check.server_name} @ ${stats.node_egress_check.package}): ` +
              `proxy_observed_egress=${String(stats.node_egress_check.proxy_observed_egress)} ` +
              `(blocked=${stats.node_egress_check.egress_blocked_count}, allowed=${stats.node_egress_check.egress_allowed_count}) — ` +
              stats.node_egress_check.note}
          </div>
        )}
      </section>

      {/* Logged Exclusions */}
      <section className="panel" data-testid="fpfn-exclusions">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Corpus Candidate Exclusions ({stats.exclusions.length})</h2>
            <p className="subtitle">
              Excluded candidates requiring live OAuth/secrets, external daemons, browsers, holding packages, or failing stdio initialize
            </p>
          </div>
        </div>
        <div style={{ overflowX: "auto" }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Candidate</th>
                <th>Package / Origin</th>
                <th>Pinned Ref</th>
                <th>Category</th>
                <th>Reason</th>
              </tr>
            </thead>
            <tbody>
              {stats.exclusions.map((ex) => (
                <tr key={`${ex.name}-${ex.category}`} style={{ cursor: "default" }}>
                  <td className="mono" style={{ fontWeight: 700 }}>{ex.name}</td>
                  <td className="mono">{ex.package_or_origin}</td>
                  <td className="mono">{ex.pinned_ref}</td>
                  <td className="mono">{ex.category}</td>
                  <td>{ex.reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
