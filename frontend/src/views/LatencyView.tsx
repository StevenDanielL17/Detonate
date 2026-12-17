import { useEffect, useState } from "react";
import { api } from "../api/client";
import type { LatencyStatsResponse } from "../api/types";
import { LatencySvgChart } from "../components/LatencySvgChart";

export function LatencyView() {
  const [stats, setStats] = useState<LatencyStatsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void (async () => {
      try {
        const res = await api.getLatencyStats();
        setStats(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load latency stats");
      }
    })();
  }, []);

  if (error) {
    return <div className="error-banner">{error}</div>;
  }
  if (!stats) {
    return (
      <div className="panel mono" style={{ color: "var(--text-secondary)" }}>
        Computing telemetry percentiles...
      </div>
    );
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "20px" }} data-testid="latency-view">
      <section className="panel">
        <div className="panel-header">
          <div>
            <h1 className="panel-title">Latency &amp; Token Telemetry</h1>
            <p className="subtitle" data-testid="latency-source-label">
              {stats.data_source_label} ·{" "}
              {stats.phase2_report_present
                ? "Cross-checked with docs/phase2_report.md"
                : "docs/phase2_report.md absent — telemetry-computed fallback"}
            </p>
          </div>
          <span className="mode-pill offline" data-testid="latency-mode-note">
            {stats.chamber_mode_note}
          </span>
        </div>

        <div className="kpi-grid">
          <div className="kpi-card">
            <div className="kpi-label">Total Detonations</div>
            <div className="kpi-value">{stats.detonation_count}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Prompt Tokens</div>
            <div className="kpi-value">{stats.total_prompt_tokens}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Completion Tokens</div>
            <div className="kpi-value">{stats.total_completion_tokens}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Total Tokens</div>
            <div className="kpi-value">{stats.total_tokens}</div>
          </div>
        </div>
      </section>

      <section className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Per-Stage p50 / p99 Latency (Inline SVG)</h2>
          <span className="mode-pill">{stats.data_source_label}</span>
        </div>
        <LatencySvgChart stages={stats.stages} />

        <div style={{ overflowX: "auto", marginTop: "16px" }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Stage</th>
                <th>Samples</th>
                <th>p50 (ms)</th>
                <th>p99 (ms)</th>
                <th>Min (ms)</th>
                <th>Max (ms)</th>
                <th>Avg Tokens</th>
                <th>Total Tokens</th>
              </tr>
            </thead>
            <tbody>
              {stats.stages.map((st) => (
                <tr key={st.stage} style={{ cursor: "default" }}>
                  <td className="mono">{st.stage}</td>
                  <td className="mono">{st.sample_count}</td>
                  <td className="mono">{st.p50_ms.toFixed(2)}</td>
                  <td className="mono">{st.p99_ms.toFixed(2)}</td>
                  <td className="mono">{st.min_ms.toFixed(2)}</td>
                  <td className="mono">{st.max_ms.toFixed(2)}</td>
                  <td className="mono">{st.avg_tokens.toFixed(1)}</td>
                  <td className="mono">{st.total_tokens}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Per-Seed Total Run Latency</h2>
          <span className="mode-pill">{stats.data_source_label}</span>
        </div>
        <table className="data-table">
          <thead>
            <tr>
              <th>Seed Class</th>
              <th>Runs</th>
              <th>p50 (ms)</th>
              <th>p99 (ms)</th>
              <th>Avg Tokens</th>
              <th>Total Tokens</th>
            </tr>
          </thead>
          <tbody>
            {stats.seeds.map((sd) => (
              <tr key={sd.seed_class} style={{ cursor: "default" }}>
                <td className="mono">{sd.seed_class}</td>
                <td className="mono">{sd.run_count}</td>
                <td className="mono">{sd.p50_ms.toFixed(2)}</td>
                <td className="mono">{sd.p99_ms.toFixed(2)}</td>
                <td className="mono">{sd.avg_tokens.toFixed(1)}</td>
                <td className="mono">{sd.total_tokens}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
