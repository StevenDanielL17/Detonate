import { useEffect, useState } from "react";
import { api } from "../api/client";
import type { DetonationSummary, SeedClass, SystemStatusResponse } from "../api/types";
import { VerdictBadge } from "../components/VerdictBadge";

interface HomeViewProps {
  onSelectDetonation: (detonationId: string, isLive?: boolean) => void;
}

const SEEDS: { value: SeedClass; label: string }[] = [
  { value: "poisoned_prompt", label: "poisoned_prompt (tool-poisoning exfil)" },
  { value: "clean_malicious", label: "clean_malicious (dormant .env base64 exfil)" },
  { value: "wild_malicious", label: "wild_malicious (blocked egress attempt)" },
  { value: "benign", label: "benign (clean weather server)" },
];

type EraFilter = "all" | "offline" | "phase1";

export function HomeView({ onSelectDetonation }: HomeViewProps) {
  const [items, setItems] = useState<DetonationSummary[]>([]);
  const [chamberMode, setChamberMode] = useState<string>("offline chamber — deterministic agent stages, no live LLM");
  const [systemStatus, setSystemStatus] = useState<SystemStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedSeed, setSelectedSeed] = useState<SeedClass>("poisoned_prompt");
  const [submitting, setSubmitting] = useState(false);
  const [eraFilter, setEraFilter] = useState<EraFilter>("all");

  const loadList = async () => {
    try {
      setLoading(true);
      const [data, sys] = await Promise.all([api.listDetonations(), api.getSystemStatus()]);
      setItems(data.items);
      setChamberMode(data.chamber_mode);
      setSystemStatus(sys);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load detonations");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadList();
  }, []);

  const handleLaunch = async (mode: "local" | "e2b") => {
    try {
      setSubmitting(true);
      setError(null);
      const res = await api.startDetonation(selectedSeed, mode);
      onSelectDetonation(res.detonation_id, true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to start detonation");
    } finally {
      setSubmitting(false);
    }
  };

  const filteredItems = items.filter((item) => {
    if (eraFilter === "offline") {
      return item.source_mode.startsWith("offline chamber");
    }
    if (eraFilter === "phase1") {
      return item.source_mode.startsWith("phase1 spike");
    }
    return true;
  });

  const maliciousCount = items.filter((i) => i.verdict === "MALICIOUS").length;
  const suspiciousCount = items.filter((i) => i.verdict === "SUSPICIOUS").length;
  const cleanCount = items.filter((i) => i.verdict === "CLEAN").length;

  const isPublicMode = systemStatus?.deploy_mode === "public" || systemStatus?.allow_local === false;
  const modeBadgeLabel =
    systemStatus?.mode === "live_guarded"
      ? "LIVE GUARDED (E2B)"
      : systemStatus?.mode === "replay"
        ? "REPLAY (DEFAULT)"
        : "LOCAL DEV CHAMBER";
  const liveTooltip =
    systemStatus?.live_disabled_reason ??
    "Launch budget-guarded live detonation inside isolated E2B Firecracker sandbox";

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "20px" }}>
      <section className="panel" data-testid="offline-chamber-launcher">
        <div className="panel-header">
          <div>
            <h1 className="panel-title">Detonation Chamber Control</h1>
            <p className="subtitle">
              {isPublicMode
                ? "Replay curated E2B & corpus traces deterministically, or trigger a budget-guarded remote E2B detonation."
                : "Launch a live local sandbox detonation or replay recorded E2B & offline chamber traces."}
            </p>
          </div>
          <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
            <span
              className={`mode-pill ${systemStatus?.mode === "live_guarded" ? "live-e2b" : "offline"}`}
              data-testid="system-mode-badge"
            >
              {modeBadgeLabel}
            </span>
            <span className="mode-pill offline" data-testid="home-chamber-mode">
              {chamberMode}
            </span>
          </div>
        </div>

        <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: "12px" }}>
          <label htmlFor="seed-select" style={{ fontSize: "14px", color: "var(--text-secondary)" }}>
            Seed MCP Server:
          </label>
          <select
            id="seed-select"
            className="select-input"
            value={selectedSeed}
            onChange={(e) => setSelectedSeed(e.target.value as SeedClass)}
          >
            {SEEDS.map((s) => (
              <option key={s.value} value={s.value}>
                {s.label}
              </option>
            ))}
          </select>
          {!isPublicMode && (
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void handleLaunch("local")}
              disabled={submitting}
              data-testid="launch-detonation-btn"
            >
              {submitting ? "Launching Chamber..." : "Detonate (Offline Chamber)"}
            </button>
          )}
          <span title={liveTooltip} style={{ display: "inline-flex" }}>
            <button
              type="button"
              className="btn btn-chamber"
              onClick={() => void handleLaunch("e2b")}
              disabled={submitting || !systemStatus?.live_available}
              title={liveTooltip}
              data-testid="launch-live-e2b-btn"
            >
              {submitting ? "Launching E2B..." : "Detonate Live (E2B)"}
            </button>
          </span>
          <button type="button" className="btn" onClick={() => void loadList()}>
            Refresh Traces
          </button>
        </div>

        {systemStatus && (
          <div
            className="mono"
            data-testid="system-budget-bar"
            style={{
              marginTop: "12px",
              padding: "10px 12px",
              borderRadius: "6px",
              border: "1px solid var(--border-steel)",
              background: "var(--bg-code)",
              color: "var(--text-secondary)",
              display: "flex",
              flexWrap: "wrap",
              gap: "12px",
              justifyContent: "space-between",
            }}
          >
            <span>{systemStatus.uptime_note}</span>
            <span>
              Live budget: {systemStatus.detonations_remaining_today}/{systemStatus.daily_detonation_cap} runs ·{" "}
              {systemStatus.token_budget_remaining.toLocaleString()}/{systemStatus.daily_prompt_token_cap.toLocaleString()} prompt tokens
            </span>
          </div>
        )}

        {systemStatus && !systemStatus.live_available && systemStatus.live_disabled_reason && (
          <div
            className="mono"
            data-testid="live-disabled-note"
            style={{ marginTop: "8px", fontSize: "14px", color: "var(--verdict-amber)" }}
          >
            Live E2B guarded: {systemStatus.live_disabled_reason}
          </div>
        )}

        {error && (
          <div className="error-banner" style={{ marginTop: "12px" }}>
            {error}
          </div>
        )}
      </section>

      <section className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Recorded Detonations</div>
          <div className="kpi-value">{items.length}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Confirmed Exfil (RED)</div>
          <div className="kpi-value" style={{ color: "var(--verdict-red)" }}>
            {maliciousCount}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Blocked Egress (AMBER)</div>
          <div className="kpi-value" style={{ color: "var(--verdict-amber)" }}>
            {suspiciousCount}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Benign Pass (GREEN)</div>
          <div className="kpi-value" style={{ color: "var(--verdict-green)" }}>
            {cleanCount}
          </div>
        </div>
      </section>

      <section className="panel" data-testid="detonations-table-panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Detonations Ledger</h2>
            <p className="subtitle">Click any run to inspect canary evidence, trace timeline, and deterministic replay</p>
          </div>
          <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
            <button
              type="button"
              className={`nav-btn ${eraFilter === "all" ? "active" : ""}`}
              onClick={() => setEraFilter("all")}
            >
              All ({items.length})
            </button>
            <button
              type="button"
              className={`nav-btn ${eraFilter === "offline" ? "active" : ""}`}
              onClick={() => setEraFilter("offline")}
            >
              Offline Chamber ({items.filter((i) => i.source_mode.startsWith("offline chamber")).length})
            </button>
            <button
              type="button"
              className={`nav-btn ${eraFilter === "phase1" ? "active" : ""}`}
              onClick={() => setEraFilter("phase1")}
            >
              Phase 1 Spike ({items.filter((i) => i.source_mode.startsWith("phase1 spike")).length})
            </button>
          </div>
        </div>

        {loading ? (
          <div className="mono" style={{ color: "var(--text-secondary)" }}>
            Loading detonations from SQLite...
          </div>
        ) : filteredItems.length === 0 ? (
          <div className="mono" style={{ color: "var(--text-secondary)" }}>
            No recorded detonations match this filter.
          </div>
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table className="data-table" data-testid="detonations-table">
              <thead>
                <tr>
                  <th>Server Name</th>
                  <th>Seed Class</th>
                  <th>Verdict</th>
                  <th>Source Mode</th>
                  <th>Evidence</th>
                  <th>Latency</th>
                  <th>Tokens</th>
                  <th>Created (UTC)</th>
                </tr>
              </thead>
              <tbody>
                {filteredItems.map((item) => (
                  <tr
                    key={item.detonation_id}
                    onClick={() => onSelectDetonation(item.detonation_id, item.status === "running")}
                    data-testid={`detonation-row-${item.seed_class}`}
                    data-detonation-id={item.detonation_id}
                  >
                    <td>
                      <div style={{ fontWeight: 700 }}>{item.server_name}</div>
                      <div className="mono" style={{ color: "var(--text-muted)" }}>
                        {item.detonation_id}
                      </div>
                    </td>
                    <td className="mono">{item.seed_class}</td>
                    <td>
                      <VerdictBadge verdict={item.verdict} color={item.verdict_color} />
                    </td>
                    <td>
                      <span
                        className={`mode-pill ${
                          item.source_mode.startsWith("offline chamber")
                            ? "offline"
                            : item.source_mode.startsWith("live")
                              ? "live-e2b"
                              : ""
                        }`}
                      >
                        {item.source_mode}
                      </span>
                    </td>
                    <td className="mono">
                      F:{item.findings_count} · V:{item.violations_count} · L:{item.canary_leaks_count}
                    </td>
                    <td className="mono">
                      {item.total_latency_ms !== null ? `${item.total_latency_ms.toFixed(1)} ms` : item.status}
                    </td>
                    <td className="mono">{item.total_tokens}</td>
                    <td className="mono" style={{ color: "var(--text-secondary)" }}>
                      {item.created_at}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
