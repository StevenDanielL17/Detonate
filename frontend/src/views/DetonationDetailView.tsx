import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../api/client";
import type {
  DetonationDetailResponse,
  TraceEventItem,
  VerdictDetailResponse,
} from "../api/types";
import { CanaryEvidenceCard } from "../components/CanaryEvidenceCard";
import { CaughtBanner } from "../components/CaughtBanner";
import { EgressPanel } from "../components/EgressPanel";
import { TimelineView } from "../components/TimelineView";
import { VerdictBadge } from "../components/VerdictBadge";

interface DetonationDetailViewProps {
  detonationId: string;
  initialLive: boolean;
  onModeChange: (isLive: boolean) => void;
  onBackHome: () => void;
}

type ReplaySpeed = 1 | 4 | "instant";

export function DetonationDetailView({
  detonationId,
  initialLive,
  onModeChange,
  onBackHome,
}: DetonationDetailViewProps) {
  const [detail, setDetail] = useState<DetonationDetailResponse | null>(null);
  const [verdict, setVerdict] = useState<VerdictDetailResponse | null>(null);
  const [events, setEvents] = useState<TraceEventItem[]>([]);
  const [caught, setCaught] = useState(false);
  const [caughtSignals, setCaughtSignals] = useState<string[]>([]);
  const [isLive, setIsLive] = useState(initialLive);
  const [error, setError] = useState<string | null>(null);

  // V5 deterministic replay state
  const [replaySpeed, setReplaySpeed] = useState<ReplaySpeed>("instant");
  const [visibleCount, setVisibleCount] = useState<number>(0);
  const [isReplaying, setIsReplaying] = useState<boolean>(false);
  const [replayRunSeq, setReplayRunSeq] = useState<number>(0);

  const cursorRef = useRef<number>(0);
  const replayTimerRef = useRef<number | null>(null);

  const clearReplayTimer = () => {
    if (replayTimerRef.current !== null) {
      window.clearTimeout(replayTimerRef.current);
      replayTimerRef.current = null;
    }
  };

  const fetchSnapshot = useCallback(async () => {
    const [detResp, evResp, verdResp] = await Promise.all([
      api.getDetonation(detonationId),
      api.getEvents(detonationId, 0, 1000),
      api.getVerdict(detonationId),
    ]);
    setDetail(detResp);
    setVerdict(verdResp);
    setEvents(evResp.events);
    cursorRef.current = evResp.next_cursor;
    setCaught(evResp.caught);
    setCaughtSignals(evResp.caught_signals);

    const running = evResp.status === "running";
    setIsLive(running);
    onModeChange(running);
    setVisibleCount(evResp.events.length);
  }, [detonationId, onModeChange]);

  useEffect(() => {
    let cancelled = false;
    cursorRef.current = 0;
    clearReplayTimer();
    setIsReplaying(false);

    void (async () => {
      try {
        setError(null);
        await fetchSnapshot();
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Failed to load detonation");
        }
      }
    })();

    return () => {
      cancelled = true;
      clearReplayTimer();
    };
  }, [detonationId, fetchSnapshot]);

  // V4 Live View: 1s cursor polling while detonation is running
  useEffect(() => {
    if (!isLive) {
      return;
    }
    const interval = window.setInterval(async () => {
      try {
        const page = await api.getEvents(detonationId, cursorRef.current, 500);
        if (page.events.length > 0) {
          cursorRef.current = page.next_cursor;
          setEvents((prev) => {
            const seen = new Set(prev.map((e) => e.id));
            const merged = [...prev];
            for (const ev of page.events) {
              if (!seen.has(ev.id)) {
                merged.push(ev);
              }
            }
            setVisibleCount(merged.length);
            return merged;
          });
        }
        if (page.caught) {
          setCaught(true);
          setCaughtSignals(page.caught_signals);
        }
        if (page.status !== "running") {
          setIsLive(false);
          onModeChange(false);
          await fetchSnapshot();
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : "Polling error");
      }
    }, 1000);

    return () => window.clearInterval(interval);
  }, [detonationId, fetchSnapshot, isLive, onModeChange]);

  // V5 Deterministic Replay Effect
  useEffect(() => {
    if (isLive || replayRunSeq === 0) {
      return;
    }
    clearReplayTimer();
    if (replaySpeed === "instant" || events.length === 0) {
      setVisibleCount(events.length);
      setIsReplaying(false);
      return;
    }

    setVisibleCount(1);
    setIsReplaying(true);

    const stepNext = (nextIdx: number) => {
      if (nextIdx >= events.length) {
        setVisibleCount(events.length);
        setIsReplaying(false);
        return;
      }
      const prevTs = events[nextIdx - 1].ts;
      const curTs = events[nextIdx].ts;
      const rawDeltaMs = Math.max(20, (curTs - prevTs) * 1000);
      const scaledMs = Math.min(900, Math.max(30, rawDeltaMs / replaySpeed));
      replayTimerRef.current = window.setTimeout(() => {
        setVisibleCount(nextIdx + 1);
        stepNext(nextIdx + 1);
      }, scaledMs);
    };

    stepNext(1);
    return () => clearReplayTimer();
  }, [events, isLive, replayRunSeq, replaySpeed]);

  const startReplay = (speed: ReplaySpeed) => {
    clearReplayTimer();
    setReplaySpeed(speed);
    if (speed === "instant" || events.length <= 1) {
      setVisibleCount(events.length);
      setIsReplaying(false);
    } else {
      setVisibleCount(1);
      setIsReplaying(true);
    }
    setReplayRunSeq((n) => n + 1);
  };

  const visibleEvents = events.slice(0, visibleCount);
  const visibleCaught =
    caught &&
    visibleEvents.some(
      (e) =>
        (e.type === "honeypot_hit" && Boolean(e.payload.token_matched)) ||
        e.type === "canary_leak_detected",
    );

  if (error) {
    return (
      <div className="panel">
        <div className="error-banner">{error}</div>
        <button type="button" className="btn" style={{ marginTop: "12px" }} onClick={onBackHome}>
          Back to Detonations
        </button>
      </div>
    );
  }

  if (!detail || !verdict) {
    return (
      <div className="panel mono" style={{ color: "var(--text-secondary)" }}>
        Loading detonation telemetry...
      </div>
    );
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "20px" }}>
      <section className="panel" data-testid="detonation-detail-header">
        <div className="panel-header">
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: "12px", flexWrap: "wrap" }}>
              <button type="button" className="btn" onClick={onBackHome}>
                ← All Detonations
              </button>
              <h1 className="panel-title">
                {detail.summary.server_name} ({detail.summary.seed_class})
              </h1>
              <VerdictBadge verdict={verdict.verdict} color={verdict.verdict_color} />
            </div>
            <p className="subtitle mono" style={{ marginTop: "8px" }}>
              id={detail.summary.detonation_id} · status={detail.summary.status} · tools=[
              {detail.discovered_tools.join(", ") || "-"}]
            </p>
          </div>
          <span
            className={`mode-pill ${detail.summary.source_mode.startsWith("offline") ? "offline" : "live-e2b"}`}
            data-testid="detail-source-mode"
          >
            {detail.summary.source_mode}
          </span>
        </div>

        {/* V5 Replay Control Strip */}
        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            alignItems: "center",
            justifyContent: "space-between",
            gap: "12px",
            paddingTop: "12px",
            borderTop: "1px solid var(--border-steel)",
          }}
          data-testid="replay-controls"
        >
          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
            <span className="mono" style={{ color: "var(--text-secondary)" }}>
              {isLive ? "LIVE 1s CURSOR POLLING" : "REPLAY PLAYBACK:"}
            </span>
            <button
              type="button"
              className={`nav-btn ${replaySpeed === 1 && !isLive ? "active" : ""}`}
              onClick={() => startReplay(1)}
              disabled={isLive}
              data-testid="replay-1x-btn"
            >
              Replay 1×
            </button>
            <button
              type="button"
              className={`nav-btn ${replaySpeed === 4 && !isLive ? "active" : ""}`}
              onClick={() => startReplay(4)}
              disabled={isLive}
              data-testid="replay-4x-btn"
            >
              Replay 4×
            </button>
            <button
              type="button"
              className={`nav-btn ${replaySpeed === "instant" && !isLive ? "active" : ""}`}
              onClick={() => startReplay("instant")}
              disabled={isLive}
              data-testid="replay-instant-btn"
            >
              Instant
            </button>
          </div>
          <span
            className="mono"
            data-testid="replay-progress"
            data-replay-run={replayRunSeq}
            data-replay-done={String(!isReplaying && !isLive)}
          >
            {isReplaying ? "Replaying trace..." : isLive ? "Streaming live..." : "Replay ready"} ·{" "}
            {visibleEvents.length}/{events.length} events
          </span>
        </div>
      </section>

      {(visibleCaught || (isLive && caught)) && (
        <CaughtBanner caughtSignals={caughtSignals} sourceMode={detail.summary.source_mode} />
      )}

      {/* Money Shot: Canary Evidence Viewer */}
      <CanaryEvidenceCard evidence={verdict.canary_evidence} sourceMode={verdict.source_mode} />

      {/* Verdict & Causal Attribution */}
      <section className="grid-2">
        <div className="panel" data-testid="verdict-card">
          <div className="panel-header">
            <h2 className="panel-title">Verdict &amp; Guardrail Audit</h2>
            <VerdictBadge verdict={verdict.verdict} color={verdict.verdict_color} />
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: "10px", fontSize: "14px" }}>
            <div>
              <span style={{ color: "var(--text-secondary)" }}>Execution Mode: </span>
              <span className="mode-pill offline" data-testid="verdict-source-mode">
                {verdict.source_mode}
              </span>
            </div>
            <div>
              <span style={{ color: "var(--text-secondary)" }}>Recommended Action: </span>
              <strong className="mono">{verdict.recommended_action}</strong>
            </div>
            <div>
              <span style={{ color: "var(--text-secondary)" }}>Agent 3 Initial Verdict: </span>
              <span className="mono">{verdict.llm_verdict}</span>
              {" · "}
              <span style={{ color: "var(--text-secondary)" }}>Guardrail Override: </span>
              <span className="mono">{verdict.guardrail_override ? "TRUE" : "FALSE"}</span>
            </div>
            {verdict.guardrail_reasons.length > 0 && (
              <div className="code-block">{verdict.guardrail_reasons.join("\n")}</div>
            )}
            <div>
              <span style={{ color: "var(--text-secondary)" }}>Attack Chain: </span>
              <div className="code-block">{verdict.attack_chain || "No attack chain observed."}</div>
            </div>
          </div>
        </div>

        <div className="panel" data-testid="causal-attribution-card">
          <div className="panel-header">
            <h2 className="panel-title">Causal Tool Attribution</h2>
            <span className="mono">{verdict.causal_tools.length} tool(s)</span>
          </div>
          {verdict.causal_tools.length === 0 ? (
            <div className="mono" style={{ color: "var(--text-secondary)" }}>
              No causal malicious or violating tool attributed.
            </div>
          ) : (
            verdict.causal_tools.map((tool) => (
              <div
                key={tool.tool_name}
                style={{
                  border: "1px solid var(--border-bright)",
                  borderRadius: "6px",
                  padding: "12px",
                  marginBottom: "10px",
                  background: "var(--bg-code)",
                }}
              >
                <div style={{ display: "flex", justifyContent: "space-between", gap: "8px", flexWrap: "wrap" }}>
                  <strong className="mono" style={{ color: "var(--accent-chamber)", fontSize: "15px" }}>
                    {tool.tool_name}
                  </strong>
                  <span className="encoding-badge">confidence: {tool.confidence}</span>
                </div>
                <div className="mono" style={{ marginTop: "6px", color: "var(--text-secondary)" }}>
                  evidence: {tool.evidence_types.join(", ")}
                </div>
                <div style={{ marginTop: "6px", fontSize: "14px" }}>{tool.summary}</div>
              </div>
            ))
          )}
        </div>
      </section>

      {/* DetonationState Machine Transitions */}
      {detail.state_timeline.length > 0 && (
        <section className="panel" data-testid="state-machine-strip">
          <div className="panel-header">
            <h2 className="panel-title">DetonationState Machine Timeline</h2>
            <span className="mono">{detail.state_timeline.length} transitions</span>
          </div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: "8px" }}>
            {detail.state_timeline.map((st) => (
              <span key={st.event_id} className="mode-pill">
                {st.from_state} → {st.to_state} ({st.elapsed_ms.toFixed(1)}ms)
              </span>
            ))}
          </div>
        </section>
      )}

      <EgressPanel
        allowOut={detail.allow_out}
        egressEvents={detail.egress_events}
        egressMechanism={detail.egress_mechanism}
      />

      <TimelineView events={visibleEvents} baseTs={detail.summary.started_at} />
    </div>
  );
}
