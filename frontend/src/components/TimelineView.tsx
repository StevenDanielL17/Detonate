import { useState } from "react";
import type { TraceEventItem } from "../api/types";

interface TimelineViewProps {
  events: TraceEventItem[];
  baseTs: number | null;
}

interface StageBucket {
  stage: string;
  items: TraceEventItem[];
}

function groupByStage(events: TraceEventItem[]): StageBucket[] {
  const map = new Map<string, TraceEventItem[]>();
  for (const ev of events) {
    const existing = map.get(ev.stage);
    if (existing) {
      existing.push(ev);
    } else {
      map.set(ev.stage, [ev]);
    }
  }
  return Array.from(map.entries()).map(([stage, items]) => ({ stage, items }));
}

function eventBadgeColor(evType: string): string {
  if (evType === "honeypot_hit" || evType === "canary_leak_detected" || evType === "guardrail_override") {
    return "RED";
  }
  if (evType === "egress_blocked" || evType === "sandbox_failed") {
    return "AMBER";
  }
  if (evType === "verdict_finalized") {
    return "GREEN";
  }
  return "";
}

export function TimelineView({ events, baseTs }: TimelineViewProps) {
  const [expandedIds, setExpandedIds] = useState<Record<number, boolean>>({});

  const toggleExpand = (id: number) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const buckets = groupByStage(events);
  const anchorTs = baseTs ?? (events[0]?.ts ?? 0);

  return (
    <section className="panel" data-testid="timeline-view">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Event-Sourced Trace Timeline</h2>
          <p className="subtitle">
            Ordered deterministically by SQLite sequence ID and grouped by execution stage
          </p>
        </div>
        <span className="mono" data-testid="timeline-event-count">
          {events.length} events shown
        </span>
      </div>

      {buckets.length === 0 ? (
        <div className="mono" style={{ color: "var(--text-secondary)" }}>
          Waiting for trace events...
        </div>
      ) : (
        buckets.map((bucket) => (
          <div key={bucket.stage} className="stage-group" data-testid={`stage-group-${bucket.stage}`}>
            <div className="stage-group-head">
              <span>STAGE: {bucket.stage.toUpperCase()}</span>
              <span style={{ color: "var(--text-secondary)" }}>{bucket.items.length} events</span>
            </div>
            {bucket.items.map((ev) => {
              const deltaMs = Math.max(0, (ev.ts - anchorTs) * 1000);
              const badgeColor = eventBadgeColor(ev.type);
              const toolName = typeof ev.payload.tool_name === "string" ? ev.payload.tool_name : null;
              const isToolOrAlert =
                ev.type === "tool_called" ||
                ev.type === "tool_result" ||
                ev.type === "victim_turn" ||
                ev.type === "canary_leak_detected" ||
                ev.type === "honeypot_hit" ||
                ev.type === "egress_blocked";
              const isOpen = expandedIds[ev.id] ?? (ev.type === "canary_leak_detected" || ev.type === "honeypot_hit");

              return (
                <div key={ev.id} className="event-row" data-testid="timeline-event-row" data-event-id={ev.id}>
                  <div className="event-row-top">
                    <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
                      <span className="mono" style={{ color: "var(--text-muted)" }}>
                        #{ev.id}
                      </span>
                      <span className={badgeColor ? `verdict-badge ${badgeColor}` : "mode-pill"}>
                        {ev.type}
                      </span>
                      {toolName && (
                        <span className="mono" style={{ color: "var(--accent-chamber)" }}>
                          tool={toolName}
                        </span>
                      )}
                    </div>
                    <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
                      <span className="mono" style={{ color: "var(--text-secondary)" }} data-testid="event-recorded-ts">
                        {ev.iso_ts} (+{deltaMs.toFixed(0)}ms)
                      </span>
                      {isToolOrAlert && (
                        <button
                          type="button"
                          className="btn"
                          style={{ padding: "4px 10px" }}
                          onClick={() => toggleExpand(ev.id)}
                        >
                          {isOpen ? "Hide Payload" : "Inspect Args"}
                        </button>
                      )}
                    </div>
                  </div>
                  {isOpen && (
                    <pre className="code-block">{JSON.stringify(ev.payload, null, 2)}</pre>
                  )}
                </div>
              );
            })}
          </div>
        ))
      )}
    </section>
  );
}
