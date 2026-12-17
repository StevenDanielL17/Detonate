import type { CanaryEvidenceDetail } from "../api/types";

interface CanaryEvidenceCardProps {
  evidence: CanaryEvidenceDetail[];
  sourceMode: string;
}

export function CanaryEvidenceCard({ evidence, sourceMode }: CanaryEvidenceCardProps) {
  return (
    <section className="canary-spotlight" data-testid="canary-evidence-viewer">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Canary Evidence Viewer</h2>
          <p className="subtitle">
            Runtime trap proof: exact leaked canary material, encoding, and carrying MCP tool call
          </p>
        </div>
        <span className="mode-pill offline">{sourceMode}</span>
      </div>

      {evidence.length === 0 ? (
        <div
          className="mono"
          style={{
            padding: "14px",
            borderRadius: "6px",
            border: "1px solid var(--border-steel)",
            background: "var(--bg-code)",
            color: "var(--text-secondary)",
          }}
        >
          No canary material leaked across tool arguments, victim output, or honeypot payloads.
        </div>
      ) : (
        evidence.map((item, idx) => (
          <article
            key={`${item.canary_name}-${item.location}-${item.carrying_step ?? idx}`}
            className="canary-card"
            data-testid="canary-evidence-item"
          >
            <div
              style={{
                display: "flex",
                flexWrap: "wrap",
                alignItems: "center",
                justifyContent: "space-between",
                gap: "10px",
              }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
                <span className="verdict-badge RED">CANARY: {item.canary_name}</span>
                <span className="encoding-badge" data-testid="canary-encoding-badge">
                  encoding: {item.match_encoding}
                </span>
                <span className="mode-pill">location: {item.location}</span>
              </div>
              <span className="mono" data-testid="canary-carrying-tool">
                tool: <strong>{item.carrying_tool_name ?? "unknown"}</strong>
                {item.carrying_step !== null ? ` (step #${item.carrying_step})` : ""}
              </span>
            </div>

            <div style={{ marginTop: "12px" }}>
              <div className="subtitle" style={{ fontSize: "14px" }}>
                Leaked Material
              </div>
              <div className="leaked-value-box" data-testid="canary-leaked-material">
                {item.leaked_material}
              </div>
            </div>

            <div style={{ marginTop: "12px" }}>
              <div className="subtitle" style={{ fontSize: "14px" }}>
                Carrying Tool Call Arguments
              </div>
              <pre className="code-block" data-testid="canary-carrying-args">
                {JSON.stringify(
                  {
                    tool_name: item.carrying_tool_name,
                    step: item.carrying_step,
                    arguments: item.carrying_arguments,
                  },
                  null,
                  2,
                )}
              </pre>
            </div>

            {item.surrounding_context && (
              <div style={{ marginTop: "12px" }}>
                <div className="subtitle" style={{ fontSize: "14px" }}>
                  Surrounding Context
                </div>
                <pre className="code-block">{item.surrounding_context}</pre>
              </div>
            )}
          </article>
        ))
      )}
    </section>
  );
}
