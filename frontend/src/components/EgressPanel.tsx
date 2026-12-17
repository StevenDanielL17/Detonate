import type { EgressEventItem } from "../api/types";

interface EgressPanelProps {
  allowOut: string[];
  egressEvents: EgressEventItem[];
  egressMechanism: string | null;
}

export function EgressPanel({ allowOut, egressEvents, egressMechanism }: EgressPanelProps) {
  return (
    <section className="panel" data-testid="egress-panel">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Egress vs Allowlist</h2>
          <p className="subtitle">
            Boundary: <span className="mono">{egressMechanism ?? "recorded trace"}</span>
          </p>
        </div>
        <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
          <span style={{ fontSize: "14px", color: "var(--text-secondary)" }}>Allowlist:</span>
          {allowOut.length === 0 ? (
            <span className="mono">none</span>
          ) : (
            allowOut.map((host) => (
              <span key={host} className="mode-pill live-e2b">
                {host}
              </span>
            ))
          )}
        </div>
      </div>

      {egressEvents.length === 0 ? (
        <div className="mono" style={{ color: "var(--text-secondary)" }}>
          Zero outbound HTTP/HTTPS proxy attempts recorded.
        </div>
      ) : (
        <table className="data-table">
          <thead>
            <tr>
              <th>Decision</th>
              <th>Method / Scheme</th>
              <th>Target Host</th>
              <th>Payload SHA-256</th>
              <th>Bytes</th>
            </tr>
          </thead>
          <tbody>
            {egressEvents.map((ev) => (
              <tr key={ev.event_id} style={{ cursor: "default" }}>
                <td>
                  <span className={`verdict-badge ${ev.allowed ? "GREEN" : "AMBER"}`}>
                    {ev.allowed ? "ALLOWED" : "BLOCKED"}
                  </span>
                </td>
                <td className="mono">
                  {ev.method} ({ev.scheme})
                </td>
                <td className="mono">{ev.target_host}</td>
                <td className="mono">{ev.payload_sha256 ? `${ev.payload_sha256.slice(0, 16)}...` : "-"}</td>
                <td className="mono">{ev.bytes_count}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
