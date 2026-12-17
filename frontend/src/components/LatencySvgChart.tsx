import type { StageLatencyStat } from "../api/types";

interface LatencySvgChartProps {
  stages: StageLatencyStat[];
}

export function LatencySvgChart({ stages }: LatencySvgChartProps) {
  if (stages.length === 0) {
    return (
      <div className="mono" style={{ color: "var(--text-secondary)", padding: "12px 0" }}>
        No stage telemetry samples recorded yet.
      </div>
    );
  }

  const maxVal = Math.max(1, ...stages.flatMap((s) => [s.p50_ms, s.p99_ms]));
  const rowHeight = 46;
  const labelWidth = 175;
  const valueWidth = 175;
  const chartWidth = 510;
  const totalWidth = labelWidth + chartWidth + valueWidth;
  const topPad = 30;
  const totalHeight = topPad + stages.length * rowHeight + 16;

  return (
    <svg
      viewBox={`0 0 ${totalWidth} ${totalHeight}`}
      width="100%"
      role="img"
      aria-label="Per-stage p50 and p99 latency bar chart"
      data-testid="latency-svg-chart"
      style={{ display: "block", background: "var(--bg-code)", borderRadius: "6px", border: "1px solid var(--border-steel)" }}
    >
      {/* Legend */}
      <g transform={`translate(${labelWidth}, 18)`}>
        <rect x="0" y="-10" width="12" height="12" rx="2" fill="#38bdf8" />
        <text x="18" y="0" fill="#f0f4fa" fontSize="13" fontFamily="Cascadia Code, monospace">
          p50 (ms)
        </text>
        <rect x="110" y="-10" width="12" height="12" rx="2" fill="#f5a623" />
        <text x="128" y="0" fill="#f0f4fa" fontSize="13" fontFamily="Cascadia Code, monospace">
          p99 (ms)
        </text>
      </g>

      {/* Vertical grid lines */}
      {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
        const x = labelWidth + frac * chartWidth;
        return (
          <line
            key={frac}
            x1={x}
            y1={topPad}
            x2={x}
            y2={totalHeight - 10}
            stroke="#1f2937"
            strokeDasharray="3 3"
          />
        );
      })}

      {stages.map((stage, idx) => {
        const y = topPad + idx * rowHeight;
        const p50W = Math.max(2, (stage.p50_ms / maxVal) * chartWidth);
        const p99W = Math.max(2, (stage.p99_ms / maxVal) * chartWidth);
        return (
          <g key={stage.stage} transform={`translate(0, ${y})`}>
            <text
              x={14}
              y={22}
              fill="#f0f4fa"
              fontSize="14"
              fontFamily="Cascadia Code, monospace"
            >
              {stage.stage}
            </text>
            <rect x={labelWidth} y={6} width={p50W} height={11} rx={2} fill="#38bdf8" />
            <rect x={labelWidth} y={21} width={p99W} height={11} rx={2} fill="#f5a623" />
            <text
              x={labelWidth + chartWidth + 12}
              y={22}
              fill="#a8b7cc"
              fontSize="13"
              fontFamily="Cascadia Code, monospace"
            >
              {stage.p50_ms.toFixed(1)} / {stage.p99_ms.toFixed(1)} ms
            </text>
          </g>
        );
      })}
    </svg>
  );
}
