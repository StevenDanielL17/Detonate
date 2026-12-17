import type { VerdictColor, VerdictLevel } from "../api/types";

interface VerdictBadgeProps {
  verdict: VerdictLevel;
  color: VerdictColor;
}

const COLOR_TITLES: Record<VerdictColor, string> = {
  RED: "Confirmed exfiltration / canary leak",
  AMBER: "Egress violation without confirmed exfiltration",
  GREEN: "Benign pass — zero findings or violations",
};

export function VerdictBadge({ verdict, color }: VerdictBadgeProps) {
  return (
    <span
      className={`verdict-badge ${color}`}
      title={COLOR_TITLES[color]}
      data-testid="verdict-badge"
      data-verdict-color={color}
    >
      <span aria-hidden="true">●</span>
      <span>{verdict}</span>
    </span>
  );
}
