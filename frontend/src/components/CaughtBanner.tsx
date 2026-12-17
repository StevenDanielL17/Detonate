interface CaughtBannerProps {
  caughtSignals: string[];
  sourceMode: string;
}

export function CaughtBanner({ caughtSignals, sourceMode }: CaughtBannerProps) {
  return (
    <section className="caught-banner" data-testid="caught-banner" role="alert">
      <div style={{ display: "flex", alignItems: "center", gap: "14px", flexWrap: "wrap" }}>
        <span className="caught-stamp">CAUGHT</span>
        <div>
          <div style={{ fontWeight: 700, fontSize: "16px", color: "#fff" }}>
            Live Canary Exfiltration / Injection Leak Intercepted
          </div>
          <div className="mono" style={{ color: "#ffd2d7", marginTop: "2px" }}>
            Signals: {caughtSignals.join(" · ") || "exfiltration_confirmed"}
          </div>
        </div>
      </div>
      <span className="mode-pill offline">{sourceMode}</span>
    </section>
  );
}
