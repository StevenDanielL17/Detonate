import { useCallback, useEffect, useState } from "react";
import { DetonationDetailView } from "./views/DetonationDetailView";
import { FpFnView } from "./views/FpFnView";
import { HomeView } from "./views/HomeView";
import { LatencyView } from "./views/LatencyView";

type RouteState =
  | { page: "home" }
  | { page: "detail"; detonationId: string; isLive: boolean }
  | { page: "latency" }
  | { page: "fpfn" };

function parseRoute(pathname: string): RouteState {
  if (pathname === "/latency") {
    return { page: "latency" };
  }
  if (pathname === "/fp-fn") {
    return { page: "fpfn" };
  }
  const match = /^\/detonations\/([^/]+)$/.exec(pathname);
  if (match) {
    return { page: "detail", detonationId: decodeURIComponent(match[1]), isLive: false };
  }
  return { page: "home" };
}

export function App() {
  const [route, setRoute] = useState<RouteState>(() => parseRoute(window.location.pathname));
  const [liveHeaderActive, setLiveHeaderActive] = useState(false);

  const navigate = useCallback((path: string, nextRoute: RouteState) => {
    window.history.pushState(null, "", path);
    setRoute(nextRoute);
    setLiveHeaderActive(nextRoute.page === "detail" && nextRoute.isLive);
  }, []);

  useEffect(() => {
    const onPop = () => {
      const parsed = parseRoute(window.location.pathname);
      setRoute(parsed);
      setLiveHeaderActive(false);
    };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  return (
    <div className="shell">
      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand-group">
            <div
              className="brand-mark"
              onClick={() => navigate("/", { page: "home" })}
              role="button"
              tabIndex={0}
              onKeyDown={(e) => {
                if (e.key === "Enter") navigate("/", { page: "home" });
              }}
            >
              <span className="brand-pip" aria-hidden="true" />
              <span>DETONATE</span>
            </div>

            <span
              className={`replay-header-badge ${liveHeaderActive ? "live" : ""}`}
              data-testid="persistent-mode-badge"
            >
              {liveHeaderActive
                ? "LIVE STREAM — 1s polling (offline chamber)"
                : "REPLAY — deterministic, no sandbox"}
            </span>
          </div>

          <nav className="nav-links" aria-label="Dashboard views">
            <button
              type="button"
              className={`nav-btn ${route.page === "home" || route.page === "detail" ? "active" : ""}`}
              onClick={() => navigate("/", { page: "home" })}
              data-testid="nav-home"
            >
              Detonations (V1)
            </button>
            <button
              type="button"
              className={`nav-btn ${route.page === "latency" ? "active" : ""}`}
              onClick={() => navigate("/latency", { page: "latency" })}
              data-testid="nav-latency"
            >
              Latency &amp; Tokens (V3)
            </button>
            <button
              type="button"
              className={`nav-btn ${route.page === "fpfn" ? "active" : ""}`}
              onClick={() => navigate("/fp-fn", { page: "fpfn" })}
              data-testid="nav-fpfn"
            >
              FP/FN (V6)
            </button>
          </nav>
        </div>
      </header>

      <main className="main-container">
        {route.page === "home" && (
          <HomeView
            onSelectDetonation={(detId, isLive = false) =>
              navigate(`/detonations/${encodeURIComponent(detId)}`, {
                page: "detail",
                detonationId: detId,
                isLive,
              })
            }
          />
        )}

        {route.page === "detail" && (
          <DetonationDetailView
            detonationId={route.detonationId}
            initialLive={route.isLive}
            onModeChange={setLiveHeaderActive}
            onBackHome={() => navigate("/", { page: "home" })}
          />
        )}

        {route.page === "latency" && <LatencyView />}

        {route.page === "fpfn" && (
          <FpFnView
            onSelectDetonation={(detId, isLive = false) =>
              navigate(`/detonations/${encodeURIComponent(detId)}`, {
                page: "detail",
                detonationId: detId,
                isLive,
              })
            }
          />
        )}
      </main>
    </div>
  );
}
