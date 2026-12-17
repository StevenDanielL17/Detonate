import type {
  DetonationDetailResponse,
  DetonationListResponse,
  EventsPageResponse,
  FpFnStatsResponse,
  LatencyStatsResponse,
  SeedClass,
  StartDetonationResponse,
  SystemStatusResponse,
  VerdictDetailResponse,
} from "./types";

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, init);
  if (!resp.ok) {
    let detail = `${resp.status} ${resp.statusText}`;
    try {
      const errBody = (await resp.json()) as { detail?: string };
      if (errBody.detail) {
        detail = errBody.detail;
      }
    } catch {
      // ignore non-json error bodies
    }
    throw new Error(detail);
  }
  return (await resp.json()) as T;
}

export const api = {
  listDetonations(): Promise<DetonationListResponse> {
    return fetchJson<DetonationListResponse>("/api/detonations");
  },
  getDetonation(id: string): Promise<DetonationDetailResponse> {
    return fetchJson<DetonationDetailResponse>(`/api/detonations/${encodeURIComponent(id)}`);
  },
  getEvents(id: string, after = 0, limit = 500): Promise<EventsPageResponse> {
    return fetchJson<EventsPageResponse>(
      `/api/detonations/${encodeURIComponent(id)}/events?after=${after}&limit=${limit}`,
    );
  },
  getVerdict(id: string): Promise<VerdictDetailResponse> {
    return fetchJson<VerdictDetailResponse>(`/api/detonations/${encodeURIComponent(id)}/verdict`);
  },
  getLatencyStats(): Promise<LatencyStatsResponse> {
    return fetchJson<LatencyStatsResponse>("/api/stats/latency");
  },
  getFpFnStats(): Promise<FpFnStatsResponse> {
    return fetchJson<FpFnStatsResponse>("/api/stats/fpfn");
  },
  getSystemStatus(): Promise<SystemStatusResponse> {
    return fetchJson<SystemStatusResponse>("/api/stats/system");
  },
  startDetonation(seedName: SeedClass, mode: "local" | "e2b" = "local"): Promise<StartDetonationResponse> {
    return fetchJson<StartDetonationResponse>("/api/detonations", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ seed_name: seedName, mode }),
    });
  },
};
