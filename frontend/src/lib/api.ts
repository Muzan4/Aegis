import type {
  AnalysisResponse,
  SampleItem,
  WatcherAlertSummary,
  WatcherStartPayload,
  WatcherStatus,
} from "@/types/analysis";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
const WATCHER_BASE = process.env.NEXT_PUBLIC_WATCHER_URL || API_BASE;

export async function fetchSamples(): Promise<SampleItem[]> {
  const res = await fetch(`${API_BASE}/samples`, { cache: "no-store" });
  if (!res.ok) {
    throw new Error(`Failed to fetch samples (${res.status})`);
  }
  return res.json();
}

export async function analyzeSample(name: string): Promise<AnalysisResponse> {
  const res = await fetch(`${API_BASE}/samples/${encodeURIComponent(name)}`, {
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(`Failed to analyze sample '${name}' (${res.status})`);
  }
  return res.json();
}

export async function analyzeEmlFile(file: File): Promise<AnalysisResponse> {
  const form = new FormData();
  form.append("file", file);
  const res = await fetch(`${API_BASE}/analyze`, {
    method: "POST",
    body: form,
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(errText || `Analysis failed (${res.status})`);
  }
  return res.json();
}

export async function analyzeRawEmail(rawEmail: string): Promise<AnalysisResponse> {
  const res = await fetch(`${API_BASE}/analyze`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ raw_email: rawEmail }),
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(errText || `Analysis failed (${res.status})`);
  }
  return res.json();
}

async function parseErrorDetail(res: Response, fallback: string): Promise<string> {
  const text = await res.text();
  try {
    const json = JSON.parse(text);
    if (json && typeof json.detail === "string") return json.detail;
  } catch {
    // ignore
  }
  return text || fallback;
}

export async function fetchWatcherStatus(): Promise<WatcherStatus> {
  const res = await fetch(`${WATCHER_BASE}/watcher/status`, { cache: "no-store" });
  if (!res.ok) {
    throw new Error(await parseErrorDetail(res, `Failed to fetch watcher status (${res.status})`));
  }
  return res.json();
}

export async function startWatcher(payload: WatcherStartPayload): Promise<WatcherStatus> {
  const res = await fetch(`${WATCHER_BASE}/watcher/start`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    throw new Error(await parseErrorDetail(res, `Failed to start watcher (${res.status})`));
  }
  return res.json();
}

export async function stopWatcher(): Promise<WatcherStatus> {
  const res = await fetch(`${WATCHER_BASE}/watcher/stop`, { method: "POST" });
  if (!res.ok) {
    throw new Error(await parseErrorDetail(res, `Failed to stop watcher (${res.status})`));
  }
  return res.json();
}

export async function pollWatcherNow(): Promise<WatcherStatus> {
  const res = await fetch(`${WATCHER_BASE}/watcher/poll`, { method: "POST" });
  if (!res.ok) {
    throw new Error(await parseErrorDetail(res, `Failed to poll inbox (${res.status})`));
  }
  return res.json();
}

export async function fetchWatcherAlerts(): Promise<WatcherAlertSummary[]> {
  const res = await fetch(`${WATCHER_BASE}/watcher/alerts`, { cache: "no-store" });
  if (!res.ok) {
    throw new Error(await parseErrorDetail(res, `Failed to fetch alerts (${res.status})`));
  }
  return res.json();
}

export async function fetchWatcherAlertDetail(alertId: string): Promise<AnalysisResponse> {
  const res = await fetch(`${WATCHER_BASE}/watcher/alerts/${encodeURIComponent(alertId)}`, {
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(await parseErrorDetail(res, `Failed to load alert (${res.status})`));
  }
  return res.json();
}
