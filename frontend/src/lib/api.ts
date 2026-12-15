import type { AnalysisResponse, SampleItem } from "@/types/analysis";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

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
