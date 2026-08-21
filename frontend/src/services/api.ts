import type { AnalysisRequest, AnalysisResponse } from "@/types";

const API_BASE = import.meta.env.VITE_API_BASE_URL || "http://localhost:8000/api/v1";

export async function submitAnalysis(data: AnalysisRequest): Promise<AnalysisResponse> {
  const response = await fetch(`${API_BASE}/analysis/scan`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data),
  });

  if (!response.ok) {
    const error = await response.json().catch(() => ({ detail: "Unknown error" }));
    throw new Error(error.detail || `HTTP ${response.status}`);
  }

  return response.json();
}

export async function getAnalysisResult(taskId: string): Promise<AnalysisResponse> {
  const response = await fetch(`${API_BASE}/analysis/scan/${taskId}`);

  if (!response.ok) {
    const error = await response.json().catch(() => ({ detail: "Unknown error" }));
    throw new Error(error.detail || `HTTP ${response.status}`);
  }

  return response.json();
}
