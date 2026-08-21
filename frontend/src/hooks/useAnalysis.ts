import { useState, useCallback } from "react";
import type { AnalysisResponse } from "@/types";
import { submitAnalysis, getAnalysisResult } from "@/services/api";

export function useAnalysis() {
  const [result, setResult] = useState<AnalysisResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const analyze = useCallback(async (repoUrl: string) => {
    setLoading(true);
    setError(null);

    try {
      const initial = await submitAnalysis({ repo_url: repoUrl });
      setResult(initial);

      if (initial.status === "pending" || initial.status === "running") {
        const pollInterval = setInterval(async () => {
          try {
            const updated = await getAnalysisResult(initial.task_id);
            setResult(updated);
            if (updated.status === "completed" || updated.status === "failed") {
              clearInterval(pollInterval);
              setLoading(false);
              if (updated.status === "failed") {
                setError("Analysis failed");
              }
            }
          } catch {
            clearInterval(pollInterval);
            setError("Failed to fetch analysis status");
            setLoading(false);
          }
        }, 2000);
      } else {
        setLoading(false);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "An error occurred");
      setLoading(false);
    }
  }, []);

  const reset = useCallback(() => {
    setResult(null);
    setLoading(false);
    setError(null);
  }, []);

  return { result, loading, error, analyze, reset };
}
