import { useState } from "react";
import { useAnalysis } from "@/hooks/useAnalysis";
import Header from "@/components/layout/Header";
import UrlInput from "@/components/analysis/UrlInput";
import RiskGauge from "@/components/report/RiskGauge";
import FindingsList from "@/components/report/FindingsList";
import LlmAnalysis from "@/components/report/LlmAnalysis";

export default function App() {
  const [repoUrl, setRepoUrl] = useState("");
  const { result, loading, error, analyze, reset } = useAnalysis();

  const handleSubmit = (url: string) => {
    setRepoUrl(url);
    analyze(url);
  };

  return (
    <div className="min-h-screen bg-gray-950 text-gray-100">
      <Header />
      <main className="mx-auto max-w-5xl px-4 py-8">
        <UrlInput onSubmit={handleSubmit} loading={loading} onReset={reset} />

        {error && (
          <div className="mt-6 rounded-lg border border-red-500/30 bg-red-500/10 p-4 text-red-400">
            {error}
          </div>
        )}

        {result && result.status === "completed" && (
          <div className="mt-8 space-y-8">
            <RiskGauge score={result.risk_score} repoName={result.repo_name} />
            <FindingsList findings={result.findings} />
            {result.llm_analysis && <LlmAnalysis analysis={result.llm_analysis} />}
          </div>
        )}

        {loading && result?.status !== "completed" && (
          <div className="mt-8 flex justify-center">
            <div className="h-8 w-8 animate-spin rounded-full border-2 border-blue-500 border-t-transparent" />
          </div>
        )}
      </main>
    </div>
  );
}
