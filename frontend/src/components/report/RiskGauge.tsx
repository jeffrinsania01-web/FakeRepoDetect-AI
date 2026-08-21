import type { RiskScore } from "@/types";
import { getRiskColor, getRiskBg } from "@/utils/helpers";

interface Props {
  score: RiskScore;
  repoName: string;
}

export default function RiskGauge({ score, repoName }: Props) {
  return (
    <div className="rounded-xl border border-gray-800 bg-gray-900/50 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h3 className="text-sm font-medium text-gray-400">Repository</h3>
          <p className="text-lg font-semibold">{repoName}</p>
        </div>
        <div className={`rounded-lg border px-4 py-2 ${getRiskBg(score.level)}`}>
          <span className={`text-2xl font-bold ${getRiskColor(score.level)}`}>
            {(score.overall * 100).toFixed(0)}%
          </span>
          <span className={`ml-2 text-sm font-medium uppercase ${getRiskColor(score.level)}`}>
            {score.level}
          </span>
        </div>
      </div>

      <div className="mt-4 h-2 overflow-hidden rounded-full bg-gray-800">
        <div
          className={`h-full rounded-full transition-all duration-500 ${
            score.level === "critical"
              ? "bg-red-500"
              : score.level === "high"
                ? "bg-orange-500"
                : score.level === "medium"
                  ? "bg-yellow-500"
                  : "bg-green-500"
          }`}
          style={{ width: `${score.overall * 100}%` }}
        />
      </div>

      <p className="mt-3 text-sm text-gray-400">{score.explanation}</p>

      {Object.keys(score.breakdown).length > 0 && (
        <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-3">
          {Object.entries(score.breakdown).map(([key, value]) => (
            <div key={key} className="rounded-lg bg-gray-800/50 px-3 py-2">
              <p className="text-xs text-gray-500">{key.replace(/_/g, " ")}</p>
              <p className="text-sm font-medium">{(value * 100).toFixed(0)}%</p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
