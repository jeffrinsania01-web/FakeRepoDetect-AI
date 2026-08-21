import type { Finding } from "@/types";
import { getRiskColor } from "@/utils/helpers";

interface Props {
  findings: Finding[];
}

export default function FindingsList({ findings }: Props) {
  if (findings.length === 0) {
    return (
      <div className="rounded-xl border border-gray-800 bg-gray-900/50 p-6">
        <h3 className="text-lg font-semibold">Findings</h3>
        <p className="mt-2 text-gray-400">No security issues found.</p>
      </div>
    );
  }

  return (
    <div className="rounded-xl border border-gray-800 bg-gray-900/50 p-6">
      <h3 className="text-lg font-semibold">
        Findings <span className="text-gray-500">({findings.length})</span>
      </h3>
      <div className="mt-4 space-y-3">
        {findings.map((finding, i) => (
          <div
            key={i}
            className="rounded-lg border border-gray-800 bg-gray-800/30 p-4"
          >
            <div className="flex items-start justify-between">
              <div>
                <span className={`text-sm font-medium uppercase ${getRiskColor(finding.severity)}`}>
                  {finding.severity}
                </span>
                <span className="ml-2 rounded bg-gray-700 px-2 py-0.5 text-xs text-gray-300">
                  {finding.category.replace(/_/g, " ")}
                </span>
              </div>
              <span className="text-xs text-gray-500">
                {finding.file_path}
                {finding.line_number ? `:${finding.line_number}` : ""}
              </span>
            </div>
            <p className="mt-2 text-sm text-gray-300">{finding.description}</p>
            <pre className="mt-2 overflow-x-auto rounded bg-gray-900 p-3 text-xs text-gray-400">
              {finding.evidence}
            </pre>
            <p className="mt-2 text-xs text-gray-500">
              Recommendation: {finding.recommendation}
            </p>
          </div>
        ))}
      </div>
    </div>
  );
}
