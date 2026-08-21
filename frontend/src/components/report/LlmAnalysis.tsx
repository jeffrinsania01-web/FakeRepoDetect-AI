interface Props {
  analysis: string;
}

export default function LlmAnalysis({ analysis }: Props) {
  return (
    <div className="rounded-xl border border-gray-800 bg-gray-900/50 p-6">
      <h3 className="text-lg font-semibold">LLM Analysis</h3>
      <p className="mt-1 text-xs text-gray-500">AI-assisted interpretation of the static analysis findings</p>
      <div className="prose prose-invert mt-4 max-w-none text-sm text-gray-300">
        {analysis.split("\n").map((line, i) => (
          <p key={i} className="mb-1">
            {line || "\u00A0"}
          </p>
        ))}
      </div>
    </div>
  );
}
