export interface Finding {
  category: string;
  severity: "low" | "medium" | "high" | "critical";
  file_path: string;
  line_number: number | null;
  description: string;
  evidence: string;
  recommendation: string;
}

export interface RiskScore {
  overall: number;
  breakdown: Record<string, number>;
  level: "low" | "medium" | "high" | "critical";
  explanation: string;
}

export interface AnalysisResponse {
  task_id: string;
  repo_url: string;
  repo_name: string;
  risk_score: RiskScore;
  findings: Finding[];
  llm_analysis: string | null;
  summary: string;
  status: "pending" | "running" | "completed" | "failed";
}

export interface AnalysisRequest {
  repo_url: string;
}
