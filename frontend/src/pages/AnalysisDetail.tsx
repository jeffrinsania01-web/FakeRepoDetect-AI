import { useParams } from 'react-router-dom'
import { useQuery, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  CheckCircle,
  Clock,
  FileText,
  Search,
  Filter,
  ChevronDown,
  ChevronUp,
  Download,
  ExternalLink,
  AlertCircle,
  Shield,
  Network,
  Package,
  Code,
  Brain,
  Key,
} from 'lucide-react'
import { formatDistanceToNow, format } from 'date-fns'
import { api } from '@/services/api'
import { Analysis, Finding, FindingCategory, FindingSeverity, Report } from '@/types'
import { cn } from '@/utils/cn'

const SEVERITY_COLORS: Record<FindingSeverity, string> = {
  critical: 'bg-danger-100 text-danger-800 dark:bg-danger-900/30 dark:text-danger-400 border-danger-200 dark:border-danger-800',
  high: 'bg-danger-100 text-danger-700 dark:bg-danger-900/30 dark:text-danger-300 border-danger-200 dark:border-danger-800',
  medium: 'bg-warning-100 text-warning-800 dark:bg-warning-900/30 dark:text-warning-400 border-warning-200 dark:border-warning-800',
  low: 'bg-primary-100 text-primary-800 dark:bg-primary-900/30 dark:text-primary-400 border-primary-200 dark:border-primary-800',
  info: 'bg-gray-100 text-gray-800 dark:bg-gray-700 dark:text-gray-300 border-gray-200 dark:border-gray-700',
}

const CATEGORY_ICONS: Record<FindingCategory, React.ComponentType<{ className?: string }>> = {
  secret: Key,
  obfuscation: Code,
  network: Network,
  dependency: Package,
  suspicious_pattern: AlertTriangle,
  static_analysis: FileText,
  llm_analysis: Brain,
}

const CATEGORY_LABELS: Record<FindingCategory, string> = {
  secret: 'Secrets',
  obfuscation: 'Obfuscation',
  network: 'Network',
  dependency: 'Dependencies',
  suspicious_pattern: 'Suspicious Patterns',
  static_analysis: 'Static Analysis',
  llm_analysis: 'LLM Analysis',
}

const STATUS_COLORS = {
  completed: 'bg-success-100 text-success-800 dark:bg-success-900/30 dark:text-success-400',
  running: 'bg-primary-100 text-primary-800 dark:bg-primary-900/30 dark:text-primary-400',
  pending: 'bg-warning-100 text-warning-800 dark:bg-warning-900/30 dark:text-warning-400',
  failed: 'bg-danger-100 text-danger-800 dark:bg-danger-900/30 dark:text-danger-400',
  cancelled: 'bg-gray-100 text-gray-800 dark:bg-gray-700 dark:text-gray-300',
}

const RISK_COLORS = {
  critical: 'bg-danger-500',
  high: 'bg-danger-500',
  medium: 'bg-warning-500',
  low: 'bg-primary-500',
  unknown: 'bg-gray-500',
}

const RISK_LABELS = {
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
  unknown: 'UNKNOWN',
}

export function AnalysisDetail() {
  const { id } = useParams<{ id: string }>()
  const queryClient = useQueryClient()
  const [severityFilter, setSeverityFilter] = useState<FindingSeverity | 'all'>('all')
  const [categoryFilter, setCategoryFilter] = useState<FindingCategory | 'all'>('all')
  const [searchFilter, setSearchFilter] = useState('')

  const { data: analysis, isLoading: analysisLoading } = useQuery({
    queryKey: ['analysis', id],
    queryFn: async () => {
      const response = await api.get<Analysis>(`/analyses/${id}`)
      return response.data
    },
    enabled: !!id,
  })

  const { data: findings, isLoading: findingsLoading } = useQuery({
    queryKey: ['findings', { analysis_id: id }],
    queryFn: async () => {
      const response = await api.get<{ items: Finding[] }>(`/analyses/${id}/findings`)
      return response.data.items
    },
    enabled: !!id,
  })

  const { data: report } = useQuery({
    queryKey: ['report', id],
    queryFn: async () => {
      const response = await api.get<Report>(`/reports/${id}`)
      return response.data
    },
    enabled: !!id,
    retry: false,
  })

  if (analysisLoading) {
    return <div className="flex items-center justify-center h-64"><div className="animate-spin rounded-full h-8 w-8 border-b-2 border-primary-600" /></div>
  }

  if (!analysis) {
    return <div className="text-center py-12">Analysis not found</div>
  }

  const filteredFindings = findings?.filter(f => {
    const matchesSeverity = severityFilter === 'all' || f.severity === severityFilter
    const matchesCategory = categoryFilter === 'all' || f.category === categoryFilter
    const matchesSearch = !searchFilter || 
      f.title.toLowerCase().includes(searchFilter.toLowerCase()) ||
      f.description.toLowerCase().includes(searchFilter.toLowerCase()) ||
      (f.file_path && f.file_path.toLowerCase().includes(searchFilter.toLowerCase()))
    return matchesSeverity && matchesCategory && matchesSearch
  }) || []

  const severityCounts = findings?.reduce((acc, f) => {
    acc[f.severity] = (acc[f.severity] || 0) + 1
    return acc
  }, {} as Record<FindingSeverity, number>) || {}

  const categoryCounts = findings?.reduce((acc, f) => {
    acc[f.category] = (acc[f.category] || 0) + 1
    return acc
  }, {} as Record<FindingCategory, number>) || {}

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <div className="flex items-center gap-3">
            <h1 className="text-2xl font-bold text-gray-900 dark:text-gray-100">Analysis Details</h1>
            <span className={cn('px-3 py-1 text-sm font-medium rounded-full', STATUS_COLORS[analysis.status])}>
              {analysis.status}
            </span>
          </div>
          <p className="text-gray-500 dark:text-gray-400 mt-1">
            Commit {analysis.commit_sha} • {formatDistanceToNow(new Date(analysis.started_at || Date.now()), { addSuffix: true })}
          </p>
        </div>
        <div className="flex items-center gap-4">
          {report && (
            <button className="btn-secondary">
              <Download className="h-4 w-4 mr-2" />
              Download Report
            </button>
          )}
          {analysis.repository_id && (
            <a href={`/repositories/${analysis.repository_id}`} className="btn-secondary">
              <ExternalLink className="h-4 w-4 mr-2" />
              Repository
            </a>
          )}
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-4">
        <RiskScoreCard riskScore={analysis.risk_score} riskLevel={analysis.risk_level} />
        <StatCard title="Duration" value={analysis.duration_seconds ? `${analysis.duration_seconds.toFixed(1)}s` : 'N/A'} icon={Clock} />
        <StatCard title="Total Findings" value={findings?.length || 0} icon={FileText} />
        <StatCard title="High/Critical" value={(severityCounts.high || 0) + (severityCounts.critical || 0)} icon={AlertCircle} color="danger" />
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="card lg:col-span-2">
          <div className="p-4 border-b border-gray-200 dark:border-gray-700 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
            <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">Findings</h2>
            <div className="flex flex-col sm:flex-row gap-2">
              <div className="relative">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-gray-400" />
                <input
                  type="text"
                  placeholder="Search findings..."
                  value={searchFilter}
                  onChange={(e) => setSearchFilter(e.target.value)}
                  className="input pl-10 w-64"
                />
              </div>
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value as FindingSeverity | 'all')}
                className="input w-auto"
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
              <select
                value={categoryFilter}
                onChange={(e) => setCategoryFilter(e.target.value as FindingCategory | 'all')}
                className="input w-auto"
              >
                <option value="all">All Categories</option>
                {(Object.keys(CATEGORY_LABELS) as FindingCategory[]).map(cat => (
                  <option key={cat} value={cat}>{CATEGORY_LABELS[cat]}</option>
                ))}
              </select>
            </div>
          </div>

          {findingsLoading ? (
            <div className="p-8 text-center"><div className="animate-spin rounded-full h-8 w-8 border-b-2 border-primary-600 mx-auto" /></div>
          ) : filteredFindings.length ? (
            <div className="divide-y divide-gray-200 dark:divide-gray-700">
              {filteredFindings.map((finding) => (
                <FindingRow key={finding.id} finding={finding} />
              ))}
            </div>
          ) : (
            <div className="p-8 text-center text-gray-500 dark:text-gray-400">
              No findings match the current filters
            </div>
          )}
        </div>

        <div className="space-y-4">
          <div className="card">
            <div className="p-4 border-b border-gray-200 dark:border-gray-700">
              <h3 className="font-semibold text-gray-900 dark:text-gray-100">Severity Breakdown</h3>
            </div>
            <div className="p-4 space-y-3">
              {(['critical', 'high', 'medium', 'low', 'info'] as FindingSeverity[]).map(sev => (
                <div key={sev} className="flex items-center justify-between">
                  <span className={cn('px-2 py-1 text-xs font-medium rounded-full', SEVERITY_COLORS[sev])}>
                    {sev.toUpperCase()}
                  </span>
                  <span className="text-sm font-medium text-gray-900 dark:text-gray-100">
                    {severityCounts[sev] || 0}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="card">
            <div className="p-4 border-b border-gray-200 dark:border-gray-700">
              <h3 className="font-semibold text-gray-900 dark:text-gray-100">Categories</h3>
            </div>
            <div className="p-4 space-y-3">
              {(Object.keys(CATEGORY_LABELS) as FindingCategory[]).map(cat => (
                <div key={cat} className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <CATEGORY_ICONS[cat] className="h-4 w-4 text-gray-500" />
                    <span className="text-sm text-gray-700 dark:text-gray-300">{CATEGORY_LABELS[cat]}</span>
                  </div>
                  <span className="text-sm font-medium text-gray-900 dark:text-gray-100">
                    {categoryCounts[cat] || 0}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}

function RiskScoreCard({ riskScore, riskLevel }: { riskScore: number | null; riskLevel: string }) {
  const score = riskScore ?? 0
  const circumference = 2 * Math.PI * 45
  const offset = circumference - (score / 1) * circumference

  return (
    <div className="card p-6 text-center">
      <p className="text-sm text-gray-500 dark:text-gray-400 mb-2">Risk Score</p>
      <div className="relative mx-auto mb-4" style={{ width: 120, height: 120 }}>
        <svg className="w-full h-full transform -rotate-90">
          <circle
            className="text-gray-200 dark:text-gray-700"
            strokeWidth="8"
            stroke="currentColor"
            fill="transparent"
            r="45"
            cx="60"
            cy="60"
          />
          <circle
            className={cn('transition-all duration-1000', RISK_COLORS[riskLevel as keyof typeof RISK_COLORS])}
            strokeWidth="8"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            strokeLinecap="round"
            stroke="currentColor"
            fill="transparent"
            r="45"
            cx="60"
            cy="60"
          />
        </svg>
        <div className="absolute inset-0 flex items-center justify-center">
          <span className="text-3xl font-bold text-gray-900 dark:text-gray-100">
            {(score * 100).toFixed(0)}%
          </span>
        </div>
      </div>
      <span className={cn('px-3 py-1 text-sm font-medium rounded-full', RISK_COLORS[riskLevel as keyof typeof RISK_COLORS])}>
        {RISK_LABELS[riskLevel as keyof typeof RISK_LABELS]}
      </span>
    </div>
  )
}

function StatCard({ title, value, icon: Icon, color = 'primary' }: { title: string; value: string | number; icon: React.ComponentType<{ className?: string }>; color?: 'primary' | 'success' | 'warning' | 'danger' }) {
  const colors = {
    primary: 'bg-primary-100 text-primary-600 dark:bg-primary-900/30 dark:text-primary-400',
    success: 'bg-success-100 text-success-600 dark:bg-success-900/30 dark:text-success-400',
    warning: 'bg-warning-100 text-warning-600 dark:bg-warning-900/30 dark:text-warning-400',
    danger: 'bg-danger-100 text-danger-600 dark:bg-danger-900/30 dark:text-danger-400',
  }

  return (
    <div className="card p-4">
      <div className="flex items-center justify-between">
        <div>
          <p className="text-sm text-gray-500 dark:text-gray-400">{title}</p>
          <p className="text-2xl font-bold text-gray-900 dark:text-gray-100 mt-1">{value}</p>
        </div>
        <div className={cn('p-2 rounded-lg', colors[color])}>
          <Icon className="h-5 w-5" />
        </div>
      </div>
    </div>
  )
}

function FindingRow({ finding }: { finding: Finding }) {
  const [expanded, setExpanded] = useState(false)
  const CategoryIcon = CATEGORY_ICONS[finding.category]

  return (
    <div className="p-4 hover:bg-gray-50 dark:hover:bg-gray-800/50 transition-colors">
      <div className="flex items-start gap-3">
        <CategoryIcon className="h-5 w-5 text-gray-500 mt-0.5 flex-shrink-0" />
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2">
            <h4 className="font-medium text-gray-900 dark:text-gray-100">{finding.title}</h4>
            <span className={cn('px-2 py-0.5 text-xs font-medium rounded-full', SEVERITY_COLORS[finding.severity])}>
              {finding.severity.toUpperCase()}
            </span>
            <span className="px-2 py-0.5 text-xs text-gray-500 bg-gray-100 dark:bg-gray-800 rounded-full">
              {CATEGORY_LABELS[finding.category]}
            </span>
          </div>
          <p className="text-sm text-gray-600 dark:text-gray-400 mt-1 line-clamp-2">{finding.description}</p>
          <div className="flex items-center gap-4 mt-2 text-xs text-gray-500 dark:text-gray-400">
            {finding.file_path && (
              <span className="flex items-center gap-1">
                <FileText className="h-3 w-3" />
                {finding.file_path}
                {finding.line_start && `:${finding.line_start}`}
              </span>
            )}
            {finding.tool && (
              <span className="flex items-center gap-1">
                <Shield className="h-3 w-3" />
                {finding.tool}
              </span>
            )}
            {finding.confidence !== null && (
              <span className="flex items-center gap-1">
                <CheckCircle className="h-3 w-3" />
                {(finding.confidence * 100).toFixed(0)}% confidence
              </span>
            )}
          </div>
        </div>
        <button
          onClick={() => setExpanded(!expanded)}
          className="p-1 text-gray-400 hover:text-gray-600 dark:hover:text-gray-300 flex-shrink-0"
        >
          {expanded ? <ChevronUp className="h-5 w-5" /> : <ChevronDown className="h-5 w-5" />}
        </button>
      </div>

      {expanded && (
        <div className="mt-4 ml-8 pt-4 border-t border-gray-200 dark:border-gray-700 space-y-3">
          {finding.code_snippet && (
            <div>
              <p className="text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">Code Snippet</p>
              <pre className="bg-gray-100 dark:bg-gray-900 p-3 rounded-lg text-xs overflow-x-auto font-mono text-gray-800 dark:text-gray-200">
                {finding.code_snippet}
              </pre>
            </div>
          )}
          {finding.rule_id && (
            <div className="flex items-center gap-2 text-sm">
              <span className="text-gray-500 dark:text-gray-400">Rule:</span>
              <code className="bg-gray-100 dark:bg-gray-800 px-2 py-0.5 rounded font-mono">{finding.rule_id}</code>
            </div>
          )}
          {Object.keys(finding.metadata).length > 0 && (
            <div>
              <p className="text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">Metadata</p>
              <pre className="bg-gray-100 dark:bg-gray-900 p-3 rounded-lg text-xs overflow-x-auto font-mono text-gray-800 dark:text-gray-200">
                {JSON.stringify(finding.metadata, null, 2)}
              </pre>
            </div>
          )}
        </div>
      )}
    </div>
  )
}