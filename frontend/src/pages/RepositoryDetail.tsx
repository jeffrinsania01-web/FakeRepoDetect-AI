import { useParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  Star,
  Fork,
  Eye,
  ExternalLink,
  Play,
  AlertTriangle,
  CheckCircle,
  Clock,
  FileText,
  ChevronRight,
} from 'lucide-react'
import { formatDistanceToNow, format } from 'date-fns'
import { api } from '@/services/api'
import { Repository, Analysis, AnalysisStatus, RiskLevel } from '@/types'
import { cn } from '@/utils/cn'

const STATUS_COLORS: Record<AnalysisStatus, string> = {
  pending: 'bg-warning-100 text-warning-800 dark:bg-warning-900/30 dark:text-warning-400',
  running: 'bg-primary-100 text-primary-800 dark:bg-primary-900/30 dark:text-primary-400',
  completed: 'bg-success-100 text-success-800 dark:bg-success-900/30 dark:text-success-400',
  failed: 'bg-danger-100 text-danger-800 dark:bg-danger-900/30 dark:text-danger-400',
  cancelled: 'bg-gray-100 text-gray-800 dark:bg-gray-700 dark:text-gray-300',
}

const RISK_COLORS: Record<RiskLevel, string> = {
  critical: 'bg-danger-100 text-danger-800 dark:bg-danger-900/30 dark:text-danger-400',
  high: 'bg-danger-100 text-danger-800 dark:bg-danger-900/30 dark:text-danger-400',
  medium: 'bg-warning-100 text-warning-800 dark:bg-warning-900/30 dark:text-warning-400',
  low: 'bg-primary-100 text-primary-800 dark:bg-primary-900/30 dark:text-primary-400',
  unknown: 'bg-gray-100 text-gray-800 dark:bg-gray-700 dark:text-gray-300',
}

export function RepositoryDetail() {
  const { id } = useParams<{ id: string }>()

  const { data: repo, isLoading: repoLoading } = useQuery({
    queryKey: ['repository', id],
    queryFn: async () => {
      const response = await api.get<Repository>(`/repositories/${id}`)
      return response.data
    },
    enabled: !!id,
  })

  const { data: analyses, isLoading: analysesLoading } = useQuery({
    queryKey: ['analyses', { repository_id: id }],
    queryFn: async () => {
      const response = await api.get<{ items: Analysis[] }>('/analyses', {
        params: { repository_id: id, page_size: 20 },
      })
      return response.data.items
    },
    enabled: !!id,
  })

  if (repoLoading) {
    return <div className="flex items-center justify-center h-64"><div className="animate-spin rounded-full h-8 w-8 border-b-2 border-primary-600" /></div>
  }

  if (!repo) {
    return <div className="text-center py-12">Repository not found</div>
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-4">
        <div className="flex items-start gap-4">
          <div className="h-16 w-16 rounded-xl bg-primary-100 dark:bg-primary-900 flex items-center justify-center">
            <ExternalLink className="h-8 w-8 text-primary-600 dark:text-primary-400" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-2xl font-bold text-gray-900 dark:text-gray-100">{repo.full_name}</h1>
              <a
                href={repo.html_url}
                target="_blank"
                rel="noopener noreferrer"
                className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200"
              >
                <ExternalLink className="h-5 w-5" />
              </a>
            </div>
            <p className="text-gray-500 dark:text-gray-400 mt-1">{repo.description || 'No description provided'}</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <a
            href={`/repositories/${repo.id}/analyze`}
            className="btn-primary"
          >
            <Play className="h-4 w-4 mr-2" />
            New Analysis
          </a>
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-4">
        <InfoCard title="Stars" value={repo.stars.toLocaleString()} icon={Star} color="warning" />
        <InfoCard title="Forks" value={repo.forks.toLocaleString()} icon={Fork} color="primary" />
        <InfoCard title="Language" value={repo.language || 'Unknown'} icon={FileText} color="success" />
        <InfoCard title="Size" value={`${(repo.size_kb / 1024).toFixed(1)} MB`} icon={Eye} color="danger" />
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="card lg:col-span-2">
          <div className="p-4 border-b border-gray-200 dark:border-gray-700">
            <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">Analyses</h2>
          </div>
          <div className="divide-y divide-gray-200 dark:divide-gray-700">
            {analysesLoading ? (
              <div className="p-8 text-center"><div className="animate-spin rounded-full h-8 w-8 border-b-2 border-primary-600 mx-auto" /></div>
            ) : analyses?.length ? (
              analyses.map((analysis) => (
                <a
                  key={analysis.id}
                  href={`/analyses/${analysis.id}`}
                  className="p-4 flex items-center justify-between hover:bg-gray-50 dark:hover:bg-gray-800/50 transition-colors"
                >
                  <div className="flex items-center gap-4">
                    <div className={cn('h-2.5 w-2.5 rounded-full', STATUS_COLORS[analysis.status])} />
                    <div>
                      <p className="font-medium text-gray-900 dark:text-gray-100">
                        Commit {analysis.commit_sha.slice(0, 8)}
                      </p>
                      <p className="text-sm text-gray-500 dark:text-gray-400">
                        {formatDistanceToNow(new Date(analysis.started_at || analysis.completed_at || Date.now()), { addSuffix: true })}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-4">
                    {analysis.risk_score !== null && (
                      <>
                        <span className={cn('px-2 py-1 text-xs font-medium rounded-full', RISK_COLORS[analysis.risk_level])}>
                          {analysis.risk_level.toUpperCase()}
                        </span>
                        <span className="text-sm font-mono text-gray-600 dark:text-gray-400">
                          {(analysis.risk_score * 100).toFixed(1)}%
                        </span>
                      </>
                    )}
                    {analysis.risk_score === null && (
                      <span className="px-2 py-1 text-xs text-gray-500 bg-gray-100 dark:bg-gray-800 rounded-full">
                        {analysis.status}
                      </span>
                    )}
                    <ChevronRight className="h-4 w-4 text-gray-400" />
                  </div>
                </a>
              ))
            ) : (
              <div className="p-8 text-center text-gray-500 dark:text-gray-400">
                No analyses yet. Click "New Analysis" to start one.
              </div>
            )}
          </div>
        </div>

        <div className="card">
          <div className="p-4 border-b border-gray-200 dark:border-gray-700">
            <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">Details</h2>
          </div>
          <div className="p-4 space-y-4">
            <DetailRow label="Owner" value={repo.owner} />
            <DetailRow label="Default Branch" value={repo.default_branch} />
            <DetailRow label="License" value={repo.license || 'None'} />
            <DetailRow label="Topics" value={repo.topics.join(', ') || 'None'} />
            <DetailRow label="Private" value={repo.is_private ? 'Yes' : 'No'} />
            <DetailRow label="Fork" value={repo.is_fork ? 'Yes' : 'No'} />
            <DetailRow label="Archived" value={repo.is_archived ? 'Yes' : 'No'} />
            <DetailRow label="Created" value={format(new Date(repo.created_at), 'MMM d, yyyy')} />
            <DetailRow label="Last Push" value={repo.pushed_at ? formatDistanceToNow(new Date(repo.pushed_at), { addSuffix: true }) : 'Never'} />
          </div>
        </div>
      </div>
    </div>
  )
}

function InfoCard({ title, value, icon: Icon, color }: { title: string; value: string | number; icon: React.ComponentType<{ className?: string }>; color: 'primary' | 'success' | 'warning' | 'danger' }) {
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

function DetailRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex justify-between py-2 border-b border-gray-100 dark:border-gray-800 last:border-0">
      <span className="text-sm text-gray-500 dark:text-gray-400">{label}</span>
      <span className="text-sm font-medium text-gray-900 dark:text-gray-100 text-right max-w-[60%] truncate">{value}</span>
    </div>
  )
}