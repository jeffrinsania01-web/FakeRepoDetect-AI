import { useQuery } from '@tanstack/react-query'
import {
  Database,
  Activity,
  AlertTriangle,
  CheckCircle,
  TrendingUp,
  ExternalLink,
  Search,
  Plus,
} from 'lucide-react'
import { formatDistanceToNow } from 'date-fns'
import { api } from '@/services/api'
import { Stats, Repository, Analysis } from '@/types'
import { cn } from '@/utils/cn'

const RISK_COLORS = {
  critical: 'bg-danger-500',
  high: 'bg-danger-500',
  medium: 'bg-warning-500',
  low: 'bg-primary-500',
  unknown: 'bg-gray-500',
}

const RISK_LABELS = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  unknown: 'Unknown',
}

const STATUS_COLORS = {
  completed: 'bg-success-500',
  running: 'bg-primary-500',
  pending: 'bg-warning-500',
  failed: 'bg-danger-500',
  cancelled: 'bg-gray-500',
}

export function Dashboard() {
  const { data: stats, isLoading } = useQuery({
    queryKey: ['stats'],
    queryFn: async () => {
      const response = await api.get<Stats>('/stats')
      return response.data
    },
    refetchInterval: 30000,
  })

  const { data: recentRepos } = useQuery({
    queryKey: ['repositories', { page: 1, page_size: 5 }],
    queryFn: async () => {
      const response = await api.get<{ items: Repository[] }>('/repositories', {
        params: { page: 1, page_size: 5 },
      })
      return response.data.items
    },
  })

  const { data: recentAnalyses } = useQuery({
    queryKey: ['analyses', { page: 1, page_size: 5 }],
    queryFn: async () => {
      const response = await api.get<{ items: Analysis[] }>('/analyses', {
        params: { page: 1, page_size: 5 },
      })
      return response.data.items
    },
  })

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-primary-600" />
      </div>
    )
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-900 dark:text-gray-100">Dashboard</h1>
          <p className="text-gray-500 dark:text-gray-400 mt-1">
            Overview of repository analysis and security posture
          </p>
        </div>
        <a
          href="/repositories"
          className="btn-primary"
        >
          <Plus className="h-4 w-4 mr-2" />
          Add Repository
        </a>
      </div>

      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
        <StatCard
          title="Total Repositories"
          value={stats?.total_repositories || 0}
          icon={Database}
          color="primary"
        />
        <StatCard
          title="Total Analyses"
          value={stats?.total_analyses || 0}
          icon={Activity}
          color="success"
        />
        <StatCard
          title="Avg Risk Score"
          value={`${((stats?.average_risk_score || 0) * 100).toFixed(1)}%`}
          icon={TrendingUp}
          color="warning"
        />
        <StatCard
          title="Critical Findings"
          value={
            (stats?.findings_by_severity?.critical || 0) +
            (stats?.findings_by_severity?.high || 0)
          }
          icon={AlertTriangle}
          color="danger"
        />
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <div className="card">
          <div className="p-4 border-b border-gray-200 dark:border-gray-700">
            <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">
              Risk Distribution
            </h2>
          </div>
          <div className="p-4 space-y-3">
            {stats?.analyses_by_risk_level &&
              Object.entries(stats.analyses_by_risk_level).map(([level, count]) => (
                <div key={level} className="flex items-center gap-4">
                  <div
                    className={cn(
                      'h-3 w-24 rounded-full',
                      RISK_COLORS[level as keyof typeof RISK_COLORS]
                    )}
                  />
                  <span className="text-sm font-medium text-gray-700 dark:text-gray-300 w-20">
                    {RISK_LABELS[level as keyof typeof RISK_LABELS]}
                  </span>
                  <div className="flex-1 h-2 bg-gray-100 dark:bg-gray-800 rounded-full overflow-hidden">
                    <div
                      className={cn(
                        'h-full rounded-full',
                        RISK_COLORS[level as keyof typeof RISK_COLORS]
                      )}
                      style={{ width: `${stats.total_analyses > 0 ? (count / stats.total_analyses) * 100 : 0}%` }}
                    />
                  </div>
                  <span className="text-sm text-gray-500 dark:text-gray-400 w-12 text-right">
                    {count}
                  </span>
                </div>
              ))}
          </div>
        </div>

        <div className="card">
          <div className="p-4 border-b border-gray-200 dark:border-gray-700">
            <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">
              Findings by Category
            </h2>
          </div>
          <div className="p-4 space-y-3">
            {stats?.findings_by_category &&
              Object.entries(stats.findings_by_category).map(([category, count]) => (
                <div key={category} className="flex items-center justify-between">
                  <span className="text-sm text-gray-700 dark:text-gray-300 capitalize">
                    {category.replace(/_/g, ' ')}
                  </span>
                  <span className="text-sm font-medium text-gray-900 dark:text-gray-100">
                    {count}
                  </span>
                </div>
              ))}
          </div>
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <div className="card">
          <div className="p-4 border-b border-gray-200 dark:border-gray-700 flex items-center justify-between">
            <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">
              Recent Repositories
            </h2>
            <a href="/repositories" className="text-sm text-primary-600 hover:text-primary-700">
              View all
            </a>
          </div>
          <div className="divide-y divide-gray-200 dark:divide-gray-700">
            {recentRepos?.map((repo) => (
              <a
                key={repo.id}
                href={`/repositories/${repo.id}`}
                className="p-4 flex items-center justify-between hover:bg-gray-50 dark:hover:bg-gray-800/50 transition-colors"
              >
                <div className="flex items-center gap-3">
                  <div className="h-10 w-10 rounded-lg bg-primary-100 dark:bg-primary-900 flex items-center justify-center">
                    <Database className="h-5 w-5 text-primary-600 dark:text-primary-400" />
                  </div>
                  <div>
                    <p className="font-medium text-gray-900 dark:text-gray-100">{repo.full_name}</p>
                    <p className="text-sm text-gray-500 dark:text-gray-400">
                      {repo.language} • {repo.stars} stars
                    </p>
                  </div>
                </div>
                <span className={cn('px-2 py-1 text-xs font-medium rounded-full', RISK_COLORS[repo.status])}>
                  {repo.status}
                </span>
              </a>
            ))}
            {!recentRepos?.length && (
              <div className="p-8 text-center text-gray-500 dark:text-gray-400">
                No repositories yet. <a href="/repositories" className="text-primary-600">Add one</a>
              </div>
            )}
          </div>
        </div>

        <div className="card">
          <div className="p-4 border-b border-gray-200 dark:border-gray-700 flex items-center justify-between">
            <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">
              Recent Analyses
            </h2>
            <a href="/analyses" className="text-sm text-primary-600 hover:text-primary-700">
              View all
            </a>
          </div>
          <div className="divide-y divide-gray-200 dark:divide-gray-700">
            {recentAnalyses?.map((analysis) => (
              <div
                key={analysis.id}
                className="p-4 hover:bg-gray-50 dark:hover:bg-gray-800/50 transition-colors cursor-pointer"
                onClick={() => window.location.href = `/analyses/${analysis.id}`}
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <div
                      className={cn(
                        'h-2.5 w-2.5 rounded-full',
                        STATUS_COLORS[analysis.status]
                      )}
                    />
                    <div>
                      <p className="font-medium text-gray-900 dark:text-gray-100">
                        Analysis {analysis.id.slice(0, 8)}
                      </p>
                      <p className="text-sm text-gray-500 dark:text-gray-400">
                        {formatDistanceToNow(new Date(analysis.started_at || analysis.completed_at || Date.now()), { addSuffix: true })}
                      </p>
                    </div>
                  </div>
                  <div className="text-right">
                    {analysis.risk_score !== null && (
                      <div className="flex items-center gap-2">
                        <span
                          className={cn(
                            'px-2 py-1 text-xs font-medium rounded-full',
                            RISK_COLORS[analysis.risk_level]
                          )}
                        >
                          {RISK_LABELS[analysis.risk_level]}
                        </span>
                        <span className="text-sm font-mono text-gray-600 dark:text-gray-400">
                          {(analysis.risk_score * 100).toFixed(1)}%
                        </span>
                      </div>
                    )}
                    {analysis.risk_score === null && (
                      <span className="px-2 py-1 text-xs text-gray-500 bg-gray-100 dark:bg-gray-800 rounded-full">
                        Pending
                      </span>
                    )}
                  </div>
                </div>
              </div>
            ))}
            {!recentAnalyses?.length && (
              <div className="p-8 text-center text-gray-500 dark:text-gray-400">
                No analyses yet
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}

function StatCard({
  title,
  value,
  icon: Icon,
  color,
}: {
  title: string
  value: number | string
  icon: React.ComponentType<{ className?: string }>
  color: 'primary' | 'success' | 'warning' | 'danger'
}) {
  const colors = {
    primary: 'bg-primary-100 text-primary-600 dark:bg-primary-900/30 dark:text-primary-400',
    success: 'bg-success-100 text-success-600 dark:bg-success-900/30 dark:text-success-400',
    warning: 'bg-warning-100 text-warning-600 dark:bg-warning-900/30 dark:text-warning-400',
    danger: 'bg-danger-100 text-danger-600 dark:bg-danger-900/30 dark:text-danger-400',
  }

  return (
    <div className="card p-6">
      <div className="flex items-center justify-between">
        <div>
          <p className="text-sm text-gray-500 dark:text-gray-400">{title}</p>
          <p className="text-3xl font-bold text-gray-900 dark:text-gray-100 mt-1">{value}</p>
        </div>
        <div className={cn('p-3 rounded-xl', colors[color])}>
          <Icon className="h-6 w-6" />
        </div>
      </div>
    </div>
  )
}