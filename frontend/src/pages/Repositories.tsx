import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import {
  Search,
  Plus,
  ExternalLink,
  RefreshCw,
  Filter,
  ChevronLeft,
  ChevronRight,
} from 'lucide-react'
import { formatDistanceToNow } from 'date-fns'
import { api } from '@/services/api'
import { Repository, RepositoryListResponse, RepositoryStatus } from '@/types'
import { cn } from '@/utils/cn'

const STATUS_COLORS: Record<RepositoryStatus, string> = {
  pending: 'bg-warning-100 text-warning-800 dark:bg-warning-900/30 dark:text-warning-400',
  cloning: 'bg-primary-100 text-primary-800 dark:bg-primary-900/30 dark:text-primary-400',
  cloned: 'bg-success-100 text-success-800 dark:bg-success-900/30 dark:text-success-400',
  failed: 'bg-danger-100 text-danger-800 dark:bg-danger-900/30 dark:text-danger-400',
  deleted: 'bg-gray-100 text-gray-800 dark:bg-gray-700 dark:text-gray-300',
}

export function Repositories() {
  const [page, setPage] = useState(1)
  const [search, setSearch] = useState('')
  const [statusFilter, setStatusFilter] = useState<RepositoryStatus | ''>('')
  const queryClient = useQueryClient()

  const { data, isLoading } = useQuery({
    queryKey: ['repositories', { page, search, status: statusFilter }],
    queryFn: async () => {
      const response = await api.get<RepositoryListResponse>('/repositories', {
        params: { page, page_size: 20, search: search || undefined, status: statusFilter || undefined },
      })
      return response.data
    },
  })

  const analyzeMutation = useMutation({
    mutationFn: async (repoId: string) => {
      const response = await api.post<{ analysis_id: string; status: string; message: string }>(
        `/repositories/${repoId}/analyze`,
        {}
      )
      return response.data
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['repositories'] })
    },
  })

  const handleAnalyze = async (repoId: string) => {
    try {
      await analyzeMutation.mutateAsync(repoId)
      alert('Analysis started successfully!')
    } catch (error) {
      alert('Failed to start analysis')
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-gray-900 dark:text-gray-100">Repositories</h1>
          <p className="text-gray-500 dark:text-gray-400 mt-1">
            Manage and analyze GitHub repositories
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => queryClient.invalidateQueries({ queryKey: ['repositories'] })}
            disabled={isLoading}
            className="btn-secondary"
          >
            <RefreshCw className={cn('h-4 w-4 mr-2', isLoading && 'animate-spin')} />
            Refresh
          </button>
          <a href="/repositories/new" className="btn-primary">
            <Plus className="h-4 w-4 mr-2" />
            Add Repository
          </a>
        </div>
      </div>

      <div className="card">
        <div className="p-4 border-b border-gray-200 dark:border-gray-700">
          <div className="flex flex-col sm:flex-row gap-4">
            <div className="relative flex-1">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-gray-400" />
              <input
                type="text"
                placeholder="Search repositories..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && setPage(1)}
                className="input pl-10"
              />
            </div>
            <select
              value={statusFilter}
              onChange={(e) => { setStatusFilter(e.target.value as RepositoryStatus); setPage(1); }}
              className="input w-auto"
            >
              <option value="">All Statuses</option>
              <option value="pending">Pending</option>
              <option value="cloning">Cloning</option>
              <option value="cloned">Cloned</option>
              <option value="failed">Failed</option>
            </select>
          </div>
        </div>

        {isLoading ? (
          <div className="p-8 text-center">
            <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-primary-600 mx-auto" />
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full">
                <thead>
                  <tr className="border-b border-gray-200 dark:border-gray-700">
                    <th className="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">Repository</th>
                    <th className="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">Language</th>
                    <th className="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">Stars</th>
                    <th className="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">Status</th>
                    <th className="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">Last Updated</th>
                    <th className="px-4 py-3 text-right text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
                  {data?.items.map((repo) => (
                    <tr key={repo.id} className="hover:bg-gray-50 dark:hover:bg-gray-800/50">
                      <td className="px-4 py-4">
                        <div className="flex items-center gap-3">
                          <a
                            href={repo.html_url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="flex items-center gap-2"
                          >
                            <div className="h-10 w-10 rounded-lg bg-primary-100 dark:bg-primary-900 flex items-center justify-center">
                              <ExternalLink className="h-5 w-5 text-primary-600 dark:text-primary-400" />
                            </div>
                            <div>
                              <p className="font-medium text-gray-900 dark:text-gray-100">{repo.full_name}</p>
                              <p className="text-sm text-gray-500 dark:text-gray-400 truncate max-w-xs">{repo.description || 'No description'}</p>
                            </div>
                          </a>
                        </div>
                      </td>
                      <td className="px-4 py-4">
                        <span className="px-2 py-1 text-xs bg-gray-100 dark:bg-gray-800 text-gray-700 dark:text-gray-300 rounded">
                          {repo.language || 'Unknown'}
                        </span>
                      </td>
                      <td className="px-4 py-4 text-sm text-gray-700 dark:text-gray-300">{repo.stars.toLocaleString()}</td>
                      <td className="px-4 py-4">
                        <span className={cn('px-2 py-1 text-xs font-medium rounded-full', STATUS_COLORS[repo.status])}>
                          {repo.status}
                        </span>
                      </td>
                      <td className="px-4 py-4 text-sm text-gray-500 dark:text-gray-400">
                        {formatDistanceToNow(new Date(repo.updated_at), { addSuffix: true })}
                      </td>
                      <td className="px-4 py-4 text-right">
                        <div className="flex items-center justify-end gap-2">
                          <a
                            href={`/repositories/${repo.id}`}
                            className="btn-secondary text-sm"
                          >
                            View
                          </a>
                          <button
                            onClick={() => handleAnalyze(repo.id)}
                            disabled={analyzeMutation.isPending || repo.status === 'cloning'}
                            className="btn-primary text-sm"
                          >
                            Analyze
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {data && data.total_pages > 1 && (
              <div className="p-4 border-t border-gray-200 dark:border-gray-700 flex items-center justify-between">
                <p className="text-sm text-gray-500 dark:text-gray-400">
                  Showing page {data.page} of {data.total_pages} ({data.total} total)
                </p>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => setPage(p => Math.max(1, p - 1))}
                    disabled={page === 1}
                    className="btn-secondary p-2"
                  >
                    <ChevronLeft className="h-4 w-4" />
                  </button>
                  <button
                    onClick={() => setPage(p => Math.min(data.total_pages, p + 1))}
                    disabled={page === data.total_pages}
                    className="btn-secondary p-2"
                  >
                    <ChevronRight className="h-4 w-4" />
                  </button>
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  )
}