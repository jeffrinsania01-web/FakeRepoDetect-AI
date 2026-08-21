import { useQuery } from '@tanstack/react-query'
import { FileText, Download, Eye, AlertTriangle, CheckCircle, Clock } from 'lucide-react'
import { formatDistanceToNow, format } from 'date-fns'
import { api } from '@/services/api'
import { Report } from '@/types'
import { cn } from '@/utils/cn'

const RISK_COLORS = {
  critical: 'bg-danger-100 text-danger-800 dark:bg-danger-900/30 dark:text-danger-400',
  high: 'bg-danger-100 text-danger-800 dark:bg-danger-900/30 dark:text-danger-400',
  medium: 'bg-warning-100 text-warning-800 dark:bg-warning-900/30 dark:text-warning-400',
  low: 'bg-primary-100 text-primary-800 dark:bg-primary-900/30 dark:text-primary-400',
  unknown: 'bg-gray-100 text-gray-800 dark:bg-gray-700 dark:text-gray-300',
}

export function Reports() {
  const { data, isLoading } = useQuery({
    queryKey: ['reports'],
    queryFn: async () => {
      const response = await api.get<{ items: Report[] }>('/reports', {
        params: { page: 1, page_size: 50 },
      })
      return response.data.items
    },
  })

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900 dark:text-gray-100">Reports</h1>
        <p className="text-gray-500 dark:text-gray-400 mt-1">
          Generated analysis reports and executive summaries
        </p>
      </div>

      <div className="card">
        {isLoading ? (
          <div className="p-8 text-center"><div className="animate-spin rounded-full h-8 w-8 border-b-2 border-primary-600 mx-auto" /></div>
        ) : data?.length ? (
          <div className="divide-y divide-gray-200 dark:divide-gray-700">
            {data.map((report) => (
              <div key={report.id} className="p-4 hover:bg-gray-50 dark:hover:bg-gray-800/50 flex items-center justify-between">
                <div className="flex items-center gap-4">
                  <div className="h-12 w-12 rounded-lg bg-primary-100 dark:bg-primary-900 flex items-center justify-center">
                    <FileText className="h-6 w-6 text-primary-600 dark:text-primary-400" />
                  </div>
                  <div>
                    <p className="font-medium text-gray-900 dark:text-gray-100">
                      Report for Analysis {report.analysis_id.slice(0, 8)}
                    </p>
                    <p className="text-sm text-gray-500 dark:text-gray-400">
                      Generated {formatDistanceToNow(new Date(report.generated_at), { addSuffix: true })}
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-3">
                  <button className="btn-secondary text-sm">
                    <Eye className="h-4 w-4 mr-2" />
                    View
                  </button>
                  <button className="btn-secondary text-sm">
                    <Download className="h-4 w-4 mr-2" />
                    Download
                  </button>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="p-12 text-center">
            <FileText className="h-12 w-12 text-gray-300 dark:text-gray-600 mx-auto mb-4" />
            <h3 className="text-lg font-medium text-gray-900 dark:text-gray-100 mb-2">No reports yet</h3>
            <p className="text-gray-500 dark:text-gray-400 mb-6">
              Reports are generated automatically after analysis completes.
            </p>
            <a href="/repositories" className="btn-primary">
              Analyze a Repository
            </a>
          </div>
        )}
      </div>
    </div>
  )
}