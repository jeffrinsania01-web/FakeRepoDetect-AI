import { useState } from 'react'
import { Shield, Key, Database, Cpu, Bell, User, Save } from 'lucide-react'
import { api } from '@/services/api'
import { cn } from '@/utils/cn'

const sections = [
  {
    title: 'General',
    icon: Shield,
    fields: [
      { key: 'analysis_timeout', label: 'Analysis Timeout (seconds)', type: 'number', default: 300 },
      { key: 'max_concurrent_analyses', label: 'Max Concurrent Analyses', type: 'number', default: 5 },
      { key: 'max_repo_size_mb', label: 'Max Repository Size (MB)', type: 'number', default: 500 },
    ],
  },
  {
    title: 'Analyzers',
    icon: Cpu,
    fields: [
      { key: 'enable_bandit', label: 'Enable Bandit (Python Security)', type: 'boolean', default: true },
      { key: 'enable_semgrep', label: 'Enable Semgrep', type: 'boolean', default: true },
      { key: 'enable_radon', label: 'Enable Radon (Complexity)', type: 'boolean', default: true },
      { key: 'enable_detect_secrets', label: 'Enable detect-secrets', type: 'boolean', default: true },
      { key: 'enable_trufflehog', label: 'Enable TruffleHog', type: 'boolean', default: true },
      { key: 'enable_obfuscation_detection', label: 'Enable Obfuscation Detection', type: 'boolean', default: true },
      { key: 'enable_network_detection', label: 'Enable Network Detection', type: 'boolean', default: true },
      { key: 'enable_dependency_analysis', label: 'Enable Dependency Analysis', type: 'boolean', default: true },
      { key: 'enable_suspicious_patterns', label: 'Enable Suspicious Patterns', type: 'boolean', default: true },
      { key: 'enable_llm_analysis', label: 'Enable LLM Analysis', type: 'boolean', default: true },
      { key: 'enable_explainability', label: 'Enable Explainability', type: 'boolean', default: true },
    ],
  },
  {
    title: 'LLM Settings',
    icon: Brain,
    fields: [
      { key: 'llm_provider', label: 'LLM Provider', type: 'select', options: ['openai', 'anthropic', 'ollama'], default: 'openai' },
      { key: 'openai_model', label: 'OpenAI Model', type: 'text', default: 'gpt-4-turbo-preview' },
      { key: 'anthropic_model', label: 'Anthropic Model', type: 'text', default: 'claude-3-opus-20240229' },
      { key: 'ollama_model', label: 'Ollama Model', type: 'text', default: 'codellama:13b' },
      { key: 'llm_temperature', label: 'Temperature', type: 'number', step: 0.1, min: 0, max: 1, default: 0.1 },
      { key: 'llm_max_tokens', label: 'Max Tokens', type: 'number', default: 4096 },
    ],
  },
  {
    title: 'Risk Scoring',
    icon: Shield,
    fields: [
      { key: 'weight_secrets', label: 'Secrets Weight', type: 'number', step: 0.05, min: 0, max: 1, default: 0.20 },
      { key: 'weight_obfuscation', label: 'Obfuscation Weight', type: 'number', step: 0.05, min: 0, max: 1, default: 0.15 },
      { key: 'weight_network', label: 'Network Behavior Weight', type: 'number', step: 0.05, min: 0, max: 1, default: 0.20 },
      { key: 'weight_dependencies', label: 'Dependencies Weight', type: 'number', step: 0.05, min: 0, max: 1, default: 0.15 },
      { key: 'weight_patterns', label: 'Suspicious Patterns Weight', type: 'number', step: 0.05, min: 0, max: 1, default: 0.15 },
      { key: 'weight_static', label: 'Static Analysis Weight', type: 'number', step: 0.05, min: 0, max: 1, default: 0.10 },
      { key: 'weight_llm', label: 'LLM Analysis Weight', type: 'number', step: 0.05, min: 0, max: 1, default: 0.05 },
    ],
  },
  {
    title: 'API Keys',
    icon: Key,
    fields: [
      { key: 'github_token', label: 'GitHub Token', type: 'password', placeholder: 'ghp_...' },
      { key: 'openai_api_key', label: 'OpenAI API Key', type: 'password', placeholder: 'sk-...' },
      { key: 'anthropic_api_key', label: 'Anthropic API Key', type: 'password', placeholder: 'sk-ant-...' },
    ],
  },
]

export function Settings() {
  const [settings, setSettings] = useState<Record<string, any>>({})
  const [saving, setSaving] = useState(false)
  const [activeSection, setActiveSection] = useState(0)

  const handleChange = (key: string, value: any) => {
    setSettings(prev => ({ ...prev, [key]: value }))
  }

  const handleSave = async () => {
    setSaving(true)
    try {
      await api.post('/settings', settings)
      alert('Settings saved successfully!')
    } catch (error) {
      alert('Failed to save settings')
    } finally {
      setSaving(false)
    }
  }

  const handleReset = () => {
    const defaults: Record<string, any> = {}
    sections.forEach(section => {
      section.fields.forEach(field => {
        defaults[field.key] = field.default
      })
    })
    setSettings(defaults)
  }

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="text-2xl font-bold text-gray-900 dark:text-gray-100">Settings</h1>
        <p className="text-gray-500 dark:text-gray-400 mt-1">
          Configure analysis parameters, API keys, and system preferences
        </p>
      </div>

      <div className="card">
        <div className="flex flex-col lg:flex-row">
          <nav className="lg:w-48 border-r border-gray-200 dark:border-gray-700 p-4">
            <ul className="space-y-1">
              {sections.map((section, index) => (
                <li key={section.title}>
                  <button
                    onClick={() => setActiveSection(index)}
                    className={cn(
                      'w-full flex items-center gap-2 px-3 py-2 rounded-lg text-sm font-medium transition-colors',
                      activeSection === index
                        ? 'bg-primary-50 text-primary-700 dark:bg-primary-900/30 dark:text-primary-300'
                        : 'text-gray-700 hover:bg-gray-100 dark:text-gray-300 dark:hover:bg-gray-800'
                    )}
                  >
                    <section.icon className="h-4 w-4" />
                    {section.title}
                  </button>
                </li>
              ))}
            </ul>
          </nav>

          <div className="flex-1 p-6 overflow-y-auto">
            <section className="space-y-6">
              <h2 className="text-lg font-semibold text-gray-900 dark:text-gray-100">
                {sections[activeSection].title}
              </h2>
              <div className="space-y-4">
                {sections[activeSection].fields.map((field) => (
                  <SettingField
                    key={field.key}
                    field={field}
                    value={settings[field.key] ?? field.default}
                    onChange={(value) => handleChange(field.key, value)}
                  />
                ))}
              </div>
            </section>

            <div className="mt-8 pt-6 border-t border-gray-200 dark:border-gray-700 flex items-center justify-end gap-4">
              <button onClick={handleReset} className="btn-secondary">
                Reset to Defaults
              </button>
              <button onClick={handleSave} disabled={saving} className="btn-primary">
                <Save className="h-4 w-4 mr-2" />
                {saving ? 'Saving...' : 'Save Changes'}
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}

function SettingField({ field, value, onChange }: { field: any; value: any; onChange: (value: any) => void }) {
  const id = `setting-${field.key}`

  if (field.type === 'boolean') {
    return (
      <label className="flex items-center justify-between cursor-pointer">
        <span className="text-sm text-gray-700 dark:text-gray-300">{field.label}</span>
        <input
          type="checkbox"
          id={id}
          checked={value}
          onChange={(e) => onChange(e.target.checked)}
          className="h-4 w-4 rounded border-gray-300 text-primary-600 focus:ring-primary-500"
        />
      </label>
    )
  }

  if (field.type === 'select') {
    return (
      <div>
        <label htmlFor={id} className="label">{field.label}</label>
        <select
          id={id}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          className="input"
        >
          {field.options.map((opt: string) => (
            <option key={opt} value={opt}>{opt}</option>
          ))}
        </select>
      </div>
    )
  }

  return (
    <div>
      <label htmlFor={id} className="label">{field.label}</label>
      <input
        type={field.type}
        id={id}
        value={value}
        onChange={(e) => onChange(field.type === 'number' ? Number(e.target.value) : e.target.value)}
        placeholder={field.placeholder}
        min={field.min}
        max={field.max}
        step={field.step}
        className="input"
      />
    </div>
  )
}