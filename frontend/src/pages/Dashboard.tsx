import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import useStore from '../store'

const RISK_COLORS: Record<string, string> = {
  critical: '#dc2626', high: '#ea580c', medium: '#ca8a04', low: '#16a34a'
}

export default function Dashboard() {
  const { threatModels, fetchModels, createModel, deleteModel, loading } = useStore()
  const navigate = useNavigate()
  const [showNew, setShowNew] = useState(false)
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')

  useEffect(() => { fetchModels() }, [])

  const handleCreate = async () => {
    if (!name.trim()) return
    const model = await createModel({ name: name.trim(), description })
    navigate(`/editor/${model.id}`)
  }

  return (
    <div className="min-h-screen bg-gray-50">
      <header className="bg-white border-b border-gray-200 px-6 py-4 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <span className="text-2xl">🛡️</span>
          <div>
            <h1 className="text-xl font-bold text-gray-900">ThreatCanvas</h1>
            <p className="text-xs text-gray-400">Threat modeling made simple</p>
          </div>
        </div>
        <button
          onClick={() => setShowNew(true)}
          className="px-4 py-2 bg-indigo-600 text-white text-sm font-semibold rounded-lg hover:bg-indigo-700 transition-colors"
        >
          + New Threat Model
        </button>
      </header>

      <main className="max-w-5xl mx-auto px-6 py-8">
        {showNew && (
          <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
            <div className="bg-white rounded-2xl p-6 w-full max-w-md shadow-2xl">
              <h2 className="text-lg font-bold mb-4">New Threat Model</h2>
              <input
                className="w-full border border-gray-200 rounded-lg px-3 py-2.5 text-sm mb-3 focus:outline-none focus:ring-2 focus:ring-indigo-500"
                placeholder="Project name (e.g. Payment API)"
                value={name} onChange={e => setName(e.target.value)}
                onKeyDown={e => e.key === 'Enter' && handleCreate()}
                autoFocus
              />
              <textarea
                className="w-full border border-gray-200 rounded-lg px-3 py-2.5 text-sm mb-4 resize-none focus:outline-none focus:ring-2 focus:ring-indigo-500"
                placeholder="Description (optional)"
                rows={2} value={description} onChange={e => setDescription(e.target.value)}
              />
              <div className="flex gap-2">
                <button onClick={() => { setShowNew(false); setName(''); setDescription('') }}
                  className="flex-1 py-2.5 text-sm text-gray-600 border border-gray-200 rounded-lg hover:bg-gray-50">
                  Cancel
                </button>
                <button onClick={handleCreate} disabled={!name.trim()}
                  className="flex-1 py-2.5 text-sm font-semibold text-white bg-indigo-600 rounded-lg hover:bg-indigo-700 disabled:opacity-50">
                  Create & Open
                </button>
              </div>
            </div>
          </div>
        )}

        {loading && threatModels.length === 0 ? (
          <div className="flex justify-center py-20">
            <div className="w-8 h-8 border-4 border-indigo-200 border-t-indigo-600 rounded-full animate-spin" />
          </div>
        ) : threatModels.length === 0 ? (
          <div className="text-center py-20">
            <p className="text-6xl mb-4">🛡️</p>
            <h2 className="text-2xl font-bold text-gray-800 mb-2">Start threat modeling</h2>
            <p className="text-gray-500 mb-6">Draw your architecture. Get STRIDE threats automatically.</p>
            <button onClick={() => setShowNew(true)} className="px-6 py-3 bg-indigo-600 text-white font-semibold rounded-xl hover:bg-indigo-700">
              Create your first threat model
            </button>
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {threatModels.map(model => (
              <div key={model.id}
                className="bg-white rounded-xl border border-gray-200 p-5 hover:shadow-md transition-all cursor-pointer group"
                onClick={() => navigate(`/editor/${model.id}`)}
              >
                <div className="flex items-start justify-between mb-3">
                  <div className="flex-1 min-w-0">
                    <h3 className="font-semibold text-gray-900 truncate">{model.name}</h3>
                    {model.description && <p className="text-xs text-gray-400 truncate mt-0.5">{model.description}</p>}
                  </div>
                  <StatusBadge status={model.status} />
                </div>
                <div className="flex gap-1 mb-3">
                  {['critical', 'high', 'medium', 'low'].map(level => {
                    const count = (model as any).risk_summary?.[level] || 0
                    return count > 0 ? (
                      <span key={level} className="text-xs font-semibold rounded-full px-2 py-0.5" style={{ backgroundColor: RISK_COLORS[level] + '20', color: RISK_COLORS[level] }}>
                        {count} {level}
                      </span>
                    ) : null
                  })}
                </div>
                <div className="flex items-center justify-between text-xs text-gray-400">
                  <span>{model.threat_count || 0} threats found</span>
                  <button
                    onClick={e => { e.stopPropagation(); if (confirm('Delete this threat model?')) deleteModel(model.id) }}
                    className="text-gray-300 hover:text-red-500 opacity-0 group-hover:opacity-100 transition-all"
                  >
                    Delete
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </main>
    </div>
  )
}

function StatusBadge({ status }: { status: string }) {
  const styles: Record<string, string> = {
    draft: 'bg-gray-100 text-gray-500',
    analyzing: 'bg-amber-100 text-amber-700',
    complete: 'bg-green-100 text-green-700',
    error: 'bg-red-100 text-red-600',
  }
  return <span className={`text-xs font-medium px-2 py-0.5 rounded-full ${styles[status] || styles.draft}`}>{status}</span>
}
