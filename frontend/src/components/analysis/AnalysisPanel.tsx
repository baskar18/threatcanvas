import { useState } from 'react'
import { Threat } from '../../types'
import ThreatCard from './ThreatCard'
import useStore from '../../store'

const STRIDE_FILTERS = [
  { value: 'all', label: 'All' },
  { value: 'spoofing', label: 'S' },
  { value: 'tampering', label: 'T' },
  { value: 'repudiation', label: 'R' },
  { value: 'info_disclosure', label: 'I' },
  { value: 'denial_of_service', label: 'D' },
  { value: 'elevation_of_privilege', label: 'E' },
]

const RISK_COLORS: Record<string, string> = {
  critical: '#dc2626', high: '#ea580c', medium: '#ca8a04', low: '#16a34a'
}

interface Props {
  threats: Threat[]
  riskSummary: Record<string, number>
  strideSummary: Record<string, number>
  analyzing: boolean
}

export default function AnalysisPanel({ threats, riskSummary, strideSummary, analyzing }: Props) {
  const { mode } = useStore()
  const [filter, setFilter] = useState<string>('all')
  const [riskFilter, setRiskFilter] = useState<string>('all')
  const [expandedId, setExpandedId] = useState<string | null>(null)

  const filtered = threats.filter(t => {
    if (filter !== 'all' && t.stride_category !== filter) return false
    if (riskFilter !== 'all' && t.risk_level !== riskFilter) return false
    return true
  }).sort((a, b) => {
    const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }
    return (order[a.risk_level] ?? 5) - (order[b.risk_level] ?? 5)
  })

  if (analyzing) {
    return (
      <div className="flex flex-col items-center justify-center h-64 gap-4">
        <div className="w-10 h-10 border-4 border-indigo-200 border-t-indigo-600 rounded-full animate-spin" />
        <div className="text-center">
          <p className="font-semibold text-gray-800">Running STRIDE Analysis</p>
          <p className="text-sm text-gray-500 mt-1">Analyzing each component for threats…</p>
        </div>
      </div>
    )
  }

  if (threats.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center h-64 text-center px-6">
        <p className="text-4xl mb-3">🎯</p>
        <p className="font-semibold text-gray-700">No threats yet</p>
        <p className="text-sm text-gray-400 mt-1">Add components to the diagram and click "Analyze" to generate STRIDE threats.</p>
      </div>
    )
  }

  return (
    <div className="flex flex-col h-full">
      <div className="p-4 border-b border-gray-200 space-y-3">
        <div className="grid grid-cols-4 gap-2">
          {['critical', 'high', 'medium', 'low'].map(level => (
            <button
              key={level}
              onClick={() => setRiskFilter(riskFilter === level ? 'all' : level)}
              className="rounded-lg p-2 text-center border transition-all"
              style={{
                backgroundColor: riskFilter === level ? RISK_COLORS[level] + '20' : 'white',
                borderColor: riskFilter === level ? RISK_COLORS[level] : '#e5e7eb',
              }}
            >
              <p className="text-lg font-bold" style={{ color: RISK_COLORS[level] }}>
                {riskSummary[level] || 0}
              </p>
              <p className="text-xs text-gray-500 capitalize">{level}</p>
            </button>
          ))}
        </div>
        <div className="flex gap-1">
          {STRIDE_FILTERS.map(f => (
            <button
              key={f.value}
              onClick={() => setFilter(f.value)}
              className={`flex-1 py-1 text-xs font-semibold rounded-md transition-colors ${
                filter === f.value ? 'bg-indigo-600 text-white' : 'bg-gray-100 text-gray-600 hover:bg-gray-200'
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>
        <p className="text-xs text-gray-400">{filtered.length} of {threats.length} threats shown</p>
      </div>
      <div className="flex-1 overflow-y-auto p-3 space-y-2">
        {filtered.map(threat => (
          <ThreatCard
            key={threat.id}
            threat={threat}
            mode={mode}
            expanded={expandedId === threat.id}
            onClick={() => setExpandedId(expandedId === threat.id ? null : threat.id)}
          />
        ))}
      </div>
    </div>
  )
}
