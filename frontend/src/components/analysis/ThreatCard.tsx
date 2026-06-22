import { Threat } from '../../types'
import useStore from '../../store'

const STRIDE_LABELS: Record<string, { label: string; color: string; bg: string }> = {
  spoofing:              { label: 'S — Spoofing',              color: '#7c3aed', bg: '#f5f3ff' },
  tampering:             { label: 'T — Tampering',             color: '#dc2626', bg: '#fef2f2' },
  repudiation:           { label: 'R — Repudiation',           color: '#0891b2', bg: '#ecfeff' },
  info_disclosure:       { label: 'I — Info Disclosure',       color: '#2563eb', bg: '#eff6ff' },
  denial_of_service:     { label: 'D — Denial of Service',     color: '#ea580c', bg: '#fff7ed' },
  elevation_of_privilege:{ label: 'E — Elevation of Privilege',color: '#9333ea', bg: '#faf5ff' },
}

const RISK_STYLES: Record<string, { bg: string; text: string; border: string; label: string }> = {
  critical: { bg: '#fef2f2', text: '#991b1b', border: '#fca5a5', label: 'Critical' },
  high:     { bg: '#fff7ed', text: '#9a3412', border: '#fdba74', label: 'High' },
  medium:   { bg: '#fefce8', text: '#854d0e', border: '#fde047', label: 'Medium' },
  low:      { bg: '#f0fdf4', text: '#14532d', border: '#86efac', label: 'Low' },
}

interface Props {
  threat: Threat
  mode: 'beginner' | 'advanced'
  expanded?: boolean
  onClick?: () => void
}

export default function ThreatCard({ threat, mode, expanded = false, onClick }: Props) {
  const stride = STRIDE_LABELS[threat.stride_category] || { label: threat.stride_category, color: '#6b7280', bg: '#f9fafb' }
  const risk = RISK_STYLES[threat.risk_level] || RISK_STYLES.low

  return (
    <div
      className="border rounded-xl overflow-hidden cursor-pointer hover:shadow-md transition-all"
      style={{ borderColor: expanded ? risk.border : '#e5e7eb', backgroundColor: expanded ? risk.bg : 'white' }}
      onClick={onClick}
    >
      <div className="px-4 py-3">
        <div className="flex items-start justify-between gap-3">
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 mb-1.5 flex-wrap">
              <span className="text-xs font-semibold rounded-full px-2 py-0.5" style={{ backgroundColor: stride.bg, color: stride.color }}>
                {stride.label}
              </span>
              <span className="text-xs font-bold rounded-full px-2 py-0.5 border" style={{ backgroundColor: risk.bg, color: risk.text, borderColor: risk.border }}>
                {risk.label}
              </span>
              <span className="text-xs text-gray-400">DREAD: {threat.dread_score}/10</span>
            </div>
            <h3 className="text-sm font-semibold text-gray-900 leading-snug">{threat.name}</h3>
            <p className="text-xs text-gray-500 mt-0.5">{threat.component_name}</p>
          </div>
          <span className="text-gray-300 text-sm flex-shrink-0">{expanded ? '▲' : '▼'}</span>
        </div>
      </div>

      {expanded && (
        <div className="border-t border-gray-100 px-4 py-4 space-y-4">
          {mode === 'beginner' && threat.beginner_explanation && (
            <div className="rounded-lg bg-blue-50 border border-blue-100 p-4 space-y-3">
              <p className="text-xs font-semibold text-blue-800 uppercase tracking-wide">Plain English Explanation</p>
              {[
                { q: 'What happened?', a: threat.beginner_explanation.what_happened },
                { q: 'Why should I care?', a: threat.beginner_explanation.why_care },
                { q: 'How could an attacker abuse this?', a: threat.beginner_explanation.how_abused },
                { q: 'How do I fix it?', a: threat.beginner_explanation.how_fix },
              ].map(({ q, a }) => (
                <div key={q}>
                  <p className="text-xs font-semibold text-blue-700">{q}</p>
                  <p className="text-sm text-blue-900 mt-0.5">{a}</p>
                </div>
              ))}
            </div>
          )}

          <Section title="Description" content={threat.description} />
          <Section title="Business Impact" content={threat.business_impact} />
          <Section title="Technical Impact" content={threat.technical_impact} />
          <Section title="Mitigation" content={threat.mitigation} highlight />
          <Section title="Abuse Case" content={threat.abuse_case} />
          <Section title="Security Requirement" content={threat.security_requirement} />

          {threat.attack_path?.length > 0 && (
            <div>
              <p className="text-xs font-semibold text-gray-500 uppercase tracking-wide mb-2">Attack Path</p>
              <ol className="space-y-1.5">
                {threat.attack_path.map((step, i) => (
                  <li key={i} className="flex gap-2.5 text-sm text-gray-700">
                    <span className="flex-shrink-0 w-5 h-5 rounded-full bg-red-100 text-red-700 text-xs flex items-center justify-center font-semibold">{i + 1}</span>
                    <span>{step}</span>
                  </li>
                ))}
              </ol>
            </div>
          )}

          {mode === 'advanced' && (
            <div className="flex gap-2 flex-wrap">
              {threat.cwe_id && <Badge label="CWE" value={threat.cwe_id} />}
              {threat.owasp_category && <Badge label="OWASP" value={threat.owasp_category} />}
              <Badge label="Likelihood" value={threat.likelihood} />
            </div>
          )}
        </div>
      )}
    </div>
  )
}

function Section({ title, content, highlight = false }: { title: string; content?: string; highlight?: boolean }) {
  if (!content) return null
  return (
    <div>
      <p className="text-xs font-semibold text-gray-500 uppercase tracking-wide mb-1">{title}</p>
      <p className={`text-sm leading-relaxed ${highlight ? 'text-green-800 bg-green-50 rounded-lg p-2.5' : 'text-gray-700'}`}>{content}</p>
    </div>
  )
}

function Badge({ label, value }: { label: string; value: string }) {
  return (
    <span className="text-xs rounded-md px-2 py-1 bg-gray-100 text-gray-700">
      <span className="font-semibold">{label}:</span> {value}
    </span>
  )
}
