export type RiskLevel = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type STRIDECategory = 'spoofing' | 'tampering' | 'repudiation' | 'info_disclosure' | 'denial_of_service' | 'elevation_of_privilege'
export type ComponentType = 'user' | 'browser' | 'mobile_app' | 'api' | 'database' | 'auth_service' | 'cloud_storage' | 'queue' | 'internal_service' | 'third_party'

export interface BeginnerExplanation {
  what_happened: string
  why_care: string
  how_abused: string
  how_fix: string
}

export interface Threat {
  id: string
  component_id: string
  component_name: string
  component_type: string
  stride_category: STRIDECategory
  name: string
  description: string
  risk_level: RiskLevel
  dread_score: number
  likelihood: string
  business_impact: string
  technical_impact: string
  mitigation: string
  abuse_case: string
  security_requirement: string
  cwe_id?: string
  owasp_category?: string
  attack_path: string[]
  beginner_explanation: BeginnerExplanation
  is_accepted: boolean
  is_resolved: boolean
  created_at: string
}

export interface ThreatModel {
  id: string
  name: string
  description?: string
  status: 'draft' | 'analyzing' | 'complete' | 'error'
  mode: 'beginner' | 'advanced'
  use_ai?: boolean
  diagram_json?: { nodes: DiagramNode[]; edges: DiagramEdge[] }
  threats: Threat[]
  risk_summary: Record<string, number>
  stride_summary: Record<string, number>
  threat_count: number
  created_at: string
  updated_at?: string
}

export interface DiagramNode {
  id: string
  type: string
  label: string
  position?: { x: number; y: number }
  data?: Record<string, unknown>
}

export interface DiagramEdge {
  id: string
  source: string
  target: string
  source_label?: string
  target_label?: string
}

export interface ComponentDefinition {
  type: ComponentType
  label: string
  icon: string
  color: string
  bgColor: string
  description: string
  strideCategories: STRIDECategory[]
}
