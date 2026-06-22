import { create } from 'zustand'
import { ThreatModel, Threat } from '../types'
import api from '../utils/api'

interface AppStore {
  threatModels: ThreatModel[]
  currentModel: ThreatModel | null
  loading: boolean
  analyzing: boolean
  error: string | null
  mode: 'beginner' | 'advanced'
  selectedThreat: Threat | null
  fetchModels: () => Promise<void>
  fetchModel: (id: string) => Promise<void>
  createModel: (data: { name: string; description?: string; nodes?: unknown[]; edges?: unknown[] }) => Promise<ThreatModel>
  updateDiagram: (modelId: string, diagram: { nodes: unknown[]; edges: unknown[] }) => Promise<void>
  deleteModel: (id: string) => Promise<void>
  setMode: (mode: 'beginner' | 'advanced') => void
  setSelectedThreat: (threat: Threat | null) => void
  pollAnalysis: (modelId: string) => Promise<void>
}

const useStore = create<AppStore>((set, get) => ({
  threatModels: [],
  currentModel: null,
  loading: false,
  analyzing: false,
  error: null,
  mode: 'beginner',
  selectedThreat: null,

  fetchModels: async () => {
    set({ loading: true })
    try {
      const { data } = await api.get('/threat-models')
      set({ threatModels: data, loading: false })
    } catch {
      set({ error: 'Failed to load threat models', loading: false })
    }
  },

  fetchModel: async (id: string) => {
    set({ loading: true })
    try {
      const { data } = await api.get(`/threat-models/${id}`)
      set({ currentModel: data, loading: false })
    } catch {
      set({ error: 'Failed to load model', loading: false })
    }
  },

  createModel: async (payload) => {
    set({ loading: true })
    const { data } = await api.post('/threat-models', {
      ...payload,
      mode: get().mode,
      nodes: payload.nodes || [],
      edges: payload.edges || []
    })
    await get().fetchModels()
    set({ loading: false })
    return data
  },

  updateDiagram: async (modelId, diagram) => {
    set({ analyzing: true })
    try {
      await api.put(`/threat-models/${modelId}/diagram`, diagram)
      await get().pollAnalysis(modelId)
    } catch {
      set({ analyzing: false })
    }
  },

  deleteModel: async (id) => {
    await api.delete(`/threat-models/${id}`)
    await get().fetchModels()
  },

  setMode: (mode) => set({ mode }),
  setSelectedThreat: (threat) => set({ selectedThreat: threat }),

  pollAnalysis: async (modelId: string) => {
    const poll = async () => {
      const { data } = await api.get(`/threat-models/${modelId}`)
      if (data.status === 'analyzing') {
        setTimeout(poll, 2000)
      } else {
        set({ currentModel: data, analyzing: false })
      }
    }
    await poll()
  }
}))

export default useStore
