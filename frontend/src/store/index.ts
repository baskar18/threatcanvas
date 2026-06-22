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
  useAi: boolean
  aiAvailable: boolean
  aiProvider: string
  selectedThreat: Threat | null
  fetchConfig: () => Promise<void>
  fetchModels: () => Promise<void>
  fetchModel: (id: string) => Promise<void>
  createModel: (data: { name: string; description?: string; nodes?: unknown[]; edges?: unknown[] }) => Promise<ThreatModel>
  updateDiagram: (modelId: string, diagram: { nodes: unknown[]; edges: unknown[] }) => Promise<void>
  deleteModel: (id: string) => Promise<void>
  setMode: (mode: 'beginner' | 'advanced') => void
  setUseAi: (useAi: boolean) => void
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
  useAi: false,
  aiAvailable: false,
  aiProvider: 'openai',
  selectedThreat: null,

  fetchConfig: async () => {
    try {
      const { data } = await api.get('/config')
      // Default to rules engine; only enable AI by default when it is available.
      set({ aiAvailable: !!data.ai_available, aiProvider: data.ai_provider, useAi: !!data.ai_available })
    } catch {
      set({ aiAvailable: false, useAi: false })
    }
  },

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
      use_ai: get().useAi && get().aiAvailable,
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
      await api.put(`/threat-models/${modelId}/diagram`, {
        ...diagram,
        use_ai: get().useAi && get().aiAvailable
      })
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
  setUseAi: (useAi) => set({ useAi }),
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
