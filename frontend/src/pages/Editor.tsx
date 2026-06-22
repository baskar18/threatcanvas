import { useCallback, useEffect, useRef, useState } from 'react'
import { useParams } from 'react-router-dom'
import { ReactFlow, Background, Controls, MiniMap, addEdge, useNodesState, useEdgesState, Connection, type Node, type Edge } from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import useStore from '../store'
import ComponentPalette from '../components/diagram/ComponentPalette'
import DiagramNodeComponent from '../components/diagram/DiagramNode'
import AnalysisPanel from '../components/analysis/AnalysisPanel'
import { v4 as uuidv4 } from 'uuid'

const nodeTypes = { diagramNode: DiagramNodeComponent }

export default function Editor() {
  const { id } = useParams()
  const { currentModel, fetchModel, updateDiagram, analyzing, mode, setMode,
    useAi, setUseAi, aiAvailable, aiProvider, fetchConfig } = useStore()
  const [nodes, setNodes, onNodesChange] = useNodesState<Node>([])
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([])
  const [dragType, setDragType] = useState<{ type: string; label: string } | null>(null)
  const [hasChanges, setHasChanges] = useState(false)
  const reactFlowWrapper = useRef<HTMLDivElement>(null)

  useEffect(() => {
    fetchConfig()
  }, [])

  useEffect(() => {
    if (id) fetchModel(id)
  }, [id])

  useEffect(() => {
    if (currentModel?.diagram_json) {
      const savedNodes = (currentModel.diagram_json.nodes || []).map((n: any) => ({
        id: n.id,
        type: 'diagramNode',
        position: n.position || { x: Math.random() * 400 + 100, y: Math.random() * 300 + 100 },
        data: { label: n.label, componentType: n.type, threatCount: 0, ...n.data }
      }))
      const savedEdges = (currentModel.diagram_json.edges || []).map((e: any) => ({
        id: e.id, source: e.source, target: e.target,
        animated: true, style: { stroke: '#6366f1', strokeWidth: 2 }
      }))
      setNodes(savedNodes)
      setEdges(savedEdges)

      if (currentModel.threats) {
        const countMap: Record<string, number> = {}
        currentModel.threats.forEach(t => {
          countMap[t.component_id] = (countMap[t.component_id] || 0) + 1
        })
        setNodes(prev => prev.map(n => ({ ...n, data: { ...n.data, threatCount: countMap[n.id] || 0 } })))
      }
    }
  }, [currentModel?.id, currentModel?.status])

  const onConnect = useCallback((connection: Connection) => {
    setEdges(eds => addEdge({ ...connection, animated: true, style: { stroke: '#6366f1', strokeWidth: 2 } }, eds))
    setHasChanges(true)
  }, [])

  const onDrop = useCallback((event: React.DragEvent) => {
    event.preventDefault()
    if (!dragType || !reactFlowWrapper.current) return
    const bounds = reactFlowWrapper.current.getBoundingClientRect()
    const position = { x: event.clientX - bounds.left - 60, y: event.clientY - bounds.top - 40 }
    const newNode = {
      id: uuidv4(),
      type: 'diagramNode',
      position,
      data: { label: dragType.label, componentType: dragType.type, threatCount: 0 }
    }
    setNodes(nds => [...nds, newNode])
    setHasChanges(true)
    setDragType(null)
  }, [dragType])

  const handleAnalyze = async () => {
    if (!id) return
    const diagram = {
      nodes: nodes.map(n => ({
        id: n.id, type: (n.data.componentType as string) || 'api',
        label: n.data.label as string, position: n.position, data: n.data
      })),
      edges: edges.map(e => ({
        id: e.id, source: e.source, target: e.target,
        source_label: nodes.find(n => n.id === e.source)?.data.label || '',
        target_label: nodes.find(n => n.id === e.target)?.data.label || ''
      }))
    }
    await updateDiagram(id, diagram)
    setHasChanges(false)
  }

  const threats = currentModel?.threats || []
  const riskSummary = currentModel?.risk_summary || {}
  const strideSummary = currentModel?.stride_summary || {}

  return (
    <div className="flex h-screen overflow-hidden bg-gray-50">
      <ComponentPalette onDragStart={(type, label) => setDragType({ type, label })} />

      <div className="flex-1 flex flex-col min-w-0">
        <div className="border-b border-gray-200 bg-white px-4 py-2.5 flex items-center justify-between">
          <div>
            <h1 className="font-semibold text-gray-900">{currentModel?.name || 'Loading…'}</h1>
            <p className="text-xs text-gray-400">{nodes.length} components · {edges.length} connections</p>
          </div>
          <div className="flex items-center gap-3">
            {/* Analysis engine: deterministic rules vs AI (user preference) */}
            <div className="flex rounded-lg border border-gray-200 overflow-hidden" title={aiAvailable ? `AI provider: ${aiProvider}` : 'No AI provider configured — set an API key to enable AI analysis'}>
              <button
                onClick={() => setUseAi(false)}
                className={`px-3 py-1.5 text-xs font-medium transition-colors ${!useAi ? 'bg-emerald-600 text-white' : 'text-gray-600 hover:bg-gray-50'}`}
              >
                🛡️ Rules
              </button>
              <button
                onClick={() => aiAvailable && setUseAi(true)}
                disabled={!aiAvailable}
                title={aiAvailable ? '' : 'Configure an AI provider key to enable'}
                className={`px-3 py-1.5 text-xs font-medium transition-colors ${useAi ? 'bg-indigo-600 text-white' : 'text-gray-600 hover:bg-gray-50'} ${!aiAvailable ? 'opacity-40 cursor-not-allowed' : ''}`}
              >
                ✨ AI
              </button>
            </div>
            <div className="flex rounded-lg border border-gray-200 overflow-hidden">
              {(['beginner', 'advanced'] as const).map(m => (
                <button
                  key={m}
                  onClick={() => setMode(m)}
                  className={`px-3 py-1.5 text-xs font-medium capitalize transition-colors ${mode === m ? 'bg-indigo-600 text-white' : 'text-gray-600 hover:bg-gray-50'}`}
                >
                  {m}
                </button>
              ))}
            </div>
            {hasChanges && (
              <span className="text-xs text-amber-600 bg-amber-50 px-2 py-1 rounded-md">Unsaved changes</span>
            )}
            <button
              onClick={handleAnalyze}
              disabled={analyzing || nodes.length === 0}
              className="px-4 py-2 bg-indigo-600 text-white text-sm font-semibold rounded-lg hover:bg-indigo-700 disabled:opacity-50 disabled:cursor-not-allowed transition-colors flex items-center gap-2"
            >
              {analyzing ? (
                <><span className="w-3.5 h-3.5 border-2 border-white border-t-transparent rounded-full animate-spin" />Analyzing…</>
              ) : '⚡ Analyze Threats'}
            </button>
          </div>
        </div>

        <div ref={reactFlowWrapper} className="flex-1" onDrop={onDrop} onDragOver={e => e.preventDefault()}>
          <ReactFlow
            nodes={nodes} edges={edges}
            onNodesChange={(changes) => { onNodesChange(changes); setHasChanges(true) }}
            onEdgesChange={(changes) => { onEdgesChange(changes); setHasChanges(true) }}
            onConnect={onConnect}
            nodeTypes={nodeTypes}
            fitView
          >
            <Background color="#e5e7eb" gap={20} />
            <Controls />
            <MiniMap nodeColor="#6366f1" />
          </ReactFlow>
          {nodes.length === 0 && (
            <div className="absolute inset-0 flex items-center justify-center pointer-events-none">
              <div className="text-center">
                <p className="text-5xl mb-4">🎨</p>
                <p className="text-xl font-semibold text-gray-400">Drag components here to start</p>
                <p className="text-sm text-gray-300 mt-1">Build your architecture, then click Analyze</p>
              </div>
            </div>
          )}
        </div>
      </div>

      <div className="w-96 border-l border-gray-200 bg-white flex flex-col">
        <div className="px-4 py-3 border-b border-gray-200 flex items-center justify-between">
          <div>
            <p className="font-semibold text-gray-900 text-sm">STRIDE Analysis</p>
            <p className="text-xs text-gray-400">{threats.length} threats found</p>
          </div>
          {currentModel?.status === 'complete' && (
            <a href={`/api/reports/${id}/markdown`} className="text-xs text-indigo-600 hover:underline">Export MD</a>
          )}
        </div>
        <div className="flex-1 overflow-hidden">
          <AnalysisPanel
            threats={threats}
            riskSummary={riskSummary}
            strideSummary={strideSummary}
            analyzing={analyzing}
          />
        </div>
      </div>
    </div>
  )
}
