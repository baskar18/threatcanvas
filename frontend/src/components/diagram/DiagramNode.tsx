import { Handle, Position, NodeProps } from '@xyflow/react'
import { COMPONENTS } from './ComponentPalette'

export default function DiagramNodeComponent({ data, selected }: NodeProps) {
  const comp = COMPONENTS.find(c => c.type === (data.componentType as string))
  const icon = comp?.icon || '⚡'
  const bgColor = comp?.bgColor || '#f0f9ff'
  const color = comp?.color || '#0284c7'

  return (
    <div
      className="rounded-xl border-2 px-4 py-3 min-w-[120px] text-center cursor-pointer transition-all"
      style={{
        backgroundColor: bgColor,
        borderColor: selected ? color : `${color}40`,
        boxShadow: selected ? `0 0 0 3px ${color}30` : 'none'
      }}
    >
      <Handle type="target" position={Position.Top} className="w-3 h-3 !border-2" style={{ borderColor: color, background: 'white' }} />
      <div className="text-2xl mb-1">{icon}</div>
      <p className="text-xs font-semibold text-gray-700 leading-tight">{data.label as string}</p>
      {(data.threatCount as number) > 0 && (
        <div className="mt-1.5 flex items-center justify-center gap-1">
          <span className="text-xs bg-red-100 text-red-700 rounded-full px-2 py-0.5 font-medium">
            {data.threatCount as number} threats
          </span>
        </div>
      )}
      <Handle type="source" position={Position.Bottom} className="w-3 h-3 !border-2" style={{ borderColor: color, background: 'white' }} />
    </div>
  )
}
