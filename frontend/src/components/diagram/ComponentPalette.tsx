import { ComponentDefinition } from '../../types'

export const COMPONENTS: ComponentDefinition[] = [
  { type: 'user', label: 'User', icon: '👤', color: '#2563eb', bgColor: '#eff6ff', description: 'Human actor interacting with the system', strideCategories: ['spoofing', 'repudiation'] },
  { type: 'browser', label: 'Browser', icon: '🌐', color: '#7c3aed', bgColor: '#f5f3ff', description: 'Web browser client', strideCategories: ['spoofing', 'tampering', 'info_disclosure'] },
  { type: 'mobile_app', label: 'Mobile App', icon: '📱', color: '#0891b2', bgColor: '#ecfeff', description: 'iOS or Android mobile application', strideCategories: ['spoofing', 'tampering', 'info_disclosure', 'elevation_of_privilege'] },
  { type: 'api', label: 'API', icon: '⚡', color: '#059669', bgColor: '#ecfdf5', description: 'REST or GraphQL API endpoint', strideCategories: ['spoofing', 'tampering', 'repudiation', 'info_disclosure', 'denial_of_service', 'elevation_of_privilege'] },
  { type: 'database', label: 'Database', icon: '🗄️', color: '#dc2626', bgColor: '#fef2f2', description: 'SQL or NoSQL data store', strideCategories: ['tampering', 'repudiation', 'info_disclosure', 'denial_of_service'] },
  { type: 'auth_service', label: 'Auth Service', icon: '🔐', color: '#9333ea', bgColor: '#faf5ff', description: 'Authentication and authorization service', strideCategories: ['spoofing', 'tampering', 'elevation_of_privilege'] },
  { type: 'cloud_storage', label: 'Cloud Storage', icon: '☁️', color: '#0284c7', bgColor: '#f0f9ff', description: 'S3, GCS, Azure Blob, or similar', strideCategories: ['tampering', 'info_disclosure', 'denial_of_service'] },
  { type: 'queue', label: 'Queue', icon: '📬', color: '#ea580c', bgColor: '#fff7ed', description: 'Message queue or event bus', strideCategories: ['tampering', 'repudiation', 'denial_of_service'] },
  { type: 'internal_service', label: 'Internal Service', icon: '⚙️', color: '#65a30d', bgColor: '#f7fee7', description: 'Internal microservice or backend service', strideCategories: ['tampering', 'info_disclosure', 'denial_of_service', 'elevation_of_privilege'] },
  { type: 'third_party', label: 'Third Party', icon: '🔌', color: '#b45309', bgColor: '#fffbeb', description: 'External third-party service or API', strideCategories: ['spoofing', 'tampering', 'info_disclosure'] },
]

interface Props {
  onDragStart: (type: string, label: string) => void
}

export default function ComponentPalette({ onDragStart }: Props) {
  return (
    <div className="w-56 border-r border-gray-200 bg-white flex flex-col">
      <div className="px-4 py-3 border-b border-gray-200">
        <p className="text-xs font-semibold text-gray-500 uppercase tracking-wide">Components</p>
        <p className="text-xs text-gray-400 mt-0.5">Drag onto canvas</p>
      </div>
      <div className="flex-1 overflow-y-auto p-2 space-y-1">
        {COMPONENTS.map((comp) => (
          <div
            key={comp.type}
            draggable
            onDragStart={() => onDragStart(comp.type, comp.label)}
            className="flex items-center gap-2.5 px-3 py-2.5 rounded-lg cursor-grab hover:bg-gray-50 border border-transparent hover:border-gray-200 transition-all select-none group"
          >
            <span className="text-lg w-7 text-center">{comp.icon}</span>
            <div className="flex-1 min-w-0">
              <p className="text-sm font-medium text-gray-800">{comp.label}</p>
              <p className="text-xs text-gray-400 truncate">{comp.description}</p>
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}
