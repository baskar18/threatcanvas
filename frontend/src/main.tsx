import React from 'react'
import ReactDOM from 'react-dom/client'
import { BrowserRouter, Routes, Route } from 'react-router-dom'
import { ReactFlowProvider } from '@xyflow/react'
import Dashboard from './pages/Dashboard'
import Editor from './pages/Editor'
import './index.css'

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Dashboard />} />
        <Route path="/editor/:id" element={<ReactFlowProvider><Editor /></ReactFlowProvider>} />
      </Routes>
    </BrowserRouter>
  </React.StrictMode>
)
