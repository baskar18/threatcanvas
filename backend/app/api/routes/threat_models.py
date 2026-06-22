from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session
from typing import List, Optional
from pydantic import BaseModel
from app.db.database import get_db
from app.models.models import ThreatModel, Threat, RiskLevel, STRIDECategory
from app.core.security import CurrentUser
from app.services.ai.analyzer import generate_component_threats
from app.services.ai.provider import ai_available
import uuid

router = APIRouter(prefix="/api/threat-models", tags=["Threat Models"])

class DiagramNode(BaseModel):
    id: str
    type: str
    label: str
    data: Optional[dict] = {}

class DiagramEdge(BaseModel):
    id: str
    source: str
    target: str
    source_label: Optional[str] = ""
    target_label: Optional[str] = ""

class ThreatModelCreate(BaseModel):
    name: str
    description: Optional[str] = ""
    mode: Optional[str] = "beginner"
    use_ai: Optional[bool] = False  # rules engine by default; AI is opt-in
    nodes: List[DiagramNode] = []
    edges: List[DiagramEdge] = []

class ThreatModelResponse(BaseModel):
    id: str
    name: str
    description: Optional[str]
    status: str
    mode: str
    created_at: str
    threat_count: Optional[int] = 0
    risk_summary: Optional[dict] = {}

    class Config:
        from_attributes = True

@router.get("/", response_model=List[dict])
async def list_threat_models(db: Session = Depends(get_db), user=CurrentUser):
    models = db.query(ThreatModel).order_by(ThreatModel.created_at.desc()).all()
    result = []
    for m in models:
        threat_count = db.query(Threat).filter(Threat.threat_model_id == m.id).count()
        result.append({
            "id": m.id, "name": m.name, "description": m.description,
            "status": m.status, "mode": m.mode, "use_ai": m.use_ai,
            "created_at": m.created_at.isoformat() if m.created_at else "",
            "threat_count": threat_count
        })
    return result

@router.post("/", response_model=dict)
async def create_threat_model(
    payload: ThreatModelCreate,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    user=CurrentUser
):
    # A user can only opt into AI when it is actually configured/available.
    effective_use_ai = bool(payload.use_ai) and ai_available()
    model = ThreatModel(
        id=str(uuid.uuid4()),
        name=payload.name,
        description=payload.description,
        mode=payload.mode,
        use_ai=effective_use_ai,
        diagram_json={"nodes": [n.dict() for n in payload.nodes], "edges": [e.dict() for e in payload.edges]},
        status="analyzing",
        owner_id=user.get("id")
    )
    db.add(model)
    db.commit()
    db.refresh(model)

    if payload.nodes:
        background_tasks.add_task(run_stride_analysis, model.id, payload.nodes, payload.edges, payload.mode, effective_use_ai)

    return {"id": model.id, "name": model.name, "status": "analyzing", "use_ai": effective_use_ai}

@router.get("/{model_id}", response_model=dict)
async def get_threat_model(model_id: str, db: Session = Depends(get_db), user=CurrentUser):
    model = db.query(ThreatModel).filter(ThreatModel.id == model_id).first()
    if not model:
        raise HTTPException(status_code=404, detail="Threat model not found")
    threats = db.query(Threat).filter(Threat.threat_model_id == model_id).all()
    risk_summary = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    stride_summary = {c.value: 0 for c in STRIDECategory}
    for t in threats:
        risk_summary[t.risk_level.value] = risk_summary.get(t.risk_level.value, 0) + 1
        stride_summary[t.stride_category.value] = stride_summary.get(t.stride_category.value, 0) + 1
    return {
        "id": model.id, "name": model.name, "description": model.description,
        "status": model.status, "mode": model.mode, "use_ai": model.use_ai,
        "diagram_json": model.diagram_json,
        "created_at": model.created_at.isoformat() if model.created_at else "",
        "updated_at": model.updated_at.isoformat() if model.updated_at else "",
        "threats": [format_threat(t) for t in threats],
        "risk_summary": risk_summary,
        "stride_summary": stride_summary,
        "threat_count": len(threats)
    }

@router.put("/{model_id}/diagram", response_model=dict)
async def update_diagram(
    model_id: str,
    payload: dict,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    user=CurrentUser
):
    model = db.query(ThreatModel).filter(ThreatModel.id == model_id).first()
    if not model:
        raise HTTPException(status_code=404, detail="Not found")
    model.diagram_json = payload
    # Allow the request to change the AI preference; otherwise keep the model's.
    if "use_ai" in payload:
        model.use_ai = bool(payload.get("use_ai")) and ai_available()
    model.status = "analyzing"
    db.commit()
    nodes = [DiagramNode(**n) for n in payload.get("nodes", [])]
    edges = [DiagramEdge(**e) for e in payload.get("edges", [])]
    background_tasks.add_task(run_stride_analysis, model_id, nodes, edges, model.mode, model.use_ai)
    return {"status": "analyzing", "message": "STRIDE analysis started", "use_ai": model.use_ai}

@router.delete("/{model_id}", response_model=dict)
async def delete_threat_model(model_id: str, db: Session = Depends(get_db), user=CurrentUser):
    model = db.query(ThreatModel).filter(ThreatModel.id == model_id).first()
    if not model:
        raise HTTPException(status_code=404, detail="Not found")
    db.delete(model)
    db.commit()
    return {"deleted": True}

async def run_stride_analysis(model_id: str, nodes: list, edges: list, mode: str, use_ai: bool = False):
    from app.db.database import SessionLocal
    db = SessionLocal()
    try:
        db.query(Threat).filter(Threat.threat_model_id == model_id).delete()
        db.commit()
        edge_map = {}
        for edge in edges:
            src = edge.source if hasattr(edge, 'source') else edge.get('source')
            tgt = edge.target if hasattr(edge, 'target') else edge.get('target')
            edge_map.setdefault(src, []).append({
                "target": tgt,
                "target_label": edge.target_label if hasattr(edge, 'target_label') else edge.get('target_label', '')
            })
        for node in nodes:
            node_dict = node.dict() if hasattr(node, 'dict') else node
            connections = edge_map.get(node_dict.get("id", ""), [])
            threats = await generate_component_threats(node_dict, connections, mode, use_ai)
            for t in threats:
                try:
                    risk_val = t.get("risk_level", "medium")
                    risk = RiskLevel(risk_val) if risk_val in [r.value for r in RiskLevel] else RiskLevel.MEDIUM
                    cat_val = t.get("stride_category", "tampering")
                    category = STRIDECategory(cat_val) if cat_val in [c.value for c in STRIDECategory] else STRIDECategory.TAMPERING
                    threat = Threat(
                        id=str(uuid.uuid4()),
                        threat_model_id=model_id,
                        component_id=t.get("component_id", ""),
                        component_name=t.get("component_name", ""),
                        component_type=t.get("component_type", ""),
                        stride_category=category,
                        name=t.get("name", "")[:200],
                        description=t.get("description", ""),
                        risk_level=risk,
                        dread_score=float(t.get("dread_score", 5.0)),
                        likelihood=t.get("likelihood", "medium"),
                        business_impact=t.get("business_impact"),
                        technical_impact=t.get("technical_impact"),
                        mitigation=t.get("mitigation"),
                        abuse_case=t.get("abuse_case"),
                        security_requirement=t.get("security_requirement"),
                        beginner_explanation=t.get("beginner_explanation", {}),
                        attack_path=t.get("attack_path", []),
                        cwe_id=t.get("cwe_id"),
                        owasp_category=t.get("owasp_category"),
                    )
                    db.add(threat)
                except Exception:
                    continue
        db.commit()
        model = db.query(ThreatModel).filter(ThreatModel.id == model_id).first()
        if model:
            model.status = "complete"
            db.commit()
    except Exception as e:
        model = db.query(ThreatModel).filter(ThreatModel.id == model_id).first()
        if model:
            model.status = "error"
            db.commit()
    finally:
        db.close()

def format_threat(t: Threat) -> dict:
    return {
        "id": t.id,
        "component_id": t.component_id,
        "component_name": t.component_name,
        "component_type": t.component_type,
        "stride_category": t.stride_category.value,
        "name": t.name,
        "description": t.description,
        "risk_level": t.risk_level.value,
        "dread_score": t.dread_score,
        "likelihood": t.likelihood,
        "business_impact": t.business_impact,
        "technical_impact": t.technical_impact,
        "mitigation": t.mitigation,
        "abuse_case": t.abuse_case,
        "security_requirement": t.security_requirement,
        "beginner_explanation": t.beginner_explanation,
        "attack_path": t.attack_path,
        "cwe_id": t.cwe_id,
        "owasp_category": t.owasp_category,
        "is_accepted": t.is_accepted,
        "is_resolved": t.is_resolved,
        "created_at": t.created_at.isoformat() if t.created_at else ""
    }
