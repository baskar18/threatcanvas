from sqlalchemy import Column, String, Text, DateTime, JSON, Enum, ForeignKey, Boolean, Float
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from app.db.database import Base
import uuid
import enum

def gen_uuid():
    return str(uuid.uuid4())

class RiskLevel(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

class STRIDECategory(str, enum.Enum):
    SPOOFING = "spoofing"
    TAMPERING = "tampering"
    REPUDIATION = "repudiation"
    INFO_DISCLOSURE = "info_disclosure"
    DENIAL_OF_SERVICE = "denial_of_service"
    ELEVATION_OF_PRIVILEGE = "elevation_of_privilege"

class User(Base):
    __tablename__ = "users"
    id = Column(String, primary_key=True, default=gen_uuid)
    email = Column(String, unique=True, nullable=False)
    hashed_password = Column(String, nullable=True)
    name = Column(String, nullable=True)
    role = Column(String, default="user")
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    threat_models = relationship("ThreatModel", back_populates="owner", cascade="all, delete-orphan")

class ThreatModel(Base):
    __tablename__ = "threat_models"
    id = Column(String, primary_key=True, default=gen_uuid)
    name = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    owner_id = Column(String, ForeignKey("users.id"), nullable=True)
    diagram_json = Column(JSON, default=dict)
    metadata_json = Column(JSON, default=dict)
    status = Column(String, default="draft")
    mode = Column(String, default="beginner")
    use_ai = Column(Boolean, default=False)  # rules engine by default; AI is opt-in per model
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now(), server_default=func.now())
    owner = relationship("User", back_populates="threat_models")
    threats = relationship("Threat", back_populates="threat_model", cascade="all, delete-orphan")
    reports = relationship("Report", back_populates="threat_model", cascade="all, delete-orphan")

class Threat(Base):
    __tablename__ = "threats"
    id = Column(String, primary_key=True, default=gen_uuid)
    threat_model_id = Column(String, ForeignKey("threat_models.id"), nullable=False)
    component_id = Column(String, nullable=False)
    component_name = Column(String, nullable=False)
    component_type = Column(String, nullable=False)
    stride_category = Column(Enum(STRIDECategory), nullable=False)
    name = Column(String, nullable=False)
    description = Column(Text, nullable=False)
    risk_level = Column(Enum(RiskLevel), nullable=False, default=RiskLevel.MEDIUM)
    dread_score = Column(Float, default=0.0)
    likelihood = Column(String, default="medium")
    business_impact = Column(Text, nullable=True)
    technical_impact = Column(Text, nullable=True)
    mitigation = Column(Text, nullable=True)
    beginner_explanation = Column(JSON, nullable=True)
    attack_path = Column(JSON, nullable=True)
    abuse_case = Column(Text, nullable=True)
    security_requirement = Column(Text, nullable=True)
    mitre_technique = Column(String, nullable=True)
    cwe_id = Column(String, nullable=True)
    owasp_category = Column(String, nullable=True)
    is_accepted = Column(Boolean, default=False)
    is_resolved = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    threat_model = relationship("ThreatModel", back_populates="threats")

class Report(Base):
    __tablename__ = "reports"
    id = Column(String, primary_key=True, default=gen_uuid)
    threat_model_id = Column(String, ForeignKey("threat_models.id"), nullable=False)
    report_type = Column(String, nullable=False)
    format = Column(String, default="json")
    content = Column(JSON, nullable=True)
    file_path = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    threat_model = relationship("ThreatModel", back_populates="reports")
