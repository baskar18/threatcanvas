from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from pydantic import BaseModel
from app.db.database import get_db
from app.models.models import User
from app.core.security import verify_password, get_password_hash, create_access_token
from app.core.config import settings
import uuid

router = APIRouter(prefix="/api/auth", tags=["Auth"])

class LoginRequest(BaseModel):
    email: str
    password: str

class RegisterRequest(BaseModel):
    email: str
    password: str
    name: str = ""

@router.post("/login")
async def login(payload: LoginRequest, db: Session = Depends(get_db)):
    if not settings.AUTH_ENABLED:
        return {"access_token": "no-auth-single-user", "token_type": "bearer", "auth_enabled": False}
    user = db.query(User).filter(User.email == payload.email).first()
    if not user or not verify_password(payload.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_access_token({"id": user.id, "email": user.email, "role": user.role})
    return {"access_token": token, "token_type": "bearer"}

@router.post("/register")
async def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    if not settings.AUTH_ENABLED:
        raise HTTPException(status_code=400, detail="Running in single-user mode")
    existing = db.query(User).filter(User.email == payload.email).first()
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")
    user = User(
        id=str(uuid.uuid4()),
        email=payload.email,
        name=payload.name,
        hashed_password=get_password_hash(payload.password)
    )
    db.add(user)
    db.commit()
    token = create_access_token({"id": user.id, "email": user.email, "role": user.role})
    return {"access_token": token, "token_type": "bearer"}

@router.get("/me")
async def me(db: Session = Depends(get_db)):
    if not settings.AUTH_ENABLED:
        return {"id": "default", "email": "local@threatcanvas.dev", "role": "admin", "auth_enabled": False}
    return {"auth_enabled": True}
