from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
from app.core.config import settings
from app.db.database import Base, engine
from app.api.routes import threat_models, reports, auth
from app.services.ai.provider import ai_available

@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    yield

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.VERSION,
    description="Open-source threat modeling platform powered by STRIDE",
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(threat_models.router)
app.include_router(reports.router)

@app.get("/health")
async def health():
    return {"status": "ok", "app": settings.APP_NAME, "version": settings.VERSION}

@app.get("/api/config")
async def get_config():
    return {
        "auth_enabled": settings.AUTH_ENABLED,
        "ai_provider": settings.AI_PROVIDER,
        "ai_available": ai_available(),
        "version": settings.VERSION,
        "app_name": settings.APP_NAME
    }
