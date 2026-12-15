"""FastAPI application entry point for MailTrace."""
from __future__ import annotations

import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .config import get_settings
from .routers import (
    analyze_router,
    campaigns_router,
    cases_router,
    mailbox_router,
    reports_router,
    samples_router,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("mailtrace")

settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="AI-Powered Email Threat Detection, GeoLocation and Forensic Intelligence Platform",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Health endpoint
@app.get("/api/health")
async def health() -> dict:
    return {
        "status": "ok",
        "app": settings.app_name,
        "version": settings.app_version,
        "offline_mode": settings.offline_mode,
    }

# API routers
app.include_router(analyze_router)
app.include_router(cases_router)
app.include_router(mailbox_router)
app.include_router(reports_router)
app.include_router(campaigns_router)
app.include_router(samples_router)


def main() -> None:
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        reload_dirs=["backend/app"],
    )


if __name__ == "__main__":
    main()
