"""Routes for serving sample email files."""
from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response

router = APIRouter(prefix="/samples", tags=["samples"])

SAMPLES_DIR = Path(__file__).parent.parent.parent.parent / "samples"


@router.get("/{filename}")
async def get_sample(filename: str):
    """Serve a sample .eml file by filename."""
    # Security: prevent directory traversal
    if "/" in filename or ".." in filename:
        raise HTTPException(status_code=400, detail="Invalid filename")

    file_path = SAMPLES_DIR / filename

    if not file_path.exists():
        raise HTTPException(status_code=404, detail="Sample not found")

    content = file_path.read_bytes()
    return Response(content, media_type="message/rfc822")
