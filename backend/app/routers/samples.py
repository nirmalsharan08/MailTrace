"""Routes for listing and serving sample email files."""
from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response

router = APIRouter(tags=["samples"])

SAMPLES_DIR = Path(__file__).parent.parent.parent.parent / "samples"


@router.get("/api/samples")
async def list_samples() -> list[dict[str, str]]:
    """List available .eml sample files."""
    if not SAMPLES_DIR.exists():
        return []
    return [
        {
            "value": p.name,
            "label": p.stem.replace("_", " ").title(),
        }
        for p in sorted(SAMPLES_DIR.glob("*.eml"))
    ]


def _serve_sample(filename: str) -> Response:
    if "/" in filename or "\\" in filename or ".." in filename or not filename.endswith(".eml"):
        raise HTTPException(status_code=400, detail="Invalid filename")

    file_path = SAMPLES_DIR / filename
    if not file_path.exists():
        raise HTTPException(status_code=404, detail="Sample not found")

    return Response(file_path.read_bytes(), media_type="message/rfc822")


@router.get("/api/samples/{filename}")
async def get_api_sample(filename: str) -> Response:
    """Serve a sample .eml file under /api/samples/{filename}."""
    return _serve_sample(filename)


@router.get("/samples/{filename}")
async def get_sample(filename: str) -> Response:
    """Legacy alias for serving a sample .eml file."""
    return _serve_sample(filename)
